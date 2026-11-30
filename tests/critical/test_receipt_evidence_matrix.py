"""The signed receipt-root matrix producer, verified by the real graph owner."""

from __future__ import annotations

import hashlib
import json
import shutil
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path

from literate_ai.application.receipt_evidence_matrix import (
    ReceiptEvidenceError,
    receipt_evidence_plan_bytes,
    retain_prepared_receipt_evidence,
    verify_prepared_receipt_evidence,
)
from literate_ai.contracts import canonical_identity, canonical_json_bytes
from literate_ai.contracts.identity import ContentIdentity
from literate_ai.security.evidence import (
    DerivationRun,
    DsseEnvelope,
    EvidenceMatrix,
    EvidenceStatement,
)
from literate_ai.security.evidence.plan import EvidenceVerificationPlan
from literate_ai.test_checkpointing import unittest_selection
from tests.support.standard_tested_pin_fixtures import (
    CELLS,
    FINISHED,
    REQUIRED_JOBS,
    bound_root,
    discovery_archive,
    evidence_job,
    evidence_jobs,
    evidence_manifest,
    fixture_source_root,
    independent_selections,
    private_signer,
    signed_chain,
    step_report,
    step_reports,
    synthetic_root,
    trust_policy,
    verification_state,
)


def _verify(prepared, *, policy=None, state=None, plan=None):
    if plan is not None:
        prepared = replace(prepared, plan=plan)
    return verify_prepared_receipt_evidence(
        prepared,
        policy=policy or trust_policy(private_signer()),
        current_state=lambda: state or verification_state(),
    )


def _with_expectations(plan, **changes):
    return EvidenceVerificationPlan(
        plan.project_authority,
        plan.root,
        tuple(
            replace(item, expectation=replace(item.expectation, **changes))
            for item in plan.requirements
        ),
    )


class ReceiptEvidenceMatrixTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.candidate, cls.binding = bound_root()
        cls.prepared = signed_chain(cls.candidate, cls.binding)

    def test_complete_chain_verifies_and_carries_the_binding(self):
        checked = _verify(self.prepared)
        objects = {
            item.reference.identity: item.content for item in checked.graph.objects
        }
        root = DsseEnvelope.from_bytes(objects[self.prepared.root.identity])
        matrix = EvidenceStatement.from_bytes(root.payload).predicate
        self.assertIsInstance(matrix, EvidenceMatrix)
        self.assertEqual(matrix.required_cells, CELLS)
        receipt = objects[matrix.subject.identity]
        self.assertEqual(
            receipt, canonical_json_bytes(self.candidate.to_dict()) + b"\n"
        )
        self.assertIn(self.binding.identity.uri.encode(), receipt)
        binding_bytes = canonical_json_bytes(self.binding.to_dict())
        self.assertEqual(
            hashlib.sha256(binding_bytes).hexdigest(), self.binding.identity.digest
        )
        derivations = [
            EvidenceStatement.from_bytes(DsseEnvelope.from_bytes(content).payload)
            for content in objects.values()
            if content.startswith(b'{"payload"')
            or content.startswith(b'{"payloadType"')
        ]
        inputs = {
            item.name: item.blob
            for statement in derivations
            if isinstance(statement.predicate, DerivationRun)
            for item in statement.predicate.inputs
        }
        self.assertEqual(objects[inputs["tested-pin-binding"].identity], binding_bytes)
        self.assertEqual(len(checked.retention), len(self.prepared.objects))
        self.assertTrue(receipt_evidence_plan_bytes(self.prepared).endswith(b"\n"))

    def test_retention_writes_every_object_with_readback(self):
        stored = {}

        class Store:
            def put_bytes(self, content, *, media_type):
                from literate_ai.contracts.blobs import BlobRef

                reference = BlobRef(
                    hashlib.sha256(content).hexdigest(),
                    len(content),
                    media_type=media_type,
                )
                stored[reference.identity] = content
                return reference

            def get_bytes(self, reference):
                return stored[reference.identity]

        retain_prepared_receipt_evidence(self.prepared, Store())
        self.assertEqual(
            set(stored), {reference.identity for reference, _ in self.prepared.objects}
        )

    def test_unsigned_or_stranger_signed_chain_refuses(self):
        stranger = signed_chain(
            self.candidate, self.binding, signer=private_signer(seed=99)
        )
        with self.assertRaises(ValueError):
            _verify(stranger)
        with self.assertRaises(ValueError):
            _verify(self.prepared, policy=trust_policy(private_signer(seed=99)))

    def test_replayed_chain_for_another_revision_refuses(self):
        with self.assertRaisesRegex(ValueError, "revision-mismatch"):
            _verify(
                self.prepared,
                plan=_with_expectations(self.prepared.plan, revision="b" * 40),
            )
        replayed = signed_chain(
            self.candidate,
            self.binding,
            manifest=evidence_manifest(head="c" * 40),
            jobs=evidence_jobs(manifest=evidence_manifest(head="c" * 40)),
        )
        with self.assertRaisesRegex(ValueError, "revision-mismatch"):
            _verify(
                replayed,
                plan=_with_expectations(replayed.plan, revision="a" * 40),
            )

    def test_revocation_staleness_and_expiry_refuse(self):
        key = private_signer().key_identity
        from literate_ai.contracts.identity import ContentIdentity

        cases = {
            "signer-threshold-unmet": verification_state(
                keys=(ContentIdentity.parse_uri(key),)
            ),
            "invocation-revoked": verification_state(invocations=("gh-4242-1",)),
            "revocations-stale": verification_state(now=2_900, issued_at=2_050),
            "run-stale": verification_state(now=FINISHED + 601, issued_at=2_550),
        }
        for code, state in cases.items():
            with self.subTest(code=code), self.assertRaisesRegex(ValueError, code):
                _verify(self.prepared, state=state)
        with self.assertRaisesRegex(ValueError, "signer-threshold-unmet"):
            _verify(self.prepared, state=verification_state(issuers=("local:test",)))
        with self.assertRaisesRegex(ValueError, "signer-threshold-unmet"):
            _verify(
                self.prepared, policy=trust_policy(private_signer(), valid_until=2_050)
            )
        short = signed_chain(self.candidate, self.binding, retained_until=2_150)
        with self.assertRaisesRegex(ValueError, "retention-too-short"):
            _verify(short)

    def test_binding_must_accompany_exactly_a_bound_receipt(self):
        with self.assertRaises(ReceiptEvidenceError) as caught:
            signed_chain(self.candidate, None)
        self.assertEqual(caught.exception.code, "receipt_evidence.binding_mismatch")
        plain, _, _ = synthetic_root("plain", bound=False)
        with self.assertRaises(ReceiptEvidenceError):
            signed_chain(plain, self.binding)
        _, foreign, _ = synthetic_root("foreign")
        with self.assertRaises(ReceiptEvidenceError):
            signed_chain(self.candidate, foreign)

    def test_matrix_requires_every_cell(self):
        missing = _with_expectations(self.prepared.plan)
        root = next(
            item for item in missing.requirements if item.envelope == missing.root
        )
        self.assertEqual(root.expectation.required_cells, CELLS)
        with self.assertRaises(ValueError):
            replace(root.expectation, required_cells=CELLS[:2])
            EvidenceVerificationPlan(
                missing.project_authority,
                missing.root,
                tuple(
                    replace(
                        item,
                        expectation=replace(item.expectation, required_cells=CELLS[:2]),
                    )
                    if item is root
                    else item
                    for item in missing.requirements
                ),
            )


FOREIGN_REPORT = (
    Path(__file__).resolve().parents[1]
    / "fixtures"
    / "receipt-evidence-foreign-report.json"
)


class ClosedManifestTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.candidate, cls.binding = bound_root()
        cls.manifest = evidence_manifest()
        cls.jobs = evidence_jobs()

    def refuse(self, code, *, manifest=None, jobs=None):
        with self.assertRaises(ReceiptEvidenceError) as caught:
            signed_chain(self.candidate, self.binding, manifest=manifest, jobs=jobs)
        self.assertEqual(caught.exception.code, code)

    def first(self):
        cell, requirements = REQUIRED_JOBS[0]
        return cell, requirements[0]

    def rebuilt(self, *, reports=None, archive=None, **edits):
        cell, requirement = self.first()
        job = evidence_job(
            cell,
            requirement,
            101,
            manifest=self.manifest,
            reports=reports,
            **({"archive": archive} if archive is not None else {}),
            **edits,
        )
        return (job, *self.jobs[1:])

    def test_positive_closed_manifest_signs(self):
        _verify(signed_chain(self.candidate, self.binding))

    def test_job_set_must_be_exactly_the_required_jobs(self):
        jobs = self.jobs
        self.refuse("receipt_evidence.job_set_mismatch", jobs=jobs[1:])
        extra = replace(jobs[0], name="conformance-3.11-9", artifact_id="9999")
        self.refuse("receipt_evidence.job_set_mismatch", jobs=(*jobs, extra))
        self.refuse("receipt_evidence.job_duplicate", jobs=(*jobs, jobs[0]))
        moved = replace(jobs[-1], cell="linux")
        self.refuse("receipt_evidence.job_set_mismatch", jobs=(*jobs[:-1], moved))
        reused = replace(jobs[1], artifact_id=jobs[0].artifact_id)
        self.refuse(
            "receipt_evidence.artifact_duplicate", jobs=(jobs[0], reused, *jobs[2:])
        )
        with self.assertRaises(ReceiptEvidenceError):
            evidence_manifest(
                required=(
                    ("linux", REQUIRED_JOBS[0][1]),
                    ("macos", REQUIRED_JOBS[0][1]),
                )
            )

    def test_jobs_from_another_run_attempt_or_head_refuse(self):
        for change in (
            {"run_id": "4243"},
            {"run_attempt": "2"},
            {"head_sha": "d" * 40},
        ):
            with self.subTest(change=change):
                self.refuse(
                    "receipt_evidence.job_foreign",
                    jobs=(replace(self.jobs[0], **change), *self.jobs[1:]),
                )

    def test_unsuccessful_jobs_are_not_platform_passes(self):
        for conclusion in (
            "skipped",
            "cancelled",
            "timed_out",
            "failure",
            "",
            "neutral",
        ):
            with self.subTest(conclusion=conclusion):
                self.refuse(
                    "receipt_evidence.job_not_successful",
                    jobs=(replace(self.jobs[0], conclusion=conclusion), *self.jobs[1:]),
                )

    def test_artifact_digest_must_be_the_downloaded_archive(self):
        self.refuse(
            "receipt_evidence.archive_digest_invalid",
            jobs=(
                replace(self.jobs[0], artifact_digest="not-a-digest"),
                *self.jobs[1:],
            ),
        )
        self.refuse(
            "receipt_evidence.archive_digest_mismatch",
            jobs=(
                replace(self.jobs[0], artifact_digest="sha256:" + "0" * 64),
                *self.jobs[1:],
            ),
        )
        # A report digest is not an archive digest.
        _, requirement = self.first()
        report = step_reports(requirement)[requirement.steps[0].step]
        self.refuse(
            "receipt_evidence.archive_digest_mismatch",
            jobs=(
                replace(
                    self.jobs[0],
                    artifact_digest="sha256:" + hashlib.sha256(report).hexdigest(),
                ),
                *self.jobs[1:],
            ),
        )
        self.refuse(
            "receipt_evidence.archive_invalid",
            jobs=self.rebuilt(archive=b"not a zip archive"),
        )

    def test_complete_foreign_report_refuses(self):
        foreign = FOREIGN_REPORT.read_bytes()
        _, requirement = self.first()
        step = requirement.steps[0].step
        self.refuse(
            "receipt_evidence.report_foreign",
            jobs=self.rebuilt(reports=step_reports(requirement, **{step: foreign})),
        )
        # The same complete foreign report in every job and step also refuses.
        jobs = []
        for job in self.jobs:
            cell_requirement = next(
                item
                for _, items in REQUIRED_JOBS
                for item in items
                if item.name == job.name
            )
            jobs.append(
                evidence_job(
                    job.cell,
                    cell_requirement,
                    int(job.job_id),
                    manifest=self.manifest,
                    reports={item.step: foreign for item in cell_requirement.steps},
                )
            )
        with self.assertRaises(ReceiptEvidenceError) as caught:
            signed_chain(self.candidate, self.binding, jobs=tuple(jobs))
        self.assertIn(
            caught.exception.code,
            {"receipt_evidence.report_overwritten", "receipt_evidence.report_foreign"},
        )

    def test_arbitrary_one_case_report_from_another_suite_refuses(self):
        _, requirement = self.first()
        step = requirement.steps[0].step
        other = step_report(requirement, step, passed=1, suite="another-suite")
        self.refuse(
            "receipt_evidence.report_foreign",
            jobs=self.rebuilt(reports=step_reports(requirement, **{step: other})),
        )

    def test_stale_report_or_stale_collector_refuses(self):
        cell, requirement = self.first()
        stale_manifest = evidence_manifest(head="e" * 40)
        stale_archive = evidence_job(
            cell, requirement, 101, manifest=stale_manifest
        ).archive
        self.refuse(
            "receipt_evidence.collector_mismatch",
            jobs=self.rebuilt(archive=stale_archive),
        )
        # A report swapped after the collector recorded the step's digest.
        archive = _swap_entry(
            self.jobs[0].archive,
            f"reports/{requirement.steps[0].step}.json",
            step_report(requirement, requirement.steps[0].step, passed=5),
        )
        self.refuse(
            "receipt_evidence.collector_mismatch", jobs=self.rebuilt(archive=archive)
        )

    def test_missing_or_overwritten_step_report_refuses(self):
        _, requirement = self.first()
        archive = _drop_entry(
            self.jobs[0].archive, f"reports/{requirement.steps[-1].step}.json"
        )
        self.refuse(
            "receipt_evidence.step_set_mismatch", jobs=self.rebuilt(archive=archive)
        )
        # An overwritten checkpoint report: both steps retained the final bytes.
        reports = step_reports(requirement)
        last = reports[requirement.steps[-1].step]
        overwritten = {step: last for step in reports}
        self.refuse(
            "receipt_evidence.report_overwritten",
            jobs=self.rebuilt(reports=overwritten),
        )

    def test_reports_need_actual_passing_cases(self):
        _, requirement = self.first()
        step = requirement.steps[0]
        cases = {
            "receipt_evidence.report_not_passing": (
                step_report(requirement, step.step, passed=0, skipped=4),
                step_report(requirement, step.step, passed=3, failed=1),
                step_report(requirement, step.step, passed=3, known=1),
            ),
            "receipt_evidence.report_invalid": (
                b'{"passed": true}',
                b"not json",
                step_report(requirement, step.step)[:-2],
            ),
        }
        for code, reports in cases.items():
            for report in reports:
                with self.subTest(code=code, report=report[:24]):
                    self.refuse(
                        code,
                        jobs=self.rebuilt(
                            reports=step_reports(requirement, **{step.step: report})
                        ),
                    )

    def test_repair_or_resumed_report_is_not_fresh(self):
        _, requirement = self.first()
        step = requirement.steps[0]
        self.refuse(
            "receipt_evidence.report_not_fresh",
            jobs=self.rebuilt(
                reports=step_reports(
                    requirement,
                    **{
                        step.step: step_report(
                            requirement, step.step, passed=3, fresh=False
                        )
                    },
                )
            ),
        )
        with self.assertRaises(ReceiptEvidenceError) as caught:
            replace(step, invocation="make python-check PYTHON_TEST_PATTERN=x")
        self.assertEqual(caught.exception.code, "receipt_evidence.manifest_invalid")

    def test_real_selection_and_runner_reports_are_bound(self):
        """Real discovery before execution, then the real runner, per step.

        Release-mode reports are accepted; ordinary-purpose reports, a report for
        another selection, an incomplete selection and a foreign authority refuse.
        """
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            (root / "gcases").mkdir()
            (root / "gcases" / "__init__.py").write_text("")
            (root / "gcases" / "test_g_alpha.py").write_text(_ALPHA)
            (root / "gcases" / "test_g_beta.py").write_text(_BETA)
            base = REQUIRED_JOBS[0][1][0]
            requirements = []
            selections = {}
            for step, pattern in zip(
                base.steps, ("test_g_alpha.py", "test_g_beta.py"), strict=True
            ):
                selection = unittest_selection(
                    root, start_directory="gcases", pattern=pattern
                )
                selections[step.step] = canonical_json_bytes(selection)
                requirements.append(
                    replace(
                        step,
                        start_directory="gcases",
                        pattern=pattern,
                        invocation="make python-check PYTHON_TEST_RELEASE_EVIDENCE=1 "
                        f"PYTHON_TEST_PATTERN={pattern}",
                        authority_identity=ContentIdentity.parse_uri(
                            selection["authority"]
                        ),
                    )
                )
            requirement = replace(base, steps=tuple(requirements))
            manifest = evidence_manifest(
                required=(
                    ("linux", (requirement, *REQUIRED_JOBS[0][1][1:])),
                    *REQUIRED_JOBS[1:],
                )
            )
            others = evidence_jobs(manifest=manifest)[1:]
            # The other fixture jobs' sources live in the same head checkout.
            shutil.copytree(fixture_source_root() / "tests", root / "tests")

            def reports(fresh):
                return {
                    step.step: _run_real(root, step.pattern, fresh=fresh)
                    for step in requirement.steps
                }

            def jobs(step_reports_by_name, step_selections=None):
                return (
                    evidence_job(
                        "linux",
                        requirement,
                        101,
                        manifest=manifest,
                        reports=step_reports_by_name,
                        selections=step_selections or selections,
                    ),
                    *others,
                )

            fresh = reports(True)
            self.assertEqual(
                [
                    item["test_key"]
                    for item in json.loads(fresh["python-check"])["outcomes"]
                ],
                json.loads(selections["python-check"])["keys"],
            )
            originals = jobs(fresh)
            independent = independent_selections(manifest, originals)
            _verify(
                signed_chain(
                    self.candidate,
                    self.binding,
                    manifest=manifest,
                    jobs=originals,
                    selections=independent,
                    source_root=root,
                )
            )
            # Paired substitution: the executing job's archive carries a
            # self-consistent one-case subset (its own selection with a
            # recomputed pin, and the real report for it). The independently
            # discovered selection still refuses it.
            (root / "gcases" / "test_g_subset.py").write_text(_SUBSET)
            subset_selection = canonical_json_bytes(
                unittest_selection(
                    root, start_directory="gcases", pattern="test_g_subset.py"
                )
            )
            subset_report = _run_real(root, "test_g_subset.py", fresh=True)
            subset = {**fresh, "python-check": subset_report}
            subset_selections = {**selections, "python-check": subset_selection}
            with self.assertRaises(ReceiptEvidenceError) as caught:
                signed_chain(
                    self.candidate,
                    self.binding,
                    manifest=manifest,
                    jobs=jobs(subset, subset_selections),
                    selections=independent,
                    source_root=root,
                )
            self.assertEqual(
                caught.exception.code, "receipt_evidence.selection_mismatch"
            )
            # Source-hash substitution: the head's test source differs from the
            # bytes the discovery job hashed.
            (root / "gcases" / "test_g_alpha.py").write_text(_ALPHA + "# changed\n")
            with self.assertRaises(ReceiptEvidenceError) as caught:
                signed_chain(
                    self.candidate,
                    self.binding,
                    manifest=manifest,
                    jobs=originals,
                    selections=independent,
                    source_root=root,
                )
            self.assertEqual(
                caught.exception.code, "receipt_evidence.selection_source_mismatch"
            )
            (root / "gcases" / "test_g_alpha.py").write_text(_ALPHA)
            cases = {
                "receipt_evidence.report_not_fresh": (reports(False), None),
                "receipt_evidence.report_foreign": (
                    {
                        "python-check": fresh["validate"],
                        "validate": fresh["python-check"],
                    },
                    None,
                ),
            }
            incomplete = dict(selections)
            value = json.loads(incomplete["python-check"])
            value["complete"] = False
            incomplete["python-check"] = canonical_json_bytes(value)
            cases["receipt_evidence.selection_incomplete"] = (fresh, incomplete)
            foreign = dict(selections)
            value = json.loads(foreign["python-check"])
            value["authority"] = canonical_identity("foreign-authority").uri
            foreign["python-check"] = canonical_json_bytes(value)
            cases["receipt_evidence.selection_foreign"] = (fresh, foreign)
            for code, (step_reports_by_name, step_selections) in cases.items():
                with self.subTest(code=code):
                    with self.assertRaises(ReceiptEvidenceError) as caught:
                        signed_chain(
                            self.candidate,
                            self.binding,
                            manifest=manifest,
                            jobs=jobs(step_reports_by_name, step_selections),
                            selections=independent_selections(
                                manifest, jobs(fresh, step_selections)
                            ),
                            source_root=root,
                        )
                    self.assertEqual(caught.exception.code, code)

    def test_selection_must_come_from_an_independent_discovery_job(self):
        manifest = self.manifest
        jobs = self.jobs
        independent = independent_selections(manifest, jobs)
        first, second = independent[0], independent[1]
        other_members = discovery_archive({"python-check": b"{}"})

        def same_artifact(**changes):
            """Change every member of the first discovery artifact consistently."""
            return tuple(
                replace(item, **changes)
                if item.artifact_id == first.artifact_id
                else item
                for item in independent
            )

        cases = {
            "receipt_evidence.selection_not_independent": same_artifact(
                discovery_job_id=jobs[0].job_id
            ),
            "receipt_evidence.selection_foreign": same_artifact(head_sha="e" * 40),
            "receipt_evidence.selection_target_mismatch": same_artifact(
                target="foreign-platform"
            ),
            # The listed artifact digest is the archive's, never the member's.
            "receipt_evidence.selection_digest_mismatch": same_artifact(
                artifact_digest=first.member_digest
            ),
        }
        for code, changed in cases.items():
            with self.subTest(code=code):
                with self.assertRaises(ReceiptEvidenceError) as caught:
                    signed_chain(
                        self.candidate, self.binding, jobs=jobs, selections=changed
                    )
                self.assertEqual(caught.exception.code, code)
        # A member digest that is really the archive hash also refuses.
        with self.assertRaises(ReceiptEvidenceError) as caught:
            signed_chain(
                self.candidate,
                self.binding,
                jobs=jobs,
                selections=(
                    replace(first, member_digest=first.artifact_digest),
                    *independent[1:],
                ),
            )
        self.assertEqual(
            caught.exception.code, "receipt_evidence.selection_digest_mismatch"
        )
        # One artifact id reused for different archive contents refuses.
        reused = replace(
            second,
            artifact_id=first.artifact_id,
            archive=other_members,
            artifact_digest="sha256:" + hashlib.sha256(other_members).hexdigest(),
        )
        others = tuple(item for item in independent if item is not second)
        with self.assertRaises(ReceiptEvidenceError) as caught:
            signed_chain(
                self.candidate,
                self.binding,
                jobs=jobs,
                selections=(*others, reused),
            )
        self.assertEqual(
            caught.exception.code, "receipt_evidence.selection_artifact_conflict"
        )
        # A discovery artifact that is an executing job's artifact refuses.
        with self.assertRaises(ReceiptEvidenceError) as caught:
            signed_chain(
                self.candidate,
                self.binding,
                jobs=jobs,
                selections=same_artifact(artifact_id=jobs[0].artifact_id),
            )
        self.assertEqual(
            caught.exception.code, "receipt_evidence.selection_not_independent"
        )
        with self.assertRaises(ReceiptEvidenceError) as caught:
            signed_chain(
                self.candidate, self.binding, jobs=jobs, selections=independent[1:]
            )
        self.assertEqual(
            caught.exception.code, "receipt_evidence.selection_set_mismatch"
        )

    def test_discovery_provenance_is_retained_in_the_signed_graph(self):
        prepared = signed_chain(self.candidate, self.binding)
        independent = independent_selections(self.manifest, self.jobs)
        stored = {content for _, content in prepared.objects}
        for item in independent:
            self.assertIn(item.archive, stored)
        environment = next(
            content
            for _, content in prepared.objects
            if b"receipt-cell-environment" in content and b'"cell":"linux"' in content
        )
        self.assertIn(independent[0].artifact_digest.encode(), environment)
        self.assertIn(independent[0].member_digest.encode(), environment)
        self.assertIn(b'"discovery_job_id"', environment)

    def test_skips_are_retained_but_never_counted_as_passes(self):
        _, requirement = self.first()
        step = requirement.steps[0]
        prepared = signed_chain(
            self.candidate,
            self.binding,
            jobs=self.rebuilt(
                reports=step_reports(
                    requirement,
                    **{
                        step.step: step_report(
                            requirement, step.step, passed=2, skipped=5
                        )
                    },
                )
            ),
        )
        _verify(prepared)
        environments = [
            content
            for _, content in prepared.objects
            if b"receipt-cell-environment" in content and b'"cell":"linux"' in content
        ]
        self.assertEqual(len(environments), 1)
        self.assertIn(b'"skipped":5', environments[0])
        self.assertIn(b'"passed":2', environments[0])
        self.assertIn(b"python-check", environments[0])


_ALPHA = """import unittest


class Alpha(unittest.TestCase):
    def test_one(self):
        self.assertTrue(True)

    def test_two(self):
        self.assertEqual(1 + 1, 2)
"""
_SUBSET = """import unittest


class Alpha(unittest.TestCase):
    def test_one(self):
        self.assertTrue(True)
"""
_BETA = """import unittest


class Beta(unittest.TestCase):
    def test_three(self):
        self.assertIn(3, (1, 2, 3))

    @unittest.skip("retained as a skip, never a pass")
    def test_skipped(self):
        raise AssertionError


@unittest.skip("class-level skip is reported per key")
class BetaSkipped(unittest.TestCase):
    def test_four(self):
        raise AssertionError
"""


def _run_real(root, pattern, *, fresh):
    import io

    from literate_ai.test_checkpointing import discover_and_run_unittests

    with tempfile.TemporaryDirectory() as temporary:
        path = Path(temporary) / "report.json"
        status = discover_and_run_unittests(
            state_path=Path(temporary) / "state.json",
            start_directory=str(root / "gcases"),
            pattern=pattern,
            top_level_directory=root,
            stream=io.StringIO(),
            release_evidence=fresh,
            report_path=path,
        )
        if status != 0:
            raise AssertionError("real fixture tests must pass")
        return path.read_bytes()


def _rewrite(archive, transform):
    import io
    import zipfile

    source = zipfile.ZipFile(io.BytesIO(archive))
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, "w") as target:
        for member in source.infolist():
            result = transform(member.filename, source.read(member))
            if result is not None:
                target.writestr(member, result)
    return stream.getvalue()


def _swap_entry(archive, name, content):
    return _rewrite(archive, lambda entry, data: content if entry == name else data)


def _drop_entry(archive, name):
    return _rewrite(archive, lambda entry, data: None if entry == name else data)


if __name__ == "__main__":
    unittest.main()

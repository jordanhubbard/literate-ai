"""The signed receipt-root matrix producer, verified by the real graph owner."""

from __future__ import annotations

import hashlib
import unittest
from dataclasses import replace

from literate_ai.application.receipt_evidence_matrix import (
    ReceiptEvidenceError,
    receipt_evidence_plan_bytes,
    retain_prepared_receipt_evidence,
    verify_prepared_receipt_evidence,
)
from literate_ai.contracts import canonical_json_bytes
from literate_ai.security.evidence import (
    DerivationRun,
    DsseEnvelope,
    EvidenceMatrix,
    EvidenceStatement,
)
from literate_ai.security.evidence.plan import EvidenceVerificationPlan
from tests.support.standard_tested_pin_fixtures import (
    CELLS,
    FINISHED,
    REQUIRED_JOBS,
    bound_root,
    evidence_jobs,
    evidence_manifest,
    private_signer,
    signed_chain,
    synthetic_root,
    trust_policy,
    unittest_report,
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
            jobs=evidence_jobs(head="c" * 40),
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


class ClosedManifestTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.candidate, cls.binding = bound_root()

    def refuse(self, code, *, manifest=None, jobs=None):
        with self.assertRaises(ReceiptEvidenceError) as caught:
            signed_chain(self.candidate, self.binding, manifest=manifest, jobs=jobs)
        self.assertEqual(caught.exception.code, code)

    def test_job_set_must_be_exactly_the_required_jobs(self):
        jobs = evidence_jobs()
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
            evidence_manifest(required=(("linux", ("a",)), ("macos", ("a",))))

    def test_jobs_from_another_run_attempt_or_head_refuse(self):
        jobs = evidence_jobs()
        for change in (
            {"run_id": "4243"},
            {"run_attempt": "2"},
            {"head_sha": "d" * 40},
        ):
            with self.subTest(change=change):
                self.refuse(
                    "receipt_evidence.job_foreign",
                    jobs=(replace(jobs[0], **change), *jobs[1:]),
                )

    def test_unsuccessful_jobs_are_not_platform_passes(self):
        jobs = evidence_jobs()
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
                    jobs=(replace(jobs[0], conclusion=conclusion), *jobs[1:]),
                )

    def test_reports_need_actual_passing_cases(self):
        jobs = evidence_jobs()
        cases = {
            "receipt_evidence.report_not_passing": (
                unittest_report(0),
                unittest_report(0, skipped=4),
                unittest_report(3, failed=1),
                unittest_report(3, known=1),
            ),
            "receipt_evidence.report_invalid": (
                b'{"passed": true}',
                b"not json",
                unittest_report(3)[:-2],
            ),
        }
        for code, reports in cases.items():
            for report in reports:
                with self.subTest(code=code, report=report[:24]):
                    self.refuse(
                        code,
                        jobs=(
                            replace(jobs[0], reports=(("python-test-report", report),)),
                            *jobs[1:],
                        ),
                    )
        self.refuse(
            "receipt_evidence.report_missing",
            jobs=(replace(jobs[0], reports=()), *jobs[1:]),
        )

    def test_skips_are_retained_but_never_counted_as_passes(self):
        jobs = evidence_jobs()
        report = unittest_report(2, skipped=5)
        prepared = signed_chain(
            self.candidate,
            self.binding,
            jobs=(
                replace(
                    jobs[0],
                    reports=(
                        ("python-test-report", report),
                        ("python-test-report-1", unittest_report(1)),
                    ),
                ),
                *jobs[1:],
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
        self.assertIn(b"python-test-report-1", environments[0])
        self.assertEqual(len(REQUIRED_JOBS), 3)


if __name__ == "__main__":
    unittest.main()

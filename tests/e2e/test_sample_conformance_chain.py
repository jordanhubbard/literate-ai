"""Conformance chain anchored to independently authenticated Standard roots.

Each Standard root has its own receipt, signed and then issued by the original
verification owner on a root project; the conformance consumer selects those roots
through its expectation. The conformance report envelope has the driver's field
shape (not a real driver run; the real capture failed in this environment and is
recorded in track-g). Signing uses a private test key.
"""

from __future__ import annotations

import copy
import dataclasses
import json
import tempfile
import unittest
from pathlib import Path

from literate_ai.adapters.project_validation import validated_project_authority_identity
from literate_ai.application.current_evidence import prepare_current_evidence
from literate_ai.application.evidence_resolution import ConfiguredEvidenceResolver
from literate_ai.application.sample_conformance_binding import (
    authoritative_report_identity,
    require_signed_sample_conformance,
    sample_conformance_binding,
    sample_test_subject_identity,
    sample_test_suite_identity,
)
from literate_ai.application.standard_tested_pin_binding import (
    StandardTestedPinBindingError,
    standard_root_binding_from_members,
)
from literate_ai.application.tested_pin_binding_handoff import SampleConformanceHandoff
from literate_ai.contracts import (
    ContentIdentity,
    ProjectTestEvidence,
    ProjectTestReceipt,
    ProjectTestReceiptFinalizedCandidate,
    ProjectTestReceiptPolicy,
    ProjectTestReceiptProvisional,
    ProjectTestSummary,
    VersionedContentRef,
    canonical_json_bytes,
    rebuild_project_authority_identity,
)
from literate_ai.projects import ProjectConfigurationStore, load_project
from tests.support.fixtures_test_project_cli import refresh_authority_review
from tests.support.fixtures_test_project_test_receipt_cli import invoke
from tests.support.sample_conformance_fixtures import (
    COMMAND,
    LIFECYCLE_POLICY,
    LOCKS,
    PLAN,
    REQUEST,
    RUNNER,
    StandardRootExpectation,
    _id,
    _root_plan,
    expectation,
    report,
)
from tests.support.standard_tested_pin_fixtures import (
    STORE_ID,
    private_signer,
    signed_chain,
    trust_policy,
    verification_state,
)

CONFORMANCE_POLICY = ProjectTestReceiptPolicy(
    "sample-host-e2e", "1.4.0", RUNNER, ("lifecycle-plan", "test-runner"), 1
)
ROOT_RUNNER = _id("standard-runner")
ROOT_POLICY = ProjectTestReceiptPolicy(
    "standard-root", "1.4.0", ROOT_RUNNER, ("test-runner",), 1
)


class _Staging:
    def __init__(self, objects):
        self.objects = {reference.identity: content for reference, content in objects}

    def get_bytes(self, reference):
        return self.objects[reference.identity]


def _project(root: Path, policy) -> ContentIdentity:
    status, result = invoke("init", str(root), "--flavor", "python")
    if status:
        raise AssertionError(result)
    path = ProjectConfigurationStore.manifest_path(root)
    manifest = json.loads(path.read_text())
    manifest["project_id"] = "literate-ai"
    manifest["test_receipt_policy"] = policy.to_dict()
    path.write_text(json.dumps(manifest, indent=2) + "\n")
    refresh_authority_review(root)
    return validated_project_authority_identity(
        root, synchronize_source_intelligence=False
    )


def _issue(root, authority, candidate, binding, **extra):
    chain = signed_chain(candidate, binding, project_authority=authority, **extra)
    return prepare_current_evidence(
        load_project(root),
        plan=chain.plan,
        policy=trust_policy(private_signer()),
        resolver=ConfiguredEvidenceResolver({STORE_ID: _Staging(chain.objects)}),
        retention=chain.retention,
        current_state=lambda: verification_state(),
        project_authority=lambda: authority,
    )


def _finalize(receipt, locks, request, command):
    return ProjectTestReceiptFinalizedCandidate.finalize(
        ProjectTestReceiptProvisional(
            request, command, _id("cache-control"), locks, receipt.identity, receipt
        ),
        source_cache_decision_identity=_id("decision"),
        source_cache_lifecycle_identity=_id("lifecycle"),
    )


class SampleConformanceChainTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temporary = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.temporary.cleanup)
        base = Path(cls.temporary.name).resolve()
        cls.root_project = base / "roots"
        cls.root_authority = _project(cls.root_project, ROOT_POLICY)
        cls.project = base / "conformance"
        cls.authority = _project(cls.project, CONFORMANCE_POLICY)
        cls.locks = tuple(
            sorted(
                (lock for value in LOCKS.values() for lock, _ in value),
                key=lambda item: item.uri,
            )
        )
        cls.revision = rebuild_project_authority_identity(cls.authority, cls.locks)
        cls.genuine = cls.issue_roots(report())

    @classmethod
    def context(cls, sample, lock, authenticated=None):
        return StandardRootExpectation(
            plan_identity=_root_plan(sample, lock),
            project_revision_identity=rebuild_project_authority_identity(
                cls.root_authority, (lock,)
            ),
            lifecycle_request_identity=_id(sample, "root-request"),
            lifecycle_command_identity=_id(sample, "root-command"),
            runner_identity=ROOT_RUNNER,
            lifecycle_policy_identity=LIFECYCLE_POLICY,
            receipt_policy_identity=ROOT_POLICY.identity,
            authenticated=authenticated,
        )

    @classmethod
    def issue_roots(cls, value):
        """Sign and issue every Standard root's own receipt from ``value``."""

        issued = {}
        for sample in value["samples"]:
            for execution in sample["executions"]:
                roots = (
                    [execution]
                    if execution.get("schema", "").startswith(
                        "literate-ai/standard-sample"
                    )
                    else [
                        execution[field]
                        for field in ("frontend_root", "collector_root")
                        if field in execution
                    ]
                )
                for standard in roots:
                    lock = ContentIdentity.parse_uri(
                        standard["component_lock_identity"]
                    )
                    context = cls.context(sample["sample_id"], lock)
                    revisions = dict(LOCKS[sample["sample_id"]])[lock]
                    aggregate = ContentIdentity.parse_uri(
                        standard["aggregate_receipt_identity"]
                    )
                    binding = standard_root_binding_from_members(
                        revisions=revisions,
                        aggregate_receipt_identity=aggregate,
                        plan_identity=context.plan_identity,
                        artifact_identities=(
                            ContentIdentity.parse_uri(item)
                            for node in standard["nodes"]
                            for item in node["artifact_export_identities"]
                        ),
                        resolved_sbom_identities=(
                            ContentIdentity.parse_uri(node["resolved_sbom_identity"])
                            for node in standard["nodes"]
                        ),
                        project_id="literate-ai",
                        project_revision_identity=context.project_revision_identity,
                        component_lock_identity=lock,
                        lifecycle_policy_identity=context.lifecycle_policy_identity,
                        receipt_policy_identity=context.receipt_policy_identity,
                        lifecycle_request_identity=context.lifecycle_request_identity,
                        lifecycle_command_identity=context.lifecycle_command_identity,
                        runner_identity=context.runner_identity,
                    )
                    evidence = {
                        "test-runner": ROOT_RUNNER,
                        "lifecycle-plan": context.plan_identity,
                        "lifecycle-request": context.lifecycle_request_identity,
                        "lifecycle-command": context.lifecycle_command_identity,
                        "source-cache-decision": _id("decision"),
                        "source-cache-lifecycle": _id("lifecycle"),
                        "tested-pin-binding": binding.identity,
                    }
                    receipt = ProjectTestReceipt(
                        project_id="literate-ai",
                        project_revision_identity=context.project_revision_identity,
                        subject_identity=aggregate,
                        suite=VersionedContentRef(
                            "test-suite", "standard-root", "1.4.0", _id("root-suite")
                        ),
                        outcome="passed",
                        summary=ProjectTestSummary(3, 3, 0, 0),
                        result_identity=_id("root-result", lock.uri, aggregate.uri),
                        evidence=tuple(
                            ProjectTestEvidence(k, v)
                            for k, v in sorted(evidence.items())
                        ),
                    )
                    candidate = _finalize(
                        receipt,
                        (lock,),
                        context.lifecycle_request_identity,
                        context.lifecycle_command_identity,
                    )
                    key = (sample["sample_id"], standard["variant_id"], lock.uri)
                    issued[key] = _issue(
                        cls.root_project, cls.root_authority, candidate, binding
                    )
        return issued

    def expected(self, roots=None):
        return expectation(
            authenticated=roots or self.genuine,
            root_context=self.context,
            project_revision_identity=self.revision,
            receipt_policy=CONFORMANCE_POLICY,
        )

    def conformance(self, value, expected, edit=None):
        """The driver-owner step: receipt naming its binding, then handoff v2."""

        evidence = {
            "lifecycle-plan": PLAN,
            "lifecycle-request": REQUEST,
            "lifecycle-command": COMMAND,
            "test-runner": RUNNER,
            "source-cache-decision": _id("decision"),
            "source-cache-lifecycle": _id("lifecycle"),
        }
        receipt = ProjectTestReceipt(
            project_id="literate-ai",
            project_revision_identity=self.revision,
            subject_identity=sample_test_subject_identity(value, self.revision),
            suite=VersionedContentRef(
                "test-suite",
                CONFORMANCE_POLICY.suite_id,
                CONFORMANCE_POLICY.suite_version,
                sample_test_suite_identity(value),
            ),
            outcome="passed",
            summary=ProjectTestSummary(12, 12, 0, 0),
            result_identity=authoritative_report_identity(value),
            evidence=tuple(
                ProjectTestEvidence(k, v) for k, v in sorted(evidence.items())
            ),
        )
        if edit is not None:
            receipt = edit(receipt)
        binding, roots = sample_conformance_binding(receipt, value, expected)
        evidence["tested-pin-binding"] = binding.identity
        receipt = dataclasses.replace(
            receipt,
            evidence=tuple(
                ProjectTestEvidence(k, v) for k, v in sorted(evidence.items())
            ),
        )
        candidate = _finalize(receipt, self.locks, REQUEST, COMMAND)
        authoritative = {k: v for k, v in value.items() if k != "operational_metrics"}
        handoff = SampleConformanceHandoff(
            candidate,
            binding,
            canonical_json_bytes(authoritative),
            tuple(sorted(roots.items())),
        )
        prepared = _issue(
            self.project,
            self.authority,
            candidate,
            binding,
            conformance_handoff=handoff.to_bytes(),
        )
        return prepared, binding, handoff

    def test_genuine_chain_admits_every_member_kind(self):
        prepared, binding, handoff = self.conformance(report(), self.expected())
        read_back = SampleConformanceHandoff.from_bytes(
            handoff.to_bytes(), handoff.candidate
        )
        self.assertEqual(read_back, handoff)
        self.assertEqual(
            require_signed_sample_conformance(prepared, self.expected()), binding
        )
        self.assertEqual(len(binding.participants), 9)

    def _forged(self, mutate):
        """A fully self-consistent forged chain over forged root receipts."""

        forged = report()
        mutate(forged)
        forged_roots = self.issue_roots(forged)
        prepared, _, _ = self.conformance(forged, self.expected(forged_roots))
        return prepared

    def test_foreign_export_with_recomputed_handoff_and_root_refuses(self):
        def mutate(value):
            value["samples"][0]["executions"][0]["nodes"][0][
                "artifact_export_identities"
            ] = [_id("foreign-export").uri]

        prepared = self._forged(mutate)
        with self.assertRaises(StandardTestedPinBindingError) as caught:
            require_signed_sample_conformance(prepared, self.expected())
        self.assertEqual(caught.exception.code, "conformance.root_mismatch")

    def test_foreign_aggregate_with_recomputed_handoff_and_root_refuses(self):
        def mutate(value):
            value["samples"][1]["executions"][0]["aggregate_receipt_identity"] = _id(
                "foreign-aggregate"
            ).uri

        prepared = self._forged(mutate)
        with self.assertRaises(StandardTestedPinBindingError) as caught:
            require_signed_sample_conformance(prepared, self.expected())
        self.assertEqual(caught.exception.code, "conformance.root_mismatch")

    def test_missing_or_foreign_root_plan_refuses(self):
        prepared, _, _ = self.conformance(report(), self.expected())
        key = next(iter(self.genuine))
        missing = dict(self.genuine)
        missing[key] = None
        with self.assertRaises(StandardTestedPinBindingError) as caught:
            require_signed_sample_conformance(prepared, self.expected(roots=missing))
        self.assertEqual(caught.exception.code, "conformance.root_unauthenticated")
        swapped = dict(self.genuine)
        keys = list(swapped)
        swapped[keys[0]], swapped[keys[1]] = swapped[keys[1]], swapped[keys[0]]
        with self.assertRaises(StandardTestedPinBindingError) as caught:
            require_signed_sample_conformance(prepared, self.expected(roots=swapped))
        self.assertEqual(caught.exception.code, "conformance.root_mismatch")

    def test_foreign_suite_or_count_refuses(self):
        cases = {
            "conformance.suite_mismatch": lambda receipt: dataclasses.replace(
                receipt,
                suite=dataclasses.replace(
                    receipt.suite, content_identity=_id("foreign-suite")
                ),
            ),
            "conformance.count_mismatch": lambda receipt: dataclasses.replace(
                receipt, summary=ProjectTestSummary(1, 1, 0, 0)
            ),
        }
        for code, edit in cases.items():
            with self.subTest(code=code):
                prepared, _, _ = self.conformance(report(), self.expected(), edit=edit)
                with self.assertRaises(StandardTestedPinBindingError) as caught:
                    require_signed_sample_conformance(prepared, self.expected())
                self.assertEqual(caught.exception.code, code)

    def test_failed_and_duplicated_members_refuse_at_production(self):
        for name, mutate, code in (
            (
                "standard-failed",
                lambda v: v["samples"][0]["executions"][0].update(passed=False),
                "conformance.execution_failed",
            ),
            (
                "native-failed",
                lambda v: v["samples"][2]["executions"][0].update(passed=False),
                "conformance.execution_failed",
            ),
            (
                "native-duplicated",
                lambda v: v["samples"].append(copy.deepcopy(v["samples"][2])),
                "conformance.report_invalid",
            ),
        ):
            with self.subTest(case=name):
                value = report()
                mutate(value)
                with self.assertRaises(StandardTestedPinBindingError) as caught:
                    self.conformance(value, self.expected())
                self.assertEqual(caught.exception.code, code)


if __name__ == "__main__":
    unittest.main()

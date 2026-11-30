"""Conformance chain: owner binding -> handoff v2 -> signed graph -> consumer.

The producer step is the framework owner the driver calls under its opt-in
(``sample_runner.project_test_receipt(..., tested_pin_binding_expectation=...)``);
the report envelope has the driver's exact field shape. Signing uses a private
test key; the issued evidence comes from the original verification owner.
"""

from __future__ import annotations

import dataclasses
import json
import tempfile
import unittest
from pathlib import Path

from literate_ai.adapters.project_validation import validated_project_authority_identity
from literate_ai.application.current_evidence import prepare_current_evidence
from literate_ai.application.evidence_resolution import ConfiguredEvidenceResolver
from literate_ai.application.sample_conformance_binding import (
    ConformanceExpectation,
    require_signed_sample_conformance,
    sample_conformance_binding,
    sample_test_subject_identity,
)
from literate_ai.application.standard_tested_pin_binding import (
    StandardTestedPinBindingError,
)
from literate_ai.application.tested_pin_binding_handoff import SampleConformanceHandoff
from literate_ai.contracts import (
    ProjectTestEvidence,
    ProjectTestReceiptFinalizedCandidate,
    ProjectTestReceiptPolicy,
    ProjectTestReceiptProvisional,
    rebuild_project_authority_identity,
)
from literate_ai.projects import ProjectConfigurationStore, load_project
from tests.critical.test_sample_conformance_binding import (
    LOCKS,
    RUNNER,
    _id,
    expectation,
    receipt_for,
    report,
)
from tests.support.fixtures_test_project_cli import refresh_authority_review
from tests.support.fixtures_test_project_test_receipt_cli import invoke
from tests.support.standard_tested_pin_fixtures import (
    STORE_ID,
    private_signer,
    signed_chain,
    trust_policy,
    verification_state,
)

POLICY = ProjectTestReceiptPolicy(
    "sample-host-e2e", "1.4.0", RUNNER, ("lifecycle-plan", "test-runner"), 1
)


class _Staging:
    def __init__(self, objects):
        self.objects = {reference.identity: content for reference, content in objects}

    def get_bytes(self, reference):
        return self.objects[reference.identity]


class SampleConformanceChainTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temporary = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.temporary.cleanup)
        cls.root = Path(cls.temporary.name).resolve() / "project"
        status, result = invoke("init", str(cls.root), "--flavor", "python")
        if status:
            raise AssertionError(result)
        path = ProjectConfigurationStore.manifest_path(cls.root)
        manifest = json.loads(path.read_text())
        manifest["project_id"] = "literate-ai"
        manifest["test_receipt_policy"] = POLICY.to_dict()
        path.write_text(json.dumps(manifest, indent=2) + "\n")
        refresh_authority_review(cls.root)
        cls.authority = validated_project_authority_identity(
            cls.root, synchronize_source_intelligence=False
        )
        cls.locks = tuple(
            sorted(
                (lock for value in LOCKS.values() for lock, _ in value),
                key=lambda item: item.uri,
            )
        )
        cls.revision = rebuild_project_authority_identity(cls.authority, cls.locks)
        cls.expected = expectation(
            project_revision_identity=cls.revision, receipt_policy=POLICY
        )

    def candidate(self, value, expected):
        receipt, binding, roots = receipt_for(value, expected=expected)
        receipt = dataclasses.replace(
            receipt,
            project_revision_identity=self.revision,
            subject_identity=sample_test_subject_identity(value, self.revision),
            suite=dataclasses.replace(receipt.suite, content_identity=_id("suite")),
        )
        # Recompute against the final receipt context, as the driver owner does.
        binding, roots = sample_conformance_binding(receipt, value, expected)
        evidence = {item.kind: item.identity for item in receipt.evidence}
        evidence["source-cache-decision"] = _id("decision")
        evidence["source-cache-lifecycle"] = _id("lifecycle")
        evidence["tested-pin-binding"] = binding.identity
        receipt = dataclasses.replace(
            receipt,
            evidence=tuple(
                ProjectTestEvidence(k, v) for k, v in sorted(evidence.items())
            ),
        )
        candidate = ProjectTestReceiptFinalizedCandidate.finalize(
            ProjectTestReceiptProvisional(
                evidence["lifecycle-request"],
                evidence["lifecycle-command"],
                _id("cache-control"),
                self.locks,
                receipt.identity,
                receipt,
            ),
            source_cache_decision_identity=_id("decision"),
            source_cache_lifecycle_identity=_id("lifecycle"),
        )
        report_bytes = json.dumps(
            {k: v for k, v in value.items() if k != "operational_metrics"},
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
        ).encode()
        handoff = SampleConformanceHandoff(
            candidate, binding, report_bytes, tuple(sorted(roots.items()))
        )
        return candidate, binding, handoff

    def issued(self, candidate, binding, handoff):
        chain = signed_chain(
            candidate,
            binding,
            project_authority=self.authority,
            conformance_handoff=handoff.to_bytes(),
        )
        policy = trust_policy(private_signer())
        return prepare_current_evidence(
            load_project(self.root),
            plan=chain.plan,
            policy=policy,
            resolver=ConfiguredEvidenceResolver({STORE_ID: _Staging(chain.objects)}),
            retention=chain.retention,
            current_state=lambda: verification_state(),
            project_authority=lambda: self.authority,
        )

    def test_signed_conformance_chain_admits_and_refuses_foreign_roots(self):
        value = report()
        candidate, binding, handoff = self.candidate(value, self.expected)
        read_back = SampleConformanceHandoff.from_bytes(handoff.to_bytes(), candidate)
        self.assertEqual(read_back, handoff)
        prepared = self.issued(candidate, binding, handoff)
        self.assertEqual(
            require_signed_sample_conformance(prepared, self.expected), binding
        )
        key = next(iter(self.expected.roots))
        foreign_root = dataclasses.replace(
            self.expected.roots[key], plan_identity=_id("foreign-root-plan")
        )
        foreign = ConformanceExpectation(
            **{
                **{
                    field.name: getattr(self.expected, field.name)
                    for field in dataclasses.fields(self.expected)
                },
                "roots": {**self.expected.roots, key: foreign_root},
            }
        )
        with self.assertRaises(StandardTestedPinBindingError) as caught:
            require_signed_sample_conformance(prepared, foreign)
        self.assertEqual(caught.exception.code, "conformance.plan_mismatch")


if __name__ == "__main__":
    unittest.main()

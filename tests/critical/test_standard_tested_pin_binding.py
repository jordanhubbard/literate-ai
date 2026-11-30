"""Standard receipt producers emit the tested-pin binding before receipt bytes exist."""

from __future__ import annotations

import unittest
from dataclasses import replace

from literate_ai.application.standard_test_receipts import (
    StandardTestReceiptProjectionError,
    combine_standard_project_test_receipts,
    project_standard_project_test_receipt,
    standard_project_test_receipt_binding,
)
from literate_ai.application.standard_tested_pin_binding import (
    STANDARD_TESTED_PIN_BINDING_CONSUMER,
    standard_lifecycle_artifact_identities,
    standard_lifecycle_resolved_sbom_identities,
    standard_participant_pin_identity,
)
from literate_ai.contracts import (
    ContractValidationError,
    TestedPinBindingParticipant,
    canonical_identity,
    canonical_json_bytes,
    require_tested_pin_binding,
)
from literate_ai.contracts.standard_lifecycle_policy import (
    STANDARD_FULL_REBUILD_EVIDENCE_KINDS,
)
from tests.support.standard_tested_pin_fixtures import (
    POLICY,
    PROJECT_ID,
    RECEIPT_POLICY,
    VALIDATED,
    accepted,
    receipt_arguments,
    synthetic_root,
)

AGGREGATE = "standard-aggregate-receipt"


def _kinds(receipt):
    return {item.kind for item in receipt.evidence}


class RootProducerTests(unittest.TestCase):
    def setUp(self):
        self.fixture = accepted()
        self.lifecycle = self.fixture.lifecycle

    def produce(self, **overrides):
        return project_standard_project_test_receipt(
            self.lifecycle, **receipt_arguments(self.fixture, **overrides)
        )

    def binding(self):
        return standard_project_test_receipt_binding(
            self.lifecycle,
            **receipt_arguments(self.fixture),
            tested_pin_binding_lock=self.fixture.lock.identity,
        )

    def test_default_receipt_is_unchanged_and_names_no_binding(self):
        receipt = self.produce()
        self.assertEqual(_kinds(receipt), set(STANDARD_FULL_REBUILD_EVIDENCE_KINDS))
        self.assertEqual(self.produce(tested_pin_binding_lock=None), receipt)

    def test_binding_is_named_inside_the_receipt_bytes(self):
        plain = self.produce()
        bound = self.produce(tested_pin_binding_lock=self.fixture.lock.identity)
        binding = self.binding()
        evidence = {item.kind: item.identity for item in bound.evidence}
        self.assertEqual(evidence["tested-pin-binding"], binding.identity)
        self.assertIn(
            binding.identity.uri.encode(), canonical_json_bytes(bound.to_dict())
        )
        # Only the binding entry differs from the legacy receipt.
        self.assertEqual(
            replace(
                bound,
                evidence=tuple(
                    item for item in bound.evidence if item.kind != "tested-pin-binding"
                ),
            ),
            plain,
        )
        require_tested_pin_binding(
            bound,
            binding,
            subject_correspondence=AGGREGATE,
            aggregate_receipt_identity=self.lifecycle.aggregate_receipt.identity,
        )

    def test_binding_covers_exact_membership_plan_artifacts_and_sboms(self):
        binding = self.binding()
        lock = self.fixture.lock.identity
        self.assertEqual(
            binding.consumer_contract_identity, STANDARD_TESTED_PIN_BINDING_CONSUMER
        )
        self.assertEqual(binding.plan_identity, self.lifecycle.execution_plan_identity)
        self.assertEqual(
            binding.tested_subject_identity, self.lifecycle.aggregate_receipt.identity
        )
        self.assertEqual(
            {(p.pin_identity, p.lock_identity) for p in binding.participants},
            {
                (standard_participant_pin_identity(node.component_revision, lock), lock)
                for node in self.lifecycle.node_results
            },
        )
        self.assertEqual(
            binding.artifact_identities,
            standard_lifecycle_artifact_identities(self.lifecycle),
        )
        self.assertTrue(
            {
                item.source_identity
                for item in self.fixture.package_plan.inputs
                if item.kind.value == "artifact"
            }
            <= set(binding.artifact_identities)
        )
        self.assertEqual(
            binding.resolved_sbom_identities,
            standard_lifecycle_resolved_sbom_identities(self.lifecycle),
        )
        self.assertEqual(binding.native_step_coverage, "unknown")
        self.assertEqual(self.binding(), binding)

    def test_another_lock_or_lifecycle_aggregate_is_a_different_binding(self):
        bound = self.produce(tested_pin_binding_lock=self.fixture.lock.identity)
        other = standard_project_test_receipt_binding(
            self.lifecycle,
            **receipt_arguments(self.fixture),
            tested_pin_binding_lock=canonical_identity("another-lock"),
        )
        with self.assertRaises(ContractValidationError):
            require_tested_pin_binding(
                bound,
                other,
                subject_correspondence=AGGREGATE,
                aggregate_receipt_identity=self.lifecycle.aggregate_receipt.identity,
            )
        with self.assertRaises(ContractValidationError):
            require_tested_pin_binding(
                bound,
                self.binding(),
                subject_correspondence=AGGREGATE,
                aggregate_receipt_identity=canonical_identity("another-aggregate"),
            )


def _combine(members, bindings=None, *, locks=None):
    members = tuple(members)
    locks = locks or tuple(
        sorted(
            (item.component_lock_identities[0] for item in members),
            key=lambda i: i.uri,
        )
    )
    return combine_standard_project_test_receipts(
        members,
        project_id=PROJECT_ID,
        validated_project_identity=VALIDATED,
        component_lock_identities=locks,
        lifecycle_policy=POLICY,
        receipt_policy=RECEIPT_POLICY,
        **({} if bindings is None else {"root_bindings": tuple(bindings)}),
    )


class CombineTests(unittest.TestCase):
    def roots(self, *labels, **kwargs):
        return [synthetic_root(label, **kwargs) for label in labels]

    def test_unbound_roots_combine_exactly_as_before(self):
        roots = self.roots("alpha", "beta", bound=False)
        combined = _combine(item[0] for item in roots)
        self.assertEqual(
            _kinds(combined.receipt), set(STANDARD_FULL_REBUILD_EVIDENCE_KINDS)
        )

    def test_bound_roots_name_a_combined_binding_over_the_exact_union(self):
        roots = self.roots("alpha", "beta")
        combined = _combine((item[0] for item in roots), (item[1] for item in roots))
        receipt = combined.receipt
        evidence = {item.kind: item.identity for item in receipt.evidence}
        self.assertIn("tested-pin-binding", evidence)
        from literate_ai.application.standard_tested_pin_binding import (
            combined_standard_tested_pin_binding,
        )

        recomputed = combined_standard_tested_pin_binding(
            tuple(item[1] for item in roots),
            tested_subject_identity=receipt.subject_identity,
            project_id=PROJECT_ID,
            project_revision_identity=receipt.project_revision_identity,
            plan_identity=evidence["lifecycle-plan"],
            lifecycle_request_identity=evidence["lifecycle-request"],
            lifecycle_command_identity=evidence["lifecycle-command"],
            runner_identity=RECEIPT_POLICY.runner_identity,
            lifecycle_policy_identity=POLICY.identity,
            receipt_policy_identity=RECEIPT_POLICY.identity,
        )
        self.assertEqual(evidence["tested-pin-binding"], recomputed.identity)
        self.assertEqual(
            set(recomputed.participants),
            {p for item in roots for p in item[1].participants},
        )
        require_tested_pin_binding(
            receipt,
            recomputed,
            subject_correspondence=AGGREGATE,
            aggregate_receipt_identity=receipt.subject_identity,
        )

    def test_single_bound_root_is_returned_unchanged(self):
        ((candidate, binding, _),) = self.roots("alpha")
        self.assertEqual(_combine((candidate,), (binding,)), candidate)

    def test_mixed_or_undocumented_bindings_refuse(self):
        alpha, beta = self.roots("alpha", "beta")
        ((plain, _, _),) = self.roots("beta", bound=False)
        cases = (
            ((alpha[0], plain), (alpha[1], beta[1])),
            ((alpha[0], plain), None),
            ((alpha[0], beta[0]), None),
            ((alpha[0], beta[0]), (alpha[1],)),
        )
        for members, bindings in cases:
            with self.subTest(bindings=bindings is not None):
                with self.assertRaises(StandardTestReceiptProjectionError) as caught:
                    _combine(members, bindings)
                self.assertEqual(
                    caught.exception.code, "standard_receipt.binding_incomplete"
                )
        unbound = self.roots("alpha", "beta", bound=False)
        with self.assertRaises(StandardTestReceiptProjectionError):
            _combine((item[0] for item in unbound), (alpha[1], beta[1]))

    def test_substituted_root_binding_refuses(self):
        alpha, beta = self.roots("alpha", "beta")
        with self.assertRaises(StandardTestReceiptProjectionError) as caught:
            _combine((alpha[0], beta[0]), (beta[1], alpha[1]))
        self.assertEqual(caught.exception.code, "standard_receipt.binding_mismatch")

    def test_root_binding_naming_another_policy_refuses(self):
        for field in ("lifecycle_policy_identity", "receipt_policy_identity"):
            with self.subTest(field=field):
                alpha = synthetic_root(
                    "alpha",
                    binding_override=lambda binding, field=field: replace(
                        binding, **{field: canonical_identity("foreign-policy")}
                    ),
                )
                beta = synthetic_root("beta")
                with self.assertRaises(StandardTestReceiptProjectionError) as caught:
                    _combine((alpha[0], beta[0]), (alpha[1], beta[1]))
                self.assertEqual(
                    caught.exception.code, "standard_receipt.binding_mismatch"
                )

    def test_duplicate_or_missing_root_refuses(self):
        alpha, beta = self.roots("alpha", "beta")
        with self.assertRaises(StandardTestReceiptProjectionError):
            _combine(
                (alpha[0], alpha[0]),
                (alpha[1], alpha[1]),
                locks=tuple(sorted((alpha[2], beta[2]), key=lambda i: i.uri)),
            )
        with self.assertRaises(StandardTestReceiptProjectionError):
            _combine(
                (alpha[0],),
                (alpha[1],),
                locks=tuple(sorted((alpha[2], beta[2]), key=lambda i: i.uri)),
            )

    def test_participant_outside_its_root_lock_refuses(self):
        def foreign(binding):
            stranger = canonical_identity("stranger-lock")
            return replace(
                binding,
                participants=(
                    TestedPinBindingParticipant(
                        binding.participants[0].pin_identity, stranger
                    ),
                ),
            )

        alpha = synthetic_root("alpha", binding_override=foreign)
        beta = synthetic_root("beta")
        with self.assertRaises(StandardTestReceiptProjectionError) as caught:
            _combine((alpha[0], beta[0]), (alpha[1], beta[1]))
        self.assertEqual(caught.exception.code, "standard_receipt.binding_mismatch")


if __name__ == "__main__":
    unittest.main()

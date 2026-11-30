"""Multi-root admission recomputes the aggregate from the complete signed root set."""

from __future__ import annotations

import hashlib
import unittest

from literate_ai.application.current_evidence import PreparedCurrentEvidence
from literate_ai.application.receipt_evidence_matrix import (
    receipt_evidence_plan_bytes,
    verify_prepared_receipt_evidence,
)
from literate_ai.application.standard_test_receipts import (
    combine_standard_project_test_receipts,
)
from literate_ai.application.standard_tested_pin_admission import (
    require_standard_tested_pin_membership,
)
from literate_ai.application.standard_tested_pin_binding import (
    StandardTestedPinBindingError,
    standard_lifecycle_resolved_sbom_identities,
)
from literate_ai.contracts.blobs import BlobRef
from literate_ai.security.evidence.current import PLAN_MEDIA_TYPE, CurrentEvidenceMap
from tests.support.standard_tested_pin_fixtures import (
    POLICY,
    PROJECT_ID,
    RECEIPT_POLICY,
    VALIDATED,
    accepted,
    bound_root,
    private_signer,
    signed_chain,
    synthetic_root,
    trust_policy,
    verification_state,
)


def _combine(roots):
    locks = tuple(
        sorted(
            (item[0].component_lock_identities[0] for item in roots),
            key=lambda i: i.uri,
        )
    )
    return combine_standard_project_test_receipts(
        tuple(item[0] for item in roots),
        project_id=PROJECT_ID,
        validated_project_identity=VALIDATED,
        component_lock_identities=locks,
        lifecycle_policy=POLICY,
        receipt_policy=RECEIPT_POLICY,
        root_bindings=tuple(item[1] for item in roots),
    )


def _verified(chain):
    checked = verify_prepared_receipt_evidence(
        chain,
        policy=trust_policy(private_signer()),
        current_state=lambda: verification_state(),
    )
    plan_bytes = receipt_evidence_plan_bytes(chain)
    root = next(r for r in chain.plan.requirements if r.envelope == chain.plan.root)
    current = CurrentEvidenceMap(
        chain.plan.project_authority,
        trust_policy(private_signer()).identity,
        root.expectation.subject,
        BlobRef(
            hashlib.sha256(plan_bytes).hexdigest(),
            len(plan_bytes),
            media_type=PLAN_MEDIA_TYPE,
        ),
        chain.plan.root,
        tuple(
            sorted(
                (item.reference for item in chain.retention), key=lambda r: r.identity
            )
        ),
    )
    return PreparedCurrentEvidence(current, chain.objects, checked)


class MultiRootAdmissionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.fixture = accepted()
        candidate, binding = bound_root(cls.fixture)
        cls.real = (candidate, binding)
        cls.other = synthetic_root("beta")[:2]
        cls.stranger = synthetic_root("gamma")[:2]
        cls.combined = _combine((cls.real, cls.other))

    def chain(self, roots):
        from literate_ai.application.standard_tested_pin_binding import (
            combined_standard_tested_pin_binding,
        )

        receipt = self.combined.receipt
        evidence = {item.kind: item.identity for item in receipt.evidence}
        binding = combined_standard_tested_pin_binding(
            tuple(item[1] for item in (self.real, self.other)),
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
        self.assertEqual(binding.identity, evidence["tested-pin-binding"])
        return signed_chain(
            self.combined,
            binding,
            root_candidates=tuple(item[0] for item in roots),
            root_bindings=tuple(item[1] for item in roots),
        )

    def admit(self, prepared):
        return require_standard_tested_pin_membership(
            prepared,
            project_id=PROJECT_ID,
            lifecycle=self.fixture.lifecycle,
            component_lock_identity=self.fixture.lock.identity,
            artifact_identities=(self.fixture.package_plan.root_artifact_identity,),
            resolved_sbom_identities=standard_lifecycle_resolved_sbom_identities(
                self.fixture.lifecycle
            )[:1],
        )

    def test_complete_root_set_admits_the_real_root(self):
        prepared = _verified(self.chain((self.real, self.other)))
        self.assertEqual(self.admit(prepared), self.real[1])

    def test_missing_extra_or_foreign_roots_refuse(self):
        for roots in (
            (self.real,),
            (self.other,),
            (self.real, self.other, self.stranger),
            (self.real, self.stranger),
        ):
            with self.subTest(count=len(roots)):
                prepared = _verified(self.chain(roots))
                with self.assertRaises(StandardTestedPinBindingError) as caught:
                    self.admit(prepared)
                self.assertIn(
                    caught.exception.code,
                    {
                        "standard_admission.roots_mismatch",
                        "standard_admission.binding_mismatch",
                    },
                )


if __name__ == "__main__":
    unittest.main()

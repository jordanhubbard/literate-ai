"""Fail-closed stub deployment failure and recovery contract tests (SDLC-001)."""

from __future__ import annotations

import unittest

from literate_ai.adapters.deployment_recovery import (
    StubApplyObservation,
    StubDeploymentRecoveryAdapter,
    StubHealthObservation,
    StubRollbackObservation,
)
from literate_ai.contracts.deployment_recovery import (
    DEPLOYMENT_RECOVERY_RECEIPT_SCHEMA,
    DEPLOYMENT_RECOVERY_REQUEST_SCHEMA,
    DeploymentRecoveryContractError,
    DeploymentRecoveryOutcome,
    DeploymentRecoveryReceipt,
    DeploymentRecoveryRequest,
    assert_not_production_deployment_attestation,
)
from tests.smoke.test_schema_catalog import SchemaCatalog

TARGET_DIGEST = "sha256:" + ("a" * 64)
ROLLBACK_DIGEST = "sha256:" + ("b" * 64)
WRONG_DIGEST = "sha256:" + ("c" * 64)
REVISION = "49e2518280000000"


class _FakeStubTarget:
    def __init__(
        self,
        *,
        apply_result: StubApplyObservation,
        health_result: StubHealthObservation | None = None,
        rollback_result: StubRollbackObservation | None = None,
    ) -> None:
        self.apply_result = apply_result
        self.health_result = health_result or StubHealthObservation(healthy=True)
        self.rollback_result = rollback_result or StubRollbackObservation(
            succeeded=True, active_artifact_digest=ROLLBACK_DIGEST
        )
        self.apply_calls = 0
        self.health_calls = 0
        self.rollback_calls = 0

    def apply(self, request: DeploymentRecoveryRequest) -> StubApplyObservation:
        del request
        self.apply_calls += 1
        return self.apply_result

    def check_health(self, request: DeploymentRecoveryRequest) -> StubHealthObservation:
        del request
        self.health_calls += 1
        return self.health_result

    def rollback(self, request: DeploymentRecoveryRequest) -> StubRollbackObservation:
        del request
        self.rollback_calls += 1
        return self.rollback_result


def _request(
    *,
    deployment_id: str = "deploy-sdlc-001",
    idempotency_key: str = "idem-001",
    artifact_digest: str = TARGET_DIGEST,
    rollback_artifact_digest: str = ROLLBACK_DIGEST,
    timeout_seconds: int = 30,
    simulation_only: bool = True,
) -> DeploymentRecoveryRequest:
    return DeploymentRecoveryRequest(
        deployment_id=deployment_id,
        idempotency_key=idempotency_key,
        environment="staging-sim",
        release_revision=REVISION,
        artifact_digest=artifact_digest,
        rollback_artifact_digest=rollback_artifact_digest,
        timeout_seconds=timeout_seconds,
        simulation_only=simulation_only,
    )


class DeploymentRecoveryContractTests(unittest.TestCase):
    def setUp(self) -> None:
        self.schemas = SchemaCatalog()

    def _validate_schema(self, payload: dict[str, object], schema_id: str) -> None:
        schema, base = self.schemas.resolve(schema_id)
        self.schemas._validate(schema, payload, "$", base)

    def test_request_refuses_non_simulation_identical_rollback_and_bad_timeout(
        self,
    ) -> None:
        with self.assertRaises(DeploymentRecoveryContractError) as exc:
            _request(simulation_only=False)
        self.assertEqual(exc.exception.code, "deployment.production_unqualified")

        with self.assertRaises(DeploymentRecoveryContractError) as exc:
            _request(rollback_artifact_digest=TARGET_DIGEST)
        self.assertEqual(exc.exception.code, "deployment.rollback_target_invalid")

        with self.assertRaises(DeploymentRecoveryContractError) as exc:
            _request(timeout_seconds=0)
        self.assertEqual(exc.exception.code, "deployment.timeout_invalid")

    def test_successful_stub_apply_stays_non_production_and_cannot_attest(self) -> None:
        request = _request()
        self._validate_schema(request.to_dict(), DEPLOYMENT_RECOVERY_REQUEST_SCHEMA)
        self.assertEqual(
            DeploymentRecoveryRequest.from_dict(request.to_dict()), request
        )

        target = _FakeStubTarget(
            apply_result=StubApplyObservation(
                status="applied", active_artifact_digest=TARGET_DIGEST
            ),
            health_result=StubHealthObservation(healthy=True),
        )
        adapter = StubDeploymentRecoveryAdapter(target)
        receipt = adapter.execute(request, observed_artifact_digest=TARGET_DIGEST)

        self.assertEqual(receipt.outcome, DeploymentRecoveryOutcome.APPLIED)
        self.assertEqual(receipt.active_artifact_digest, TARGET_DIGEST)
        self.assertTrue(receipt.simulation_only)
        self.assertFalse(receipt.production_deployment_qualified)
        self.assertEqual(target.apply_calls, 1)
        self.assertEqual(target.health_calls, 1)
        self.assertEqual(target.rollback_calls, 0)
        self._validate_schema(receipt.to_dict(), DEPLOYMENT_RECOVERY_RECEIPT_SCHEMA)
        self.assertEqual(
            DeploymentRecoveryReceipt.from_dict(receipt.to_dict()), receipt
        )
        with self.assertRaises(DeploymentRecoveryContractError) as exc:
            assert_not_production_deployment_attestation(receipt)
        self.assertEqual(exc.exception.code, "deployment.stub_cannot_attest_production")

    def test_health_and_apply_failures_trigger_verified_rollback(self) -> None:
        for case, target in (
            (
                "health-failed",
                _FakeStubTarget(
                    apply_result=StubApplyObservation(
                        status="applied", active_artifact_digest=TARGET_DIGEST
                    ),
                    health_result=StubHealthObservation(
                        healthy=False,
                        detail=(
                            "probe failed with token=SECRET_TOKEN_XYZ "
                            "at /home/alice/private.key"
                        ),
                    ),
                ),
            ),
            (
                "apply-failed",
                _FakeStubTarget(
                    apply_result=StubApplyObservation(
                        status="failed",
                        detail="container exit 1 reading /Users/bob/.ssh/id_ed25519",
                    )
                ),
            ),
            (
                "apply-digest-mismatch",
                _FakeStubTarget(
                    apply_result=StubApplyObservation(
                        status="applied", active_artifact_digest=WRONG_DIGEST
                    )
                ),
            ),
        ):
            with self.subTest(case=case):
                adapter = StubDeploymentRecoveryAdapter(
                    target, environment={"DEPLOY_TOKEN": "SECRET_TOKEN_XYZ"}
                )
                receipt = adapter.execute(
                    _request(idempotency_key=f"idem-{case}"),
                    observed_artifact_digest=TARGET_DIGEST,
                )
                self.assertEqual(receipt.outcome, DeploymentRecoveryOutcome.ROLLED_BACK)
                self.assertEqual(receipt.active_artifact_digest, ROLLBACK_DIGEST)
                self.assertEqual(target.rollback_calls, 1)
                self.assertFalse(receipt.production_deployment_qualified)
                self.assertNotIn("SECRET_TOKEN_XYZ", receipt.diagnostic_summary)
                self.assertNotIn("/home/alice/", receipt.diagnostic_summary)
                self.assertNotIn("/Users/bob/", receipt.diagnostic_summary)
                self._validate_schema(
                    receipt.to_dict(), DEPLOYMENT_RECOVERY_RECEIPT_SCHEMA
                )

    def test_uncertain_timeout_forbids_blind_retry_and_blind_rollback(self) -> None:
        target = _FakeStubTarget(
            apply_result=StubApplyObservation(
                status="uncertain-timeout",
                detail="timed out contacting /tmp/stub-socket with DEPLOY_SECRET_999",
            )
        )
        adapter = StubDeploymentRecoveryAdapter(
            target, environment={"API_TOKEN": "DEPLOY_SECRET_999"}
        )
        receipt = adapter.execute(
            _request(idempotency_key="idem-timeout"),
            observed_artifact_digest=TARGET_DIGEST,
        )
        self.assertEqual(receipt.outcome, DeploymentRecoveryOutcome.UNCERTAIN_APPLY)
        self.assertIsNone(receipt.active_artifact_digest)
        self.assertFalse(receipt.blind_retry_permitted)
        self.assertTrue(receipt.observed_state_reconciliation_required)
        self.assertEqual(target.rollback_calls, 0)
        self.assertNotIn("DEPLOY_SECRET_999", receipt.diagnostic_summary)
        self.assertNotIn("/tmp/stub-socket", receipt.diagnostic_summary)
        self._validate_schema(receipt.to_dict(), DEPLOYMENT_RECOVERY_RECEIPT_SCHEMA)

    def test_failed_rollback_or_digest_mismatch_requires_reconciliation(self) -> None:
        target = _FakeStubTarget(
            apply_result=StubApplyObservation(status="failed", detail="boom"),
            rollback_result=StubRollbackObservation(
                succeeded=True, active_artifact_digest=WRONG_DIGEST
            ),
        )
        adapter = StubDeploymentRecoveryAdapter(target)
        receipt = adapter.execute(
            _request(idempotency_key="idem-rb-fail"),
            observed_artifact_digest=TARGET_DIGEST,
        )
        self.assertEqual(receipt.outcome, DeploymentRecoveryOutcome.ROLLBACK_FAILED)
        self.assertIsNone(receipt.active_artifact_digest)
        self.assertFalse(receipt.blind_retry_permitted)
        self.assertTrue(receipt.observed_state_reconciliation_required)

    def test_digest_substitution_before_apply_refuses_without_invoking_target(
        self,
    ) -> None:
        target = _FakeStubTarget(
            apply_result=StubApplyObservation(
                status="applied", active_artifact_digest=TARGET_DIGEST
            )
        )
        adapter = StubDeploymentRecoveryAdapter(target)
        receipt = adapter.execute(
            _request(idempotency_key="idem-tampered"),
            observed_artifact_digest=WRONG_DIGEST,
        )
        self.assertEqual(receipt.outcome, DeploymentRecoveryOutcome.REFUSED)
        self.assertEqual(receipt.active_artifact_digest, ROLLBACK_DIGEST)
        self.assertEqual(target.apply_calls, 0)
        self.assertEqual(target.rollback_calls, 0)

    def test_idempotency_replays_identical_request_and_refuses_conflict(self) -> None:
        target = _FakeStubTarget(
            apply_result=StubApplyObservation(
                status="applied", active_artifact_digest=TARGET_DIGEST
            )
        )
        adapter = StubDeploymentRecoveryAdapter(target)
        first = _request(idempotency_key="idem-replay")
        receipt1 = adapter.execute(first, observed_artifact_digest=TARGET_DIGEST)
        receipt2 = adapter.execute(first, observed_artifact_digest=TARGET_DIGEST)
        self.assertEqual(receipt1, receipt2)
        self.assertEqual(target.apply_calls, 1)

        different = _request(
            idempotency_key="idem-replay",
            deployment_id="deploy-different-002",
        )
        with self.assertRaises(DeploymentRecoveryContractError) as exc:
            adapter.execute(different, observed_artifact_digest=TARGET_DIGEST)
        self.assertEqual(exc.exception.code, "deployment.idempotency_conflict")


if __name__ == "__main__":
    unittest.main()

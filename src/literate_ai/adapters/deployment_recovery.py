"""Deterministic stub deployment failure and recovery boundary adapter.

Exercises apply failure, health-check failure, verified rollback, rollback
failure, uncertain apply timeout, digest mismatch, idempotency replay/conflict,
and diagnostic redaction without claiming production deployment qualification.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Protocol

from literate_ai.contracts.deployment_recovery import (
    DeploymentRecoveryContractError,
    DeploymentRecoveryOutcome,
    DeploymentRecoveryReceipt,
    DeploymentRecoveryRequest,
)
from literate_ai.diagnostics import redact_secrets

_PRIVATE_PATH_PATTERN = re.compile(
    r"(?:/(?:Users|home|private/var|var/folders|tmp|root)/[^\s\"'<>]+|"
    r"[A-Za-z]:\\(?:Users|Temp|Windows)\\[^\s\"'<>]+)"
)


def _sanitize_diagnostic(
    message: str, environment: Mapping[str, str] | None = None
) -> str:
    redacted = redact_secrets(message, environment)
    redacted = _PRIVATE_PATH_PATTERN.sub("[REDACTED-PATH]", redacted)
    return redacted[:1024]


@dataclass(frozen=True, slots=True)
class StubApplyObservation:
    """Result observed from one stub deployment target apply step."""

    status: str  # "applied" | "failed" | "uncertain-timeout"
    active_artifact_digest: str | None = None
    detail: str = ""


@dataclass(frozen=True, slots=True)
class StubHealthObservation:
    """Result observed from one stub deployment post-apply health check."""

    healthy: bool
    detail: str = ""


@dataclass(frozen=True, slots=True)
class StubRollbackObservation:
    """Result observed from one stub rollback attempt to a prior immutable digest."""

    succeeded: bool
    active_artifact_digest: str | None = None
    detail: str = ""


class StubDeploymentTarget(Protocol):
    """Protocol implemented only by local/test deployment recovery stubs."""

    def apply(self, request: DeploymentRecoveryRequest) -> StubApplyObservation: ...

    def check_health(
        self, request: DeploymentRecoveryRequest
    ) -> StubHealthObservation: ...

    def rollback(
        self, request: DeploymentRecoveryRequest
    ) -> StubRollbackObservation: ...


class StubDeploymentRecoveryAdapter:
    """Execute bounded stub deployment failure/recovery with idempotent replay."""

    def __init__(
        self,
        target: StubDeploymentTarget,
        *,
        environment: Mapping[str, str] | None = None,
    ) -> None:
        self._target = target
        self._environment = dict(environment) if environment is not None else None
        self._receipts_by_idempotency_key: dict[str, DeploymentRecoveryReceipt] = {}

    def execute(
        self,
        request: DeploymentRecoveryRequest,
        *,
        observed_artifact_digest: str,
    ) -> DeploymentRecoveryReceipt:
        existing = self._receipts_by_idempotency_key.get(request.idempotency_key)
        if existing is not None:
            if existing.request_identity != request.request_identity:
                raise DeploymentRecoveryContractError(
                    "deployment.idempotency_conflict",
                    "idempotency_key is already bound to a different request",
                )
            return existing

        if observed_artifact_digest != request.artifact_digest:
            receipt = DeploymentRecoveryReceipt(
                deployment_id=request.deployment_id,
                idempotency_key=request.idempotency_key,
                request_identity=request.request_identity,
                environment=request.environment,
                release_revision=request.release_revision,
                target_artifact_digest=request.artifact_digest,
                rollback_artifact_digest=request.rollback_artifact_digest,
                outcome=DeploymentRecoveryOutcome.REFUSED,
                active_artifact_digest=request.rollback_artifact_digest,
                simulation_only=True,
                production_deployment_qualified=False,
                blind_retry_permitted=False,
                observed_state_reconciliation_required=False,
                diagnostic_summary=(
                    "artifact digest mismatch before stub apply; target was not invoked"
                ),
            )
            self._receipts_by_idempotency_key[request.idempotency_key] = receipt
            return receipt

        apply_result = self._target.apply(request)
        if apply_result.status == "uncertain-timeout":
            receipt = DeploymentRecoveryReceipt(
                deployment_id=request.deployment_id,
                idempotency_key=request.idempotency_key,
                request_identity=request.request_identity,
                environment=request.environment,
                release_revision=request.release_revision,
                target_artifact_digest=request.artifact_digest,
                rollback_artifact_digest=request.rollback_artifact_digest,
                outcome=DeploymentRecoveryOutcome.UNCERTAIN_APPLY,
                active_artifact_digest=None,
                simulation_only=True,
                production_deployment_qualified=False,
                blind_retry_permitted=False,
                observed_state_reconciliation_required=True,
                diagnostic_summary=_sanitize_diagnostic(
                    apply_result.detail
                    or "stub apply timed out with uncertain target state; "
                    "blind retry and blind rollback are forbidden",
                    self._environment,
                ),
            )
            self._receipts_by_idempotency_key[request.idempotency_key] = receipt
            return receipt

        if apply_result.status == "applied":
            if apply_result.active_artifact_digest != request.artifact_digest:
                receipt = self._rollback_with_verification(
                    request,
                    reason=(
                        "stub apply reported an unexpected active artifact digest; "
                        + apply_result.detail
                    ),
                )
            else:
                health = self._target.check_health(request)
                if health.healthy:
                    receipt = DeploymentRecoveryReceipt(
                        deployment_id=request.deployment_id,
                        idempotency_key=request.idempotency_key,
                        request_identity=request.request_identity,
                        environment=request.environment,
                        release_revision=request.release_revision,
                        target_artifact_digest=request.artifact_digest,
                        rollback_artifact_digest=request.rollback_artifact_digest,
                        outcome=DeploymentRecoveryOutcome.APPLIED,
                        active_artifact_digest=request.artifact_digest,
                        simulation_only=True,
                        production_deployment_qualified=False,
                        blind_retry_permitted=False,
                        observed_state_reconciliation_required=False,
                        diagnostic_summary=_sanitize_diagnostic(
                            health.detail
                            or (
                                "stub apply and health check succeeded "
                                "(simulation only)"
                            ),
                            self._environment,
                        ),
                    )
                else:
                    receipt = self._rollback_with_verification(
                        request,
                        reason=health.detail or "post-apply health check failed",
                    )
            self._receipts_by_idempotency_key[request.idempotency_key] = receipt
            return receipt

        if apply_result.status == "failed":
            receipt = self._rollback_with_verification(
                request,
                reason=apply_result.detail or "stub apply failed",
            )
            self._receipts_by_idempotency_key[request.idempotency_key] = receipt
            return receipt

        raise DeploymentRecoveryContractError(
            "deployment.apply_status_unsupported",
            f"unsupported stub apply status: {apply_result.status!r}",
        )

    def _rollback_with_verification(
        self,
        request: DeploymentRecoveryRequest,
        *,
        reason: str,
    ) -> DeploymentRecoveryReceipt:
        rollback_result = self._target.rollback(request)
        if (
            rollback_result.succeeded
            and rollback_result.active_artifact_digest
            == request.rollback_artifact_digest
        ):
            return DeploymentRecoveryReceipt(
                deployment_id=request.deployment_id,
                idempotency_key=request.idempotency_key,
                request_identity=request.request_identity,
                environment=request.environment,
                release_revision=request.release_revision,
                target_artifact_digest=request.artifact_digest,
                rollback_artifact_digest=request.rollback_artifact_digest,
                outcome=DeploymentRecoveryOutcome.ROLLED_BACK,
                active_artifact_digest=request.rollback_artifact_digest,
                simulation_only=True,
                production_deployment_qualified=False,
                blind_retry_permitted=False,
                observed_state_reconciliation_required=False,
                diagnostic_summary=_sanitize_diagnostic(
                    f"rolled back to verified prior artifact after failure: {reason}",
                    self._environment,
                ),
            )
        rollback_detail = (
            rollback_result.detail or "rollback digest verification failed"
        )
        return DeploymentRecoveryReceipt(
            deployment_id=request.deployment_id,
            idempotency_key=request.idempotency_key,
            request_identity=request.request_identity,
            environment=request.environment,
            release_revision=request.release_revision,
            target_artifact_digest=request.artifact_digest,
            rollback_artifact_digest=request.rollback_artifact_digest,
            outcome=DeploymentRecoveryOutcome.ROLLBACK_FAILED,
            active_artifact_digest=None,
            simulation_only=True,
            production_deployment_qualified=False,
            blind_retry_permitted=False,
            observed_state_reconciliation_required=True,
            diagnostic_summary=_sanitize_diagnostic(
                f"rollback verification failed ({rollback_detail}) after: {reason}",
                self._environment,
            ),
        )


__all__ = [
    "StubApplyObservation",
    "StubDeploymentRecoveryAdapter",
    "StubDeploymentTarget",
    "StubHealthObservation",
    "StubRollbackObservation",
]

"""Fail-closed stub deployment failure and recovery contracts.

These contracts bound simulated deployment rollback and uncertainty handling
without claiming production deployment qualification that has not been
exercised.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass
from enum import StrEnum

from literate_ai.contracts.identity import canonical_identity

DEPLOYMENT_RECOVERY_REQUEST_SCHEMA = "literate-ai/deployment-recovery-request@1"
DEPLOYMENT_RECOVERY_RECEIPT_SCHEMA = "literate-ai/deployment-recovery-receipt@1"

_SHA256_URI = re.compile(r"^sha256:[0-9a-f]{64}$")
_IDENTIFIER = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_REVISION = re.compile(r"^[0-9a-f]{7,64}$")
_MIN_TIMEOUT_SECONDS = 1
_MAX_TIMEOUT_SECONDS = 3600
_MAX_DIAGNOSTIC_LENGTH = 2048


class DeploymentRecoveryContractError(ValueError):
    """A deployment failure/recovery contract document violates fail-closed rules."""

    def __init__(self, code: str, message: str) -> None:
        self.code = code
        super().__init__(message)


class DeploymentRecoveryOutcome(StrEnum):
    """Terminal outcomes of one bounded stub deployment recovery invocation."""

    APPLIED = "applied"
    ROLLED_BACK = "rolled-back"
    ROLLBACK_FAILED = "rollback-failed"
    UNCERTAIN_APPLY = "uncertain-apply"
    REFUSED = "refused"


def _require_identifier(value: object, *, field: str) -> str:
    if not isinstance(value, str) or _IDENTIFIER.fullmatch(value) is None:
        raise DeploymentRecoveryContractError(
            "deployment.contract_invalid",
            f"{field} must match {_IDENTIFIER.pattern}",
        )
    return value


def _require_digest(value: object, *, field: str) -> str:
    if not isinstance(value, str) or _SHA256_URI.fullmatch(value) is None:
        raise DeploymentRecoveryContractError(
            "deployment.digest_invalid",
            f"{field} must be a canonical sha256:<64-hex> digest",
        )
    return value


def _require_revision(value: object, *, field: str) -> str:
    if not isinstance(value, str) or _REVISION.fullmatch(value) is None:
        raise DeploymentRecoveryContractError(
            "deployment.revision_invalid",
            f"{field} must be a canonical hexadecimal commit revision",
        )
    return value


@dataclass(frozen=True, slots=True)
class DeploymentRecoveryRequest:
    """Bounded, simulation-only deployment request with explicit rollback target."""

    deployment_id: str
    idempotency_key: str
    environment: str
    release_revision: str
    artifact_digest: str
    rollback_artifact_digest: str
    timeout_seconds: int = 30
    simulation_only: bool = True

    def __post_init__(self) -> None:
        _require_identifier(self.deployment_id, field="deployment_id")
        _require_identifier(self.idempotency_key, field="idempotency_key")
        _require_identifier(self.environment, field="environment")
        _require_revision(self.release_revision, field="release_revision")
        _require_digest(self.artifact_digest, field="artifact_digest")
        _require_digest(self.rollback_artifact_digest, field="rollback_artifact_digest")
        if self.artifact_digest == self.rollback_artifact_digest:
            raise DeploymentRecoveryContractError(
                "deployment.rollback_target_invalid",
                "rollback_artifact_digest must name a distinct prior artifact",
            )
        if (
            type(self.timeout_seconds) is not int
            or not _MIN_TIMEOUT_SECONDS <= self.timeout_seconds <= _MAX_TIMEOUT_SECONDS
        ):
            raise DeploymentRecoveryContractError(
                "deployment.timeout_invalid",
                f"timeout_seconds must be an integer between "
                f"{_MIN_TIMEOUT_SECONDS} and {_MAX_TIMEOUT_SECONDS}",
            )
        if self.simulation_only is not True:
            raise DeploymentRecoveryContractError(
                "deployment.production_unqualified",
                "stub deployment recovery requests must set simulation_only=true; "
                "production deployment support is not qualified",
            )

    @property
    def request_identity(self) -> str:
        return canonical_identity(self.to_dict()).uri

    def to_dict(self) -> dict[str, object]:
        return {
            "schema": DEPLOYMENT_RECOVERY_REQUEST_SCHEMA,
            "deployment_id": self.deployment_id,
            "idempotency_key": self.idempotency_key,
            "environment": self.environment,
            "release_revision": self.release_revision,
            "artifact_digest": self.artifact_digest,
            "rollback_artifact_digest": self.rollback_artifact_digest,
            "timeout_seconds": self.timeout_seconds,
            "simulation_only": self.simulation_only,
        }

    @classmethod
    def from_dict(cls, raw: Mapping[str, object]) -> DeploymentRecoveryRequest:
        if not isinstance(raw, Mapping):
            raise DeploymentRecoveryContractError(
                "deployment.contract_invalid", "deployment request must be an object"
            )
        expected = {
            "schema",
            "deployment_id",
            "idempotency_key",
            "environment",
            "release_revision",
            "artifact_digest",
            "rollback_artifact_digest",
            "timeout_seconds",
            "simulation_only",
        }
        if set(raw) != expected:
            raise DeploymentRecoveryContractError(
                "deployment.contract_invalid",
                "deployment request fields do not match the published contract",
            )
        if raw.get("schema") != DEPLOYMENT_RECOVERY_REQUEST_SCHEMA:
            raise DeploymentRecoveryContractError(
                "deployment.schema_unsupported",
                f"unsupported deployment request schema: {raw.get('schema')!r}",
            )
        return cls(
            deployment_id=raw["deployment_id"],  # type: ignore[arg-type]
            idempotency_key=raw["idempotency_key"],  # type: ignore[arg-type]
            environment=raw["environment"],  # type: ignore[arg-type]
            release_revision=raw["release_revision"],  # type: ignore[arg-type]
            artifact_digest=raw["artifact_digest"],  # type: ignore[arg-type]
            rollback_artifact_digest=raw["rollback_artifact_digest"],  # type: ignore[arg-type]
            timeout_seconds=raw["timeout_seconds"],  # type: ignore[arg-type]
            simulation_only=raw["simulation_only"],  # type: ignore[arg-type]
        )


@dataclass(frozen=True, slots=True)
class DeploymentRecoveryReceipt:
    """Explicit non-production receipt for one stub deployment recovery attempt."""

    deployment_id: str
    idempotency_key: str
    request_identity: str
    environment: str
    release_revision: str
    target_artifact_digest: str
    rollback_artifact_digest: str
    outcome: DeploymentRecoveryOutcome
    active_artifact_digest: str | None
    simulation_only: bool = True
    production_deployment_qualified: bool = False
    blind_retry_permitted: bool = False
    observed_state_reconciliation_required: bool = False
    diagnostic_summary: str = ""

    def __post_init__(self) -> None:
        _require_identifier(self.deployment_id, field="deployment_id")
        _require_identifier(self.idempotency_key, field="idempotency_key")
        _require_digest(self.request_identity, field="request_identity")
        _require_identifier(self.environment, field="environment")
        _require_revision(self.release_revision, field="release_revision")
        _require_digest(self.target_artifact_digest, field="target_artifact_digest")
        _require_digest(self.rollback_artifact_digest, field="rollback_artifact_digest")
        if not isinstance(self.outcome, DeploymentRecoveryOutcome):
            raise DeploymentRecoveryContractError(
                "deployment.outcome_invalid",
                "outcome must be a DeploymentRecoveryOutcome",
            )
        if self.simulation_only is not True:
            raise DeploymentRecoveryContractError(
                "deployment.production_unqualified",
                "stub deployment receipt must retain simulation_only=true",
            )
        if self.production_deployment_qualified is not False:
            raise DeploymentRecoveryContractError(
                "deployment.production_unqualified",
                "stub deployment receipt cannot claim "
                "production_deployment_qualified=true",
            )
        if not isinstance(self.blind_retry_permitted, bool) or not isinstance(
            self.observed_state_reconciliation_required, bool
        ):
            raise DeploymentRecoveryContractError(
                "deployment.contract_invalid",
                "retry and reconciliation flags must be booleans",
            )
        if not isinstance(self.diagnostic_summary, str) or (
            len(self.diagnostic_summary) > _MAX_DIAGNOSTIC_LENGTH
        ):
            raise DeploymentRecoveryContractError(
                "deployment.diagnostic_invalid",
                "diagnostic_summary must be a bounded string",
            )
        if self.outcome is DeploymentRecoveryOutcome.APPLIED:
            if self.active_artifact_digest != self.target_artifact_digest:
                raise DeploymentRecoveryContractError(
                    "deployment.state_inconsistent",
                    "applied outcome must bind active_artifact_digest to "
                    "target_artifact_digest",
                )
        elif self.outcome is DeploymentRecoveryOutcome.ROLLED_BACK:
            if self.active_artifact_digest != self.rollback_artifact_digest:
                raise DeploymentRecoveryContractError(
                    "deployment.state_inconsistent",
                    "rolled-back outcome must bind active_artifact_digest to "
                    "rollback_artifact_digest",
                )
        elif self.outcome is DeploymentRecoveryOutcome.REFUSED:
            if self.active_artifact_digest is not None:
                _require_digest(
                    self.active_artifact_digest, field="active_artifact_digest"
                )
                if self.active_artifact_digest != self.rollback_artifact_digest:
                    raise DeploymentRecoveryContractError(
                        "deployment.state_inconsistent",
                        "refused outcome cannot report a non-rollback active artifact",
                    )
        else:
            if self.active_artifact_digest is not None:
                raise DeploymentRecoveryContractError(
                    "deployment.state_inconsistent",
                    f"{self.outcome.value} outcome must leave "
                    "active_artifact_digest unset",
                )
            if self.blind_retry_permitted is not False:
                raise DeploymentRecoveryContractError(
                    "deployment.blind_retry_forbidden",
                    f"{self.outcome.value} outcome must forbid blind retry",
                )
            if self.observed_state_reconciliation_required is not True:
                raise DeploymentRecoveryContractError(
                    "deployment.reconciliation_required",
                    f"{self.outcome.value} outcome must require observed state "
                    "reconciliation",
                )

    def to_dict(self) -> dict[str, object]:
        return {
            "schema": DEPLOYMENT_RECOVERY_RECEIPT_SCHEMA,
            "deployment_id": self.deployment_id,
            "idempotency_key": self.idempotency_key,
            "request_identity": self.request_identity,
            "environment": self.environment,
            "release_revision": self.release_revision,
            "target_artifact_digest": self.target_artifact_digest,
            "rollback_artifact_digest": self.rollback_artifact_digest,
            "outcome": self.outcome.value,
            "active_artifact_digest": self.active_artifact_digest,
            "simulation_only": self.simulation_only,
            "production_deployment_qualified": self.production_deployment_qualified,
            "blind_retry_permitted": self.blind_retry_permitted,
            "observed_state_reconciliation_required": (
                self.observed_state_reconciliation_required
            ),
            "diagnostic_summary": self.diagnostic_summary,
        }

    @classmethod
    def from_dict(cls, raw: Mapping[str, object]) -> DeploymentRecoveryReceipt:
        if not isinstance(raw, Mapping):
            raise DeploymentRecoveryContractError(
                "deployment.contract_invalid", "deployment receipt must be an object"
            )
        expected = {
            "schema",
            "deployment_id",
            "idempotency_key",
            "request_identity",
            "environment",
            "release_revision",
            "target_artifact_digest",
            "rollback_artifact_digest",
            "outcome",
            "active_artifact_digest",
            "simulation_only",
            "production_deployment_qualified",
            "blind_retry_permitted",
            "observed_state_reconciliation_required",
            "diagnostic_summary",
        }
        if set(raw) != expected:
            raise DeploymentRecoveryContractError(
                "deployment.contract_invalid",
                "deployment receipt fields do not match the published contract",
            )
        if raw.get("schema") != DEPLOYMENT_RECOVERY_RECEIPT_SCHEMA:
            raise DeploymentRecoveryContractError(
                "deployment.schema_unsupported",
                f"unsupported deployment receipt schema: {raw.get('schema')!r}",
            )
        try:
            outcome = DeploymentRecoveryOutcome(str(raw["outcome"]))
        except ValueError as exc:
            raise DeploymentRecoveryContractError(
                "deployment.outcome_invalid",
                f"unsupported deployment outcome: {raw.get('outcome')!r}",
            ) from exc
        return cls(
            deployment_id=raw["deployment_id"],  # type: ignore[arg-type]
            idempotency_key=raw["idempotency_key"],  # type: ignore[arg-type]
            request_identity=raw["request_identity"],  # type: ignore[arg-type]
            environment=raw["environment"],  # type: ignore[arg-type]
            release_revision=raw["release_revision"],  # type: ignore[arg-type]
            target_artifact_digest=raw["target_artifact_digest"],  # type: ignore[arg-type]
            rollback_artifact_digest=raw["rollback_artifact_digest"],  # type: ignore[arg-type]
            outcome=outcome,
            active_artifact_digest=raw["active_artifact_digest"],  # type: ignore[arg-type]
            simulation_only=raw["simulation_only"],  # type: ignore[arg-type]
            production_deployment_qualified=raw["production_deployment_qualified"],  # type: ignore[arg-type]
            blind_retry_permitted=raw["blind_retry_permitted"],  # type: ignore[arg-type]
            observed_state_reconciliation_required=raw[
                "observed_state_reconciliation_required"
            ],  # type: ignore[arg-type]
            diagnostic_summary=raw["diagnostic_summary"],  # type: ignore[arg-type]
        )


def assert_not_production_deployment_attestation(
    receipt: DeploymentRecoveryReceipt,
) -> None:
    """Fail closed if any caller attempts to promote a stub receipt to production."""

    if receipt.simulation_only or not receipt.production_deployment_qualified:
        raise DeploymentRecoveryContractError(
            "deployment.stub_cannot_attest_production",
            "stub deployment failure/recovery receipts are simulation-only and "
            "cannot attest production deployment qualification",
        )


__all__ = [
    "DEPLOYMENT_RECOVERY_RECEIPT_SCHEMA",
    "DEPLOYMENT_RECOVERY_REQUEST_SCHEMA",
    "DeploymentRecoveryContractError",
    "DeploymentRecoveryOutcome",
    "DeploymentRecoveryReceipt",
    "DeploymentRecoveryRequest",
    "assert_not_production_deployment_attestation",
]

"""Evidence-tier separation for platform cells, skill behavior, and simulation.

Enforces ADR 0074 / SDLC-001 separation rules so source inspection and local
simulation can never be promoted into native platform-cell qualification,
behavioral skill qualification, or production deployment attestation.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from enum import StrEnum

PLATFORM_CELL_EVIDENCE_SCHEMA = "literate-ai/platform-cell-evidence@1"
DELIVERY_EVIDENCE_BOUNDARY_REPORT_SCHEMA = (
    "literate-ai/delivery-evidence-boundary-report@1"
)

_IDENTIFIER = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$")
_REVISION = re.compile(r"^[0-9a-f]{7,64}$")
_ALLOWED_NATIVE_HOST_OS = frozenset({"linux", "macos", "windows", "freebsd"})
_DEFAULT_REQUIRED_PLATFORMS = ("linux", "macos", "windows", "freebsd")


class DeliveryEvidenceBoundaryError(ValueError):
    """Raised when evidence conflates tiers or violates SDLC-001 boundaries."""

    def __init__(self, code: str, message: str) -> None:
        self.code = code
        super().__init__(message)


class DeliveryEvidenceTier(StrEnum):
    """Disjoint evidence classes that must remain separated in delivery reports."""

    SOURCE_INSPECTION = "source-inspection"
    LOCAL_SIMULATION = "local-simulation"
    SKILL_BEHAVIORAL = "skill-behavioral"
    NATIVE_PLATFORM_CELL = "native-platform-cell"


@dataclass(frozen=True, slots=True)
class PlatformCellEvidenceRecord:
    """One bounded evidence entry with explicit tier and qualification scope."""

    record_id: str
    tier: DeliveryEvidenceTier
    source_revision: str
    subject: str
    passed: bool
    platform_id: str | None = None
    observed_host_os: str | None = None
    action: str | None = None
    scorecard_path: str | None = None
    task_count: int | None = None
    repetitions_per_cell: int | None = None
    randomized_order: bool | None = None
    qualifies_native_platform: bool = False
    qualifies_skill_behavior: bool = False
    qualifies_production_deployment: bool = False

    def __post_init__(self) -> None:
        if (
            not isinstance(self.record_id, str)
            or _IDENTIFIER.fullmatch(self.record_id) is None
        ):
            raise DeliveryEvidenceBoundaryError(
                "delivery.record_id_invalid",
                "record_id must be a bounded identifier",
            )
        if not isinstance(self.tier, DeliveryEvidenceTier):
            raise DeliveryEvidenceBoundaryError(
                "delivery.tier_invalid",
                "tier must be a DeliveryEvidenceTier",
            )
        if (
            not isinstance(self.source_revision, str)
            or _REVISION.fullmatch(self.source_revision) is None
        ):
            raise DeliveryEvidenceBoundaryError(
                "delivery.revision_invalid",
                "source_revision must be a canonical hexadecimal revision",
            )
        if not isinstance(self.subject, str) or not self.subject.strip():
            raise DeliveryEvidenceBoundaryError(
                "delivery.subject_invalid",
                "subject must be a non-empty string",
            )
        if not isinstance(self.passed, bool):
            raise DeliveryEvidenceBoundaryError(
                "delivery.passed_invalid", "passed must be a boolean"
            )
        for name, value in (
            ("qualifies_native_platform", self.qualifies_native_platform),
            ("qualifies_skill_behavior", self.qualifies_skill_behavior),
            ("qualifies_production_deployment", self.qualifies_production_deployment),
        ):
            if not isinstance(value, bool):
                raise DeliveryEvidenceBoundaryError(
                    "delivery.flag_invalid", f"{name} must be a boolean"
                )
        if self.qualifies_production_deployment:
            raise DeliveryEvidenceBoundaryError(
                "delivery.production_deployment_unqualified",
                "production deployment qualification cannot be claimed without "
                "separate exercised production authorization",
            )

        if self.tier in (
            DeliveryEvidenceTier.SOURCE_INSPECTION,
            DeliveryEvidenceTier.LOCAL_SIMULATION,
        ):
            if self.qualifies_native_platform or self.qualifies_skill_behavior:
                raise DeliveryEvidenceBoundaryError(
                    "delivery.evidence_tier_conflation",
                    f"{self.tier.value} evidence cannot qualify native platform "
                    "cells or behavioral skill acceptance",
                )
        elif self.tier is DeliveryEvidenceTier.SKILL_BEHAVIORAL:
            if self.qualifies_native_platform:
                raise DeliveryEvidenceBoundaryError(
                    "delivery.evidence_tier_conflation",
                    "skill-behavioral evidence cannot qualify native platform cells",
                )
            if (
                not isinstance(self.scorecard_path, str)
                or not self.scorecard_path.strip()
                or type(self.task_count) is not int
                or self.task_count < 3
                or type(self.repetitions_per_cell) is not int
                or self.repetitions_per_cell < 5
                or self.randomized_order is not True
            ):
                raise DeliveryEvidenceBoundaryError(
                    "delivery.skill_behavioral_incomplete",
                    "skill-behavioral evidence requires a pinned scorecard with "
                    "at least 3 tasks, at least 5 repetitions per cell, and "
                    "randomized_order=true",
                )
        elif self.tier is DeliveryEvidenceTier.NATIVE_PLATFORM_CELL:
            if self.qualifies_skill_behavior:
                raise DeliveryEvidenceBoundaryError(
                    "delivery.evidence_tier_conflation",
                    "native-platform-cell evidence cannot substitute for "
                    "blinded skill-behavioral evidence",
                )
            if (
                not isinstance(self.platform_id, str)
                or _IDENTIFIER.fullmatch(self.platform_id) is None
                or self.observed_host_os not in _ALLOWED_NATIVE_HOST_OS
                or not isinstance(self.action, str)
                or not self.action.strip()
            ):
                raise DeliveryEvidenceBoundaryError(
                    "delivery.platform_cell_incomplete",
                    "native-platform-cell evidence requires platform_id, "
                    "observed_host_os in {linux, macos, windows, freebsd}, and action",
                )
            if self.qualifies_native_platform and not self.passed:
                raise DeliveryEvidenceBoundaryError(
                    "delivery.failed_cell_cannot_qualify",
                    "a failing native platform cell cannot set "
                    "qualifies_native_platform=true",
                )

    def to_dict(self) -> dict[str, object]:
        return {
            "schema": PLATFORM_CELL_EVIDENCE_SCHEMA,
            "record_id": self.record_id,
            "tier": self.tier.value,
            "source_revision": self.source_revision,
            "subject": self.subject,
            "passed": self.passed,
            "platform_id": self.platform_id,
            "observed_host_os": self.observed_host_os,
            "action": self.action,
            "scorecard_path": self.scorecard_path,
            "task_count": self.task_count,
            "repetitions_per_cell": self.repetitions_per_cell,
            "randomized_order": self.randomized_order,
            "qualifies_native_platform": self.qualifies_native_platform,
            "qualifies_skill_behavior": self.qualifies_skill_behavior,
            "qualifies_production_deployment": self.qualifies_production_deployment,
        }

    @classmethod
    def from_dict(cls, raw: Mapping[str, object]) -> PlatformCellEvidenceRecord:
        if not isinstance(raw, Mapping):
            raise DeliveryEvidenceBoundaryError(
                "delivery.record_invalid", "evidence record must be an object"
            )
        expected = {
            "schema",
            "record_id",
            "tier",
            "source_revision",
            "subject",
            "passed",
            "platform_id",
            "observed_host_os",
            "action",
            "scorecard_path",
            "task_count",
            "repetitions_per_cell",
            "randomized_order",
            "qualifies_native_platform",
            "qualifies_skill_behavior",
            "qualifies_production_deployment",
        }
        if set(raw) != expected:
            raise DeliveryEvidenceBoundaryError(
                "delivery.record_invalid",
                "evidence record fields do not match the published contract",
            )
        if raw.get("schema") != PLATFORM_CELL_EVIDENCE_SCHEMA:
            raise DeliveryEvidenceBoundaryError(
                "delivery.schema_unsupported",
                f"unsupported platform cell evidence schema: {raw.get('schema')!r}",
            )
        try:
            tier = DeliveryEvidenceTier(str(raw["tier"]))
        except ValueError as exc:
            raise DeliveryEvidenceBoundaryError(
                "delivery.tier_invalid",
                f"unsupported delivery evidence tier: {raw.get('tier')!r}",
            ) from exc
        return cls(
            record_id=raw["record_id"],  # type: ignore[arg-type]
            tier=tier,
            source_revision=raw["source_revision"],  # type: ignore[arg-type]
            subject=raw["subject"],  # type: ignore[arg-type]
            passed=raw["passed"],  # type: ignore[arg-type]
            platform_id=raw["platform_id"],  # type: ignore[arg-type]
            observed_host_os=raw["observed_host_os"],  # type: ignore[arg-type]
            action=raw["action"],  # type: ignore[arg-type]
            scorecard_path=raw["scorecard_path"],  # type: ignore[arg-type]
            task_count=raw["task_count"],  # type: ignore[arg-type]
            repetitions_per_cell=raw["repetitions_per_cell"],  # type: ignore[arg-type]
            randomized_order=raw["randomized_order"],  # type: ignore[arg-type]
            qualifies_native_platform=raw["qualifies_native_platform"],  # type: ignore[arg-type]
            qualifies_skill_behavior=raw["qualifies_skill_behavior"],  # type: ignore[arg-type]
            qualifies_production_deployment=raw["qualifies_production_deployment"],  # type: ignore[arg-type]
        )


def summarize_delivery_evidence_boundaries(
    records: Iterable[PlatformCellEvidenceRecord],
    *,
    expected_revision: str,
    required_platforms: tuple[str, ...] = _DEFAULT_REQUIRED_PLATFORMS,
) -> dict[str, object]:
    """Partition delivery evidence by tier and enforce revision-bound platform cells."""

    if (
        not isinstance(expected_revision, str)
        or _REVISION.fullmatch(expected_revision) is None
    ):
        raise DeliveryEvidenceBoundaryError(
            "delivery.revision_invalid",
            "expected_revision must be a canonical hexadecimal revision",
        )
    grouped: dict[str, list[dict[str, object]]] = {
        tier.value: [] for tier in DeliveryEvidenceTier
    }
    seen_ids: set[str] = set()
    stale_record_ids: list[str] = []
    qualified_platforms: set[str] = set()
    skill_behavioral_qualified = False

    for record in records:
        if record.record_id in seen_ids:
            raise DeliveryEvidenceBoundaryError(
                "delivery.duplicate_record_id",
                f"duplicate evidence record_id: {record.record_id}",
            )
        seen_ids.add(record.record_id)
        grouped[record.tier.value].append(record.to_dict())
        if record.source_revision != expected_revision:
            stale_record_ids.append(record.record_id)
            continue
        if (
            record.tier is DeliveryEvidenceTier.NATIVE_PLATFORM_CELL
            and record.passed
            and record.qualifies_native_platform
            and record.observed_host_os is not None
        ):
            qualified_platforms.add(record.observed_host_os)
        if (
            record.tier is DeliveryEvidenceTier.SKILL_BEHAVIORAL
            and record.passed
            and record.qualifies_skill_behavior
        ):
            skill_behavioral_qualified = True

    unqualified_platforms = [
        platform
        for platform in required_platforms
        if platform not in qualified_platforms
    ]
    return {
        "schema": DELIVERY_EVIDENCE_BOUNDARY_REPORT_SCHEMA,
        "expected_revision": expected_revision,
        "required_platforms": list(required_platforms),
        "qualified_native_platforms": sorted(qualified_platforms),
        "unqualified_native_platforms": unqualified_platforms,
        "skill_behavioral_qualified": skill_behavioral_qualified,
        "production_deployment_qualified": False,
        "stale_record_ids": sorted(stale_record_ids),
        "tiers": grouped,
    }


__all__ = [
    "DELIVERY_EVIDENCE_BOUNDARY_REPORT_SCHEMA",
    "DeliveryEvidenceBoundaryError",
    "DeliveryEvidenceTier",
    "PLATFORM_CELL_EVIDENCE_SCHEMA",
    "PlatformCellEvidenceRecord",
    "summarize_delivery_evidence_boundaries",
]

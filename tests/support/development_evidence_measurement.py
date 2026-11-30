"""PR-cycle measurement harness for development-evidence reuse (TEST-CACHE-001 row 9).

Row 9 asks for cold, warm development and fresh release paths measured
separately: elapsed wall time, actual runner occupancy, duplicate jobs, manual
intervention and unaccounted time, with existing assurance kept. This harness
measures the one reusable consumer (the bound roadmap unit). It decides nothing
and changes no gate. Its paths:

- **cold**: ``run_or_reuse_roadmap_unit`` with no evidence for the pin yet. The
  decision misses, the unit runs once and the producer publishes (only when the
  supplied gates are empty).
- **warm**: the same call again. With current trusted evidence and empty gates
  it is SKIP and no unit runs.
- **fresh**: ``produce_development_evidence`` directly, with the production
  gates. It never consults the consumer, so it always executes the unit; this
  is the fresh-execution cost, whatever the cache holds. It is the bound unit
  only, NOT a whole release pipeline.
- **production-consumer**: ``decide_development_evidence`` with the production
  gates: an interim check that production never SKIPs while any residual is
  open. Once residuals close it may SKIP; it is never the fresh-release cost.

Measured per sample: wall time of the harness-owned call, the process's own
and its children's CPU time (CPU time, NOT runner occupancy: it excludes I/O
and waits), unit executions and duplicates within the call, observer and unit
time, and unaccounted time. Runner occupancy is ``unknown``: no owned runner or
job interval exists for this in-process unit. Manual interventions are
``unknown`` unless the caller passes an explicit unattended attestation, which
is recorded verbatim and is an attestation, not an observation. Job counts are
of this one consumer-bound call, not of a whole pipeline. Any record is
``qualified: false``.

It lives outside production source on purpose: it calls the owner's public
entry points and passes gates, which the inactivity guard forbids in ``src``.
"""

from __future__ import annotations

import os
import statistics
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from literate_ai.adapters.development_evidence import (
    BoundUnitObserver,
    KeyPurposeGate,
    ResidualGate,
    decide_development_evidence,
    produce_development_evidence,
    production_key_purpose_gate,
    production_residual_gate,
    run_or_reuse_roadmap_unit,
)
from literate_ai.application.pinned_test_dispatch import DispatchAction

MEASUREMENT_SCHEMA = "literate-ai/development-evidence-cycle-measurement@1"
PATHS = ("cold", "warm", "fresh", "production-consumer")


@dataclass(frozen=True, slots=True)
class CycleSample:
    """One measured path invocation; times are seconds."""

    path: str
    action: str
    reason: str | None
    published: bool
    wall: float
    cpu_self: float
    cpu_children: float
    unit_runs: int
    observations: int
    unit_seconds: float
    observe_seconds: float

    @property
    def unaccounted(self) -> float:
        return max(0.0, self.wall - self.unit_seconds - self.observe_seconds)

    @property
    def duplicate_jobs(self) -> int:
        return max(0, self.unit_runs - 1)

    def to_dict(self) -> dict[str, object]:
        return {
            "path": self.path,
            "action": self.action,
            "reason": self.reason,
            "published": self.published,
            "wall_seconds": round(self.wall, 6),
            "cpu_self_seconds": round(self.cpu_self, 6),
            "cpu_children_seconds": round(self.cpu_children, 6),
            "runner_occupancy": "unknown",
            "unit_runs": self.unit_runs,
            "duplicate_jobs": self.duplicate_jobs,
            "observations": self.observations,
            "unit_seconds": round(self.unit_seconds, 6),
            "observe_seconds": round(self.observe_seconds, 6),
            "unaccounted_seconds": round(self.unaccounted, 6),
        }


class _Counted:
    """Wrap an observer or unit runner to count calls and time inside it."""

    def __init__(self, inner: BoundUnitObserver):
        self.inner = inner
        self.calls = 0
        self.seconds = 0.0

    def __call__(self, deadline, handoff):
        self.calls += 1
        start = time.perf_counter()
        try:
            return self.inner(deadline, handoff)
        finally:
            self.seconds += time.perf_counter() - start


def _cpu() -> tuple[float, float]:
    times = os.times()
    return (
        times.user + times.system,
        times.children_user + times.children_system,
    )


def measure_cycle_path(
    path: str,
    *,
    project_id: str,
    project_root: Path,
    observe: BoundUnitObserver,
    run_unit: BoundUnitObserver,
    configuration_path: Path,
    residual_gate: ResidualGate,
    key_purpose_gate: KeyPurposeGate,
    revision: Callable | None = None,
) -> CycleSample:
    """Run ONE path through the public ``run_or_reuse_roadmap_unit``."""

    if path not in PATHS:
        raise ValueError(f"unknown measurement path: {path}")
    observer, unit = _Counted(observe), _Counted(run_unit)
    extra = {} if revision is None else {"revision": revision}
    common = dict(
        project_id=project_id,
        project_root=Path(project_root),
        configuration_path=Path(configuration_path),
        residual_gate=residual_gate,
        key_purpose_gate=key_purpose_gate,
    )
    before = _cpu()
    start = time.perf_counter()
    if path == "fresh":
        production = produce_development_evidence(run_unit=unit, **extra, **common)
        action, reason = DispatchAction.RUN.value, production.reason
    elif path == "production-consumer":
        decision = decide_development_evidence(observe=observer, **common)
        production = None
        action, reason = decision.action.value, decision.reason
    else:
        run = run_or_reuse_roadmap_unit(
            observe=observer, run_unit=unit, **extra, **common
        )
        production = run.production
        action, reason = run.decision.action.value, run.decision.reason
        if production is not None and production.reason is not None:
            reason = production.reason
    wall = time.perf_counter() - start
    after = _cpu()
    return CycleSample(
        path=path,
        action=action,
        reason=reason,
        published=bool(production is not None and production.published),
        wall=wall,
        cpu_self=after[0] - before[0],
        cpu_children=after[1] - before[1],
        unit_runs=unit.calls,
        observations=observer.calls,
        unit_seconds=unit.seconds,
        observe_seconds=observer.seconds,
    )


def _summary(samples: list[CycleSample]) -> dict[str, object]:
    if not samples:
        return {"count": 0}
    walls = [item.wall for item in samples]
    return {
        "count": len(samples),
        "actions": sorted({item.action for item in samples}),
        "wall_median_seconds": round(statistics.median(walls), 6),
        "wall_min_seconds": round(min(walls), 6),
        "wall_max_seconds": round(max(walls), 6),
        "cpu_median_seconds": round(
            statistics.median(item.cpu_self + item.cpu_children for item in samples),
            6,
        ),
        "runner_occupancy": "unknown",
        "unit_runs": sum(item.unit_runs for item in samples),
        "duplicate_jobs": sum(item.duplicate_jobs for item in samples),
        "unaccounted_median_seconds": round(
            statistics.median(item.unaccounted for item in samples), 6
        ),
    }


def measure_development_evidence_cycle(
    *,
    project_id: str,
    project_root: Path,
    observe: BoundUnitObserver,
    run_unit: BoundUnitObserver,
    configuration_path: Path,
    residual_gate: ResidualGate,
    key_purpose_gate: KeyPurposeGate,
    gates: str,
    repetitions: int = 3,
    revision: Callable | None = None,
    context: dict[str, object] | None = None,
    unattended_attestation: str | None = None,
) -> dict[str, object]:
    """Measure cold once, then ``repetitions`` x (warm, fresh, production-consumer).

    ``gates`` must be ``"production"`` exactly when both supplied gates are the
    production gates; any other gate is recorded as ``"test"``. The cold path
    must start without evidence for the pin; its sample records the actual
    decision so a non-cold start is visible. The fresh and production-consumer
    paths always use the production gates.
    """

    production = (
        residual_gate is production_residual_gate
        and key_purpose_gate is production_key_purpose_gate
    )
    if gates not in ("test", "production") or (gates == "production") != production:
        raise ValueError("gates must truthfully name the supplied gates")
    if type(repetitions) is not int or not 1 <= repetitions <= 50:
        raise ValueError("repetitions must be between 1 and 50")
    if unattended_attestation is not None and (
        type(unattended_attestation) is not str or not unattended_attestation
    ):
        raise ValueError("an unattended attestation is a non-empty statement")
    common = dict(
        project_id=project_id,
        project_root=project_root,
        observe=observe,
        run_unit=run_unit,
        configuration_path=configuration_path,
        revision=revision,
    )
    supplied = dict(residual_gate=residual_gate, key_purpose_gate=key_purpose_gate)
    gated = dict(
        residual_gate=production_residual_gate,
        key_purpose_gate=production_key_purpose_gate,
    )
    samples = [measure_cycle_path("cold", **supplied, **common)]
    for _ in range(repetitions):
        samples.append(measure_cycle_path("warm", **supplied, **common))
        samples.append(measure_cycle_path("fresh", **gated, **common))
        samples.append(measure_cycle_path("production-consumer", **gated, **common))
    by_path = {path: [item for item in samples if item.path == path] for path in PATHS}
    summaries = {path: _summary(items) for path, items in by_path.items()}
    warm_skips = all(
        item.action == DispatchAction.SKIP.value and item.unit_runs == 0
        for item in by_path["warm"]
    )
    fresh_ran = all(
        item.unit_runs == 1 and item.observations == 0 for item in by_path["fresh"]
    )
    fresh_published_nothing = all(not item.published for item in by_path["fresh"])
    production_consumer_ran = all(
        item.action == DispatchAction.RUN.value and item.unit_runs == 0
        for item in by_path["production-consumer"]
    )
    cold_ran = by_path["cold"][0].action == DispatchAction.RUN.value
    saving = None
    if warm_skips and fresh_ran:
        fresh = summaries["fresh"]["wall_median_seconds"]
        warm = summaries["warm"]["wall_median_seconds"]
        saving = {
            "fresh_minus_warm_median_seconds": round(fresh - warm, 6),
            "warm_over_fresh_ratio": round(warm / fresh, 6) if fresh else None,
            "scope": "one bound-unit call; not a whole PR or release pipeline",
        }
    return {
        "schema": MEASUREMENT_SCHEMA,
        "gates": gates,
        "qualified": False,
        "not_qualified_because": (
            "measured under injected TEST gates; the production gates keep "
            "every decision RUN while any residual is open"
            if gates == "test"
            else "a production-gate measurement is qualification only on the "
            "assembled, independently qualified candidate"
        ),
        "runner_occupancy": "unknown: no owned runner or job interval exists "
        "for this in-process unit; cpu_* fields are CPU time only",
        "manual_interventions": (
            {"observed": "unknown", "attestation": None}
            if unattended_attestation is None
            else {"observed": "unknown", "attestation": unattended_attestation}
        ),
        "job_scope": "unit executions within one consumer-bound call",
        "context": dict(context or {}),
        "checks": {
            "cold_ran_fresh": cold_ran,
            "warm_skipped_without_unit_run": warm_skips,
            "fresh_executed_once_without_consulting_the_consumer": fresh_ran,
            "fresh_published_nothing_under_production_gates": (fresh_published_nothing),
            "production_consumer_ran": production_consumer_ran,
        },
        "summary": summaries,
        "saving": saving,
        "samples": [item.to_dict() for item in samples],
    }


__all__ = [
    "MEASUREMENT_SCHEMA",
    "PATHS",
    "CycleSample",
    "measure_cycle_path",
    "measure_development_evidence_cycle",
]

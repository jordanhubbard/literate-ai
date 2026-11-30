"""UNIT helper for the row-9 measurement (TEST-CACHE-001 row 9); NOT the row-9 harness.

Row 9 (docs/roadmap/pinned-test-dispatch.md) asks for cold, warm development
and fresh release paths of the whole PR and release flow, measured
separately: elapsed wall time, actual runner occupancy, duplicate jobs,
manual intervention and unknown time. This module measures only the one
reusable consumer (the bound roadmap unit), and labels every quantity for
what it is:

- **cold** / **warm**: ``run_or_reuse_roadmap_unit`` without and then with
  evidence for the pin.
- **fresh-unit**: ``produce_development_evidence`` with the production gates;
  it always executes the unit. It is NOT a fresh release.
- **production-consumer**: ``decide_development_evidence`` with the production
  gates.

Per sample:
- wall time of the call;
- sub-call intervals: each observer and unit FUNCTION call. These are not
  runner, job, cell or lease intervals;
- unknown time: wall minus the union of the sub-call intervals;
- CPU time;
- unit executions and duplicates within the call;
- events recorded into a ``ManualEventLog``, with coverage ``unknown`` because
  no provider, authentication or operator intervention point records into it.

``ci_job_intervals`` reads REAL job intervals from CI job metadata (the
GitHub Actions jobs document: ``started_at``/``completed_at`` per job). This
is a job-interval source for the full-scope measurement.

Still OPEN, so nothing here is row-9 evidence:
- a full-scope orchestration owner that drives the actual fresh-release and
  PR flow;
- intervention points wired into the log.
Every record is ``qualified: false``. Row-9 acceptance is the single combined
measurement on the frozen qualification candidate.

This module lives outside production source on purpose: it calls the owner's
public entry points and passes gates, which the inactivity guard forbids in
``src``.
"""

from __future__ import annotations

import os
import statistics
import threading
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

MEASUREMENT_SCHEMA = "literate-ai/development-evidence-cycle-measurement@2"
PATHS = ("cold", "warm", "fresh-unit", "production-consumer")


class ManualEventLog:
    """The record every manual or interactive event of a measured run goes to.

    Interactive providers, authentication prompts and operator callbacks call
    ``record``; the harness counts the events inside each sample's interval.
    """

    def __init__(self, clock: Callable[[], float] = time.monotonic):
        self._clock = clock
        self._lock = threading.Lock()
        self._events: list[tuple[float, str]] = []

    def record(self, kind: str) -> None:
        if type(kind) is not str or not kind:
            raise ValueError("a manual event names its kind")
        with self._lock:
            self._events.append((self._clock(), kind))

    def between(self, start: float, end: float) -> tuple[str, ...]:
        with self._lock:
            return tuple(kind for at, kind in self._events if start <= at <= end)


@dataclass(frozen=True, slots=True)
class CycleSample:
    """One measured path invocation; times are seconds."""

    path: str
    action: str
    reason: str | None
    published: bool
    wall: float
    intervals: tuple[tuple[str, float, float], ...]
    cpu_self: float
    cpu_children: float
    unit_runs: int
    observations: int
    manual_events: tuple[str, ...] | None

    @property
    def occupancy(self) -> float:
        """Length of the union of the owned job intervals."""
        total, end = 0.0, None
        for _job, start, stop in sorted(self.intervals, key=lambda item: item[1]):
            if end is None or start > end:
                total += stop - start
                end = stop
            elif stop > end:
                total += stop - end
                end = stop
        return total

    @property
    def unknown(self) -> float:
        return max(0.0, self.wall - self.occupancy)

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
            "subcall_occupancy_seconds": round(self.occupancy, 6),
            "subcall_intervals": [
                [job, round(start, 6), round(stop, 6)]
                for job, start, stop in self.intervals
            ],
            "unknown_seconds": round(self.unknown, 6),
            "cpu_self_seconds": round(self.cpu_self, 6),
            "cpu_children_seconds": round(self.cpu_children, 6),
            "unit_runs": self.unit_runs,
            "duplicate_jobs": self.duplicate_jobs,
            "observations": self.observations,
            "manual_events": (
                "unknown"
                if self.manual_events is None
                else {
                    "count": len(self.manual_events),
                    "kinds": list(self.manual_events),
                    "coverage": "unknown: no provider, authentication or "
                    "operator intervention point is wired to the log",
                }
            ),
        }


class _Job:
    """Wrap an observer or unit runner: one owned job interval per call."""

    def __init__(self, name: str, inner: BoundUnitObserver, origin: float):
        self.name = name
        self.inner = inner
        self.origin = origin
        self.intervals: list[tuple[str, float, float]] = []

    def __call__(self, deadline, handoff):
        start = time.perf_counter()
        try:
            return self.inner(deadline, handoff)
        finally:
            self.intervals.append(
                (self.name, start - self.origin, time.perf_counter() - self.origin)
            )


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
    manual_events: ManualEventLog | None = None,
) -> CycleSample:
    """Run ONE path through its public owner."""

    if path not in PATHS:
        raise ValueError(f"unknown measurement path: {path}")
    extra = {} if revision is None else {"revision": revision}
    common = dict(
        project_id=project_id,
        project_root=Path(project_root),
        configuration_path=Path(configuration_path),
        residual_gate=residual_gate,
        key_purpose_gate=key_purpose_gate,
    )
    before = _cpu()
    events_start = time.monotonic()
    start = time.perf_counter()
    observer = _Job("consumer-observation", observe, start)
    unit = _Job("unit-execution", run_unit, start)
    if path == "fresh-unit":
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
    events_end = time.monotonic()
    after = _cpu()
    return CycleSample(
        path=path,
        action=action,
        reason=reason,
        published=bool(production is not None and production.published),
        wall=wall,
        intervals=tuple(
            sorted(observer.intervals + unit.intervals, key=lambda i: i[1])
        ),
        cpu_self=after[0] - before[0],
        cpu_children=after[1] - before[1],
        unit_runs=len(unit.intervals),
        observations=len(observer.intervals),
        manual_events=(
            None
            if manual_events is None
            else manual_events.between(events_start, events_end)
        ),
    )


def _summary(samples: list[CycleSample]) -> dict[str, object]:
    if not samples:
        return {"count": 0}
    walls = [item.wall for item in samples]
    manual = [item.manual_events for item in samples]
    return {
        "count": len(samples),
        "actions": sorted({item.action for item in samples}),
        "wall_median_seconds": round(statistics.median(walls), 6),
        "wall_min_seconds": round(min(walls), 6),
        "wall_max_seconds": round(max(walls), 6),
        "subcall_occupancy_median_seconds": round(
            statistics.median(item.occupancy for item in samples), 6
        ),
        "unknown_median_seconds": round(
            statistics.median(item.unknown for item in samples), 6
        ),
        "cpu_median_seconds": round(
            statistics.median(item.cpu_self + item.cpu_children for item in samples),
            6,
        ),
        "unit_runs": sum(item.unit_runs for item in samples),
        "duplicate_jobs": sum(item.duplicate_jobs for item in samples),
        "manual_events_recorded": (
            "unknown"
            if any(item is None for item in manual)
            else sum(len(item) for item in manual)
        ),
        "manual_events_coverage": "unknown",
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
    manual_events: ManualEventLog | None = None,
) -> dict[str, object]:
    """Measure cold once, then ``repetitions`` x every other path, interleaved.

    ``gates`` must be ``"production"`` exactly when both supplied gates are the
    production gates; any other gate is recorded as ``"test"``. The cold path
    must start without evidence for the pin; its sample records the actual
    decision so a non-cold start is visible. The fresh-release and
    production-consumer paths always use the production gates.
    """

    production = (
        residual_gate is production_residual_gate
        and key_purpose_gate is production_key_purpose_gate
    )
    if gates not in ("test", "production") or (gates == "production") != production:
        raise ValueError("gates must truthfully name the supplied gates")
    if type(repetitions) is not int or not 1 <= repetitions <= 50:
        raise ValueError("repetitions must be between 1 and 50")
    if manual_events is not None and type(manual_events) is not ManualEventLog:
        raise ValueError("manual events come from a ManualEventLog")
    common = dict(
        project_id=project_id,
        project_root=project_root,
        observe=observe,
        run_unit=run_unit,
        configuration_path=configuration_path,
        revision=revision,
        manual_events=manual_events,
    )
    supplied = dict(residual_gate=residual_gate, key_purpose_gate=key_purpose_gate)
    gated = dict(
        residual_gate=production_residual_gate,
        key_purpose_gate=production_key_purpose_gate,
    )
    samples = [measure_cycle_path("cold", **supplied, **common)]
    for _ in range(repetitions):
        samples.append(measure_cycle_path("warm", **supplied, **common))
        samples.append(measure_cycle_path("fresh-unit", **gated, **common))
        samples.append(measure_cycle_path("production-consumer", **gated, **common))
    by_path = {path: [item for item in samples if item.path == path] for path in PATHS}
    summaries = {path: _summary(items) for path, items in by_path.items()}
    warm_skips = all(
        item.action == DispatchAction.SKIP.value and item.unit_runs == 0
        for item in by_path["warm"]
    )
    fresh_ran = all(
        item.unit_runs == 1 and item.observations == 0 for item in by_path["fresh-unit"]
    )
    cold_ran = by_path["cold"][0].action == DispatchAction.RUN.value
    saving = None
    if warm_skips and fresh_ran:
        fresh = summaries["fresh-unit"]["wall_median_seconds"]
        warm = summaries["warm"]["wall_median_seconds"]
        saving = {
            "fresh_unit_minus_warm_median_seconds": round(fresh - warm, 6),
            "warm_over_fresh_unit_ratio": round(warm / fresh, 6) if fresh else None,
            "scope": "one bound-unit call; not a whole PR or release pipeline",
        }
    return {
        "schema": MEASUREMENT_SCHEMA,
        "gates": gates,
        "qualified": False,
        "not_qualified_because": (
            "row-9 acceptance needs the single combined measurement on the "
            "frozen qualification candidate"
            + ("; measured under injected TEST gates" if gates == "test" else "")
        ),
        "manual_events_source": (
            "unknown: no ManualEventLog was supplied"
            if manual_events is None
            else "ManualEventLog supplied; coverage unknown: no intervention point "
            "is wired to it"
        ),
        "job_scope": "owned jobs within one consumer-bound call",
        "context": dict(context or {}),
        "checks": {
            "cold_ran_fresh": cold_ran,
            "warm_skipped_without_unit_run": warm_skips,
            "fresh_unit_executed_once_without_consulting_the_consumer": fresh_ran,
            "fresh_unit_published": [item.published for item in by_path["fresh-unit"]],
            "production_consumer_actions": [
                item.action for item in by_path["production-consumer"]
            ],
        },
        "summary": summaries,
        "saving": saving,
        "samples": [item.to_dict() for item in samples],
    }


def ci_job_intervals(document: dict) -> tuple[tuple[str, float, float], ...]:
    """Owned job intervals from a CI jobs document (GitHub Actions jobs API).

    Each completed job gives ``(name, start, end)`` in seconds since the
    earliest start. A job without both timestamps, or ending before it
    started, is refused: an interval is never invented.
    """

    from datetime import datetime

    jobs = document.get("jobs") if type(document) is dict else None
    if type(jobs) is not list or not jobs:
        raise ValueError("a CI jobs document lists its jobs")
    parsed = []
    for job in jobs:
        try:
            name = job["name"]
            start = datetime.fromisoformat(job["started_at"].replace("Z", "+00:00"))
            end = datetime.fromisoformat(job["completed_at"].replace("Z", "+00:00"))
        except (KeyError, TypeError, AttributeError, ValueError) as exc:
            raise ValueError("every CI job needs a name and both timestamps") from exc
        if type(name) is not str or end < start:
            raise ValueError("a CI job interval must not end before it starts")
        parsed.append((name, start, end))
    origin = min(start for _name, start, _end in parsed)
    return tuple(
        sorted(
            (
                (name, (start - origin).total_seconds(), (end - origin).total_seconds())
                for name, start, end in parsed
            ),
            key=lambda item: item[1],
        )
    )


__all__ = [
    "MEASUREMENT_SCHEMA",
    "PATHS",
    "CycleSample",
    "ManualEventLog",
    "ci_job_intervals",
    "measure_cycle_path",
    "measure_development_evidence_cycle",
]

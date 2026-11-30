"""Row 9 (TEST-CACHE-001) full-scope PR-cycle measurement, diagnostic only.

Reduces evidence that the existing owners already record into one honest account
per measured run (``cold``, ``warm`` or ``fresh-release``), and compares runs only
when every compared figure is measured:

* **Recorded intervals.** Process and step intervals come only from evidence-ledger
  nodes (``step_harness.run_step`` → ``evidence_ledger.record_subprocess`` and the
  ambient run), reduced by :func:`literate_ai.evidence_timing.summarize_timing`.
  Runner occupancy is that owner's ``runner_seconds``: the per-``runner_id`` union of
  real node intervals, or ``None`` whenever an identity or interval is missing.
* **Right censoring.** A node that started and has no recorded end is
  *right-censored*: its end is unknown. It is reported as unresolved, separately from
  measured occupancy, and is never closed with a cutoff, a deadline or the current
  time. A caller-supplied bound is accepted only as a labelled ``ESTIMATE``.
* **Lease versus slot sum.** A CI job lease (the job's own started/completed times)
  is a different quantity from the sum of the process slots inside it. Both are
  reported, side by side, and neither is ever substituted for the other.
* **Interventions.** Manual, provider, authentication and operator events are
  counted only at intervention points that are actually wired to record. An unwired
  point reports ``unknown`` coverage; an empty log at an unwired point is never an
  observed zero.
* **External job intervals.** Retained module-timing NDJSON (for example the CI
  diagnostics of artifact 15359987535) is reduced by the existing
  ``summarize_module_timing`` owner with its censoring preserved.
* **Fresh release.** The fresh-release run is a consumer of the real
  ``litai release qualify`` orchestration: :class:`QualificationObserver` receives the
  real platform x action matrix plan and each gate run it starts.

Nothing here admits, qualifies or closes anything: every report carries
``acceptance: "open"`` until the combined measurement is reviewed.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime

from .evidence_timing import summarize_module_timing, summarize_timing

SCHEMA = "literate-ai/row9-fullscope-measurement@1"
RUN_KINDS = frozenset({"cold", "warm", "fresh-release"})
ESTIMATE = "ESTIMATE"
# The operation step_harness.run_step records for one child process (a slot).
PROCESS_SLOT_OPERATIONS = frozenset({"release.step"})


def _timestamp(value: object) -> float | None:
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except (ValueError, OverflowError):
        return None
    return parsed.timestamp() if parsed.tzinfo is not None else None


# --- recorded node intervals ---------------------------------------------------------


def node_accounting(index: Mapping[str, object]) -> dict[str, object]:
    """Completed, right-censored and unknown nodes of one freshly reduced ledger."""

    completed: list[dict[str, object]] = []
    censored: list[dict[str, object]] = []
    unknown: list[dict[str, object]] = []
    for node in index.get("nodes") or ():
        if not isinstance(node, Mapping):
            unknown.append({"node_id": None, "reason": "invalid_node"})
            continue
        node_id = node.get("node_id")
        start = _timestamp(node.get("started_at"))
        end = _timestamp(node.get("ended_at"))
        base = {
            "node_id": node_id,
            "path": node.get("path"),
            "operation": node.get("operation"),
            "runner_id": node.get("runner_id"),
        }
        if start is None:
            unknown.append({**base, "reason": "missing_start"})
        elif end is None:
            # Started, no recorded exit: the end is unknown, not "now".
            censored.append(
                {
                    **base,
                    "started_at": node.get("started_at"),
                    "state": node.get("state"),
                    "duration_status": "right-censored; no recorded end",
                }
            )
        elif end < start:
            unknown.append({**base, "reason": "end_before_start"})
        else:
            completed.append({**base, "seconds": end - start})
    return {"completed": completed, "censored": censored, "unknown": unknown}


def process_slot_seconds(
    index: Mapping[str, object],
    operations: frozenset[str] = PROCESS_SLOT_OPERATIONS,
) -> float | None:
    """Sum of completed process-slot durations; ``None`` if any slot is unresolved."""

    accounting = node_accounting(index)
    slots = [
        item for item in accounting["completed"] if item["operation"] in operations
    ]
    unresolved = [
        item
        for item in accounting["censored"] + accounting["unknown"]
        if item.get("operation") in operations
    ]
    if unresolved:
        return None
    return sum(float(item["seconds"]) for item in slots)


# --- CI job leases -------------------------------------------------------------------


def job_leases(jobs: Sequence[Mapping[str, object]]) -> dict[str, object]:
    """CI runner/job leases from the provider's job metadata, censoring preserved.

    A lease is the job's own ``started_at``/``completed_at``; it is never derived
    from the process slots inside the job.
    """

    leases: list[dict[str, object]] = []
    censored: list[dict[str, object]] = []
    unknown: list[dict[str, object]] = []
    for job in jobs:
        identity = {
            "job_id": job.get("id"),
            "name": job.get("name"),
            "runner_name": job.get("runner_name"),
        }
        start = _timestamp(job.get("started_at"))
        end = _timestamp(job.get("completed_at"))
        if start is None:
            unknown.append({**identity, "reason": "missing_start"})
        elif end is None:
            censored.append(
                {
                    **identity,
                    "started_at": job.get("started_at"),
                    "status": job.get("status"),
                    "duration_status": "right-censored; no recorded completion",
                }
            )
        elif end < start:
            unknown.append({**identity, "reason": "end_before_start"})
        else:
            leases.append({**identity, "lease_seconds": end - start})
    resolved = not censored and not unknown
    return {
        "lease_seconds": (
            sum(float(item["lease_seconds"]) for item in leases) if resolved else None
        ),
        "completed_lease_seconds": sum(float(i["lease_seconds"]) for i in leases),
        "leases": leases,
        "censored": censored,
        "unknown": unknown,
    }


# --- external module-timing sources --------------------------------------------------


def external_module_timing(
    records: list[object],
    *,
    invocation: str,
    source: str,
    cutoff_bounds: Mapping[str, float] | None = None,
) -> dict[str, object]:
    """Reduce a retained module-timing log, keeping right-censored modules apart.

    ``cutoff_bounds`` (module -> seconds observed before an external cutoff) is an
    optional lower bound only; it is reported labelled ``ESTIMATE`` and never
    becomes a module duration.
    """

    summary = summarize_module_timing(records, invocation=invocation)
    completed, censored, not_started = [], [], []
    for row in summary["modules"]:
        offsets = row.get("offsets_seconds") or {}
        if row.get("elapsed_seconds") is not None:
            completed.append(
                {"module": row["module"], "seconds": row["elapsed_seconds"]}
            )
        elif offsets:
            entry = {
                "module": row["module"],
                "started_offset_seconds": offsets.get("setup_begin"),
                "duration_status": "right-censored; no recorded module end",
            }
            bound = (cutoff_bounds or {}).get(row["module"])
            if bound is not None:
                entry["lower_bound_seconds"] = {"value": bound, "label": ESTIMATE}
            censored.append(entry)
        else:
            not_started.append(row["module"])
    return {
        "source": source,
        "invocation": invocation,
        "coverage": summary["coverage"],
        "completed_module_seconds": sum(item["seconds"] for item in completed),
        "completed_modules": completed,
        "right_censored_modules": censored,
        "not_started_modules": not_started,
        "issues": summary["issues"],
    }


# --- interventions -------------------------------------------------------------------


@dataclass
class InterventionLog:
    """Manual/provider/auth/operator events at declared intervention points.

    Every point the measurement cares about is declared; only points whose
    recording is actually wired can report a count. Recording at an unwired point
    refuses, so a silent gap can never look like an observed zero.
    """

    declared: tuple[str, ...]
    wired: frozenset[str] = frozenset()
    events: list[dict[str, object]] = field(default_factory=list)

    def __post_init__(self) -> None:
        if not set(self.wired) <= set(self.declared):
            raise ValueError("a wired intervention point must be declared")

    def record(self, point: str, *, at: str, kind: str, detail: str = "") -> None:
        if point not in self.wired:
            raise ValueError(f"intervention point {point!r} is not wired to record")
        if _timestamp(at) is None:
            raise ValueError("intervention time must be an aware ISO timestamp")
        self.events.append({"point": point, "at": at, "kind": kind, "detail": detail})

    def coverage(self) -> dict[str, object]:
        points = {}
        for point in self.declared:
            if point in self.wired:
                points[point] = {
                    "coverage": "wired",
                    "count": sum(1 for event in self.events if event["point"] == point),
                }
            else:
                points[point] = {"coverage": "unknown", "count": None}
        unknown = [point for point, value in points.items() if value["count"] is None]
        return {
            "points": points,
            "total_observed": (
                None
                if unknown
                else sum(int(value["count"]) for value in points.values())
            ),
            "unknown_points": unknown,
            "events": list(self.events),
        }


# The intervention points of one PR cycle. Wiring each is an interface request to
# its owner (see track-row9/coordination.md); until then each reports unknown.
DEFAULT_INTERVENTION_POINTS = (
    "provider.coding-cli-auth",
    "provider.ci-dispatch",
    "operator.release-approval",
    "operator.rerun-or-retry",
    "operator.manual-repair",
)


# --- the fresh-release consumer ------------------------------------------------------


@dataclass
class QualificationObserver:
    """Consumer of the real ``litai release qualify`` orchestration.

    ``on_plan`` receives the real platform x action matrix plan the orchestrator
    computed; ``on_gate`` receives each gate run it started, with its evidence node.
    The observer only records; it never chooses or changes a tier.
    """

    plan: dict[str, object] | None = None
    gates: list[dict[str, object]] = field(default_factory=list)

    def on_plan(self, plan) -> None:
        to_dict = getattr(plan, "to_dict", None)
        if not callable(to_dict):
            raise TypeError("the observer takes the orchestrator's QualificationPlan")
        self.plan = to_dict()

    def on_gate(
        self, *, tier: str, action: str, platform: str | None, node_id: str | None
    ) -> None:
        self.gates.append(
            {"tier": tier, "action": action, "platform": platform, "node_id": node_id}
        )


# --- one measured run ---------------------------------------------------------------


def measure_run(
    kind: str,
    ledger: Mapping[str, object],
    *,
    jobs: Sequence[Mapping[str, object]] = (),
    interventions: InterventionLog | None = None,
    external: Sequence[Mapping[str, object]] = (),
    observer: QualificationObserver | None = None,
) -> dict[str, object]:
    """The honest account of one cold, warm or fresh-release run."""

    if kind not in RUN_KINDS:
        raise ValueError(f"run kind must be one of {sorted(RUN_KINDS)}")
    if kind == "fresh-release" and (observer is None or observer.plan is None):
        raise ValueError(
            "a fresh-release run is measured only as a consumer of the real "
            "qualification orchestration (its observer must hold the plan)"
        )
    timing = summarize_timing(ledger)
    accounting = node_accounting(ledger)
    leases = job_leases(jobs)
    log = interventions or InterventionLog(DEFAULT_INTERVENTION_POINTS)
    unresolved_runner_seconds = None if accounting["censored"] else 0.0
    return {
        "schema": SCHEMA,
        "kind": kind,
        "run_id": ledger.get("run_id"),
        # Measured occupancy: the owner's union of real intervals by runner, or None.
        "runner_occupancy_seconds": timing["runner_seconds"],
        "elapsed_seconds": timing["elapsed_seconds"],
        "process_slot_seconds": process_slot_seconds(ledger),
        "ci_job_lease": leases,
        "right_censored": {
            "nodes": accounting["censored"],
            "count": len(accounting["censored"]),
            # Unknown, never filled: the end of a censored interval is not recorded.
            "unresolved_seconds": unresolved_runner_seconds,
        },
        "unknown_nodes": accounting["unknown"],
        "interventions": log.coverage(),
        "external_job_intervals": list(external),
        "qualification": (
            {"plan": observer.plan, "gates": list(observer.gates)}
            if observer is not None
            else None
        ),
        "timing_issues": timing["issues"],
        "acceptance": "open",
    }


def compare_runs(cold: Mapping[str, object], warm: Mapping[str, object], fresh=None):
    """PR-cycle reduction, only from fully measured figures; otherwise unknown."""

    def resolved(run: Mapping[str, object] | None) -> bool:
        return bool(
            run is not None
            and run["runner_occupancy_seconds"] is not None
            and run["right_censored"]["count"] == 0
            and not run["unknown_nodes"]
            and run["interventions"]["total_observed"] is not None
        )

    reductions: dict[str, object] = {}
    if resolved(cold) and resolved(warm) and cold["runner_occupancy_seconds"]:
        reductions["warm_vs_cold_runner_occupancy"] = 1 - (
            warm["runner_occupancy_seconds"] / cold["runner_occupancy_seconds"]
        )
    else:
        reductions["warm_vs_cold_runner_occupancy"] = None
    return {
        "schema": SCHEMA,
        "reductions": reductions,
        "fresh_release_resolved": resolved(fresh) if fresh is not None else None,
        "open_reasons": [
            reason
            for reason, missing in (
                ("cold run unresolved", not resolved(cold)),
                ("warm run unresolved", not resolved(warm)),
                ("fresh-release run missing or unresolved", not resolved(fresh)),
            )
            if missing
        ],
        "acceptance": "open",
    }


__all__ = [
    "DEFAULT_INTERVENTION_POINTS",
    "ESTIMATE",
    "SCHEMA",
    "InterventionLog",
    "QualificationObserver",
    "compare_runs",
    "external_module_timing",
    "job_leases",
    "measure_run",
    "node_accounting",
    "process_slot_seconds",
]

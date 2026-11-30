"""Row 9 (TEST-CACHE-001) measurement and accounting, diagnostic only.

This is a measurement/accounting module. It does not integrate anything: the
end-to-end route (a reviewed cold/warm PR front door, the release-qualify observer
hook, runner identity on ledger nodes, wired intervention points) is open, and every
report says so (``integration: "open"``).

It reduces evidence that the existing owners already record into one honest account
per measured run (``cold``, ``warm`` or ``fresh-release``), and compares runs only
when they are comparable and every compared figure is measured:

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

* **Comparability.** A comparison needs owner-supplied identities for both runs
  (:class:`RunIdentity`: candidate head, pipeline and test-policy identity, selected
  scope, cell set, plan identity, run role). A missing or mismatched identity, or a
  timing issue that makes the interval set ambiguous, makes the result ``unknown``
  with an explicit reason code, never a number. Ledger ids never imply
  comparability.

Nothing here admits, qualifies or closes anything: every report carries
``acceptance: "open"`` until the combined measurement is reviewed.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime

from .evidence_timing import summarize_module_timing, summarize_timing

SCHEMA = "literate-ai/row9-fullscope-measurement@1"
# ``baseline`` is the existing uncached canonical run (for example today's
# documentation-check roadmap subgate); qualified cold and warm runs are compared
# against it, never only against each other.
RUN_KINDS = frozenset({"baseline", "cold", "warm", "fresh-release"})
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


QUALIFICATION_TIERS = ("local", "worker", "ci")
GATE_OUTCOMES = ("passed", "failed", "unavailable", "error")
# ``gate-call``: the time around a local or worker gate call. ``ci-wait``: the
# coordinator's WAIT on an observed CI run. Neither is a provider job lease;
# leases come only from GitHub job metadata (``job_leases``).
INTERVAL_KINDS = ("gate-call", "ci-wait")
RUN_OUTCOMES = ("passed", "failed")


@dataclass
class QualificationObserver:
    """Consumer of the real ``litai release qualify`` orchestration.

    It implements exactly the owner's published protocol
    (``project_releases.QualificationObserver``, "Owner routes 1-3"): ``on_plan``
    once with the real plan, ``on_gate`` once per finished gate, ``on_complete``
    last. The observer only records; it never chooses or changes a tier. The
    owner records every observer error (and sets ``qualification_observer_errors``
    even when ``on_complete`` is missing or fails); :meth:`report` treats every
    gate or run with an error as UNKNOWN.
    """

    plan: dict[str, object] | None = None
    gates: list[dict[str, object]] = field(default_factory=list)
    completion: dict[str, object] | None = None
    # Set by the owner, never by this consumer.
    qualification_observer_errors: tuple[dict[str, object], ...] = ()

    def on_plan(self, plan) -> None:
        to_dict = getattr(plan, "to_dict", None)
        if not callable(to_dict):
            raise TypeError("the observer takes the orchestrator's QualificationPlan")
        self.plan = to_dict()

    def on_gate(
        self,
        *,
        tier: str,
        action: str,
        platform: str | None,
        node_id: str | None,
        started_at: str,
        finished_at: str,
        outcome: str,
        interval_kind: str,
    ) -> None:
        self.gates.append(
            {
                "tier": tier,
                "action": action,
                "platform": platform,
                "node_id": node_id,
                "started_at": started_at,
                "finished_at": finished_at,
                "outcome": outcome,
                "interval_kind": interval_kind,
            }
        )

    def on_complete(
        self, *, outcome: str, observer_errors: tuple[dict[str, object], ...]
    ) -> None:
        self.completion = {
            "outcome": outcome,
            "observer_errors": tuple(observer_errors),
        }

    def _errors(self) -> list[dict[str, object]]:
        errors = list(self.qualification_observer_errors)
        if self.completion is not None:
            errors.extend(
                item
                for item in self.completion["observer_errors"]
                if item not in errors
            )
        return [dict(item) for item in errors]

    def report(self) -> dict[str, object]:
        """The observed qualification; UNKNOWN wherever an error or gap exists."""
        errors = self._errors()
        run_reasons = []
        if self.plan is None:
            run_reasons.append("plan_not_observed")
        if self.completion is None:
            run_reasons.append("completion_not_observed")
        elif self.completion["outcome"] not in RUN_OUTCOMES:
            run_reasons.append("completion_outcome_invalid")
        gates = []
        for gate in self.gates:
            reasons = []
            if gate["tier"] not in QUALIFICATION_TIERS:
                reasons.append("tier_invalid")
            if gate["outcome"] not in GATE_OUTCOMES:
                reasons.append("outcome_invalid")
            if gate["interval_kind"] not in INTERVAL_KINDS:
                reasons.append("interval_kind_invalid")
            elif gate["interval_kind"] != (
                "ci-wait" if gate["tier"] == "ci" else "gate-call"
            ):
                reasons.append("interval_kind_mismatch")
            for error in errors:
                if all(
                    error.get(name) == gate[name]
                    for name in ("tier", "action", "platform")
                    if name in error
                ):
                    reasons.append(f"observer_error:{error.get('method')}")
            gates.append(
                {
                    **gate,
                    "status": "unknown" if reasons else "observed",
                    "reasons": reasons,
                }
            )
        for error in errors:
            if "tier" not in error:
                run_reasons.append(f"observer_error:{error.get('method')}")
            elif not any(
                all(
                    error.get(name) == gate[name]
                    for name in ("tier", "action", "platform")
                    if name in error
                )
                for gate in self.gates
            ):
                # The gate's own callback failed: the gate ran but is unrecorded.
                gates.append(
                    {
                        **{
                            name: error.get(name)
                            for name in ("tier", "action", "platform")
                        },
                        "status": "unknown",
                        "reasons": [f"observer_error:{error.get('method')}"],
                    }
                )
        unknown_gates = [gate for gate in gates if gate["status"] == "unknown"]
        return {
            "plan": self.plan,
            "gates": gates,
            # The coordinator's waits on CI, labelled; never a provider job lease.
            "ci_wait_intervals": [
                {
                    "action": gate["action"],
                    "started_at": gate["started_at"],
                    "finished_at": gate["finished_at"],
                }
                for gate in self.gates
                if gate["interval_kind"] == "ci-wait"
            ],
            "outcome": None if self.completion is None else self.completion["outcome"],
            "observer_errors": errors,
            "status": "unknown" if run_reasons or unknown_gates else "observed",
            "reasons": run_reasons,
        }


# --- owner-supplied identities ------------------------------------------------------


@dataclass(frozen=True, slots=True)
class RunIdentity:
    """What one run measured, as its owners state it (never inferred from ledgers).

    ``candidate_head`` is the exact commit; ``pipeline_identity`` and
    ``test_policy_identity`` are the pipeline and test-policy identities the run
    executed under; ``scope_identity`` and ``cells`` are the selected scope and the
    exact cell set; ``plan_identity`` is the executed plan; ``role`` is the run kind.
    """

    role: str
    candidate_head: str
    pipeline_identity: str
    test_policy_identity: str
    scope_identity: str
    cells: tuple[str, ...]
    plan_identity: str

    def missing(self) -> list[str]:
        return [name for name in self.__dataclass_fields__ if not getattr(self, name)]

    def to_dict(self) -> dict[str, object]:
        return {
            **{name: getattr(self, name) for name in self.__dataclass_fields__},
            "cells": list(self.cells),
        }


# Fields two runs must share before their figures are comparable.
COMPARABLE_FIELDS = (
    "candidate_head",
    "pipeline_identity",
    "test_policy_identity",
    "scope_identity",
    "cells",
    "plan_identity",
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
    identity: RunIdentity | None = None,
) -> dict[str, object]:
    """The honest account of one cold, warm or fresh-release run.

    ``identity`` is supplied by the run's owners; without it the run is still
    accounted for but can never be compared.
    """

    if kind not in RUN_KINDS:
        raise ValueError(f"run kind must be one of {sorted(RUN_KINDS)}")
    if identity is not None and not isinstance(identity, RunIdentity):
        raise TypeError("identity must be a RunIdentity")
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
        "qualification": (observer.report() if observer is not None else None),
        "identity": identity.to_dict() if identity is not None else None,
        "timing_issues": timing["issues"],
        "integration": "open",
        "acceptance": "open",
    }


def comparability(
    first: Mapping[str, object] | None,
    second: Mapping[str, object] | None,
    *,
    roles: tuple[str, str],
) -> list[str]:
    """Reason codes that make two runs incomparable; empty when comparable."""

    reasons: list[str] = []
    for label, run, role in (("first", first, roles[0]), ("second", second, roles[1])):
        if run is None:
            reasons.append(f"{label}.missing_run")
            continue
        if run.get("kind") != role:
            reasons.append(f"{label}.role_mismatch")
        identity = run.get("identity")
        if not isinstance(identity, Mapping):
            reasons.append(f"{label}.missing_identity")
            continue
        if identity.get("role") != run.get("kind"):
            reasons.append(f"{label}.identity_role_mismatch")
        missing = [field for field in COMPARABLE_FIELDS if not identity.get(field)]
        reasons.extend(f"{label}.missing_{field}" for field in missing)
        if run.get("timing_issues"):
            reasons.append(f"{label}.timing_ambiguous")
        if run.get("runner_occupancy_seconds") is None:
            reasons.append(f"{label}.runner_occupancy_unknown")
        if run["right_censored"]["count"] or run.get("unknown_nodes"):
            reasons.append(f"{label}.intervals_unresolved")
        if run["interventions"]["total_observed"] is None:
            reasons.append(f"{label}.interventions_unknown")
    if not reasons:
        a, b = first["identity"], second["identity"]
        reasons.extend(
            f"identity_mismatch.{field}"
            for field in COMPARABLE_FIELDS
            if a.get(field) != b.get(field)
        )
    return reasons


def _reduction(base, run, roles) -> dict[str, object]:
    reasons = comparability(base, run, roles=roles)
    if not reasons and not base["runner_occupancy_seconds"]:
        reasons = ["first.zero_occupancy"]
    if reasons:
        return {"status": "unknown", "value": None, "reasons": reasons}
    return {
        "status": "measured",
        "value": 1
        - (run["runner_occupancy_seconds"] / base["runner_occupancy_seconds"]),
        "reasons": [],
    }


def _qualification_reasons(qualification) -> list[str]:
    """The fresh comparison's own reasons for an incomplete qualification.

    The observed orchestration is part of what a fresh-release run measures: any
    observer error, unobserved plan or completion, or unknown gate makes the
    comparison itself unknown, not merely labelled.
    """
    if not isinstance(qualification, Mapping):
        return ["fresh.qualification_not_observed"]
    if qualification.get("status") == "observed":
        return []
    reasons = ["fresh.qualification_unknown"]
    reasons.extend(
        f"fresh.qualification.{item}" for item in qualification.get("reasons", ())
    )
    for gate in qualification.get("gates", ()):
        if gate.get("status") != "observed":
            label = "/".join(
                str(gate.get(name)) for name in ("tier", "action", "platform")
            )
            reasons.append(f"fresh.qualification.gate_unknown:{label}")
    if qualification.get("observer_errors"):
        reasons.append(
            f"fresh.qualification.observer_errors:{len(qualification['observer_errors'])}"
        )
    return reasons


def compare_runs(
    baseline: Mapping[str, object] | None,
    cold: Mapping[str, object] | None,
    warm: Mapping[str, object] | None,
    fresh: Mapping[str, object] | None = None,
):
    """PR-cycle reduction against the uncached canonical baseline.

    Cold and warm qualified runs are each compared with the ``baseline`` run (the
    existing uncached canonical path), so mediation or provenance cost added to the
    qualified fresh path cannot manufacture a benefit. Any missing or mismatched
    owner identity, ambiguous timing or unresolved figure makes a result
    ``unknown`` with reason codes, never a number.
    """

    fresh_reasons = (
        ["fresh.missing_run"]
        if fresh is None
        else [
            reason.replace("second.", "fresh.")
            for reason in comparability(cold, fresh, roles=("cold", "fresh-release"))
            if reason.startswith("second.")
        ]
    )
    qualification = None if fresh is None else fresh.get("qualification")
    if fresh is not None:
        fresh_reasons.extend(_qualification_reasons(qualification))
    return {
        "schema": SCHEMA,
        "reductions": {
            "cold_vs_baseline_runner_occupancy": _reduction(
                baseline, cold, ("baseline", "cold")
            ),
            "warm_vs_baseline_runner_occupancy": _reduction(
                baseline, warm, ("baseline", "warm")
            ),
        },
        "fresh_release": {
            "status": "unknown" if fresh_reasons else "measured",
            "reasons": fresh_reasons,
            # Raw observed intervals and gates, kept as diagnostics only.
            "diagnostics": {"qualification": qualification},
        },
        "integration": "open",
        "acceptance": "open",
    }


__all__ = [
    "COMPARABLE_FIELDS",
    "DEFAULT_INTERVENTION_POINTS",
    "RunIdentity",
    "comparability",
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

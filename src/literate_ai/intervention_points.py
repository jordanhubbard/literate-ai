"""Recording of manual, provider, authentication and operator intervention points.

The row 9 measurement (``row9_measurement.InterventionLog``) counts interventions at
declared points. This owner names the points and records into an installed sink
from the call sites that actually exist. A point without a call site is not in
``WIRED_INTERVENTION_POINTS``, so its coverage is ``unknown``; an empty log is
never an observed zero.

Recording scope (exactly what a recording sees):
- the thread that entered ``recording_interventions``, and any thread whose
  context was copied from it (``contextvars.copy_context().run``, which the
  release orchestrator already uses for its worker-tier threads);
- nothing else. A plain thread, or any child process, does not see the
  recording.

Out-of-scope activity is never counted as zero:
- a wired point hit in this process outside the recording's context (for
  example a plain thread) marks that point UNKNOWN in every active recording;
- any child process reaped while the recording was active (observed through
  ``resource.getrusage(RUSAGE_CHILDREN)``) may have hit a point the recording
  cannot see, so every point becomes UNKNOWN for that run;
- a sink failure marks its point UNKNOWN. The operation itself is never
  changed by recording.

``InterventionRecording.coverage(base)`` applies these downgrades to the
measurement's own coverage document (``InterventionLog.coverage()``).
"""

from __future__ import annotations

import threading
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Protocol

INTERVENTION_POINTS: tuple[str, ...] = (
    "provider.coding-cli-auth",
    "provider.ci-dispatch",
    "operator.release-approval",
    "operator.rerun-or-retry",
    "operator.manual-repair",
)

# Points with a real call site (see each call of ``record_intervention``):
# - provider.coding-cli-auth: the coding CLI reports that authentication is
#   required (adapters/models/coding_cli.py), so an operator must log in;
# - operator.release-approval: the release CLI receives an explicit operator
#   authorization (``--authorize-external-write`` or ``--break-glass-reason``).
# Not wired, so ``unknown``:
# - provider.ci-dispatch: litai observes CI runs for the exact HEAD but never
#   dispatches one; CI is started by the operator's push, outside litai;
# - operator.rerun-or-retry and operator.manual-repair: the release CLI has no
#   rerun, retry or repair verb to record from.
WIRED_INTERVENTION_POINTS: frozenset[str] = frozenset(
    {"provider.coding-cli-auth", "operator.release-approval"}
)
RECORDING_SCOPE = (
    "the recording thread and threads entered through contextvars.copy_context; "
    "no plain thread and no child process"
)


class InterventionSink(Protocol):
    def record(self, point: str, *, at: str, kind: str, detail: str = "") -> None: ...


def _children_usage() -> tuple[float, ...] | None:
    try:
        import resource
    except ImportError:  # pragma: no cover - non-POSIX
        return None
    usage = resource.getrusage(resource.RUSAGE_CHILDREN)
    return (
        usage.ru_utime,
        usage.ru_stime,
        float(usage.ru_minflt),
        float(usage.ru_majflt),
        float(usage.ru_nvcsw),
        float(usage.ru_nivcsw),
    )


@dataclass(eq=False)
class InterventionRecording:
    """One active recording: its sink and why points are UNKNOWN."""

    sink: InterventionSink
    sink_errors: list[str] = field(default_factory=list)
    unknown_points: dict[str, str] = field(default_factory=dict)
    _children_at_start: tuple[float, ...] | None = None
    _children_at_end: tuple[float, ...] | None = None
    _closed: bool = False

    def _mark(self, point: str, reason: str) -> None:
        self.unknown_points.setdefault(point, reason)

    def children_ran(self) -> bool | None:
        """Whether any child process was reaped during the recording (None: unknown)."""

        end = self._children_at_end if self._closed else _children_usage()
        if self._children_at_start is None or end is None:
            return None
        return end != self._children_at_start

    def coverage(self, base: Mapping[str, object]) -> dict[str, object]:
        """``base`` (``InterventionLog.coverage()``) with every UNKNOWN applied."""

        points = {
            point: dict(value)
            for point, value in dict(base.get("points", {})).items()  # type: ignore[arg-type]
        }
        reasons = dict(self.unknown_points)
        children = self.children_ran()
        if children is not False:
            for point in points:
                reasons.setdefault(
                    point,
                    "child processes ran outside the recording scope"
                    if children
                    else "child-process activity could not be observed",
                )
        for point, reason in reasons.items():
            if point in points and points[point].get("count") is not None:
                points[point] = {"coverage": "unknown", "count": None, "reason": reason}
        unknown = [
            point for point, value in points.items() if value.get("count") is None
        ]
        return {
            **dict(base),
            "points": points,
            "unknown_points": unknown,
            "total_observed": (
                None
                if unknown
                else sum(int(value["count"]) for value in points.values())
            ),
            "recording_scope": RECORDING_SCOPE,
            "sink_errors": list(self.sink_errors),
        }


_ACTIVE: ContextVar[InterventionRecording | None] = ContextVar(
    "literate_ai_intervention_recording", default=None
)
_PROCESS_LOCK = threading.Lock()
_PROCESS_RECORDINGS: list[InterventionRecording] = []


@contextmanager
def recording_interventions(sink: InterventionSink) -> Iterator[InterventionRecording]:
    """Install ``sink`` for this block (see the module's recording scope)."""

    if not callable(getattr(sink, "record", None)):
        raise TypeError("an intervention sink has a record(point, *, at, kind) method")
    recording = InterventionRecording(sink, _children_at_start=_children_usage())
    token = _ACTIVE.set(recording)
    with _PROCESS_LOCK:
        _PROCESS_RECORDINGS.append(recording)
    try:
        yield recording
    finally:
        recording._children_at_end = _children_usage()
        recording._closed = True
        with _PROCESS_LOCK:
            _PROCESS_RECORDINGS.remove(recording)
        _ACTIVE.reset(token)


def record_intervention(point: str, *, kind: str, detail: str = "") -> None:
    """Record one event at a WIRED point into the active recording, if any.

    The timestamp is an aware UTC ISO time taken here. Outside any recording's
    context while one is active in this process, the point is marked UNKNOWN
    there instead. Calling it for an unwired point is a programming error.
    """

    if point not in WIRED_INTERVENTION_POINTS:
        raise ValueError(f"intervention point {point!r} is not wired")
    recording = _ACTIVE.get()
    if recording is None:
        with _PROCESS_LOCK:
            for other in _PROCESS_RECORDINGS:
                other._mark(point, "activity outside the recording's context")
        return
    at = datetime.now(UTC).isoformat()
    try:
        recording.sink.record(point, at=at, kind=kind, detail=detail)
    except Exception as exc:  # noqa: BLE001 - recording never changes the operation
        recording.sink_errors.append(f"{point}: {type(exc).__name__}: {exc}")
        recording._mark(point, "the sink failed to record an event")


__all__ = [
    "INTERVENTION_POINTS",
    "RECORDING_SCOPE",
    "WIRED_INTERVENTION_POINTS",
    "InterventionRecording",
    "InterventionSink",
    "record_intervention",
    "recording_interventions",
]

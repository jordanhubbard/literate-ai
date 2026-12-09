"""Row 9 front door: the roadmap-subgate verdict contract.

This module is the typed contract for one reviewed front door: the read-only
roadmap-dependency subgate (``scripts/check_roadmap_dependencies.py``) served
through the consumer's run-or-reuse operation. It never calls the consumer owner
itself: the script's ``_qualified`` (the one call site the inactivity guard
allows) passes in the owner's operation result, observer and bound unit, and only
when the operator-private configuration opts in. With no opt-in the script runs
the canonical check unchanged.

It decides one thing: what the subgate may report from the owner's result.

* **Verdict versus diagnostic.** A :class:`SubgateVerdict` is a valid, current and
  fresh PASS or FAIL. Anything else the operation observed is a
  :class:`DiagnosticOutcome`, which reports Unknown (exit 2). An outcome observed by
  a run whose evidence was not published is NOT automatically a verdict:
  ``published=False`` can mean that inputs or currentness were invalidated
  (``subject_changed``, ``project_context_changed`` and so on), not only that a
  cache write failed.
* **PASS.** A PASS is a verdict only when (a) the operation reused current trusted
  evidence (``SKIP``), (b) the fresh run's evidence was published (its owned final
  checks held), or (c) publication failed for a reviewed cache-only reason AND the
  owner's final owned currentness check held (``currentness == "current"``). That
  field does not exist on the frozen owner yet (proposed patch P1); without it,
  case (c) is a diagnostic, never a verdict.
* **FAIL.** A FAIL observed by the unit is reported and never retried, re-run or
  replaced by the canonical check. It is a verdict when it is the unit's own
  in-pass outcome (``unit_not_passed``); otherwise it is a diagnostic.
* **Canonical fallback.** The canonical in-process check runs only at the reviewed
  unsupported boundary: :class:`RunUnitGate` refused BEFORE any unit execution
  (platform, direct runtime or reviewed profile), and only under the operation's
  ORIGINAL remaining deadline. An expired deadline is Unknown.
* **No warm probe.** :class:`RunUnitGate` discovers and checks the toolchain only
  when the owner calls ``run_unit`` (a RUN). A reuse never calls it, so a warm
  decision makes no toolchain probe.
* **Routing.** :func:`routing_hint` is a presence/allowlist hint read through the
  owner's bootstrap reader of the operator-private ``development-evidence.json``.
  It grants nothing; the owner's full loader stays the only authority. With no
  enabled profile the subgate keeps today's canonical route.
"""

from __future__ import annotations

import sys
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

SCHEMA = "literate-ai/row9-roadmap-subgate@1"
CANONICAL_PASS_LINE = "Roadmap completion dependencies: acyclic"
EXIT_PASS = 0
EXIT_FAIL = 1
EXIT_UNKNOWN = 2
CONFIGURATION_FILE = "development-evidence.json"

_PREFIX = "development_evidence."

# Publication failures that say nothing about the observed outcome or the inputs
# it was observed on. Every other reason (and every unlisted one) is treated as a
# possible invalidation: fail closed. Proposed for review; see coordination.md.
CACHE_ONLY_REASONS = frozenset(
    _PREFIX + code
    for code in (
        "unconfigured",
        "key_purpose_unproven",
        "residual_open",
        "revision_unavailable",
    )
)
# The owner's code for a unit that observed a FAIL (no documents are issued).
UNIT_FAILED_REASON = _PREFIX + "unit_not_passed"
# Reasons with which RunUnitGate refuses BEFORE any unit execution: the reviewed
# unsupported boundary. Only these may lead to the canonical fallback.
REVIEWED_BOUNDARY_REASONS = frozenset(
    {
        "unsupported_platform",
        "runtime_mismatch:runtime_executable",
        "runtime_mismatch:implementation",
        "runtime_mismatch:version",
        "runtime_mismatch:cache_tag",
        "runtime_unlisted",
        "profile_unlisted",
        "target_profile_mismatch",
    }
)
GATE_REASON_PREFIX = "row9_gate:"
_INVALIDATION_MARKERS = (
    "changed",
    "stale",
    "moved",
    "written",
    "deadline_expired",
    "not_issued",
    "not_owned",
    "foreign",
    "retired",
    "quiescent",
    "reentrant",
)


def reason_class(reason: str | None) -> str:
    """``cache-only``, ``unit-failed``, ``invalidation`` or ``unclassified``."""
    if reason is None:
        return "none"
    if reason in CACHE_ONLY_REASONS:
        return "cache-only"
    if reason == UNIT_FAILED_REASON:
        return "unit-failed"
    if any(marker in reason for marker in _INVALIDATION_MARKERS):
        return "invalidation"
    return "unclassified"


# --- Resolutions -------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class SubgateVerdict:
    """A valid, current, fresh PASS or FAIL, with the basis that makes it one."""

    status: str
    code: str | None
    message: str | None
    basis: str

    def __post_init__(self) -> None:
        if self.status not in ("pass", "fail"):
            raise ValueError("a verdict is a pass or a fail")
        if (self.status == "fail") != (self.code is not None):
            raise ValueError("a fail verdict, and only a fail, carries a code")


@dataclass(frozen=True, slots=True)
class DiagnosticOutcome:
    """Not a verdict: reported as Unknown, never retried, never filled in.

    ``observed`` is whatever outcome the operation saw (or None), kept as a
    diagnostic. ``attempted`` says whether a unit execution was started.
    """

    reason: str
    attempted: bool
    observed: tuple[str, str | None, str | None] | None = None


@dataclass(frozen=True, slots=True)
class CanonicalFallback:
    """Run the canonical check once, under ``remaining_seconds`` of the original
    budget (None on the default, unconfigured route, which has no budget today)."""

    reason: str
    remaining_seconds: float | None


Resolution = SubgateVerdict | DiagnosticOutcome | CanonicalFallback


def _observed(result: Any) -> tuple[str, str | None, str | None] | None:
    if result is None:
        return None
    return (
        getattr(result, "status", None),
        getattr(result, "code", None),
        getattr(result, "message", None),
    )


# --- The RUN-only runtime gate ----------------------------------------------


@dataclass(frozen=True, slots=True)
class RunningInterpreter:
    """The direct runtime facts of THIS process (the canonical subgate's runtime).

    Launcher metadata (a virtual environment's ``bin/python``) is deliberately not
    part of it: the qualified unit runs the direct runtime, so only the direct
    runtime must match.
    """

    runtime_executable: str
    implementation: str
    version: str
    cache_tag: str | None

    @classmethod
    def current(cls) -> RunningInterpreter:
        return cls(
            runtime_executable=str(Path(sys.executable).resolve(strict=True)),
            implementation=sys.implementation.name,
            version=sys.version,
            cache_tag=sys.implementation.cache_tag,
        )


_RUNTIME_FIELDS = ("runtime_executable", "implementation", "version", "cache_tag")


def direct_runtime_reason(toolchain: Any, running: RunningInterpreter) -> str | None:
    """None when the toolchain's DIRECT runtime is the running interpreter."""
    for name in _RUNTIME_FIELDS:
        if getattr(toolchain, name, None) != getattr(running, name):
            return f"runtime_mismatch:{name}"
    return None


def reviewed_profile_reason(toolchain: Any) -> str | None:
    """None when the toolchain is a reviewed runtime with exactly one profile whose
    target is this toolchain's target. The owners decide; this only asks them."""
    from literate_ai.adapters.roadmap_runtime import select_supported_runtime
    from literate_ai.adapters.roadmap_unit import (
        roadmap_bound_unit_target_identity,
        roadmap_mediated_profile_target_identity,
    )
    from literate_ai.contracts.roadmap_unit import (
        mediated_consumer_profile_for_runtime,
    )

    runtime = select_supported_runtime(toolchain)
    if runtime is None:
        return "runtime_unlisted"
    if mediated_consumer_profile_for_runtime(runtime) is None:
        return "profile_unlisted"
    if roadmap_bound_unit_target_identity(
        toolchain
    ) != roadmap_mediated_profile_target_identity(runtime):
        return "target_profile_mismatch"
    return None


def default_toolchain_discovery(timeout_seconds: float):
    """The owner's discovery, pinned to the running interpreter's DIRECT runtime.

    The owner's ``_default_toolchain`` pins ``sys.executable``; under a virtual
    environment that is the launcher, and the launcher's metadata then enters the
    producer's subject so the zero-child consumer never matches it
    (``mediated_selection:subject_sections:toolchain``). The unit itself runs the
    direct runtime isolated (``-S -s``), so only the direct runtime is pinned.
    """
    from literate_ai.adapters.builders.python import (
        DEFAULT_PYTHON_VERSION_TIMEOUT_SECONDS,
        discover_python_toolchain,
    )

    return discover_python_toolchain(
        {},
        pinned_command=(RunningInterpreter.current().runtime_executable,),
        timeout_seconds=min(DEFAULT_PYTHON_VERSION_TIMEOUT_SECONDS, timeout_seconds),
    )


@dataclass(slots=True)
class RunUnitGate:
    """The owner's ``run_unit`` with a RUN-only, pre-execution runtime check.

    ``unit_for`` maps the discovered toolchain to the owner's REAL bound-unit
    callable (the caller passes the bridge's ``run_unit`` for that toolchain), so
    the unit never rediscovers the runtime. The gate calls it at most once, and
    only after the platform, the direct runtime and the reviewed profile all
    match; otherwise it refuses with a reviewed boundary reason and starts no
    unit. It is never called on a reuse, so a warm decision probes nothing.
    """

    unit_for: Callable[[Any], Callable[[Any, Any], Any]]
    discover: Callable[[float], Any] = default_toolchain_discovery
    running: Callable[[], RunningInterpreter] = RunningInterpreter.current
    profile_reason: Callable[[Any], str | None] = reviewed_profile_reason
    platform: str | None = None
    calls: int = 0
    toolchain_probes: int = 0
    started: bool = False
    boundary: str | None = None
    toolchain: Any = field(default=None, repr=False)

    def _refuse(self, reason: str):
        from literate_ai.adapters.development_evidence import (
            DevelopmentEvidenceUnknown,
        )

        self.boundary = reason
        return DevelopmentEvidenceUnknown(GATE_REASON_PREFIX + reason)

    def __call__(self, deadline, handoff):
        from literate_ai.contracts.roadmap_unit import SUPPORTED_PLATFORM

        self.calls += 1
        if self.calls != 1:
            raise self._refuse("called_twice")
        remaining = deadline.remaining()
        platform = sys.platform if self.platform is None else self.platform
        if platform != SUPPORTED_PLATFORM:
            raise self._refuse("unsupported_platform")
        from literate_ai.adapters.builders.python import BuildError

        self.toolchain_probes += 1
        try:
            toolchain = self.discover(remaining)
        except BuildError as exc:
            raise self._refuse(f"toolchain_unavailable:{exc.code}") from exc
        reason = direct_runtime_reason(toolchain, self.running())
        if reason is None:
            reason = self.profile_reason(toolchain)
        if reason is not None:
            raise self._refuse(reason)
        deadline.remaining()
        self.toolchain = toolchain
        unit = self.unit_for(toolchain)
        self.started = True
        return unit(deadline, handoff)


# --- Resolution of the owner's result ---------------------------------------


def _remaining(deadline) -> float | None:
    from literate_ai.adapters.development_evidence import DevelopmentEvidenceUnknown

    try:
        return deadline.remaining()
    except DevelopmentEvidenceUnknown:
        return None


def resolve(run: Any, gate: RunUnitGate, deadline) -> Resolution:
    """The subgate's resolution of one run-or-reuse result. Pure: no callback,
    probe, process or retry; it reads the owner's held result and the deadline."""
    decision = getattr(run, "decision", None)
    production = getattr(run, "production", None)
    action = getattr(getattr(decision, "action", None), "value", None)
    if action == "skip":
        if production is not None or gate.calls or decision.reason is not None:
            return DiagnosticOutcome("reuse_inconsistent", attempted=gate.started)
        return SubgateVerdict("pass", None, None, "reuse:trusted-current")
    if action != "run" or production is None:
        return DiagnosticOutcome("no_production", attempted=gate.started)
    if gate.calls > 1:
        return DiagnosticOutcome("run_unit_called_twice", attempted=True)
    result = production.result
    reason = production.reason
    observed = _observed(result)
    if result is None:
        if gate.started:
            return DiagnosticOutcome(reason or "unknown", attempted=True)
        if gate.boundary in REVIEWED_BOUNDARY_REASONS and reason == (
            _PREFIX + GATE_REASON_PREFIX + gate.boundary
        ):
            remaining = _remaining(deadline)
            if remaining is None:
                return DiagnosticOutcome(_PREFIX + "deadline_expired", attempted=False)
            return CanonicalFallback(gate.boundary, remaining)
        return DiagnosticOutcome(reason or "not_attempted", attempted=False)
    if not gate.started:
        return DiagnosticOutcome(
            "result_without_gate", attempted=False, observed=observed
        )
    status = observed[0]
    if status == "fail":
        if reason == UNIT_FAILED_REASON and production.documents is None:
            return SubgateVerdict("fail", observed[1], observed[2], "run:unit-failed")
        return DiagnosticOutcome(reason or "fail_unverified", True, observed)
    if status != "pass":
        return DiagnosticOutcome("outcome_unrecognised", True, observed)
    if production.published and reason is None:
        return SubgateVerdict("pass", None, None, "run:published")
    if reason in CACHE_ONLY_REASONS:
        currentness = getattr(production, "currentness", None)
        if currentness == "current":
            return SubgateVerdict("pass", None, None, f"run:cache-only:{reason}")
        return DiagnosticOutcome(
            f"currentness_unproven:{currentness or 'absent'}", True, observed
        )
    return DiagnosticOutcome(reason or "pass_unverified", True, observed)


def run_canonical_fallback(
    fallback: CanonicalFallback,
    canonical: Callable[[], None],
    deadline,
    *,
    failure: type[BaseException],
) -> Resolution:
    """Run the canonical check ONCE under the original remaining deadline.

    ``canonical`` raises ``failure`` (``RoadmapDependencyError``) on a fail. The
    check is in-process and not interruptible, so the deadline is checked before
    and after: an outcome that completes past the deadline is Unknown.
    """
    if fallback.remaining_seconds is not None and _remaining(deadline) is None:
        return DiagnosticOutcome(_PREFIX + "deadline_expired", attempted=False)
    try:
        canonical()
    except failure as exc:
        verdict = SubgateVerdict(
            "fail", exc.code, exc.message, f"canonical:{fallback.reason}"
        )
    else:
        verdict = SubgateVerdict("pass", None, None, f"canonical:{fallback.reason}")
    if fallback.remaining_seconds is not None and _remaining(deadline) is None:
        return DiagnosticOutcome(
            _PREFIX + "deadline_expired_during_fallback",
            attempted=False,
            observed=(verdict.status, verdict.code, verdict.message),
        )
    return verdict


def render(resolution: SubgateVerdict | DiagnosticOutcome) -> tuple[int, str, str]:
    """``(exit status, stdout, stderr)``; a verdict renders exactly as the
    canonical script does."""
    if isinstance(resolution, SubgateVerdict):
        if resolution.status == "pass":
            return EXIT_PASS, CANONICAL_PASS_LINE + "\n", ""
        return EXIT_FAIL, "", f"{resolution.code}: {resolution.message}\n"
    if isinstance(resolution, DiagnosticOutcome):
        detail = f"roadmap subgate: unknown ({resolution.reason})"
        if resolution.observed is not None:
            detail += f"; observed {resolution.observed[0]} (not a verdict)"
        return EXIT_UNKNOWN, "", detail + "\n"
    raise TypeError("a canonical fallback is run, not rendered")


# --- Routing hint -----------------------------------------------------------


@dataclass(frozen=True, slots=True)
class RoutingHint:
    """Whether the operator opted this host in. A hint only: it grants nothing."""

    engaged: bool
    reason: str
    profile: str | None = None


def routing_hint(path: Path | None = None) -> RoutingHint:
    """Read the owner's bootstrap profile reader; engaged only for a reviewed
    profile. Absent, disabled or invalid configuration keeps the canonical route.

    An absent file is answered from the same path the owner reads
    (``resolve_user_paths().config_root / "development-evidence.json"``) with
    one ``lexists``, before importing the owner's reader: the reader would
    return None for it too, so the unconfigured route stays light.
    """
    import os

    if path is None:
        from literate_ai.adapters.user_paths import resolve_user_paths

        path = Path(resolve_user_paths().config_root) / CONFIGURATION_FILE
    if os.name == "posix" and not os.path.lexists(path):
        return RoutingHint(False, "not_configured")
    from literate_ai.adapters.development_evidence_configuration import (
        DevelopmentEvidenceConfigurationError,
        read_development_evidence_profile,
    )
    from literate_ai.contracts.roadmap_unit import MEDIATED_CONSUMER_PROFILES

    try:
        held = read_development_evidence_profile(path=path)
    except DevelopmentEvidenceConfigurationError as exc:
        return RoutingHint(False, f"configuration_invalid:{exc}")
    if held is None:
        return RoutingHint(False, "not_configured")
    name = held[0]
    if name not in {item.name for item in MEDIATED_CONSUMER_PROFILES}:
        return RoutingHint(False, "profile_unreviewed", name)
    return RoutingHint(True, "profile_reviewed", name)


__all__ = [
    "CACHE_ONLY_REASONS",
    "CANONICAL_PASS_LINE",
    "EXIT_FAIL",
    "EXIT_PASS",
    "EXIT_UNKNOWN",
    "REVIEWED_BOUNDARY_REASONS",
    "SCHEMA",
    "UNIT_FAILED_REASON",
    "CanonicalFallback",
    "DiagnosticOutcome",
    "Resolution",
    "RoutingHint",
    "RunUnitGate",
    "RunningInterpreter",
    "SubgateVerdict",
    "default_toolchain_discovery",
    "direct_runtime_reason",
    "reason_class",
    "render",
    "resolve",
    "reviewed_profile_reason",
    "routing_hint",
    "run_canonical_fallback",
]

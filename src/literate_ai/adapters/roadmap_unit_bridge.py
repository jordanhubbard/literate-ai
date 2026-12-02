"""S4a/S4c bridge: the bound roadmap unit inside S4c's owned observation pass.

S4c (``development_evidence``) opens ONE project observation pass per operation
through ``outer_observation_pass`` and hands its ownership token, with the
operation's one deadline, to the observer it was given. ``BoundUnitBridge``
supplies those observers. Each runs the ORIGINAL S4a bound execution through
the internal outer-pass entry, which accepts exactly that token's frame instead
of refusing every pass and keeps every other S4a entry check.

The bridge returns a live ``BridgedBoundUnitObservation``: its documents are
the S4a objects themselves (never parsed from bytes), ``require_current`` makes
only owned local checks and recomputes the documents from the held state, and
``recheck_subject`` probes the current runtime once under the same deadline and
requires it to match. It grants nothing: the production residual gate of S4c
stays closed, so every result is Unknown and nothing is published or skipped.
No production code calls this module.

An observation with no observed outcome (re-entrant, expired, unsupported, an
unowned pass and so on) raises ``DevelopmentEvidenceUnknown``; S4c then reports
``result=None`` and ``fresh_roadmap_unit_fallback`` runs the existing fresh
runner under the same absolute deadline, or nothing once it has expired.
"""

from __future__ import annotations

import itertools
import os
import threading
import time
import weakref
from dataclasses import dataclass
from pathlib import Path

from literate_ai.contracts.roadmap_unit import (
    CONSTRUCTED_ENVIRONMENT,
    INTERPRETER_FLAGS,
    REQUIRED_OPEN_RESIDUALS,
)

from .builders.python import (
    BuildError,
    PythonExecutionSubject,
    held_descriptor_digest,
    open_held_file,
)
from .development_evidence import (
    NATIVE_RESIDUALS_PENDING_REVIEW,
    BoundUnitDocuments,
    DevelopmentEvidenceDeadline,
    DevelopmentEvidenceUnknown,
    issue_witnessed_subject_closure,
)
from .roadmap_unit import (
    OuterObservationPass,
    RoadmapOutcome,
    _bound_document_set,
    _bound_final_checks,
    _BoundUnknown,
    _outer_current_reason,
    _run_bound_in_outer_pass,
    observe_project_roadmap_unit,
)


def _unknown(reason: str) -> DevelopmentEvidenceUnknown:
    if reason == "deadline_expired":
        return DevelopmentEvidenceUnknown("deadline_expired")
    return DevelopmentEvidenceUnknown(f"bound_unit:{reason}")


def _require_deadline(deadline) -> DevelopmentEvidenceDeadline:
    if type(deadline) is not DevelopmentEvidenceDeadline:
        raise TypeError("the bridge needs the operation's DevelopmentEvidenceDeadline")
    return deadline


def _require_native_policy() -> None:
    # The pin folds the contract's policy; S4c gates on its own constant. They
    # must name the same residuals, or the observation is Unknown.
    if frozenset(REQUIRED_OPEN_RESIDUALS) != NATIVE_RESIDUALS_PENDING_REVIEW:
        raise _unknown("native_policy_mismatch")


# Original issuance of observations: serial -> the one object issued under it.
_ISSUED: weakref.WeakValueDictionary[int, BridgedBoundUnitObservation] = (
    weakref.WeakValueDictionary()
)
_SERIALS = itertools.count(1)
_ISSUE_KEY = object()


class BridgedBoundUnitObservation:
    """A live S4a bound observation held for one S4c operation.

    ``result`` is the bound child's actual outcome. ``documents`` is None
    unless it passed. The observation's state (closures, sealed archive, owned
    directory) lives until S4c retires the handoff.
    """

    __slots__ = (
        "__weakref__",
        "_built",
        "_documents",
        "_handoff",
        "_journal",
        "_pid",
        "_serial",
        "_state",
        "_thread",
        "reason",
    )

    def __init__(self, outcome, *, journal: bool, key: object = None) -> None:
        if key is not _ISSUE_KEY:
            raise TypeError("a bridged observation is issued only by the bridge")
        self._pid = os.getpid()
        self._thread = threading.get_ident()
        self._serial = next(_SERIALS)
        _ISSUED[self._serial] = self
        self._state = outcome.state
        self._built = outcome.built
        self._handoff = outcome.handoff
        self._journal = journal
        self.reason = outcome.reason
        self._documents = self._issue(self._built)

    def _issue(self, built) -> BoundUnitDocuments | None:
        if built.pin is None:
            return None
        documents = built.documents
        issued = BoundUnitDocuments(
            pin=built.pin,
            receipt=built.receipt,
            binding=built.binding,
            receipt_bytes=documents["R"],
            binding_bytes=documents["B"],
            manifests_bytes=documents["M"],
            subject_bytes=documents["S"],
            journal_bytes=documents["J"] if self._journal else None,
            consumer_contract=built.consumer,
            target=built.target,
            open_residuals=frozenset(built.open_residuals),
        )
        if not self._state.mediation:
            return issued
        # D61: a mediated run's documents carry the per-subject native closure
        # only when the bound authority verifies the final child's LIVE
        # witness for exactly S. Otherwise none is attached and both native
        # residuals stay in the production gate (fail closed).
        try:
            return issue_witnessed_subject_closure(
                issued,
                authority=self._state.authority,
                witness=getattr(self._state.final, "mediation_witness", None),
            )
        except DevelopmentEvidenceUnknown:
            return issued

    @property
    def documents(self) -> BoundUnitDocuments | None:
        return self._documents

    @property
    def result(self) -> RoadmapOutcome | None:
        return self._built.outcome

    @property
    def unknown(self) -> bool:
        return True

    @property
    def publication(self) -> str:
        return "disabled"

    def __copy__(self):
        raise TypeError("a bridged observation cannot be copied")

    def __deepcopy__(self, memo):
        raise TypeError("a bridged observation cannot be copied")

    def __reduce__(self):
        raise TypeError("a bridged observation cannot be serialized")

    def _require_live(self) -> None:
        """The ORIGINAL issued holder, in its own process and thread, still held."""
        if _ISSUED.get(self._serial) is not self:
            raise _unknown("observation_not_issued")
        if self._pid != os.getpid():
            raise _unknown("observation_foreign_process")
        if self._thread != threading.get_ident():
            raise _unknown("observation_foreign_thread")
        reason = self._handoff._custody_reason()
        if reason is not None:
            raise _unknown(reason)
        if self._handoff.state == "retired" or self._state.archive is None:
            raise _unknown("outer_pass_retired")

    def _remaining(self) -> float:
        """The ORIGINAL operation budget left, read through the held state."""
        try:
            return self._state.remaining()
        except _BoundUnknown as exc:
            raise _unknown(exc.reason) from exc

    def recheck_subject(self, *, deadline: DevelopmentEvidenceDeadline) -> None:
        """Probe the current runtime once; it must match the first subject.

        ``deadline`` must be the very deadline object this observation was
        issued under (identity, not equal values): a fresh or foreign deadline
        never restores budget. The original remaining budget is checked before
        any probe starts and again after it.
        """
        deadline = _require_deadline(deadline)
        self._require_live()
        state = self._state
        if deadline is not state.outer_deadline:
            raise _unknown("deadline_not_owned")
        reason = _outer_current_reason(self._handoff)
        if reason is not None:
            raise _unknown(reason)
        remaining = self._remaining()
        try:
            probe = state.toolchain.execution_subject(
                INTERPRETER_FLAGS,
                dict(CONSTRUCTED_ENVIRONMENT),
                cwd=state.owned,
                timeout_seconds=remaining,
                startup_archive=state.archive,
                direct_runtime=True,
            )
        except BuildError as exc:
            raise _unknown(f"subject_probe:{exc.code}") from exc
        if not isinstance(probe, PythonExecutionSubject):
            raise _unknown(f"subject_unsupported:{getattr(probe, 'reason', '')}")
        try:
            probe.require_matches(state.first_subject)
        except BuildError as exc:
            raise _unknown("subject_changed") from exc
        if os.listdir(state.owned):
            raise _unknown("working_directory_written")
        self._remaining()

    def require_inputs_current(self) -> None:
        """The held inputs' owned local checks only (ADR 0081): for an
        observation that issued no documents (a FAIL verdict), whose original
        capability is still its held bound state. Never a pin or a PASS."""
        self._require_live()
        _require_native_policy()
        try:
            _bound_final_checks(self._state, outer=self._handoff)
        except _BoundUnknown as exc:
            raise _unknown(exc.reason) from exc
        except BuildError as exc:
            raise _unknown(f"held:{exc.code}") from exc

    def require_current(self) -> None:
        """Owned local checks only: no process, resolver, provider or callback."""
        self._require_live()
        _require_native_policy()
        state = self._state
        try:
            _bound_final_checks(state, outer=self._handoff)
            for image in state.first_subject.native_images:
                # The digest owner reads time.monotonic; give it the same
                # remaining budget of the operation's deadline.
                limit = time.monotonic() + state.remaining()
                descriptor = open_held_file(image.path)
                try:
                    held_descriptor_digest(descriptor, image.file, deadline=limit)
                finally:
                    os.close(descriptor)
            rebuilt = _bound_document_set(state)
        except _BoundUnknown as exc:
            raise _unknown(exc.reason) from exc
        except BuildError as exc:
            raise _unknown(f"held:{exc.code}") from exc
        # Only the documents this observation issued, byte-identical to what the
        # held state derives now, are current: a substituted, forged or parsed
        # copy is refused.
        issued = self._documents
        if (
            self._built.pin is None
            or rebuilt.pin != self._built.pin
            or dict(rebuilt.documents) != dict(self._built.documents)
            or issued is None
            or issued.pin is not self._built.pin
            or issued.receipt is not self._built.receipt
            or issued.binding is not self._built.binding
            or issued != self._issue(rebuilt)
        ):
            raise _unknown("documents_not_issued")


@dataclass(frozen=True, slots=True)
class BoundUnitBridge:
    """The S4c ``observe``/``run_unit`` callables over the real S4a bound unit."""

    root: Path
    toolchain: object = None
    package_root: Path | None = None
    additional_queue: str | None = None
    # S4d-3 (inactive): run the bound unit under native-input mediation. The
    # default stays the reviewed unmediated bound unit.
    mediation: bool = False

    def _observe(self, deadline, handoff, *, journal: bool):
        deadline = _require_deadline(deadline)
        deadline.remaining()
        _require_native_policy()
        outcome = _run_bound_in_outer_pass(
            Path(self.root),
            handoff=handoff,
            deadline=deadline,
            additional_queue=self.additional_queue,
            toolchain=self.toolchain,
            package_root=self.package_root,
            mediation=self.mediation,
        )
        if outcome.built is None:
            raise _unknown(outcome.reason)
        observation = BridgedBoundUnitObservation(
            outcome, journal=journal, key=_ISSUE_KEY
        )
        deadline.remaining()
        return observation

    def run_unit(
        self, deadline: DevelopmentEvidenceDeadline, handoff: OuterObservationPass
    ) -> BridgedBoundUnitObservation:
        """Producer: the actual bound execution, with its diagnostic journal."""
        return self._observe(deadline, handoff, journal=True)

    def observe(
        self, deadline: DevelopmentEvidenceDeadline, handoff: OuterObservationPass
    ) -> BridgedBoundUnitObservation:
        """Consumer: the same bound execution; J is not part of consumption."""
        return self._observe(deadline, handoff, journal=False)


def fresh_roadmap_unit_fallback(
    result: RoadmapOutcome | None,
    *,
    root: Path,
    deadline: DevelopmentEvidenceDeadline,
    toolchain=None,
) -> RoadmapOutcome | None:
    """The bridged outcome, else the EXISTING fresh runner under the same deadline.

    With ``result`` None (the bound observation was Unknown with no outcome)
    the fresh runner runs once with the operation's absolute expiry on its
    clock; an expired deadline starts nothing and returns None (Unknown).
    """
    deadline = _require_deadline(deadline)
    if result is not None:
        return result
    try:
        remaining = deadline.remaining()
    except DevelopmentEvidenceUnknown:
        return None
    observation, _identity = observe_project_roadmap_unit(
        Path(root),
        toolchain=toolchain,
        timeout_seconds=remaining,
        clock=deadline.clock,
        deadline_monotonic=deadline.monotonic,
    )
    return observation.outcome


__all__ = [
    "BoundUnitBridge",
    "BridgedBoundUnitObservation",
    "fresh_roadmap_unit_fallback",
]

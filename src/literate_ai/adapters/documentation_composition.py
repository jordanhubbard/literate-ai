"""INACTIVE per-contract composition core for documentation authority (ADR 0081).

Pieces built here, all inactive (no production caller engages them):

* :func:`documentation_review_route`: the canonical-route guard. A composed
  route needs the resolved operation purpose ``development`` AND a reviewed
  composition profile. ``REVIEWED_COMPOSITION_PROFILES`` is empty, so every
  route is canonical; a ``release-fresh`` or default purpose never reads a
  development hint at all.
* :class:`IoLedger`: every actual open, read, listing, metadata observation,
  catalog lookup, launch and sign, by participant and phase. Nothing is
  excluded.
* :class:`OperationResourceScope`: ONE resource scope per composed operation.
  Each participant's ORIGINAL capability (its held closure) is adopted by
  identity, never copied, held through the final linearization point and
  released on every unwind path. Re-adopting a different object for the same
  participant (a replacement witness) refuses. The scope is not re-entrant.
* :class:`ParticipantOutcome`: issued ONLY by the scope, bound to its operation
  nonce. A caller-constructed PASS is refused.
* :func:`compose_participant_outcomes`: the in-process ``C_C`` entry.
* :func:`prepublication_boundary`: refuses a MIXED composition before anything
  is published and rechecks every held capability. It cannot make a later
  publication current: a published record is an exact-pin history.
* :func:`final_linearization`: the ONLY acceptance. It rechecks every held
  capability and checks the original deadline LAST. Without a reviewed
  composition TCB it never accepts.
* :func:`select_documentation_participant`: the ``P_D`` selection. With an
  owned stamp catalog it decides an unchanged ``P_D`` by ``lstat`` of exactly
  the catalogued coordinates: no open, read or listing of any ``P_D`` input.

Publication semantics (precise): no MIXED composition is ever published, and
no mixed or non-current composition is ever ACCEPTED. A composition that was
current at its pre-publication boundary can become non-current before or after
its rename; it remains a true exact-pin history for the pins it names, is never
presented as current, and the next operation derives new pins and misses. No
history is deleted and no transaction is claimed.
"""

from __future__ import annotations

import secrets
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Protocol

from literate_ai.contracts.documentation_composition import (
    APPROVED_COMPOSITION_TCB,
    COMPOSITION_SHARED_COORDINATES,
    DOCUMENTATION_COORDINATE,
    REVIEWED_COMPOSITION_PROFILES,
    ROADMAP_COORDINATE,
)
from literate_ai.operation_purpose import OperationPurpose, reuse_route_permitted

from .documentation_stamps import StampCatalog, verify_stamp_catalog

IO_KINDS = ("open", "read", "list", "stat", "catalog", "launch", "sign")
IO_PHASES = (
    "selection",
    "decision",
    "runtime",
    "currentness",
    "composition",
    "prepublication",
    "final",
    "fallback",
)
PARTICIPANTS = (ROADMAP_COORDINATE, DOCUMENTATION_COORDINATE)
COMPOSITION = "composition"
INPUT_OPEN_KINDS = frozenset({"open", "read", "list"})


class CompositionUnknown(Exception):
    """A distinct Unknown; never a verdict and never a fallback trigger."""

    def __init__(self, code: str) -> None:
        self.code = "documentation_composition." + code
        super().__init__(self.code)


# --- Route guard ------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class RouteDecision:
    composed: bool
    reason: str


def documentation_review_route(
    purpose: OperationPurpose,
    *,
    profile_hint: Callable[[], str | None] | None = None,
) -> RouteDecision:
    """Canonical unless purpose is ``development`` AND the profile is reviewed.

    The hint is consulted only for a resolved ``development`` purpose and only
    when some composition profile is reviewed; today none is.
    """

    if type(purpose) is not OperationPurpose:
        return RouteDecision(False, "purpose_unresolved")
    if not reuse_route_permitted(purpose):
        return RouteDecision(False, f"purpose:{purpose.value or 'canonical'}")
    if not REVIEWED_COMPOSITION_PROFILES:
        return RouteDecision(False, "composition_profile_unreviewed")
    name = None if profile_hint is None else profile_hint()
    if name not in REVIEWED_COMPOSITION_PROFILES:
        return RouteDecision(False, "composition_profile_not_configured")
    return RouteDecision(True, "composition_profile_reviewed")


# --- I/O ledger ---------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class IoEvent:
    participant: str
    phase: str
    kind: str
    coordinate: str
    amount: int


class IoLedger:
    """Every observation by participant and phase; nothing is excluded."""

    def __init__(self) -> None:
        self._events: list[IoEvent] = []

    def record(
        self, participant: str, phase: str, kind: str, coordinate: str, amount: int = 0
    ) -> None:
        if (
            participant not in (*PARTICIPANTS, COMPOSITION)
            or phase not in IO_PHASES
            or kind not in IO_KINDS
            or type(amount) is not int
            or amount < 0
        ):
            raise ValueError("io event outside the ledger contract")
        self._events.append(IoEvent(participant, phase, kind, coordinate, amount))

    def recorder(self, participant: str, phase: str) -> Callable[[str, str, int], None]:
        def record(kind: str, coordinate: str, amount: int) -> None:
            self.record(participant, phase, kind, coordinate, amount)

        return record

    @property
    def events(self) -> tuple[IoEvent, ...]:
        return tuple(self._events)

    def counts(self, participant: str, phase: str | None = None) -> dict[str, int]:
        result = {kind: 0 for kind in IO_KINDS}
        for event in self._events:
            if event.participant == participant and phase in (None, event.phase):
                result[event.kind] += 1
        return result

    def input_opens(self, participant: str, phase: str) -> tuple[IoEvent, ...]:
        return tuple(
            event
            for event in self._events
            if event.participant == participant
            and event.phase == phase
            and event.kind in INPUT_OPEN_KINDS
        )


# --- Operation resource scope ----------------------------------------------


class HeldCapability(Protocol):
    def require_unchanged(self) -> None: ...

    def release(self) -> None: ...


_OUTCOME_ISSUE = object()


@dataclass(frozen=True, slots=True)
class ParticipantOutcome:
    """An owner-issued participant outcome of ONE operation."""

    issue: object = field(repr=False, compare=False)
    operation: str
    participant: str
    consumer_contract: str
    pin: str
    status: str
    shared: tuple[tuple[str, str], ...]
    source: str
    detail: object = field(default=None, compare=False)

    def __post_init__(self) -> None:
        if self.issue is not _OUTCOME_ISSUE:
            raise TypeError("a participant outcome is issued by the operation scope")


class OperationResourceScope:
    """ONE composed operation's capabilities, held to the final linearization."""

    _active = False

    def __init__(self, *, ledger: IoLedger | None = None) -> None:
        self.operation = secrets.token_hex(16)
        self.ledger = IoLedger() if ledger is None else ledger
        self._held: dict[str, list[HeldCapability]] = {}
        self._order: list[tuple[str, HeldCapability]] = []
        self._entered = False
        self._closed = False
        self._derived: dict[str, str] = {}

    def __enter__(self) -> OperationResourceScope:
        if OperationResourceScope._active:
            raise CompositionUnknown("scope_reentered")
        if self._entered:
            raise CompositionUnknown("scope_reused")
        OperationResourceScope._active = True
        self._entered = True
        return self

    def __exit__(self, *_exc) -> None:
        self.release()

    def _require_open(self) -> None:
        if not self._entered or self._closed:
            raise CompositionUnknown("scope_not_open")

    def adopt(self, owner: str, capability: HeldCapability) -> HeldCapability:
        """Hold the ORIGINAL capability object; never a copy or replacement."""

        self._require_open()
        if owner not in (*PARTICIPANTS, "shared", COMPOSITION):
            raise CompositionUnknown("capability_owner_invalid")
        if not callable(getattr(capability, "require_unchanged", None)) or not callable(
            getattr(capability, "release", None)
        ):
            raise CompositionUnknown("capability_invalid")
        held = self._held.setdefault(owner, [])
        if any(item is capability for item in held):
            return capability
        if held and owner in PARTICIPANTS:
            raise CompositionUnknown("capability_replacement_refused")
        held.append(capability)
        self._order.append((owner, capability))
        return capability

    def holds(self, owner: str, capability: object) -> bool:
        return any(item is capability for item in self._held.get(owner, ()))

    def derive(self, participant: str, pin: str) -> None:
        """Record the pin THIS operation derived for a participant."""

        self._require_open()
        if participant not in PARTICIPANTS or type(pin) is not str or not pin:
            raise CompositionUnknown("pin_invalid")
        if self._derived.get(participant, pin) != pin:
            raise CompositionUnknown("pin_rederived")
        self._derived[participant] = pin

    def issue(
        self,
        *,
        participant: str,
        consumer_contract: str,
        pin: str,
        status: str,
        shared: Mapping[str, str],
        source: str,
        detail: object = None,
    ) -> ParticipantOutcome:
        """Issue an outcome for a pin this operation derived and still holds."""

        self._require_open()
        if participant not in PARTICIPANTS or not self._held.get(participant):
            raise CompositionUnknown("participant_not_held")
        if self._derived.get(participant) != pin:
            raise CompositionUnknown("pin_not_derived")
        if status not in ("pass", "fail") or source not in ("run", "reuse"):
            raise CompositionUnknown("outcome_invalid")
        if set(shared) != set(COMPOSITION_SHARED_COORDINATES):
            raise CompositionUnknown("shared_coordinates_incomplete")
        return ParticipantOutcome(
            _OUTCOME_ISSUE,
            self.operation,
            participant,
            consumer_contract,
            pin,
            status,
            tuple(sorted(shared.items())),
            source,
            detail,
        )

    def recheck(self, phase: str) -> None:
        """Recheck every held ORIGINAL capability, in adoption order."""

        self._require_open()
        for owner, capability in self._order:
            participant = owner if owner in PARTICIPANTS else COMPOSITION
            self.ledger.record(participant, phase, "stat", f"recheck:{owner}", 0)
            try:
                capability.require_unchanged()
            except Exception as exc:  # noqa: BLE001 - any change is not current
                raise CompositionUnknown(
                    f"{'participant' if owner in PARTICIPANTS else owner}"
                    f"_not_current:{owner}"
                ) from exc

    def release(self) -> None:
        """Release every capability once, by this scope, on every unwind path."""

        if self._closed:
            return
        self._closed = True
        if self._entered:
            OperationResourceScope._active = False
        failures = []
        for _owner, capability in reversed(self._order):
            try:
                capability.release()
            except Exception as exc:  # noqa: BLE001 - release every capability
                failures.append(exc)
        if failures:
            raise CompositionUnknown("release_failed") from failures[0]


# --- C_C, the boundaries and acceptance ---------------------------------------


@dataclass(frozen=True, slots=True)
class CompositionOutcome:
    operation: str
    status: str
    participants: tuple[tuple[str, str], ...]
    shared: tuple[tuple[str, str], ...]
    verdict_from: str | None = None


def compose_participant_outcomes(
    outcomes: Mapping[str, ParticipantOutcome],
    *,
    consumer_contracts: Mapping[str, str],
) -> CompositionOutcome:
    """The in-process ``C_C`` entry: owner-issued outcomes in, one outcome out.

    It reads no file, environment, clock or randomness. A participant FAIL is
    the verdict (first in participant order) and is never replaced.
    """

    if set(outcomes) != set(PARTICIPANTS) or set(consumer_contracts) != set(
        PARTICIPANTS
    ):
        raise CompositionUnknown("participants_invalid")
    operation = None
    for name in PARTICIPANTS:
        item = outcomes[name]
        if type(item) is not ParticipantOutcome or item.issue is not _OUTCOME_ISSUE:
            raise CompositionUnknown("outcome_not_issued")
        if (
            item.participant != name
            or item.consumer_contract != consumer_contracts[name]
        ):
            raise CompositionUnknown("outcome_contract_mismatch")
        operation = item.operation if operation is None else operation
        if item.operation != operation:
            raise CompositionUnknown("composition-snapshot-mismatch:operation")
    shared = outcomes[PARTICIPANTS[0]].shared
    if any(outcomes[name].shared != shared for name in PARTICIPANTS):
        raise CompositionUnknown("composition-snapshot-mismatch:shared")
    failed = next((n for n in PARTICIPANTS if outcomes[n].status == "fail"), None)
    return CompositionOutcome(
        operation,
        "fail" if failed else "pass",
        tuple((name, outcomes[name].pin) for name in PARTICIPANTS),
        shared,
        failed,
    )


@dataclass(frozen=True, slots=True)
class PublicationPermit:
    """Permission to publish ONE exact-pin composition record; not acceptance."""

    composition: CompositionOutcome


def prepublication_boundary(
    scope: OperationResourceScope, composition: CompositionOutcome
) -> PublicationPermit:
    """Refuse a MIXED composition before publication; recheck every capability.

    It narrows, but cannot close, the window before the rename: a record
    published after this boundary is an exact-pin history, never acceptance.
    """

    if type(composition) is not CompositionOutcome:
        raise CompositionUnknown("composition_invalid")
    if composition.operation != scope.operation:
        raise CompositionUnknown("composition-snapshot-mismatch:operation")
    if composition.status != "pass":
        raise CompositionUnknown("composition_not_publishable")
    if dict(composition.participants) != {
        name: scope._derived.get(name) for name in PARTICIPANTS
    }:
        raise CompositionUnknown("composition-snapshot-mismatch:pins")
    scope.recheck("prepublication")
    return PublicationPermit(composition)


@dataclass(frozen=True, slots=True)
class Accepted:
    composition: CompositionOutcome


def final_linearization(
    scope: OperationResourceScope,
    composition: CompositionOutcome,
    *,
    remaining: Callable[[], float],
) -> Accepted:
    """The ONLY acceptance: recheck every ORIGINAL capability, deadline LAST."""

    if type(composition) is not CompositionOutcome:
        raise CompositionUnknown("composition_invalid")
    if composition.operation != scope.operation:
        raise CompositionUnknown("composition-snapshot-mismatch:operation")
    if dict(composition.participants) != {
        name: scope._derived.get(name) for name in PARTICIPANTS
    }:
        raise CompositionUnknown("composition-snapshot-mismatch:pins")
    scope.recheck("final")
    accepted = Accepted(composition)
    if not APPROVED_COMPOSITION_TCB:
        raise CompositionUnknown("composition-contract-unreviewed")
    if remaining() <= 0:
        raise CompositionUnknown("deadline_expired")
    return accepted


# --- P_D selection ------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class OwnedStampCandidate:
    """The owned catalog entry for ``P_D``: its pin and its bound catalog.

    Production source: the ADR 0078 evidence index entry for (repository,
    ``C_D`` identity, runtime target) and the catalog object by CAS digest
    named in that entry's verified graph. Neither is wired while inactive.
    """

    pin: str
    catalog: StampCatalog
    catalog_identity: str


@dataclass(frozen=True, slots=True)
class ParticipantSelection:
    action: str
    reason: str
    pin: str | None = None


def select_documentation_participant(
    candidate: OwnedStampCandidate | None,
    anchors: Mapping[str, Path],
    *,
    ledger: IoLedger,
) -> ParticipantSelection:
    """Decide ``P_D`` with NO open, read or listing of any of its inputs.

    One ``catalog`` lookup (the owned candidate) and ``stat`` observations of
    exactly the catalogued coordinates are recorded. A miss, a racy or
    mismatched catalog, or any changed stamp is RUN (the unit then reads its
    inputs because the participant may have changed).
    """

    ledger.record(DOCUMENTATION_COORDINATE, "selection", "catalog", "stamp-candidate")
    if candidate is None:
        return ParticipantSelection("run", "no_candidate")
    if (
        type(candidate) is not OwnedStampCandidate
        or type(candidate.catalog) is not StampCatalog
        or candidate.catalog.identity != candidate.catalog_identity
    ):
        return ParticipantSelection("run", "candidate_invalid")
    verdict = verify_stamp_catalog(
        candidate.catalog,
        anchors,
        record=ledger.recorder(DOCUMENTATION_COORDINATE, "selection"),
    )
    if not verdict.current:
        return ParticipantSelection("run", verdict.reason)
    return ParticipantSelection("reuse_candidate", "stamps_equal", candidate.pin)


__all__ = [
    "IO_KINDS",
    "IO_PHASES",
    "Accepted",
    "CompositionOutcome",
    "CompositionUnknown",
    "IoEvent",
    "IoLedger",
    "OperationResourceScope",
    "OwnedStampCandidate",
    "ParticipantOutcome",
    "ParticipantSelection",
    "PublicationPermit",
    "RouteDecision",
    "compose_participant_outcomes",
    "documentation_review_route",
    "final_linearization",
    "prepublication_boundary",
    "select_documentation_participant",
]

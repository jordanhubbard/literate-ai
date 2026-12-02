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
* :class:`OperationResourceScope`: ONE resource scope per composed operation,
  active in a context variable (not re-entrant) and bound to the process and
  thread that entered it. Each participant's ORIGINAL capability (its held
  closure) is adopted by identity, never copied, held through the final
  linearization point and released on every unwind path. Re-adopting a
  different object for the same participant (a replacement witness) refuses.
* Records (:class:`ParticipantOutcome`, :class:`CompositionOutcome`,
  :class:`PublicationPermit`) follow the original-owner admission pattern:
  the live scope issues each one, keeps the exact object with a snapshot of
  its immutable facts, and admits only that object while it is live, in its
  own process and thread. A copy, a ``dataclasses.replace`` result, or a
  record of a foreign or closed scope is refused.
* :func:`compose_participant_outcomes`: the in-process ``C_C`` entry.
* :func:`prepublication_boundary`: refuses a MIXED composition before anything
  is published and rechecks every held capability. It cannot make a later
  publication current: a published record is an exact-pin history.
* :func:`final_linearization`: the ONLY acceptance. It rechecks every held
  capability, requires the exact ``C_C`` approval (contract identity,
  profile, and the TCB module digests of the current bytes) and checks the
  original deadline LAST. Every approval set is empty, so it never accepts.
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

import hashlib
import json
import os
import secrets
import threading
from collections.abc import Callable, Mapping
from contextvars import ContextVar
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

from literate_ai.contracts import documentation_composition_approval as approval
from literate_ai.contracts.documentation_composition import (
    COMPOSITION_PROFILE,
    COMPOSITION_TCB_MODULES,
    DOCUMENTATION_COORDINATE,
    REVIEWED_COMPOSITION_PROFILES,
    ROADMAP_COORDINATE,
    composition_contract_identity,
)
from literate_ai.contracts.identity import canonical_json_bytes
from literate_ai.operation_purpose import OperationPurpose, reuse_route_permitted

from .documentation_stamps import StampCatalog, verify_stamp_catalog

IO_KINDS = ("open", "read", "list", "stat", "catalog", "launch", "sign", "verify")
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

    def measured(
        self, participant: str, phase: str | None = None, *, prefix: str = ""
    ) -> dict[str, int | None]:
        """Counts of the operation meter's ACTUAL events (``os:`` coordinates).

        ``read`` is the attributed byte total, EXCLUDING the meter's own
        labelled cost (``observer_overhead``). It is None (UNAVAILABLE, never a
        usable 0) when any segment was unmeasured, and always None for a
        ``prefix`` query: the aggregate read names no path, so it cannot be
        attributed to one. ``prefix`` keeps only path events under it.
        """

        result: dict[str, int | None] = {kind: 0 for kind in IO_KINDS}
        unavailable = bool(prefix)
        for event in self._events:
            if (
                event.participant != participant
                or phase not in (None, event.phase)
                or not event.coordinate.startswith("os:")
            ):
                continue
            if event.kind == "read":
                if event.coordinate == "os:unmeasured":
                    unavailable = True
                elif event.coordinate.startswith("os:aggregate"):
                    result["read"] += event.amount
                continue
            if prefix and not event.coordinate[3:].startswith(prefix):
                continue
            result[event.kind] += 1
        if unavailable:
            result["read"] = None
        return result

    def observer_overhead(self, participant: str, phase: str | None = None) -> int:
        """The meter's own labelled read cost (kept apart from ``measured``)."""

        return sum(
            event.amount
            for event in self._events
            if event.participant == participant
            and phase in (None, event.phase)
            and event.coordinate == "os:observer-overhead"
        )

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


# The live composed operation of THIS execution context (not a class flag):
# the same non-reentrant pattern as the evidence owner's ``_exclusive``.
_ACTIVE_SCOPE: ContextVar[OperationResourceScope | None] = ContextVar(
    "literate_ai_documentation_composition_scope", default=None
)


class _NotCopyable:
    """Owner records are admitted by identity; a copy is never the original."""

    __slots__ = ()

    def __copy__(self):
        raise TypeError("an owner-issued record cannot be copied")

    def __deepcopy__(self, memo):
        raise TypeError("an owner-issued record cannot be copied")

    def __reduce_ex__(self, protocol):
        raise TypeError("an owner-issued record cannot be serialized")


@dataclass(frozen=True, slots=True, eq=False)
class ParticipantOutcome(_NotCopyable):
    """An owner-issued participant outcome of ONE live operation.

    Only :meth:`OperationResourceScope.issue` creates one, and the scope admits
    exactly that object (identity) with exactly its recorded facts. A copy,
    a ``dataclasses.replace`` result, or any record of another, closed or
    non-owning scope is refused, whatever its fields say.
    """

    operation: str
    participant: str
    consumer_contract: str
    pin: str
    status: str
    shared: tuple[tuple[str, str], ...]
    source: str
    # Coordinates this participant pinned that EVERY participant must also
    # have pinned (they lie inside the other's declared inputs).
    required: tuple[str, ...] = ()

    def facts(self) -> tuple:
        return (
            self.operation,
            self.participant,
            self.consumer_contract,
            self.pin,
            self.status,
            self.shared,
            self.source,
            self.required,
        )


@dataclass(frozen=True, slots=True, eq=False)
class CompositionOutcome(_NotCopyable):
    """The ``C_C`` result, issued and admitted by the same live scope."""

    operation: str
    status: str
    participants: tuple[tuple[str, str], ...]
    shared: tuple[tuple[str, str], ...]
    verdict_from: str | None = None

    def facts(self) -> tuple:
        return (
            self.operation,
            self.status,
            self.participants,
            self.shared,
            self.verdict_from,
        )


@dataclass(frozen=True, slots=True, eq=False)
class PublicationPermit(_NotCopyable):
    """Permission to publish ONE exact-pin composition record; not acceptance."""

    composition: CompositionOutcome


@dataclass(frozen=True, slots=True, eq=False)
class Accepted(_NotCopyable):
    composition: CompositionOutcome


class OperationResourceScope(_NotCopyable):
    """ONE composed operation's capabilities and records, held to the end.

    Admission follows the existing original-owner pattern: the scope keeps
    each record it issued, by identity, with a snapshot of its immutable
    facts, and admits a record only while the scope itself is live: entered,
    not closed, the ACTIVE scope of this execution context, in the process
    and thread that entered it.
    """

    __slots__ = (
        "operation",
        "ledger",
        "_seal",
        "_pid",
        "_thread",
        "_token",
        "_entered",
        "_closed",
        "_held",
        "_order",
        "_derived",
        "_outcomes",
        "_composition",
        "_permit",
    )

    def __init__(self, *, ledger: IoLedger | None = None) -> None:
        self.operation = secrets.token_hex(16)
        self.ledger = IoLedger() if ledger is None else ledger
        self._seal = None
        self._pid = None
        self._thread = None
        self._token = None
        self._entered = False
        self._closed = False
        self._held: dict[str, list[HeldCapability]] = {}
        self._order: list[tuple[str, HeldCapability]] = []
        self._derived: dict[str, str] = {}
        self._outcomes: dict[str, tuple[ParticipantOutcome, tuple]] = {}
        self._composition: tuple[CompositionOutcome, tuple] | None = None
        self._permit: PublicationPermit | None = None

    def __enter__(self) -> OperationResourceScope:
        if _ACTIVE_SCOPE.get() is not None:
            raise CompositionUnknown("scope_reentered")
        if self._entered:
            raise CompositionUnknown("scope_reused")
        self._entered = True
        self._seal = self
        self._pid = os.getpid()
        self._thread = threading.get_ident()
        self._token = _ACTIVE_SCOPE.set(self)
        return self

    def __exit__(self, *_exc) -> None:
        self.release()

    def _require_live(self) -> None:
        if (
            not self._entered
            or self._closed
            or self._seal is not self
            or _ACTIVE_SCOPE.get() is not self
            or self._pid != os.getpid()
            or self._thread != threading.get_ident()
        ):
            raise CompositionUnknown("scope_not_live")

    def adopt(self, owner: str, capability: HeldCapability) -> HeldCapability:
        """Hold the ORIGINAL capability object; never a copy or replacement."""

        self._require_live()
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

        self._require_live()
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
        required: tuple[str, ...] = (),
    ) -> ParticipantOutcome:
        """Issue ONE outcome per participant, for a derived pin still held."""

        self._require_live()
        if participant not in PARTICIPANTS or not self._held.get(participant):
            raise CompositionUnknown("participant_not_held")
        if participant in self._outcomes:
            raise CompositionUnknown("outcome_reissued")
        if self._derived.get(participant) != pin:
            raise CompositionUnknown("pin_not_derived")
        if status not in ("pass", "fail") or source not in ("run", "reuse"):
            raise CompositionUnknown("outcome_invalid")
        # The participant's shared-input snapshot: every project input
        # coordinate it pinned, by content identity (absent is "absent").
        if not isinstance(shared, Mapping) or any(
            type(key) is not str or not key or type(value) is not str or not value
            for key, value in shared.items()
        ):
            raise CompositionUnknown("shared_coordinates_invalid")
        if type(required) is not tuple or any(
            type(item) is not str or item not in shared for item in required
        ):
            raise CompositionUnknown("shared_required_invalid")
        outcome = ParticipantOutcome(
            self.operation,
            participant,
            consumer_contract,
            pin,
            status,
            tuple(sorted(shared.items())),
            source,
            tuple(sorted(set(required))),
        )
        self._outcomes[participant] = (outcome, outcome.facts())
        return outcome

    def _admit_outcome(self, participant: str, outcome: object) -> ParticipantOutcome:
        self._require_live()
        issued = self._outcomes.get(participant)
        if (
            issued is None
            or type(outcome) is not ParticipantOutcome
            or outcome is not issued[0]
            or outcome.facts() != issued[1]
            or outcome.operation != self.operation
        ):
            raise CompositionUnknown("outcome_not_issued")
        return outcome

    def _issue_composition(self, **values) -> CompositionOutcome:
        self._require_live()
        if self._composition is not None:
            raise CompositionUnknown("composition_reissued")
        composition = CompositionOutcome(self.operation, **values)
        self._composition = (composition, composition.facts())
        return composition

    def _admit_composition(self, composition: object) -> CompositionOutcome:
        self._require_live()
        issued = self._composition
        if (
            issued is None
            or type(composition) is not CompositionOutcome
            or composition is not issued[0]
            or composition.facts() != issued[1]
            or composition.operation != self.operation
        ):
            raise CompositionUnknown("composition_not_issued")
        if dict(composition.participants) != {
            name: self._derived.get(name) for name in PARTICIPANTS
        }:
            raise CompositionUnknown("composition-snapshot-mismatch:pins")
        return composition

    def recheck(self, phase: str) -> None:
        """Recheck every held ORIGINAL capability, in adoption order."""

        self._require_live()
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
        """Release every capability once, by this scope, on every unwind path.

        Only the ORIGINAL owner releases: the process, thread and execution
        context that entered the scope. A release from anywhere else (another
        thread, a forked child, another or copied context) is refused before
        anything changes, so the owner's scope stays live and its custody
        held; the owner's own unwind still releases everything exactly once.
        """

        if self._closed:
            return
        if self._entered and (
            self._pid != os.getpid()
            or self._thread != threading.get_ident()
            or _ACTIVE_SCOPE.get() is not self
        ):
            raise CompositionUnknown("scope_release_foreign")
        if self._token is not None:
            try:
                _ACTIVE_SCOPE.reset(self._token)
            except ValueError:
                # A copy of the owner's context: foreign, and nothing changed.
                raise CompositionUnknown("scope_release_foreign") from None
            self._token = None
        self._closed = True
        failures = []
        for _owner, capability in reversed(self._order):
            try:
                capability.release()
            except Exception as exc:  # noqa: BLE001 - release every capability
                failures.append(exc)
        if failures:
            raise CompositionUnknown("release_failed") from failures[0]


# --- C_C, the boundaries and acceptance ---------------------------------------


def compose_participant_outcomes(
    scope: OperationResourceScope,
    outcomes: Mapping[str, ParticipantOutcome],
    *,
    consumer_contracts: Mapping[str, str],
) -> CompositionOutcome:
    """The in-process ``C_C`` entry: admitted outcomes in, one outcome out.

    Each outcome must be the exact object the live ``scope`` issued, with its
    recorded facts. It reads no file, environment, clock or randomness. A
    participant FAIL is the verdict (first in participant order) and is never
    replaced.
    """

    if type(scope) is not OperationResourceScope:
        raise CompositionUnknown("scope_invalid")
    if set(outcomes) != set(PARTICIPANTS) or set(consumer_contracts) != set(
        PARTICIPANTS
    ):
        raise CompositionUnknown("participants_invalid")
    admitted = {
        name: scope._admit_outcome(name, outcomes[name]) for name in PARTICIPANTS
    }
    for name in PARTICIPANTS:
        if admitted[name].consumer_contract != consumer_contracts[name]:
            raise CompositionUnknown("outcome_contract_mismatch")
    # COMPLETE shared coverage. A coordinate a participant marks REQUIRED lies
    # inside every other participant's declared inputs, so each must name it:
    # an omission is Unknown, never an agreement. An absence ("absent") agrees
    # only with an absence or an omission. Every coordinate BOTH name must be
    # equal, and an empty intersection never composes.
    failed = next((n for n in PARTICIPANTS if admitted[n].status == "fail"), None)
    if failed is not None:
        # A participant FAIL is the verdict (never replaced): no agreement is
        # claimed, so no snapshot is compared; the final linearization still
        # rechecks every original capability before it is accepted.
        return scope._issue_composition(
            status="fail",
            participants=tuple((name, admitted[name].pin) for name in PARTICIPANTS),
            shared=(),
            verdict_from=failed,
        )
    snapshots = [dict(admitted[name].shared) for name in PARTICIPANTS]
    required = sorted({key for name in PARTICIPANTS for key in admitted[name].required})
    for key in required:
        values = [item.get(key) for item in snapshots]
        present = [value for value in values if value not in (None, "absent")]
        if "absent" in values:
            if present:
                raise CompositionUnknown("composition-snapshot-mismatch:shared")
            continue
        if None in values:
            raise CompositionUnknown(f"composition-snapshot-incomplete:{key}")
    common = sorted(set(snapshots[0]).intersection(*snapshots[1:]))
    if any(item[key] != snapshots[0][key] for item in snapshots for key in common):
        raise CompositionUnknown("composition-snapshot-mismatch:shared")
    if not [key for key in common if snapshots[0][key] != "absent"]:
        raise CompositionUnknown("composition-snapshot-empty")
    shared = tuple((key, snapshots[0][key]) for key in common)
    return scope._issue_composition(
        status="pass",
        participants=tuple((name, admitted[name].pin) for name in PARTICIPANTS),
        shared=shared,
        verdict_from=None,
    )


def prepublication_boundary(
    scope: OperationResourceScope, composition: CompositionOutcome
) -> PublicationPermit:
    """Refuse a MIXED composition before publication; recheck every capability.

    It narrows, but cannot close, the window before the rename: a record
    published after this boundary is an exact-pin history, never acceptance.
    """

    if type(scope) is not OperationResourceScope:
        raise CompositionUnknown("scope_invalid")
    composition = scope._admit_composition(composition)
    if composition.status != "pass":
        raise CompositionUnknown("composition_not_publishable")
    scope.recheck("prepublication")
    scope._require_live()
    if scope._permit is None:
        scope._permit = PublicationPermit(composition)
    return scope._permit


def _module_digest(
    name: str, record: Callable[[str, str, int], None] | None = None
) -> str:
    """The digest of a TCB module's CURRENT bytes; the open and read are charged."""

    import importlib.util

    spec = importlib.util.find_spec(name)
    if spec is None or not spec.origin:
        raise CompositionUnknown("composition-contract-unreviewed")
    with open(spec.origin, "rb") as handle:
        if record is not None:
            record("open", f"tcb:{name}", 0)
        content = handle.read()
    if record is not None:
        record("read", f"tcb:{name}", len(content))
    return "sha256:" + hashlib.sha256(content).hexdigest()


def composition_contract_approved(
    *,
    record: Callable[[str, str, int], None] | None = None,
) -> bool:
    """The exact ``C_C`` approval, from an EXTERNAL reviewed artifact only.

    True only when ``documentation_composition_approval.REVIEWED_TCB_APPROVALS``
    (a module OUTSIDE the TCB, so recording digests never changes the TCB
    bytes) holds an artifact whose exact bytes are canonical and which names:
    the approval schema; the exact composition contract identity; the
    reviewed profile; every TCB module, in order, with the digest of its
    CURRENT bytes; and a non-empty provenance review. Nothing a TCB module
    defines (for example an in-file approval set) is ever read, and no caller,
    file or environment can supply an artifact. The set is EMPTY: False.
    """

    if approval.APPROVAL_MODULE in COMPOSITION_TCB_MODULES:
        return False  # pragma: no cover - a self-referential approval
    if COMPOSITION_PROFILE not in REVIEWED_COMPOSITION_PROFILES:
        return False
    artifacts = approval.REVIEWED_TCB_APPROVALS
    if type(artifacts) is not tuple:
        return False
    current: tuple[tuple[str, str], ...] | None = None
    for raw in artifacts:
        try:
            document = json.loads(raw)
            if (
                type(raw) is not bytes
                or type(document) is not dict
                or canonical_json_bytes(document) != raw
                or set(document)
                != {"schema", "contract", "profile", "tcb", "provenance"}
                or document["schema"] != approval.APPROVAL_SCHEMA
                or document["contract"] != composition_contract_identity()
                or document["profile"] != COMPOSITION_PROFILE
                or type(document["provenance"]) is not dict
                or set(document["provenance"]) != {"review"}
                or type(document["provenance"]["review"]) is not str
                or not document["provenance"]["review"].strip()
            ):
                continue
            rows = document["tcb"]
            # The exact pair shape BEFORE unpacking: [module, "sha256:<hex>"],
            # strings only, every module once, in the TCB order.
            if type(rows) is not list or any(
                type(row) is not list
                or len(row) != 2
                or type(row[0]) is not str
                or type(row[1]) is not str
                for row in rows
            ):
                continue
            tcb = tuple((row[0], row[1]) for row in rows)
        except (ValueError, TypeError, KeyError):
            continue
        if tuple(name for name, _digest in tcb) != COMPOSITION_TCB_MODULES:
            continue
        if current is None:
            current = tuple(
                (name, _module_digest(name, record)) for name in COMPOSITION_TCB_MODULES
            )
        if tcb == current:
            return True
    return False


def final_linearization(
    scope: OperationResourceScope,
    composition: CompositionOutcome,
    *,
    remaining: Callable[[], float],
) -> Accepted:
    """The ONLY acceptance: recheck every ORIGINAL capability, deadline LAST.

    A PASS or a participant FAIL verdict is accepted only through the exact
    ``C_C`` approval; the composition must be the live scope's own record.
    """

    if type(scope) is not OperationResourceScope:
        raise CompositionUnknown("scope_invalid")
    composition = scope._admit_composition(composition)
    scope.recheck("final")
    if not composition_contract_approved(
        record=scope.ledger.recorder(COMPOSITION, "final")
    ):
        raise CompositionUnknown("composition-contract-unreviewed")
    accepted = Accepted(composition)
    scope._require_live()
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
    "composition_contract_approved",
    "documentation_review_route",
    "final_linearization",
    "prepublication_boundary",
    "select_documentation_participant",
]

"""INACTIVE development-evidence producer and consumer for the bound roadmap unit.

This owner signs, stores, publishes and consumes same-operator development
evidence for exactly one consumer: the bound roadmap semantic unit (S4a). It is
built inactive. Publication and SKIP happen only when the residual gate is
empty, and the production gate always contains the native residuals that remain
open until a separately reviewed mechanism closes them (S4d), so in production
every decision is a fresh RUN and nothing is signed, written or published. A
second, independent gate requires a held, validated purpose-bound key document
(same-operator assumption; not proof of key origin) and names
``development-key-purpose-isolation-unproven`` otherwise, so closing the native
residuals alone cannot enable reuse with an unvalidated key. No production code
passes another native gate; tests inject both gates explicitly.
See ADR 0078.

Producer order: entry guard and deadline; open the project observation pass; run
the bound unit and build its documents once; refuse while residuals are open;
read the revision and the held configuration; sign the run and every locator;
verify the complete retained graph over a staging store; leave the pass; final
local checks A with a pure recheck; commit the CAS objects; stage and fsync the
index entry (and, for a configured mediated profile, the zero-child selection
hint); read back; repeat the owned local checks; then sample the clock,
recheck trust and retention over held bytes, check the deadline, rename the
hint and perform the single owned index rename. Nothing effectful follows that
rename.

Consumer order: the session collects the bound runtime observation and derives
the pin from it before dispatch; ``lookup`` performs every effectful read,
second runtime check and graph verification; ``require_current`` leaves the
pass, repeats the owned local checks, recomputes the binding, samples the clock,
rechecks over held bytes and checks the deadline, and only then returns. Each
decision uses fresh, empty markers and clears progress on every miss, so a miss
always runs the complete unit. The host wall clock is trusted across processes.
"""

from __future__ import annotations

import hashlib
import re
import secrets
import shutil
import time
from collections.abc import Callable
from contextlib import ExitStack, contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Protocol

from literate_ai._atomic_publication import _scoped_atomic_writer
from literate_ai.application.evidence_resolution import ConfiguredEvidenceResolver
from literate_ai.application.evidence_verification import (
    recheck_retained_evidence_graph,
    verify_retained_evidence_graph,
)
from literate_ai.application.pinned_test_dispatch import (
    DispatchAction,
    MemoryMarkerStore,
    Pin,
    PinDispatchError,
    PinDispatchService,
    PinKind,
    PinMarker,
    ScheduledPin,
    pin_plan_identity,
    tested_pin_binding_identity,
)
from literate_ai.contracts.blobs import BlobRef
from literate_ai.contracts.identity import ContentIdentity, canonical_json_bytes
from literate_ai.contracts.testing import (
    TESTED_PIN_BINDING_SUBJECT_PIN,
    ProjectTestReceipt,
    TestedPinBinding,
    require_tested_pin_binding,
)
from literate_ai.projects import (
    _MANIFEST_DECLARATION_METADATA,
    _PROJECT_OBSERVATION_PASS,
    ProjectError,
)
from literate_ai.security.evidence.checks import EvidenceTrustError
from literate_ai.security.evidence.dsse import DsseEnvelope, DsseError
from literate_ai.security.evidence.graph import (
    EvidenceRunRequirement,
    EvidenceVerificationState,
)
from literate_ai.security.evidence.records import (
    DSSE_MEDIA_TYPE,
    DerivationRun,
    EvidenceArtifact,
    EvidenceLocator,
    EvidenceRunContext,
)
from literate_ai.security.evidence.retention import SignedEvidenceRetention
from literate_ai.security.evidence.statements import (
    STATEMENT_MEDIA_TYPE,
    EvidenceStatement,
    EvidenceStatementError,
)
from literate_ai.security.evidence.storage import (
    EvidenceNotFoundError,
    EvidenceStorageError,
    verify_evidence_bytes,
)
from literate_ai.security.evidence.trust import RunEvidenceExpectation

from .bounded_role_observation import current_role_observation
from .builders._process import run_bounded_process
from .builders.python import BuildError
from .development_evidence_configuration import (
    DevelopmentEvidenceConfigurationError,
    HeldDevelopmentEvidenceConfiguration,
    load_development_evidence_configuration,
)
from .development_evidence_key import PurposeBoundDevelopmentSigner
from .development_evidence_store import (
    DOCUMENT_MEDIA_TYPE,
    DevelopmentEvidenceIndexEntry,
    StagedIndexEntry,
    commit_evidence_objects,
    read_back_evidence_objects,
    read_index_entry,
)
from .evidence_storage import FileSystemEvidenceStore
from .roadmap_unit import (
    DEFAULT_UNIT_TIMEOUT_SECONDS,
    OuterObservationPass,
    outer_observation_pass,
)

UNIT_COORDINATE = "roadmap-dependencies"
UNIT_PIPELINE = (UNIT_COORDINATE,)


@dataclass(frozen=True, slots=True)
class ConsumerPinShape:
    """The per-contract pin shape the owner accepts for one consumer (ADR 0081).

    ``C_R`` is the only REGISTERED shape, with exactly its previous values, so
    the roadmap consumer's behaviour and identities are unchanged. The
    documentation (``C_D``) and composition (``C_C``) shapes are defined but
    not registered: the owner refuses their documents until their exact
    contracts, signer instances and counters are reviewed.
    """

    coordinate: str
    pipeline: tuple[str, ...]
    kind: PinKind


ROADMAP_PIN_SHAPE = ConsumerPinShape(
    UNIT_COORDINATE, UNIT_PIPELINE, PinKind.DOCUMENTATION_AUTHORITY
)
DOCUMENTATION_PIN_SHAPE = ConsumerPinShape(
    "documentation-graph", ("documentation-graph",), PinKind.DOCUMENTATION_AUTHORITY
)
COMPOSITION_PIN_SHAPE = ConsumerPinShape(
    "documentation-authority", ("documentation-authority",), PinKind.COMPOSITION
)
REGISTERED_PIN_SHAPES = (ROADMAP_PIN_SHAPE,)
# Open until a reviewed native-input argument or same-execution mediation closes
# them (S4d). While this set is nonempty the production gate is never empty.
NATIVE_RESIDUALS_PENDING_REVIEW = frozenset(
    {
        "transient-loader-activity-between-snapshots",
        "unmapped-native-file-reads",
    }
)
_REVISION = re.compile(r"(?:[0-9a-f]{40}|[0-9a-f]{64})\Z")
_ACTIVE: ContextVar[bool] = ContextVar("development_evidence_active", default=False)
_TRANSLATED_BUILD_CODES = (
    "builder.held_file",
    "builder.python_execution_subject",
    "builder.python_toolchain_changed",
    "development_evidence.",
)


class DevelopmentEvidenceUnknown(Exception):
    """This development path cannot decide; the caller runs fresh."""

    def __init__(self, code: str):
        self.code = "development_evidence." + code
        super().__init__(self.code)


class DevelopmentEvidenceDeadline:
    """One monotonic deadline for a whole operation, never extended.

    Bounded native owners receive ``remaining()`` and ``monotonic``. Arbitrary
    in-process work is checked before and after; it is not interruptible.
    """

    def __init__(self, seconds: float, *, clock: Callable[[], float] = time.monotonic):
        self._clock = clock
        self._start = clock()
        self.monotonic = self._start + seconds

    @property
    def clock(self) -> Callable[[], float]:
        """The monotonic clock this deadline is measured on (read-only)."""
        return self._clock

    def tighten(self, seconds: float) -> None:
        self.monotonic = min(self.monotonic, self._start + seconds)

    def remaining(self) -> float:
        remaining = self.monotonic - self._clock()
        if remaining <= 0:
            raise DevelopmentEvidenceUnknown("deadline_expired")
        return remaining


def _operation_deadline(
    deadline: DevelopmentEvidenceDeadline | None, monotonic: Callable[[], float]
) -> DevelopmentEvidenceDeadline:
    """Reuse the enclosing operation's deadline; create one only at the outermost.

    A shared deadline keeps its original start and expiry for every later phase,
    so a fallback can never restart the one-operation budget.
    """
    if deadline is None:
        return DevelopmentEvidenceDeadline(
            DEFAULT_UNIT_TIMEOUT_SECONDS, clock=monotonic
        )
    if type(deadline) is not DevelopmentEvidenceDeadline:
        raise TypeError("deadline must be a DevelopmentEvidenceDeadline")
    return deadline


@dataclass(frozen=True, slots=True)
class BoundUnitDocuments:
    """S4a output: the exact deterministic documents of one bound PASS.

    R is the receipt, B the tested-pin binding, M the closure manifests, S the
    semantic runtime subject and J the diagnostic journal (producer only). The
    pin folds every semantic dependency, including S; ``open_residuals`` is the
    S4a/S4b residual set still open for this observation.
    """

    pin: Pin
    receipt: ProjectTestReceipt
    binding: TestedPinBinding
    receipt_bytes: bytes
    binding_bytes: bytes
    manifests_bytes: bytes
    subject_bytes: bytes
    journal_bytes: bytes | None
    consumer_contract: ContentIdentity
    target: ContentIdentity
    open_residuals: frozenset[str]
    # The reviewed per-subject native closure, present only when an owner
    # issued it for THIS mediated S after its own checks (D61). None keeps
    # every native residual open (the unmediated subject is unchanged).
    mediated_subject: MediatedSubjectClosure | None = None


_CLOSURE_ISSUE = object()
MEDIATED_CLOSURE_INVALID_RESIDUAL = "mediated-subject-closure-invalid"
MEDIATED_CLOSURE_ISSUERS = ("consumer-rebuild", "producer-witness")


@dataclass(frozen=True, slots=True)
class MediatedSubjectClosure:
    """The S1 native residuals closed for ONE mediated subject (S4d item 4, D61).

    Issued only by ``issue_consumer_subject_closure`` (the zero-child consumer,
    after it rebuilt P, M, R, B and bound S) or
    ``issue_witnessed_subject_closure`` (a mediated producer, after its
    authority verified the child's live witness for exactly this subject).
    It names the S bytes' identity, the projection and the current mediation
    policy identity, and closes exactly the reviewed
    ``MEDIATED_SUBJECT_CLOSURES`` names. The gate re-derives every fact from
    the documents; a closure that does not match is a residual of its own.
    """

    issuer: str
    subject: str
    projection: str
    policy: str
    closed: frozenset[str]
    issue: object = field(repr=False, compare=False)

    def __post_init__(self) -> None:
        if self.issue is not _CLOSURE_ISSUE:
            raise TypeError("a mediated subject closure is issued by its owner")


def _reviewed_mediated_closures() -> frozenset[str]:
    from literate_ai.contracts.native_mediation import MEDIATED_SUBJECT_CLOSURES

    return frozenset(name for name, _mechanism in MEDIATED_SUBJECT_CLOSURES)


def _mediated_section(subject_bytes: bytes) -> dict | None:
    """S's mediation section, from the canonical S bytes, or None."""
    import json

    try:
        subject = json.loads(subject_bytes)
    except (ValueError, TypeError, RecursionError):
        return None
    if (
        type(subject) is not dict
        or canonical_json_bytes(subject) != subject_bytes
        or type(subject.get("mediation")) is not dict
        or type(subject["mediation"].get("projection")) is not str
        or type(subject["mediation"].get("policy")) is not str
        or type(subject.get("residuals")) is not list
    ):
        return None
    return subject


def _closure_reason(
    issuer: str,
    subject_bytes: bytes,
    consumer_contract: ContentIdentity,
) -> tuple[str | None, dict | None]:
    """Why a closure cannot be issued for (or does not match) this S."""
    from .native_mediation import mediation_policy_identity
    from .roadmap_unit import roadmap_bound_unit_consumer_identity

    if issuer not in MEDIATED_CLOSURE_ISSUERS:
        return "issuer", None
    subject = _mediated_section(subject_bytes)
    if subject is None:
        return "not_mediated", None
    section = subject["mediation"]
    if section["policy"] != mediation_policy_identity():
        return "policy", None
    if consumer_contract != roadmap_bound_unit_consumer_identity(
        mediation=section
    ) and not _documentation_mediated(subject, consumer_contract):
        return "consumer", None
    if set(subject["residuals"]) & _reviewed_mediated_closures():
        return "residuals", None
    return None, subject


def _documentation_mediated(subject: dict, consumer_contract) -> bool:
    """A natively mediated documentation-graph subject under ``C_D`` (ADR 0081).

    ``C_D`` folds the mediated unit contract and the documentation consumer
    policy, so it is checked as the exact current identity; the S schema must
    be the mediated documentation subject's.
    """

    from .documentation_authority_run import documentation_consumer_identity
    from .documentation_mediated_unit import MEDIATED_SUBJECT_SCHEMA

    return (
        subject.get("schema") == MEDIATED_SUBJECT_SCHEMA
        and consumer_contract == documentation_consumer_identity()
    )


def _documentation_consumer_input_closure(documents: BoundUnitDocuments):
    """The reviewed DOCUMENTATION consumer-input closure that applies, or None.

    Only for ``C_D`` documents whose per-subject native closure re-derives
    (D61), whose open residuals name neither ``kernel-provided-inputs`` nor a
    documentation residual, and whose runtime target is the listed profile
    runtime's (``documentation_profile_target_identity``).
    """

    from literate_ai.contracts.documentation_unit import (
        DOCUMENTATION_LINK_TARGET_RESIDUAL,
        DOCUMENTATION_RUNTIME_RESIDUAL,
    )
    from literate_ai.contracts.mediated_consumer_closure import (
        DOCUMENTATION_CONSUMER_INPUT_CLOSURES,
    )
    from literate_ai.contracts.native_mediation import KERNEL_INPUTS_RESIDUAL
    from literate_ai.contracts.roadmap_unit import (
        SUPPORTED_RUNTIMES,
        mediated_consumer_profile,
    )

    from .documentation_authority_run import (
        documentation_consumer_identity,
        documentation_profile_target_identity,
    )

    if documents.consumer_contract != documentation_consumer_identity():
        return None
    if _closure_valid(documents) is not True:
        return None
    if documents.open_residuals & {
        KERNEL_INPUTS_RESIDUAL,
        DOCUMENTATION_LINK_TARGET_RESIDUAL,
        DOCUMENTATION_RUNTIME_RESIDUAL,
    }:
        return None
    for closure in DOCUMENTATION_CONSUMER_INPUT_CLOSURES:
        profile = mediated_consumer_profile(closure.profile)
        if profile is None:
            continue
        runtimes = [item for item in SUPPORTED_RUNTIMES if item.name == profile.runtime]
        if len(runtimes) == 1 and documents.target == (
            documentation_profile_target_identity(runtimes[0])
        ):
            return closure
    return None


def _issue_closure(
    issuer: str, documents: BoundUnitDocuments
) -> MediatedSubjectClosure:
    reason, subject = _closure_reason(
        issuer, documents.subject_bytes, documents.consumer_contract
    )
    if reason is not None:
        raise DevelopmentEvidenceUnknown(f"mediated_closure:{reason}")
    return MediatedSubjectClosure(
        issuer,
        "sha256:" + hashlib.sha256(documents.subject_bytes).hexdigest(),
        subject["mediation"]["projection"],
        subject["mediation"]["policy"],
        _reviewed_mediated_closures(),
        _CLOSURE_ISSUE,
    )


def issue_consumer_subject_closure(
    documents: BoundUnitDocuments, *, projection: str
) -> BoundUnitDocuments:
    """The zero-child consumer's closure, after its full rebuild and binding.

    ``projection`` is the consumer's OWN P identity; S must carry exactly it.
    The consumer never observes the producer's witness: it relies on the
    signed S, which a mediated producer publishes only after its witness
    closure (``issue_witnessed_subject_closure``) let its own gate pass.
    """
    closure = _issue_closure("consumer-rebuild", documents)
    if closure.projection != projection:
        raise DevelopmentEvidenceUnknown("mediated_closure:projection")
    return replace(documents, mediated_subject=closure)


def issue_witnessed_subject_closure(
    documents: BoundUnitDocuments, *, authority: Any, witness: Any
) -> BoundUnitDocuments:
    """A mediated producer's closure: the authority verifies the LIVE witness.

    For the owner of the mediated bound run (the bridge), after its final
    checks: ``authority.verify(witness, subject_observation)`` must be true
    for exactly the ``subject_observation`` in S, else Unknown.
    """
    subject = _mediated_section(documents.subject_bytes)
    observation = None if subject is None else subject.get("subject_observation")
    verify = getattr(authority, "verify", None)
    if (
        type(observation) is not str
        or verify is None
        or verify(witness, observation) is not True
    ):
        raise DevelopmentEvidenceUnknown("mediated_closure:witness")
    return replace(
        documents, mediated_subject=_issue_closure("producer-witness", documents)
    )


class BoundUnitObservation(Protocol):
    """S4a observation held for one operation inside the observation pass.

    ``documents`` is ``None`` unless the unit passed. ``result`` is the fresh
    outcome S4a reports to its caller. ``recheck_subject`` observes the current
    runtime again (it may spawn) and must match. ``require_current`` repeats the
    owned local closure, held image, seal, context and ContextVar checks with no
    external callback, raising on any drift.
    """

    documents: BoundUnitDocuments | None
    result: Any

    def recheck_subject(self, *, deadline: DevelopmentEvidenceDeadline) -> None: ...

    def require_current(self) -> None: ...


# Called inside the operation's own observation pass with the operation's one
# deadline and the ownership token of that pass (the S4a/S4c bridge handoff).
BoundUnitObserver = Callable[
    [DevelopmentEvidenceDeadline, OuterObservationPass], BoundUnitObservation
]
ResidualGate = Callable[[BoundUnitDocuments], frozenset[str]]


NATIVE_POLICY_MISMATCH_RESIDUAL = "native-residual-policy-mismatch"


def _native_policy_residuals() -> frozenset[str]:
    """The S4c native constant, held to the ONE reviewed contract (S4d item 4).

    The pin folds ``native_residual_policy_identity`` (the contract's
    ``REQUIRED_OPEN_RESIDUALS`` and ``CLOSED_BY_CONTRACT``). A native residual
    leaves this gate only through that reviewed contract: when the S4c
    constant differs from the contract's required-open set minus its closed
    set, or a residual is both required open and closed, the gate names
    ``native-residual-policy-mismatch`` as well, so no local edit of either
    constant alone can empty the gate. The bridge applies the same check to
    observations it issues; this applies it to every consumer, including the
    zero-child mediated selection.
    """
    from literate_ai.contracts.roadmap_unit import (
        CLOSED_BY_CONTRACT,
        REQUIRED_OPEN_RESIDUALS,
    )

    required = frozenset(REQUIRED_OPEN_RESIDUALS)
    closed = frozenset(CLOSED_BY_CONTRACT)
    if required & closed or NATIVE_RESIDUALS_PENDING_REVIEW != required - closed:
        return NATIVE_RESIDUALS_PENDING_REVIEW | {NATIVE_POLICY_MISMATCH_RESIDUAL}
    return NATIVE_RESIDUALS_PENDING_REVIEW


def _closure_valid(documents: BoundUnitDocuments) -> bool | None:
    """None without a closure; else whether it re-derives from the documents.

    The issuer, the S bytes' identity, a mediation section with the closure's
    projection and the CURRENT policy identity, the consumer contract rebuilt
    from that section, S omitting every closed name, and exactly the reviewed
    ``MEDIATED_SUBJECT_CLOSURES`` names.
    """
    closure = getattr(documents, "mediated_subject", None)
    if closure is None:
        return None
    if type(closure) is not MediatedSubjectClosure:
        return False
    try:
        reason, subject = _closure_reason(
            closure.issuer, documents.subject_bytes, documents.consumer_contract
        )
        identity = "sha256:" + hashlib.sha256(documents.subject_bytes).hexdigest()
    except Exception:  # noqa: BLE001 - any failure keeps every residual
        return False
    return bool(
        reason is None
        and closure.subject == identity
        and closure.projection == subject["mediation"]["projection"]
        and closure.policy == subject["mediation"]["policy"]
        and closure.closed == _reviewed_mediated_closures()
    )


def _mediated_native_residuals(documents: BoundUnitDocuments) -> frozenset[str]:
    """The native residuals for THIS subject (D61).

    Without a closure every native residual stays (unmediated subjects are
    unchanged). With one that re-derives (``_closure_valid``), only the
    reviewed names leave; any mismatch adds ``mediated-subject-closure-invalid``.
    """
    base = _native_policy_residuals()
    valid = _closure_valid(documents)
    if valid is None:
        return base
    if not valid:
        return base | {MEDIATED_CLOSURE_INVALID_RESIDUAL}
    return base - documents.mediated_subject.closed


def _consumer_input_closure(documents: BoundUnitDocuments):
    """The reviewed profile-scoped consumer-input closure that applies, or None (D71).

    Only for documents of a profile listed in ``CONSUMER_INPUT_CLOSURES``
    (their runtime target is that profile's), whose per-subject native
    closure re-derives (D61), and whose open residuals no longer name
    ``kernel-provided-inputs`` (closed only through the validated attestation,
    D70). Anything else keeps the reuse barrier.
    """
    from literate_ai.contracts.mediated_consumer_closure import (
        CONSUMER_INPUT_CLOSURES,
    )
    from literate_ai.contracts.native_mediation import KERNEL_INPUTS_RESIDUAL
    from literate_ai.contracts.roadmap_unit import (
        SUPPORTED_RUNTIMES,
        mediated_consumer_profile,
    )

    from .roadmap_unit import roadmap_mediated_profile_target_identity

    documentation = _documentation_consumer_input_closure(documents)
    if documentation is not None:
        return documentation
    if _closure_valid(documents) is not True:
        return None
    if KERNEL_INPUTS_RESIDUAL in documents.open_residuals:
        return None
    for closure in CONSUMER_INPUT_CLOSURES:
        profile = mediated_consumer_profile(closure.profile)
        if profile is None:
            continue
        runtimes = [item for item in SUPPORTED_RUNTIMES if item.name == profile.runtime]
        if len(runtimes) == 1 and documents.target == (
            roadmap_mediated_profile_target_identity(runtimes[0])
        ):
            return closure
    return None


# Reuse residuals pending review, held in the production gate for every
# document (producer and consumer) unless the profile-scoped consumer-input
# closure (contracts/mediated_consumer_closure, D71, FOR REVIEW) applies.
REUSE_RESIDUALS_PENDING_REVIEW = frozenset({"consumer-subject-not-observed"})


_COMPOSITION_GATE_MODULE = "literate_ai.adapters.documentation_composition_gate"


def _composition_gate_closed(documents: BoundUnitDocuments) -> frozenset[str]:
    """Names the reviewed scoped ``C_C`` gate closure closes for THIS subject.

    Empty unless a reviewed gate-closure record exists AND the document is a
    ``C_C`` subject whose in-process proof re-derives inside the live composed
    operation (``documentation_composition_gate``, TC-R1R3; the record set is
    EMPTY in source). A ``C_C`` subject exists only inside that operation,
    whose runner imports the closure module, so the gate never imports it
    (no I/O on any participant path): an unloaded module closes nothing. The
    universal constants are never edited; only these names, for this subject.
    """
    import sys

    gate = sys.modules.get(_COMPOSITION_GATE_MODULE)
    closed = None if gate is None else gate.composition_gate_closure(documents)
    if type(closed) is not frozenset or any(type(name) is not str for name in closed):
        return frozenset()
    return closed


def production_residual_gate(documents: BoundUnitDocuments) -> frozenset[str]:
    """The only production gate: observed residuals plus the open natives.

    The native residuals leave only through the reviewed per-subject mediated
    closure (D61); every other residual (``kernel-provided-inputs``,
    ``consumer-subject-not-observed``, the key-purpose gate) is unchanged. A
    ``C_C`` subject's names leave only through the reviewed scoped composition
    closure (``_composition_gate_closed``), never by editing a constant.
    """
    closure = _consumer_input_closure(documents)
    if closure is not None and closure.unbound_execution_inputs:
        # An actual unbound execution input keeps RUN; a profile match never
        # overrides it.
        return (
            frozenset(documents.open_residuals)
            | _mediated_native_residuals(documents)
            | REUSE_RESIDUALS_PENDING_REVIEW
            | {
                f"consumer-input-unbound:{name}"
                for name, _why in closure.unbound_execution_inputs
            }
        )
    if closure is not None:
        # D71: the reviewed consumer-input closure of this profile closes the
        # consumer-subject residual and the reuse barrier, nothing else.
        return (
            frozenset(documents.open_residuals) - REUSE_RESIDUALS_PENDING_REVIEW
        ) | _mediated_native_residuals(documents)
    return (
        frozenset(documents.open_residuals)
        | _mediated_native_residuals(documents)
        | REUSE_RESIDUALS_PENDING_REVIEW
    ) - _composition_gate_closed(documents)


# Purpose-key isolation is its own activation gate, independent of the native
# residuals: a later S4d closure alone can never enable reuse. No closed
# inventory of telemetry keys exists; separation instead comes from the closed
# purpose-bound key document (development_evidence_key), under the trusted
# same-operator assumption. Without a validated document this residual stays.
KEY_PURPOSE_RESIDUALS_PENDING_REVIEW = frozenset(
    {"development-key-purpose-isolation-unproven"}
)
KeyPurposeGate = Callable[[HeldDevelopmentEvidenceConfiguration], frozenset[str]]


def production_key_purpose_gate(
    configuration: HeldDevelopmentEvidenceConfiguration,
) -> frozenset[str]:
    """The only production key-purpose gate.

    It is satisfied only by a held, validated purpose-bound key document whose
    public key is the trusted signer's, under the stated same-operator
    assumption: the document separates key files from every raw-key owner, but
    its ``created_by`` field is a declaration, not proof of disjoint origin, and
    a hand-wrapped seed is outside the model. The native gate stays separate.
    """
    if (
        type(configuration) is HeldDevelopmentEvidenceConfiguration
        and configuration.key_purpose_validated is True
        and _signer_purpose_bound(configuration)
    ):
        return frozenset()
    return KEY_PURPOSE_RESIDUALS_PENDING_REVIEW


def _signer_purpose_bound(configuration: HeldDevelopmentEvidenceConfiguration) -> bool:
    """The consumer holds no signer; the producer's is bound to exactly its scope.

    The purpose-bound signer refuses every statement outside this scope,
    release statements included (S4d item 4), so the key is usable only for
    its declared purpose through any owner of this configuration.
    """
    if configuration.role == "consumer":
        return configuration.signer is None
    signer = configuration.signer
    return (
        configuration.role == "producer"
        and type(signer) is PurposeBoundDevelopmentSigner
        and signer.scope()
        == (
            configuration.repository,
            configuration.workflow,
            configuration.target,
            configuration.store_id,
        )
    )


def _key_purpose(
    gate: KeyPurposeGate, configuration: HeldDevelopmentEvidenceConfiguration
) -> None:
    residuals = gate(configuration)
    if type(residuals) is not frozenset or any(
        type(item) is not str for item in residuals
    ):
        raise DevelopmentEvidenceUnknown("key_purpose_gate_invalid")
    if residuals:
        raise DevelopmentEvidenceUnknown("key_purpose_unproven")


def _residuals(gate: ResidualGate, documents: BoundUnitDocuments) -> frozenset[str]:
    residuals = gate(documents)
    if type(residuals) is not frozenset or any(
        type(item) is not str for item in residuals
    ):
        raise DevelopmentEvidenceUnknown("residual_gate_invalid")
    return residuals


@contextmanager
def _exclusive():
    """One non-reentrant scope shared by the producer and the consumer."""
    if _ACTIVE.get():
        raise DevelopmentEvidenceUnknown("reentrant")
    token = _ACTIVE.set(True)
    try:
        yield
    finally:
        _ACTIVE.reset(token)


def _require_quiescent(*, observation_pass: bool = False) -> None:
    if (
        (not observation_pass and _PROJECT_OBSERVATION_PASS.get() is not None)
        or _MANIFEST_DECLARATION_METADATA.get() is not None
        or _scoped_atomic_writer() is not None
        or current_role_observation() is not None
    ):
        raise DevelopmentEvidenceUnknown("context_not_quiescent")


def _now(clock: Callable[[], float]) -> int:
    return int(clock())


def _require_documents(
    documents: BoundUnitDocuments | None, shape: ConsumerPinShape = ROADMAP_PIN_SHAPE
) -> BoundUnitDocuments:
    if shape not in REGISTERED_PIN_SHAPES:
        raise DevelopmentEvidenceUnknown("consumer_shape_unregistered")
    if documents is None:
        raise DevelopmentEvidenceUnknown("unit_not_passed")
    if type(documents) is not BoundUnitDocuments:
        raise DevelopmentEvidenceUnknown("documents_invalid")
    pin = documents.pin
    contract = documents.consumer_contract
    if (
        type(pin) is not Pin
        or type(contract) is not ContentIdentity
        or type(documents.target) is not ContentIdentity
        or pin.kind is not shape.kind
        or pin.coordinate != shape.coordinate
        or pin.pipeline != shape.pipeline
        or pin.declared_inputs != shape.pipeline
        or pin.own_identity != contract
        or type(documents.receipt) is not ProjectTestReceipt
        or type(documents.binding) is not TestedPinBinding
        or documents.receipt.subject_identity != pin.identity
        or documents.receipt_bytes != canonical_json_bytes(documents.receipt.to_dict())
        or documents.binding_bytes != canonical_json_bytes(documents.binding.to_dict())
        or documents.binding.pin_identity != pin.identity
        or documents.binding.plan_identity != pin_plan_identity(pin)
        or documents.binding.consumer_contract_identity != contract
        or type(documents.manifests_bytes) is not bytes
        or not documents.manifests_bytes
        or type(documents.subject_bytes) is not bytes
        or not documents.subject_bytes
        or (
            documents.journal_bytes is not None
            and (
                type(documents.journal_bytes) is not bytes
                or not documents.journal_bytes
            )
        )
        or type(documents.open_residuals) is not frozenset
        or (
            documents.mediated_subject is not None
            and type(documents.mediated_subject) is not MediatedSubjectClosure
        )
    ):
        raise DevelopmentEvidenceUnknown("documents_invalid")
    try:
        require_tested_pin_binding(
            documents.receipt,
            documents.binding,
            subject_correspondence=TESTED_PIN_BINDING_SUBJECT_PIN,
        )
    except ValueError:
        raise DevelopmentEvidenceUnknown("documents_invalid") from None
    return documents


def _document_ref(content: bytes) -> BlobRef:
    return BlobRef(
        hashlib.sha256(content).hexdigest(),
        len(content),
        media_type=DOCUMENT_MEDIA_TYPE,
    )


def _artifacts(documents: BoundUnitDocuments, journal: BlobRef):
    return tuple(
        sorted(
            (
                ("input/binding", _document_ref(documents.binding_bytes)),
                ("input/manifests", _document_ref(documents.manifests_bytes)),
                ("input/subject", _document_ref(documents.subject_bytes)),
                ("journal", journal),
                ("subject", _document_ref(documents.receipt_bytes)),
            )
        )
    )


def _requirements(
    envelope: BlobRef,
    documents: BoundUnitDocuments,
    configuration: HeldDevelopmentEvidenceConfiguration,
    *,
    journal: BlobRef,
    invocation_id: str,
    revision: str,
    started_at: int,
    finished_at: int,
) -> tuple[EvidenceRunRequirement, ...]:
    expectation = RunEvidenceExpectation(
        DerivationRun.SCHEMA,
        _document_ref(documents.receipt_bytes),
        invocation_id,
        configuration.repository,
        revision,
        documents.consumer_contract,
        documents.target,
        started_at,
        finished_at,
        (),
    )
    return (
        EvidenceRunRequirement(
            envelope, expectation, (), _artifacts(documents, journal)
        ),
    )


def _state(clock, configuration):
    return EvidenceVerificationState(_now(clock), configuration.revocations)


class _StagingStore:
    """Observed staging availability of the prepared bytes; not retention."""

    def __init__(self, objects: tuple[tuple[BlobRef, bytes], ...]):
        self._objects = {reference.identity: content for reference, content in objects}

    def get_bytes(self, reference: BlobRef) -> bytes:
        try:
            return self._objects[reference.identity]
        except KeyError:
            raise EvidenceNotFoundError() from None

    def put_bytes(self, content: bytes, *, media_type: str) -> BlobRef:
        raise EvidenceStorageError("evidence.storage.read-only")


@dataclass(frozen=True, slots=True)
class _Prepared:
    root: BlobRef
    requirements: tuple[EvidenceRunRequirement, ...]
    claims: tuple[SignedEvidenceRetention, ...]
    objects: tuple[tuple[BlobRef, bytes], ...]
    entry: DevelopmentEvidenceIndexEntry


def _prepare(
    documents: BoundUnitDocuments,
    configuration: HeldDevelopmentEvidenceConfiguration,
    *,
    revision: str,
    started_at: int,
    finished_at: int,
    deadline: DevelopmentEvidenceDeadline,
) -> _Prepared:
    key = configuration.signer
    if key is None or documents.journal_bytes is None:
        raise DevelopmentEvidenceUnknown("producer_inputs_missing")

    def sign(statement: EvidenceStatement) -> bytes:
        # Checked before and after each signature. A signature already in
        # progress is ordinary in-process work and is not interrupted.
        deadline.remaining()
        envelope = key.sign(STATEMENT_MEDIA_TYPE, statement.to_bytes()).to_bytes()
        deadline.remaining()
        return envelope

    receipt, journal = (
        _document_ref(documents.receipt_bytes),
        _document_ref(documents.journal_bytes),
    )
    binding = _document_ref(documents.binding_bytes)
    manifests = _document_ref(documents.manifests_bytes)
    subject = _document_ref(documents.subject_bytes)
    invocation_id = secrets.token_hex(16)
    context = EvidenceRunContext(
        invocation_id,
        configuration.repository,
        revision,
        documents.consumer_contract,
        documents.target,
        started_at,
        finished_at,
    )
    run = DerivationRun(
        context,
        receipt,
        (
            EvidenceArtifact("binding", binding),
            EvidenceArtifact("manifests", manifests),
            EvidenceArtifact("subject", subject),
        ),
        journal,
        "passed",
    )
    envelope_bytes = sign(EvidenceStatement(run))
    root = BlobRef(
        hashlib.sha256(envelope_bytes).hexdigest(),
        len(envelope_bytes),
        media_type=DSSE_MEDIA_TYPE,
    )
    policy = configuration.policy
    # A signed producer promise; a local put guarantees no future availability.
    retained_until = (
        finished_at + policy.maximum_run_age_seconds + policy.minimum_retention_seconds
    )
    documents_in_order = (
        (receipt, documents.receipt_bytes),
        (binding, documents.binding_bytes),
        (manifests, documents.manifests_bytes),
        (subject, documents.subject_bytes),
        (journal, documents.journal_bytes),
    )
    claims = tuple(
        SignedEvidenceRetention(
            locator,
            sign(EvidenceStatement(locator)),
        )
        for locator in (
            EvidenceLocator(configuration.store_id, reference, retained_until)
            for reference in (*(ref for ref, _ in documents_in_order), root)
        )
    )
    claim_objects = tuple((claim.reference, claim.envelope) for claim in claims)
    objects = (*documents_in_order, *claim_objects, (root, envelope_bytes))
    entry = DevelopmentEvidenceIndexEntry(
        root,
        (
            ("binding", binding),
            ("journal", journal),
            ("manifests", manifests),
            ("observation", subject),
            ("subject", receipt),
        ),
        tuple(sorted((ref for ref, _ in claim_objects), key=lambda ref: ref.identity)),
        invocation_id,
        revision,
        started_at,
        finished_at,
    )
    return _Prepared(
        root,
        _requirements(
            root,
            documents,
            configuration,
            journal=journal,
            invocation_id=invocation_id,
            revision=revision,
            started_at=started_at,
            finished_at=finished_at,
        ),
        claims,
        objects,
        entry,
    )


def git_revision(project_root: Path, deadline: DevelopmentEvidenceDeadline) -> str:
    """The exact checked-out revision, through the bounded process owner."""
    executable = shutil.which("git")
    if executable is None:
        raise DevelopmentEvidenceUnknown("revision_unavailable")
    remaining = deadline.remaining()
    result = run_bounded_process(
        (executable, "-C", str(project_root), "rev-parse", "--verify", "HEAD"),
        cwd=Path(project_root),
        environment={
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_TERMINAL_PROMPT": "0",
            "LC_ALL": "C",
        },
        timeout_seconds=remaining,
        deadline_monotonic=deadline.monotonic,
        stdout_limit_bytes=256,
        stderr_limit_bytes=4096,
        error_prefix="development_evidence.revision",
        trace=False,
    )
    revision = result.stdout.decode("ascii", "replace").strip()
    if result.returncode != 0 or not _REVISION.fullmatch(revision):
        raise DevelopmentEvidenceUnknown("revision_unavailable")
    return revision


_EXPECTED_FAILURES = (
    DevelopmentEvidenceUnknown,
    DevelopmentEvidenceConfigurationError,
    EvidenceTrustError,
    EvidenceStorageError,
    DsseError,
    EvidenceStatementError,
    ProjectError,
    OSError,
)


def _expected(exc: BaseException) -> bool:
    if isinstance(exc, _EXPECTED_FAILURES):
        return True
    return isinstance(exc, BuildError) and str(getattr(exc, "code", "")).startswith(
        _TRANSLATED_BUILD_CODES
    )


def _code(exc: BaseException) -> str:
    return str(getattr(exc, "code", type(exc).__name__))


def _owned_local_checks(
    observation: BoundUnitObservation,
    configuration: HeldDevelopmentEvidenceConfiguration,
    documents: BoundUnitDocuments,
    residual_gate: ResidualGate,
    key_purpose_gate: KeyPurposeGate,
) -> None:
    """Owned local re-observation only: no resolver, provider, probe or signer.

    Returns the (empty) residual set it held, for the caller's pure record.
    """
    observation.require_current()
    configuration.require_unchanged()
    _require_quiescent()
    if _ACTIVE.get() is not True:
        raise DevelopmentEvidenceUnknown("context_not_quiescent")
    residuals = _residuals(residual_gate, documents)
    if residuals:
        raise DevelopmentEvidenceUnknown("residual_open")
    _key_purpose(key_purpose_gate, configuration)
    return residuals


def _release(*stacks: ExitStack) -> BaseException | None:
    """Close every stack in order; return the first failure, never raise it.

    Every stack is closed even when an earlier one fails, so no held resource
    is skipped; the caller decides how the first failure is reported.
    """
    failure: BaseException | None = None
    for stack in stacks:
        try:
            stack.close()
        except BaseException as exc:  # noqa: BLE001 - every stack still closes
            if failure is None:
                failure = exc
    return failure


def _release_under(primary: BaseException, *stacks: ExitStack) -> None:
    """Release while ``primary`` propagates; a cleanup failure never masks it.

    The cleanup failure is kept as a note on the primary exception.
    """
    failure = _release(*stacks)
    if failure is not None:
        primary.add_note(
            "development evidence cleanup also failed: "
            f"{type(failure).__name__}: {_code(failure)}"
        )


def _keep_outcome(failure: BaseException, outcome: object, summary: str) -> None:
    """Keep the already decided outcome on a cleanup failure that propagates.

    An unexpected cleanup failure still surfaces, but it never erases the
    decision made before it: the outcome is kept as a note and, structured,
    as ``development_evidence_outcome``.
    """
    failure.add_note(f"development evidence outcome before cleanup failed: {summary}")
    try:
        failure.development_evidence_outcome = outcome
    except AttributeError:  # pragma: no cover - exceptions with fixed slots
        pass


@dataclass(frozen=True, slots=True)
class DevelopmentEvidenceProduction:
    """The fresh run's S4a result and whether development evidence was published.

    ``cleanup`` names a failure releasing the operation's held resources after
    the outcome was decided. It never changes ``published``: evidence that was
    published stays reported as published.
    """

    published: bool
    reason: str | None
    result: Any
    documents: BoundUnitDocuments | None
    entry: DevelopmentEvidenceIndexEntry | None = None
    cleanup: str | None = None
    # The selection key K of the published zero-child selection hint, or None
    # when the configuration names no mediated profile (S4d item 5).
    selection: ContentIdentity | None = None
    # The owner's final currentness of ``result`` (proposed P1, row 9 front
    # door): "current" when the owned local checks of the held observation
    # (``require_current``) and the operation deadline both held at the moment
    # the outcome was decided, else the refusing code; None when no observation
    # with documents was held. It never changes ``published``.
    currentness: str | None = None


def _final_currentness(observation, documents, deadline) -> str | None:
    """P1: owned local currentness of a held observation's outcome, or the code.

    Runs while the observation pass is still owned (before the operation's
    resources are released): ``require_current`` makes owned local checks only,
    then the operation's one deadline. No process, resolver, provider or signer.
    Only an expected refusal becomes its code. Anything else (an interrupt or
    an unexpected error) propagates to the caller, which releases every held
    resource first (F1) and never swallows it (F2).
    """
    if observation is None or documents is None or deadline is None:
        return None
    try:
        observation.require_current()
        deadline.remaining()
    except Exception as exc:
        if not _expected(exc):
            raise
        return _code(exc)
    return "current"


def _selection_hint(
    documents: BoundUnitDocuments,
    configuration: HeldDevelopmentEvidenceConfiguration,
    shape: ConsumerPinShape | None = None,
) -> tuple[ContentIdentity, bytes] | None:
    """The production selection-hint writer's key and canonical bytes (S4d item 5).

    Only when the operator's held configuration names a mediated profile; the
    key is derived from the producer's own documents and must be the reviewed
    profile's, else Unknown and nothing is published. The hint is an untrusted
    routing hint: it grants nothing, and the consumer still authenticates the
    complete signed graph and every residual before any SKIP.
    """
    if shape is DOCUMENTATION_PIN_SHAPE:
        # ADR 0081: the owned stamp-catalog pointer for (repository, C_D,
        # runtime target, project root). Untrusted routing only: the selection
        # still verifies the complete signed graph that holds the catalog.
        from .documentation_authority_run import documentation_selection_hint

        return documentation_selection_hint(documents, configuration)
    if shape is not None and shape is not ROADMAP_PIN_SHAPE:
        return None
    if configuration.mediated_profile is None:
        return None
    from .mediated_input_selection import (
        producer_selection_key,
        selection_hint_bytes,
    )

    key = producer_selection_key(documents, configuration.mediated_profile)
    pin = documents.pin
    return key, selection_hint_bytes(key, pin.identity, pin_plan_identity(pin))


def produce_development_evidence(
    *,
    project_id: str,
    project_root: Path,
    run_unit: BoundUnitObserver,
    configuration_path: Path | None = None,
    clock: Callable[[], float] = time.time,
    monotonic: Callable[[], float] = time.monotonic,
    revision: Callable[[Path, DevelopmentEvidenceDeadline], str] = git_revision,
    load_configuration: Callable[
        ..., HeldDevelopmentEvidenceConfiguration | None
    ] = load_development_evidence_configuration,
    residual_gate: ResidualGate = production_residual_gate,
    deadline: DevelopmentEvidenceDeadline | None = None,
    key_purpose_gate: KeyPurposeGate = production_key_purpose_gate,
) -> DevelopmentEvidenceProduction:
    """Run the bound unit fresh and, only with an empty residual gate, publish it."""
    if _ACTIVE.get():
        return DevelopmentEvidenceProduction(
            False, "development_evidence.reentrant", None, None
        )
    with _exclusive():
        return _produce_in_operation(
            shape=ROADMAP_PIN_SHAPE,
            operation=None,
            project_id=project_id,
            project_root=project_root,
            run_unit=run_unit,
            configuration_path=configuration_path,
            clock=clock,
            monotonic=monotonic,
            revision=revision,
            load_configuration=load_configuration,
            residual_gate=residual_gate,
            deadline=deadline,
            key_purpose_gate=key_purpose_gate,
        )


def _produce_in_operation(
    *,
    shape: ConsumerPinShape,
    operation: ExitStack | None,
    project_id: str,
    project_root: Path,
    run_unit: BoundUnitObserver,
    configuration_path: Path | None,
    clock: Callable[[], float],
    monotonic: Callable[[], float],
    revision: Callable[[Path, DevelopmentEvidenceDeadline], str],
    load_configuration: Callable[..., HeldDevelopmentEvidenceConfiguration | None],
    residual_gate: ResidualGate,
    deadline: DevelopmentEvidenceDeadline | None,
    key_purpose_gate: KeyPurposeGate,
) -> DevelopmentEvidenceProduction:
    """The producer body, inside an ``_exclusive`` scope the caller holds.

    ``operation`` is None for the standalone producer, which owns and releases
    the observation's held state. A composed operation (ADR 0081) passes its
    own stack instead: the observation's held state then stays open, as that
    participant's ORIGINAL capability, until the operation's resource scope
    releases it after the final linearization. Only the registered consumer
    ``shape`` is accepted (``_require_documents``).
    """
    if _ACTIVE.get() is not True:
        raise DevelopmentEvidenceUnknown("context_not_quiescent")
    owned = operation is None
    operation = ExitStack() if owned else operation
    stack = ExitStack()
    held = (stack, operation) if owned else (stack,)
    observation = None
    documents = None
    try:
        deadline = _operation_deadline(deadline, monotonic)
        # An expired operation starts no unit, probe or signing.
        deadline.remaining()
        _require_quiescent()
        handoff = stack.enter_context(outer_observation_pass())
        operation.callback(handoff.retire)
        started_at = _now(clock)
        deadline.remaining()
        observation = run_unit(deadline, handoff)
        documents = _require_documents(observation.documents, shape)
        if _residuals(residual_gate, documents):
            raise DevelopmentEvidenceUnknown("residual_open")
        selected_revision = revision(Path(project_root), deadline)
        configuration = load_configuration(
            role="producer",
            project_id=project_id,
            project_root=Path(project_root),
            workflow=documents.consumer_contract,
            target=documents.target,
            path=configuration_path,
        )
        if configuration is None:
            raise DevelopmentEvidenceUnknown("unconfigured")
        _key_purpose(key_purpose_gate, configuration)
        # Derived before any signature: a hint no consumer could use is
        # Unknown, never a publication without its hint.
        hint = _selection_hint(documents, configuration, shape)
        policy = configuration.policy
        deadline.tighten(policy.maximum_run_duration_seconds)
        deadline.remaining()
        finished_at = _now(clock)
        prepared = _prepare(
            documents,
            configuration,
            revision=selected_revision,
            started_at=started_at,
            finished_at=finished_at,
            deadline=deadline,
        )
        deadline.remaining()
        checked = verify_retained_evidence_graph(
            prepared.root,
            requirements=prepared.requirements,
            resolver=ConfiguredEvidenceResolver(
                {configuration.store_id: _StagingStore(prepared.objects)}
            ),
            retention=prepared.claims,
            policy=policy,
            current_state=lambda: _state(clock, configuration),
        )
        observation.require_current()
        deadline.remaining()
        stack.close()
        # Final local checks A, before any write.
        _owned_local_checks(
            observation,
            configuration,
            documents,
            residual_gate,
            key_purpose_gate,
        )
        for reference, content in prepared.objects:
            verify_evidence_bytes(reference, content)
        checked = recheck_retained_evidence_graph(
            checked,
            requirements=prepared.requirements,
            policy=policy,
            state=_state(clock, configuration),
        )
        deadline.remaining()
        store = commit_evidence_objects(configuration.store_root, prepared.objects)
        plan = pin_plan_identity(documents.pin)
        with ExitStack() as staging:
            staged = staging.enter_context(
                StagedIndexEntry(
                    configuration.index_root,
                    documents.pin.identity,
                    plan,
                    prepared.entry.to_bytes(),
                )
            )
            selection = None
            if hint is not None:
                selection = staging.enter_context(
                    StagedIndexEntry.selection_hint(
                        configuration.index_root, hint[0], hint[1]
                    )
                )
            # Every disk read, hash and closure check precedes the decision.
            read_back_evidence_objects(store, prepared.objects)
            staged.read_back()
            if selection is not None:
                selection.read_back()
            _owned_local_checks(
                observation,
                configuration,
                documents,
                residual_gate,
                key_purpose_gate,
            )
            # After every callback and hash: the held entry directories must
            # still be the ones readers resolve through the same ancestors.
            staged.require_discoverable()
            if selection is not None:
                selection.require_discoverable()
            # Final decision: one clock sample, pure held trust and retention,
            # the deadline, then the owned renames and nothing else. The
            # hint (an untrusted pointer) is renamed first, so the index
            # entry stays the last effect; a hint without its entry is a
            # consumer miss (RUN), never a SKIP.
            recheck_retained_evidence_graph(
                checked,
                requirements=prepared.requirements,
                policy=policy,
                state=_state(clock, configuration),
            )
            # ADR 0081: an observation that names a publication guard (only
            # the composed operation's P_C) has it run HERE, after every
            # mutable callback, gate and trust recheck and immediately before
            # the original final deadline and the single rename, so an
            # already-mixed composition is never published. None for C_R.
            guard = getattr(observation, "publication_guard", None)
            if guard is not None:
                guard()
            deadline.remaining()
            if selection is not None:
                selection.publish()
            staged.publish()
        production = DevelopmentEvidenceProduction(
            True,
            None,
            observation.result,
            documents,
            prepared.entry,
            selection=None if hint is None else hint[0],
            currentness="current",
        )
    except BaseException as exc:
        if not isinstance(exc, Exception) or not _expected(exc):
            # The primary error propagates; cleanup failures are notes.
            _release_under(exc, *held)
            raise
        production = DevelopmentEvidenceProduction(
            False,
            _code(exc),
            None if observation is None else observation.result,
            documents,
        )
        try:
            currentness = _final_currentness(
                observation,
                documents,
                deadline if type(deadline) is DevelopmentEvidenceDeadline else None,
            )
        except BaseException as check:
            # F1: an interrupt or exit in the owned check still releases
            # the pass and the observation's held state, then propagates.
            # F2: an unexpected error is never swallowed; the outcome
            # decided before it is kept as a note.
            _release_under(check, *held)
            _keep_outcome(
                check,
                production,
                f"published=False reason={production.reason} "
                f"result={production.result!r} currentness=unchecked",
            )
            raise
        production = replace(production, currentness=currentness)
    # The pass (if still open) closes first, then the bound observation's
    # held state is released. Every step runs; the outcome stays truthful.
    failure = _release(*held)
    if failure is None:
        return production
    if not isinstance(failure, Exception) or (
        not production.published and not _expected(failure)
    ):
        _keep_outcome(
            failure,
            production,
            f"published={production.published} reason={production.reason} "
            f"result={production.result!r}",
        )
        raise failure
    return replace(production, cleanup=_code(failure))


def _locator_hint(envelope: bytes) -> EvidenceLocator:
    """Untrusted routing hint parsed from detached bytes; verification signs it."""
    predicate = EvidenceStatement.from_bytes(DsseEnvelope.from_bytes(envelope).payload)
    if not isinstance(predicate.predicate, EvidenceLocator):
        raise EvidenceTrustError("evidence.trust.predicate-mismatch")
    return predicate.predicate


class _ConsumptionSession:
    """One ``TestedTagStore`` and ``TestedEvidenceTrust`` for one decision."""

    def __init__(
        self,
        *,
        stack: ExitStack,
        operation: ExitStack | None = None,
        markers: MemoryMarkerStore,
        project_id: str,
        project_root: Path,
        observe: BoundUnitObserver,
        configuration_path: Path | None,
        clock: Callable[[], float],
        deadline: DevelopmentEvidenceDeadline,
        load_configuration: Callable[..., HeldDevelopmentEvidenceConfiguration | None],
        residual_gate: ResidualGate,
        key_purpose_gate: KeyPurposeGate,
        shape: ConsumerPinShape = ROADMAP_PIN_SHAPE,
    ):
        self._shape = shape
        self._key_purpose_gate = key_purpose_gate
        self._stack = stack
        self._operation = stack if operation is None else operation
        self._markers = markers
        self._project_id = project_id
        self._project_root = Path(project_root)
        self._observe = observe
        self._configuration_path = configuration_path
        self._clock = clock
        self._load_configuration = load_configuration
        self._residual_gate = residual_gate
        self._deadline = deadline
        self._checked = None
        self.trusted = False
        self.residuals_at_tail: frozenset[str] | None = None
        self.observation: BoundUnitObservation | None = None
        self.documents: BoundUnitDocuments | None = None

    def open(self) -> Pin:
        """Collect the bound runtime observation, then derive the pin from it."""
        self._deadline.remaining()
        _require_quiescent()
        handoff = self._stack.enter_context(outer_observation_pass())
        self._operation.callback(handoff.retire)
        self.observation = self._observe(self._deadline, handoff)
        self.documents = _require_documents(self.observation.documents, self._shape)
        self._deadline.remaining()
        return self.documents.pin

    def dispatch_clock(self) -> datetime:
        return datetime.fromtimestamp(self._clock(), UTC)

    def _miss(self) -> None:
        self._checked = None
        self._markers.save(PinMarker(self.documents.pin.identity, ()))
        return None

    def lookup(
        self, pin_identity: ContentIdentity, plan_identity: ContentIdentity
    ) -> ProjectTestReceipt | None:
        documents = self.documents
        try:
            if pin_identity != documents.pin.identity or plan_identity != (
                pin_plan_identity(documents.pin)
            ):
                return self._miss()
            if _residuals(self._residual_gate, documents):
                return self._miss()
            configuration = self._load_configuration(
                role="consumer",
                project_id=self._project_id,
                project_root=self._project_root,
                workflow=documents.consumer_contract,
                target=documents.target,
                path=self._configuration_path,
            )
            if configuration is None:
                return self._miss()
            _key_purpose(self._key_purpose_gate, configuration)
            self._deadline.tighten(configuration.policy.maximum_run_duration_seconds)
            self._deadline.remaining()
            raw = read_index_entry(
                configuration.index_root, pin_identity, plan_identity
            )
            if raw is None:
                return self._miss()
            entry = DevelopmentEvidenceIndexEntry.from_bytes(raw)
            hinted = entry.object_map
            if (
                hinted["subject"] != _document_ref(documents.receipt_bytes)
                or hinted["binding"] != _document_ref(documents.binding_bytes)
                or hinted["manifests"] != _document_ref(documents.manifests_bytes)
                or hinted["observation"] != _document_ref(documents.subject_bytes)
            ):
                return self._miss()
            store = FileSystemEvidenceStore(configuration.store_root)
            claims = []
            for reference in entry.retention:
                envelope = store.get_bytes(reference)
                claims.append(
                    SignedEvidenceRetention(_locator_hint(envelope), envelope)
                )
            requirements = _requirements(
                entry.envelope,
                documents,
                configuration,
                journal=hinted["journal"],
                invocation_id=entry.invocation_id,
                revision=entry.revision,
                started_at=entry.started_at,
                finished_at=entry.finished_at,
            )
            self._deadline.remaining()
            # Second currentness check of the runtime; it must match, never rekey.
            self.observation.recheck_subject(deadline=self._deadline)
            self._deadline.remaining()
            checked = verify_retained_evidence_graph(
                entry.envelope,
                requirements=requirements,
                resolver=ConfiguredEvidenceResolver({configuration.store_id: store}),
                retention=tuple(claims),
                policy=configuration.policy,
                current_state=lambda: _state(self._clock, configuration),
            )
            self._checked = (checked, requirements, configuration)
            return documents.receipt
        except Exception as exc:
            if not _expected(exc):
                raise
            return self._miss()

    def record(self, pin_identity, plan_identity, receipt) -> None:
        raise PinDispatchError(
            "pin_dispatch.record_refused",
            "development evidence is published only by its producer",
        )

    def require_current(self, binding: ContentIdentity, *, at: datetime) -> None:
        if not isinstance(at, datetime) or at.tzinfo is None:
            raise PinDispatchError(
                "pin_dispatch.evidence_time_invalid",
                "evidence currentness needs a timezone-aware time",
            )
        held, self._checked = self._checked, None
        if held is None:
            raise PinDispatchError(
                "pin_dispatch.evidence_untrusted", "tested-pin evidence is not trusted"
            )
        checked, requirements, configuration = held
        documents = self.documents
        try:
            self._stack.close()
            residuals = _owned_local_checks(
                self.observation,
                configuration,
                documents,
                self._residual_gate,
                self._key_purpose_gate,
            )
            if binding != tested_pin_binding_identity(
                documents.receipt, pin_plan_identity(documents.pin)
            ):
                raise DevelopmentEvidenceUnknown("binding_mismatch")
            # Final decision: one clock sample, held trust and retention, deadline.
            recheck_retained_evidence_graph(
                checked,
                requirements=requirements,
                policy=configuration.policy,
                state=_state(self._clock, configuration),
            )
            self._deadline.remaining()
        except Exception as exc:
            if not _expected(exc):
                raise
            unavailable = isinstance(exc, (OSError, EvidenceStorageError)) or (
                _code(exc) == "development_evidence.deadline_expired"
            )
            raise PinDispatchError(
                "pin_dispatch.evidence_unavailable"
                if unavailable
                else "pin_dispatch.evidence_untrusted",
                "tested-pin evidence is not current",
            ) from exc
        # Held before the final clock sample above; read, never re-evaluated.
        self.residuals_at_tail = residuals
        self.trusted = True


# Patched only by tests that seed progress to prove a miss still runs fresh.
_fresh_marker_store = MemoryMarkerStore


@dataclass(frozen=True, slots=True)
class DevelopmentEvidenceDecision:
    """RUN unless current trusted evidence was consumed; never a partial resume."""

    action: DispatchAction
    scheduled: ScheduledPin | None
    reason: str | None
    cleanup: str | None = None


def decide_development_evidence(
    *,
    project_id: str,
    project_root: Path,
    observe: BoundUnitObserver,
    configuration_path: Path | None = None,
    clock: Callable[[], float] = time.time,
    monotonic: Callable[[], float] = time.monotonic,
    load_configuration: Callable[
        ..., HeldDevelopmentEvidenceConfiguration | None
    ] = load_development_evidence_configuration,
    residual_gate: ResidualGate = production_residual_gate,
    deadline: DevelopmentEvidenceDeadline | None = None,
    key_purpose_gate: KeyPurposeGate = production_key_purpose_gate,
) -> DevelopmentEvidenceDecision:
    """Consult the dispatcher once, through one session and fresh markers."""
    if _ACTIVE.get():
        return DevelopmentEvidenceDecision(
            DispatchAction.RUN, None, "development_evidence.reentrant"
        )
    with _exclusive():
        operation, stack = ExitStack(), ExitStack()
        try:
            decision = _decide_once(
                stack=stack,
                operation=operation,
                project_id=project_id,
                project_root=project_root,
                observe=observe,
                configuration_path=configuration_path,
                clock=clock,
                monotonic=monotonic,
                load_configuration=load_configuration,
                residual_gate=residual_gate,
                deadline=deadline,
                key_purpose_gate=key_purpose_gate,
            )
        except BaseException as exc:
            # The primary error propagates; cleanup failures are notes.
            _release_under(exc, stack, operation)
            raise
        # After a miss the session pass is still open; its close recheck runs
        # here. An expected refusal there is a RUN, never a raise. The bound
        # observation's held state is released after it either way.
        closed = _release(stack)
        released = _release(operation)
        for failure in (closed, released):
            if failure is not None and (
                not isinstance(failure, Exception) or not _expected(failure)
            ):
                _keep_outcome(
                    failure,
                    decision,
                    f"action={decision.action.value} reason={decision.reason} "
                    f"pass_close={None if closed is None else _code(closed)}",
                )
                raise failure
        if closed is not None:
            decision = DevelopmentEvidenceDecision(
                DispatchAction.RUN, None, _code(closed)
            )
        if released is not None:
            decision = replace(decision, cleanup=_code(released))
        return decision


def _decide_once(
    *,
    stack: ExitStack,
    operation: ExitStack,
    project_id,
    project_root,
    observe,
    configuration_path,
    clock,
    monotonic,
    load_configuration,
    residual_gate,
    deadline,
    key_purpose_gate,
    shape: ConsumerPinShape = ROADMAP_PIN_SHAPE,
) -> DevelopmentEvidenceDecision:
    markers = _fresh_marker_store()
    deadline = _operation_deadline(deadline, monotonic)
    session = _ConsumptionSession(
        stack=stack,
        operation=operation,
        markers=markers,
        project_id=project_id,
        project_root=project_root,
        observe=observe,
        configuration_path=configuration_path,
        clock=clock,
        deadline=deadline,
        load_configuration=load_configuration,
        residual_gate=residual_gate,
        key_purpose_gate=key_purpose_gate,
        shape=shape,
    )
    try:
        pin = session.open()
    except Exception as exc:
        if not _expected(exc):
            raise
        return DevelopmentEvidenceDecision(DispatchAction.RUN, None, _code(exc))
    service = PinDispatchService(
        markers=markers,
        receipts=session,
        trust=session,
        clock=session.dispatch_clock,
    )
    (scheduled,) = service.evaluate((pin,))
    if scheduled.action is DispatchAction.SKIP:
        if not session.trusted or scheduled.receipt is not (session.documents.receipt):
            raise RuntimeError("development evidence skipped without trust")
        # Safe SKIP (S4d item 5): trusted means the complete signed graph and
        # the final currentness tail passed, and that tail held an EMPTY
        # residual gate result before its last clock sample. This reads that
        # held fact; no gate or other callback runs after the tail.
        if session.residuals_at_tail != frozenset():
            raise RuntimeError("development evidence skipped with an open residual")
        return DevelopmentEvidenceDecision(DispatchAction.SKIP, scheduled, None)
    if scheduled.action is not DispatchAction.RUN or scheduled.completed_steps:
        # Never return an empty or partial remainder for this consumer.
        return DevelopmentEvidenceDecision(
            DispatchAction.RUN,
            ScheduledPin(pin, DispatchAction.RUN, (), None),
            "development_evidence.resume_refused",
        )
    return DevelopmentEvidenceDecision(DispatchAction.RUN, scheduled, None)


def decide_in_operation(
    *,
    shape: ConsumerPinShape,
    stack: ExitStack,
    operation: ExitStack,
    observe: BoundUnitObserver,
    project_id: str,
    project_root: Path,
    configuration_path: Path | None,
    clock: Callable[[], float],
    monotonic: Callable[[], float],
    load_configuration: Callable[..., HeldDevelopmentEvidenceConfiguration | None],
    deadline: DevelopmentEvidenceDeadline,
) -> DevelopmentEvidenceDecision:
    """ONE participant decision of a composed operation (ADR 0081, inactive).

    Only inside the ``_exclusive`` scope the composed operation holds, through
    the same ``_ConsumptionSession``. The gates are ALWAYS this owner's
    production gates, looked up at call time: no caller can pass one. The
    caller owns ``stack`` (the session pass) and ``operation`` (the held
    observation state) and releases them.
    """
    if _ACTIVE.get() is not True:
        raise DevelopmentEvidenceUnknown("context_not_quiescent")
    return _decide_once(
        stack=stack,
        operation=operation,
        project_id=project_id,
        project_root=project_root,
        observe=observe,
        configuration_path=configuration_path,
        clock=clock,
        monotonic=monotonic,
        load_configuration=load_configuration,
        residual_gate=production_residual_gate,
        deadline=deadline,
        key_purpose_gate=production_key_purpose_gate,
        shape=shape,
    )


def produce_in_operation(
    *,
    shape: ConsumerPinShape,
    operation: ExitStack | None,
    run_unit: BoundUnitObserver,
    project_id: str,
    project_root: Path,
    configuration_path: Path | None,
    clock: Callable[[], float],
    monotonic: Callable[[], float],
    revision: Callable[[Path, DevelopmentEvidenceDeadline], str],
    load_configuration: Callable[..., HeldDevelopmentEvidenceConfiguration | None],
    deadline: DevelopmentEvidenceDeadline,
) -> DevelopmentEvidenceProduction:
    """ONE participant run of a composed operation, with the production gates."""
    return _produce_in_operation(
        shape=shape,
        operation=operation,
        project_id=project_id,
        project_root=project_root,
        run_unit=run_unit,
        configuration_path=configuration_path,
        clock=clock,
        monotonic=monotonic,
        revision=revision,
        load_configuration=load_configuration,
        residual_gate=production_residual_gate,
        deadline=deadline,
        key_purpose_gate=production_key_purpose_gate,
    )


composed_operation = _exclusive


@dataclass(frozen=True, slots=True)
class DevelopmentEvidenceRun:
    decision: DevelopmentEvidenceDecision
    production: DevelopmentEvidenceProduction | None


def run_or_reuse_roadmap_unit(
    *,
    project_id: str,
    project_root: Path,
    observe: BoundUnitObserver,
    run_unit: BoundUnitObserver,
    configuration_path: Path | None = None,
    clock: Callable[[], float] = time.time,
    monotonic: Callable[[], float] = time.monotonic,
    revision: Callable[[Path, DevelopmentEvidenceDeadline], str] = git_revision,
    load_configuration: Callable[
        ..., HeldDevelopmentEvidenceConfiguration | None
    ] = load_development_evidence_configuration,
    residual_gate: ResidualGate = production_residual_gate,
    deadline: DevelopmentEvidenceDeadline | None = None,
    key_purpose_gate: KeyPurposeGate = production_key_purpose_gate,
) -> DevelopmentEvidenceRun:
    """SKIP only on current trusted evidence; otherwise actually run the unit.

    The decision and the fresh fallback share one operation deadline with one
    start time: once it has expired the fallback starts no unit and is Unknown.
    """
    deadline = _operation_deadline(deadline, monotonic)
    decision = decide_development_evidence(
        project_id=project_id,
        project_root=project_root,
        observe=observe,
        configuration_path=configuration_path,
        clock=clock,
        monotonic=monotonic,
        load_configuration=load_configuration,
        residual_gate=residual_gate,
        deadline=deadline,
        key_purpose_gate=key_purpose_gate,
    )
    if decision.action is DispatchAction.SKIP:
        return DevelopmentEvidenceRun(decision, None)
    return DevelopmentEvidenceRun(
        decision,
        produce_development_evidence(
            project_id=project_id,
            project_root=project_root,
            run_unit=run_unit,
            configuration_path=configuration_path,
            clock=clock,
            monotonic=monotonic,
            revision=revision,
            load_configuration=load_configuration,
            residual_gate=residual_gate,
            deadline=deadline,
            key_purpose_gate=key_purpose_gate,
        ),
    )


__all__ = [
    "KEY_PURPOSE_RESIDUALS_PENDING_REVIEW",
    "MEDIATED_CLOSURE_INVALID_RESIDUAL",
    "MEDIATED_CLOSURE_ISSUERS",
    "MediatedSubjectClosure",
    "NATIVE_POLICY_MISMATCH_RESIDUAL",
    "NATIVE_RESIDUALS_PENDING_REVIEW",
    "REUSE_RESIDUALS_PENDING_REVIEW",
    "COMPOSITION_PIN_SHAPE",
    "DOCUMENTATION_PIN_SHAPE",
    "REGISTERED_PIN_SHAPES",
    "ROADMAP_PIN_SHAPE",
    "ConsumerPinShape",
    "UNIT_COORDINATE",
    "UNIT_PIPELINE",
    "BoundUnitDocuments",
    "BoundUnitObservation",
    "BoundUnitObserver",
    "DevelopmentEvidenceDeadline",
    "DevelopmentEvidenceDecision",
    "DevelopmentEvidenceProduction",
    "DevelopmentEvidenceRun",
    "DevelopmentEvidenceUnknown",
    "KeyPurposeGate",
    "ResidualGate",
    "decide_development_evidence",
    "git_revision",
    "issue_consumer_subject_closure",
    "issue_witnessed_subject_closure",
    "produce_development_evidence",
    "production_key_purpose_gate",
    "production_residual_gate",
    "run_or_reuse_roadmap_unit",
]

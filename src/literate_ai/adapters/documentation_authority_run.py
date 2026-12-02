"""INACTIVE composed run of the documentation-authority composition (ADR 0081).

One composed operation decides and runs ``P_R`` (the bound roadmap unit),
``P_D`` (the documentation-graph unit) and ``P_C`` (their composition) through
the EXISTING evidence owners:

* every decision is the owner's ``_ConsumptionSession`` (``_decide_once``) and
  every run is the owner's producer body (``_produce_in_operation``), with the
  per-contract pin shape of that participant. Only REGISTERED shapes are
  accepted, and ``C_D`` and ``C_C`` are NOT registered, so in production every
  ``P_D`` and ``P_C`` decision is RUN and nothing of theirs is published;
* everything runs inside ONE ``_exclusive`` scope and ONE
  :class:`OperationResourceScope`, with ONE :class:`DevelopmentEvidenceDeadline`
  created by the caller at route entry and shared by every phase;
* each participant's ORIGINAL capability (the roadmap observation's held
  state, the documentation unit's held closure, or the stamp catalog a
  zero-child ``P_D`` decision verified) is adopted by the scope, never copied,
  and held through the final linearization, then released on every unwind;
* a participant FAIL stays the verdict; nothing is retried and no fallback
  starts after any execution began.

``P_D`` is decided first by the stamp catalog (``select_documentation_participant``):
the candidate is reached through the producer's untrusted selection hint, the
index entry and the participant's OWN retained CAS objects (``catalog`` I/O).
The catalog is the signed manifests object of exactly that pin, so the decision
only reaches a SKIP after the owner verified the complete signed graph that
holds it; a raw or self-hashed catalog never decides anything.

The composition (``C_C``) runs in process over the two owner-issued outcomes.
Its publication goes through the producer, whose last owned local check before
the single index rename is :func:`prepublication_boundary`; acceptance happens
only at :func:`final_linearization`, whose approval sets are EMPTY. So this
module never accepts anything in production: the result is Unknown
(``composition-contract-unreviewed``) and the caller never reports it as a
verdict. Labelled TEST trust in the tests patches those sets inside the test.
"""

from __future__ import annotations

import functools
import hashlib
import json
import os
import platform
import sys
import threading
import time
from collections.abc import Callable, Mapping
from contextlib import ExitStack
from contextvars import ContextVar
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from literate_ai.application.pinned_test_dispatch import (
    DispatchAction,
    Pin,
    PinKind,
    pin_closure_identity,
    pin_plan_identity,
)
from literate_ai.contracts import (
    ProjectTestEvidence,
    ProjectTestReceipt,
    ProjectTestSummary,
    TestedPinBinding,
    VersionedContentRef,
    canonical_identity,
)
from literate_ai.contracts.documentation_composition import (
    COMPOSITION_COORDINATE,
    COMPOSITION_TCB_MODULES,
    DOCUMENTATION_COORDINATE,
    ROADMAP_COORDINATE,
    composition_contract_document,
    documentation_consumer_contract_document,
)
from literate_ai.contracts.documentation_unit import (
    DOCUMENTATION_LINK_TARGET_RESIDUAL,
    DOCUMENTATION_RUNTIME_RESIDUAL,
)
from literate_ai.contracts.identity import ContentIdentity, canonical_json_bytes

from . import development_evidence as owner
from .development_evidence_configuration import load_development_evidence_configuration
from .documentation_composition import (
    CompositionUnknown,
    IoLedger,
    OperationResourceScope,
    OwnedStampCandidate,
    compose_participant_outcomes,
    final_linearization,
    prepublication_boundary,
    select_documentation_participant,
)

# Loaded with the composed operation so the production residual gate can
# consult the reviewed scoped C_C closure without importing anything itself.
from .documentation_composition_gate import composition_gate_closure  # noqa: F401
from .documentation_stamps import (
    StampCatalog,
    StampUnavailable,
    verify_stamp_catalog,
)
from .operation_meter import charge

DOCUMENTATION_SUBJECT_SCHEMA = "literate-ai/documentation-unit-subject@1"
DOCUMENTATION_MANIFESTS_SCHEMA = "literate-ai/documentation-unit-closures@1"
DOCUMENTATION_TARGET_SCHEMA = "literate-ai/documentation-unit-target@1"
DOCUMENTATION_SELECTION_SCHEMA = "literate-ai/documentation-stamp-selection@1"
COMPOSITION_SUBJECT_SCHEMA = "literate-ai/documentation-authority-subject@1"
COMPOSITION_TARGET_SCHEMA = "literate-ai/documentation-authority-target@1"
COMPOSITION_MANIFESTS_SCHEMA = "literate-ai/documentation-authority-tcb@1"
FAIL_VERDICT_SCHEMA = "literate-ai/participant-fail-verdict@1"
# The FRESH (unmediated) documentation unit's own residuals, kept in every
# document of an unmediated subject: its runtime is NOT natively mediated, and
# link-target metadata is observed by pathname. A natively mediated subject
# (``documentation_mediated_unit``) derives its residuals from its own S
# instead (``mediated_open_residuals``); the production gate adds the S4c
# natives unless the reviewed per-subject closure re-derives.
DOCUMENTATION_UNIT_RESIDUALS = frozenset(
    {
        DOCUMENTATION_RUNTIME_RESIDUAL,
        DOCUMENTATION_LINK_TARGET_RESIDUAL,
    }
)
COMPOSITION_RESIDUALS_KEPT = frozenset({"composition-participant-residual"})
# Unknown reasons at a genuinely unsupported boundary BEFORE any execution:
# only these may let the caller fall back canonically, inside the original
# remaining budget.
UNSUPPORTED_BEFORE_EXECUTION = frozenset(
    {"documentation_composition.platform_unsupported"}
)
_SHARED_PREFIXES = ("documentation", "roadmap", "layout")


def _digest(content: bytes) -> ContentIdentity:
    return canonical_identity({"sha256": hashlib.sha256(content).hexdigest()})


def documentation_consumer_identity() -> ContentIdentity:
    return canonical_identity(documentation_consumer_contract_document())


def composition_consumer_identity() -> ContentIdentity:
    return canonical_identity(composition_contract_document())


def documentation_target_identity(executable: str) -> ContentIdentity:
    """``T`` for the documentation unit: computed with NO child and no open."""

    if type(executable) is not str or not os.path.isabs(executable):
        raise CompositionUnknown("runtime_executable_unknown")
    return canonical_identity(
        {
            "schema": DOCUMENTATION_TARGET_SCHEMA,
            "platform": sys.platform,
            "machine": platform.machine(),
            "runtime_executable": os.path.realpath(executable),
        }
    )


def documentation_profile_target_identity(runtime) -> ContentIdentity:
    """``T`` a reviewed mediated profile names for ``C_D``: the same document
    as :func:`documentation_target_identity`, from the S4b entry's executable
    (no observation)."""

    return canonical_identity(
        {
            "schema": DOCUMENTATION_TARGET_SCHEMA,
            "platform": sys.platform,
            "machine": platform.machine(),
            "runtime_executable": runtime.runtime_executable,
        }
    )


def composition_target_identity() -> ContentIdentity:
    """``T`` for ``C_C``: the STABLE in-process runtime entry the trust policy
    is scoped to (never the participant pins, which the pin already binds, so
    a configured ``C_C`` trust stays valid across participant changes)."""

    return canonical_identity(
        {
            "schema": COMPOSITION_TARGET_SCHEMA,
            "entry": "in-process",
            "tcb_modules": list(COMPOSITION_TCB_MODULES),
            "platform": sys.platform,
            "machine": platform.machine(),
        }
    )


def documentation_selection_key(
    *,
    repository: str,
    consumer_contract: ContentIdentity,
    target: ContentIdentity,
    project_root: str,
) -> ContentIdentity:
    """The selection key of ``P_D``'s owned stamp-catalog pointer."""

    return canonical_identity(
        {
            "schema": DOCUMENTATION_SELECTION_SCHEMA,
            "repository": repository,
            "consumer_contract": consumer_contract.uri,
            "target": target.uri,
            "project_root": os.path.abspath(project_root),
        }
    )


def documentation_selection_hint(documents, configuration):
    """The producer's hint for a ``C_D`` publication, or None without a catalog.

    Untrusted routing only; the consumer still verifies the complete signed
    graph whose manifests object holds the catalog.
    """

    from .mediated_input_selection import selection_hint_bytes

    manifests = json.loads(documents.manifests_bytes)
    if manifests.get("stamp_catalog") is None:
        return None
    key = documentation_selection_key(
        repository=configuration.repository,
        consumer_contract=documents.consumer_contract,
        target=documents.target,
        project_root=manifests["project_root"],
    )
    pin = documents.pin
    return key, selection_hint_bytes(key, pin.identity, pin_plan_identity(pin))


# --- Documents ----------------------------------------------------------------


def _receipt_and_binding(
    pin: Pin,
    contract: ContentIdentity,
    *,
    project_id: str,
    revision: ContentIdentity,
    subject: ContentIdentity,
    suite: str,
):
    plan = pin_plan_identity(pin)
    binding = TestedPinBinding(
        contract,
        "pin",
        pin.identity,
        pin.identity,
        pin.kind.value,
        pin.coordinate,
        plan,
        project_id,
        revision,
        (),
        None,
        None,
        contract,
        None,
        None,
        (),
        (),
        "unknown",
    )
    receipt = ProjectTestReceipt(
        project_id,
        revision,
        pin.identity,
        VersionedContentRef("test-suite", suite, "1.0.0", contract),
        "passed",
        ProjectTestSummary(total=1, passed=1, failed=0, skipped=0),
        canonical_identity({"contract": contract.uri, "pin": pin.identity.uri}),
        tuple(
            sorted(
                (
                    ProjectTestEvidence("lifecycle-plan", plan),
                    ProjectTestEvidence("test-report", subject),
                    ProjectTestEvidence("test-runner", contract),
                    ProjectTestEvidence("tested-pin-binding", binding.identity),
                ),
                key=lambda item: (item.kind, item.identity.uri),
            )
        ),
    )
    return receipt, binding


def _documents(
    pin: Pin,
    contract: ContentIdentity,
    target: ContentIdentity,
    *,
    project_id: str,
    revision: ContentIdentity,
    subject_bytes: bytes,
    manifests_bytes: bytes,
    journal_bytes: bytes | None,
    residuals: frozenset[str],
    suite: str,
) -> owner.BoundUnitDocuments:
    receipt, binding = _receipt_and_binding(
        pin,
        contract,
        project_id=project_id,
        revision=revision,
        subject=_digest(subject_bytes),
        suite=suite,
    )
    return owner.BoundUnitDocuments(
        pin,
        receipt,
        binding,
        canonical_json_bytes(receipt.to_dict()),
        canonical_json_bytes(binding.to_dict()),
        manifests_bytes,
        subject_bytes,
        journal_bytes,
        contract,
        target,
        residuals,
    )


def documentation_pin(
    data_closure_identity: str, subject_bytes: bytes, target: ContentIdentity
) -> Pin:
    """``P_D``: the exact pinned bytes, the typed outcome and the runtime."""

    contract = documentation_consumer_identity()
    return Pin(
        pin_closure_identity(
            kind=PinKind.DOCUMENTATION_AUTHORITY,
            coordinate=DOCUMENTATION_COORDINATE,
            own_identity=contract,
            dependencies=(
                ContentIdentity.parse_uri(data_closure_identity),
                _digest(subject_bytes),
                target,
            ),
        ),
        PinKind.DOCUMENTATION_AUTHORITY,
        DOCUMENTATION_COORDINATE,
        (DOCUMENTATION_COORDINATE,),
        (DOCUMENTATION_COORDINATE,),
        own_identity=contract,
    )


def _snapshot(inputs) -> dict[str, str]:
    """Shared-input snapshot: relative coordinate -> content identity."""

    snapshot: dict[str, str] = {}
    for labels, identity in inputs:
        for label in labels:
            prefix, _, path = str(label).partition(":")
            if prefix not in _SHARED_PREFIXES or not path:
                continue
            if snapshot.setdefault(path, identity) != identity:
                raise CompositionUnknown("shared_snapshot_conflict")
    return snapshot


def documentation_subject_bytes(observation) -> bytes:
    mediated = getattr(observation, "mediated_subject", None)
    if mediated is not None:
        return canonical_json_bytes(mediated)
    return canonical_json_bytes(
        {
            "schema": DOCUMENTATION_SUBJECT_SCHEMA,
            "unit_contract": observation.contract_identity,
            "outcome": observation.outcome.to_dict(),
            "runtime": observation.runtime,
        }
    )


def documentation_manifests_bytes(observation, project_root: Path) -> bytes:
    catalog = observation.stamp_catalog
    return canonical_json_bytes(
        {
            "schema": DOCUMENTATION_MANIFESTS_SCHEMA,
            "project_root": os.path.abspath(project_root),
            "data": {
                "identity": observation.data_closure_identity,
                "inputs": [
                    [list(labels), ident] for labels, ident in observation.inputs
                ],
            },
            "stamp_catalog": None if catalog is None else catalog.to_document(),
            "mediated": getattr(observation, "mediated_manifests", None),
        }
    )


def documentation_documents(
    subject_bytes: bytes,
    manifests_bytes: bytes,
    *,
    project_id: str,
    target: ContentIdentity,
    journal_bytes: bytes | None,
    residuals: frozenset[str] | None = None,
) -> tuple[Pin, owner.BoundUnitDocuments]:
    """The ONE construction of ``P_D``'s R/B/M/S/J, run and zero-child alike.

    ``residuals`` is the caller's OWN derivation for a mediated S (the
    producer's from the live witness, a consumer's against its own
    projection); without it a mediated S keeps every residual its derivation
    could remove, and an unmediated S keeps ``DOCUMENTATION_UNIT_RESIDUALS``.
    """

    manifests = json.loads(manifests_bytes)
    if residuals is None:
        residuals = _default_residuals(subject_bytes)
    data = manifests["data"]["identity"]
    pin = documentation_pin(data, subject_bytes, target)
    return pin, _documents(
        pin,
        documentation_consumer_identity(),
        target,
        project_id=project_id,
        revision=canonical_identity({"documentation_closure": data}),
        subject_bytes=subject_bytes,
        manifests_bytes=manifests_bytes,
        journal_bytes=journal_bytes,
        residuals=residuals,
        suite="documentation-graph-unit",
    )


def _default_residuals(subject_bytes: bytes) -> frozenset[str]:
    from .documentation_mediated_unit import (
        MEDIATED_SUBJECT_SCHEMA,
        mediated_open_residuals,
    )

    subject = json.loads(subject_bytes)
    if type(subject) is dict and subject.get("schema") == MEDIATED_SUBJECT_SCHEMA:
        return frozenset(
            mediated_open_residuals(
                subject.get("residuals") or (),
                kernel_closed=False,
                link_targets_held=False,
            )
        )
    return DOCUMENTATION_UNIT_RESIDUALS


def mediated_documentation_consumer_documents(
    documents: owner.BoundUnitDocuments,
    *,
    configuration,
    target,
    deadline,
    hold: Callable[[object], None],
) -> owner.BoundUnitDocuments:
    """The zero-child consumer's residual derivation and native closure.

    No process starts. The operator-named profile (the same reviewed
    mediated profile as ``P_R``'s) selects the S4b runtime; the consumer
    binds its OWN projection of a documentation child, re-derives the open
    residuals from the signed S (the kernel attestation checked against that
    projection, the held link-target record), and only then issues the
    consumer closure (``issue_consumer_subject_closure``: S must carry
    exactly this projection). Anything else keeps every residual (RUN).

    The projection's ORIGINAL custody (runtime files by descriptor, startup
    sources, sealed archive, bound namespace) is handed to ``hold`` at once
    and stays held through the decision, the pre-publication boundary and the
    final linearization; it is never re-taken.
    """

    import dataclasses
    import tempfile

    from literate_ai.contracts.mediated_consumer_closure import (
        documentation_consumer_input_closure_for,
    )
    from literate_ai.contracts.roadmap_unit import (
        SUPPORTED_RUNTIMES,
        mediated_consumer_profile,
    )

    from .documentation_mediated_unit import (
        MEDIATED_SUBJECT_SCHEMA,
        consumer_kernel_closed,
        hold_consumer_projection,
        mediated_open_residuals,
    )

    subject = json.loads(documents.subject_bytes)
    if type(subject) is not dict or subject.get("schema") != MEDIATED_SUBJECT_SCHEMA:
        return documents
    name = getattr(configuration, "mediated_profile", None)
    profile = None if name is None else mediated_consumer_profile(name)
    if (
        profile is None
        or documentation_consumer_input_closure_for(profile.name) is None
    ):
        return documents
    runtimes = [item for item in SUPPORTED_RUNTIMES if item.name == profile.runtime]
    if len(runtimes) != 1 or documentation_profile_target_identity(runtimes[0]) != (
        target
    ):
        return documents
    custody = hold_consumer_projection(
        runtimes[0], deadline, Path(tempfile.gettempdir())
    )
    hold(custody)
    projection = custody.projection
    derived = frozenset(
        mediated_open_residuals(
            subject.get("residuals") or (),
            kernel_closed=consumer_kernel_closed(subject, projection),
            link_targets_held=subject.get("link_targets") == "held",
        )
    )
    documents = dataclasses.replace(documents, open_residuals=derived)
    try:
        return owner.issue_consumer_subject_closure(
            documents, projection=projection.identity
        )
    except owner.DevelopmentEvidenceUnknown:
        return documents


def composition_pin(participants: tuple[Pin, Pin]) -> Pin:
    """``P_C``: the ``pin_from_composition`` fold with ``C_C`` as own identity."""

    contract = composition_consumer_identity()
    ordered = tuple(
        sorted((item.identity for item in participants), key=lambda i: i.uri)
    )
    return Pin(
        pin_closure_identity(
            kind=PinKind.COMPOSITION,
            coordinate=COMPOSITION_COORDINATE,
            own_identity=contract,
            dependencies=ordered,
        ),
        PinKind.COMPOSITION,
        COMPOSITION_COORDINATE,
        (COMPOSITION_COORDINATE,),
        (COMPOSITION_COORDINATE,),
        own_identity=contract,
        participants=ordered,
    )


def _tcb_document(ledger: IoLedger) -> bytes:
    """``P_C``'s M: the TCB module digests; every open and read is charged."""

    from .documentation_composition import _module_digest

    record = ledger.recorder("composition", "composition")
    return canonical_json_bytes(
        {
            "schema": COMPOSITION_MANIFESTS_SCHEMA,
            "tcb": [
                [name, _module_digest(name, record)] for name in COMPOSITION_TCB_MODULES
            ],
        }
    )


def documentation_scope(project) -> tuple[str, ...]:
    """``P_D``'s declared input scope, relative: documentation roots and skill."""

    root = Path(os.path.abspath(project.root))
    scope = []
    for item in (*project.roots("documentation"), project.agent_skill):
        relative = os.path.relpath(os.path.abspath(item), root)
        if relative == ".." or relative.startswith("../"):
            continue
        scope.append("" if relative == "." else relative.replace(os.sep, "/"))
    return tuple(scope)


def _within(path: str, scope: tuple[str, ...]) -> bool:
    return any(
        not prefix or path == prefix or path.startswith(prefix + "/")
        for prefix in scope
    )


# --- Held participant capabilities ------------------------------------------


class _Held:
    """ONE participant's original capability, adopted by the scope by identity.

    It is attached exactly once (the original); a second attach refuses. The
    scope rechecks it and releases it (with every stack it owns) once.

    Only its ORIGINAL owner (the process and thread that created it, inside
    the operation) releases it; a foreign release is refused and changes
    nothing, so the owner's custody stays held.
    """

    def __init__(self, name: str) -> None:
        self.name = name
        self._check: Callable[[], None] | None = None
        self._releases: list[Callable[[], None]] = []
        self._released = False
        self._pid = os.getpid()
        self._thread = threading.get_ident()

    def attach(self, check: Callable[[], None]) -> None:
        if self._check is not None:
            raise CompositionUnknown("capability_replacement_refused")
        self._check = check

    def own(self, release: Callable[[], None]) -> None:
        if self._released:
            release()
            raise CompositionUnknown("capability_released")
        self._releases.append(release)

    def require_unchanged(self) -> None:
        if self._released or self._check is None:
            raise CompositionUnknown(f"capability_absent:{self.name}")
        self._check()

    def release(self) -> None:
        if self._released:
            return
        if self._pid != os.getpid() or self._thread != threading.get_ident():
            raise CompositionUnknown(f"capability_release_foreign:{self.name}")
        self._released = True
        failures = []
        for release in reversed(self._releases):
            try:
                release()
            except Exception as exc:  # noqa: BLE001 - release every resource
                failures.append(exc)
        if failures:
            raise failures[0]


class _StampCapability:
    """``P_D``'s zero-child capability: its signed catalog, verified by lstat."""

    def __init__(
        self, catalog: StampCatalog, anchors, ledger: IoLedger, custody=()
    ) -> None:
        self.catalog = catalog
        self.anchors = dict(anchors)
        self.ledger = ledger
        # The consumer projection's ORIGINAL custody (never re-taken).
        self.custody = tuple(custody)

    def verify(self, phase: str) -> None:
        for held in self.custody:
            held.require_current()
        verdict = verify_stamp_catalog(
            self.catalog,
            self.anchors,
            record=self.ledger.recorder(DOCUMENTATION_COORDINATE, phase),
        )
        if not verdict.current:
            raise owner.DevelopmentEvidenceUnknown(f"stamp:{verdict.reason}")


class _CatalogObservation:
    """Zero-child ``P_D`` observation for the owner's consumption session.

    Its documents are reconstructed from the participant's OWN signed S and M
    objects (the same construction a producer uses); the owner then requires
    the index entry to name exactly these objects and verifies the complete
    signed graph. Currentness is the stamp catalog of that M: stat only.
    """

    def __init__(self, documents, outcome, capability: _StampCapability) -> None:
        self.documents = documents
        self.result = outcome
        self._capability = capability

    def recheck_subject(self, *, deadline) -> None:
        deadline.remaining()
        self._capability.verify("decision")

    def require_current(self) -> None:
        self._capability.verify("currentness")


class _RunObservation:
    """``P_D`` RUN observation: the documentation unit's ORIGINAL held closure."""

    def __init__(self, documents, outcome, closure, isolation=None) -> None:
        self.documents = documents
        self.result = outcome
        self._closure = closure
        self._isolation = isolation

    def recheck_subject(self, *, deadline) -> None:
        deadline.remaining()
        self._closure.require_unchanged()

    def require_current(self) -> None:
        self._closure.require_unchanged()

    def publication_guard(self) -> None:
        """A ``P_D`` PUBLICATION (never its selection or a reuse decision)
        re-observes the operation-held ADR 0078 release-signer isolation
        immediately before the rename: its configuration load delegated that
        capability to the operation, so the publication is still gated on it."""

        if self._isolation is not None:
            self._isolation.require_unchanged()


class _CompositionObservation:
    """``P_C`` observation for the owner's session and producer.

    ``require_current`` (the owner's local checks) re-admits the live scope's
    exact composition record and, outside an observation pass, also runs the
    full boundary. The REAL publication seam is ``publication_guard``: the
    producer calls it after every mutable callback, gate, configuration and
    trust recheck, immediately before the original final deadline and the
    single index rename. It refuses a mixed composition and rechecks every
    held participant capability, so an already-mixed composition is never
    published.
    """

    def __init__(self, documents, scope, composition) -> None:
        self.documents = documents
        self.result = composition
        self._scope = scope
        self._composition = composition
        self.guards = 0

    def _check(self) -> None:
        from literate_ai.projects import _PROJECT_OBSERVATION_PASS

        if _PROJECT_OBSERVATION_PASS.get() is not None:
            # Inside P_C's own (empty) pass a participant's held observation
            # refuses a foreign pass; admission only. The boundary follows.
            self._scope._admit_composition(self._composition)
            return
        prepublication_boundary(self._scope, self._composition)

    def recheck_subject(self, *, deadline) -> None:
        deadline.remaining()
        self._check()

    def require_current(self) -> None:
        self._check()

    def publication_guard(self) -> None:
        prepublication_boundary(self._scope, self._composition)
        self.guards += 1


# --- Results --------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class ComposedDocumentationResult:
    """The composed operation's outcome. Only ``accepted`` is ever a verdict."""

    accepted: bool
    verdict: str | None
    reason: str | None
    executed: bool
    ledger: IoLedger
    sources: Mapping[str, str] = field(default_factory=dict)
    published: tuple[str, ...] = ()
    documentation: Any = None
    roadmap: Any = None
    verdict_from: str | None = None

    @property
    def unsupported_before_execution(self) -> bool:
        return (not self.executed) and self.reason in UNSUPPORTED_BEFORE_EXECUTION


@dataclass(slots=True)
class _Progress:
    executed: bool = False
    sources: dict[str, str] = field(default_factory=dict)
    published: list[str] = field(default_factory=list)
    # Participant pins the owner ADMITTED in this operation under its
    # production gates: a SKIP (an empty residual and key-purpose gate held at
    # the trusted tail) or a publication (both gates empty before signing).
    # The scoped C_C gate closure reads only this record (TC-R1R3).
    admitted: dict[str, str] = field(default_factory=dict)
    documentation: Any = None
    roadmap: Any = None


def _status(result) -> str | None:
    status = getattr(result, "status", None)
    return status if status in ("pass", "fail") else None


def _fail_pin(participant: str, result) -> str:
    """A FAIL verdict's operation-local pin: never published or reused."""

    return canonical_identity(
        {
            "schema": FAIL_VERDICT_SCHEMA,
            "participant": participant,
            "result": result.to_dict(),
        }
    ).uri


def run_composed_documentation_authority(
    project,
    *,
    project_id: str,
    deadline: owner.DevelopmentEvidenceDeadline,
    roadmap_observe: owner.BoundUnitObserver,
    roadmap_run_unit: owner.BoundUnitObserver,
    runtime_executable: str | None = None,
    documentation_toolchain=None,
    documentation_run_gate: Callable[[Callable], Callable] | None = None,
    configuration_path: Path | None = None,
    clock: Callable[[], float] = time.time,
    revision: Callable[..., str] = owner.git_revision,
    load_configuration: Callable[..., Any] = load_development_evidence_configuration,
    ledger: IoLedger | None = None,
    hooks: Mapping[str, Callable[[], None]] | None = None,
) -> ComposedDocumentationResult:
    """ONE composed decision-and-run operation under ONE original deadline.

    Never raises an expected failure: every Unknown is a result with a
    distinct code and ``accepted=False``. Unexpected errors propagate after
    every held capability is released.
    """

    ledger = IoLedger() if ledger is None else ledger
    hooks = dict(hooks or {})
    progress = _Progress()

    def unknown(code: str) -> ComposedDocumentationResult:
        return ComposedDocumentationResult(
            False,
            None,
            code,
            progress.executed,
            ledger,
            dict(progress.sources),
            tuple(progress.published),
            progress.documentation,
            progress.roadmap,
        )

    if type(deadline) is not owner.DevelopmentEvidenceDeadline:
        raise TypeError("deadline must be the operation's DevelopmentEvidenceDeadline")
    if owner._ACTIVE.get():
        return unknown("development_evidence.reentrant")
    if not (sys.platform == "linux" and os.name == "posix"):
        return unknown("documentation_composition.platform_unsupported")
    try:
        deadline.remaining()
    except owner.DevelopmentEvidenceUnknown as exc:
        return unknown(exc.code)
    common = dict(
        project_id=project_id,
        project_root=Path(project.root),
        configuration_path=configuration_path,
        clock=clock,
        monotonic=deadline.clock,
        load_configuration=load_configuration,
        deadline=deadline,
    )
    try:
        with owner.composed_operation(), OperationResourceScope(ledger=ledger) as scope:
            result = _operate(
                scope,
                project,
                common=common,
                deadline=deadline,
                roadmap_observe=roadmap_observe,
                roadmap_run_unit=roadmap_run_unit,
                runtime_executable=runtime_executable or sys.executable,
                documentation_toolchain=documentation_toolchain,
                documentation_run_gate=documentation_run_gate,
                revision=revision,
                ledger=ledger,
                hooks=hooks,
                progress=progress,
            )
    except CompositionUnknown as exc:
        return unknown(exc.code)
    except owner.DevelopmentEvidenceUnknown as exc:
        return unknown(exc.code)
    return result


def _charged(meter, participant, phase, function, /, *args, **kwargs):
    """Run ONE owner step with its actual I/O charged to (participant, phase)."""

    with charge(meter, participant, phase):
        return function(*args, **kwargs)


def _hook(hooks, name: str) -> None:
    hooks.get(name, lambda: None)()


def _roadmap(
    scope,
    *,
    inputs_scope,
    common,
    roadmap_observe,
    roadmap_run_unit,
    revision,
    ledger,
    hooks,
    progress,
):
    """Decide ``P_R`` through the session; on a miss run it through the producer."""

    from .release_evidence import delegate_release_signer_isolation
    from .roadmap_unit import RoadmapOutcome, roadmap_bound_unit_consumer_identity

    held = scope.adopt(ROADMAP_COORDINATE, _Held(ROADMAP_COORDINATE))
    # ADR 0081 / ADR 0078: the release-signer isolation (project-definition
    # placements, release-policy placements, the selected policy and its
    # pinned trust document) is captured ONCE, here, in the phase of the
    # participant that owns the release policy. The other participants'
    # configuration loads compare their key with THIS capability and never
    # open those inputs; the operation re-observes it with P_R's capability
    # (pre-publication boundary, final linearization) and before a P_D
    # publication.
    isolation = _charged(
        ledger,
        ROADMAP_COORDINATE,
        "selection",
        delegate_release_signer_isolation,
        Path(common["project_root"]),
        # Admission requires THIS operation's genuine scope to be live.
        scope=scope,
    )
    # Held by the operation as a SHARED capability (it gates every
    # participant's trust), rechecked with every other original capability
    # and retired with the scope.
    held_isolation = _Held("release-isolation")
    held_isolation.own(isolation.close)
    held_isolation.attach(isolation.require_unchanged)
    scope.adopt("shared", held_isolation)
    seen: list = []

    def observe(deadline, handoff):
        from .mediated_input_selection import MediatedInputObserver

        if isinstance(roadmap_observe, MediatedInputObserver):
            # The zero-child selection's own configuration load admits the
            # operation's ONE delegated isolation (no second capture).
            observation = roadmap_observe(
                deadline, handoff, release_isolation=isolation
            )
        else:
            observation = roadmap_observe(deadline, handoff)
        seen.append(observation)
        return observation

    # Every P_R configuration load (consumer and producer) admits the SAME
    # delegated isolation: exactly ONE capture per composed operation.
    load = common["load_configuration"]
    common = dict(
        common,
        load_configuration=functools.partial(load, release_isolation=isolation),
    )

    stack, operation = ExitStack(), ExitStack()
    try:
        decision = _charged(
            ledger,
            ROADMAP_COORDINATE,
            "decision",
            owner.decide_in_operation,
            shape=owner.ROADMAP_PIN_SHAPE,
            stack=stack,
            operation=operation,
            observe=observe,
            **common,
        )
    except BaseException as exc:
        owner._release_under(exc, stack, operation)
        raise
    closed = owner._release(stack)
    if decision.action is DispatchAction.SKIP and closed is None:
        observation = seen[-1]
        held.own(operation.close)
        held.attach(observation.require_current)
        progress.sources[ROADMAP_COORDINATE] = "reuse"
        documents = observation.documents
        progress.admitted[ROADMAP_COORDINATE] = documents.pin.identity.uri
        result = observation.result
        if result is None:
            # The zero-child selection executed nothing. Its documents' S is
            # authenticated ONLY by the owner's complete graph verification,
            # which this SKIP has passed; only a PASS is ever published.
            outcome = json.loads(documents.subject_bytes).get("outcome")
            if outcome != RoadmapOutcome("pass").to_dict():
                raise CompositionUnknown("participant_unknown:roadmap:reused_outcome")
            result = RoadmapOutcome("pass")
    else:
        failure = owner._release(operation)
        if closed is not None and not owner._expected(closed):
            raise closed
        if failure is not None and not owner._expected(failure):
            raise failure
        _hook(hooks, "roadmap_before_run")
        ran: list = []
        run_stack = ExitStack()
        held.own(run_stack.close)

        def run_unit(deadline, handoff):
            progress.executed = True
            observation = roadmap_run_unit(deadline, handoff)
            ran.append(observation)
            return observation

        production = _charged(
            ledger,
            ROADMAP_COORDINATE,
            "runtime",
            owner.produce_in_operation,
            shape=owner.ROADMAP_PIN_SHAPE,
            operation=run_stack,
            run_unit=run_unit,
            revision=revision,
            **common,
        )
        if production.published:
            progress.published.append(ROADMAP_COORDINATE)
            progress.admitted[ROADMAP_COORDINATE] = (
                production.documents.pin.identity.uri
            )
        if not ran:
            raise CompositionUnknown(f"participant_unknown:roadmap:{production.reason}")
        observation = ran[-1]
        # A FAIL issues no documents: its original capability is the held
        # bound state's input recheck (the verdict's inputs), never a pin.
        held.attach(
            observation.require_current
            if observation.documents is not None
            else observation.require_inputs_current
        )
        progress.sources[ROADMAP_COORDINATE] = "run"
        documents = production.documents
        result = production.result
    progress.roadmap = result
    status = _status(result)
    if status is None:
        raise CompositionUnknown("participant_unknown:roadmap")
    if status == "pass":
        if documents is None:
            documents = owner._require_documents(
                getattr(observation, "documents", None)
            )
        pin = documents.pin.identity.uri
        contract = documents.consumer_contract.uri
        manifests = json.loads(documents.manifests_bytes)
        data = manifests.get("data") or {}
        inputs = [
            (tuple(item["labels"]), item["content_identity"])
            for item in data.get("inputs", ())
        ] + [(tuple(item["labels"]), "absent") for item in data.get("absences", ())]
        pin_object = documents.pin
    else:
        pin = _fail_pin(ROADMAP_COORDINATE, result)
        contract = roadmap_bound_unit_consumer_identity().uri
        inputs, pin_object = (), None
    scope.derive(ROADMAP_COORDINATE, pin)
    snapshot = _snapshot(inputs)
    outcome = scope.issue(
        participant=ROADMAP_COORDINATE,
        consumer_contract=contract,
        pin=pin,
        status=status,
        shared=snapshot,
        source=progress.sources[ROADMAP_COORDINATE],
        # Every coordinate P_R pinned inside P_D's declared inputs must be in
        # P_D's snapshot too: complete coverage, never an omitted agreement.
        required=tuple(key for key in snapshot if _within(key, inputs_scope)),
    )
    return outcome, contract, pin_object, isolation


def _documentation_candidate(project, *, common, target, anchors, ledger, hold):
    """Reach ``P_D``'s owned catalog: hint, index entry, own CAS objects."""

    from .development_evidence_store import (
        DevelopmentEvidenceIndexEntry,
        read_index_entry,
    )
    from .evidence_storage import FileSystemEvidenceStore
    from .mediated_input_selection import _parse_hint, read_selection_hint

    contract = documentation_consumer_identity()
    configuration = common["load_configuration"](
        role="consumer",
        project_id=common["project_id"],
        project_root=Path(project.root),
        workflow=contract,
        target=target,
        path=common["configuration_path"],
    )
    ledger.record(
        DOCUMENTATION_COORDINATE, "selection", "catalog", "trust-configuration"
    )
    if configuration is None:
        return None, None
    key = documentation_selection_key(
        repository=configuration.repository,
        consumer_contract=contract,
        target=target,
        project_root=str(project.root),
    )
    raw = read_selection_hint(configuration.index_root, key)
    ledger.record(DOCUMENTATION_COORDINATE, "selection", "catalog", "selection-hint")
    if raw is None:
        return None, None
    pin_identity, plan_identity = _parse_hint(raw, key)
    entry_bytes = read_index_entry(
        configuration.index_root, pin_identity, plan_identity
    )
    ledger.record(DOCUMENTATION_COORDINATE, "selection", "catalog", "index-entry")
    if entry_bytes is None:
        return None, None
    entry = DevelopmentEvidenceIndexEntry.from_bytes(entry_bytes)
    store = FileSystemEvidenceStore(configuration.store_root)
    hinted = entry.object_map
    subject_bytes = store.get_bytes(hinted["observation"])
    manifests_bytes = store.get_bytes(hinted["manifests"])
    for name in ("observation", "manifests"):
        ledger.record(DOCUMENTATION_COORDINATE, "selection", "catalog", f"cas:{name}")
    try:
        catalog_document = json.loads(manifests_bytes)["stamp_catalog"]
        catalog = StampCatalog.from_document(catalog_document)
    except (ValueError, KeyError, TypeError, StampUnavailable):
        return None, None
    pin, documents = documentation_documents(
        subject_bytes,
        manifests_bytes,
        project_id=common["project_id"],
        target=target,
        journal_bytes=None,
    )
    if pin.identity != pin_identity or pin_plan_identity(pin) != plan_identity:
        return None, None
    documents = mediated_documentation_consumer_documents(
        documents,
        configuration=configuration,
        target=target,
        deadline=common["deadline"],
        hold=hold,
    )
    return OwnedStampCandidate(pin.identity.uri, catalog, catalog.identity), documents


def _definition_binding(project) -> tuple[str, str]:
    """(closure label, content identity) of the definition bytes the caller's
    project INTERPRETS; a project without its held snapshot is Unknown."""

    snapshot = getattr(project, "_snapshot", None)
    if snapshot is None:
        raise CompositionUnknown("participant_unknown:documentation:definition_unbound")
    root = Path(os.path.abspath(project.root))
    relative = Path(os.path.abspath(snapshot.manifest_path)).relative_to(root)
    return "definition:" + relative.as_posix(), snapshot.content_identity.uri


def _definition_bound(project, documents) -> bool:
    """Whether a reuse candidate's pinned definition is the caller's.

    ``P_D`` pins the definition bytes it interpreted into its held closure
    (``bind_definition``); its stamps then prove the CURRENT file is those
    bytes. A reuse is sound only when the caller interprets the same bytes,
    at the same location; anything else, or an unreadable record, is a miss.
    """

    label, identity = _definition_binding(project)
    try:
        inputs = json.loads(documents.manifests_bytes)["data"]["inputs"]
        recorded = [
            ident for labels, ident in inputs if any(item == label for item in labels)
        ]
    except (ValueError, KeyError, TypeError):
        return False
    return recorded == [identity]


def _documentation(
    scope,
    project,
    *,
    common,
    isolation,
    deadline,
    runtime_executable,
    toolchain,
    revision,
    ledger,
    hooks,
    progress,
    run_gate=None,
):
    from .documentation_unit import (
        DocumentationOutcome,
        observe_project_documentation_unit,
    )
    from .roadmap_unit import _package_root

    # The caller's interpretation must be bound to its held definition bytes
    # (refused here, before any capability is taken, when it cannot be).
    _definition_binding(project)
    held = scope.adopt(DOCUMENTATION_COORDINATE, _Held(DOCUMENTATION_COORDINATE))
    target = documentation_target_identity(runtime_executable)
    custody: list = []

    def hold(capability) -> None:
        # Released with the participant's other capabilities (every unwind).
        custody.append(capability)
        held.own(capability.close)

    anchors = {
        "project": Path(project.root),
        "unit": _package_root(),
        "runtime": Path(Path(runtime_executable).anchor),
    }
    try:
        candidate, candidate_documents = _charged(
            ledger,
            DOCUMENTATION_COORDINATE,
            "selection",
            _documentation_candidate,
            project,
            common=common,
            target=target,
            anchors=anchors,
            ledger=ledger,
            hold=hold,
        )
    except Exception as exc:
        # A missing, unsafe, corrupt or substituted pointer, entry or object is
        # a miss (RUN), never a decision; programming errors propagate.
        if not owner._expected(exc) and not isinstance(exc, ValueError | KeyError):
            raise
        candidate, candidate_documents = None, None
    selection = _charged(
        ledger,
        DOCUMENTATION_COORDINATE,
        "selection",
        select_documentation_participant,
        candidate,
        anchors,
        ledger=ledger,
    )
    documents = result = None
    if (
        selection.action == "reuse_candidate"
        and candidate_documents.pin.identity.uri != candidate.pin
    ):
        # A candidate naming another pin than the documents it carries never
        # decides anything: RUN.
        selection = type(selection)("run", "candidate_pin_mismatch")
    if selection.action == "reuse_candidate" and not _definition_bound(
        project, candidate_documents
    ):
        # The candidate's verdict was computed for another interpretation of
        # the project definition than the caller's: RUN.
        selection = type(selection)("run", "candidate_definition_mismatch")
    if selection.action == "reuse_candidate":
        capability = _StampCapability(candidate.catalog, anchors, ledger, custody)
        subject = json.loads(candidate_documents.subject_bytes)
        outcome = DocumentationOutcome(**subject["outcome"])
        observation = _CatalogObservation(candidate_documents, outcome, capability)
        stack, operation = ExitStack(), ExitStack()
        try:
            decision = _charged(
                ledger,
                DOCUMENTATION_COORDINATE,
                "decision",
                owner.decide_in_operation,
                stack=stack,
                operation=operation,
                observe=lambda _deadline, _handoff: observation,
                shape=owner.DOCUMENTATION_PIN_SHAPE,
                **common,
            )
        except BaseException as exc:
            owner._release_under(exc, stack, operation)
            raise
        closed = owner._release(stack)
        if decision.action is DispatchAction.SKIP and closed is None:
            held.own(operation.close)
            held.attach(lambda: capability.verify("currentness"))
            progress.sources[DOCUMENTATION_COORDINATE] = "reuse"
            documents, result = candidate_documents, outcome
            progress.admitted[DOCUMENTATION_COORDINATE] = (
                candidate_documents.pin.identity.uri
            )
        else:
            failure = owner._release(operation)
            for item in (closed, failure):
                if item is not None and not owner._expected(item):
                    raise item
    if documents is None:
        _hook(hooks, "documentation_before_run")
        ran: list = []
        run_stack = ExitStack()
        held.own(run_stack.close)

        mediated: list = []
        checks: list = []

        def recheck() -> None:
            for check in checks:
                check()

        def adopt(closure) -> None:
            held.own(closure.release)
            checks.append(closure.require_unchanged)
            held.attach(recheck)

        def adopt_mediation(state) -> None:
            # The SAME live mediated state (authority, witness, closures),
            # adopted right after the closure: rechecked with it at the final
            # linearization, released on every unwind.
            mediated.append(state)
            held.own(state.close)
            checks.append(state.require_current)

        def run_with(unit_toolchain, unit_deadline, _handoff):
            progress.executed = True
            observed = observe_project_documentation_unit(
                project,
                toolchain=unit_toolchain,
                timeout_seconds=max(
                    unit_deadline.monotonic - unit_deadline.clock(), 1e-9
                ),
                clock=unit_deadline.clock,
                deadline_monotonic=unit_deadline.monotonic,
                stamp_catalog=True,
                adopt=adopt,
                mediation=True,
                adopt_mediation=adopt_mediation,
                bind_definition=True,
            )
            ran.append(observed)
            built = None
            if not observed.unknown:
                if (
                    observed.outcome.status == "pass"
                    and documentation_target_identity(
                        getattr(unit_toolchain, "runtime_executable", None)
                        or runtime_executable
                    )
                    != target
                ):
                    raise owner.DevelopmentEvidenceUnknown("runtime_target_changed")
                _pin, built = documentation_documents(
                    documentation_subject_bytes(observed),
                    documentation_manifests_bytes(observed, Path(project.root)),
                    project_id=common["project_id"],
                    target=target,
                    journal_bytes=canonical_json_bytes(
                        {"child_runs": observed.child_runs, "io": len(observed.io)}
                    ),
                    residuals=(
                        None
                        if observed.mediated_subject is None
                        else frozenset(observed.mediated_subject["open_residuals"])
                    ),
                )
                if observed.mediated_subject is not None and mediated:
                    # The producer's native closure: the authority verifies
                    # the LIVE witness for exactly the subject in S.
                    built = owner.issue_witnessed_subject_closure(
                        built,
                        authority=mediated[-1].authority,
                        witness=mediated[-1].witness,
                    )
            built_box["built"] = built
            documents_for_owner = (
                built
                if observed.outcome is not None and observed.outcome.status == "pass"
                else None
            )
            return _RunObservation(
                documents_for_owner, observed.outcome, held, isolation
            )

        built_box: dict = {"built": None}
        if run_gate is None:

            def run_unit(unit_deadline, handoff):
                return run_with(toolchain, unit_deadline, handoff)

        else:
            # The production RUN-only pre-execution gate: platform, direct
            # runtime and reviewed profile BEFORE any documentation child.
            run_unit = run_gate(run_with)
        production = _charged(
            ledger,
            DOCUMENTATION_COORDINATE,
            "runtime",
            owner.produce_in_operation,
            shape=owner.DOCUMENTATION_PIN_SHAPE,
            operation=run_stack,
            run_unit=run_unit,
            revision=revision,
            **common,
        )
        if production.published:
            progress.published.append(DOCUMENTATION_COORDINATE)
            progress.admitted[DOCUMENTATION_COORDINATE] = (
                production.documents.pin.identity.uri
            )
        if not ran:
            raise CompositionUnknown(
                f"participant_unknown:documentation:{production.reason}"
            )
        observed = ran[-1]
        if observed.unknown:
            reason = observed.reason or "unknown"
            if reason == "deadline_expired":
                raise owner.DevelopmentEvidenceUnknown("deadline_expired")
            raise CompositionUnknown(f"participant_unknown:documentation:{reason}")
        progress.sources[DOCUMENTATION_COORDINATE] = "run"
        result = observed.outcome
        documents = built_box["built"]
        inputs = observed.inputs
    else:
        manifests = json.loads(documents.manifests_bytes)
        inputs = [
            (tuple(labels), ident) for labels, ident in manifests["data"]["inputs"]
        ]
    progress.documentation = result
    status = _status(result)
    if status is None:
        raise CompositionUnknown("participant_unknown:documentation")
    pin = (
        documents.pin.identity.uri
        if status == "pass"
        else _fail_pin(DOCUMENTATION_COORDINATE, result)
    )
    scope.derive(DOCUMENTATION_COORDINATE, pin)
    outcome = scope.issue(
        participant=DOCUMENTATION_COORDINATE,
        consumer_contract=documentation_consumer_identity().uri,
        pin=pin,
        status=status,
        shared=_snapshot(inputs),
        source=progress.sources[DOCUMENTATION_COORDINATE],
    )
    return outcome, documents.pin if status == "pass" else None


def _operate(
    scope,
    project,
    *,
    common,
    deadline,
    roadmap_observe,
    roadmap_run_unit,
    runtime_executable,
    documentation_toolchain,
    revision,
    ledger,
    hooks,
    progress,
    documentation_run_gate=None,
) -> ComposedDocumentationResult:
    roadmap_outcome, roadmap_contract, roadmap_pin, isolation = _roadmap(
        scope,
        inputs_scope=documentation_scope(project),
        common=common,
        roadmap_observe=roadmap_observe,
        roadmap_run_unit=roadmap_run_unit,
        revision=revision,
        ledger=ledger,
        hooks=hooks,
        progress=progress,
    )
    _hook(hooks, "after_roadmap")
    deadline.remaining()
    # Every later configuration load (P_D, P_C) uses the operation's ONE
    # release-signer isolation; none re-captures it.
    load = common["load_configuration"]
    common = dict(
        common,
        load_configuration=functools.partial(load, release_isolation=isolation),
    )
    documentation_outcome, documentation_pin_object = _documentation(
        scope,
        project,
        common=common,
        isolation=isolation,
        deadline=deadline,
        runtime_executable=runtime_executable,
        toolchain=documentation_toolchain,
        revision=revision,
        ledger=ledger,
        hooks=hooks,
        progress=progress,
        run_gate=documentation_run_gate,
    )
    _hook(hooks, "after_documentation")
    deadline.remaining()
    composition = _charged(
        ledger,
        "composition",
        "composition",
        compose_participant_outcomes,
        scope,
        {
            ROADMAP_COORDINATE: roadmap_outcome,
            DOCUMENTATION_COORDINATE: documentation_outcome,
        },
        consumer_contracts={
            ROADMAP_COORDINATE: roadmap_contract,
            DOCUMENTATION_COORDINATE: documentation_consumer_identity().uri,
        },
    )
    _hook(hooks, "after_compose")
    deadline.remaining()
    if composition.status == "pass":
        _publish_composition(
            scope,
            composition,
            (roadmap_pin, documentation_pin_object),
            common=common,
            revision=revision,
            ledger=ledger,
            hooks=hooks,
            progress=progress,
        )
    _hook(hooks, "before_final")
    # The ONE original deadline: an expired operation is the distinct
    # deadline Unknown here, before any recheck can report it otherwise; the
    # final linearization still checks it LAST.
    deadline.remaining()
    accepted = _charged(
        ledger,
        "composition",
        "final",
        final_linearization,
        scope,
        composition,
        remaining=lambda: deadline.monotonic - deadline.clock(),
    )
    verdict = accepted.composition.status
    return ComposedDocumentationResult(
        True,
        verdict,
        None,
        progress.executed,
        ledger,
        dict(progress.sources),
        tuple(progress.published),
        progress.documentation,
        progress.roadmap,
        accepted.composition.verdict_from,
    )


def composition_subject_bytes(composition) -> bytes:
    """``P_C``'s S: the exact canonical subject of one composition record."""

    return canonical_json_bytes(
        {
            "schema": COMPOSITION_SUBJECT_SCHEMA,
            "contract": composition_consumer_identity().uri,
            "status": composition.status,
            "participants": [list(item) for item in composition.participants],
            "shared": [list(item) for item in composition.shared],
        }
    )


def composition_documents(
    pin: Pin,
    composition,
    *,
    project_id: str,
    manifests_bytes: bytes,
    journal_bytes: bytes | None,
) -> owner.BoundUnitDocuments:
    """``P_C``'s documents for one composition record (decision and producer)."""

    return _documents(
        pin,
        composition_consumer_identity(),
        composition_target_identity(),
        project_id=project_id,
        revision=canonical_identity({"composition": pin.identity.uri}),
        subject_bytes=composition_subject_bytes(composition),
        manifests_bytes=manifests_bytes,
        journal_bytes=journal_bytes,
        residuals=COMPOSITION_RESIDUALS_KEPT,
        suite="documentation-authority-composition",
    )


@dataclass(frozen=True, slots=True, eq=False)
class CompositionGateProof:
    """The in-process facts the scoped ``C_C`` gate closure checks (TC-R1R3).

    Set ONLY around ``P_C``'s own decision and producer calls of one live
    operation: the live scope, its exact composition record, and the
    participant pins the owner admitted in that operation under its
    production gates. It grants nothing: the closure re-derives the subject,
    the pin and the TCB from it and still needs the reviewed records
    (``documentation_composition_approval``), which are EMPTY.
    """

    scope: Any
    composition: Any
    admitted: tuple[tuple[str, str], ...]
    # The ledger phase the closure's own TCB reads are charged to.
    phase: str


_COMPOSITION_GATE_PROOF: ContextVar[CompositionGateProof | None] = ContextVar(
    "literate_ai_composition_gate_proof", default=None
)


def composition_gate_proof() -> CompositionGateProof | None:
    """The proof of the ``P_C`` decision or publication now in progress."""

    return _COMPOSITION_GATE_PROOF.get()


def _publish_composition(
    scope, composition, pins, *, common, revision, ledger, hooks, progress
):
    """Decide ``P_C``; on a miss publish it through the producer (PASS only)."""

    pin = composition_pin(pins)

    def documents(journal):
        return composition_documents(
            pin,
            composition,
            project_id=common["project_id"],
            manifests_bytes=tcb,
            journal_bytes=journal,
        )

    tcb = _charged(ledger, "composition", "composition", _tcb_document, ledger)
    admitted = tuple(sorted(progress.admitted.items()))
    observation = _CompositionObservation(documents(None), scope, composition)
    stack, operation = ExitStack(), ExitStack()
    token = _COMPOSITION_GATE_PROOF.set(
        CompositionGateProof(scope, composition, admitted, "decision")
    )
    try:
        decision = _charged(
            ledger,
            "composition",
            "decision",
            owner.decide_in_operation,
            stack=stack,
            operation=operation,
            observe=lambda _deadline, _handoff: observation,
            shape=owner.COMPOSITION_PIN_SHAPE,
            **common,
        )
    except BaseException as exc:
        owner._release_under(exc, stack, operation)
        raise
    finally:
        _COMPOSITION_GATE_PROOF.reset(token)
    for item in (owner._release(stack), owner._release(operation)):
        if item is not None and not owner._expected(item):
            raise item
    if decision.action is DispatchAction.SKIP:
        progress.sources[COMPOSITION_COORDINATE] = "reuse"
        return
    progress.sources[COMPOSITION_COORDINATE] = "run"
    _hook(hooks, "composition_before_publication")
    publishing = _CompositionObservation(
        documents(canonical_json_bytes({"in_process": True})), scope, composition
    )
    token = _COMPOSITION_GATE_PROOF.set(
        CompositionGateProof(scope, composition, admitted, "prepublication")
    )
    try:
        production = _charged(
            ledger,
            "composition",
            "prepublication",
            owner.produce_in_operation,
            shape=owner.COMPOSITION_PIN_SHAPE,
            operation=None,
            run_unit=lambda _deadline, _handoff: publishing,
            revision=revision,
            **common,
        )
    finally:
        _COMPOSITION_GATE_PROOF.reset(token)
    if production.published:
        progress.published.append(COMPOSITION_COORDINATE)
    _hook(hooks, "after_composition_publication")


def configured_composition_profile() -> str | None:
    """The operator's composition-profile hint, or None (canonical).

    Reads ONLY the optional ``composition_profile`` field of the operator's
    private development-evidence configuration (absent or null: None). It is
    consulted only by ``documentation_review_route`` for a resolved
    ``development`` purpose while some profile is REVIEWED; today none is, so
    in source it is never called. A configuration that refuses (unknown
    profile, unsafe or unreadable file) is canonical here, never composed: an
    unknown hint means fresh execution. The hint grants nothing; every
    participant still loads and validates the full configuration.
    """

    from .development_evidence_configuration import (
        DevelopmentEvidenceConfigurationError,
        read_development_evidence_composition_profile,
    )

    try:
        return read_development_evidence_composition_profile()
    except DevelopmentEvidenceConfigurationError:
        return None


def production_documentation_gate(run: Callable) -> Callable:
    """``P_D``'s production RUN gate: the SAME reviewed pre-execution
    ``RunUnitGate`` as ``P_R``'s (platform, direct runtime, reviewed
    profile), called at most once and never on a reuse; the discovered
    toolchain is the one the mediated documentation unit runs on."""

    from literate_ai import row9_roadmap_subgate as subgate

    return subgate.RunUnitGate(
        unit_for=lambda toolchain: functools.partial(run, toolchain)
    )


class _ProductionComposedRunner:
    """The composed route's runner: ONE deadline, created at route entry.

    ``overrides`` exist only for labelled TEST trust (the configuration
    loader, the revision, hooks and the ledger); production passes none. The
    last gates built are kept in ``gates`` so a test can observe them.
    """

    _OVERRIDES = frozenset({"load_configuration", "revision", "hooks", "ledger"})

    def __init__(
        self, deadline: owner.DevelopmentEvidenceDeadline, **overrides
    ) -> None:
        if set(overrides) - self._OVERRIDES:
            raise TypeError("unsupported composed runner override")
        self.deadline = deadline
        self.overrides = overrides
        self.gates: dict[str, object] = {}

    def fallback_permitted(self) -> bool:
        try:
            self.deadline.remaining()
        except owner.DevelopmentEvidenceUnknown:
            return False
        return True

    def __call__(self, project) -> ComposedDocumentationResult:
        """``P_R`` is the REAL supported mediated, zero-child participant of
        the reviewed row-9 route: the decision is the ``MediatedInputObserver``
        (it starts no process), and only a miss runs the mediated bound unit
        through the pre-execution ``RunUnitGate``. A warm ``P_R`` therefore
        never launches ``BoundUnitBridge``."""

        from literate_ai import row9_roadmap_subgate as subgate

        from . import roadmap_unit_bridge as bridges
        from .mediated_input_selection import MediatedInputObserver

        root = Path(os.path.abspath(project.root))
        gate = subgate.RunUnitGate(
            unit_for=lambda toolchain: (
                bridges.BoundUnitBridge(
                    root, toolchain=toolchain, mediation=True
                ).run_unit
            )
        )
        self.gates = {ROADMAP_COORDINATE: gate}

        def documentation_gate(run):
            built = production_documentation_gate(run)
            self.gates[DOCUMENTATION_COORDINATE] = built
            return built

        return run_composed_documentation_authority(
            project,
            project_id=project.definition.project_id,
            deadline=self.deadline,
            roadmap_observe=MediatedInputObserver(root),
            roadmap_run_unit=gate,
            documentation_run_gate=documentation_gate,
            **self.overrides,
        )


def production_composed_runner(
    deadline: owner.DevelopmentEvidenceDeadline | None = None, **overrides
) -> _ProductionComposedRunner:
    from .roadmap_unit import DEFAULT_UNIT_TIMEOUT_SECONDS

    return _ProductionComposedRunner(
        owner.DevelopmentEvidenceDeadline(DEFAULT_UNIT_TIMEOUT_SECONDS)
        if deadline is None
        else deadline,
        **overrides,
    )


__all__ = [
    "ComposedDocumentationResult",
    "CompositionGateProof",
    "composition_documents",
    "composition_gate_proof",
    "composition_subject_bytes",
    "configured_composition_profile",
    "production_composed_runner",
    "DOCUMENTATION_UNIT_RESIDUALS",
    "UNSUPPORTED_BEFORE_EXECUTION",
    "composition_consumer_identity",
    "composition_pin",
    "composition_target_identity",
    "documentation_consumer_identity",
    "documentation_documents",
    "documentation_pin",
    "documentation_profile_target_identity",
    "mediated_documentation_consumer_documents",
    "production_documentation_gate",
    "documentation_selection_hint",
    "documentation_selection_key",
    "documentation_target_identity",
    "run_composed_documentation_authority",
]

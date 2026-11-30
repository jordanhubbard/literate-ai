"""Authenticate a complete planned run graph, without promoting a receipt."""

from __future__ import annotations

from collections.abc import Callable

from literate_ai.application.evidence_resolution import EvidenceResolutionSession
from literate_ai.contracts.blobs import BlobRef
from literate_ai.contracts.identity import canonical_identity
from literate_ai.security.evidence.checks import (
    EvidenceTrustError,
    check_retention_evidence,
    check_run_evidence,
)
from literate_ai.security.evidence.dsse import DsseEnvelope
from literate_ai.security.evidence.graph import (
    CheckedRunEvidenceGraph,
    EvidenceGraphLimits,
    EvidenceRunRequirement,
    EvidenceVerificationState,
)
from literate_ai.security.evidence.records import (
    DerivationRun,
    EvidenceLocator,
    EvidenceMatrix,
    PlatformRun,
)
from literate_ai.security.evidence.retention import (
    CheckedEvidenceRetention,
    CheckedRetainedEvidenceGraph,
    SignedEvidenceRetention,
)
from literate_ai.security.evidence.storage import (
    EvidenceResolver,
    EvidenceStorageError,
    ResolvedEvidence,
    verify_evidence_bytes,
)
from literate_ai.security.evidence.trust import EvidenceTrustPolicy

_DEFAULT_GRAPH_LIMITS = EvidenceGraphLimits()


def _plan(root, requirements, limits):
    if (
        not isinstance(limits, EvidenceGraphLimits)
        or not isinstance(requirements, tuple)
        or not 1 <= len(requirements) <= min(1024, limits.reads.maximum_objects)
        or any(not isinstance(item, EvidenceRunRequirement) for item in requirements)
    ):
        raise EvidenceTrustError("evidence.graph.plan-invalid")
    limits.reads.require_reference(root)
    nodes = {item.envelope.identity: item for item in requirements}
    if len(nodes) != len(requirements) or root.identity not in nodes:
        raise EvidenceTrustError("evidence.graph.plan-invalid")
    if nodes[root.identity].envelope != root:
        raise EvidenceTrustError("evidence.graph.reference-conflict")
    references = {}
    for item in requirements:
        for reference in (
            item.envelope,
            *(child.blob for child in item.children),
            *(blob for _, blob in item.artifacts),
        ):
            limits.reads.require_reference(reference)
            if references.setdefault(reference.identity, reference) != reference:
                raise EvidenceTrustError("evidence.graph.reference-conflict")
        kind = item.expectation.predicate_type
        child_kind = (
            PlatformRun.SCHEMA
            if kind == EvidenceMatrix.SCHEMA
            else DerivationRun.SCHEMA
        )
        for child in item.children:
            required = nodes.get(child.blob.identity)
            if required is None or required.envelope != child.blob:
                raise EvidenceTrustError("evidence.graph.child-missing")
            if required.expectation.predicate_type != child_kind:
                raise EvidenceTrustError("evidence.graph.child-role-mismatch")
    seen = set()
    pending = [root.identity]
    while pending:
        identity = pending.pop()
        if identity not in seen:
            seen.add(identity)
            pending.extend(child.blob.identity for child in nodes[identity].children)
    if seen != set(nodes):
        raise EvidenceTrustError("evidence.graph.unreachable-run")
    if len(references) > limits.reads.maximum_objects:
        raise EvidenceStorageError("evidence.storage.object-limit")
    if sum(ref.size for ref in references.values()) > limits.reads.maximum_total_bytes:
        raise EvidenceStorageError("evidence.storage.total-limit")
    return nodes, references


def _assert_edges(predicate, requirement):
    artifacts = [("subject", predicate.subject)]
    children = ()
    if isinstance(predicate, EvidenceMatrix):
        children = predicate.cells
    elif isinstance(predicate, PlatformRun):
        children = (("derivation", predicate.derivation),)
        artifacts.append(("environment", predicate.environment))
        artifacts.extend(("check/" + item.name, item.blob) for item in predicate.checks)
    else:
        artifacts.append(("journal", predicate.journal))
        artifacts.extend(("input/" + item.name, item.blob) for item in predicate.inputs)
    if isinstance(predicate, EvidenceMatrix):
        children = tuple((item.name, item.blob) for item in children)
    if children != tuple((item.name, item.blob) for item in requirement.children):
        raise EvidenceTrustError("evidence.graph.child-mismatch")
    if tuple(sorted(artifacts)) != requirement.artifacts:
        raise EvidenceTrustError("evidence.graph.artifact-mismatch")


def _require_locators(locators, references, limits):
    if (
        not isinstance(locators, tuple)
        or not 1 <= len(locators) <= limits.reads.maximum_objects
    ):
        raise EvidenceStorageError("evidence.storage.object-limit")
    locations = {}
    for locator in locators:
        if not isinstance(locator, EvidenceLocator):
            raise EvidenceStorageError("evidence.storage.locator-invalid")
        if references.get(locator.subject.identity) != locator.subject:
            raise EvidenceStorageError("evidence.storage.locator-mismatch")
        key = (locator.subject.identity, locator.store_id)
        if locations.setdefault(key, locator) != locator:
            raise EvidenceStorageError("evidence.storage.locator-conflict")
    if {identity for identity, _ in locations} != set(references):
        raise EvidenceStorageError("evidence.storage.not-found")
    return locations


def _require_retention_claims(retention, limits):
    if (
        not isinstance(limits, EvidenceGraphLimits)
        or not isinstance(retention, tuple)
        or not 1 <= len(retention) <= limits.reads.maximum_objects
        or any(not isinstance(item, SignedEvidenceRetention) for item in retention)
    ):
        raise EvidenceTrustError("evidence.retention.claims-invalid")


def _ordered_claims(retention, references, limits):
    claims = tuple(
        sorted(
            retention,
            key=lambda item: (item.locator.subject.identity, item.locator.store_id),
        )
    )
    keys = tuple(
        (item.locator.subject.identity, item.locator.store_id) for item in claims
    )
    if len(set(keys)) != len(keys):
        raise EvidenceTrustError("evidence.retention.claim-duplicate")
    bounded = dict(references)
    total_bytes = sum(ref.size for ref in bounded.values())
    for claim in claims:
        reference = claim.reference
        limits.reads.require_reference(reference)
        previous = bounded.get(reference.identity)
        if previous is not None and previous != reference:
            raise EvidenceTrustError("evidence.graph.reference-conflict")
        if previous is None:
            if len(bounded) >= limits.reads.maximum_objects:
                raise EvidenceStorageError("evidence.storage.object-limit")
            total_bytes += reference.size
            if total_bytes > limits.reads.maximum_total_bytes:
                raise EvidenceStorageError("evidence.storage.total-limit")
            bounded[reference.identity] = reference
    return claims


def _owners(nodes, references):
    owners = {identity: set() for identity in references}
    for identity, requirement in nodes.items():
        for reference in (
            requirement.envelope,
            *(child.blob for child in requirement.children),
            *(ref for _, ref in requirement.artifacts),
        ):
            owners[reference.identity].add(identity)
    return owners


def _plan_identity(nodes):
    return canonical_identity([nodes[key].to_dict() for key in sorted(nodes)])


def _require_no_rollback(previous, current):
    if (
        current.now < previous.now
        or current.revocations.issued_at < previous.revocations.issued_at
    ):
        raise EvidenceTrustError("evidence.graph.state-rollback")


class _HeldChecks:
    """The shared pure run, edge and retention rules over already held bytes.

    One signature budget covers every configured key/signature pair this owner
    checks, so first verification and every later recheck charge identically.
    """

    def __init__(self, nodes, owners, claims, policy, limits):
        self.nodes = nodes
        self.owners = owners
        self.claims = claims
        self.policy = policy
        self.limits = limits
        self.signature_checks = 0
        self.claim_envelopes = tuple(
            DsseEnvelope.from_bytes(claim.envelope) for claim in claims
        )

    def charge(self, envelope):
        # One conservative budget for every configured key/signature pair in both
        # passes, covering graph assertions and detached retention roots together.
        self.signature_checks += len(envelope.signatures) * len(self.policy.signers)
        if self.signature_checks > self.limits.maximum_signature_checks:
            raise EvidenceTrustError("evidence.graph.signature-limit")

    def run(self, identity, envelope, snapshot):
        self.charge(envelope)
        return check_run_evidence(
            envelope,
            expectation=self.nodes[identity].expectation,
            policy=self.policy,
            revocations=snapshot.revocations,
            now=snapshot.now,
        )

    def retention(self, snapshot):
        checked_claims = []
        for claim, envelope in zip(self.claims, self.claim_envelopes, strict=True):
            checked_runs = []
            for identity in sorted(self.owners[claim.locator.subject.identity]):
                self.charge(envelope)
                checked = check_retention_evidence(
                    envelope,
                    subject=claim.locator.subject,
                    store_id=claim.locator.store_id,
                    expectation=self.nodes[identity].expectation,
                    policy=self.policy,
                    revocations=snapshot.revocations,
                    now=snapshot.now,
                )
                if checked.authenticated.statement.predicate != claim.locator:
                    raise EvidenceTrustError("evidence.retention.locator-mismatch")
                checked_runs.append((self.nodes[identity].envelope, checked))
            checked_claims.append(CheckedEvidenceRetention(claim, tuple(checked_runs)))
        return tuple(checked_claims)


def _verify_graph(
    root: BlobRef,
    *,
    requirements: tuple[EvidenceRunRequirement, ...],
    resolver: EvidenceResolver,
    locators: tuple[EvidenceLocator, ...],
    policy: EvidenceTrustPolicy,
    current_state: Callable[[], EvidenceVerificationState],
    limits: EvidenceGraphLimits,
    retention: tuple[SignedEvidenceRetention, ...] | None,
) -> tuple[CheckedRunEvidenceGraph, tuple[CheckedEvidenceRetention, ...]]:
    """Share graph, optional retention and refreshed-state checks under one budget."""
    if not isinstance(policy, EvidenceTrustPolicy) or not callable(current_state):
        raise EvidenceTrustError("evidence.graph.configuration-invalid")
    nodes, references = _plan(root, requirements, limits)
    locations = _require_locators(locators, references, limits)
    claims = ()
    if retention is not None:
        claims = _ordered_claims(retention, references, limits)
    owners = _owners(nodes, references)

    def state():
        try:
            result = current_state()
        except Exception:
            raise EvidenceTrustError("evidence.graph.state-unavailable") from None
        if not isinstance(result, EvidenceVerificationState):
            raise EvidenceTrustError("evidence.graph.state-invalid")
        return result

    routing = {identity: [] for identity in references}
    for (identity, _), locator in sorted(locations.items()):
        routing[identity].append(locator)
    routing = {identity: tuple(items) for identity, items in routing.items()}
    initial = state()
    session = EvidenceResolutionSession(resolver, limits=limits.reads)
    objects = {}
    envelopes = {}
    checks = _HeldChecks(nodes, owners, claims, policy, limits)

    def read(reference):
        item = session.resolve_many((reference,), locators=routing[reference.identity])[
            0
        ]
        objects[reference.identity] = item
        return item.content

    checks.retention(initial)
    pending = [root.identity]
    while pending:
        identity = pending.pop()
        if identity in envelopes:
            continue
        requirement = nodes[identity]
        envelope = DsseEnvelope.from_bytes(read(requirement.envelope))
        envelopes[identity] = envelope
        checked = checks.run(identity, envelope, initial)
        _assert_edges(checked.authenticated.statement.predicate, requirement)
        for _, reference in requirement.artifacts:
            read(reference)
        pending.extend(child.blob.identity for child in reversed(requirement.children))
    if set(envelopes) != set(nodes) or set(objects) != set(references):
        raise EvidenceTrustError("evidence.graph.incomplete")
    final = state()
    _require_no_rollback(initial, final)
    runs = tuple(
        (nodes[identity].envelope, checks.run(identity, envelopes[identity], final))
        for identity in sorted(nodes)
    )
    checked_retention = checks.retention(final)
    graph = CheckedRunEvidenceGraph(
        root,
        _plan_identity(nodes),
        policy.identity,
        initial,
        final,
        runs,
        tuple(objects[key] for key in sorted(objects)),
    )
    return graph, checked_retention


def verify_run_evidence_graph(
    root: BlobRef,
    *,
    requirements: tuple[EvidenceRunRequirement, ...],
    resolver: EvidenceResolver,
    locators: tuple[EvidenceLocator, ...],
    policy: EvidenceTrustPolicy,
    current_state: Callable[[], EvidenceVerificationState],
    limits: EvidenceGraphLimits = _DEFAULT_GRAPH_LIMITS,
) -> CheckedRunEvidenceGraph:
    """Authenticate all planned run/artifact bytes; locator claims remain unchecked.

    Current trusted state is requested before I/O and after all reads. Use the
    retained variant when admission also requires authorized store/retention claims.
    """
    graph, _ = _verify_graph(
        root,
        requirements=requirements,
        resolver=resolver,
        locators=locators,
        policy=policy,
        current_state=current_state,
        limits=limits,
        retention=None,
    )
    return graph


def verify_retained_evidence_graph(
    root: BlobRef,
    *,
    requirements: tuple[EvidenceRunRequirement, ...],
    resolver: EvidenceResolver,
    retention: tuple[SignedEvidenceRetention, ...],
    policy: EvidenceTrustPolicy,
    current_state: Callable[[], EvidenceVerificationState],
    limits: EvidenceGraphLimits = _DEFAULT_GRAPH_LIMITS,
) -> CheckedRetainedEvidenceGraph:
    """Authenticate complete retention coverage and retrieve the planned graph.

    Detached roots count toward the same unique object/byte budget as fetched graph
    data. Claims are authenticated for every referencing run before I/O and again
    against fresh trusted time/revocations after retrieval. Their exact signed
    metadata supplies all routing; no unsigned mirror can satisfy this verification.
    Availability is observed during this call, not guaranteed after it returns.
    """
    _require_retention_claims(retention, limits)
    graph, checked = _verify_graph(
        root,
        requirements=requirements,
        resolver=resolver,
        locators=tuple(item.locator for item in retention),
        policy=policy,
        current_state=current_state,
        limits=limits,
        retention=retention,
    )
    return CheckedRetainedEvidenceGraph(graph, checked)


def recheck_retained_evidence_graph(
    checked: CheckedRetainedEvidenceGraph,
    *,
    requirements: tuple[EvidenceRunRequirement, ...],
    policy: EvidenceTrustPolicy,
    state: EvidenceVerificationState,
    limits: EvidenceGraphLimits = _DEFAULT_GRAPH_LIMITS,
) -> CheckedRetainedEvidenceGraph:
    """Recheck one held retained graph at a later trusted state, with no I/O.

    ``checked`` is an in-memory result, never authority for a new plan or policy.
    The supplied requirements must re-plan to exactly its root, plan identity,
    reachable runs and reference set under ``limits``, and ``policy`` must be the
    policy it was checked under. Every rule is then re-run over the held bytes
    only: object digests, every run's qualified signer threshold and run window,
    edges and roles, and every retention claim for every owning run, using the
    same shared checks as first verification. ``state`` may not roll back from the
    last checked state. Nothing is resolved, fetched, signed or called back, and
    retrieval during the original verification remains observed availability.
    """
    if (
        not isinstance(checked, CheckedRetainedEvidenceGraph)
        or not isinstance(checked.graph, CheckedRunEvidenceGraph)
        or not isinstance(checked.retention, tuple)
        or not isinstance(policy, EvidenceTrustPolicy)
        or not isinstance(state, EvidenceVerificationState)
    ):
        raise EvidenceTrustError("evidence.graph.configuration-invalid")
    graph = checked.graph
    nodes, references = _plan(graph.root, requirements, limits)
    if _plan_identity(nodes) != graph.plan_identity:
        raise EvidenceTrustError("evidence.graph.recheck-plan-mismatch")
    if policy.identity != graph.policy_identity:
        raise EvidenceTrustError("evidence.graph.recheck-policy-mismatch")
    if not isinstance(graph.final_state, EvidenceVerificationState):
        raise EvidenceTrustError("evidence.graph.state-invalid")
    _require_no_rollback(graph.final_state, state)
    retention = tuple(
        item.claim if isinstance(item, CheckedEvidenceRetention) else None
        for item in checked.retention
    )
    _require_retention_claims(retention, limits)
    locations = _require_locators(
        tuple(item.locator for item in retention), references, limits
    )
    claims = _ordered_claims(retention, references, limits)
    if claims != retention:
        raise EvidenceTrustError("evidence.graph.recheck-retention-mismatch")
    objects = {}
    for item in graph.objects:
        if (
            not isinstance(item, ResolvedEvidence)
            or references.get(item.reference.identity) != item.reference
            or locations.get((item.reference.identity, item.locator.store_id))
            != item.locator
            or objects.setdefault(item.reference.identity, item) is not item
        ):
            raise EvidenceTrustError("evidence.graph.recheck-object-mismatch")
        verify_evidence_bytes(item.reference, item.content)
    if set(objects) != set(references) or tuple(
        objects[key] for key in sorted(objects)
    ) != tuple(graph.objects):
        raise EvidenceTrustError("evidence.graph.recheck-object-mismatch")
    if tuple(ref for ref, _ in graph.runs) != tuple(
        nodes[identity].envelope for identity in sorted(nodes)
    ):
        raise EvidenceTrustError("evidence.graph.recheck-run-mismatch")
    checks = _HeldChecks(nodes, _owners(nodes, references), claims, policy, limits)
    runs = []
    for identity in sorted(nodes):
        requirement = nodes[identity]
        envelope = DsseEnvelope.from_bytes(objects[identity].content)
        rechecked = checks.run(identity, envelope, state)
        _assert_edges(rechecked.authenticated.statement.predicate, requirement)
        runs.append((requirement.envelope, rechecked))
    rechecked_retention = checks.retention(state)
    return CheckedRetainedEvidenceGraph(
        CheckedRunEvidenceGraph(
            graph.root,
            graph.plan_identity,
            policy.identity,
            graph.initial_state,
            state,
            tuple(runs),
            graph.objects,
        ),
        rechecked_retention,
    )

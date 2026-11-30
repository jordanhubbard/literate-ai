"""Produce the signed receipt-root evidence matrix for one finalized candidate.

The chain is content addressed end to end: the finalized candidate R names its
tested-pin binding B; a ``DerivationRun`` signs R with B among its inputs; one
``PlatformRun`` per required cell signs R with that derivation and the cell's
retained check reports; the root ``EvidenceMatrix`` signs R with every cell; one
``EvidenceLocator`` per object is the signed retention claim. The plan produced here
is a proposal: release authority reviews and pins it independently.

The signer is an explicit caller input. Nothing here loads a key, contacts a
provider or writes a current pointer.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field

from literate_ai.contracts.blobs import BlobRef
from literate_ai.contracts.identity import (
    ContentIdentity,
    canonical_identity,
    canonical_json_bytes,
)
from literate_ai.contracts.known_test_failures import KnownTestFailureReport
from literate_ai.contracts.testing import (
    PROJECT_TEST_TESTED_PIN_BINDING_EVIDENCE_KIND,
    TESTED_PIN_BINDING_SUBJECT_STANDARD_AGGREGATE,
    ProjectTestReceiptFinalizedCandidate,
    ProjectTestReceiptPolicy,
    TestedPinBinding,
    require_tested_pin_binding,
)
from literate_ai.security.evidence.dsse import DsseEnvelope
from literate_ai.security.evidence.graph import (
    EvidenceRunRequirement,
    EvidenceVerificationState,
)
from literate_ai.security.evidence.plan import EvidenceVerificationPlan
from literate_ai.security.evidence.records import (
    DSSE_MEDIA_TYPE,
    DerivationRun,
    EvidenceArtifact,
    EvidenceLocator,
    EvidenceMatrix,
    EvidenceRunContext,
    PlatformRun,
)
from literate_ai.security.evidence.retention import (
    CheckedRetainedEvidenceGraph,
    SignedEvidenceRetention,
)
from literate_ai.security.evidence.statements import (
    STATEMENT_MEDIA_TYPE,
    EvidenceStatement,
)
from literate_ai.security.evidence.storage import (
    EvidenceNotFoundError,
    EvidenceStorageError,
    verify_evidence_bytes,
)
from literate_ai.security.evidence.trust import (
    EvidenceTrustPolicy,
    RunEvidenceExpectation,
)

from .evidence_resolution import ConfiguredEvidenceResolver
from .evidence_verification import verify_retained_evidence_graph

RECEIPT_EVIDENCE_WORKFLOW_SCHEMA = "literate-ai/receipt-evidence-workflow@1"
RECEIPT_EVIDENCE_TARGET_SCHEMA = "literate-ai/receipt-evidence-target@1"
RECEIPT_DERIVATION_JOURNAL_SCHEMA = "literate-ai/receipt-derivation-journal@1"
RECEIPT_CELL_ENVIRONMENT_SCHEMA = "literate-ai/receipt-cell-environment@1"
RECEIPT_EVIDENCE_DERIVE = "derive"
RECEIPT_EVIDENCE_MATRIX = "matrix"
_JSON = "application/json"


class ReceiptEvidenceError(ValueError):
    """A receipt matrix cannot be produced honestly from the supplied inputs."""

    def __init__(self, code: str, message: str) -> None:
        self.code = code
        self.message = message
        super().__init__(message)


def _error(code: str, message: str) -> None:
    raise ReceiptEvidenceError(code, message)


def receipt_evidence_workflow(
    repository: str, workflow: str = ".github/workflows/ci.yml"
) -> ContentIdentity:
    """Stable workflow identity a signer rule scopes; refs and SHAs bind elsewhere."""

    return canonical_identity(
        {
            "schema": RECEIPT_EVIDENCE_WORKFLOW_SCHEMA,
            "repository": repository,
            "workflow": workflow,
        }
    )


def receipt_evidence_target(role: str, name: str) -> ContentIdentity:
    """Target identity for the derive run, the matrix or one named cell."""

    if role not in ("derive", "cell", "matrix"):
        raise ValueError("receipt evidence role must be derive, cell or matrix")
    return canonical_identity(
        {"schema": RECEIPT_EVIDENCE_TARGET_SCHEMA, "role": role, "name": name}
    )


def _blob(content: bytes, media_type: str = _JSON) -> BlobRef:
    return BlobRef(
        hashlib.sha256(content).hexdigest(), len(content), media_type=media_type
    )


@dataclass(frozen=True, slots=True)
class ReceiptEvidenceRun:
    """One workflow run's shared context; each node differs only in its target."""

    invocation_id: str
    repository: str
    revision: str
    workflow: ContentIdentity
    started_at: int
    finished_at: int

    def context(self, target: ContentIdentity) -> EvidenceRunContext:
        return EvidenceRunContext(
            self.invocation_id,
            self.repository,
            self.revision,
            self.workflow,
            target,
            self.started_at,
            self.finished_at,
        )


@dataclass(frozen=True, slots=True)
class ReceiptEvidenceCell:
    """One required platform cell and the exact reports its jobs retained."""

    name: str
    environment: Mapping[str, object]
    checks: tuple[tuple[str, bytes], ...]

    def __post_init__(self) -> None:
        EvidenceArtifact(self.name, _blob(b""))
        if not isinstance(self.environment, Mapping):
            raise TypeError("cell environment must be a mapping")
        if not isinstance(self.checks, tuple) or not self.checks:
            _error("receipt_evidence.cell_unchecked", "every cell needs a check")
        names = tuple(name for name, _ in self.checks)
        if names != tuple(sorted(set(names))):
            _error("receipt_evidence.cell_invalid", "check names must be sorted")
        for name, content in self.checks:
            if not isinstance(content, bytes) or not content:
                _error("receipt_evidence.cell_invalid", "check reports must be bytes")
            EvidenceArtifact(name, _blob(content))


_NUMBER = re.compile(r"[1-9][0-9]{0,19}\Z")
_SHA = re.compile(r"[0-9a-f]{40}\Z")
_PORTABLE = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}\Z")
_TERMINAL_SUCCESS = "success"


@dataclass(frozen=True, slots=True)
class ReceiptEvidenceManifest:
    """Independently derived closed requirements for one exact workflow run.

    ``required_jobs`` maps every required cell to the exact job names the selected
    authoritative CI profile requires at this head. It is supplied by the caller from
    that profile, never inferred from which artifacts happened to download.
    """

    repository: str
    run_id: str
    run_attempt: str
    head_sha: str
    workflow_ref: str
    workflow_sha: str
    required_jobs: tuple[tuple[str, tuple[str, ...]], ...]
    started_at: int
    finished_at: int

    def __post_init__(self) -> None:
        for value in (self.run_id, self.run_attempt):
            if not isinstance(value, str) or not _NUMBER.fullmatch(value):
                _error("receipt_evidence.manifest_invalid", "run ids are numeric")
        for value in (self.head_sha, self.workflow_sha):
            if not isinstance(value, str) or not _SHA.fullmatch(value):
                _error("receipt_evidence.manifest_invalid", "SHAs are 40-hex")
        if not isinstance(self.workflow_ref, str) or not self.workflow_ref:
            _error("receipt_evidence.manifest_invalid", "workflow ref is required")
        cells = tuple(name for name, _ in self.required_jobs)
        if not cells or cells != tuple(sorted(set(cells))):
            _error(
                "receipt_evidence.manifest_invalid",
                "required cells must be nonempty, unique and sorted",
            )
        seen = set()
        for cell, jobs in self.required_jobs:
            EvidenceArtifact(cell, _blob(b""))
            if not jobs or tuple(sorted(set(jobs))) != jobs:
                _error(
                    "receipt_evidence.manifest_invalid",
                    "every cell requires a nonempty sorted job set",
                )
            if seen & set(jobs):
                _error(
                    "receipt_evidence.manifest_invalid",
                    "one job cannot satisfy two cells",
                )
            seen.update(jobs)

    @property
    def run(self) -> ReceiptEvidenceRun:
        return ReceiptEvidenceRun(
            f"gh-{self.run_id}-{self.run_attempt}",
            self.repository,
            self.head_sha,
            receipt_evidence_workflow(self.repository),
            self.started_at,
            self.finished_at,
        )

    def to_dict(self) -> dict[str, object]:
        return {
            "repository": self.repository,
            "run_id": self.run_id,
            "run_attempt": self.run_attempt,
            "head_sha": self.head_sha,
            "workflow_ref": self.workflow_ref,
            "workflow_sha": self.workflow_sha,
            "required_jobs": {cell: list(jobs) for cell, jobs in self.required_jobs},
        }


@dataclass(frozen=True, slots=True)
class ReceiptEvidenceJob:
    """One completed job's authenticated coordinates and its named step reports."""

    cell: str
    name: str
    job_id: str
    run_id: str
    run_attempt: str
    head_sha: str
    conclusion: str
    artifact_id: str
    artifact_name: str
    artifact_digest: str
    reports: tuple[tuple[str, bytes], ...] = field(repr=False)

    def coordinates(self) -> dict[str, object]:
        return {
            "name": self.name,
            "job_id": self.job_id,
            "artifact_id": self.artifact_id,
            "artifact_name": self.artifact_name,
            "artifact_digest": self.artifact_digest,
            "reports": [
                [name, hashlib.sha256(content).hexdigest()]
                for name, content in self.reports
            ],
        }


def _report_passes(content: bytes) -> dict[str, int]:
    try:
        report = KnownTestFailureReport.from_dict(json.loads(content))
    except (ValueError, TypeError, UnicodeError, RecursionError) as exc:
        raise ReceiptEvidenceError(
            "receipt_evidence.report_invalid", "report is not a test report"
        ) from exc
    summary = report.summary
    if (
        not report.passing
        or summary.passed < 1
        or summary.known_failed
        or summary.executed < summary.passed
    ):
        _error(
            "receipt_evidence.report_not_passing",
            "a report must execute and pass actual cases without known failures",
        )
    # Skips are preserved as counts and never counted as passes.
    return {
        "selected": summary.selected,
        "executed": summary.executed,
        "passed": summary.passed,
        "skipped": summary.skipped,
    }


def receipt_evidence_cells(
    manifest: ReceiptEvidenceManifest, jobs: tuple[ReceiptEvidenceJob, ...]
) -> tuple[ReceiptEvidenceCell, ...]:
    """Admit exactly the manifest's required jobs; anything else refuses."""

    if not isinstance(manifest, ReceiptEvidenceManifest):
        raise TypeError("manifest must be a ReceiptEvidenceManifest")
    if not isinstance(jobs, tuple) or any(
        not isinstance(item, ReceiptEvidenceJob) for item in jobs
    ):
        raise TypeError("jobs must be ReceiptEvidenceJob values")
    required = {
        (cell, name) for cell, names in manifest.required_jobs for name in names
    }
    observed = [(item.cell, item.name) for item in jobs]
    if len(set(observed)) != len(observed):
        _error("receipt_evidence.job_duplicate", "a required job appears twice")
    if set(observed) != required:
        _error(
            "receipt_evidence.job_set_mismatch",
            "jobs must be exactly the manifest's required jobs",
        )
    artifacts = [item.artifact_id for item in jobs]
    if len(set(artifacts)) != len(artifacts):
        _error("receipt_evidence.artifact_duplicate", "one artifact for two jobs")
    cells = []
    for cell, _names in manifest.required_jobs:
        environment = {"manifest": manifest.to_dict(), "jobs": []}
        checks = []
        for job in sorted(
            (item for item in jobs if item.cell == cell), key=lambda item: item.name
        ):
            if (
                job.run_id != manifest.run_id
                or job.run_attempt != manifest.run_attempt
                or job.head_sha != manifest.head_sha
            ):
                _error(
                    "receipt_evidence.job_foreign",
                    "job belongs to another run, attempt or head",
                )
            if job.conclusion != _TERMINAL_SUCCESS:
                _error(
                    "receipt_evidence.job_not_successful",
                    "skipped, cancelled, timed-out or incomplete jobs do not pass",
                )
            if not _NUMBER.fullmatch(job.job_id) or not _NUMBER.fullmatch(
                job.artifact_id
            ):
                _error("receipt_evidence.job_invalid", "job and artifact ids")
            if not job.reports:
                _error("receipt_evidence.report_missing", "job retained no report")
            report_names = tuple(name for name, _ in job.reports)
            if report_names != tuple(sorted(set(report_names))) or any(
                not _PORTABLE.fullmatch(name) for name in report_names
            ):
                _error("receipt_evidence.report_invalid", "report names")
            counts = {}
            for name, content in job.reports:
                if not isinstance(content, bytes):
                    _error("receipt_evidence.report_invalid", "report bytes")
                counts[name] = _report_passes(content)
                checks.append((f"{job.job_id}-{name}", content))
            environment["jobs"].append({**job.coordinates(), "counts": counts})
        cells.append(ReceiptEvidenceCell(cell, environment, tuple(sorted(checks))))
    return tuple(cells)


@dataclass(frozen=True, slots=True)
class PreparedReceiptEvidence:
    """Signed, self-consistent bytes; not trusted until independently verified."""

    plan: EvidenceVerificationPlan
    objects: tuple[tuple[BlobRef, bytes], ...] = field(repr=False)
    retention: tuple[SignedEvidenceRetention, ...] = field(repr=False)
    store_id: str

    @property
    def root(self) -> BlobRef:
        return self.plan.root

    def content(self, reference: BlobRef) -> bytes:
        for item, content in self.objects:
            if item == reference:
                return content
        raise EvidenceNotFoundError()


class _StagingEvidenceStore:
    """Prepared bytes only; staging availability is not retention."""

    def __init__(self, objects: tuple[tuple[BlobRef, bytes], ...]) -> None:
        self._objects = {reference.identity: content for reference, content in objects}

    def get_bytes(self, reference: BlobRef) -> bytes:
        content = self._objects.get(reference.identity)
        if content is None:
            raise EvidenceNotFoundError()
        return verify_evidence_bytes(reference, content)

    def put_bytes(self, content: bytes, *, media_type: str) -> BlobRef:
        raise EvidenceStorageError("evidence.storage.read-only")


def _sign(signer, record) -> bytes:
    envelope = signer.sign(STATEMENT_MEDIA_TYPE, EvidenceStatement(record).to_bytes())
    if not isinstance(envelope, DsseEnvelope):
        raise TypeError("signer must return a DSSE envelope")
    return envelope.to_bytes()


def _expectation(record, context: EvidenceRunContext) -> RunEvidenceExpectation:
    return RunEvidenceExpectation(
        record.SCHEMA,
        record.subject,
        context.invocation_id,
        context.repository,
        context.revision,
        context.workflow,
        context.target,
        context.started_at,
        context.finished_at,
        record.required_cells if isinstance(record, EvidenceMatrix) else (),
    )


def prepare_receipt_evidence_matrix(
    candidate: ProjectTestReceiptFinalizedCandidate,
    *,
    project_authority: ContentIdentity,
    receipt_policy: ProjectTestReceiptPolicy,
    manifest: ReceiptEvidenceManifest,
    jobs: tuple[ReceiptEvidenceJob, ...],
    signer,
    store_id: str,
    retained_until: int,
    binding: TestedPinBinding | None = None,
    root_candidates: tuple[ProjectTestReceiptFinalizedCandidate, ...] = (),
    root_bindings: tuple[TestedPinBinding, ...] = (),
) -> PreparedReceiptEvidence:
    """Build and sign the complete receipt-root graph and its retention claims.

    Cells come only from the closed manifest: every required job of the exact run,
    attempt and head, each with passing reports of actual executed cases. Durable
    trust is the caller's pinned signing key; nothing here is OIDC-origin proof.

    A receipt that names a tested-pin binding must be accompanied by that exact
    binding, which becomes a signed derivation input. Several roots also carry each
    root candidate and root binding so a consumer can recompute the aggregate.
    """

    if not isinstance(candidate, ProjectTestReceiptFinalizedCandidate):
        raise TypeError("candidate must be a finalized project test receipt")
    if not isinstance(receipt_policy, ProjectTestReceiptPolicy):
        raise TypeError("receipt_policy must be a ProjectTestReceiptPolicy")
    cells = receipt_evidence_cells(manifest, jobs)
    run = manifest.run
    names = tuple(item.name for item in cells)
    receipt = candidate.receipt
    evidence = {item.kind: item.identity for item in receipt.evidence}
    named = evidence.get(PROJECT_TEST_TESTED_PIN_BINDING_EVIDENCE_KIND)
    if (named is None) != (binding is None):
        _error(
            "receipt_evidence.binding_mismatch",
            "the binding document must accompany exactly a receipt that names one",
        )
    if binding is not None:
        try:
            require_tested_pin_binding(
                receipt,
                binding,
                subject_correspondence=TESTED_PIN_BINDING_SUBJECT_STANDARD_AGGREGATE,
                aggregate_receipt_identity=receipt.subject_identity,
            )
        except ValueError as exc:
            raise ReceiptEvidenceError(
                "receipt_evidence.binding_mismatch", str(exc)
            ) from exc
    if len(root_candidates) != len(root_bindings) or (
        root_candidates and len(candidate.component_lock_identities) < 2
    ):
        _error(
            "receipt_evidence.roots_invalid",
            "root candidates and bindings accompany only a multi-root receipt",
        )
    for root, root_binding in zip(root_candidates, root_bindings, strict=True):
        root_evidence = {item.kind: item.identity for item in root.receipt.evidence}
        if (
            root_evidence.get(PROJECT_TEST_TESTED_PIN_BINDING_EVIDENCE_KIND)
            != root_binding.identity
        ):
            _error(
                "receipt_evidence.roots_invalid",
                "root binding is not the one its root receipt names",
            )

    objects: dict[str, tuple[BlobRef, bytes]] = {}

    def add(content: bytes, media_type: str = _JSON) -> BlobRef:
        reference = _blob(content, media_type)
        objects[reference.identity] = (reference, content)
        return reference

    subject = add(canonical_json_bytes(candidate.to_dict()) + b"\n")
    inputs = [("receipt-policy", add(canonical_json_bytes(receipt_policy.to_dict())))]
    if binding is not None:
        inputs.append(
            ("tested-pin-binding", add(canonical_json_bytes(binding.to_dict())))
        )
    ordered_roots = sorted(
        zip(root_candidates, root_bindings, strict=True),
        key=lambda item: item[0].identity.uri,
    )
    for index, (root, root_binding) in enumerate(ordered_roots, start=1):
        inputs.append(
            (
                f"root-binding-{index:04d}",
                add(canonical_json_bytes(root_binding.to_dict())),
            )
        )
        inputs.append(
            (f"root-candidate-{index:04d}", add(canonical_json_bytes(root.to_dict())))
        )
    journal = add(
        canonical_json_bytes(
            {
                "schema": RECEIPT_DERIVATION_JOURNAL_SCHEMA,
                "candidate": candidate.identity.uri,
                "tested_pin_binding": None if named is None else named.uri,
                "roots": len(ordered_roots),
            }
        )
    )
    derivation_context = run.context(
        receipt_evidence_target("derive", RECEIPT_EVIDENCE_DERIVE)
    )
    derivation = DerivationRun(
        derivation_context,
        subject,
        tuple(EvidenceArtifact(name, ref) for name, ref in sorted(inputs)),
        journal,
        "passed",
    )
    derivation_ref = add(_sign(signer, derivation), DSSE_MEDIA_TYPE)
    requirements = [
        EvidenceRunRequirement(
            derivation_ref,
            _expectation(derivation, derivation_context),
            (),
            tuple(
                sorted(
                    [("subject", subject), ("journal", journal)]
                    + [("input/" + name, ref) for name, ref in inputs]
                )
            ),
        )
    ]
    matrix_cells = []
    for cell in cells:
        context = run.context(receipt_evidence_target("cell", cell.name))
        environment = add(
            canonical_json_bytes(
                {
                    "schema": RECEIPT_CELL_ENVIRONMENT_SCHEMA,
                    "cell": cell.name,
                    "environment": dict(cell.environment),
                }
            )
        )
        checks = tuple(
            EvidenceArtifact(name, add(content)) for name, content in cell.checks
        )
        record = PlatformRun(
            context, subject, derivation_ref, environment, checks, "passed"
        )
        reference = add(_sign(signer, record), DSSE_MEDIA_TYPE)
        requirements.append(
            EvidenceRunRequirement(
                reference,
                _expectation(record, context),
                (EvidenceArtifact("derivation", derivation_ref),),
                tuple(
                    sorted(
                        [("subject", subject), ("environment", environment)]
                        + [("check/" + item.name, item.blob) for item in checks]
                    )
                ),
            )
        )
        matrix_cells.append(EvidenceArtifact(cell.name, reference))
    matrix_context = run.context(
        receipt_evidence_target("matrix", RECEIPT_EVIDENCE_MATRIX)
    )
    matrix = EvidenceMatrix(matrix_context, subject, names, tuple(matrix_cells))
    root = add(_sign(signer, matrix), DSSE_MEDIA_TYPE)
    requirements.append(
        EvidenceRunRequirement(
            root,
            _expectation(matrix, matrix_context),
            tuple(matrix_cells),
            (("subject", subject),),
        )
    )
    plan = EvidenceVerificationPlan(
        project_authority,
        root,
        tuple(sorted(requirements, key=lambda item: item.envelope.identity)),
    )
    retention = tuple(
        SignedEvidenceRetention(
            locator,
            _sign(signer, locator),
        )
        for locator in (
            EvidenceLocator(store_id, reference, retained_until)
            for reference, _ in (objects[key] for key in sorted(objects))
        )
    )
    return PreparedReceiptEvidence(
        plan, tuple(objects[key] for key in sorted(objects)), retention, store_id
    )


def verify_prepared_receipt_evidence(
    prepared: PreparedReceiptEvidence,
    *,
    policy: EvidenceTrustPolicy,
    current_state: Callable[[], EvidenceVerificationState],
) -> CheckedRetainedEvidenceGraph:
    """Producer self-verification over staged bytes with the real graph owner."""

    if not isinstance(prepared, PreparedReceiptEvidence):
        raise TypeError("prepared must be PreparedReceiptEvidence")
    return verify_retained_evidence_graph(
        prepared.plan.root,
        requirements=prepared.plan.requirements,
        resolver=ConfiguredEvidenceResolver(
            {prepared.store_id: _StagingEvidenceStore(prepared.objects)}
        ),
        retention=prepared.retention,
        policy=policy,
        current_state=current_state,
    )


def retain_prepared_receipt_evidence(prepared: PreparedReceiptEvidence, store) -> None:
    """Write every object with readback; no index or current pointer is written."""

    if not isinstance(prepared, PreparedReceiptEvidence):
        raise TypeError("prepared must be PreparedReceiptEvidence")
    for reference, content in prepared.objects:
        if store.put_bytes(content, media_type=reference.media_type) != reference:
            raise EvidenceStorageError("evidence.storage.publication-mismatch")
        verify_evidence_bytes(reference, store.get_bytes(reference))


def receipt_evidence_plan_bytes(prepared: PreparedReceiptEvidence) -> bytes:
    """Canonical proposed plan bytes for independent review and pinning."""

    return canonical_json_bytes(prepared.plan.to_dict()) + b"\n"


__all__ = [
    "RECEIPT_CELL_ENVIRONMENT_SCHEMA",
    "RECEIPT_DERIVATION_JOURNAL_SCHEMA",
    "RECEIPT_EVIDENCE_TARGET_SCHEMA",
    "RECEIPT_EVIDENCE_WORKFLOW_SCHEMA",
    "PreparedReceiptEvidence",
    "ReceiptEvidenceCell",
    "ReceiptEvidenceError",
    "ReceiptEvidenceJob",
    "ReceiptEvidenceManifest",
    "ReceiptEvidenceRun",
    "prepare_receipt_evidence_matrix",
    "receipt_evidence_cells",
    "receipt_evidence_plan_bytes",
    "receipt_evidence_target",
    "receipt_evidence_workflow",
    "retain_prepared_receipt_evidence",
    "verify_prepared_receipt_evidence",
]

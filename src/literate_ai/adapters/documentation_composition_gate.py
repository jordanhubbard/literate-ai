"""Scoped ``C_C`` residual-gate closure and its approval tooling (TC-R1R3).

INACTIVE. Two reviewed records gate everything here, and both are EMPTY in
source (``contracts.documentation_composition_approval``):

* ``REVIEWED_TCB_APPROVALS`` (step A5): the exact canonical approval artifact
  over the FINAL bytes of the ``C_C`` TCB modules;
* ``REVIEWED_GATE_CLOSURES`` (step A6): a gate-closure artifact that names one
  approval artifact by identity and exactly
  ``COMPOSITION_GATE_CLOSABLE_RESIDUALS``.

:func:`composition_gate_closure` is what the production residual gate asks
for every document. With no gate-closure record it returns None before any
read. Otherwise it returns the closable names ONLY for a ``C_C`` subject of
the live composed operation whose in-process proof re-derives:

* the document is exactly ``C_C``'s (contract, in-process target, kept
  residuals, no mediated subject);
* the operation's live scope admits the exact composition record (PASS);
* the subject bytes and the composition pin re-derive from that record;
* both participant pins were admitted by the owner in THIS operation under
  its production gates (a SKIP or a publication);
* the manifests are the TCB digests of the CURRENT bytes, they equal the
  rows of the named approval artifact, and that artifact is reviewed and
  accepted by ``composition_contract_approved``.

Nothing here removes or edits a universal residual constant, touches the
key-purpose gate, registers a shape, reviews a profile, creates a key or
grants trust. The generators only RETURN bytes for a reviewer; adding them to
the reviewed records is a separate, reviewed maintainer commit.
"""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import dataclass
from pathlib import Path

from literate_ai.application.pinned_test_dispatch import PinKind, pin_closure_identity
from literate_ai.contracts import documentation_composition_approval as approval
from literate_ai.contracts.documentation_composition import (
    COMPOSITION_COORDINATE,
    COMPOSITION_PROFILE,
    COMPOSITION_TCB_MODULES,
    composition_contract_identity,
)
from literate_ai.contracts.identity import ContentIdentity, canonical_json_bytes

from .documentation_composition import (
    COMPOSITION,
    PARTICIPANTS,
    OperationResourceScope,
    _module_digest,
    composition_contract_approved,
)

_APPROVAL_FIELDS = frozenset({"schema", "contract", "profile", "tcb", "provenance"})
_GATE_FIELDS = frozenset(
    {"schema", "contract", "target", "approval", "closes", "provenance"}
)


@dataclass(frozen=True, slots=True)
class ArtifactCheck:
    """One verification result; ``reasons`` is empty exactly when ``ok``."""

    ok: bool
    reasons: tuple[str, ...]
    identity: str | None
    reviewed: bool
    approval: bytes | None = None


def current_tcb_rows(record=None) -> tuple[tuple[str, str], ...]:
    """Every ``C_C`` TCB module, in order, with the digest of its CURRENT bytes."""

    return tuple(
        (name, _module_digest(name, record)) for name in COMPOSITION_TCB_MODULES
    )


def _review(value) -> bool:
    return type(value) is str and bool(value.strip())


def _parse(raw, fields: frozenset[str], reasons: list[str]) -> dict | None:
    if type(raw) is not bytes:
        reasons.append("not-bytes")
        return None
    try:
        document = json.loads(raw)
    except ValueError:
        reasons.append("not-json")
        return None
    if type(document) is not dict:
        reasons.append("not-object")
        return None
    if canonical_json_bytes(document) != raw:
        reasons.append("not-canonical")
    if set(document) != fields:
        reasons.append("fields")
        return None
    provenance = document["provenance"]
    if (
        type(provenance) is not dict
        or set(provenance) != {"review"}
        or not _review(provenance["review"])
    ):
        reasons.append("provenance")
    return document


def verify_tcb_approval(raw, *, rows=None, record=None) -> ArtifactCheck:
    """Verify one A5 approval artifact against the CURRENT TCB bytes.

    The same conditions as ``composition_contract_approved``, reported by
    reason, and independent of the reviewed set (``reviewed`` says whether
    the exact bytes are in ``REVIEWED_TCB_APPROVALS``), so a reviewer can
    check an artifact before a maintainer commits it.
    """

    reasons: list[str] = []
    document = _parse(raw, _APPROVAL_FIELDS, reasons)
    if document is not None:
        if document["schema"] != approval.APPROVAL_SCHEMA:
            reasons.append("schema")
        if document["contract"] != composition_contract_identity():
            reasons.append("contract")
        if document["profile"] != COMPOSITION_PROFILE:
            reasons.append("profile")
        table = document["tcb"]
        if type(table) is not list or any(
            type(row) is not list
            or len(row) != 2
            or type(row[0]) is not str
            or type(row[1]) is not str
            for row in table
        ):
            reasons.append("tcb-shape")
        elif tuple(row[0] for row in table) != COMPOSITION_TCB_MODULES:
            reasons.append("tcb-modules")
        else:
            current = current_tcb_rows(record) if rows is None else rows
            if tuple((row[0], row[1]) for row in table) != current:
                reasons.append("tcb-stale")
    identity = approval.approval_identity(raw) if type(raw) is bytes else None
    reviewed = type(raw) is bytes and raw in approval.REVIEWED_TCB_APPROVALS
    return ArtifactCheck(not reasons, tuple(reasons), identity, reviewed)


def verify_gate_closure(
    raw, *, approvals=None, rows=None, record=None
) -> ArtifactCheck:
    """Verify one A6 gate-closure artifact.

    It must name the exact ``C_C`` contract and in-process target, exactly
    ``COMPOSITION_GATE_CLOSABLE_RESIDUALS``, a non-empty review, and the
    identity of exactly one artifact in ``approvals`` (default: the reviewed
    set) that verifies against the CURRENT TCB bytes.
    """

    from .documentation_authority_run import composition_target_identity

    approvals = approval.REVIEWED_TCB_APPROVALS if approvals is None else approvals
    reasons: list[str] = []
    named = None
    document = _parse(raw, _GATE_FIELDS, reasons)
    if document is not None:
        if document["schema"] != approval.GATE_CLOSURE_SCHEMA:
            reasons.append("schema")
        if document["contract"] != composition_contract_identity():
            reasons.append("contract")
        if document["target"] != composition_target_identity().uri:
            reasons.append("target")
        if document["closes"] != sorted(approval.COMPOSITION_GATE_CLOSABLE_RESIDUALS):
            reasons.append("closes")
        matches = (
            [
                item
                for item in approvals
                if type(item) is bytes
                and approval.approval_identity(item) == document["approval"]
            ]
            if type(approvals) is tuple
            else []
        )
        if len(matches) != 1:
            reasons.append("approval-unknown")
        else:
            named = matches[0]
            check = verify_tcb_approval(named, rows=rows, record=record)
            if not check.ok:
                reasons.append("approval-invalid")
    identity = approval.approval_identity(raw) if type(raw) is bytes else None
    reviewed = type(raw) is bytes and raw in approval.REVIEWED_GATE_CLOSURES
    return ArtifactCheck(not reasons, tuple(reasons), identity, reviewed, named)


def generate_tcb_approval(*, review: str) -> bytes:
    """The A5 artifact a REVIEWER produces over the final TCB bytes (pure
    return; nothing is written or approved)."""

    if not _review(review):
        raise ValueError("an approval names its review record")
    artifact = approval.approval_artifact_bytes(
        contract=composition_contract_identity(),
        profile=COMPOSITION_PROFILE,
        tcb=current_tcb_rows(),
        review=review,
    )
    check = verify_tcb_approval(artifact)
    if not check.ok:  # pragma: no cover - the generator and verifier agree
        raise ValueError(
            "generated approval does not verify: " + ",".join(check.reasons)
        )
    return artifact


def generate_gate_closure(*, approval_artifact: bytes, review: str) -> bytes:
    """The A6 artifact a REVIEWER produces for one verified approval artifact
    (pure return; nothing is written or approved)."""

    from .documentation_authority_run import composition_target_identity

    if not _review(review):
        raise ValueError("a gate closure names its review record")
    if not verify_tcb_approval(approval_artifact).ok:
        raise ValueError("the named approval artifact does not verify")
    artifact = approval.gate_closure_artifact_bytes(
        contract=composition_contract_identity(),
        target=composition_target_identity().uri,
        approval=approval.approval_identity(approval_artifact),
        closes=approval.COMPOSITION_GATE_CLOSABLE_RESIDUALS,
        review=review,
    )
    check = verify_gate_closure(artifact, approvals=(approval_artifact,))
    if not check.ok:  # pragma: no cover - the generator and verifier agree
        raise ValueError("generated gate closure does not verify")
    return artifact


def composition_gate_closure(documents) -> frozenset[str] | None:
    """The names the reviewed gate closure closes for THIS document, or None.

    None (nothing closed) without a reviewed gate-closure record, before any
    read, and on any failed condition or error.
    """

    records = approval.REVIEWED_GATE_CLOSURES
    if type(records) is not tuple or not records:
        return None
    try:
        return _scoped_closure(documents, records)
    except Exception:  # noqa: BLE001 - any failure keeps every residual
        return None


def _scoped_closure(documents, records) -> frozenset[str] | None:
    from .documentation_authority_run import (
        COMPOSITION_MANIFESTS_SCHEMA,
        COMPOSITION_RESIDUALS_KEPT,
        CompositionGateProof,
        composition_consumer_identity,
        composition_gate_proof,
        composition_subject_bytes,
        composition_target_identity,
    )

    proof = composition_gate_proof()
    if type(proof) is not CompositionGateProof:
        return None
    contract = composition_consumer_identity()
    if (
        documents.consumer_contract != contract
        or documents.target != composition_target_identity()
        or type(documents.open_residuals) is not frozenset
        or documents.open_residuals != COMPOSITION_RESIDUALS_KEPT
        or getattr(documents, "mediated_subject", None) is not None
    ):
        return None
    scope = proof.scope
    if type(scope) is not OperationResourceScope:
        return None
    # The live scope's EXACT record (identity, facts, live, derived pins).
    composition = scope._admit_composition(proof.composition)
    if composition.status != "pass" or composition.verdict_from is not None:
        return None
    participants = dict(composition.participants)
    if (
        len(composition.participants) != len(PARTICIPANTS)
        or set(participants) != set(PARTICIPANTS)
        or type(proof.admitted) is not tuple
        or len(proof.admitted) != len(PARTICIPANTS)
        or dict(proof.admitted) != participants
    ):
        return None
    if documents.subject_bytes != composition_subject_bytes(composition):
        return None
    dependencies = tuple(
        sorted(
            (ContentIdentity.parse_uri(uri) for uri in participants.values()),
            key=lambda item: item.uri,
        )
    )
    pin = documents.pin
    if (
        pin.kind is not PinKind.COMPOSITION
        or pin.coordinate != COMPOSITION_COORDINATE
        or pin.own_identity != contract
        or pin.participants != dependencies
        or pin.identity
        != pin_closure_identity(
            kind=PinKind.COMPOSITION,
            coordinate=COMPOSITION_COORDINATE,
            own_identity=contract,
            dependencies=dependencies,
        )
    ):
        return None
    record = scope.ledger.recorder(COMPOSITION, proof.phase)
    rows = current_tcb_rows(record)
    manifests = canonical_json_bytes(
        {"schema": COMPOSITION_MANIFESTS_SCHEMA, "tcb": [list(row) for row in rows]}
    )
    if documents.manifests_bytes != manifests:
        return None
    if not any(verify_gate_closure(raw, rows=rows).ok for raw in records):
        return None
    if not composition_contract_approved(record=record):
        return None
    return frozenset(approval.COMPOSITION_GATE_CLOSABLE_RESIDUALS)


def main(argv: list[str] | None = None) -> int:
    """Reviewer tooling: generate or verify an A5/A6 artifact.

    ``tcb-approval`` and ``gate-closure`` write the exact artifact bytes to
    standard output (no newline); the ``verify-*`` commands print a JSON
    report and exit 0 only when the artifact verifies. Nothing is written to
    the repository, approved, registered or signed.
    """

    parser = argparse.ArgumentParser(prog="documentation_composition_gate")
    commands = parser.add_subparsers(dest="command", required=True)
    tcb = commands.add_parser("tcb-approval")
    tcb.add_argument("--review", required=True)
    gate = commands.add_parser("gate-closure")
    gate.add_argument("--approval", required=True, type=Path)
    gate.add_argument("--review", required=True)
    check_tcb = commands.add_parser("verify-tcb-approval")
    check_tcb.add_argument("artifact", type=Path)
    check_gate = commands.add_parser("verify-gate-closure")
    check_gate.add_argument("artifact", type=Path)
    check_gate.add_argument("--approval", type=Path)
    arguments = parser.parse_args(argv)
    try:
        if arguments.command == "tcb-approval":
            sys.stdout.buffer.write(generate_tcb_approval(review=arguments.review))
            return 0
        if arguments.command == "gate-closure":
            sys.stdout.buffer.write(
                generate_gate_closure(
                    approval_artifact=arguments.approval.read_bytes(),
                    review=arguments.review,
                )
            )
            return 0
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    if arguments.command == "verify-tcb-approval":
        check = verify_tcb_approval(arguments.artifact.read_bytes())
    else:
        approvals = (
            None if arguments.approval is None else (arguments.approval.read_bytes(),)
        )
        check = verify_gate_closure(
            arguments.artifact.read_bytes(), approvals=approvals
        )
    print(
        json.dumps(
            {
                "ok": check.ok,
                "reasons": list(check.reasons),
                "identity": check.identity,
                "reviewed": check.reviewed,
            },
            sort_keys=True,
        )
    )
    return 0 if check.ok else 1


__all__ = [
    "ArtifactCheck",
    "composition_gate_closure",
    "current_tcb_rows",
    "generate_gate_closure",
    "generate_tcb_approval",
    "main",
    "verify_gate_closure",
    "verify_tcb_approval",
]


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())

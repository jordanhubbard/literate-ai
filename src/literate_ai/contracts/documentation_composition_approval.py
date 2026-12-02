"""EXTERNAL review approval of the ``C_C`` composition TCB (ADR 0081).

The approval data lives HERE, outside the TCB it approves
(``COMPOSITION_TCB_MODULES``), so recording the exact digests of the TCB's
current bytes never changes those bytes: there is no self-referential hash.

Each approval is one ARTIFACT: the exact canonical JSON bytes of an approval
document that names its schema, the exact ``C_C`` contract identity, the
composition profile, every TCB module in order with the sha256 of its
current bytes, and its provenance (the review record that approved it). Its
identity is the sha256 of those bytes. Provenance is this module itself: it
is repository source, reviewed and pinned through the existing canonical
review authority (the lifecycle driver and documentation authority re-pin),
and an artifact reaches ``composition_contract_approved`` ONLY from
``REVIEWED_TCB_APPROVALS`` below, never from a caller, a file or an
environment. An approval grants no key, signer or trust: evidence signing
still needs the purpose-bound development key (ADR 0078), which this module
cannot supply or bypass.

``REVIEWED_TCB_APPROVALS`` is EMPTY: no composition is approved. Populating
it is a reviewed source change made only after the exact source and counter
review ADR 0081 names, by appending the bytes ``approval_artifact_bytes``
returns for the reviewed TCB.

A SECOND, separate record closes the production residual gate for ``C_C``
subjects (TC-R1R3 step A6): a GATE-CLOSURE artifact naming the exact ``C_C``
contract and in-process target, the identity (sha256 of the exact bytes) of
ONE approval artifact above, and exactly the residual names in
``COMPOSITION_GATE_CLOSABLE_RESIDUALS``. It never removes a universal
residual constant: the production gate subtracts those names only for a
``C_C`` subject whose scoped in-process proof re-derives inside the live
operation (``adapters.documentation_composition_gate``). The key-purpose
residual is never closable here. ``REVIEWED_GATE_CLOSURES`` is EMPTY.
"""

from __future__ import annotations

import hashlib

from .identity import canonical_json_bytes

APPROVAL_SCHEMA = "literate-ai/documentation-composition-tcb-approval@1"
APPROVAL_MODULE = __name__
# EMPTY: the exact canonical bytes of every reviewed approval artifact.
REVIEWED_TCB_APPROVALS: tuple[bytes, ...] = ()

GATE_CLOSURE_SCHEMA = "literate-ai/documentation-composition-gate-closure@1"
# Exactly the names a reviewed gate closure may close, and only for one C_C
# subject whose scoped in-process proof re-derives: the two S4c native
# residuals (C_C runs no child, loader or native read; its only code is the
# approved TCB, already imported), the consumer-subject residual (its subject
# is re-derived from the live scope's own composition record), and the
# participant residual (both participant pins were admitted by the owner
# under EMPTY production gates in the same operation). Literal on purpose: a
# residual later added to any universal constant stays open for C_C.
COMPOSITION_GATE_CLOSABLE_RESIDUALS: tuple[str, ...] = (
    "composition-participant-residual",
    "consumer-subject-not-observed",
    "transient-loader-activity-between-snapshots",
    "unmapped-native-file-reads",
)
# EMPTY: the exact canonical bytes of every reviewed gate-closure artifact.
REVIEWED_GATE_CLOSURES: tuple[bytes, ...] = ()


def approval_artifact_bytes(
    *,
    contract: str,
    profile: str,
    tcb: tuple[tuple[str, str], ...],
    review: str,
) -> bytes:
    """The exact canonical bytes of one approval artifact (pure)."""

    return canonical_json_bytes(
        {
            "schema": APPROVAL_SCHEMA,
            "contract": contract,
            "profile": profile,
            "tcb": [list(row) for row in tcb],
            "provenance": {"review": review},
        }
    )


def approval_identity(artifact: bytes) -> str:
    """The identity of one approval artifact: sha256 of its exact bytes."""

    if type(artifact) is not bytes:
        raise TypeError("an approval artifact is bytes")
    return "sha256:" + hashlib.sha256(artifact).hexdigest()


def gate_closure_artifact_bytes(
    *,
    contract: str,
    target: str,
    approval: str,
    closes: tuple[str, ...],
    review: str,
) -> bytes:
    """The exact canonical bytes of one gate-closure artifact (pure)."""

    return canonical_json_bytes(
        {
            "schema": GATE_CLOSURE_SCHEMA,
            "contract": contract,
            "target": target,
            "approval": approval,
            "closes": sorted(closes),
            "provenance": {"review": review},
        }
    )


__all__ = [
    "APPROVAL_MODULE",
    "APPROVAL_SCHEMA",
    "COMPOSITION_GATE_CLOSABLE_RESIDUALS",
    "GATE_CLOSURE_SCHEMA",
    "REVIEWED_GATE_CLOSURES",
    "REVIEWED_TCB_APPROVALS",
    "approval_artifact_bytes",
    "approval_identity",
    "gate_closure_artifact_bytes",
]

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
"""

from __future__ import annotations

from .identity import canonical_json_bytes

APPROVAL_SCHEMA = "literate-ai/documentation-composition-tcb-approval@1"
APPROVAL_MODULE = __name__
# EMPTY: the exact canonical bytes of every reviewed approval artifact.
REVIEWED_TCB_APPROVALS: tuple[bytes, ...] = ()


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


__all__ = [
    "APPROVAL_MODULE",
    "APPROVAL_SCHEMA",
    "REVIEWED_TCB_APPROVALS",
    "approval_artifact_bytes",
]

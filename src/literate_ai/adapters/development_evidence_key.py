"""Closed, purpose-bound development-evidence key document (INACTIVE, slice k1).

The development key is never a raw 32-byte seed file. It is one canonical JSON
document, ``literate-ai/development-evidence-key@1``, with exactly a schema, the
development purpose, a ``created_by`` declaration naming the creation command
and its version, and the lowercase-hex public and private keys. The public key
must be the one derived from the private key.

What this proves, and what it does not:

- It enforces separation against direct reuse of a key file or configuration.
  The development loader refuses raw seeds. The unchanged raw-key owners refuse
  this document: ``Ed25519EvidenceSigner`` requires exactly 32 bytes, and the
  worker-telemetry configuration reader pins its key with a 32-byte bound and
  requires exactly 32 bytes.
- ``created_by`` is a declaration, not an attestation. It does not prove that
  the seed has a disjoint origin or is globally unique. A same-user writer can
  wrap an existing seed in a valid document. That hand-wrapped-seed case is
  outside the model: the accepted assumption is the same trusted operator who
  already provisions these private inputs.
- The held release-key exclusion and the declared telemetry-scope comparisons
  remain defence in depth. The declared scopes are not a complete inventory.

Nothing here generates, imports, converts, trusts or activates a key. Errors and
representations never include key material.
"""

from __future__ import annotations

import json
import re
from typing import Any

from literate_ai.contracts.identity import canonical_json_bytes
from literate_ai.security.evidence.dsse import DsseError
from literate_ai.security.evidence.ed25519 import Ed25519EvidenceSigner

DEVELOPMENT_EVIDENCE_PURPOSE = "roadmap-unit-development-reuse"
DEVELOPMENT_EVIDENCE_KEY_SCHEMA = "literate-ai/development-evidence-key@1"
DEVELOPMENT_EVIDENCE_KEY_COMMAND = "litai development-evidence key create"
DEVELOPMENT_EVIDENCE_KEY_COMMAND_VERSION = "1"
MAXIMUM_DEVELOPMENT_EVIDENCE_KEY_BYTES = 512
_HEX_KEY = re.compile(r"[0-9a-f]{64}\Z")
_FIELDS = frozenset({"schema", "purpose", "created_by", "public_key", "private_key"})
_CREATED_BY = frozenset({"command", "version"})


class DevelopmentEvidenceKeyError(ValueError):
    """A refused key document; the code never echoes key material."""

    def __init__(self, code: str):
        self.code = "development_evidence." + code
        super().__init__(self.code)


def _refuse(code: str = "key_document_invalid"):
    raise DevelopmentEvidenceKeyError(code)


def _pairs(items):
    result = {}
    for key, value in items:
        if key in result:
            _refuse()
        result[key] = value
    return result


def _no_number(_value: str):
    _refuse()


class DevelopmentEvidenceKey:
    """A validated purpose document held for one operation; not a grant."""

    __slots__ = ("public_key", "_private_key")

    def __init__(self, public_key: bytes, private_key: bytes):
        self.public_key = public_key
        self._private_key = private_key

    def signer(self) -> Ed25519EvidenceSigner:
        return Ed25519EvidenceSigner(self._private_key)

    def __repr__(self) -> str:
        return "DevelopmentEvidenceKey(<purpose-bound>)"

    def __copy__(self):
        _refuse("key_not_copyable")

    def __deepcopy__(self, memo):
        _refuse("key_not_copyable")

    def __reduce__(self):
        _refuse("key_not_restorable")


def development_evidence_key_document(private_key: bytes) -> bytes:
    """Canonical document bytes for an already generated 32-byte private key.

    This only formats; it neither generates nor stores anything. The creation
    command (k2) is its only intended production caller.
    """
    if not isinstance(private_key, bytes) or len(private_key) != 32:
        _refuse()
    try:
        public_key = Ed25519EvidenceSigner(private_key).public_key
    except (DsseError, ValueError):
        _refuse()
    return canonical_json_bytes(
        {
            "schema": DEVELOPMENT_EVIDENCE_KEY_SCHEMA,
            "purpose": DEVELOPMENT_EVIDENCE_PURPOSE,
            "created_by": {
                "command": DEVELOPMENT_EVIDENCE_KEY_COMMAND,
                "version": DEVELOPMENT_EVIDENCE_KEY_COMMAND_VERSION,
            },
            "public_key": public_key.hex(),
            "private_key": private_key.hex(),
        }
    )


def parse_development_evidence_key(raw: bytes) -> DevelopmentEvidenceKey:
    """Validate the exact bounded canonical document; refuse everything else."""
    if not isinstance(raw, bytes) or not raw:
        _refuse()
    if len(raw) == 32:
        _refuse("key_raw_seed_refused")
    if len(raw) > MAXIMUM_DEVELOPMENT_EVIDENCE_KEY_BYTES:
        _refuse()
    try:
        value: Any = json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=_pairs,
            parse_float=_no_number,
            parse_int=_no_number,
            parse_constant=_no_number,
        )
    except DevelopmentEvidenceKeyError:
        raise
    except (ValueError, UnicodeError, RecursionError):
        _refuse()
    if type(value) is not dict or frozenset(value) != _FIELDS:
        _refuse()
    created_by = value["created_by"]
    if (
        value["schema"] != DEVELOPMENT_EVIDENCE_KEY_SCHEMA
        or type(created_by) is not dict
        or frozenset(created_by) != _CREATED_BY
        or created_by["command"] != DEVELOPMENT_EVIDENCE_KEY_COMMAND
        or created_by["version"] != DEVELOPMENT_EVIDENCE_KEY_COMMAND_VERSION
    ):
        _refuse()
    if value["purpose"] != DEVELOPMENT_EVIDENCE_PURPOSE:
        _refuse("key_purpose_mismatch")
    for name in ("public_key", "private_key"):
        if type(value[name]) is not str or not _HEX_KEY.fullmatch(value[name]):
            _refuse()
    if canonical_json_bytes(value) != raw:
        _refuse("key_document_not_canonical")
    private_key = bytes.fromhex(value["private_key"])
    public_key = bytes.fromhex(value["public_key"])
    try:
        derived = Ed25519EvidenceSigner(private_key).public_key
    except (DsseError, ValueError):
        _refuse()
    if derived != public_key:
        _refuse("key_public_mismatch")
    return DevelopmentEvidenceKey(public_key, private_key)


__all__ = [
    "DEVELOPMENT_EVIDENCE_KEY_COMMAND",
    "DEVELOPMENT_EVIDENCE_KEY_COMMAND_VERSION",
    "DEVELOPMENT_EVIDENCE_KEY_SCHEMA",
    "DEVELOPMENT_EVIDENCE_PURPOSE",
    "MAXIMUM_DEVELOPMENT_EVIDENCE_KEY_BYTES",
    "DevelopmentEvidenceKey",
    "DevelopmentEvidenceKeyError",
    "development_evidence_key_document",
    "parse_development_evidence_key",
]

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

Loading never generates, imports, converts, trusts or activates a key.
``create_development_evidence_key`` (k2) generates a new key only when an
explicit, separately reviewed operator command calls it. Errors and
representations never include key material.
"""

from __future__ import annotations

import json
import os
import re
import secrets
import stat
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from literate_ai._filesystem import UnsafeFilesystemPathError, require_safe_directory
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


def _directory_identity(directory: Path, descriptor: int) -> tuple:
    """Held directory policy plus the path's ancestry, without following links."""
    require_safe_directory(directory)
    held = os.fstat(descriptor)
    if (
        not stat.S_ISDIR(held.st_mode)
        or held.st_uid != os.geteuid()
        or stat.S_IMODE(held.st_mode) & 0o077
    ):
        _refuse("key_destination_invalid")
    chain = []
    for path in (directory, *directory.parents):
        metadata = path.lstat()
        if not stat.S_ISDIR(metadata.st_mode):
            _refuse("key_destination_changed")
        chain.append((str(path), metadata.st_dev, metadata.st_ino))
    if chain[0][1:] != (held.st_dev, held.st_ino):
        _refuse("key_destination_changed")
    return (held.st_mode, held.st_uid, tuple(chain))


def create_development_evidence_key(destination: Path) -> bytes:
    """Generate one new purpose-bound key document at ``destination`` (k2).

    The creation owner for one explicit, separately reviewed operator command;
    it must not be run as part of development. It generates a new key with
    PyCA's existing ``Ed25519PrivateKey.generate`` and never reads, imports or
    converts an existing key. Only the public key is returned. No
    configuration, trust policy or revocation is created; nothing is trusted or
    activated.

    The destination's directory is opened once and held by descriptor; every
    write, link, unlink and fsync is relative to it, and its private policy and
    path ancestry are re-observed before the link and after the final fsync.
    The commit point is the no-clobber ``link`` of a fully written, fsynced
    private file; durability is the directory fsync after it.

    Outcomes, exactly:

    - refused or interrupted before the link (``key_destination_invalid``,
      ``_exists``, ``_changed``, ``key_create_failed``, or the original
      interrupt re-raised): the private temporary entry was removed after its
      inode was verified to be this operation's, and an existing or concurrent
      winner is untouched;
    - failed or refused after the link (``key_create_failed``, or
      ``key_destination_changed`` when the held directory is no longer the one
      at the path): the linked document was removed from the held directory,
      only after its inode was verified to be this operation's, and that
      removal was fsynced; a different object at the destination is left
      untouched;
    - ``key_create_unconfirmed``: cleanup itself failed. Depending on the
      commit phase, this operation's private temporary entry, its final entry,
      or both may remain, possibly with complete private key bytes, and the
      directory entries' durability is unknown. Nothing is trusted or
      configured. An interrupt is re-raised only when cleanup was confirmed.
    """
    destination = Path(destination)
    if not destination.is_absolute() or ".." in destination.parts:
        _refuse("key_destination_invalid")
    directory, name = destination.parent, destination.name
    try:
        require_safe_directory(directory)
        descriptor = os.open(
            directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
        )
    except (OSError, UnsafeFilesystemPathError):
        _refuse("key_destination_invalid")
    temporary = f".key-{secrets.token_hex(16)}.tmp"
    created = None
    linked = False

    def current(expected: tuple) -> None:
        try:
            unchanged = _directory_identity(directory, descriptor) == expected
        except (OSError, UnsafeFilesystemPathError, DevelopmentEvidenceKeyError):
            unchanged = False
        if not unchanged:
            _refuse("key_destination_changed")

    def own(entry: str) -> bool:
        try:
            metadata = os.stat(entry, dir_fd=descriptor, follow_symlinks=False)
        except FileNotFoundError:
            return False
        return (metadata.st_dev, metadata.st_ino) == created

    def discard_temporary() -> None:
        if created is not None and own(temporary):
            os.unlink(temporary, dir_fd=descriptor)

    try:
        try:
            expected = _directory_identity(directory, descriptor)
        except (OSError, UnsafeFilesystemPathError):
            _refuse("key_destination_invalid")
        try:
            os.stat(name, dir_fd=descriptor, follow_symlinks=False)
        except FileNotFoundError:
            pass
        else:
            _refuse("key_destination_exists")
        private_key = Ed25519PrivateKey.generate().private_bytes_raw()
        document = development_evidence_key_document(private_key)
        public_key = parse_development_evidence_key(document).public_key
        try:
            handle = os.open(
                temporary,
                os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                0o600,
                dir_fd=descriptor,
            )
            try:
                metadata = os.fstat(handle)
                created = (metadata.st_dev, metadata.st_ino)
                view = memoryview(document)
                while view:
                    view = view[os.write(handle, view) :]
                os.fsync(handle)
            finally:
                os.close(handle)
            current(expected)
            try:
                # link() never replaces an existing destination: a winner stays.
                os.link(
                    temporary,
                    name,
                    src_dir_fd=descriptor,
                    dst_dir_fd=descriptor,
                    follow_symlinks=False,
                )
            except FileExistsError:
                _refuse("key_destination_exists")
            linked = True
            os.unlink(temporary, dir_fd=descriptor)
            os.fsync(descriptor)
            current(expected)
        except BaseException as failure:
            # Retire this operation's entries on every failure, interrupts
            # included, then re-raise the original unless cleanup itself
            # could not be confirmed.
            try:
                discard_temporary()
                if linked:
                    if own(name):
                        os.unlink(name, dir_fd=descriptor)
                    os.fsync(descriptor)
            except OSError:
                _refuse("key_create_unconfirmed")
            if isinstance(failure, OSError):
                _refuse("key_create_failed")
            raise
        return public_key
    finally:
        os.close(descriptor)


__all__ = [
    "DEVELOPMENT_EVIDENCE_KEY_COMMAND",
    "DEVELOPMENT_EVIDENCE_KEY_COMMAND_VERSION",
    "DEVELOPMENT_EVIDENCE_KEY_SCHEMA",
    "DEVELOPMENT_EVIDENCE_PURPOSE",
    "MAXIMUM_DEVELOPMENT_EVIDENCE_KEY_BYTES",
    "create_development_evidence_key",
    "DevelopmentEvidenceKey",
    "DevelopmentEvidenceKeyError",
    "development_evidence_key_document",
    "parse_development_evidence_key",
]

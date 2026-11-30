"""Owned development-evidence storage: CAS objects and one discoverable index entry.

The CAS is the existing immutable ``FileSystemEvidenceStore``; every put already
rereads and verifies its bytes, which is storage validation and nothing more.
Orphan objects from an interrupted commit are harmless because nothing scans the
CAS. The index entry under ``<index_root>/<pin>/<plan>.json`` is the only
discoverability point and an untrusted hint at every use. It is staged and
fsynced in a private temporary file first; ``StagedIndexEntry.publish`` is one
directory-relative ``os.replace`` and nothing else, so a reader observes either
the previous complete entry or the new one. A superseded chain's objects are
never deleted here.
"""

from __future__ import annotations

import json
import os
import secrets
import stat
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from literate_ai._filesystem import (
    UnsafeFilesystemPathError,
    ensure_safe_directory,
    require_safe_directory,
)
from literate_ai.contracts._validation import contract_fields, int_value
from literate_ai.contracts.blobs import BlobRef
from literate_ai.contracts.identity import ContentIdentity, canonical_json_bytes
from literate_ai.security.evidence.records import DSSE_MEDIA_TYPE, EvidenceRunContext
from literate_ai.security.evidence.storage import (
    EvidenceStorageError,
    verify_evidence_bytes,
)

from .evidence_storage import FileSystemEvidenceStore

DEVELOPMENT_EVIDENCE_INDEX_SCHEMA = "literate-ai/development-evidence-index-entry@1"
DOCUMENT_MEDIA_TYPE = "application/json"
MAXIMUM_INDEX_ENTRY_BYTES = 64 * 1024
# The zero-child consumer's selection hints (mediated_input_selection) live
# beside the entries; the name is not a digest, so it never names a pin.
SELECTION_HINT_DIRECTORY = "selection"
MAXIMUM_SELECTION_HINT_BYTES = 4096
_OBJECT_ROLES = ("binding", "journal", "manifests", "observation", "subject")
_COMMIT_ACTIVE: ContextVar[bool] = ContextVar(
    "development_evidence_commit_active", default=False
)


def _refuse(code: str):
    raise EvidenceStorageError("evidence.development." + code)


def _reference(value: Any, media_type: str) -> BlobRef:
    reference = BlobRef.from_dict(value)
    if reference.media_type != media_type:
        _refuse("index-invalid")
    return reference


@dataclass(frozen=True, slots=True)
class DevelopmentEvidenceIndexEntry:
    """Untrusted routing hint for one chain; every field is re-authenticated."""

    envelope: BlobRef
    objects: tuple[tuple[str, BlobRef], ...]
    retention: tuple[BlobRef, ...]
    invocation_id: str
    revision: str
    started_at: int
    finished_at: int

    def __post_init__(self):
        if (
            not isinstance(self.envelope, BlobRef)
            or self.envelope.media_type != DSSE_MEDIA_TYPE
            or not isinstance(self.objects, tuple)
            or tuple(role for role, _ in self.objects) != _OBJECT_ROLES
            or any(
                not isinstance(ref, BlobRef) or ref.media_type != DOCUMENT_MEDIA_TYPE
                for _, ref in self.objects
            )
            or not isinstance(self.retention, tuple)
            or len(self.retention) != len(_OBJECT_ROLES) + 1
            or any(
                not isinstance(ref, BlobRef) or ref.media_type != DSSE_MEDIA_TYPE
                for ref in self.retention
            )
            or tuple(ref.identity for ref in self.retention)
            != tuple(sorted({ref.identity for ref in self.retention}))
        ):
            _refuse("index-invalid")
        int_value(self.started_at, "DevelopmentEvidenceIndexEntry.started_at")
        int_value(
            self.finished_at,
            "DevelopmentEvidenceIndexEntry.finished_at",
            minimum=self.started_at,
        )
        # Reuse the signed context's own identifier and revision rules.
        EvidenceRunContext(
            self.invocation_id,
            "index",
            self.revision,
            ContentIdentity.parse_uri("sha256:" + "0" * 64),
            ContentIdentity.parse_uri("sha256:" + "0" * 64),
            self.started_at,
            self.finished_at,
        )

    @property
    def object_map(self) -> dict[str, BlobRef]:
        return dict(self.objects)

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": DEVELOPMENT_EVIDENCE_INDEX_SCHEMA,
            "envelope": self.envelope.to_dict(),
            "objects": {role: ref.to_dict() for role, ref in self.objects},
            "retention": [ref.to_dict() for ref in self.retention],
            "invocation_id": self.invocation_id,
            "revision": self.revision,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
        }

    def to_bytes(self) -> bytes:
        return canonical_json_bytes(self.to_dict())

    @classmethod
    def from_bytes(cls, raw: bytes) -> DevelopmentEvidenceIndexEntry:
        if not isinstance(raw, bytes) or not 1 <= len(raw) <= MAXIMUM_INDEX_ENTRY_BYTES:
            _refuse("index-invalid")
        try:
            data = contract_fields(
                json.loads(raw.decode("utf-8")),
                path="DevelopmentEvidenceIndexEntry",
                schema_uri=DEVELOPMENT_EVIDENCE_INDEX_SCHEMA,
                required=frozenset(
                    {
                        "envelope",
                        "objects",
                        "retention",
                        "invocation_id",
                        "revision",
                        "started_at",
                        "finished_at",
                    }
                ),
            )
            objects = data["objects"]
            retention = data["retention"]
            if (
                type(objects) is not dict
                or tuple(sorted(objects)) != _OBJECT_ROLES
                or type(retention) is not list
            ):
                _refuse("index-invalid")
            entry = cls(
                _reference(data["envelope"], DSSE_MEDIA_TYPE),
                tuple(
                    (role, _reference(objects[role], DOCUMENT_MEDIA_TYPE))
                    for role in _OBJECT_ROLES
                ),
                tuple(_reference(item, DSSE_MEDIA_TYPE) for item in retention),
                data["invocation_id"],
                data["revision"],
                data["started_at"],
                data["finished_at"],
            )
        except EvidenceStorageError:
            raise
        except (ValueError, TypeError, KeyError, UnicodeError, RecursionError):
            _refuse("index-invalid")
        if entry.to_bytes() != raw:
            _refuse("index-not-canonical")
        return entry


def _index_location(
    index_root: Path, pin_identity: ContentIdentity, plan_identity: ContentIdentity
) -> tuple[Path, str]:
    if type(pin_identity) is not ContentIdentity or type(plan_identity) is not (
        ContentIdentity
    ):
        raise TypeError("index keys must be content identities")
    return Path(index_root) / pin_identity.digest, plan_identity.digest + ".json"


def read_index_entry(
    index_root: Path, pin_identity: ContentIdentity, plan_identity: ContentIdentity
) -> bytes | None:
    """Bounded private read of the current entry; ``None`` when there is none."""
    directory, name = _index_location(index_root, pin_identity, plan_identity)
    try:
        require_safe_directory(directory, allow_missing=True)
    except (OSError, UnsafeFilesystemPathError):
        _refuse("index-unsafe")
    try:
        descriptor = os.open(
            directory / name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC
        )
    except FileNotFoundError:
        return None
    except OSError:
        _refuse("index-unsafe")
    try:
        metadata = os.fstat(descriptor)
        if (
            not stat.S_ISREG(metadata.st_mode)
            or metadata.st_uid != os.geteuid()
            or metadata.st_nlink != 1
            or stat.S_IMODE(metadata.st_mode) & 0o022
            or not 1 <= metadata.st_size <= MAXIMUM_INDEX_ENTRY_BYTES
        ):
            _refuse("index-unsafe")
        content = os.read(descriptor, MAXIMUM_INDEX_ENTRY_BYTES + 1)
        if len(content) != metadata.st_size:
            _refuse("index-unsafe")
        return content
    finally:
        os.close(descriptor)


@contextmanager
def _owned_commit():
    if _COMMIT_ACTIVE.get():
        _refuse("commit-reentrant")
    token = _COMMIT_ACTIVE.set(True)
    try:
        yield
    finally:
        _COMMIT_ACTIVE.reset(token)


def commit_evidence_objects(
    store_root: Path, objects: tuple[tuple[BlobRef, bytes], ...]
) -> FileSystemEvidenceStore:
    """Put exactly these prepared objects, in order, through the owned CAS store.

    Each put is the store owner's own path check plus readback verification. The
    commit is not reentrant and calls back nothing; an interruption leaves orphans.
    """
    with _owned_commit():
        store = FileSystemEvidenceStore(Path(store_root), writable=True)
        for reference, content in objects:
            verify_evidence_bytes(reference, content)
            if store.put_bytes(content, media_type=reference.media_type) != reference:
                _refuse("commit-reference-mismatch")
        return store


def read_back_evidence_objects(
    store: FileSystemEvidenceStore, objects: tuple[tuple[BlobRef, bytes], ...]
) -> None:
    """Reread every committed object from the owned store and compare exactly."""
    for reference, content in objects:
        if verify_evidence_bytes(reference, store.get_bytes(reference)) != content:
            _refuse("readback-mismatch")


def _ancestry(directory: Path) -> tuple[tuple[str, int, int, int], ...]:
    """Identity of a directory and every ancestor, without following links."""
    chain = []
    for path in (directory, *directory.parents):
        metadata = path.lstat()
        if not stat.S_ISDIR(metadata.st_mode):
            _refuse("index-namespace-changed")
        chain.append((str(path), metadata.st_dev, metadata.st_ino, metadata.st_mode))
    return tuple(chain)


class StagedIndexEntry:
    """A private, fsynced temporary entry beside its final name.

    The entry directory is held by descriptor, and the identity of its path and
    every ancestor is captured when staging starts. ``read_back`` is the last
    disk read. ``require_discoverable`` re-observes that the held directory is
    still the one at its path, through the same ancestors, so a rename lands
    where readers look; callers run it after every callback and hash,
    immediately before their final clock and deadline decision. ``publish`` is
    only the directory-relative rename. The boundary is observational: a
    same-user rename between the last check and the rename is not excluded.
    Unpublished staging is discarded on close, best effort; a leftover
    temporary name is never read.
    """

    def __init__(
        self,
        index_root: Path,
        pin_identity: ContentIdentity,
        plan_identity: ContentIdentity,
        content: bytes,
    ):
        self._stage(*_index_location(index_root, pin_identity, plan_identity), content)

    @classmethod
    def selection_hint(
        cls, index_root: Path, key: ContentIdentity, content: bytes
    ) -> StagedIndexEntry:
        """Stage the untrusted selection hint ``<index_root>/selection/<K>.json``.

        The same owner, private staging, read-back, discoverability check and
        single rename as an index entry. A hint is a routing hint only: the
        consumer still requires the index entry, every object and the complete
        signed graph. Publishing replaces an older hint for the same key.
        """
        if type(key) is not ContentIdentity:
            raise TypeError("a selection key is a content identity")
        if not isinstance(content, bytes) or not 1 <= len(content) <= (
            MAXIMUM_SELECTION_HINT_BYTES
        ):
            _refuse("selection-hint-invalid")
        staged = cls.__new__(cls)
        staged._stage(
            Path(index_root) / SELECTION_HINT_DIRECTORY, key.digest + ".json", content
        )
        return staged

    def _stage(self, directory: Path, name: str, content: bytes) -> None:
        if not isinstance(content, bytes) or not 1 <= len(content) <= (
            MAXIMUM_INDEX_ENTRY_BYTES
        ):
            _refuse("index-invalid")
        self._name = name
        self._content = content
        self._published = False
        self._temporary = f".staged-{secrets.token_hex(16)}.json"
        try:
            ensure_safe_directory(directory)
            self._directory = os.open(
                directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
            )
        except (OSError, UnsafeFilesystemPathError):
            _refuse("index-unsafe")
        self._path = directory
        try:
            self._ancestry = _ancestry(directory)
            held = os.fstat(self._directory)
            if (held.st_dev, held.st_ino) != self._ancestry[0][1:3]:
                _refuse("index-namespace-changed")
        except BaseException as exc:
            # Every initialization failure, including typed refusals, releases
            # the held directory before propagating.
            self.close()
            if isinstance(exc, OSError):
                _refuse("index-unsafe")
            raise
        try:
            descriptor = os.open(
                self._temporary,
                os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                0o600,
                dir_fd=self._directory,
            )
            try:
                view = memoryview(content)
                while view:
                    view = view[os.write(descriptor, view) :]
                os.fsync(descriptor)
                metadata = os.fstat(descriptor)
                self._identity = (metadata.st_dev, metadata.st_ino)
            finally:
                os.close(descriptor)
        except BaseException as exc:
            self.close()
            if isinstance(exc, OSError):
                _refuse("index-stage-failed")
            raise

    def read_back(self) -> None:
        try:
            descriptor = os.open(
                self._temporary,
                os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC,
                dir_fd=self._directory,
            )
        except OSError:
            _refuse("index-stage-changed")
        try:
            metadata = os.fstat(descriptor)
            if (
                (metadata.st_dev, metadata.st_ino) != self._identity
                or not stat.S_ISREG(metadata.st_mode)
                or metadata.st_nlink != 1
                or os.read(descriptor, MAXIMUM_INDEX_ENTRY_BYTES + 1) != self._content
            ):
                _refuse("index-stage-changed")
        finally:
            os.close(descriptor)

    def require_discoverable(self) -> None:
        """Require the held directory to still be the one readers resolve."""
        if self._directory is None:
            _refuse("index-stage-changed")
        try:
            require_safe_directory(self._path)
            current = _ancestry(self._path)
            held = os.fstat(self._directory)
        except (OSError, UnsafeFilesystemPathError):
            _refuse("index-namespace-changed")
        if current != self._ancestry or (held.st_dev, held.st_ino) != current[0][1:3]:
            _refuse("index-namespace-changed")

    def publish(self) -> None:
        if self._published or self._directory is None:
            _refuse("index-stage-changed")
        os.replace(
            self._temporary,
            self._name,
            src_dir_fd=self._directory,
            dst_dir_fd=self._directory,
        )
        self._published = True

    def close(self) -> None:
        directory, self._directory = getattr(self, "_directory", None), None
        if directory is None:
            return
        try:
            if not self._published:
                try:
                    os.unlink(self._temporary, dir_fd=directory)
                except OSError:
                    pass
        finally:
            os.close(directory)

    def __enter__(self) -> StagedIndexEntry:
        return self

    def __exit__(self, *_exc) -> None:
        self.close()


__all__ = [
    "DEVELOPMENT_EVIDENCE_INDEX_SCHEMA",
    "DOCUMENT_MEDIA_TYPE",
    "MAXIMUM_INDEX_ENTRY_BYTES",
    "MAXIMUM_SELECTION_HINT_BYTES",
    "SELECTION_HINT_DIRECTORY",
    "DevelopmentEvidenceIndexEntry",
    "StagedIndexEntry",
    "commit_evidence_objects",
    "read_back_evidence_objects",
    "read_index_entry",
]

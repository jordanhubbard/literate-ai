"""Owned development-evidence CAS commit and the single discoverable index entry."""

from __future__ import annotations

import hashlib
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from literate_ai.adapters import development_evidence_store as owner
from literate_ai.adapters.development_evidence_store import (
    DevelopmentEvidenceIndexEntry,
    StagedIndexEntry,
    commit_evidence_objects,
    read_back_evidence_objects,
    read_index_entry,
)
from literate_ai.contracts.blobs import BlobRef
from literate_ai.contracts.identity import canonical_identity
from literate_ai.security.evidence.records import DSSE_MEDIA_TYPE
from literate_ai.security.evidence.storage import EvidenceStorageError

_PIN = canonical_identity("pin")
_PLAN = canonical_identity("plan")


def _ref(content: bytes, media_type: str = "application/json") -> BlobRef:
    return BlobRef(
        hashlib.sha256(content).hexdigest(), len(content), media_type=media_type
    )


def _entry(tag: str = "a") -> DevelopmentEvidenceIndexEntry:
    return DevelopmentEvidenceIndexEntry(
        _ref(f"envelope-{tag}".encode(), DSSE_MEDIA_TYPE),
        tuple(
            (role, _ref(f"{role}-{tag}".encode()))
            for role in ("binding", "journal", "manifests", "observation", "subject")
        ),
        tuple(
            sorted(
                (
                    _ref(f"locator-{index}-{tag}".encode(), DSSE_MEDIA_TYPE)
                    for index in range(6)
                ),
                key=lambda ref: ref.identity,
            )
        ),
        "invocation-" + tag,
        "b" * 40,
        100,
        120,
    )


@unittest.skipUnless(os.name == "posix", "POSIX descriptor-relative staging")
class DevelopmentEvidenceStoreTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.index_root = self.root / "index"
        self.store_root = self.root / "cas"

    def test_index_entry_is_canonical_and_closed(self):
        entry = _entry()
        self.assertEqual(
            DevelopmentEvidenceIndexEntry.from_bytes(entry.to_bytes()), entry
        )
        raw = entry.to_bytes()
        for forged in (
            raw + b" ",
            raw.replace(b'"invocation_id"', b'"invocation"'),
            raw.replace(b'"revision":"' + b"b" * 40, b'"revision":"' + b"B" * 40),
            b"",
        ):
            with self.assertRaises(EvidenceStorageError):
                DevelopmentEvidenceIndexEntry.from_bytes(forged)
        with self.assertRaises(EvidenceStorageError):
            DevelopmentEvidenceIndexEntry(
                entry.envelope,
                entry.objects[1:],
                entry.retention,
                entry.invocation_id,
                entry.revision,
                entry.started_at,
                entry.finished_at,
            )

    def test_staged_entry_is_invisible_until_the_single_rename(self):
        self.assertIsNone(read_index_entry(self.index_root, _PIN, _PLAN))
        content = _entry().to_bytes()
        with StagedIndexEntry(self.index_root, _PIN, _PLAN, content) as staged:
            staged.read_back()
            self.assertIsNone(read_index_entry(self.index_root, _PIN, _PLAN))
            staged.publish()
        self.assertEqual(read_index_entry(self.index_root, _PIN, _PLAN), content)
        directory = self.index_root / _PIN.digest
        self.assertEqual(
            [path.name for path in directory.iterdir()], [_PLAN.digest + ".json"]
        )

    def test_unpublished_staging_is_discarded_and_previous_entry_survives(self):
        first = _entry("a").to_bytes()
        with StagedIndexEntry(self.index_root, _PIN, _PLAN, first) as staged:
            staged.publish()
        with StagedIndexEntry(self.index_root, _PIN, _PLAN, _entry("b").to_bytes()):
            pass
        self.assertEqual(read_index_entry(self.index_root, _PIN, _PLAN), first)
        self.assertEqual(len(list((self.index_root / _PIN.digest).iterdir())), 1)

    def test_staging_readback_detects_replacement(self):
        staged = StagedIndexEntry(self.index_root, _PIN, _PLAN, _entry().to_bytes())
        self.addCleanup(staged.close)
        (temporary,) = (self.index_root / _PIN.digest).glob(".staged-*")
        replacement = temporary.with_name("replacement")
        replacement.write_bytes(_entry().to_bytes())
        os.replace(replacement, temporary)
        with self.assertRaises(EvidenceStorageError):
            staged.read_back()

    def test_discoverability_requires_the_held_directory_and_ancestors(self):
        content = _entry().to_bytes()
        with StagedIndexEntry(self.index_root, _PIN, _PLAN, content) as staged:
            staged.require_discoverable()
            directory = self.index_root / _PIN.digest
            os.rename(directory, self.root / "retired")
            directory.mkdir()
            with self.assertRaises(EvidenceStorageError) as raised:
                staged.require_discoverable()
            self.assertEqual(
                raised.exception.code, "evidence.development.index-namespace-changed"
            )
        with StagedIndexEntry(self.index_root, _PIN, _PLAN, content) as staged:
            os.rename(self.index_root, self.root / "index-retired")
            (self.index_root / _PIN.digest).mkdir(parents=True)
            with self.assertRaises(EvidenceStorageError):
                staged.require_discoverable()
        with StagedIndexEntry(self.index_root, _PIN, _PLAN, content) as staged:
            directory = self.index_root / _PIN.digest
            os.rename(directory, self.root / "moved")
            directory.symlink_to(self.root / "moved", target_is_directory=True)
            with self.assertRaises(EvidenceStorageError):
                staged.require_discoverable()

    @unittest.skipUnless(Path("/proc/self/fd").is_dir(), "descriptor census")
    def test_constructor_failures_never_leak_the_held_directory(self):
        def descriptors():
            return len(os.listdir("/proc/self/fd"))

        def surviving_index_links():
            # Real surviving targets, not descriptor numbers, which are reused.
            links = []
            for name in os.listdir("/proc/self/fd"):
                try:
                    target = os.readlink(f"/proc/self/fd/{name}")
                except OSError:
                    continue
                if target.startswith(str(self.index_root)):
                    links.append(target)
            return links

        content = _entry().to_bytes()
        real_ancestry = owner._ancestry
        faults = (
            # The path at the held directory becomes a link or a non-directory.
            mock.patch.object(
                owner,
                "_ancestry",
                side_effect=EvidenceStorageError(
                    "evidence.development.index-namespace-changed"
                ),
            ),
            mock.patch.object(
                owner, "_ancestry", side_effect=lambda path: real_ancestry(path)[1:]
            ),
            mock.patch.object(owner.os, "fstat", side_effect=OSError(5, "EIO")),
            mock.patch.object(owner.os, "write", side_effect=OSError(5, "EIO")),
            mock.patch.object(owner.os, "fsync", side_effect=KeyboardInterrupt()),
        )
        StagedIndexEntry(self.index_root, _PIN, _PLAN, content).close()
        baseline = descriptors()
        for fault in faults:
            for _ in range(50):
                with fault:
                    with self.assertRaises((EvidenceStorageError, KeyboardInterrupt)):
                        StagedIndexEntry(self.index_root, _PIN, _PLAN, content)
            self.assertEqual(descriptors(), baseline)
            self.assertEqual(surviving_index_links(), [])
        self.assertEqual(
            [path.name for path in (self.index_root / _PIN.digest).iterdir()], []
        )

    def test_index_read_refuses_unsafe_entries(self):
        directory = self.index_root / _PIN.digest
        directory.mkdir(parents=True)
        path = directory / (_PLAN.digest + ".json")
        target = self.root / "elsewhere.json"
        target.write_bytes(b"{}")
        path.symlink_to(target)
        with self.assertRaises(EvidenceStorageError):
            read_index_entry(self.index_root, _PIN, _PLAN)
        path.unlink()
        path.write_bytes(b"{}")
        path.chmod(0o666)
        with self.assertRaises(EvidenceStorageError):
            read_index_entry(self.index_root, _PIN, _PLAN)
        path.chmod(0o600)
        path.write_bytes(b"x" * (owner.MAXIMUM_INDEX_ENTRY_BYTES + 1))
        with self.assertRaises(EvidenceStorageError):
            read_index_entry(self.index_root, _PIN, _PLAN)

    def test_commit_puts_and_reads_back_identical_and_refuses_corrupt_blobs(self):
        objects = tuple((_ref(content), content) for content in (b"{}", b"[]"))
        store = commit_evidence_objects(self.store_root, objects)
        read_back_evidence_objects(store, objects)
        # Identical bytes already present are accepted as the same object.
        store = commit_evidence_objects(self.store_root, objects)
        read_back_evidence_objects(store, objects)
        corrupt = b'{"a":1}'
        reference = _ref(corrupt)
        path = store._cas.path_for(reference)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(b"x" * len(corrupt))
        with self.assertRaises(EvidenceStorageError):
            commit_evidence_objects(self.store_root, ((reference, corrupt),))
        with self.assertRaises(EvidenceStorageError):
            commit_evidence_objects(self.store_root, ((reference, b"{}"),))

    def test_commit_is_not_reentrant(self):
        objects = ((_ref(b"{}"), b"{}"),)
        token = owner._COMMIT_ACTIVE.set(True)
        try:
            with self.assertRaises(EvidenceStorageError) as raised:
                commit_evidence_objects(self.store_root, objects)
        finally:
            owner._COMMIT_ACTIVE.reset(token)
        self.assertEqual(raised.exception.code, "evidence.development.commit-reentrant")


if __name__ == "__main__":
    unittest.main()

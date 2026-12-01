"""Regression coverage for `exclusive_cache_lock`'s swap detection on POSIX."""

from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from literate_ai._cache_lock import CacheLockError, exclusive_cache_lock


class ExclusiveCacheLockPosixTests(unittest.TestCase):
    """Confirms the POSIX guard still catches a hard-link swap directly."""

    @unittest.skipIf(os.name == "nt", "hard links exercised via POSIX semantics")
    def test_hard_link_replacement_is_detected_as_unsafe(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            lock_path = Path(directory).resolve() / "lock"
            other_path = Path(directory) / "other"
            lock_path.write_bytes(b"")
            other_path.write_bytes(b"")

            original_open = os.open

            def swap_after_open(path, flags, mode=0o777, *args, **kwargs):
                descriptor = original_open(path, flags, mode, *args, **kwargs)
                if Path(path) == lock_path:
                    lock_path.unlink()
                    os.link(other_path, lock_path)
                return descriptor

            with patch.object(os, "open", side_effect=swap_after_open):
                with self.assertRaises(CacheLockError):
                    with exclusive_cache_lock(lock_path):
                        self.fail("must not publish once the lock path is swapped")


@unittest.skipIf(os.name == "nt", "POSIX flock needs no placeholder byte")
class PreexistingEmptyLockBytesTests(unittest.TestCase):
    """int8 counter (Codex B/codex-int8-existing-empty-lock-content-counter):
    acquiring a PRE-EXISTING EMPTY lock file on POSIX never rewrites its
    bytes; device, inode, mode, uid and gid stay those of the original."""

    def _native(self, path: Path):
        value = path.lstat()
        return (value.st_dev, value.st_ino, value.st_mode, value.st_uid, value.st_gid)

    def test_cache_lock_keeps_an_existing_empty_lock_empty(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            lock_path = Path(directory).resolve() / ".literate.project.json.write.lock"
            lock_path.write_bytes(b"")
            os.chmod(lock_path, 0o600)
            before = self._native(lock_path)
            with exclusive_cache_lock(lock_path, timeout_seconds=5):
                self.assertEqual(lock_path.read_bytes(), b"")
            self.assertEqual(lock_path.read_bytes(), b"")
            self.assertEqual(self._native(lock_path), before)
            # existing_only admits the same empty lock on POSIX.
            with exclusive_cache_lock(lock_path, timeout_seconds=5, existing_only=True):
                self.assertEqual(lock_path.read_bytes(), b"")
            self.assertEqual(self._native(lock_path), before)

    def test_manifest_lock_keeps_an_existing_empty_lock_empty(self) -> None:
        from literate_ai.projects import ProjectConfigurationStore

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            store = ProjectConfigurationStore(root)
            lock_path = store.lock_path(root)
            lock_path.write_bytes(b"")
            os.chmod(lock_path, 0o600)
            before = self._native(lock_path)
            with store._lock(root):
                self.assertEqual(lock_path.read_bytes(), b"")
                self.assertEqual(self._native(lock_path), before)
            if os.path.lexists(lock_path):
                self.assertEqual(lock_path.read_bytes(), b"")
                self.assertEqual(self._native(lock_path), before)


if __name__ == "__main__":
    unittest.main()

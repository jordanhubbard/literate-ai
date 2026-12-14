"""Regression coverage for `exclusive_cache_lock`'s swap detection on POSIX."""

from __future__ import annotations

import os
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from literate_ai import _cache_lock as cache_locks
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


class CacheLockByteOffsetTests(unittest.TestCase):
    """Windows adapter shape controls; actual Windows qualification is separate."""

    def test_windows_adapter_locks_and_releases_the_selected_byte(self):
        with tempfile.TemporaryFile() as stream:
            stream.write(b"json ")
            stream.flush()
            descriptor = stream.fileno()
            calls = []

            def locking(fd, mode, count):
                calls.append((fd, mode, count, os.lseek(fd, 0, os.SEEK_CUR)))

            native = SimpleNamespace(LK_NBLCK=1, LK_UNLCK=2, locking=locking)
            selected_os = SimpleNamespace(
                name="nt", lseek=os.lseek, SEEK_SET=os.SEEK_SET
            )
            with (
                patch.object(cache_locks, "os", selected_os),
                patch.dict(sys.modules, {"msvcrt": native}),
            ):
                cache_locks._acquire(
                    descriptor, Path("fixture"), timeout_seconds=0, offset=4
                )
                cache_locks._release(descriptor, offset=4)
            self.assertEqual(calls, [(descriptor, 1, 1, 4), (descriptor, 2, 1, 4)])

    def test_windows_default_offset_stays_at_byte_zero(self):
        with tempfile.TemporaryFile() as stream:
            stream.write(b"json ")
            stream.flush()
            descriptor = stream.fileno()
            calls = []

            def locking(fd, mode, count):
                calls.append((mode, count, os.lseek(fd, 0, os.SEEK_CUR)))

            native = SimpleNamespace(LK_NBLCK=1, LK_UNLCK=2, locking=locking)
            selected_os = SimpleNamespace(
                name="nt", lseek=os.lseek, SEEK_SET=os.SEEK_SET
            )
            with (
                patch.object(cache_locks, "os", selected_os),
                patch.dict(sys.modules, {"msvcrt": native}),
            ):
                cache_locks._acquire(descriptor, Path("fixture"), timeout_seconds=0)
                cache_locks._release(descriptor)
            self.assertEqual(calls, [(1, 1, 0), (2, 1, 0)])

    def test_invalid_byte_offsets_refuse_before_native_locking(self):
        for offset in (-1, True, 2**63, 1.5):
            with self.subTest(offset=offset):
                with self.assertRaises(ValueError):
                    cache_locks._acquire(
                        -1, Path("fixture"), timeout_seconds=0, offset=offset
                    )
                with self.assertRaises(ValueError):
                    cache_locks._release(-1, offset=offset)


if __name__ == "__main__":
    unittest.main()

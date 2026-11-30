"""Fork-private cache-lock descriptors are retired on every exit path.

A descriptor left registered after its close could later name an unrelated
reused descriptor, which a forked child would then wrongly replace.
"""

from __future__ import annotations

import errno
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from literate_ai import _cache_lock
from literate_ai._cache_lock import exclusive_cache_lock


class ForkPrivateRetirementTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.lock = self.root / "fixture.lock"
        self.baseline = set(_cache_lock._FORK_PRIVATE)

    def assert_registry_at_baseline(self):
        self.assertEqual(set(_cache_lock._FORK_PRIVATE), self.baseline)

    def test_normal_exit_retires_and_closes(self):
        observed = []
        with exclusive_cache_lock(
            self.lock, fork_private=True, on_locked=observed.append
        ):
            self.assertIn(observed[0], _cache_lock._FORK_PRIVATE)
        self.assert_registry_at_baseline()
        with self.assertRaises(OSError):
            os.fstat(observed[0])

    def test_bare_close_of_the_lock_descriptor_still_retires_it(self):
        observed = []
        with self.assertRaises(OSError) as caught:
            with exclusive_cache_lock(
                self.lock, fork_private=True, on_locked=observed.append
            ):
                os.close(observed[0])
        # The release through the closed descriptor is the primary error.
        self.assertEqual(caught.exception.errno, errno.EBADF)
        self.assert_registry_at_baseline()

    def test_forced_release_error_is_primary_and_still_closes_and_retires(self):
        observed = []
        failure = OSError(errno.EIO, "forced release failure")
        with patch.object(_cache_lock, "_release", side_effect=failure):
            with self.assertRaises(OSError) as caught:
                with exclusive_cache_lock(
                    self.lock, fork_private=True, on_locked=observed.append
                ):
                    pass
        self.assertIs(caught.exception, failure)
        self.assert_registry_at_baseline()
        with self.assertRaises(OSError):
            os.fstat(observed[0])

    def test_body_error_is_preserved_when_release_succeeds(self):
        with self.assertRaises(RuntimeError):
            with exclusive_cache_lock(self.lock, fork_private=True):
                raise RuntimeError("body failed")
        self.assert_registry_at_baseline()

    @unittest.skipUnless(hasattr(os, "fork"), "fork without exec is POSIX-only")
    def test_reused_descriptor_number_is_not_scrubbed_in_a_later_fork(self):
        observed = []
        with self.assertRaises(OSError):
            with exclusive_cache_lock(
                self.lock, fork_private=True, on_locked=observed.append
            ):
                os.close(observed[0])
        number = observed[0]
        unrelated = self.root / "unrelated.txt"
        unrelated.write_bytes(b"unrelated\n")
        reused = os.open(unrelated, os.O_RDONLY)
        try:
            if reused != number:
                os.dup2(reused, number, inheritable=False)
                os.close(reused)
            expected = os.fstat(number)
            read_end, write_end = os.pipe()
            pid = os.fork()
            if pid == 0:  # pragma: no cover - child
                try:
                    os.close(read_end)
                    current = os.fstat(number)
                    same = (current.st_dev, current.st_ino) == (
                        expected.st_dev,
                        expected.st_ino,
                    )
                    os.write(write_end, b"1" if same else b"0")
                finally:
                    os._exit(0)
            os.close(write_end)
            child_saw_unrelated_file = os.read(read_end, 1)
            os.close(read_end)
            os.waitpid(pid, 0)
            self.assertEqual(child_saw_unrelated_file, b"1")
        finally:
            os.close(number)
        self.assert_registry_at_baseline()


if __name__ == "__main__":
    unittest.main()

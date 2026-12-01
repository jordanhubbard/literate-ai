"""Exact, unbuffered framework reads (G3-A discipline, c67dd842b) at the core
read sites: the planning capture owner ``_capture``, the shared migration file
reader ``project_layout_filesystem._read`` and the continuation coordination
view ``_coordination_view``.

Counters are on the UNDERLYING ``os.read`` of the observed file's descriptor
(``os.fdopen`` is forbidden) over a REAL file that grows or shrinks on disk
after its observation. Every request asks for at most what remains of the
observed size, then ONE one-byte growth probe: the bytes requested and the
bytes returned never exceed the reservation ``size + 1``, and growth or
shrinkage is a typed refusal.

Evidence: CURRENT-source only; NOT published 1.3.1, NOT native-platform.
"""

from __future__ import annotations

import os
import tempfile
import unittest
from contextlib import ExitStack
from pathlib import Path
from unittest.mock import patch

from literate_ai.adapters import project_layout_continuation as continuation
from literate_ai.adapters import project_layout_filesystem as filesystem
from literate_ai.adapters import project_layout_planning as planning
from literate_ai.adapters.project_layout_planning import ProjectLayoutPlanError

_SIZE = 3 * 1024 * 1024 + 5  # spans several 1 MiB requests
_SMALL = 4096 + 3  # within the coordination endpoint's 1 MiB bound


class _Counter:
    """Wraps the real ``os.open``/``os.read``; records only the target's fd."""

    def __init__(self, test, target: Path, mutate=None):
        self.target = str(target)
        self.mutate = mutate
        self.fds: set[int] = set()
        self.requests: list[tuple[int, int]] = []
        real_open, real_read = os.open, os.read

        def opening(path, flags, *args, **kwargs):
            fd = real_open(path, flags, *args, **kwargs)
            if os.fspath(path) == self.target:
                self.fds.add(fd)
            return fd

        def reading(fd, n):
            if fd not in self.fds:
                return real_read(fd, n)
            if self.mutate is not None and self.requests:
                # The file changes on disk AFTER the first underlying read.
                mutate, self.mutate = self.mutate, None
                mutate()
            value = real_read(fd, n)
            self.requests.append((n, len(value)))
            return value

        def no_stream(*_args, **_kwargs):
            raise AssertionError("buffered fdopen read on a framework read path")

        stack = ExitStack()
        test.addCleanup(stack.close)
        stack.enter_context(patch.object(os, "open", opening))
        stack.enter_context(patch.object(os, "read", reading))
        stack.enter_context(patch.object(os, "fdopen", no_stream))

    def assert_within(self, test, size):
        test.assertTrue(self.requests, "the target was never read")
        remaining = size + 1
        for requested, returned in self.requests:
            if remaining == 1:
                test.assertEqual(requested, 1, self.requests)  # the one probe
            # Never asks past what remains of the reservation ``size + 1``.
            test.assertLessEqual(requested, remaining, self.requests)
            test.assertLessEqual(returned, requested)
            remaining -= returned
        # Bytes actually read never exceed the reservation. (A short read on
        # a shrunk file re-requests the remainder once, getting 0 bytes, so
        # only the per-request bound applies to requested totals there.)
        test.assertLessEqual(sum(r for _, r in self.requests), size + 1)
        if all(r == n for n, r in self.requests[:-1]):
            test.assertLessEqual(sum(n for n, _ in self.requests), size + 1)


@unittest.skipUnless(os.name == "posix", "POSIX descriptor counters")
class ExactReadTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()

    def _file(self, name, size):
        path = self.root / name
        path.write_bytes(bytes(range(256)) * (size // 256) + b"x" * (size % 256))
        return path

    def _grow(self, path):
        def grow():
            with open(path, "ab") as stream:
                stream.write(b"g" * 65536)

        return grow

    def _shrink(self, path, size):
        def shrink():
            os.truncate(path, size - 7)

        return shrink

    # -- planning._capture -------------------------------------------------

    def test_capture_reads_exactly_the_observed_size_plus_one_probe(self):
        path = self._file("member.bin", _SIZE)
        counter = _Counter(self, path)
        _observed, contents = planning._capture(self.root)
        self.assertEqual(contents["member.bin"], path.read_bytes())
        counter.assert_within(self, _SIZE)
        self.assertEqual(sum(n for n, _ in counter.requests), _SIZE + 1)
        self.assertEqual(counter.requests[-1], (1, 0))

    def test_capture_growth_refuses_within_the_reservation(self):
        path = self._file("member.bin", _SIZE)
        counter = _Counter(self, path, self._grow(path))
        with self.assertRaises(ProjectLayoutPlanError) as refused:
            planning._capture(self.root)
        self.assertEqual(refused.exception.code, "project.layout.capture_changed")
        counter.assert_within(self, _SIZE)
        self.assertEqual(counter.requests[-1], (1, 1))

    def test_capture_shrink_refuses(self):
        path = self._file("member.bin", _SIZE)
        counter = _Counter(self, path, self._shrink(path, _SIZE))
        with self.assertRaises(ProjectLayoutPlanError) as refused:
            planning._capture(self.root)
        self.assertEqual(refused.exception.code, "project.layout.capture_changed")
        counter.assert_within(self, _SIZE)

    # -- project_layout_filesystem._read ------------------------------------

    def _fs_read(self, path):
        def fail(suffix, message):
            raise ProjectLayoutPlanError(suffix, message)

        return filesystem._read(
            path, maximum_bytes=16 * 1024 * 1024, fail=fail, stamp=planning._stamp
        )

    def test_migration_reader_reads_exactly_the_observed_size_plus_one_probe(self):
        path = self._file("record.json", _SIZE)
        counter = _Counter(self, path)
        _node, content, _mode = self._fs_read(path)
        self.assertEqual(content, path.read_bytes())
        counter.assert_within(self, _SIZE)
        self.assertEqual(sum(n for n, _ in counter.requests), _SIZE + 1)

    def test_migration_reader_growth_refuses_within_the_reservation(self):
        path = self._file("record.json", _SIZE)
        counter = _Counter(self, path, self._grow(path))
        with self.assertRaises(ProjectLayoutPlanError) as refused:
            self._fs_read(path)
        self.assertEqual(refused.exception.code, "project.layout.plan_stale")
        counter.assert_within(self, _SIZE)
        self.assertEqual(counter.requests[-1], (1, 1))

    # -- project_layout_continuation._coordination_view ---------------------

    def test_coordination_view_reads_exactly_the_observed_size_plus_one_probe(self):
        path = self._file("endpoint.lock", _SMALL)
        counter = _Counter(self, path)
        view = continuation._coordination_view(path)
        self.assertEqual(view["size"], _SMALL)
        counter.assert_within(self, _SMALL)
        self.assertEqual(counter.requests, [(_SMALL, _SMALL), (1, 0)])

    def test_coordination_view_growth_refuses_within_the_reservation(self):
        path = self._file("endpoint.lock", _SMALL)
        calls = []

        def grow_between():
            calls.append(1)
            self._grow(path)()

        counter = _Counter(self, path, grow_between)
        with self.assertRaises(ProjectLayoutPlanError) as refused:
            continuation._coordination_view(path)
        self.assertEqual(refused.exception.code, "project.layout.recovery_conflict")
        self.assertEqual(calls, [1])
        counter.assert_within(self, _SMALL)
        self.assertEqual(counter.requests[-1], (1, 1))


if __name__ == "__main__":
    unittest.main()

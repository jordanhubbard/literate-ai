"""CodeGraph writer gate interop and custody (PROJECT-LAYOUT-001 S8, row 25).

Interop counters run the INSTALLED CodeGraph ``FileLock`` (``utils.js``) in a
real Node child at both boundaries. They are skipped, with the reason, only
when no installed CodeGraph bundle with its vendored Node is found; a skip is
not a pass.
"""

from __future__ import annotations

import glob
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from literate_ai.adapters import exclusive_directory
from literate_ai.project_source_index import (
    CODEGRAPH_WRITER_LOCK,
    ProjectSourceIntelligenceError,
    hold_codegraph_writer_gate,
)


def _installed_codegraph() -> tuple[str, str] | None:
    patterns = [
        os.environ.get("LITAI_CODEGRAPH_BUNDLE", ""),
        "/usr/local/lib/node_modules/@colbymchenry/codegraph/node_modules/"
        "@colbymchenry/codegraph-*",
    ]
    for pattern in patterns:
        for bundle in sorted(glob.glob(pattern)) if pattern else ():
            node = Path(bundle) / "node"
            utils = Path(bundle) / "lib" / "dist" / "utils.js"
            if node.is_file() and utils.is_file():
                return str(node), str(utils)
    return None


INSTALLED = _installed_codegraph()
_SCRIPT = (
    "const {FileLock} = require(process.argv[1]);"
    "try { new FileLock(process.argv[2]).acquire(); process.exit(0); }"
    "catch (e) { process.stderr.write(String(e.message)); process.exit(3); }"
)


def _node_acquire(lock: Path) -> int:
    node, utils = INSTALLED
    return subprocess.run(
        [node, "-e", _SCRIPT, utils, str(lock)],
        capture_output=True,
        timeout=60,
        check=False,
    ).returncode


def _node(path: Path) -> tuple[int, int]:
    value = path.lstat()
    return value.st_dev, value.st_ino


class GateFixture(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        base = Path(temporary.name).resolve()
        self.directory = base / ".codegraph"
        self.staging = base / "staging"
        self.archive = base / "archive"
        for path in (self.directory, self.staging, self.archive):
            path.mkdir()
        self.lock = self.directory / CODEGRAPH_WRITER_LOCK

    def gate(self):
        return hold_codegraph_writer_gate(
            self.directory, staging=self.staging, retire_to=lambda: self.archive
        )


class CodeGraphGateCustodyTests(GateFixture):
    def test_gate_publishes_complete_pid_and_releases_into_history(self):
        with self.gate() as node:
            self.assertEqual(self.lock.read_bytes(), str(os.getpid()).encode())
            self.assertEqual(_node(self.lock), node[:2])
        self.assertFalse(self.lock.exists())
        retired = list(self.archive.iterdir())
        self.assertEqual(len(retired), 1)  # moved by identity, never unlinked
        self.assertEqual(_node(retired[0]), node[:2])

    def test_existing_lock_refuses_without_yield(self):
        self.lock.write_bytes(b"")  # even a stale/empty CodeGraph lock
        entered = []
        with self.assertRaises(ProjectSourceIntelligenceError):
            with self.gate():
                entered.append(True)
        self.assertEqual(entered, [])
        self.assertEqual(self.lock.read_bytes(), b"")

    def test_publication_race_loss_never_yields_and_keeps_both(self):
        real = exclusive_directory._native_rename

        def racer(parent, source, destination, *rest):
            if destination == os.fsencode(CODEGRAPH_WRITER_LOCK):
                self.lock.write_bytes(b"4242")  # a writer wins the name first
            return real(parent, source, destination, *rest)

        entered = []
        with patch.object(exclusive_directory, "_native_rename", racer):
            with self.assertRaises(ProjectSourceIntelligenceError):
                with self.gate():
                    entered.append(True)
        self.assertEqual(entered, [])
        self.assertEqual(self.lock.read_bytes(), b"4242")  # the winner kept
        self.assertEqual(len(list(self.staging.iterdir())), 1)  # stage retained

    def test_release_substitution_is_refused_and_both_nodes_preserved(self):
        real = exclusive_directory._native_rename
        elsewhere = self.directory.parent / "original-gate"
        state = {}

        def substitute(parent, source, destination, *rest):
            if source == os.fsencode(CODEGRAPH_WRITER_LOCK) and not state:
                state["original"] = _node(self.lock)
                os.rename(self.lock, elsewhere)
                self.lock.write_bytes(b"foreign")
                state["foreign"] = _node(self.lock)
            return real(parent, source, destination, *rest)

        with self.assertRaises(ProjectSourceIntelligenceError):
            with patch.object(exclusive_directory, "_native_rename", substitute):
                with self.gate():
                    pass
        self.assertEqual(_node(elsewhere), state["original"])  # original survives
        retained = [*self.archive.iterdir(), *self.directory.iterdir()]
        self.assertIn(state["foreign"], [_node(p) for p in retained])  # not deleted


@unittest.skipUnless(
    INSTALLED, "no installed CodeGraph bundle (vendored node + utils.js) found"
)
class CodeGraphFileLockInteropTests(GateFixture):
    def test_real_filelock_cannot_acquire_while_the_gate_is_held(self):
        with self.gate():
            self.assertEqual(_node_acquire(self.lock), 3)
            self.assertEqual(self.lock.read_bytes(), str(os.getpid()).encode())
        # After release the name is free and the real writer acquires it.
        self.assertEqual(_node_acquire(self.lock), 0)

    def test_real_filelock_at_the_publication_boundary_wins_and_gate_yields_nothing(
        self,
    ):
        real = exclusive_directory._native_rename
        results = []

        def boundary(parent, source, destination, *rest):
            if destination == os.fsencode(CODEGRAPH_WRITER_LOCK):
                # The staged pid file is private: no partial lock is visible.
                self.assertFalse(self.lock.exists())
                results.append(_node_acquire(self.lock))
            return real(parent, source, destination, *rest)

        entered = []
        with patch.object(exclusive_directory, "_native_rename", boundary):
            with self.assertRaises(ProjectSourceIntelligenceError):
                with self.gate():
                    entered.append(True)
        self.assertEqual(results, [0])  # the real writer won the free name
        self.assertEqual(entered, [])  # and the gate never claimed ownership
        self.assertNotEqual(self.lock.read_bytes(), str(os.getpid()).encode())

    def test_real_filelock_at_the_release_boundary_is_still_refused(self):
        real = exclusive_directory._native_rename
        results = []

        def boundary(parent, source, destination, *rest):
            if source == os.fsencode(CODEGRAPH_WRITER_LOCK):
                results.append(_node_acquire(self.lock))
            return real(parent, source, destination, *rest)

        with patch.object(exclusive_directory, "_native_rename", boundary):
            with self.gate():
                pass
        self.assertEqual(results, [3])  # complete live pid until the move
        self.assertEqual(_node_acquire(self.lock), 0)


if __name__ == "__main__":
    unittest.main()

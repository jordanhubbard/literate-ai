"""A mutating repository-root `litai lock` holds the lifecycle lock throughout.

The real public command runs on a thread of this process and pauses, through a
file barrier, after every root Component lock is written and before the
repository lock update. Independent processes then observe the project.
"""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from literate_ai.adapters.repository_locks import RepositoryLockStore
from tests.e2e import test_cli_repository_locks as repository_cli

_PROBE = r"""
import json, sys
from pathlib import Path
from literate_ai.adapters.lifecycle_lock import (
    ProjectLifecycleLockError, project_lifecycle_lock,
)
try:
    with project_lifecycle_lock(Path(sys.argv[1]), operation="rebuild"):
        print(json.dumps({"acquired": True}))
except ProjectLifecycleLockError as exc:
    print(json.dumps({"acquired": False, "code": exc.code}))
"""


def _probe(root: Path) -> dict[str, object]:
    completed = subprocess.run(
        [sys.executable, "-c", _PROBE, str(root)],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=120,
        check=True,
    )
    return json.loads(completed.stdout)


def _wait_for(path: Path, seconds: float = 300) -> None:
    deadline = time.monotonic() + seconds
    while not path.exists():
        if time.monotonic() > deadline:
            raise AssertionError(f"timed out waiting for {path}")
        time.sleep(0.02)


class RepositoryLockWriterBoundaryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        repository_cli.RepositoryLockCliTests.setUpClass()
        cls.addClassCleanup(repository_cli.RepositoryLockCliTests.doClassCleanups)

    def setUp(self):
        self.helper = repository_cli.RepositoryLockCliTests(
            "test_mixed_root_locks_components_and_inspects_without_a_writing_mutex"
        )
        self.helper.setUp()
        self.addCleanup(self.helper.doCleanups)
        self.helper.root_with_components()
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.control = Path(temporary.name)

    def test_no_lifecycle_window_between_component_and_repository_writes(self):
        root = self.helper.root
        real_update = RepositoryLockStore.update
        outcome = {}

        def paused_update(store, prepared):
            (self.control / "between").write_text("1")
            _wait_for(self.control / "release")
            return real_update(store, prepared)

        def run():
            outcome["result"] = self.helper.invoke("lock")

        with patch.object(RepositoryLockStore, "update", paused_update):
            writer = threading.Thread(target=run, daemon=True)
            writer.start()
            try:
                _wait_for(self.control / "between")
                # Components are written; the repository lock is not yet.
                held = _probe(root)
                check = subprocess.run(
                    [
                        sys.executable,
                        "-m",
                        "literate_ai.cli",
                        "lock",
                        str(root),
                        "--check",
                        "--json",
                    ],
                    stdin=subprocess.DEVNULL,
                    capture_output=True,
                    text=True,
                    timeout=600,
                    check=False,
                )
            finally:
                (self.control / "release").write_text("1")
                writer.join(timeout=600)
        self.assertFalse(writer.is_alive())
        self.assertEqual(held, {"acquired": False, "code": "lifecycle.project_locked"})
        # The read-only root mode stays available while the project is held.
        report = json.loads(check.stdout or check.stderr)
        self.assertTrue(report["ok"], report)
        code, locked = outcome["result"]
        self.assertEqual(code, 0, locked)
        self.assertTrue(locked["result"]["current"], locked)
        self.assertTrue(_probe(root)["acquired"])

    def test_mutating_root_lock_refuses_while_the_project_is_held(self):
        root = self.helper.root
        holder = subprocess.Popen(
            [sys.executable, "-c", _HOLDER, str(root), str(self.control)],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        try:
            _wait_for(self.control / "held")
            code, report = self.helper.invoke("lock")
            self.assertNotEqual(code, 0, report)
            self.assertEqual(report["error"]["code"], "lifecycle.project_locked")
            code, report = self.helper.invoke("lock", "--check")
            self.assertTrue(report["ok"], report)
        finally:
            (self.control / "release").write_text("1")
            holder.wait(timeout=120)


_HOLDER = r"""
import sys, time
from pathlib import Path
from literate_ai.adapters.lifecycle_lock import project_lifecycle_lock
root, control = Path(sys.argv[1]), Path(sys.argv[2])
with project_lifecycle_lock(root, operation="rebuild"):
    (control / "held").write_text("1")
    deadline = time.monotonic() + 120
    while not (control / "release").exists() and time.monotonic() < deadline:
        time.sleep(0.02)
"""


if __name__ == "__main__":
    unittest.main()

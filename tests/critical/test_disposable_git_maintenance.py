"""The disposable harness Git producer must finish inside its own closure."""

from __future__ import annotations

import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from literate_ai.adapters import harness_inventory as harness


@unittest.skipUnless(shutil.which("git"), "actual Git producer required")
class DisposableGitMaintenanceTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="litai-git-maint-")
        self.addCleanup(temporary.cleanup)
        self.base = Path(temporary.name).resolve()
        self.root = self.base / "source"
        self.root.mkdir()
        (self.root / "value.txt").write_text("value\n")

    def test_actual_commit_starts_no_detached_maintenance(self):
        # A detached `git maintenance run --auto` holds objects/maintenance.lock
        # after the producer returns, outside the original process group.
        trace = self.base / "trace2.txt"
        run = subprocess.run
        commands = []

        def traced(arguments, *args, env=None, **kwargs):
            commands.append(tuple(arguments))
            return run(
                arguments, *args, env={**env, "GIT_TRACE2": str(trace)}, **kwargs
            )

        with mock.patch.object(harness.subprocess, "run", side_effect=traced):
            harness._materialize_disposable_git_identity(self.root)
        self.assertTrue(any("commit" in command for command in commands))
        self.assertTrue(trace.is_file(), "Git trace was not captured")
        self.assertNotIn("maintenance run", trace.read_text(encoding="utf-8"))
        self.assertFalse((self.root / ".git/objects/maintenance.lock").exists())

    def test_disposable_root_keeps_automatic_maintenance_disabled(self):
        harness._materialize_disposable_git_identity(self.root)

        def config(kind, key):
            return subprocess.run(
                ("git", "-C", str(self.root), "config", "--local", kind, key),
                check=True,
                capture_output=True,
                text=True,
            ).stdout.strip()

        self.assertEqual(config("--bool", "maintenance.auto"), "false")
        self.assertEqual(config("--int", "gc.auto"), "0")
        head = subprocess.run(
            ("git", "-C", str(self.root), "rev-parse", "--verify", "HEAD"),
            check=True,
            capture_output=True,
            text=True,
        )
        self.assertRegex(head.stdout.strip(), r"^[0-9a-f]{40,64}$")


if __name__ == "__main__":
    unittest.main()

"""Cooperative `litai lock` writers and a rebuild that holds the lifecycle lock.

Process A is the real public multi-root rebuild (accepted member execution
injected, as in the S6 controls). Its project-configured provider command
blocks on a file barrier while A holds the lifecycle lock after all members.
Process B is a real `litai lock` subprocess. Barriers are files, not timing.
"""

from __future__ import annotations

import json
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

import literate_ai
from literate_ai.adapters.component_lock_application import (
    current_project_component_lock_identities,
)
from literate_ai.adapters.lifecycle_lock import project_lifecycle_lock
from literate_ai.adapters.standard_lifecycle_binding import (
    ResolvedStandardProjectLifecycleDriver,
)
from literate_ai.contracts import ProjectTestReceiptFinalizedCandidate
from literate_ai.projects import load_project
from tests.e2e.test_standard_root_provider_mutation import (
    DISTRIBUTION,
    DRIVER,
    POLICY,
    ROOTS,
    _Path,
    _template,
    member_executor,
)
from tests.support import fixtures_test_cli_rebuild as cli_fixture

# A CodeGraph-protocol provider. Once armed (after every member ran), its next
# synchronization runs the selected behavior inside A's held lifecycle lock.
PROVIDER = r"""#!__PYTHON__
import json, os, sqlite3, subprocess, sys, time
from pathlib import Path
control = Path(__file__).resolve().parent
arguments = sys.argv[1:]
armed = (control / "armed").exists()
if arguments == ["--version"]:
    print("1.6.2")
elif arguments[:1] in (["init"], ["sync"]):
    if armed and not (control / "done").exists():
        behavior = json.loads((control / "behavior.json").read_text())
        if behavior["mode"] == "barrier":
            (control / "held").write_text("1")
            deadline = time.monotonic() + 120
            while not (control / "release").exists():
                if time.monotonic() > deadline:
                    sys.exit(7)
                time.sleep(0.02)
        elif behavior["mode"] == "child-lock":
            # The provider runs in the product's SCRUBBED environment (no
            # PYTHONPATH), so the framework source the test runs is passed
            # explicitly: it models an installed ``litai``.
            environment = dict(os.environ, PYTHONPATH=behavior["pythonpath"])
            child = subprocess.run(
                [behavior["python"], "-m", "literate_ai.cli", *behavior["argv"]],
                cwd=behavior["cwd"], capture_output=True, text=True,
                env=environment,
            )
            (control / "child.json").write_text(json.dumps({
                "returncode": child.returncode,
                "stdout": child.stdout, "stderr": child.stderr,
            }))
        (control / "done").write_text("1")
    index = Path(arguments[1]) / ".codegraph"
    index.mkdir(exist_ok=True)
    connection = sqlite3.connect(index / "codegraph.db")
    connection.execute("CREATE TABLE IF NOT EXISTS fixture (value TEXT)")
    connection.commit()
    connection.close()
elif arguments[:2] == ["status", "--json"]:
    root = arguments[2]
    print(json.dumps({
        "initialized": True, "projectPath": root,
        "indexPath": str(Path(root) / ".codegraph"), "version": "1.6.2",
        "pendingChanges": {"added": 0, "modified": 0, "removed": 0},
        "worktreeMismatch": None, "fileCount": 0, "nodeCount": 0, "edgeCount": 0,
        "index": {"builtWithVersion": None, "builtWithExtractionVersion": None,
                  "currentExtractionVersion": 1, "reindexRecommended": False},
    }))
else:
    sys.exit(2)
"""

# B, paused INSIDE its own held lifecycle lock before any lock is written.
PAUSED_LOCK = r"""
import sys, time
from pathlib import Path
from literate_ai.adapters import component_lock_commands as commands
from literate_ai.cli import main
control = Path(sys.argv[1])
original = commands._one_component_lock

def paused(*args, **kwargs):
    (control / "b-held").write_text("1")
    deadline = time.monotonic() + 120
    while not (control / "b-release").exists():
        if time.monotonic() > deadline:
            raise SystemExit(7)
        time.sleep(0.02)
    return original(*args, **kwargs)

commands._one_component_lock = paused
raise SystemExit(main(sys.argv[2:]))
"""

SHARED_RELOCK = (
    "lock",
    "litai/components/shared",
    "--target",
    "host",
    "--flavor=-bazel",
)


def _wait_for(path: Path, seconds: float = 120) -> None:
    deadline = time.monotonic() + seconds
    while not path.exists():
        if time.monotonic() > deadline:
            raise AssertionError(f"timed out waiting for {path}")
        time.sleep(0.02)


def _cli(project: Path, *arguments: str) -> tuple[int, dict]:
    completed = subprocess.run(
        [sys.executable, "-m", "literate_ai.cli", *arguments],
        cwd=project,
        capture_output=True,
        text=True,
        timeout=600,
        check=False,
    )
    text = completed.stdout if completed.returncode == 0 else completed.stderr
    return completed.returncode, json.loads(text)


def _lock_bytes(project: Path) -> dict[str, bytes]:
    return {
        path.relative_to(project).as_posix(): path.read_bytes()
        for path in sorted(project.rglob("component.lock.json"))
    }


class _Rebuild(threading.Thread):
    """Process A: the public multi-root rebuild, run on a thread of this process."""

    def __init__(self, project: Path, candidate: Path, control: Path) -> None:
        super().__init__(daemon=True)
        self.project, self.candidate, self.control = project, candidate, control
        self.members: list = []
        self.status = None
        self.envelope = None

    def run(self) -> None:
        self.status, self.envelope = cli_fixture.invoke(
            "rebuild",
            ".",
            "--project",
            str(self.project),
            "--allow-host-execution",
            "--update-receipt",
            "--candidate-receipt",
            str(self.candidate),
        )


class CooperativeLockWriterTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._directory = tempfile.TemporaryDirectory()
        cls.template = _template(
            Path(cls._directory.name).resolve() / "t", native=False
        )

    @classmethod
    def tearDownClass(cls):
        cls._directory.cleanup()

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve() / "case"
        shutil.copytree(self.template, self.root, symlinks=True)
        self.project = self.root / "project"
        self.control = self.root / "provider"
        provider = self.control / "codegraph-s6"
        provider.write_text(PROVIDER.replace("__PYTHON__", sys.executable))
        provider.chmod(provider.stat().st_mode | stat.S_IXUSR)
        (self.control / "mutation.json").write_text("[]")
        self.candidate = self.root / "candidate.json"
        self.tracked = self.project / "litai/verification/current.json"

    def start_rebuild(self, behavior: dict) -> _Rebuild:
        (self.control / "behavior.json").write_text(json.dumps(behavior))
        rebuild = _Rebuild(self.project, self.candidate, self.control)
        self.patches = [
            _Path(self.control),
            patch(
                "literate_ai.cli.rebuild._standard_rebuild_one_component",
                side_effect=member_executor(self.control, rebuild.members),
            ),
            patch(
                "literate_ai.cli.rebuild.resolve_standard_project_lifecycle_driver",
                return_value=ResolvedStandardProjectLifecycleDriver(
                    DRIVER, DISTRIBUTION, POLICY, lambda: DISTRIBUTION, lambda: POLICY
                ),
            ),
        ]
        for item in self.patches:
            item.__enter__()
        self.addCleanup(self.stop_patches)
        rebuild.start()
        return rebuild

    def stop_patches(self):
        for item in reversed(getattr(self, "patches", [])):
            item.__exit__(None, None, None)
        self.patches = []

    def finish(self, rebuild: _Rebuild) -> None:
        rebuild.join(timeout=600)
        self.assertFalse(rebuild.is_alive())
        self.stop_patches()

    def assert_current_outputs(self, rebuild: _Rebuild) -> None:
        self.assertEqual(rebuild.status, 0, rebuild.envelope)
        self.assertEqual(rebuild.members, list(ROOTS))
        current = current_project_component_lock_identities(load_project(self.project))
        for path in (self.tracked, self.candidate):
            written = ProjectTestReceiptFinalizedCandidate.from_dict(
                json.loads(path.read_text())
            )
            self.assertEqual(written.component_lock_identities, current)

    def test_lock_writer_refuses_while_rebuild_holds_finalization(self):
        """C1: B refuses inside A's held finalization; A publishes current outputs."""
        rebuild = self.start_rebuild({"mode": "barrier"})
        try:
            _wait_for(self.control / "held")
            # A is inside its held lock, after every member, before any commit.
            self.assertFalse(self.tracked.exists())
            self.assertFalse(self.candidate.exists())
            before = _lock_bytes(self.project)
            status, envelope = _cli(self.project, *SHARED_RELOCK)
            self.assertNotEqual(status, 0, envelope)
            self.assertEqual(envelope["error"]["code"], "lifecycle.project_locked")
            self.assertEqual(_lock_bytes(self.project), before)
            # Read-only lock modes stay available while A holds the lock.
            for mode in ("--check", "--diff"):
                status, envelope = _cli(
                    self.project,
                    "lock",
                    "litai/components/shared",
                    "--target",
                    "host",
                    mode,
                )
                self.assertIn(status, (0, 1), envelope)
                self.assertTrue(envelope["ok"], envelope)
            self.assertEqual(_lock_bytes(self.project), before)
        finally:
            (self.control / "release").write_text("1")
            self.finish(rebuild)
        self.assert_current_outputs(rebuild)

    def test_rebuild_refuses_while_a_lock_writer_holds_the_project(self):
        """C4: A refuses before execution while B holds its lifecycle lock."""
        b = subprocess.Popen(
            [sys.executable, "-c", PAUSED_LOCK, str(self.control), *SHARED_RELOCK],
            cwd=self.project,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            _wait_for(self.control / "b-held")
            before = _lock_bytes(self.project)
            rebuild = self.start_rebuild({"mode": "none"})
            self.finish(rebuild)
            self.assertNotEqual(rebuild.status, 0, rebuild.envelope)
            self.assertEqual(
                rebuild.envelope["error"]["code"], "lifecycle.project_locked"
            )
            self.assertEqual(rebuild.members, [])
            self.assertFalse(self.tracked.exists())
            self.assertFalse(self.candidate.exists())
            self.assertEqual(_lock_bytes(self.project), before)
        finally:
            (self.control / "b-release").write_text("1")
            out, err = b.communicate(timeout=600)
        self.assertEqual(b.returncode, 0, (out, err))
        self.assertNotEqual(_lock_bytes(self.project), before)

    def test_cooperating_provider_child_refuses_inside_the_held_lock(self):
        """C5: an execed provider child running `litai lock` inherits nothing."""
        before = _lock_bytes(self.project)
        rebuild = self.start_rebuild(
            {
                "mode": "child-lock",
                "python": sys.executable,
                "pythonpath": str(Path(literate_ai.__file__).resolve().parents[1]),
                "argv": list(SHARED_RELOCK),
                "cwd": str(self.project),
            }
        )
        self.finish(rebuild)
        child = json.loads((self.control / "child.json").read_text())
        self.assertNotEqual(child["returncode"], 0, child)
        try:
            envelope = json.loads(child["stderr"])
        except ValueError:
            self.fail(f"the provider child wrote no CLI error envelope: {child}")
        self.assertEqual(envelope["error"]["code"], "lifecycle.project_locked", child)
        self.assertEqual(_lock_bytes(self.project), before)
        self.assert_current_outputs(rebuild)


class RootLayoutLockWriterTests(unittest.TestCase):
    """The root (non-contained) layout selects the same lifecycle coordinate."""

    def test_root_layout_lock_writer_refuses_while_the_project_is_held(self):
        from tests.support.fixtures_current_component_locks import (
            initialize_current_component_lock_fixture,
        )

        initialize_current_component_lock_fixture(self)
        self.assertEqual(load_project(self.root).definition.framework_directory, None)
        lock = self.component / "component.lock.json"
        lock.unlink()
        arguments = (
            "lock",
            str(self.component),
            "--target",
            "host",
            "--flavor",
            "+python",
            "--flavor",
            "+macos",
            "--flavor-root",
            str(self.root / "flavors"),
        )
        with project_lifecycle_lock(self.root, operation="rebuild"):
            status, envelope = _cli(self.root, *arguments)
            self.assertNotEqual(status, 0, envelope)
            self.assertEqual(envelope["error"]["code"], "lifecycle.project_locked")
            self.assertFalse(lock.exists())
        status, envelope = _cli(self.root, *arguments)
        self.assertEqual(status, 0, envelope)
        self.assertTrue(lock.exists())


HOLDER = r"""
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


class LargeReviewModesTests(unittest.TestCase):
    """Only apply writes a lock, so only apply contends for the lifecycle lock.

    The fixture's stale lock has fewer than the 512 semantic differences a full
    large review requires. Every mode therefore reaches its real review owner
    and refuses there; what is observed is which modes contend first.
    """

    def test_non_apply_modes_reach_review_while_apply_refuses_on_the_held_project(self):
        from tests.e2e.test_standard_root_provider_mutation import DISTRIBUTION
        from tests.support.fixtures_current_component_locks import (
            initialize_current_component_lock_fixture,
        )

        initialize_current_component_lock_fixture(self)
        spec = self.component / "specs/spec.md"
        spec.write_text(
            spec.read_text() + "\n#### Scenario: Repeat\n\n- **WHEN** run twice\n"
            "- **THEN** it prints `hello` twice\n"
        )
        lock_bytes = (self.component / "component.lock.json").read_bytes()
        common = (
            "--target",
            "host",
            "--flavor",
            "+python",
            "--flavor",
            "+macos",
            "--flavor-root",
            str(self.root / "flavors"),
        )
        transaction = "sha256:" + "1" * 64
        modes = {
            "start": (),
            "status": ("--transaction-id", transaction),
            "acknowledge": (
                "--transaction-id",
                transaction,
                "--page-identity",
                transaction,
            ),
            "cleanup": ("--transaction-id", transaction),
            "apply": ("--transaction-id", transaction),
        }

        def run(mode):
            with patch(
                "literate_ai.adapters.component_lock_commands."
                "observe_installed_framework_distribution",
                return_value=DISTRIBUTION,
            ):
                status, envelope = cli_fixture.invoke(
                    "lock",
                    str(self.component),
                    *common,
                    "--large-review",
                    mode,
                    *modes[mode],
                )
            self.assertNotEqual(status, 0, envelope)
            return envelope["error"]["code"]

        holder_directory = tempfile.TemporaryDirectory()
        self.addCleanup(holder_directory.cleanup)
        control = Path(holder_directory.name)
        holder = subprocess.Popen(
            [sys.executable, "-c", HOLDER, str(self.root), str(control)],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            _wait_for(control / "held")
            held = {mode: run(mode) for mode in modes}
        finally:
            (control / "release").write_text("1")
            _, errors = holder.communicate(timeout=120)
        self.assertEqual(holder.returncode, 0, errors)
        print(json.dumps({"held": held}), file=sys.stderr)
        self.assertEqual(held["apply"], "lifecycle.project_locked")
        for mode in ("start", "status", "acknowledge", "cleanup"):
            self.assertFalse(held[mode].startswith("lifecycle."), held)
        self.assertFalse(run("apply").startswith("lifecycle."))
        self.assertEqual(
            (self.component / "component.lock.json").read_bytes(), lock_bytes
        )


if __name__ == "__main__":
    unittest.main()

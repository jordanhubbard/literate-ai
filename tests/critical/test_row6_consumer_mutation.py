"""TEST-CACHE-001 row 6: per-consumer mutation and concurrency obligations.

The Git-scoped closing check left three obligations to each consumer
(TEST-CACHE-001-LOG :117-122): a change reverted during the run, inputs outside
Git, and the consumer's own mutation story. These controls cover:

* the generic gate and Python runners: a write reverted during the run (bytes
  restored) and a delete/re-create now fail as ``changed-during-run``; a stamp
  that cannot be observed is unknown and fails; an untouched dirty tree passes;
* ``installed-e2e``: a second concurrent consumer of one build root refuses
  with 75 before touching the first consumer's workspace, and a reverted write
  during the run fails;
* the canonical documentation catalog: a document added during validation
  refuses instead of reporting a result for a set that no longer exists.
"""

from __future__ import annotations

import io
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from literate_ai import gate_attempts, test_checkpointing
from literate_ai.adapters import project_validation
from literate_ai.adapters.project_validation import (
    ProjectValidationError,
    _documentation_catalog,
)
from literate_ai.gate_attempts import (
    CONSUMER_BUSY_STATUS,
    SOURCE_UNOBSERVED,
    source_match,
    source_observation,
    work_tree_observation,
)

ROOT = Path(__file__).resolve().parents[2]
GATE = ROOT / "scripts" / "installed_e2e_gate.py"
_GIT_ENV = {
    "GIT_AUTHOR_NAME": "t",
    "GIT_AUTHOR_EMAIL": "t@example.invalid",
    "GIT_COMMITTER_NAME": "t",
    "GIT_COMMITTER_EMAIL": "t@example.invalid",
}


def _git(root: Path, *arguments: str) -> str:
    return subprocess.run(
        ("git", "-C", str(root), "-c", "commit.gpgsign=false", *arguments),
        check=True,
        capture_output=True,
        text=True,
        env={**os.environ, **_GIT_ENV},
    ).stdout.strip()


def _rewrite_and_restore(path: Path) -> None:
    """Write other bytes, then restore the original bytes exactly."""

    original = path.read_bytes()
    time.sleep(0.02)  # past the coarse timestamp tick of the before-observation
    path.write_bytes(original + b"changed\n")
    path.write_bytes(original)
    assert path.read_bytes() == original


@unittest.skipUnless(shutil.which("git"), "requires Git")
class GenericRunnerRevertTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.base = Path(temporary.name).resolve()
        self.state = self.base / "obj" / "release.json"
        environment = mock.patch.dict(
            os.environ,
            {"OBJ_DIR": "", "LITAI_EVIDENCE_RUN": "", "LITAI_EVIDENCE_PARENT": ""},
        )
        environment.start()
        self.addCleanup(environment.stop)
        self.root = self.base / "repo"
        self.root.mkdir()
        _git(self.root, "init", "-q")
        (self.root / "tracked.txt").write_text("one\n")
        _git(self.root, "add", "tracked.txt")
        _git(self.root, "commit", "-q", "-m", "initial")

    def gates(self, runner, gates=("a",)) -> int:
        return test_checkpointing.run_gates(
            suite="release",
            gates=gates,
            state_path=self.state,
            runner=runner,
            project_root=self.root,
        )

    def test_write_reverted_during_the_run_fails_it(self) -> None:
        before = source_observation(self.root)

        def revert(gate: str) -> int:
            _rewrite_and_restore(self.root / "tracked.txt")
            return 0

        self.assertEqual(self.gates(revert), 1)
        # Bytes and status are back to the original; the stamp is not.
        self.assertEqual(_git(self.root, "status", "--porcelain"), "")
        self.assertEqual(
            source_match(before, source_observation(self.root)), "changed-during-run"
        )

    def test_delete_and_recreate_during_the_run_fails_it(self) -> None:
        def recreate(gate: str) -> int:
            path = self.root / "tracked.txt"
            content = path.read_bytes()
            time.sleep(0.02)
            path.unlink()
            path.write_bytes(content)
            return 0

        self.assertEqual(self.gates(recreate), 1)

    def test_reverted_untracked_file_is_seen(self) -> None:
        (self.root / "untracked.txt").write_text("u\n")

        def revert(gate: str) -> int:
            _rewrite_and_restore(self.root / "untracked.txt")
            return 0

        self.assertEqual(self.gates(revert), 1)

    def test_reads_and_an_untouched_dirty_tree_pass(self) -> None:
        (self.root / "tracked.txt").write_text("dirty\n")
        (self.root / "untracked.txt").write_text("u\n")

        def read(gate: str) -> int:
            (self.root / "tracked.txt").read_bytes()
            return 0

        self.assertEqual(self.gates(read, gates=("a", "b")), 0)
        self.assertEqual(source_observation(self.root), source_observation(self.root))

    def test_ignored_paths_are_not_stamped(self) -> None:
        (self.root / ".gitignore").write_text("build/\n")
        (self.root / "build").mkdir()

        def write_ignored(gate: str) -> int:
            (self.root / "build" / "out.txt").write_text(gate)
            return 0

        self.assertEqual(self.gates(write_ignored), 0)

    def test_stamp_error_is_unknown_and_fails_the_run(self) -> None:
        real_lstat = os.lstat
        tracked = str(self.root / "tracked.txt")

        def deny(path, *args, **kwargs):
            if str(path) == tracked:
                raise PermissionError(13, "denied")
            return real_lstat(path, *args, **kwargs)

        with mock.patch.object(gate_attempts.os, "lstat", deny):
            observed = source_observation(self.root)
            self.assertEqual(observed, "unknown:stamp-lstat:13")
            self.assertEqual(work_tree_observation(self.root), observed)
            self.assertEqual(source_match(observed, observed), "unknown")
            self.assertEqual(self.gates(lambda gate: 0), 1)

    def test_work_tree_observation_boundaries(self) -> None:
        self.assertEqual(work_tree_observation(self.base), SOURCE_UNOBSERVED)
        (self.root / "sub").mkdir()
        self.assertEqual(work_tree_observation(self.root / "sub"), SOURCE_UNOBSERVED)
        self.assertTrue(
            work_tree_observation(self.base / "missing").startswith("unknown:root:")
        )
        first = work_tree_observation(self.root)
        self.assertTrue(first.startswith("sha256:"), first)
        self.assertEqual(first, work_tree_observation(self.root))

    def test_python_suite_reverted_write_fails_the_run(self) -> None:
        root = self.root

        class Case(unittest.TestCase):
            def test_reverts(self) -> None:
                _rewrite_and_restore(root / "tracked.txt")

        status = test_checkpointing.run_unittest_suite(
            unittest.TestSuite([Case("test_reverts")]),
            state_path=self.state,
            stream=io.StringIO(),
            project_root=root,
        )
        self.assertEqual(status, 1)


_SMOKE = """\
import os, sys, time
from pathlib import Path

origin = Path(os.environ["FIXTURE_ORIGIN"])
marker = Path(os.environ["FIXTURE_MARKER"])
with marker.open("a", encoding="utf-8") as stream:
    stream.write(os.environ["FIXTURE_TOKEN"] + "\\n")
mode = os.environ.get("FIXTURE_MODE", "pass")
if mode == "revert":
    tracked = origin / "tests" / "policy.txt"
    original = tracked.read_bytes()
    time.sleep(0.02)
    tracked.write_bytes(original + b"changed\\n")
    tracked.write_bytes(original)
elif mode == "hold":
    Path(os.environ["FIXTURE_STARTED"]).write_text("started")
    release = Path(os.environ["FIXTURE_RELEASE"])
    deadline = time.monotonic() + 60
    while not release.exists() and time.monotonic() < deadline:
        time.sleep(0.02)
raise SystemExit(0)
"""


@unittest.skipUnless(shutil.which("git"), "requires Git")
class InstalledE2EConsumerTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.base = Path(temporary.name).resolve()
        self.repository = self.base / "repository"
        self.build_root = self.base / "objects"
        self.marker = self.base / "invocations.txt"
        self.repository.mkdir()
        _git(self.repository, "init", "-q")
        (self.repository / "scripts").mkdir()
        (self.repository / "scripts" / "installed_project_smoke.py").write_text(
            _SMOKE, encoding="utf-8"
        )
        (self.repository / "tests").mkdir()
        (self.repository / "tests" / "policy.txt").write_text("policy v1\n")
        _git(self.repository, "add", "-A")
        _git(self.repository, "commit", "-qm", "fixture")

    def _environment(self, token: str, mode: str) -> dict[str, str]:
        env = {
            **os.environ,
            **_GIT_ENV,
            "PYTHONPATH": str(ROOT / "src"),
            "FIXTURE_ORIGIN": str(self.repository),
            "FIXTURE_MARKER": str(self.marker),
            "FIXTURE_TOKEN": token,
            "FIXTURE_MODE": mode,
            "FIXTURE_STARTED": str(self.base / "started"),
            "FIXTURE_RELEASE": str(self.base / "release"),
        }
        for name in ("LITAI_EVIDENCE_RUN", "LITAI_EVIDENCE_PARENT"):
            env.pop(name, None)
        return env

    def _command(self) -> tuple[str, ...]:
        return (
            sys.executable,
            str(GATE),
            "--repository",
            str(self.repository),
            "--build-root",
            str(self.build_root),
        )

    def _invocations(self, token: str) -> int:
        if not self.marker.is_file():
            return 0
        return self.marker.read_text(encoding="utf-8").splitlines().count(token)

    def test_second_concurrent_consumer_refuses_without_touching_the_workspace(
        self,
    ) -> None:
        first = subprocess.Popen(
            self._command(),
            env=self._environment("first", "hold"),
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )
        self.addCleanup(lambda: first.poll() is None and first.kill())
        started = self.base / "started"
        deadline = time.monotonic() + 60
        while not started.exists():
            if first.poll() is not None or time.monotonic() > deadline:
                self.fail("the first consumer did not reach its smoke run")
            time.sleep(0.02)
        export = self.build_root / "installed-e2e" / "head"
        self.assertTrue(export.is_dir())
        second = subprocess.run(
            self._command(),
            env=self._environment("second", "pass"),
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
        )
        self.assertEqual(second.returncode, CONSUMER_BUSY_STATUS, second.stderr)
        self.assertIn("held by another consumer", second.stderr)
        self.assertEqual(self._invocations("second"), 0)
        # The first consumer's workspace and export were not removed or replaced.
        self.assertTrue(export.is_dir())
        (self.base / "release").write_text("go")
        output, _ = first.communicate(timeout=120)
        self.assertEqual(first.returncode, 0, output)
        self.assertEqual(self._invocations("first"), 1)
        # Once released, the next consumer runs.
        third = subprocess.run(
            self._command(),
            env=self._environment("third", "pass"),
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
        )
        self.assertEqual(third.returncode, 0, third.stdout + third.stderr)
        self.assertEqual(self._invocations("third"), 1)

    def test_write_reverted_during_the_run_fails(self) -> None:
        completed = subprocess.run(
            self._command(),
            env=self._environment("revert", "revert"),
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
        )
        self.assertEqual(self._invocations("revert"), 1)
        # Status and HEAD are unchanged; only the stamp shows the write.
        self.assertEqual(_git(self.repository, "status", "--porcelain"), "")
        self.assertEqual(completed.returncode, 1, completed.stdout + completed.stderr)
        self.assertIn("written during the run", completed.stderr)


def _documentation_project(root: Path):
    return SimpleNamespace(
        root=root,
        roots=lambda _: (root / "docs",),
        agent_skill=root / "SKILL.md",
        definition=SimpleNamespace(
            agent_skill="SKILL.md",
            framework_directory=None,
            documentation_limits=None,
        ),
    )


class DocumentationSetTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        (self.root / "docs").mkdir()
        (self.root / "SKILL.md").write_text("Read [guide](docs/README.md).\n")
        (self.root / "docs" / "README.md").write_text("# Guide\n\nNo links.\n")

    def _with_addition(self, name: str):
        real = project_validation.validate_documentation_graph

        def adding(**kwargs):
            (self.root / "docs" / name).write_text("# Added\n")
            return real(**kwargs)

        return mock.patch.object(
            project_validation, "validate_documentation_graph", adding
        )

    def test_unchanged_set_validates(self) -> None:
        catalog = _documentation_catalog(_documentation_project(self.root))
        self.assertEqual(
            [item["path"] for item in catalog["documents"]], ["docs/README.md"]
        )

    def test_document_added_during_validation_is_refused(self) -> None:
        for name in ("added.md", "asset.txt"):
            with self.subTest(name=name):
                for stale in ("added.md", "asset.txt"):
                    (self.root / "docs" / stale).unlink(missing_ok=True)
                with (
                    self._with_addition(name),
                    self.assertRaises(ProjectValidationError) as refused,
                ):
                    _documentation_catalog(_documentation_project(self.root))
                self.assertEqual(refused.exception.code, "inputs.closure_changed")
                self.assertIn(f"added: docs/{name}", refused.exception.message)


if __name__ == "__main__":
    unittest.main()

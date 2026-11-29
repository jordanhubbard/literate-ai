"""Maintained probes: checkpoint resume is diagnostic, not dependency-bound reuse.

Gate and Python-suite resume binds only the lifecycle-driver TCB and the
documentation authority. No coverage contract binds the other inputs those
pipelines read, so the independent reviewer's probes still resume a passing gate
after each of these real input changes. They are expected failures that record
open TEST-CACHE-001 row 1 work; each must start passing (and lose its marker) only
when a real per-pipeline coverage contract, bound to existing input, content and
toolchain authorities, makes that pipeline rerun. Resume never yields release
evidence: a resumed run returns 2 and requires a fresh run from gate one.
"""

from __future__ import annotations

import os
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from literate_ai.test_checkpointing import run_gates
from tests.support.checkpoint_project import declare_checkpoint_project, git
from tests.support.symlinks import skip_unless_symlinks_followable

GIT = shutil.which("git")
OPEN_ROW_1 = (
    "TEST-CACHE-001 row 1: no coverage contract binds this input; diagnostic "
    "resume reuses the earlier gate"
)


@unittest.skipUnless(GIT, "Git is unavailable")
class DiagnosticResumeCoverageProbes(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.base = Path(temporary.name).resolve()
        self.root = self.base / "project"
        self.root.mkdir()
        (self.root / "helper.txt").write_text("helper v1\n")
        (self.root / ".gitignore").write_text(
            "/_build/\n/ignored-input.txt\n/accepted-cache/\n"
        )
        (self.root / "ignored-input.txt").write_text("ignored input v1\n")
        cache = self.root / "accepted-cache"
        cache.mkdir()
        (cache / "entry.json").write_text('{"accepted": 1}\n')
        declare_checkpoint_project(self.root, source_cache_reference="accepted-cache")
        self.state = self.root / "_build" / "release.json"
        environment = patch.dict(
            os.environ,
            {"OBJ_DIR": "", "LITAI_EVIDENCE_RUN": "", "LITAI_EVIDENCE_PARENT": ""},
        )
        environment.start()
        self.addCleanup(environment.stop)

    def resumed_calls(self, change) -> list[str]:
        """Fail the second gate, apply one input change, then run again."""

        calls: list[str] = []
        failing = {"second"}

        def runner(gate: str) -> int:
            calls.append(gate)
            return 5 if gate in failing else 0

        def attempt() -> int:
            return run_gates(
                suite="probe",
                gates=("first", "second"),
                state_path=self.state,
                runner=runner,
                project_root=self.root,
            )

        self.assertEqual(attempt(), 5)
        failing.clear()
        change()
        calls.clear()
        attempt()
        return calls

    def test_declared_driver_change_reruns(self) -> None:
        def change():
            (self.root / "driver.py").write_text("# Changed driver authority.\n")

        self.assertEqual(self.resumed_calls(change), ["first", "second"])

    @unittest.expectedFailure
    def test_probe_assume_unchanged_tracked_bytes(self) -> None:
        def change():
            git(self.root, "update-index", "--assume-unchanged", "helper.txt")
            (self.root / "helper.txt").write_text("helper v2\n")

        self.assertEqual(self.resumed_calls(change), ["first", "second"], OPEN_ROW_1)

    @unittest.expectedFailure
    def test_probe_ignored_runtime_input(self) -> None:
        def change():
            (self.root / "ignored-input.txt").write_text("ignored input v2\n")

        self.assertEqual(self.resumed_calls(change), ["first", "second"], OPEN_ROW_1)

    @unittest.expectedFailure
    def test_probe_ignored_declared_accepted_source_cache(self) -> None:
        def change():
            (self.root / "accepted-cache/entry.json").write_text('{"accepted": 2}\n')

        self.assertEqual(self.resumed_calls(change), ["first", "second"], OPEN_ROW_1)

    @unittest.expectedFailure
    def test_probe_native_tool_bytes_at_same_inode_size_mtime(self) -> None:
        tools = self.base / "tools"
        tools.mkdir()
        tool = tools / "make"
        tool.write_bytes(b"\x7fELF fixture tool content version 1\n")
        tool.chmod(0o755)
        path = patch.dict(
            os.environ, {"PATH": f"{tools}{os.pathsep}{os.environ['PATH']}"}
        )
        path.start()
        self.addCleanup(path.stop)

        def change():
            before = tool.stat()
            with tool.open("r+b") as stream:
                stream.write(b"\x7fELF fixture tool content version 2\n")
            os.utime(tool, ns=(before.st_atime_ns, before.st_mtime_ns))

        self.assertEqual(self.resumed_calls(change), ["first", "second"], OPEN_ROW_1)

    @unittest.expectedFailure
    def test_probe_undeclared_environment_variable(self) -> None:
        mode = patch.dict(os.environ, {"APPLICATION_MODE": "production"})
        mode.start()
        self.addCleanup(mode.stop)

        def change():
            os.environ["APPLICATION_MODE"] = "debug"

        self.assertEqual(self.resumed_calls(change), ["first", "second"], OPEN_ROW_1)

    @unittest.expectedFailure
    def test_probe_external_symlink_referent(self) -> None:
        skip_unless_symlinks_followable(self, self.base)
        outside = self.base / "outside.txt"
        outside.write_text("external referent v1\n")
        (self.root / "linked-input.txt").symlink_to(outside)

        def change():
            (self.base / "outside.txt").write_text("external referent v2\n")

        self.assertEqual(self.resumed_calls(change), ["first", "second"], OPEN_ROW_1)


if __name__ == "__main__":
    unittest.main()

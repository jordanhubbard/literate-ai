"""The installed-E2E gate always executes and records its exact exported subject.

A real Git fixture repository commits a stub ``installed_project_smoke.py`` that
records one line per invocation, so each control proves its own execution. The gate
runs as a real subprocess under a real evidence run; its actual ``installed/e2e``
node is inspected. The Make controls drive the real Makefile with a recording
Python shim in place of the gate body.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
import uuid
from pathlib import Path
from unittest.mock import patch

from literate_ai.evidence_ledger import open_run

ROOT = Path(__file__).resolve().parents[2]
GATE = ROOT / "scripts" / "installed_e2e_gate.py"
LEGACY_SENTINEL = ".literate-ai-installed-e2e.json"

_SMOKE = """\
import json, os, subprocess, sys
from pathlib import Path

arguments = sys.argv[1:]
export = Path(arguments[arguments.index("--repository") + 1])
head = subprocess.run(
    ["git", "-C", str(export), "rev-parse", "HEAD"],
    capture_output=True, text=True, check=True,
).stdout.strip()
with Path(os.environ["GATE_FIXTURE_MARKER"]).open("a", encoding="utf-8") as stream:
    stream.write(json.dumps({
        "token": os.environ["GATE_FIXTURE_TOKEN"],
        "head": head,
        "tmpdir": os.environ.get("TMPDIR"),
        "no_self_update": os.environ.get("LITAI_NO_SELF_UPDATE"),
    }) + "\\n")
mode = os.environ.get("GATE_FIXTURE_MODE", "pass")
origin = Path(os.environ["GATE_FIXTURE_ORIGIN"])
if mode == "commit":
    subprocess.run(
        ["git", "-C", str(origin), "commit", "--allow-empty", "-qm", "advance"],
        check=True,
    )
elif mode == "edit":
    (origin / "edited-during-run.txt").write_text("edit", encoding="utf-8")
raise SystemExit(1 if mode == "fail" else 0)
"""

# Advances the fixture HEAD from inside the gate's final status probe (the second
# `git status` call), then performs the real status.
_GIT_WRAPPER = """\
import os, subprocess, sys
from pathlib import Path

arguments = sys.argv[1:]
real = os.environ["GATE_FIXTURE_REAL_GIT"]
if "status" in arguments:
    counter = Path(os.environ["GATE_FIXTURE_STATUS_COUNTER"])
    count = int(counter.read_text() or "0") + 1 if counter.exists() else 1
    counter.write_text(str(count))
    if count == 2:
        subprocess.run(
            [real, "-C", os.environ["GATE_FIXTURE_ORIGIN"], "commit",
             "--allow-empty", "-qm", "advance inside final status"],
            check=True,
        )
raise SystemExit(subprocess.run([real, *arguments]).returncode)
"""


def _legacy_identity(repository: Path) -> str:
    """The withdrawn source-only identity, reproduced to plant a 'current' sentinel."""

    digest = hashlib.sha256()
    members: list[Path] = []
    for tree in ("src/literate_ai", "flavors"):
        base = repository / tree
        if base.is_dir():
            members.extend(p for p in base.rglob("*") if p.is_file())
    for name in (
        "pyproject.toml",
        "scripts/install_litai.py",
        "scripts/litai-launcher",
        "scripts/litai-launcher.cmd",
        "scripts/installed_project_smoke.py",
    ):
        if (repository / name).is_file():
            members.append(repository / name)
    for path in sorted(members, key=lambda p: p.relative_to(repository).as_posix()):
        digest.update(path.relative_to(repository).as_posix().encode("utf-8"))
        digest.update(b"\0")
        digest.update(hashlib.sha256(path.read_bytes()).digest())
    return "sha256:" + digest.hexdigest()


@unittest.skipUnless(shutil.which("git"), "requires Git")
class InstalledE2EGateTests(unittest.TestCase):
    def setUp(self):
        self._temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self._temporary.cleanup)
        base = Path(self._temporary.name)
        self.repository = base / "repository"
        self.build_root = base / "objects"
        self.marker = base / "smoke-invocations.jsonl"
        self.evidence_objects = base / "evidence-objects"
        self.repository.mkdir()
        self._git("init", "-q")
        self._git("config", "user.email", "fixture@example.invalid")
        self._git("config", "user.name", "Fixture")
        self._git("config", "commit.gpgsign", "false")
        (self.repository / "scripts").mkdir()
        (self.repository / "scripts" / "installed_project_smoke.py").write_text(
            _SMOKE, encoding="utf-8"
        )
        (self.repository / "pyproject.toml").write_text("[project]\nname='f'\n")
        (self.repository / "tests").mkdir()
        (self.repository / "tests" / "policy.txt").write_text("policy v1\n")
        self._git("add", "-A")
        self._git("commit", "-qm", "fixture")

    def _git(self, *arguments: str) -> str:
        return subprocess.run(
            ("git", "-C", str(self.repository), *arguments),
            capture_output=True,
            text=True,
            check=True,
        ).stdout.strip()

    def _invocations(self, token: str) -> list[dict[str, object]]:
        if not self.marker.is_file():
            return []
        lines = self.marker.read_text(encoding="utf-8").splitlines()
        records = [json.loads(line) for line in lines]
        return [record for record in records if record["token"] == token]

    def _run_gate(
        self,
        *extra: str,
        mode: str = "pass",
        gate: Path = GATE,
        repository: Path | None = None,
        environment: dict[str, str] | None = None,
    ) -> tuple[int, str, dict[str, object] | None, list[dict[str, object]]]:
        token = uuid.uuid4().hex
        with patch.dict(os.environ, {"OBJ_DIR": str(self.evidence_objects)}):
            run = open_run(ROOT, operation="installed-e2e-fixture")
        self.assertIsNotNone(run)
        env = {
            **os.environ,
            "LITAI_EVIDENCE_RUN": str(run.root),
            "GATE_FIXTURE_MARKER": str(self.marker),
            "GATE_FIXTURE_TOKEN": token,
            "GATE_FIXTURE_MODE": mode,
            "GATE_FIXTURE_ORIGIN": str(self.repository),
            **(environment or {}),
        }
        env.pop("LITAI_EVIDENCE_PARENT", None)
        completed = subprocess.run(
            (
                sys.executable,
                str(gate),
                "--repository",
                str(repository or self.repository),
                "--build-root",
                str(self.build_root),
                *extra,
            ),
            env=env,
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
        )
        nodes = [
            node
            for node in run.reduced()["nodes"]
            if isinstance(node, dict) and node.get("path") == "installed/e2e"
        ]
        self.assertLessEqual(len(nodes), 1)
        return (
            completed.returncode,
            completed.stdout + completed.stderr,
            nodes[0] if nodes else None,
            self._invocations(token),
        )

    def _assert_passed_clean(self, status, output, node, invocations):
        subject = self._git("rev-parse", "HEAD")
        self.assertEqual(status, 0, output)
        self.assertEqual(len(invocations), 1, output)
        self.assertEqual(invocations[0]["head"], subject)
        self.assertEqual(invocations[0]["no_self_update"], "1")
        self.assertTrue(
            Path(str(invocations[0]["tmpdir"]))
            .resolve()
            .is_relative_to(self.build_root.resolve()),
            output,
        )
        self.assertEqual(node["state"], "passed")
        pins = node["pins"]
        self.assertEqual(pins["execution"], "completed")
        self.assertEqual(pins["smoke_exit_status"], 0)
        self.assertEqual(pins["source_match"], "clean")
        self.assertEqual(pins["subject_commit"], subject)
        self.assertEqual(pins["subject_tree"], self._git("rev-parse", "HEAD^{tree}"))
        self.assertEqual(pins["tested_subject"], "committed-head-export")
        self.assertEqual(pins["reuse"], "none")
        self.assertEqual(pins["coverage"], "unqualified")

    def test_clean_run_executes_and_binds_the_exported_commit(self):
        result = self._run_gate()
        self._assert_passed_clean(*result)
        self.assertFalse(result[2]["pins"]["require_clean_source"])
        self.assertFalse((self.build_root / LEGACY_SENTINEL).exists())
        self.assertFalse((self.build_root / "installed-e2e").exists())

    def test_current_legacy_sentinel_never_skips(self):
        self.build_root.mkdir()
        sentinel = self.build_root / LEGACY_SENTINEL
        payload = json.dumps(
            {
                "schema": "literate-ai/installed-e2e-sentinel@2",
                "cli_surface_identity": _legacy_identity(self.repository),
                "cli_surface_files": 2,
            }
        )
        sentinel.write_text(payload, encoding="utf-8")
        self._assert_passed_clean(*self._run_gate())
        self.assertEqual(sentinel.read_text(encoding="utf-8"), payload)

    def test_unchanged_and_changed_conditions_each_execute(self):
        harness = Path(self._temporary.name) / "harness" / GATE.name
        harness.parent.mkdir()
        harness.write_text(
            GATE.read_text(encoding="utf-8") + "\n# changed harness bytes\n",
            encoding="utf-8",
        )
        for label, change in (
            ("unchanged-first", {}),
            ("unchanged-second", {}),
            ("environment", {"environment": {"LITAI_FIXTURE_HOST_STATE": "other"}}),
            (
                "toolchain-path",
                {
                    "environment": {
                        "PATH": str(Path(self._temporary.name))
                        + os.pathsep
                        + os.environ.get("PATH", "")
                    }
                },
            ),
            ("policy", "policy"),
            ("harness", {"gate": harness}),
            ("force-compatibility", {"extra": ("--force",)}),
        ):
            with self.subTest(change=label):
                if change == "policy":
                    (self.repository / "tests" / "policy.txt").write_text("v2\n")
                    self._git("commit", "-qam", "policy change")
                    change = {}
                extra = change.pop("extra", ())
                self._assert_passed_clean(*self._run_gate(*extra, **change))

    def test_legacy_and_foreign_sentinel_paths_are_ignored_and_untouched(self):
        outside = Path(self._temporary.name) / "outside-target.json"
        outside.write_text("outside bytes", encoding="utf-8")
        for label in ("absent", "schema-1", "foreign", "garbage", "dir", "symlink"):
            with self.subTest(sentinel=label):
                shutil.rmtree(self.build_root, ignore_errors=True)
                self.build_root.mkdir()
                path = self.build_root / LEGACY_SENTINEL
                if label == "schema-1":
                    path.write_text(
                        '{"schema": "literate-ai/installed-e2e-sentinel@1",'
                        ' "cli_surface_identity": "sha256:00"}'
                    )
                elif label == "foreign":
                    path.write_text('{"schema": "other/tool@9", "skip": true}')
                elif label == "garbage":
                    path.write_bytes(b"\xff not json")
                elif label == "dir":
                    path.mkdir()
                    (path / "payload").write_text("keep")
                elif label == "symlink":
                    try:
                        path.symlink_to(outside)
                    except OSError:
                        continue
                before = (
                    None if label in {"absent", "dir", "symlink"} else path.read_bytes()
                )
                self._assert_passed_clean(*self._run_gate())
                if label == "absent":
                    self.assertFalse(path.exists() or path.is_symlink())
                elif label == "dir":
                    self.assertEqual((path / "payload").read_text(), "keep")
                elif label == "symlink":
                    self.assertTrue(path.is_symlink())
                    self.assertEqual(outside.read_text(), "outside bytes")
                else:
                    self.assertEqual(path.read_bytes(), before)

    def test_dirty_tree_is_refused_before_execution_when_clean_source_required(self):
        (self.repository / "untracked.txt").write_text("edit", encoding="utf-8")
        status, output, node, invocations = self._run_gate("--require-clean-source")
        self.assertEqual(status, 2, output)
        self.assertEqual(invocations, [])
        self.assertEqual(node["state"], "failed")
        self.assertEqual(node["pins"]["execution"], "not-started")
        self.assertEqual(node["pins"]["source_match"], "dirty")
        self.assertTrue(node["pins"]["require_clean_source"])

    def test_dirty_tree_without_requirement_proves_head_and_says_so(self):
        subject = self._git("rev-parse", "HEAD")
        (self.repository / "tests" / "policy.txt").write_text("uncommitted\n")
        status, output, node, invocations = self._run_gate()
        self.assertEqual(status, 0, output)
        self.assertEqual(len(invocations), 1)
        self.assertEqual(invocations[0]["head"], subject)
        self.assertIn("proving HEAD only", output)
        self.assertEqual(node["state"], "passed")
        self.assertEqual(node["pins"]["source_match"], "dirty")
        self.assertEqual(node["pins"]["tested_subject"], "committed-head-export")

    def test_smoke_failure_fails_the_actual_node(self):
        status, output, node, invocations = self._run_gate(mode="fail")
        self.assertEqual(status, 1, output)
        self.assertEqual(len(invocations), 1)
        self.assertEqual(node["state"], "failed")
        self.assertEqual(node["pins"]["execution"], "completed")
        self.assertEqual(node["pins"]["smoke_exit_status"], 1)
        self.assertNotIn("source_match", node["pins"])
        self.assertFalse((self.build_root / LEGACY_SENTINEL).exists())
        # The failed workspace is retained for inspection.
        self.assertTrue((self.build_root / "installed-e2e").is_dir())

    def test_source_change_during_run_fails_in_every_mode(self):
        for mode in ("commit", "edit"):
            for extra in ((), ("--require-clean-source",)):
                with self.subTest(mode=mode, extra=extra):
                    self._git("reset", "-q", "--hard")
                    self._git("clean", "-qfd")
                    subject = self._git("rev-parse", "HEAD")
                    status, output, node, invocations = self._run_gate(
                        *extra, mode=mode
                    )
                    self.assertEqual(status, 1, output)
                    self.assertEqual(len(invocations), 1)
                    self.assertEqual(invocations[0]["head"], subject)
                    self.assertEqual(node["state"], "failed")
                    self.assertEqual(node["pins"]["subject_commit"], subject)
                    self.assertEqual(node["pins"]["source_match"], "changed-during-run")

    @unittest.skipUnless(os.name == "posix", "uses an executable Git wrapper")
    def test_head_advancing_inside_the_final_status_probe_is_not_clean(self):
        wrapper_directory = Path(self._temporary.name) / "git-wrapper"
        wrapper_directory.mkdir()
        wrapper = wrapper_directory / "git"
        wrapper.write_text(f"#!{sys.executable}\n" + _GIT_WRAPPER, encoding="utf-8")
        wrapper.chmod(0o755)
        subject = self._git("rev-parse", "HEAD")
        status, output, node, invocations = self._run_gate(
            environment={
                "PATH": str(wrapper_directory) + os.pathsep + os.environ["PATH"],
                "GATE_FIXTURE_REAL_GIT": shutil.which("git"),
                "GATE_FIXTURE_STATUS_COUNTER": str(
                    Path(self._temporary.name) / "status-count"
                ),
            }
        )
        self.assertNotEqual(self._git("rev-parse", "HEAD"), subject)
        self.assertEqual(status, 1, output)
        self.assertEqual(len(invocations), 1)
        self.assertEqual(node["state"], "failed")
        self.assertEqual(node["pins"]["source_match"], "changed-during-run")
        self.assertEqual(node["pins"]["subject_commit"], subject)

    def test_git_failure_refuses_and_never_reports_clean(self):
        not_a_repository = Path(self._temporary.name) / "plain"
        not_a_repository.mkdir()
        status, output, node, invocations = self._run_gate(repository=not_a_repository)
        self.assertEqual(status, 2, output)
        self.assertEqual(invocations, [])
        self.assertEqual(node["state"], "failed")
        self.assertEqual(node["pins"]["execution"], "not-started")
        self.assertNotIn("source_match", node["pins"])

    def test_removed_status_query_is_refused_without_an_evidence_node(self):
        status, output, node, invocations = self._run_gate("--status")
        self.assertEqual(status, 2, output)
        self.assertIn("unrecognized arguments: --status", output)
        self.assertIsNone(node)
        self.assertEqual(invocations, [])


_SHIM = """\
import json, os, sys

arguments = sys.argv[1:]
if arguments and arguments[0].endswith("installed_e2e_gate.py"):
    with open(os.environ["GATE_SHIM_LOG"], "a", encoding="utf-8") as stream:
        stream.write(json.dumps(arguments) + "\\n")
    raise SystemExit(0)
os.execv(sys.executable, [sys.executable, *arguments])
"""


@unittest.skipUnless(shutil.which("make"), "requires the native Make entry point")
class InstalledE2EMakeTests(unittest.TestCase):
    def setUp(self):
        self._temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self._temporary.cleanup)
        self.directory = Path(self._temporary.name)
        self.log = self.directory / "gate-invocations.jsonl"
        shim = self.directory / "shim.py"
        shim.write_text(_SHIM, encoding="utf-8")
        self.python = f'RUN_PYTHON_COMMAND="{sys.executable}" "{shim}"'
        objects = self.directory / "objects"
        objects.mkdir()
        # A planted 'current' legacy sentinel must not matter to any path.
        (objects / LEGACY_SENTINEL).write_text(
            json.dumps(
                {
                    "schema": "literate-ai/installed-e2e-sentinel@2",
                    "cli_surface_identity": _legacy_identity(ROOT),
                }
            )
        )
        self.objects = objects

    def _make(self, *arguments: str) -> subprocess.CompletedProcess[str]:
        environment = {**os.environ, "GATE_SHIM_LOG": str(self.log)}
        environment.pop("INSTALLED_E2E_REQUIRE_CLEAN", None)
        for name in (
            "MAKEFLAGS",
            "MFLAGS",
            "GNUMAKEFLAGS",
            "LITAI_EVIDENCE_RUN",
            "LITAI_EVIDENCE_PARENT",
        ):
            environment.pop(name, None)
        return subprocess.run(
            [
                shutil.which("make"),
                *arguments,
                f'PYTHON="{sys.executable}"',
                f"OBJ_DIR={self.objects}",
                "RUNTIME_PREREQUISITE=",
                self.python,
            ],
            cwd=ROOT,
            env=environment,
            capture_output=True,
            text=True,
            timeout=300,
        )

    def _gate_invocations(self) -> list[list[str]]:
        if not self.log.is_file():
            return []
        return [json.loads(line) for line in self.log.read_text().splitlines()]

    def _override(self) -> Path:
        override = self.directory / "preflight.mk"
        override.write_text(
            "".join(
                f"{gate}:\n\t@true\n"
                for gate in (
                    "schema-check",
                    "driver-review",
                    "runner-review",
                    "documentation-review",
                )
            ),
            encoding="utf-8",
        )
        return override

    def test_release_check_executes_installed_e2e_requiring_clean_source(self):
        result = self._make(
            "-f",
            str(ROOT / "Makefile"),
            "-f",
            str(self._override()),
            "release-check",
            f"RELEASE_CHECKPOINT={self.directory / 'release-checkpoint.json'}",
            "RELEASE_GATES=installed-e2e",
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        invocations = self._gate_invocations()
        self.assertEqual(len(invocations), 1, result.stdout)
        self.assertIn("--require-clean-source", invocations[0])
        self.assertNotIn("--status", invocations[0])

    def test_direct_installed_e2e_executes_without_the_release_requirement(self):
        result = self._make("installed-e2e")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        invocations = self._gate_invocations()
        self.assertEqual(len(invocations), 1, result.stdout)
        self.assertNotIn("--require-clean-source", invocations[0])
        self.assertNotIn("--status", invocations[0])

    def test_status_target_is_gone(self):
        result = self._make("installed-e2e-status")
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(self._gate_invocations(), [])

    def test_command_line_cannot_disable_the_release_requirement(self):
        for goal in ("release-check", "installed-e2e"):
            with self.subTest(goal=goal):
                result = self._make(
                    "-f",
                    str(ROOT / "Makefile"),
                    "-f",
                    str(self._override()),
                    goal,
                    "RELEASE_GATES=installed-e2e",
                    "INSTALLED_E2E_REQUIRE_CLEAN=0",
                )
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("set only by release-check", result.stderr)
                self.assertEqual(self._gate_invocations(), [])


if __name__ == "__main__":
    unittest.main()

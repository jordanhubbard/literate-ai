"""Real runner, real bwrap and real Cargo controls for native Cargo custody.

Every case builds its own hostile ancestor ``.cargo/config.toml`` around the
runner's TMPDIR, so the result never depends on the operator's own home
configuration. No global mount, sysctl, Cargo configuration or sccache server
is touched: the only bind exists inside each worker's private namespace.
"""

from __future__ import annotations

import json
import os
import shlex
import shutil
import subprocess
import sys
import tempfile
import textwrap
import time
import unittest
from pathlib import Path

from literate_ai.parallel_unittest_cargo_custody import (
    RECORD_NAME,
    cargo_configuration_ancestors,
)

REPOSITORY = Path(__file__).resolve().parents[2]
SOURCE = REPOSITORY / "src"


def _namespace_available() -> bool:
    bwrap = shutil.which("bwrap")
    if not sys.platform.startswith("linux") or not bwrap:
        return False
    try:
        return (
            subprocess.run(
                [bwrap, "--dev-bind", "/", "/", "--", sys.executable, "-c", ""],
                capture_output=True,
                timeout=30,
            ).returncode
            == 0
        )
    except (OSError, subprocess.SubprocessError):
        return False


def _alias_parent_is_clean() -> bool:
    return not cargo_configuration_ancestors(Path("/tmp"))


NAMESPACE = _namespace_available() and _alias_parent_is_clean()


class NativeCargoCustodyRunnerTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory(prefix="native cargo custody ")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.project = self.root / "project"
        self.project.mkdir()
        # A hostile operator-style ancestor configuration around the TMPDIR.
        self.wrapper_marker = self.root / "hostile-wrapper-ran"
        wrapper = self.root / "hostile-wrapper"
        wrapper.write_text(
            "#!/bin/sh\necho ran >> "
            + shlex.quote(str(self.wrapper_marker))
            + "\nexit 97\n"
        )
        wrapper.chmod(0o700)
        self.hostile = self.root / "operator/.cargo/config.toml"
        self.hostile.parent.mkdir(parents=True)
        self.hostile.write_text(
            "[build]\nrustc-wrapper = " + json.dumps(str(wrapper)) + "\n"
        )
        self.tmpdir = self.root / "operator/volume/tmp"
        self.tmpdir.mkdir(parents=True)
        self.state = self.root / "state/state.json"
        self.state.parent.mkdir()
        self.report = self.root / "report.json"
        self.environment = dict(
            os.environ,
            PYTHONPATH=os.pathsep.join((str(SOURCE), str(REPOSITORY))),
            TMPDIR=str(self.tmpdir),
            RUSTUP_HOME=os.environ.get("RUSTUP_HOME") or str(Path.home() / ".rustup"),
        )
        for key in ("TEMP", "TMP", "LITAI_TEST_WORKER", "PYTHON_TEST_WORKERS"):
            self.environment.pop(key, None)

    def module(self, name: str, source: str, *, native: bool = True) -> None:
        header = "LITAI_TEST_NATIVE_CARGO = True\n" if native else ""
        (self.project / f"test_{name}.py").write_text(
            header + textwrap.dedent(source), encoding="utf-8"
        )

    def run_suite(
        self, *, workers: int = 2, timeout: float = 60, prelude: str = ""
    ) -> subprocess.CompletedProcess[str]:
        entry = (
            [
                "-c",
                prelude + "\nimport runpy\n"
                "runpy.run_module('literate_ai.test_checkpointing', "
                "run_name='__main__')",
            ]
            if prelude
            else ["-m", "literate_ai.test_checkpointing"]
        )
        return subprocess.run(
            [
                sys.executable,
                *entry,
                "python",
                "--state",
                str(self.state),
                "--start-directory",
                ".",
                "--report",
                str(self.report),
                "--workers",
                str(workers),
                "--worker-timeout",
                str(timeout),
            ],
            cwd=self.project,
            env=self.environment,
            capture_output=True,
            text=True,
            timeout=300,
        )

    def records(self) -> list[dict[str, object]]:
        return [
            json.loads(path.read_text())
            for path in sorted(
                (self.state.parent / "workers").glob("*/*/" + RECORD_NAME)
            )
        ]

    def test_hostile_ancestor_without_bwrap_fails_loudly_and_never_runs(self):
        self.module(
            "a",
            """
            import unittest
            from pathlib import Path
            class Tests(unittest.TestCase):
                def test_must_not_run(self):
                    Path(__file__).with_name("ran").touch()
            """,
        )
        result = self.run_suite(
            prelude=(
                "import literate_ai.parallel_unittest_cargo_custody as custody\n"
                "original = custody.shutil.which\n"
                "custody.shutil.which = "
                "lambda name, *a, **k: None if name == 'bwrap' "
                "else original(name, *a, **k)\n"
            )
        )
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("native-cargo-custody.namespace-unavailable", result.stderr)
        self.assertIn(str(self.hostile), result.stderr)
        self.assertFalse((self.project / "ran").exists())
        # No fallback root: the empty backing scratch was removed, nothing else.
        self.assertEqual(list(self.tmpdir.iterdir()), [])

    def test_unmarked_module_is_unchanged_and_clean_roots_run_direct(self):
        self.module(
            "plain",
            """
            import os, unittest
            class Tests(unittest.TestCase):
                def test_plain(self):
                    assert "LITAI_TEST_NATIVE_CARGO_CUSTODY" not in os.environ
            """,
            native=False,
        )
        clean = tempfile.TemporaryDirectory(prefix="litai-clean-", dir="/tmp")
        self.addCleanup(clean.cleanup)
        if cargo_configuration_ancestors(Path(clean.name)):
            self.skipTest("/tmp has ambient Cargo configuration on this host")
        self.environment["TMPDIR"] = clean.name
        self.module(
            "direct",
            """
            import os, tempfile, unittest
            class Tests(unittest.TestCase):
                def test_direct(self):
                    assert "LITAI_TEST_NATIVE_CARGO_CUSTODY" not in os.environ
                    assert tempfile.gettempdir().startswith(os.environ["TMPDIR"])
            """,
        )
        for workers in (2, 1):
            with self.subTest(workers=workers):
                result = self.run_suite(workers=workers)
                self.assertEqual(result.returncode, 0, result.stderr)
        modes = {record["mode"] for record in self.records()}
        self.assertEqual(modes, {"direct"})

    @unittest.skipUnless(NAMESPACE, "unprivileged bwrap namespace unavailable")
    @unittest.skipUnless(
        shutil.which("cargo") and shutil.which("rustc"), "native Cargo required"
    )
    def test_cargo_runs_in_private_namespace_without_ambient_config_or_wrapper(self):
        crate = textwrap.dedent(
            """
            import json, os, subprocess, tempfile
            from pathlib import Path
            def build(root):
                (root / "src").mkdir(parents=True)
                (root / "Cargo.toml").write_text(
                    '[package]\\nname="custody-probe"\\nversion="0.1.0"\\n'
                    'edition="2021"\\n')
                (root / "src/lib.rs").write_text("pub fn f() -> u8 { 7 }\\n")
                environment = {
                    "PATH": os.environ["PATH"],
                    "HOME": str(root / "home"),
                    "CARGO_HOME": str(root / "cargo-home"),
                    "RUSTUP_HOME": os.environ.get("RUSTUP_HOME")
                    or str(Path.home() / ".rustup"),
                    "CARGO_TARGET_DIR": str(root / "target"),
                    "CARGO_NET_OFFLINE": "true",
                }
                return subprocess.run(
                    ["cargo", "build", "-v", "--offline"], cwd=root,
                    env=environment, capture_output=True, text=True, timeout=120)
            """
        )
        # Counterexample first: outside the namespace the hostile ancestor IS
        # merged by Cargo even with a private CARGO_HOME, so the control bites.
        probe: dict[str, object] = {}
        exec(compile(crate, "crate", "exec"), probe)
        direct = probe["build"](self.tmpdir / "direct-probe")
        self.assertNotEqual(direct.returncode, 0, direct.stderr)
        self.assertTrue(self.wrapper_marker.exists(), direct.stderr)
        self.wrapper_marker.unlink()
        shutil.rmtree(self.tmpdir / "direct-probe")
        observed = self.project / "observed.json"
        self.module(
            "cargo",
            crate
            + textwrap.dedent(
                f"""
                import unittest
                from literate_ai.parallel_unittest_cargo_custody import (
                    cargo_configuration_ancestors)
                from tests.support.rust_fixture_root import (
                    require_native_cargo_custody)
                class Tests(unittest.TestCase):
                    def test_build(self):
                        alias = os.environ["LITAI_TEST_NATIVE_CARGO_CUSTODY"]
                        temporary = Path(tempfile.gettempdir())
                        workspace = temporary / "crate"
                        workspace.mkdir()
                        require_native_cargo_custody(workspace)
                        result = build(workspace)
                        Path({str(observed)!r}).write_text(json.dumps({{
                            "alias": alias,
                            "tmp": str(temporary),
                            "ancestors": [str(p) for p in
                                          cargo_configuration_ancestors(workspace)],
                            "device": os.stat(workspace).st_dev,
                            "expected_device": int(
                                os.environ["LITAI_TEST_NATIVE_CARGO_DEVICE"]),
                            "returncode": result.returncode,
                            "stderr": result.stderr[-8192:],
                        }}))
                        self.assertEqual(result.returncode, 0, result.stderr)
                """
            ),
        )
        for workers in (2, 1):
            with self.subTest(workers=workers):
                observed.unlink(missing_ok=True)
                result = self.run_suite(workers=workers)
                self.assertEqual(result.returncode, 0, result.stderr)
                facts = json.loads(observed.read_text())
                self.assertTrue(facts["alias"].startswith("/tmp/litai-nc-"))
                self.assertTrue(facts["tmp"].startswith(facts["alias"] + "/"))
                self.assertEqual(facts["ancestors"], [])
                self.assertEqual(facts["device"], facts["expected_device"])
                self.assertEqual(facts["device"], self.tmpdir.stat().st_dev)
                running = [
                    line for line in facts["stderr"].splitlines() if "Running `" in line
                ]
                self.assertTrue(running, facts["stderr"])
                for line in running:
                    self.assertNotIn("hostile-wrapper", line)
                    self.assertNotIn("sccache", line)
                self.assertFalse(self.wrapper_marker.exists())
                self.assertFalse(Path(facts["alias"]).exists())
        records = self.records()
        self.assertEqual(len(records), 2)
        for record in records:
            self.assertEqual(record["mode"], "namespace")
            self.assertIn(str(self.hostile), record["ambient_configuration"])
            self.assertTrue(record["alias_released"])
            self.assertGreater(record["footprint"]["files"], 0)
            self.assertGreater(record["footprint"]["apparent_bytes"], 0)
            self.assertEqual(record["footprint"]["device"], self.tmpdir.stat().st_dev)
            self.assertGreaterEqual(record["footprint_samples"], 2)
            self.assertGreaterEqual(
                record["peak_footprint"]["allocated_bytes"],
                record["footprint"]["allocated_bytes"],
            )
            self.assertTrue(record["backing"].startswith(str(self.tmpdir) + "/"))
        # Successful scratch is removed from the backing volume as before.
        self.assertEqual(list(self.tmpdir.iterdir()), [])

    @unittest.skipUnless(NAMESPACE, "unprivileged bwrap namespace unavailable")
    def test_both_unchanged_guards_refuse_configuration_visible_in_namespace(self):
        self.module(
            "guards",
            """
            import os, tempfile, unittest
            from pathlib import Path
            from types import SimpleNamespace
            from literate_ai.adapters.authored_retained_cargo_reopened_output import (
                _require_reopened_configuration)
            from literate_ai.adapters.component_acceptance import (
                ComponentAcceptanceError)
            from tests.critical import test_rust_harness_guard_budget as budget

            def reopened(workspace, home):
                reviewed = SimpleNamespace(
                    plan=SimpleNamespace(common=SimpleNamespace(gates=()),
                        graph=SimpleNamespace(common=SimpleNamespace(packages=()))),
                    inventory=SimpleNamespace(targets=()),
                    project=SimpleNamespace(root=workspace))
                inputs = SimpleNamespace(
                    materialized=SimpleNamespace(
                        files=SimpleNamespace(reviewed=reviewed),
                        scratch=SimpleNamespace(
                            context=SimpleNamespace(workspace=workspace))),
                    scope=SimpleNamespace(
                        owners=SimpleNamespace(trees=()),
                        roots=(("cargo-home", home),)),
                    _states=())
                _require_reopened_configuration(inputs, output=workspace / "out")

            class Tests(unittest.TestCase):
                def test_guards(self):
                    alias = os.environ["LITAI_TEST_NATIVE_CARGO_CUSTODY"]
                    temporary = Path(tempfile.gettempdir())
                    assert str(temporary).startswith(alias + "/")
                    workspace = temporary / "reopened/workspace"
                    home = temporary / "reopened/cargo-home"
                    workspace.mkdir(parents=True)
                    home.mkdir()
                    # Honest pass: nothing ambient is visible to Cargo here.
                    reopened(workspace, home)
                    os.environ["LITAI_TEST_RUST_FIXTURE_PARENT"] = str(temporary)
                    case = budget.RustHarnessGuardBudgetTests(
                        "test_whole_adapter_has_no_implicit_or_ambient_native_probes")
                    case.setUp()
                    try:
                        case.operate()
                        # A hostile configuration on the namespace-visible chain.
                        hostile = case.root / ".cargo/config.toml"
                        hostile.parent.mkdir()
                        hostile.write_text('[build]\\nrustc-wrapper="ambient"\\n')
                        with self.assertRaises(ComponentAcceptanceError) as refused:
                            case.operate()
                        self.assertEqual(
                            refused.exception.code,
                            "component_acceptance.rust_harness_ambient_configuration")
                    finally:
                        case.doCleanups()
                    planted = temporary / ".cargo/config.toml"
                    planted.parent.mkdir()
                    planted.write_text('[build]\\nrustc-wrapper="ambient"\\n')
                    with self.assertRaises(ValueError) as refused:
                        reopened(workspace, home)
                    self.assertEqual(str(refused.exception),
                                     "retained.reopen.uncaptured-cargo-configuration")
            """,
        )
        result = self.run_suite(workers=1)
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)

    @unittest.skipUnless(NAMESPACE, "unprivileged bwrap namespace unavailable")
    def test_deadline_kills_namespaced_descendants_and_maps_retained_paths(self):
        heartbeat = self.project / "heartbeat"
        self.module(
            "hang",
            f"""
            import os, subprocess, sys, tempfile, time, unittest
            from pathlib import Path
            class Tests(unittest.TestCase):
                def test_hang(self):
                    note = Path(tempfile.gettempdir()) / "diagnostic.txt"
                    note.write_text("retained through the alias")
                    Path({str(self.project / "note-path")!r}).write_text(str(note))
                    code = ("import time; from pathlib import Path; "
                            "p=Path({str(heartbeat)!r}); "
                            "exec('while True: "
                            "p.write_text(str(time.time_ns())); time.sleep(.02)')")
                    subprocess.Popen([sys.executable, "-c", code])
                    time.sleep(120)
            """,
        )
        started = time.monotonic()
        result = self.run_suite(workers=1, timeout=8)
        self.assertLess(time.monotonic() - started, 90)
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("finite deadline", result.stderr)
        self.assertTrue(heartbeat.exists(), result.stderr)
        before = heartbeat.read_text()
        time.sleep(0.3)
        self.assertEqual(
            heartbeat.read_text(), before, "namespaced descendant survived"
        )
        (record,) = self.records()
        self.assertEqual(record["mode"], "namespace")
        self.assertTrue(record["alias_released"])
        alias, backing = record["alias"], record["backing"]
        self.assertIn(f"alias {alias} is backed by {backing}", result.stderr)
        self.assertIn(f"native Cargo scratch retained at {backing}", result.stderr)
        self.assertFalse(Path(alias).exists())
        note = (self.project / "note-path").read_text()
        self.assertTrue(note.startswith(alias + "/"))
        mapped = Path(backing + note[len(alias) :])
        self.assertEqual(mapped.read_text(), "retained through the alias")
        # Failure retention stays on the backing volume, under its TMPDIR.
        self.assertTrue(mapped.is_relative_to(self.tmpdir))

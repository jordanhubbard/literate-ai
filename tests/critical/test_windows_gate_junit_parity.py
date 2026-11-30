"""W3: the Windows gate's pytest outcome survives a JUnit Errno 22.

Pytest steps run through ``scripts/profile_pytest.py --failure-log`` exactly as
CI does. The OUTCOME comes from pytest's exit status plus the flushed failure
log; JUnit completeness is a separate fact. A real fixture pytest run is used,
with a plugin that makes the JUnit session-finish write raise
``OSError(22, "Invalid argument")`` as on Windows.
"""

from __future__ import annotations

import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
ERRNO22_PLUGIN = """
import _pytest.junitxml as junitxml


def _invalid_argument(self, session):
    raise OSError(22, "Invalid argument")


junitxml.LogXML.pytest_sessionfinish = _invalid_argument
"""


def _script(source: str | None = None, name: str = "w3_windows_release_gate"):
    path = ROOT / "scripts" / "windows_release_gate.py"
    if source is not None:
        directory = Path(tempfile.mkdtemp())
        path = directory / "windows_release_gate.py"
        path.write_text(source)
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class JunitParityTests(unittest.TestCase):
    def setUp(self):
        self.gate = _script()
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.base = Path(directory.name)
        (self.base / "errno22_plugin.py").write_text(ERRNO22_PLUGIN)
        self.environment = {
            **os.environ,
            "PYTHONPATH": os.pathsep.join(
                [str(self.base), str(ROOT / "src"), str(ROOT)]
            ),
        }
        self.gate._PYTEST_FACTS.clear()

    def fixture_step(self, body: str, *, errno22: bool):
        test = self.base / "test_fixture_case.py"
        test.write_text(
            "import unittest\n\n\nclass Fixture(unittest.TestCase):\n"
            f"    def test_case(self):\n        {body}\n"
        )
        reports = self.base / "reports"
        arguments = [
            "-q",
            "-p",
            "no:cacheprovider",
            "-o",
            "addopts=",
            f"--basetemp={self.base / 'basetemp'}",
            f"--junitxml={reports / 'fixture.xml'}",
            *(["-p", "errno22_plugin"] if errno22 else []),
            str(test),
        ]
        return self.gate._profiled(Path(sys.executable), "fixture", reports, arguments)

    def run_step(self, argv):
        self.gate._run(argv, self.environment, step="tests")

    def test_an_assertion_failure_with_errno_22_stays_failed(self):
        argv = self.fixture_step("self.assertEqual(1, 2)", errno22=True)
        expected = subprocess.run(
            argv, cwd=ROOT, env=self.environment, check=False
        ).returncode
        self.assertNotEqual(expected, 0)
        (self.base / "reports" / "failures-fixture.ndjson").unlink()
        self.gate._PYTEST_FACTS.clear()
        with self.assertRaises(self.gate.GateFailure) as caught:
            self.run_step(argv)
        self.assertNotIsInstance(caught.exception, self.gate.GateUnknown)
        message = str(caught.exception)
        self.assertIn(f"failed with exit status {expected} ", message)
        self.assertIn("test_fixture_case.py::Fixture::test_case", message)
        self.assertIn("junit_state=missing", message)
        (fact,) = self.gate._PYTEST_FACTS
        self.assertEqual(fact["junit_state"], "missing")
        records = [
            json.loads(line)
            for line in Path(str(fact["failure_log"])).read_text().splitlines()
        ]
        self.assertTrue(any("test_case" in str(r.get("nodeid")) for r in records))

    def test_a_pass_with_errno_22_keeps_its_exit_and_is_never_a_pass(self):
        # pytest exits nonzero when the JUnit write raises after passing tests:
        # the step stays FAILED with that exit status; the test outcome itself
        # is recorded as unknown (the log proves no failed test), JUnit missing.
        argv = self.fixture_step("pass", errno22=True)
        with self.assertRaises(self.gate.GateFailure) as caught:
            self.run_step(argv)
        self.assertNotIsInstance(caught.exception, self.gate.GateUnknown)
        self.assertRegex(str(caught.exception), r"exit status [1-9]")
        (fact,) = self.gate._PYTEST_FACTS
        self.assertEqual(
            (fact["junit_state"], fact["test_outcome"]), ("missing", "unknown")
        )

    def test_rc_1_with_a_start_only_or_disabled_log_is_failed(self):
        # Codex counter: the log owner may write its start record and then
        # disable itself; that proves nothing, so rc 1 stays FAILED with 1.
        start = '{"schema": "literate-ai/pytest-failure-record@1", "kind": "start"}\n'
        exhausted = start + '{"kind": "bound_exhausted", "omitted_failures": 4}\n'
        for log in (start, "", None, exhausted):
            with self.subTest(log=log):
                self.gate._PYTEST_FACTS.clear()
                with self.assertRaises(self.gate.GateFailure) as caught:
                    self.outcome(1, junit=None, log=log)
                self.assertNotIsInstance(caught.exception, self.gate.GateUnknown)
                self.assertIn("exit status 1 ", str(caught.exception))
                (fact,) = self.gate._PYTEST_FACTS
                self.assertEqual(
                    fact["test_outcome"], "failed" if log == exhausted else "unknown"
                )

    def outcome(self, returncode, *, junit=None, log=None):
        reports = self.base / "synthetic"
        reports.mkdir(exist_ok=True)
        report, failures = reports / "s.xml", reports / "failures-s.ndjson"
        for path, content in ((report, junit), (failures, log)):
            path.unlink(missing_ok=True)
            if content is not None:
                path.write_bytes(
                    content if isinstance(content, bytes) else content.encode()
                )
        argv = [
            "python",
            "scripts/profile_pytest.py",
            f"--failure-log={failures}",
            "p.ndjson",
            "r.json",
            "--",
            f"--junitxml={report}",
        ]
        self.gate._pytest_outcome(argv, returncode, "tests", 1.0)

    def test_a_known_exit_survives_any_diagnostic_state(self):
        start = '{"schema": "literate-ai/pytest-failure-record@1", "kind": "start"}\n'
        named = start + '{"kind": "failure", "nodeid": "t.py::T::x", "when": "call"}\n'
        complete = (
            "<testsuites><testsuite tests='1' failures='1' errors='0'/></testsuites>"
        )
        for junit in (
            None,
            "<testsuites><testsuite",
            "<testsuites><garbage/></testsuites>",
            complete,
        ):
            for log in (
                None,
                "",
                "[]\n",
                "null\n",
                "3\n",
                b"\xff\xfe\n",
                "{bad\n",
                named,
            ):
                with self.subTest(junit=junit, log=log):
                    with self.assertRaises(self.gate.GateFailure) as caught:
                        self.outcome(3, junit=junit, log=log)
                    self.assertNotIsInstance(caught.exception, self.gate.GateUnknown)
                    self.assertIn("exit status 3", str(caught.exception))

    def test_exit_zero_without_a_whole_junit_report_is_unknown(self):
        for junit in (
            None,
            "<testsuites><testsuite",
            "<testsuites><garbage/></testsuites>",
            "<testsuites/>",
            "<testsuite name='x'/>",
            "<testsuites><testsuite tests='x' failures='0' errors='0'/></testsuites>",
            "<report/>",
        ):
            with self.subTest(junit=junit):
                with self.assertRaises(self.gate.GateUnknown):
                    self.outcome(0, junit=junit, log="")
        self.outcome(
            0,
            junit=(
                "<testsuites><testsuite tests='2' failures='0' errors='0'/>"
                "</testsuites>"
            ),
        )

    def test_a_good_run_passes_with_a_complete_junit(self):
        argv = self.fixture_step("pass", errno22=False)
        self.run_step(argv)
        (fact,) = self.gate._PYTEST_FACTS
        self.assertEqual(fact["junit_state"], "complete")

    def test_junit_states(self):
        report = self.base / "report.xml"
        self.assertEqual(self.gate.junit_state(report), "missing")
        report.write_text("<testsuites><testsuite name='x'")
        self.assertEqual(self.gate.junit_state(report), "partial")
        report.write_text("<testsuites/>")
        self.assertEqual(self.gate.junit_state(report), "partial")
        report.write_text("<testsuites><garbage/></testsuites>")
        self.assertEqual(self.gate.junit_state(report), "partial")
        report.write_text("<testsuites><testsuite name='x'/></testsuites>")
        self.assertEqual(self.gate.junit_state(report), "partial")
        report.write_text(
            "<testsuites><testsuite name='x' tests='1' failures='0' errors='0'/>"
            "</testsuites>"
        )
        self.assertEqual(self.gate.junit_state(report), "complete")

    def test_step_argv_is_unchanged_apart_from_the_wrapper_prefix(self):
        before = subprocess.run(
            [
                "git",
                "-C",
                str(ROOT),
                "show",
                "d6d118965:scripts/windows_release_gate.py",
            ],
            capture_output=True,
            text=True,
            check=True,
        ).stdout
        old = _script(before, "w3_windows_release_gate_before")
        reports = self.base / "r"
        for workers in ("1", "4"):
            new_commands = self.gate._test_commands(
                Path("python"), workers, temporary=reports
            )
            old_commands = old._test_commands(
                Path("python"), workers, temporary=reports
            )
            for new, previous in zip(new_commands, old_commands, strict=True):
                self.assertEqual(previous[:3], ["python", "-m", "pytest"])
                self.assertEqual(new[:2], ["python", "scripts/profile_pytest.py"])
                self.assertTrue(new[2].startswith("--failure-log="))
                self.assertEqual(new[5], "--")
                self.assertEqual(new[6:], previous[3:])


class JunitStateEvidenceTests(unittest.TestCase):
    """The E4 node records junit_state and ends unavailable for UNKNOWN."""

    def test_unknown_step_marks_the_node_unavailable_with_its_junit_state(self):
        gate = _script(name="w3_windows_release_gate_evidence")
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        base = Path(directory.name)
        environment = base / "venv"
        python = environment / (
            "Scripts/python.exe" if os.name == "nt" else "bin/python"
        )
        python.parent.mkdir(parents=True)
        python.write_text("")
        reports = base / "reports"
        reports.mkdir()
        log = reports / "failures-windows-tests.ndjson"
        log.write_text("")

        def parallel(commands, _environment, _temporary):
            argv = [
                "python",
                "scripts/profile_pytest.py",
                f"--failure-log={log}",
                "p.ndjson",
                "r.json",
                "--",
                f"--junitxml={reports / 'windows-tests.xml'}",
            ]
            gate._pytest_outcome(argv, 0, "tests", 1.0)

        with (
            mock.patch.dict(
                os.environ,
                {"OBJ_DIR": str(base / "obj"), "LITAI_RECEIPT_EVIDENCE": "enabled"},
            ),
            mock.patch.object(gate, "_run", lambda *a, **k: None),
            mock.patch.object(gate, "_run_parallel_checks", parallel),
            mock.patch.object(gate, "_template_commands", lambda: []),
            mock.patch.object(gate.shutil, "which", lambda *a, **k: "npm"),
        ):
            status = gate.main(["--environment", str(environment)])
        self.assertEqual(status, 1)
        nodes = []
        for path in (base / "obj").rglob("*"):
            if not path.is_file():
                continue
            for line in path.read_text(errors="replace").splitlines():
                try:
                    value = json.loads(line)
                except ValueError:
                    continue
                if isinstance(value, dict) and str(value.get("path", "")).endswith(
                    "/wheel-and-tests"
                ):
                    nodes.append(value)
        self.assertTrue(nodes, "no wheel-and-tests node was recorded")
        final = (
            nodes[-1]
            if len(nodes) == 1
            else max(nodes, key=lambda item: item.get("ended_at") or "")
        )
        self.assertEqual(final["state"], "unavailable")
        self.assertEqual(final["pins"]["junit_state:windows-tests"], "missing")
        roles = {output["role"] for output in final.get("outputs", [])}
        self.assertIn("pytest-failure-log", roles)


if __name__ == "__main__":
    unittest.main()

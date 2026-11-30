"""CI keeps each original failing pytest report before session finish can fail.

Windows CI shard 2 of a73ca5d9b lost every assertion message: pytest's JUnit
writer raised ``OSError: [Errno 22]`` inside ``pytest_sessionfinish``, which
also skipped the terminal summary.  ``scripts/profile_pytest.py
--failure-log=PATH`` must have flushed each failed report to disk already.
"""

from __future__ import annotations

import errno
import importlib.util
import io
import json
import os
import subprocess
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts" / "profile_pytest.py"

CASES = textwrap.dedent(
    """
    import pytest


    @pytest.fixture
    def broken_setup():
        raise RuntimeError("windiag-setup-marker")


    @pytest.fixture
    def broken_teardown():
        yield
        raise RuntimeError("windiag-teardown-marker")


    def test_assertion_fails():
        assert "windiag-left" == "windiag-assertion-marker"


    def test_setup_errors(broken_setup):
        pass


    def test_teardown_errors(broken_teardown):
        pass


    def test_passes():
        assert True
    """
)

# Mirrors junitxml's late write: the controller's session finish raises after
# every case has reported, so pytest prints no summary of the failures.
CRASHING_FINISH = textwrap.dedent(
    """
    import errno


    def pytest_sessionfinish(session):
        if hasattr(session.config, "workerinput"):
            return
        raise OSError(errno.EINVAL, "Invalid argument (windiag session finish)")
    """
)

MARKERS = {
    ("tests/test_cases.py::test_assertion_fails", "call"): "windiag-assertion-marker",
    ("tests/test_cases.py::test_setup_errors", "setup"): "windiag-setup-marker",
    ("tests/test_cases.py::test_teardown_errors", "teardown"): (
        "windiag-teardown-marker"
    ),
}

# Fails every fsync the failure log performs, as a full or broken disk would.
FAILING_WRITE_RUNNER = textwrap.dedent(
    """
    import errno
    import importlib.util
    import sys

    spec = importlib.util.spec_from_file_location("profile_pytest", sys.argv[1])
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)


    def refuse(_descriptor):
        raise OSError(errno.ENOSPC, "No space left on device (windiag)")


    module.os.fsync = refuse
    raise SystemExit(module.main(sys.argv[2:]))
    """
)


def _load_owner():
    spec = importlib.util.spec_from_file_location("profile_pytest_owner", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _records(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text("utf-8").splitlines()]


class ProfilePytestFailureLogTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory(prefix="windiag-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)

    def _project(self, *, crash: bool) -> Path:
        project = self.root / ("crash" if crash else "plain")
        (project / "tests").mkdir(parents=True)
        (project / "pytest.ini").write_text("[pytest]\n", encoding="utf-8")
        (project / "tests" / "test_cases.py").write_text(CASES, encoding="utf-8")
        if crash:
            (project / "conftest.py").write_text(CRASHING_FINISH, encoding="utf-8")
        return project

    def _run(
        self,
        project: Path,
        *,
        failure_log: Path | None,
        xdist: bool,
        runner: Path | None = None,
    ) -> subprocess.CompletedProcess[str]:
        command = [sys.executable]
        if runner is not None:
            command += [str(runner), str(SCRIPT)]
        else:
            command.append(str(SCRIPT))
        if failure_log is not None:
            command.append(f"--failure-log={failure_log}")
        command += [
            str(self.root / f"profile-{project.name}.ndjson"),
            str(self.root / f"report-{project.name}.json"),
            "--",
            "-o",
            "addopts=",
            "-p",
            "no:randomly",
            "-p",
            "no:cacheprovider",
            f"--basetemp={self.root / ('bt-' + project.name)}",
            f"--junitxml={self.root / ('junit-' + project.name + '.xml')}",
        ]
        if xdist:
            command += ["-n", "2"]
        command.append("tests")
        environment = {
            key: value
            for key, value in os.environ.items()
            if not key.startswith("PYTEST_")
        }
        environment["PYTHONDONTWRITEBYTECODE"] = "1"
        return subprocess.run(
            command,
            cwd=project,
            env=environment,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=300,
            check=False,
        )

    def _assert_recovers_failures(self, *, xdist: bool) -> None:
        project = self._project(crash=True)
        failure_log = self.root / "logs" / "failures.ndjson"
        result = self._run(project, failure_log=failure_log, xdist=xdist)
        output = result.stdout + result.stderr

        # The session-finish crash still surfaces and still fails the run.
        self.assertNotEqual(result.returncode, 0, output)
        self.assertIn("windiag session finish", output)
        self.assertNotIn("windiag-assertion-marker", result.stdout)

        records = _records(failure_log)
        self.assertEqual(records[0]["kind"], "start")
        failures = [record for record in records if record["kind"] == "failure"]
        found = {(record["nodeid"], record["when"]): record for record in failures}
        self.assertEqual(len(found), len(failures), "a report was written twice")
        self.assertEqual(set(found), set(MARKERS))
        for key, marker in MARKERS.items():
            record = found[key]
            self.assertEqual(record["outcome"], "failed")
            self.assertIn(marker, record["longrepr"])
            self.assertEqual(record["longrepr_omitted_characters"], 0)
            if xdist:
                self.assertRegex(record["worker"] or "", r"^gw\d+$")
            else:
                self.assertIsNone(record["worker"])
        self.assertEqual(
            sorted(record["sequence"] for record in failures),
            list(range(1, len(failures) + 1)),
        )

    def test_failures_survive_session_finish_crash_without_xdist(self) -> None:
        self._assert_recovers_failures(xdist=False)

    def test_failures_survive_session_finish_crash_under_xdist(self) -> None:
        self._assert_recovers_failures(xdist=True)

    def test_control_without_failure_log_loses_the_assertion_text(self) -> None:
        project = self._project(crash=True)
        result = self._run(project, failure_log=None, xdist=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("windiag session finish", result.stdout + result.stderr)
        for marker in MARKERS.values():
            self.assertNotIn(marker, result.stdout + result.stderr)

    def test_failure_log_keeps_pytest_exit_code_and_summary(self) -> None:
        project = self._project(crash=False)
        baseline = self._run(project, failure_log=None, xdist=False)
        logged = self._run(project, failure_log=self.root / "plain.ndjson", xdist=False)
        self.assertEqual(baseline.returncode, 1, baseline.stdout)
        self.assertEqual(logged.returncode, baseline.returncode, logged.stdout)
        for marker in MARKERS.values():
            self.assertIn(marker, logged.stdout)

    def test_failed_diagnostic_write_keeps_primary_failure_and_exit_code(
        self,
    ) -> None:
        project = self._project(crash=False)
        runner = self.root / "failing_write_runner.py"
        runner.write_text(FAILING_WRITE_RUNNER, encoding="utf-8")
        for xdist in (False, True):
            with self.subTest(xdist=xdist):
                result = self._run(
                    project,
                    failure_log=self.root / f"refused-{xdist}.ndjson",
                    xdist=xdist,
                    runner=runner,
                )
                self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                self.assertIn("failure log disabled after write error", result.stderr)
                self.assertIn("No space left on device (windiag)", result.stderr)
                self.assertNotIn("INTERNALERROR", result.stdout + result.stderr)
                for marker in MARKERS.values():
                    self.assertIn(marker, result.stdout)

    def test_unopenable_failure_log_keeps_primary_failure_and_exit_code(
        self,
    ) -> None:
        project = self._project(crash=False)
        occupied = self.root / "occupied"
        occupied.mkdir()
        result = self._run(project, failure_log=occupied, xdist=False)
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("failure log unavailable", result.stderr)
        for marker in MARKERS.values():
            self.assertIn(marker, result.stdout)

    def test_size_bound_truncates_text_then_keeps_identities_then_counts(
        self,
    ) -> None:
        owner = _load_owner()
        # Sized so two full ~1.8 KB records fit, then one identity-only
        # record, then the bound is exhausted and later failures are counted.
        limit = 4300
        path = self.root / "bounded.ndjson"
        with path.open("w", encoding="utf-8") as stream:
            log = owner.FailureLog(stream, limit_bytes=limit, text_limit=1500)
            log.pytest_runtest_logreport(
                SimpleNamespace(failed=False, nodeid="t::passes", when="call")
            )
            for index in range(200):
                log.pytest_runtest_logreport(
                    SimpleNamespace(
                        failed=True,
                        nodeid=f"t::case_{index}",
                        when="call",
                        outcome="failed",
                        head_line=f"case_{index}",
                        longreprtext="H" * 200 + "x" * 2000 + "T" * 200,
                    )
                )
            log.finish()
        self.assertIsNone(log.disabled_reason)
        self.assertLessEqual(path.stat().st_size, limit)
        records = _records(path)
        failures = [record for record in records if record["kind"] == "failure"]
        self.assertNotIn("t::passes", {record["nodeid"] for record in failures})
        first = failures[0]
        self.assertEqual(first["longrepr_omitted_characters"], 900)
        self.assertTrue(first["longrepr"].startswith("H" * 200))
        self.assertTrue(first["longrepr"].endswith("T" * 200))
        self.assertIn("900 characters omitted by failure-log bound", first["longrepr"])
        self.assertTrue(any(record["longrepr"] is None for record in failures))
        self.assertEqual(records[-1]["kind"], "bound_exhausted")
        self.assertEqual(
            len(failures) + records[-1]["omitted_failures"], 200, records[-1]
        )
        self.assertEqual(
            [record["nodeid"] for record in failures],
            [f"t::case_{index}" for index in range(len(failures))],
        )

    def test_unavailable_path_with_closed_stderr_still_runs_pytest(self) -> None:
        owner = _load_owner()
        blocker = self.root / "regular-file"
        blocker.write_text("not a directory", encoding="utf-8")
        closed = io.StringIO()
        closed.close()
        import pytest

        with (
            mock.patch.object(pytest, "main", return_value=3) as pytest_main,
            mock.patch.object(owner.sys, "stderr", closed),
        ):
            exit_code = owner.main(
                [
                    f"--failure-log={blocker / 'failures.ndjson'}",
                    str(self.root / "profile.ndjson"),
                    str(self.root / "report.json"),
                    "--",
                    "tests",
                ]
            )
        self.assertEqual(exit_code, 3)
        pytest_main.assert_called_once_with(["tests"])
        report = json.loads((self.root / "report.json").read_text("utf-8"))
        self.assertEqual(report["command_result"], {"exit_code": 3})

    def test_write_error_disables_log_without_raising(self) -> None:
        owner = _load_owner()

        class RefusingStream:
            def write(self, _text: str) -> int:
                raise OSError(errno.EINVAL, "Invalid argument")

            def flush(self) -> None:
                return None

            def fileno(self) -> int:
                return -1

        log = owner.FailureLog(RefusingStream())
        log.pytest_runtest_logreport(
            SimpleNamespace(
                failed=True,
                nodeid="t::case",
                when="call",
                outcome="failed",
                longreprtext="boom",
            )
        )
        log.finish()
        self.assertIn("Invalid argument", log.disabled_reason)


if __name__ == "__main__":
    unittest.main()

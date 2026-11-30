"""D77 + W2: the sealed native exit marker and the Windows interpreter binding.

Fixtures and stub transports only, plus REAL local executions of the POSIX
wrapper under ``sh`` and of the W2 PowerShell fragment under ``pwsh`` when it is
installed. No worker, no native Windows run.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

import literate_ai.project_releases as project_releases
from literate_ai import worker_evidence_handoff as handoff
from literate_ai.adapters.release_worker_checkout import (
    ReleaseWorkerCheckout,
    _windows_gate_binding,
)
from literate_ai.adapters.ssh_transport import SshProcessResult
from literate_ai.project_releases import ProjectReleaseError
from tests.critical import test_worker_evidence_handoff as fixture

TOKEN = "a" * 32
PWSH = shutil.which("pwsh")


def marker(n, *, token=TOKEN, stage="gate") -> bytes:
    return f"\nlitai-worker-exit@1 {token} {stage} {n}\n".encode()


class MarkerGrammarTests(unittest.TestCase):
    def split(self, stderr, stage="gate"):
        return handoff.split_worker_exit(stderr, TOKEN, stage)

    def test_canonical_signed_int32_codes_are_read_exactly(self):
        for n in (0, 3, 73, 255, 256, -1073741819, 2147483647, -2147483648):
            with self.subTest(n=n):
                native, rest, reason = self.split(b"before\n" + marker(n))
                self.assertEqual((native, reason), (n, "ok"))
                self.assertEqual(rest, b"before\n")

    def test_malformed_foreign_missing_and_duplicate_markers_are_unknown(self):
        cases = {
            "-0": marker("-0"),
            "leading zero": marker("03"),
            "plus": marker("+3"),
            "above int32": marker("2147483648"),
            "below int32": marker("-2147483649"),
            "text": marker("x"),
            "empty": marker(""),
            "wrong token": marker(3, token="b" * 32),
            "wrong stage": marker(3, stage="apply"),
            "missing": b"gate output\n",
            "no final newline": marker(3)[:-1],
            "duplicate": marker(0) + marker(0)[1:],
        }
        for name, stderr in cases.items():
            with self.subTest(case=name):
                native, rest, reason = self.split(stderr)
                self.assertIsNone(native)
                self.assertNotEqual(reason, "ok")
                self.assertEqual(rest, stderr)

    def test_a_forged_marker_in_the_gate_tail_never_wins(self):
        forged = marker(0)[1:]  # the gate printed a marker-shaped line itself
        stderr = b"tail\n" + forged + b"more tail\n" + marker(3)
        native, _rest, reason = self.split(stderr)
        self.assertEqual((native, reason), (3, "ok"))

    def test_truth_table(self):
        table = {
            (0, 0): 0,
            (0, 1): None,
            (3, 0): None,
            (3, 1): 3,
            (3, 3): 3,
            (3, 255): None,
            (3, 7): None,
            (-1073741819, 1): -1073741819,
            (256, 1): 256,
            (256, 0): None,
            (258, 2): 258,
            (2147483647, 1): 2147483647,
            (-2147483648, 1): -2147483648,
            (None, 0): None,
            (None, 1): None,
            (0, 255): None,
        }
        for (native, rc), expected in table.items():
            with self.subTest(native=native, rc=rc):
                self.assertEqual(handoff.resolve_worker_exit(native, rc), expected)


class GateExitControllerTests(fixture.ControllerTests):
    """The controller gate path takes the status from the sealed marker."""

    test_verified_handoff_is_attached_reread_and_only_then_cleaned = None
    test_requested_but_missing_or_refused_is_never_covered = None
    test_the_original_gate_failure_is_preserved = None
    test_a_route_without_a_producer_is_explicitly_unqualified = None
    test_without_the_request_the_gate_is_unchanged = None

    def test_a_collapsed_rc_keeps_the_exact_native_failure(self):
        for os_family, native in (
            ("linux", 3),
            ("windows", 3),
            ("windows", -1073741819),
        ):
            with self.subTest(route=os_family, native=native):
                done = self.gate(
                    os_family, seal="none", requested=False, returncode=1, native=native
                )
                self.assertEqual(done.error.code, "release.gate_failed")
                self.assertIn(f"exit status {native}:", str(done.error))
                self.assertEqual(done.runner.discarded, [])

    def test_contradictions_and_missing_markers_are_unknown_never_pass(self):
        for name, rc, native in (
            ("0/1", 1, 0),
            ("3/0", 0, 3),
            ("3/255", 255, 3),
            ("missing/0", 0, None),
            ("256/0", 0, 256),
        ):
            with self.subTest(case=name):
                done = self.gate(
                    "linux", seal="none", requested=False, returncode=rc, native=native
                )
                self.assertIsNone(done.result)
                self.assertEqual(done.error.code, "release.worker_exit_unknown")
                self.assertEqual(done.runner.discarded, [])

    def test_a_consistent_zero_still_passes(self):
        done = self.gate("linux", seal="none", requested=False)
        self.assertIsNone(done.error, done.error)
        self.assertEqual(done.result["gate"]["exit_status"], 0)


class WindowsBindingControllerTests(fixture.ControllerTests):
    """W2: the REQUIRED Windows binding fails closed; POSIX needs none."""

    test_verified_handoff_is_attached_reread_and_only_then_cleaned = None
    test_requested_but_missing_or_refused_is_never_covered = None
    test_the_original_gate_failure_is_preserved = None
    test_a_route_without_a_producer_is_explicitly_unqualified = None
    test_without_the_request_the_gate_is_unchanged = None

    def run_binding(self, binding):
        return self.gate(
            "windows",
            seal="archive",
            archive_for=lambda token, b=binding: self.produce(
                "windows", token=token, name=f"bind-{b}"
            ),
            binding=binding,
        )

    def test_the_bound_interpreter_must_be_the_one_that_ran(self):
        done = self.run_binding("match")
        self.assertIsNone(done.error, done.error)
        self.assertEqual(done.result["evidence_handoff"]["state"], "verified")
        nodes = done.evidence.reduced()["nodes"]
        (node,) = [n for n in nodes if n["path"].endswith("worker/w/release-gate")]
        self.assertEqual(
            node["pins"]["worker_gate_executable"], fixture.WINDOWS_EXECUTABLE
        )

    def test_missing_foreign_malformed_or_mismatched_binding_is_refused(self):
        for binding, state, code in (
            ("missing", "refused:binding", "release.worker_gate_executable_unknown"),
            ("foreign", "refused:binding", "release.worker_gate_executable_unknown"),
            ("malformed", "refused:binding", "release.worker_gate_executable_unknown"),
            ("mismatch", "refused:invocation", "release.worker_evidence_refused"),
        ):
            with self.subTest(binding=binding):
                done = self.run_binding(binding)
                self.assertIsNone(done.result)
                self.assertEqual(done.error.code, code)
                nodes = done.evidence.reduced()["nodes"]
                (node,) = [
                    n for n in nodes if n["path"].endswith("worker/w/release-gate")
                ]
                self.assertEqual(node["pins"]["worker_evidence_state"], state)
                # A refused archive stays on the worker for triage.
                self.assertNotIn(done.discard, done.runner.discarded)

    def test_a_windows_pass_without_a_binding_is_unknown_and_keeps_logs(self):
        done = self.gate("windows", seal="none", requested=False, binding="missing")
        self.assertEqual(done.error.code, "release.worker_gate_executable_unknown")
        # Not fully verified: the full retained logs are never deleted.
        self.assertEqual(done.runner.discarded, [])
        nodes = done.evidence.reduced()["nodes"]
        (node,) = [n for n in nodes if n["path"].endswith("worker/w/release-gate")]
        self.assertEqual(len(node["pins"]["worker_gate_logs_triage"]), 2)

    def test_posix_needs_no_binding(self):
        done = self.gate("linux", seal="none", requested=False)
        self.assertIsNone(done.error, done.error)


class SyncCustodyMarkerTests(unittest.TestCase):
    """prepare/apply custody codes survive an rc collapsed to 1."""

    def sync(self, stderr: bytes, rc: int):
        checkout = ReleaseWorkerCheckout("~/.litai", "e" * 64, TOKEN, True)

        class Runner:
            def run(self, arguments, *, cwd, timeout_seconds):
                return SshProcessResult(rc, b"", stderr)

        worker = SimpleNamespace(
            worker_id="w",
            is_remote=True,
            workspace="~/.litai",
            endpoint="user@host",
            requirements=SimpleNamespace(os_family="windows"),
        )
        policy = SimpleNamespace(
            remote="origin",
            provider_kind="github",
            provider_repository="o/r",
            gate_timeout_seconds=600,
        )
        with (
            mock.patch.object(
                project_releases.ReleaseWorkerCheckout,
                "create",
                return_value=checkout,
            ),
            mock.patch.object(
                project_releases,
                "remote_execute_arguments",
                lambda *_a, **_k: ("stub",),
            ),
            mock.patch.object(project_releases, "_git", side_effect=self.git),
        ):
            with self.assertRaises(ProjectReleaseError) as caught:
                project_releases._sync_worker_checkout(
                    fixture.REPOSITORY,
                    policy,
                    worker,
                    "d" * 40,
                    Runner(),
                    windows=True,
                    evidence_node=None,
                )
        return caught.exception

    @staticmethod
    def git(_root, *args, check=True):
        return SimpleNamespace(stdout="", returncode=0)

    def test_busy_and_unsafe_codes_are_read_from_the_marker(self):
        for native, code in (
            (75, "release.worker_checkout_busy"),
            (73, "release.worker_checkout_unsafe"),
            (77, "release.worker_checkout_dirty"),
        ):
            with self.subTest(native=native):
                error = self.sync(marker(native, stage="prepare"), rc=1)
                self.assertEqual(error.code, code)
                self.assertNotIn(b"released", marker(native, stage="prepare"))

    def test_a_prepare_without_a_consistent_marker_is_unknown(self):
        for stderr, rc in (
            (b"", 1),
            (marker(0, stage="prepare"), 1),
            (marker(75, stage="apply"), 1),
            (marker(75, stage="prepare"), 255),
        ):
            with self.subTest(stderr=stderr, rc=rc):
                self.assertEqual(
                    self.sync(stderr, rc).code, "release.worker_exit_unknown"
                )


@unittest.skipIf(os.name == "nt", "executes the POSIX wrapper locally")
class PosixWrapperExecutionTests(unittest.TestCase):
    """The REAL POSIX wrapper writes the marker on every exit path."""

    def test_busy_prepare_marks_75_without_claiming_release(self):
        with tempfile.TemporaryDirectory() as raw:
            workspace = Path(raw).resolve() / "ws"
            workspace.mkdir()
            first = ReleaseWorkerCheckout(str(workspace), "e" * 64, "1" * 32, False)
            second = ReleaseWorkerCheckout(str(workspace), "e" * 64, "2" * 32, False)
            held = subprocess.run(
                ("sh", "-c", first.prepare()), capture_output=True, timeout=30
            )
            self.assertEqual(held.returncode, 0, held.stderr)
            self.assertTrue(held.stderr.endswith(first.exit_marker("prepare", 0)))
            busy = subprocess.run(
                ("sh", "-c", second.prepare()), capture_output=True, timeout=30
            )
            self.assertEqual(busy.returncode, 75)
            self.assertTrue(busy.stderr.endswith(second.exit_marker("prepare", 75)))
            self.assertNotIn(b"litai-release-reservation-released", busy.stderr)
            native, _rest, reason = handoff.split_worker_exit(
                busy.stderr, "2" * 32, "prepare"
            )
            self.assertEqual((native, reason), (75, "ok"))

    def test_discard_marks_its_status(self):
        checkout = ReleaseWorkerCheckout("/nonexistent-ws", "e" * 64, TOKEN, False)
        done = subprocess.run(
            ("sh", "-c", checkout.discard(f".git/litai-gate-{TOKEN}.stdout.log")),
            capture_output=True,
            timeout=30,
        )
        self.assertTrue(done.stderr.endswith(checkout.exit_marker("discard", 0)))


@unittest.skipUnless(PWSH, "pwsh executes the W2 fragment")
class WindowsBindingFragmentExecutionTests(unittest.TestCase):
    """The REAL W2 PowerShell fragment, executed by pwsh with a controlled PATH."""

    def run_fragment(self, directory: Path, name: str):
        script = (
            f"$token = '{TOKEN}'\n"
            "function Release-Reservation { [Console]::Error.Write('released;') }\n"
            "function Exit-Step([int]$code) { exit $code }\n"
            + _windows_gate_binding(f"'{name}'")
            + "exit 0\n"
        )
        return subprocess.run(
            (PWSH, "-NoProfile", "-NonInteractive", "-Command", script),
            capture_output=True,
            timeout=120,
            env={**os.environ, "PATH": f"{directory}{os.pathsep}{os.environ['PATH']}"},
        )

    def test_binds_a_regular_interpreter_and_refuses_links_and_absence(self):
        with tempfile.TemporaryDirectory() as raw:
            directory = Path(raw).resolve()
            real = directory / "litai-fake-python"
            real.write_text("#!/bin/sh\nexit 0\n")
            real.chmod(0o755)
            (directory / "litai-linked-python").symlink_to(real)
            bound = self.run_fragment(directory, "litai-fake-python")
            self.assertEqual(bound.returncode, 0, bound.stderr)
            self.assertEqual(
                bound.stderr.decode().splitlines()[0],
                f"litai-gate-executable {TOKEN} {real}",
            )
            for name, reason in (
                ("litai-linked-python", "reparse-point"),
                ("litai-missing-python", "unresolved"),
            ):
                with self.subTest(name=name):
                    refused = self.run_fragment(directory, name)
                    self.assertEqual(refused.returncode, 73, refused.stderr)
                    text = refused.stderr.decode()
                    self.assertIn("released;", text)
                    self.assertIn(
                        f"litai-gate-executable-refused {TOKEN} {reason}", text
                    )
                    self.assertNotIn("litai-gate-executable " + TOKEN, text)


class WindowsGateTextTests(unittest.TestCase):
    def test_the_gate_launches_the_bound_absolute_path_only(self):
        checkout = ReleaseWorkerCheckout("~/.litai", "e" * 64, TOKEN, True)
        script = fixture._script(
            checkout.gate(
                "b" * 40,
                ("python", "scripts/windows_release_gate.py"),
                {},
                retained_logs=True,
            )
        )
        self.assertIn("Get-Command -Name 'python' -CommandType Application", script)
        self.assertIn("Start-Process -FilePath $gateExe ", script)
        self.assertNotIn("Start-Process -FilePath 'python'", script)
        self.assertIn("\\\\Microsoft\\\\WindowsApps\\\\", script)
        self.assertIn("if ($null -eq $gateProcess.ExitCode) { 127 }", script)
        self.assertLess(script.index("$gateCommand"), script.index("Start-Process"))
        # Every Windows exit path writes the marker (no bare exit in the bodies).
        body = script.split("function Exit-Step", 1)[1]
        self.assertNotRegex(body.split("}", 1)[1], r"(?<![\w$-])exit (?=[\d$])")


if __name__ == "__main__":
    unittest.main()

"""TEST-CACHE-001 rows 6-8: consumer lock, closing source check, bounded retry,
and the Windows installed-e2e wiring."""

from __future__ import annotations

import errno
import importlib.util
import io
import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from literate_ai import evidence_ledger, test_checkpointing
from literate_ai.application.receipt_evidence_steps import WINDOWS_RELEASE_GATES
from literate_ai.gate_attempts import (
    CONSUMER_BUSY_STATUS,
    INFRASTRUCTURE_EXHAUSTED_STATUS,
    SOURCE_UNOBSERVED,
    CheckpointConsumerBusy,
    InfrastructureFailure,
    checkpoint_consumer,
    consumer_lock_path,
    read_attempts,
    source_observation,
    spawn_failure,
)

ROOT = Path(__file__).resolve().parents[2]
_HOLDER = """
import sys, time
from pathlib import Path
sys.path.insert(0, sys.argv[3])
from literate_ai.gate_attempts import checkpoint_consumer
with checkpoint_consumer(Path(sys.argv[1])):
    Path(sys.argv[2]).write_text("held")
    time.sleep(60)
"""


def _git(root: Path, *arguments: str) -> None:
    subprocess.run(
        ("git", "-C", str(root), *arguments),
        check=True,
        capture_output=True,
        env={
            **os.environ,
            "GIT_AUTHOR_NAME": "t",
            "GIT_AUTHOR_EMAIL": "t@example.invalid",
            "GIT_COMMITTER_NAME": "t",
            "GIT_COMMITTER_EMAIL": "t@example.invalid",
        },
    )


class _Base(unittest.TestCase):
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

    def repository(self) -> Path:
        root = self.base / "repo"
        root.mkdir()
        _git(root, "init", "-q")
        (root / "tracked.txt").write_text("one\n")
        _git(root, "add", "tracked.txt")
        _git(root, "commit", "-q", "-m", "initial")
        return root

    def hold_in_child(self) -> subprocess.Popen[bytes]:
        ready = self.base / "ready"
        child = subprocess.Popen(
            (
                sys.executable,
                "-c",
                _HOLDER,
                str(self.state),
                str(ready),
                str(ROOT / "src"),
            )
        )
        self.addCleanup(child.wait)
        self.addCleanup(child.kill)
        deadline = time.monotonic() + 30
        while not ready.exists():
            if child.poll() is not None or time.monotonic() > deadline:
                self.fail("the holding consumer did not start")
            time.sleep(0.02)
        return child

    def gates(self, runner, *, root: Path | None = None, gates=("a", "b"), **kw):
        return test_checkpointing.run_gates(
            suite="release",
            gates=gates,
            state_path=self.state,
            runner=runner,
            project_root=root or self.base,
            **kw,
        )


class ConsumerLockTests(_Base):
    def test_second_process_consumer_is_refused_without_running(self) -> None:
        self.state.parent.mkdir(parents=True)
        self.state.write_text("previous\n")
        self.hold_in_child()
        calls: list[str] = []
        status = self.gates(lambda gate: calls.append(gate) or 0)
        self.assertEqual(status, CONSUMER_BUSY_STATUS)
        self.assertEqual(calls, [])
        self.assertEqual(self.state.read_text(), "previous\n")

    def test_reset_is_refused_while_a_consumer_runs(self) -> None:
        self.state.parent.mkdir(parents=True)
        self.state.write_text("live\n")
        self.hold_in_child()
        with self.assertRaises(CheckpointConsumerBusy):
            test_checkpointing.reset_checkpoint(self.state)
        with mock.patch.object(test_checkpointing, "_make_will_execute", lambda _: 1):
            status = test_checkpointing.main(
                ["gates", "--state", str(self.state), "--reset"]
            )
        self.assertEqual(status, CONSUMER_BUSY_STATUS)
        self.assertEqual(self.state.read_text(), "live\n")

    def test_python_suite_second_consumer_is_refused(self) -> None:
        self.hold_in_child()
        ran: list[str] = []

        class Case(unittest.TestCase):
            def test_it(self) -> None:
                ran.append("ran")

        stream = io.StringIO()
        status = test_checkpointing.run_unittest_suite(
            unittest.TestSuite([Case("test_it")]),
            state_path=self.state,
            stream=stream,
            project_root=self.base,
        )
        self.assertEqual(status, CONSUMER_BUSY_STATUS)
        self.assertEqual(ran, [])
        self.assertIn("held by another consumer", stream.getvalue())

    def test_lock_is_released_after_a_run_and_is_not_inherited(self) -> None:
        self.assertEqual(self.gates(lambda gate: 0), 0)
        with checkpoint_consumer(self.state):
            pass
        self.assertTrue(consumer_lock_path(self.state).is_file())

    def test_interrupted_state_write_keeps_the_last_complete_state(self) -> None:
        real_replace = os.replace
        replaced: list[str] = []
        snapshot: list[str] = []

        def cut_second(source, target, *args, **kwargs):
            if Path(target) == self.state:
                replaced.append(str(target))
                if len(replaced) == 2:
                    snapshot.append(self.state.read_text())
                    raise OSError("write interrupted")
            return real_replace(source, target, *args, **kwargs)

        with (
            mock.patch.object(test_checkpointing.os, "replace", cut_second),
            self.assertRaises(OSError),
        ):
            self.gates(lambda gate: 0)
        # The interrupted second write left the first complete state intact.
        self.assertEqual(self.state.read_text(), snapshot[0])
        recorded = json.loads(self.state.read_text())
        self.assertEqual(
            [step for item in recorded["pins"].values() for step in item["ok"]],
            ["a"],
        )
        leftovers = [
            item.name
            for item in self.state.parent.iterdir()
            if item.name.startswith(".release.json.")
        ]
        self.assertEqual(leftovers, [])
        # The lock was released by the interrupted consumer.
        self.assertEqual(self.gates(lambda gate: 0), 0)


class ClosingSourceCheckTests(_Base):
    def test_tracked_change_during_the_run_fails_it(self) -> None:
        root = self.repository()

        def mutate(gate: str) -> int:
            if gate == "b":
                (root / "tracked.txt").write_text("two\n")
            return 0

        self.assertEqual(self.gates(mutate, root=root), 1)
        recorded = json.loads(self.state.read_text())
        # Progress is not reset as a completed run: the result is not accepted.
        self.assertTrue(any(item["ok"] for item in recorded["pins"].values()))

    def test_edit_of_an_already_modified_file_is_seen(self) -> None:
        root = self.repository()
        (root / "tracked.txt").write_text("dirty\n")
        before = source_observation(root)

        def mutate(gate: str) -> int:
            (root / "tracked.txt").write_text("dirtier\n")
            return 0

        self.assertEqual(self.gates(mutate, root=root, gates=("a",)), 1)
        self.assertNotEqual(source_observation(root), before)

    def test_new_untracked_file_during_the_run_fails_it(self) -> None:
        root = self.repository()

        def create(gate: str) -> int:
            (root / "new.txt").write_text("x")
            return 0

        self.assertEqual(self.gates(create, root=root, gates=("a",)), 1)

    def test_unchanged_dirty_tree_passes(self) -> None:
        root = self.repository()
        (root / "tracked.txt").write_text("dirty\n")
        (root / "untracked.txt").write_text("u\n")
        self.assertEqual(self.gates(lambda gate: 0, root=root), 0)

    def test_outside_a_work_tree_root_the_source_is_unobserved(self) -> None:
        self.assertEqual(source_observation(self.base), SOURCE_UNOBSERVED)
        root = self.repository()
        (root / "sub").mkdir()
        self.assertEqual(source_observation(root / "sub"), SOURCE_UNOBSERVED)
        self.assertEqual(self.gates(lambda gate: 0), 0)

    @unittest.skipUnless(hasattr(os, "mkfifo"), "needs POSIX FIFOs")
    def test_fifo_substituted_after_lstat_is_unknown_and_never_blocks(
        self,
    ) -> None:
        import threading

        from literate_ai import gate_attempts

        root = self.repository()
        regular = self.base / "regular.txt"
        regular.write_text("regular\n")
        # The tracked path, which Git lists as changed, is now a FIFO.
        fifo = root / "tracked.txt"
        fifo.unlink()
        os.mkfifo(fifo)
        real_lstat = os.lstat

        def substituted(path, *args, **kwargs):
            # lstat reports the regular file's node; the open meets the FIFO.
            if Path(path) == fifo:
                return real_lstat(regular)
            return real_lstat(path, *args, **kwargs)

        result: list[str] = []
        with mock.patch.object(gate_attempts.os, "lstat", substituted):
            worker = threading.Thread(
                target=lambda: result.append(source_observation(root)), daemon=True
            )
            worker.start()
            worker.join(20)
        self.assertFalse(worker.is_alive(), "observation blocked on a FIFO")
        self.assertTrue(result[0].startswith("unknown:"), result)
        self.assertEqual(gate_attempts.source_match(result[0], result[0]), "unknown")

    @unittest.skipUnless(hasattr(os, "mkfifo"), "needs POSIX FIFOs")
    def test_untouched_fifo_is_named_by_type_without_opening(self) -> None:
        root = self.repository()
        (root / "tracked.txt").unlink()
        os.mkfifo(root / "tracked.txt")
        first = source_observation(root)
        self.assertTrue(first.startswith("sha256:"), first)
        self.assertEqual(first, source_observation(root))

    def test_read_errors_are_unknown_and_fail_the_run(self) -> None:
        from literate_ai import gate_attempts

        root = self.repository()
        (root / "tracked.txt").write_text("dirty\n")
        real_open = os.open
        tracked = str(root / "tracked.txt")

        def deny(path, *args, **kwargs):
            if str(path) == tracked:
                raise PermissionError(13, "denied")
            return real_open(path, *args, **kwargs)

        with mock.patch.object(gate_attempts.os, "open", deny):
            observed = source_observation(root)
            self.assertEqual(observed, "unknown:open:13")
            self.assertEqual(gate_attempts.source_match(observed, observed), "unknown")
            self.assertEqual(self.gates(lambda gate: 0, root=root, gates=("a",)), 1)

    def test_first_git_probe_failure_is_unknown_not_unobserved(self) -> None:
        # Codex counter: a timeout at the first probe of a real Git root was
        # swallowed as "unobserved" and accepted by the closing check.
        from literate_ai import gate_attempts

        root = self.repository()
        real_run = subprocess.run

        def timeout_first_probe(argv, *args, **kwargs):
            if "--show-toplevel" in argv:
                raise subprocess.TimeoutExpired(argv, 120)
            return real_run(argv, *args, **kwargs)

        def spawn_fails(argv, *args, **kwargs):
            if "--show-toplevel" in argv:
                raise PermissionError(13, "denied")
            return real_run(argv, *args, **kwargs)

        for broken, reason in (
            (timeout_first_probe, "unknown:git-rev-parse:timeout"),
            (spawn_fails, "unknown:git-rev-parse:spawn:13"),
        ):
            with mock.patch.object(gate_attempts.subprocess, "run", broken):
                observed = source_observation(root)
                self.assertEqual(observed, reason)
                self.assertEqual(
                    gate_attempts.source_match(observed, observed), "unknown"
                )
                self.assertEqual(self.gates(lambda gate: 0, root=root), 1)

    def test_only_a_proven_boundary_is_unobserved(self) -> None:
        root = self.repository()
        (root / "sub").mkdir()
        self.assertEqual(source_observation(self.base), SOURCE_UNOBSERVED)
        self.assertEqual(source_observation(root / "sub"), SOURCE_UNOBSERVED)
        self.assertTrue(
            source_observation(self.base / "missing").startswith("unknown:root:")
        )

    def test_git_failure_inside_a_work_tree_is_unknown(self) -> None:
        root = self.base / "empty"
        root.mkdir()
        _git(root, "init", "-q")  # no commit: HEAD cannot be resolved
        self.assertTrue(source_observation(root).startswith("unknown:git-rev-parse"))

    def test_python_suite_mutation_fails_the_run(self) -> None:
        root = self.repository()

        class Case(unittest.TestCase):
            def test_mutates(self) -> None:
                (root / "tracked.txt").write_text("changed\n")

        status = test_checkpointing.run_unittest_suite(
            unittest.TestSuite([Case("test_mutates")]),
            state_path=self.state,
            stream=io.StringIO(),
            project_root=root,
        )
        self.assertEqual(status, 1)


class BoundedRetryTests(_Base):
    def test_infrastructure_failure_is_retried_once_and_every_attempt_kept(
        self,
    ) -> None:
        calls: list[str] = []

        def flaky_spawn(gate: str) -> int:
            calls.append(gate)
            if gate == "a" and calls.count("a") == 1:
                raise InfrastructureFailure("producer@1", "spawn:EAGAIN")
            return 0

        self.assertEqual(self.gates(flaky_spawn), 0)
        self.assertEqual(calls, ["a", "a", "b"])
        attempts = read_attempts(self.state)
        self.assertEqual(
            [(item.job, item.attempt, item.outcome) for item in attempts],
            [
                ("release/a", 1, "infrastructure"),
                ("release/a", 2, "passed"),
                ("release/b", 1, "passed"),
            ],
        )
        self.assertEqual(attempts[0].producer, "producer@1")
        self.assertEqual(attempts[0].reason, "spawn:EAGAIN")
        self.assertEqual(len({item.runner_nonce for item in attempts}), 3)

    def test_assertion_failure_is_never_retried(self) -> None:
        calls: list[str] = []
        status = self.gates(lambda gate: calls.append(gate) or 3)
        self.assertEqual(status, 3)
        self.assertEqual(calls, ["a"])
        (only,) = read_attempts(self.state)
        self.assertEqual((only.outcome, only.reason), ("failed", "exit:3"))

    def test_exhausted_retries_stop_with_a_distinct_status(self) -> None:
        calls: list[str] = []

        def never_starts(gate: str) -> int:
            calls.append(gate)
            raise InfrastructureFailure("producer@1", "spawn:ENOMEM")

        status = self.gates(never_starts)
        self.assertEqual(status, INFRASTRUCTURE_EXHAUSTED_STATUS)
        self.assertNotEqual(status, 0)
        self.assertEqual(calls, ["a", "a"])
        self.assertEqual(
            [item.outcome for item in read_attempts(self.state)],
            ["infrastructure", "infrastructure"],
        )

    def test_other_exceptions_are_retained_and_propagate(self) -> None:
        def broken(gate: str) -> int:
            raise RuntimeError("boom")

        with self.assertRaises(RuntimeError):
            self.gates(broken)
        (only,) = read_attempts(self.state)
        self.assertEqual(
            (only.outcome, only.reason), ("failed", "exception:RuntimeError")
        )

    def test_attempts_survive_reset(self) -> None:
        self.assertEqual(self.gates(lambda gate: 0), 0)
        test_checkpointing.reset_checkpoint(self.state)
        self.assertEqual(len(read_attempts(self.state)), 2)

    def test_spawn_classification_is_transient_errnos_only(self) -> None:
        self.assertIsNotNone(spawn_failure("p", OSError(errno.EAGAIN, "again")))
        self.assertIsNone(spawn_failure("p", OSError(errno.ENOENT, "missing")))
        self.assertIsNone(spawn_failure("p", OSError(errno.EACCES, "denied")))

    def test_ledger_spawn_failure_is_typed(self) -> None:
        with (
            mock.patch.object(
                evidence_ledger.subprocess,
                "Popen",
                side_effect=OSError(errno.EAGAIN, "again"),
            ),
            self.assertRaises(evidence_ledger.ProcessSpawnError) as raised,
        ):
            evidence_ledger.record_subprocess(
                ["true"],
                cwd=self.base,
                run=None,
                parent=None,
                path="x",
                operation="release.gate",
                tee=False,
            )
        self.assertEqual(raised.exception.errno, errno.EAGAIN)

    def test_make_producer_retries_a_real_transient_spawn_failure(self) -> None:
        real_run = subprocess.run
        spawned: list[list[str]] = []

        def run(argv, *args, **kwargs):
            if argv and argv[0] == "fake-make":
                spawned.append(list(argv))
                if len(spawned) == 1:
                    raise OSError(errno.EAGAIN, "Resource temporarily unavailable")
                return subprocess.CompletedProcess(argv, 0)
            return real_run(argv, *args, **kwargs)

        with (
            mock.patch.object(test_checkpointing.subprocess, "run", run),
            mock.patch.object(test_checkpointing, "attach_run", lambda *_: None),
            mock.patch.object(test_checkpointing, "open_run", lambda *a, **k: None),
            mock.patch.object(test_checkpointing.Path, "cwd", lambda: self.base),
        ):
            status = test_checkpointing.main(
                ["gates", "--state", str(self.state), "--make", "fake-make", "g"]
            )
        self.assertEqual(status, 0)
        self.assertEqual(len(spawned), 2)
        first, second = read_attempts(self.state)
        self.assertEqual(first.producer, test_checkpointing.MAKE_GATE_SPAWN_PRODUCER)
        self.assertEqual((first.outcome, second.outcome), ("infrastructure", "passed"))

    def test_make_producer_never_retries_a_missing_tool(self) -> None:
        with (
            mock.patch.object(test_checkpointing, "attach_run", lambda *_: None),
            mock.patch.object(test_checkpointing, "open_run", lambda *a, **k: None),
            mock.patch.object(test_checkpointing.Path, "cwd", lambda: self.base),
            self.assertRaises(FileNotFoundError),
        ):
            test_checkpointing.main(
                [
                    "gates",
                    "--state",
                    str(self.state),
                    "--make",
                    str(self.base / "no-such-make"),
                    "g",
                ]
            )
        (only,) = read_attempts(self.state)
        self.assertEqual(only.outcome, "failed")


class WindowsInstalledE2EWiringTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        source = ROOT / "scripts/windows_release_gate.py"
        spec = importlib.util.spec_from_file_location("windows_gate_row8", source)
        cls.gate = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.gate)

    def test_installed_e2e_is_a_reviewed_e4_gate_and_a_step(self) -> None:
        self.assertEqual(WINDOWS_RELEASE_GATES[-1], "installed-e2e")
        self.assertEqual(tuple(self.gate.E4_GATES), tuple(WINDOWS_RELEASE_GATES))
        self.assertEqual(self.gate.STEPS[-1], "installed-e2e")

    def test_command_requires_clean_committed_source(self) -> None:
        python = Path("venv/python")
        short = Path("C:/w/wg-abc")
        command = self.gate.installed_e2e_command(python, short)
        self.assertEqual(command[:2], [str(python), "scripts/installed_e2e_gate.py"])
        self.assertIn("--require-clean-source", command)
        self.assertEqual(command[command.index("--build-root") + 1], str(short))
        self.assertEqual(
            command[command.index("--repository") + 1], str(self.gate.ROOT)
        )
        fallback = self.gate.installed_e2e_command(python, None)
        self.assertEqual(
            fallback[fallback.index("--build-root") + 1],
            str(self.gate.ROOT / "_build"),
        )

    def test_gate_runs_the_step_under_its_own_evidence_gate(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            environment = Path(directory) / "venv"
            python = environment / (
                "Scripts/python.exe" if os.name == "nt" else "bin/python"
            )
            python.parent.mkdir(parents=True)
            python.write_text("")
            runs: list[tuple[list[str], str]] = []
            with (
                mock.patch.object(
                    self.gate,
                    "_run",
                    lambda argv, env, *, step: runs.append((argv, step)),
                ),
                mock.patch.object(self.gate, "_template_commands", lambda: []),
                mock.patch.dict(os.environ, {"LITAI_RECEIPT_EVIDENCE": ""}),
            ):
                status = self.gate.main(
                    ["--only", "installed-e2e", "--environment", str(environment)]
                )
        self.assertEqual(status, 0)
        self.assertEqual(len(runs), 1)
        argv, step = runs[0]
        self.assertEqual(step, "installed-e2e")
        self.assertIn("scripts/installed_e2e_gate.py", argv)
        self.assertIn("--require-clean-source", argv)

    def test_windows_ci_gates_job_runs_installed_e2e_after_the_wheel(self) -> None:
        text = (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
        step = (
            "python scripts/litai_step.py --name installed-e2e -- python "
            "scripts/installed_e2e_gate.py --repository . --build-root _build "
            "--require-clean-source"
        )
        self.assertEqual(text.count(step), 1)
        index = text.index(step)
        block = text[text.rindex("- name:", 0, index) : index]
        self.assertIn("if: matrix.task == 'windows-gates'", block)
        self.assertLess(text.index("--name wheel-check"), index)


if __name__ == "__main__":
    unittest.main()

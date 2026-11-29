"""Checkpoint reuse covers every execution input, one candidate and real attempts."""

from __future__ import annotations

import io
import json
import os
import shutil
import subprocess
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from literate_ai import checkpoint_inputs, test_checkpointing
from literate_ai.adapters.project_lifecycle_driver import (
    lifecycle_driver_implementation_identity,
)
from literate_ai.checkpoint_inputs import (
    execution_environment_identity,
    execution_input_identity,
    repository_tree_identity,
)
from literate_ai.projects import LoadedProject, ProjectConfigurationStore
from literate_ai.test_checkpointing import (
    CHECKPOINT_BUSY_STATUS,
    INFRASTRUCTURE_FAILURE_SCHEMA,
    INPUTS_CHANGED_STATUS,
    run_gates,
    run_unittest_suite,
)

SOURCE = Path(__file__).resolve().parents[2]
GIT = shutil.which("git")


def _git(root: Path, *arguments: str) -> None:
    subprocess.run(
        (GIT, "-C", str(root), *arguments),
        check=True,
        capture_output=True,
        timeout=60,
    )


def declare_checkpoint_project(root: Path) -> None:
    """A Git project whose lifecycle driver authority is one fixture file."""

    source = ProjectConfigurationStore(SOURCE).read().definition
    (root / "driver.py").write_text("# Immutable fixture driver authority.\n")
    (root / "SKILL.md").write_text(
        "---\nname: checkpoint-inputs\ndescription: Exercise inputs.\n---\n"
    )
    (root / "docs").mkdir()
    (root / "helper.txt").write_text("helper v1\n")
    (root / ".gitignore").write_text("/_build/\n__pycache__/\n/ignored.log\n")
    driver = replace(source.lifecycle_driver, implementation_paths=("driver.py",))
    definition = replace(
        source,
        project_id="checkpoint-inputs",
        agent_skill="SKILL.md",
        component_roots=(),
        flavor_roots=(),
        skill_roots=(),
        workflow_roots=(),
        routing_roots=(),
        mcp_roots=(),
        documentation_roots=("docs",),
        test_receipt=None,
        test_receipt_policy=None,
        default_flavor_selectors=(),
        component_flavor_selectors={},
        lifecycle_driver=driver,
    )
    identity = lifecycle_driver_implementation_identity(
        LoadedProject(root.resolve(), definition), driver
    )
    ProjectConfigurationStore(root).create(
        replace(
            definition,
            lifecycle_driver=replace(driver, implementation_identity=identity),
        )
    )
    _git(root, "init", "-q")
    _git(root, "add", "-A")
    _git(
        root,
        "-c",
        "user.name=Fixture",
        "-c",
        "user.email=fixture@example.test",
        "commit",
        "-qm",
        "fixture",
    )


@unittest.skipUnless(GIT, "Git is unavailable")
class CheckpointInputCoverageTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve() / "project"
        self.root.mkdir()
        declare_checkpoint_project(self.root)
        self.state = self.root / "_build" / "release.json"
        environment = patch.dict(
            os.environ,
            {"OBJ_DIR": "", "LITAI_EVIDENCE_RUN": "", "LITAI_EVIDENCE_PARENT": ""},
        )
        environment.start()
        self.addCleanup(environment.stop)

    def tree(self):
        return repository_tree_identity(self.root, exclude=(self.state,))

    def test_tree_identity_tracks_every_unignored_path_and_its_mode(self) -> None:
        original = self.tree()
        helper = self.root / "helper.txt"
        helper.write_text("helper v2\n")
        edited = self.tree()
        self.assertNotEqual(edited, original)
        helper.write_text("helper v1\n")
        self.assertEqual(self.tree(), original)
        helper.chmod(0o755)
        self.assertNotEqual(self.tree(), original)
        helper.chmod(0o644)
        self.assertEqual(self.tree(), original)
        (self.root / "new_input.txt").write_text("untracked\n")
        self.assertNotEqual(self.tree(), original)
        (self.root / "new_input.txt").unlink()
        helper.unlink()
        self.assertNotEqual(self.tree(), original)
        helper.write_text("helper v1\n")
        # Ignored output and the runner's own custody are not inputs.
        (self.root / "ignored.log").write_text("runtime output\n")
        self.state.parent.mkdir()
        self.state.write_text("{}")
        self.assertEqual(self.tree(), original)

    def test_unobservable_inputs_are_unknown(self) -> None:
        outside = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, outside)
        self.assertIsNone(execution_input_identity(outside))
        with patch.object(checkpoint_inputs.shutil, "which", return_value=None):
            self.assertIsNone(execution_input_identity(self.root))
        nested = self.root / "nested"
        nested.mkdir()
        _git(nested, "init", "-q")
        (nested / "file.txt").write_text("nested repository content\n")
        self.assertIsNone(execution_input_identity(self.root))

    def test_environment_identity_covers_policy_toolchain_and_dependencies(self):
        base = {"PATH": os.environ.get("PATH", ""), "DECLARED": "one"}

        def identity(environment=base, declared=("DECLARED",)):
            return execution_environment_identity(
                environment=environment, declared_keys=declared
            )

        original = identity()
        self.assertEqual(identity(), original)
        for changed in (
            {**base, "DECLARED": "two"},
            {**base, "LITAI_POLICY": "strict"},
            {**base, "PYTHONHASHSEED": "1"},
        ):
            with self.subTest(changed=sorted(set(changed) - set(base))):
                self.assertNotEqual(identity(changed), original)
        self.assertNotEqual(identity({"PATH": base["PATH"]}), original)
        for volatile in ("LITAI_EVIDENCE_RUN", "LITAI_EVIDENCE_PARENT"):
            self.assertEqual(identity({**base, volatile: "node"}), original)
        self.assertEqual(identity({**base, "UNDECLARED": "x"}), original)

        real = list(checkpoint_inputs.metadata.distributions())
        upgraded = real[0]

        class Upgraded:
            metadata = upgraded.metadata
            version = upgraded.version + ".post1"

        with patch.object(
            checkpoint_inputs.metadata,
            "distributions",
            return_value=[Upgraded(), *real[1:]],
        ):
            self.assertNotEqual(identity(), original)

        tools = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tools)
        fake = tools / "make"
        fake.write_text("#!/bin/sh\nexit 0\n")
        fake.chmod(0o755)
        shadowed = {**base, "PATH": f"{tools}{os.pathsep}{base['PATH']}"}
        first = identity(shadowed)
        self.assertNotEqual(first, original)
        fake.write_text("#!/bin/sh\n# upgraded toolchain\nexit 0\n")
        self.assertNotEqual(identity(shadowed), first)

    def attempt(self, runner, **options):
        return run_gates(
            suite="inputs",
            gates=("first", "second"),
            state_path=self.state,
            runner=runner,
            project_root=self.root,
            **options,
        )

    def test_runtime_read_and_environment_changes_rerun_resumed_gates(self) -> None:
        calls: list[str] = []
        failing = {"second"}

        def runner(gate: str) -> int:
            calls.append(gate)
            return 5 if gate in failing else 0

        self.assertEqual(self.attempt(runner), 5)
        failing.clear()
        # The repair touches only a runtime-read helper outside the driver TCB.
        (self.root / "helper.txt").write_text("helper v2\n")
        calls.clear()
        self.assertEqual(self.attempt(runner), 0)
        self.assertEqual(calls, ["first", "second"])

        failing.add("second")
        self.assertEqual(self.attempt(runner), 5)
        failing.clear()
        calls.clear()
        with patch.dict(os.environ, {"LITAI_TEST_POLICY": "changed"}):
            self.assertEqual(self.attempt(runner), 0)
        self.assertEqual(calls, ["first", "second"])

        # Unchanged inputs still resume diagnostically and demand a fresh run.
        failing.add("second")
        self.assertEqual(self.attempt(runner), 5)
        failing.clear()
        calls.clear()
        self.assertEqual(self.attempt(runner), 2)
        self.assertEqual(calls, ["second"])

    def test_source_mutation_during_a_gate_is_not_recorded(self) -> None:
        calls: list[str] = []

        def runner(gate: str) -> int:
            calls.append(gate)
            if gate == "first" and len(calls) == 1:
                (self.root / "helper.txt").write_text("edited mid-run\n")
            return 0

        self.assertEqual(self.attempt(runner), INPUTS_CHANGED_STATUS)
        self.assertEqual(calls, ["first"])
        self.assertFalse(self.state.exists())
        calls.clear()
        self.assertEqual(self.attempt(runner), 0)
        self.assertEqual(calls, ["first", "second"])

    def test_source_mutation_during_python_tests_is_not_a_result(self) -> None:
        root = self.root
        executed: list[str] = []

        class Cases(unittest.TestCase):
            def test_a(self):
                executed.append("a")
                (root / "helper.txt").write_text("edited by a concurrent writer\n")

            def test_b(self):
                executed.append("b")

        def run():
            return run_unittest_suite(
                unittest.defaultTestLoader.loadTestsFromTestCase(Cases),
                state_path=self.state,
                project_root=root,
                stream=io.StringIO(),
            )

        self.assertEqual(run(), INPUTS_CHANGED_STATUS)
        self.assertFalse(self.state.exists())
        (root / "helper.txt").write_text("helper v1\n")
        executed.clear()
        self.assertEqual(run(), INPUTS_CHANGED_STATUS)
        self.assertEqual(executed, ["a", "b"])

    def test_concurrent_consumer_is_refused_without_running(self) -> None:
        calls: list[str] = []
        self.state.parent.mkdir(parents=True)
        with test_checkpointing._checkpoint_lock(self.state.absolute()):
            self.assertEqual(
                self.attempt(lambda gate: calls.append(gate) or 0),
                CHECKPOINT_BUSY_STATUS,
            )
            self.assertEqual(
                run_unittest_suite(
                    unittest.TestSuite([unittest.FunctionTestCase(lambda: None)]),
                    state_path=self.state,
                    project_root=self.root,
                    stream=io.StringIO(),
                ),
                CHECKPOINT_BUSY_STATUS,
            )
        self.assertEqual(calls, [])
        self.assertEqual(self.attempt(lambda gate: calls.append(gate) or 0), 0)

    def test_interrupted_state_write_reuses_nothing(self) -> None:
        self.assertEqual(self.attempt(lambda gate: 5 if gate == "second" else 0), 5)
        content = self.state.read_bytes()
        self.state.write_bytes(content[: len(content) // 2])
        calls: list[str] = []
        self.assertEqual(self.attempt(lambda gate: calls.append(gate) or 0), 0)
        self.assertEqual(calls, ["first", "second"])


class InfrastructureRetryTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.state = self.root / "state" / "release.json"
        environment = patch.dict(
            os.environ,
            {"OBJ_DIR": "", "LITAI_EVIDENCE_RUN": "", "LITAI_EVIDENCE_PARENT": ""},
        )
        environment.start()
        self.addCleanup(environment.stop)

    def run_with(self, outcomes, retries, *, code="infrastructure.worker_unavailable"):
        attempts: list[tuple[str, int]] = []

        def runner(gate: str, *, infrastructure_record: Path) -> int:
            status, transient = outcomes[len(attempts)]
            attempts.append((gate, status))
            if transient:
                infrastructure_record.write_text(
                    json.dumps(
                        {
                            "schema": INFRASTRUCTURE_FAILURE_SCHEMA,
                            "code": code,
                            "message": "worker connection reset",
                        }
                    )
                )
            return status

        result = run_gates(
            suite="retry",
            gates=("gate",),
            state_path=self.state,
            runner=runner,
            project_root=self.root,
            infrastructure_retries=retries,
        )
        return result, attempts

    def test_classified_transient_failure_retries_until_a_real_success(self) -> None:
        result, attempts = self.run_with([(1, True), (0, False)], 1)
        self.assertEqual(result, 0)
        self.assertEqual(len(attempts), 2)

    def test_retry_is_bounded_and_disabled_by_default(self) -> None:
        result, attempts = self.run_with([(1, True)] * 3, 0)
        self.assertEqual((result, len(attempts)), (1, 1))
        result, attempts = self.run_with([(1, True)] * 4, 2)
        self.assertEqual((result, len(attempts)), (1, 3))

    def test_assertion_and_unclassified_failures_are_never_retried(self) -> None:
        result, attempts = self.run_with([(1, False), (0, False)], 3)
        self.assertEqual((result, len(attempts)), (1, 1))
        result, attempts = self.run_with(
            [(1, True), (0, False)], 3, code="tests.assertion_failed"
        )
        self.assertEqual((result, len(attempts)), (1, 1))

    def test_a_record_cannot_turn_failure_or_success_into_anything_else(self) -> None:
        # A transient record written by a successful attempt changes nothing;
        # success is the attempt's own zero exit, never the record.
        result, attempts = self.run_with([(0, True)], 2)
        self.assertEqual((result, len(attempts)), (0, 1))
        with self.assertRaises(ValueError):
            self.run_with([(0, False)], 4)

    def test_infrastructure_failure_does_not_record_the_gate_as_passed(self) -> None:
        result, _ = self.run_with([(1, True)], 0)
        self.assertEqual(result, 1)
        if self.state.exists():
            value = json.loads(self.state.read_text())
            completed = [step for item in value["pins"].values() for step in item["ok"]]
            self.assertNotIn("gate", completed)


if __name__ == "__main__":
    unittest.main()

"""Bound roadmap unit (TEST-CACHE-001 S4a): same-child observation, project binding.

Every bound result is Unknown and nothing is published. These tests prove parity
with the canonical in-package gate and with the fresh-only unit, deterministic
R/B/M/S/J documents and pin, and the Unknown controls. Hosts whose runtime cannot
seal a memfd (a static managed runtime, for example) skip the executing classes:
there the runner itself is Unknown, which one test asserts on every host.
"""

from __future__ import annotations

import json
import os
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest.mock import patch

import literate_ai.adapters.roadmap_unit as runner
from literate_ai.adapters.builders import discover_python_toolchain
from literate_ai.adapters.builders import python as python_builder_module
from literate_ai.adapters.roadmap_dependencies import require_project_roadmap_acyclic
from literate_ai.adapters.roadmap_unit import (
    RoadmapOutcome,
    canonical_roadmap_outcome,
    observe_project_roadmap_unit,
    roadmap_bound_unit_bootstrap_digest,
    roadmap_subject_report_digest,
    run_bound_roadmap_unit,
)
from literate_ai.contracts.roadmap_unit import (
    APPROVED_BOUND_BOOTSTRAP_DIGEST,
    APPROVED_SUBJECT_REPORT_DIGEST,
    BOUND_ENVIRONMENT,
    CLOSED_BY_CONTRACT,
    roadmap_bound_unit_contract_document,
)
from literate_ai.contracts.testing import (
    ProjectTestReceipt,
    TestedPinBinding,
    require_tested_pin_binding,
)
from literate_ai.projects import project_observation_pass

REPOSITORY = Path(__file__).resolve().parents[2]
_QUEUE = "docs/roadmap/active-work.md"
_POLICY = "literate.release.json"


def _item(work_id: str, *prerequisites: str) -> str:
    listed = ", ".join(prerequisites) or "none"
    return f"### [ ] {work_id} — Work\n\n- **Completion prerequisites:** {listed}\n"


_CLEAN = _item("AAA-001").encode()
# Failing and passing roadmaps; the canonical outcome is computed, not restated.
CASES = (
    ("clean", {_QUEUE: _CLEAN}),
    ("cycle", {_QUEUE: _item("AAA-001", "AAA-001").encode()}),
    ("unknown-prerequisite", {_QUEUE: _item("AAA-001", "BBB-404").encode()}),
    (
        "manifest-missing",
        {
            _POLICY: json.dumps(
                {"contributions": {"roadmap_goal_manifest": "docs/goals.json"}}
            ).encode()
        },
    ),
)


def _sealing_available() -> bool:
    return python_builder_module._startup_archive_sealing() is not None


def _project(base: Path, files, *, contained: bool = False) -> Path:
    manifest = json.loads((REPOSITORY / "literate.project.json").read_bytes())
    root = base / "project"
    authority = root / "litai" if contained else root
    authority.mkdir(parents=True)
    if contained:
        manifest["framework_directory"] = "litai"
    (authority / "literate.project.json").write_text(
        json.dumps(manifest) + "\n", encoding="utf-8"
    )
    for relative, content in files.items():
        path = authority / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content)
    return root


def _canonical(root: Path) -> RoadmapOutcome:
    return canonical_roadmap_outcome(lambda: require_project_roadmap_acyclic(root))


def _fresh(root: Path, toolchain) -> RoadmapOutcome | None:
    observation, _identity = observe_project_roadmap_unit(root, toolchain=toolchain)
    return observation.outcome


class BoundContractTests(unittest.TestCase):
    def test_contract_approves_the_current_bound_child_source(self) -> None:
        self.assertEqual(
            roadmap_bound_unit_bootstrap_digest(), APPROVED_BOUND_BOOTSTRAP_DIGEST
        )
        self.assertEqual(
            roadmap_subject_report_digest(), APPROVED_SUBJECT_REPORT_DIGEST
        )
        document = roadmap_bound_unit_contract_document()
        self.assertEqual(document["closed_by_contract"], [])
        self.assertEqual(CLOSED_BY_CONTRACT, frozenset())
        self.assertIn(["PYTHONPATH", "<startup-archive>"], document["environment"])
        self.assertEqual(
            sorted(BOUND_ENVIRONMENT), [tuple(item) for item in document["environment"]]
        )

    def test_edited_bootstrap_is_unknown_before_any_child(self) -> None:
        edited = runner.ROADMAP_BOUND_UNIT_BOOTSTRAP + "\n# unreviewed\n"
        with (
            patch.object(runner, "ROADMAP_BOUND_UNIT_BOOTSTRAP", edited),
            patch("subprocess.Popen", side_effect=AssertionError("spawned")),
        ):
            observation = run_bound_roadmap_unit(REPOSITORY)
        self.assertEqual(observation.reason, "bootstrap_unapproved")
        self.assertTrue(observation.unknown)

    def test_without_sealed_memfds_the_bound_unit_is_unknown(self) -> None:
        # Real sealing check with no seal constants: as on a static runtime.
        with patch.dict(sys.modules, {"fcntl": types.ModuleType("fcntl")}):
            observation = run_bound_roadmap_unit(REPOSITORY)
        self.assertTrue(observation.unknown)
        if sys.platform == "linux":
            self.assertEqual(
                observation.reason,
                "subject_unsupported:startup-archive-sealing-unavailable",
            )
        self.assertEqual(observation.documents, {})
        self.assertIsNone(observation.pin_identity)
        self.assertEqual(observation.publication, "disabled")

    def test_expired_budget_starts_no_process(self) -> None:
        readings = iter((100.0,))
        with patch("subprocess.Popen", side_effect=AssertionError("spawned")):
            observation = run_bound_roadmap_unit(
                REPOSITORY, clock=lambda: next(readings, 1000.0)
            )
        self.assertTrue(observation.unknown)
        self.assertIn(
            observation.reason,
            {"deadline_expired", "unsupported_platform"},
        )

    def test_entry_inside_an_open_observation_pass_is_unknown(self) -> None:
        with (
            project_observation_pass(),
            patch("subprocess.Popen", side_effect=AssertionError("spawned")),
        ):
            observation = run_bound_roadmap_unit(REPOSITORY)
        self.assertEqual(observation.reason, "scope_active:project_observation_pass")


@unittest.skipUnless(sys.platform == "linux", "the bound unit is a Linux form")
class BoundRepositoryParityTests(unittest.TestCase):
    """The repository's own roadmap: bound, fresh-only and canonical agree."""

    @classmethod
    def setUpClass(cls) -> None:
        if not _sealing_available():
            raise unittest.SkipTest("this runtime cannot seal a memfd")
        cls.toolchain = discover_python_toolchain({}, pinned_command=(sys.executable,))
        cls.first = run_bound_roadmap_unit(REPOSITORY, toolchain=cls.toolchain)
        # Another descriptor layout for the second run's archive and pipes.
        spacers = [os.open(os.devnull, os.O_RDONLY) for _ in range(3)]
        try:
            cls.second = run_bound_roadmap_unit(REPOSITORY, toolchain=cls.toolchain)
        finally:
            for descriptor in spacers:
                os.close(descriptor)

    def test_result_is_unknown_with_the_residual_gate_open(self) -> None:
        observation = self.first
        self.assertTrue(observation.unknown)
        self.assertEqual(observation.reason, "residuals_open", observation.to_dict())
        self.assertEqual(observation.publication, "disabled")
        self.assertIn(
            "transient-loader-activity-between-snapshots", observation.open_residuals
        )
        self.assertIn("unmapped-native-file-reads", observation.open_residuals)
        self.assertEqual(observation.to_dict()["state"], "unknown")

    def test_observed_outcome_matches_canonical_and_fresh_only(self) -> None:
        canonical = _canonical(REPOSITORY)
        self.assertEqual(self.first.observed, canonical)
        self.assertEqual(_fresh(REPOSITORY, self.toolchain), canonical)

    def test_two_executions_produce_identical_pin_and_documents(self) -> None:
        self.assertIsNotNone(self.first.pin_identity)
        self.assertEqual(self.first.pin_identity, self.second.pin_identity)
        self.assertEqual(sorted(self.first.documents), ["B", "J", "M", "R", "S"])
        self.assertEqual(self.first.documents, self.second.documents)
        self.assertGreater(self.first.child_runs, 1)

    def test_receipt_and_binding_correspond_to_the_pin(self) -> None:
        receipt = ProjectTestReceipt.from_dict(json.loads(self.first.documents["R"]))
        binding = TestedPinBinding.from_dict(json.loads(self.first.documents["B"]))
        require_tested_pin_binding(receipt, binding, subject_correspondence="pin")
        self.assertEqual(receipt.subject_identity.uri, self.first.pin_identity)
        self.assertEqual(binding.pin_identity.uri, self.first.pin_identity)
        self.assertEqual(binding.native_step_coverage, "unknown")
        self.assertEqual(binding.pin_coordinate, "roadmap-dependencies")
        self.assertEqual(
            receipt.project_revision_identity.uri,
            self.first.project_observation_identity,
        )
        manifests = json.loads(self.first.documents["M"])
        self.assertIsNone(manifests["loader_inputs"])
        subject = json.loads(self.first.documents["S"])
        self.assertFalse(subject["complete"])
        self.assertNotIn("/proc/self/fd/", self.first.documents["J"].decode())

    def test_stdlib_is_served_and_startup_comes_from_the_archive(self) -> None:
        subject = json.loads(self.first.documents["S"])
        kinds = {name: kind for name, kind, _origin in subject["modules"]}
        self.assertEqual(kinds["encodings.utf_8"], "startup-archive")
        self.assertEqual(kinds["json"], "served-stdlib")
        self.assertEqual(kinds["literate_ai.application.roadmap_unit"], "served")
        self.assertNotIn("literate_ai", kinds)
        self.assertFalse(
            {"SourceFileLoader", "ExtensionFileLoader", "zipimporter"}
            & set(kinds.values())
        )
        self.assertIn("re", self.first.served_stdlib)


@unittest.skipUnless(sys.platform == "linux", "the bound unit is a Linux form")
class BoundFixtureTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        if not _sealing_available():
            raise unittest.SkipTest("this runtime cannot seal a memfd")
        cls.toolchain = discover_python_toolchain({}, pinned_command=(sys.executable,))

    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.base = Path(directory.name).resolve()

    def _bound(self, root: Path, **keywords):
        keywords.setdefault("toolchain", self.toolchain)
        return run_bound_roadmap_unit(root, **keywords)

    def test_parity_with_canonical_and_fresh_only_across_roadmaps(self) -> None:
        for name, files in CASES:
            with self.subTest(case=name):
                base = self.base / name
                root = _project(base, files)
                canonical = _canonical(root)
                observation = self._bound(root)
                self.assertTrue(observation.unknown)
                self.assertEqual(observation.reason, "residuals_open")
                self.assertEqual(observation.observed, canonical)
                self.assertEqual(_fresh(root, self.toolchain), canonical)
                # Only a PASS yields documents; a failure is never a receipt.
                self.assertEqual(
                    bool(observation.documents), canonical.status == "pass"
                )

    def test_contained_layout_is_bound_and_shaped(self) -> None:
        root = _project(self.base, {_QUEUE: _CLEAN}, contained=True)
        observation = self._bound(root)
        self.assertEqual(observation.reason, "residuals_open", observation.to_dict())
        self.assertEqual(observation.observed, _canonical(root))
        root_layout = _project(self.base / "root", {_QUEUE: _CLEAN})
        other = self._bound(root_layout)
        self.assertNotEqual(
            observation.project_observation_identity,
            other.project_observation_identity,
        )
        self.assertNotEqual(observation.pin_identity, other.pin_identity)

    def test_root_layout_with_a_litai_directory_is_unknown(self) -> None:
        root = _project(self.base, {_QUEUE: _CLEAN})
        (root / "litai").mkdir()
        observation = self._bound(root)
        self.assertTrue(
            observation.reason.startswith("failed:PinnedInputClosureError")
            or observation.reason.startswith("project:"),
            observation.reason,
        )
        self.assertIsNone(observation.pin_identity)

    def test_changed_data_and_absence_change_the_pin(self) -> None:
        root = _project(self.base, {_QUEUE: _CLEAN})
        baseline = self._bound(root)
        (root / _QUEUE).write_bytes(_CLEAN + _item("AAA-002").encode())
        changed = self._bound(root)
        (root / _POLICY).write_bytes(b"{}")
        present = self._bound(root)
        pins = {baseline.pin_identity, changed.pin_identity, present.pin_identity}
        self.assertEqual(len(pins), 3)
        self.assertNotIn(None, pins)

    def test_manifest_changed_during_the_run_is_unknown(self) -> None:
        root = _project(self.base, {_QUEUE: _CLEAN})
        manifest = root / "literate.project.json"
        original = self.toolchain.observed_execution
        calls = []

        def mutate_after_first(_self, *arguments, **keywords):
            calls.append(None)
            result = original(*arguments, **keywords)
            if len(calls) == 1:
                manifest.write_bytes(manifest.read_bytes() + b"\n")
            return result

        with patch.object(
            type(self.toolchain),
            "observed_execution",
            autospec=True,
            side_effect=mutate_after_first,
        ):
            observation = self._bound(root)
        self.assertTrue(observation.reason.startswith("project:"), observation.reason)
        self.assertIsNone(observation.pin_identity)

    def test_roadmap_changed_after_it_was_read_is_unknown(self) -> None:
        root = _project(self.base, {_QUEUE: _CLEAN})
        original = self.toolchain.observed_execution
        read = []

        def mutate_after_reads(_self, *arguments, **keywords):
            result = original(*arguments, **keywords)
            if b"docs/roadmap/active-work.md" in arguments[3] and not read:
                read.append(None)
                (root / _QUEUE).write_bytes(_CLEAN + b"\n")
            return result

        with patch.object(
            type(self.toolchain),
            "observed_execution",
            autospec=True,
            side_effect=mutate_after_reads,
        ):
            observation = self._bound(root)
        self.assertEqual(read, [None])
        self.assertEqual(observation.reason, "data_changed", observation.reason)

    def test_every_restart_must_observe_the_first_subject(self) -> None:
        root = _project(self.base, {_QUEUE: _CLEAN})
        original = self.toolchain.observed_execution
        other = self.toolchain.execution_subject(
            ["-S", "-s", "-B"],
            dict(runner.CONSTRUCTED_ENVIRONMENT),
            direct_runtime=True,
        )
        calls = []

        def different_second_subject(_self, *arguments, **keywords):
            result = original(*arguments, **keywords)
            calls.append(None)
            if len(calls) == 2:
                return python_builder_module.ObservedPythonExecution(
                    other, result.result, result.journal
                )
            return result

        with patch.object(
            type(self.toolchain),
            "observed_execution",
            autospec=True,
            side_effect=different_second_subject,
        ):
            observation = self._bound(root)
        self.assertEqual(observation.reason, "subject_changed")
        self.assertEqual(observation.child_runs, 2)

    def test_nested_entry_is_unknown(self) -> None:
        root = _project(self.base, {_QUEUE: _CLEAN})
        original = self.toolchain.observed_execution
        nested = []

        def enter_again(_self, *arguments, **keywords):
            if not nested:
                nested.append(run_bound_roadmap_unit(root, toolchain=self.toolchain))
            return original(*arguments, **keywords)

        with patch.object(
            type(self.toolchain),
            "observed_execution",
            autospec=True,
            side_effect=enter_again,
        ):
            outer = self._bound(root)
        self.assertEqual(nested[0].reason, "reentrant")
        self.assertEqual(outer.reason, "residuals_open")

    def test_deadline_expiring_mid_run_starts_no_further_child(self) -> None:
        root = _project(self.base, {_QUEUE: _CLEAN})
        original = self.toolchain.observed_execution
        now = [0.0]
        calls = []

        def advance(_self, *arguments, **keywords):
            calls.append(None)
            result = original(*arguments, **keywords)
            if len(calls) == 3:
                now[0] = 1000.0
            return result

        with patch.object(
            type(self.toolchain),
            "observed_execution",
            autospec=True,
            side_effect=advance,
        ):
            observation = self._bound(root, clock=lambda: now[0], timeout_seconds=60)
        self.assertEqual(observation.reason, "deadline_expired")
        self.assertEqual(len(calls), 3)
        self.assertEqual(observation.child_runs, 3)

    def test_deadline_expiring_in_the_first_serialization_stops_the_rest(self) -> None:
        import literate_ai.contracts as contracts

        root = _project(self.base, {_QUEUE: _CLEAN})
        now = [0.0]
        serializations = []
        original = contracts.canonical_json_bytes

        def expire_during(document):
            serializations.append(now[0])
            now[0] = 121.0
            return original(document)

        with patch.object(contracts, "canonical_json_bytes", expire_during):
            observation = self._bound(root, clock=lambda: now[0], timeout_seconds=120)
        self.assertEqual(serializations, [0.0])
        self.assertEqual(observation.reason, "deadline_expired")
        self.assertIsNone(observation.pin_identity)
        self.assertEqual(observation.documents, {})
        self.assertIsNone(observation.observed)

    def test_deadline_expiring_after_the_final_checks_builds_no_document(self) -> None:
        import literate_ai.contracts as contracts

        root = _project(self.base, {_QUEUE: _CLEAN})
        now = [0.0]
        original = runner._bound_final_checks

        def expire_after(state):
            original(state)
            now[0] = 121.0

        with (
            patch.object(runner, "_bound_final_checks", expire_after),
            patch.object(
                contracts,
                "canonical_json_bytes",
                side_effect=AssertionError("serialized after expiry"),
            ),
        ):
            observation = self._bound(root, clock=lambda: now[0], timeout_seconds=120)
        self.assertEqual(observation.reason, "deadline_expired")
        self.assertIsNone(observation.pin_identity)
        self.assertEqual(observation.documents, {})


if __name__ == "__main__":
    unittest.main()

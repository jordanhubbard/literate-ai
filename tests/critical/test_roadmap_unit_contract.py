"""Reviewed unit contract and Unknown controls for the standalone roadmap unit."""

from __future__ import annotations

import dataclasses
import hashlib
import os
import sys
import tempfile
import unittest
from pathlib import Path, PurePosixPath
from unittest.mock import patch

import literate_ai.adapters.roadmap_unit as runner
from literate_ai.adapters.roadmap_unit import (
    observe_project_roadmap_unit,
    roadmap_unit_bootstrap_digest,
    run_roadmap_unit,
)
from literate_ai.application.roadmap_unit import posix_coordinate_unsafe
from literate_ai.contracts.roadmap_unit import (
    APPROVED_BOOTSTRAP_DIGEST,
    APPROVED_UNIT_MODULES,
    CONSTRUCTED_ENVIRONMENT,
    EXPECTED_RUNTIME_FLAGS,
    ROADMAP_UNIT_CONTRACT_SCHEMA,
    roadmap_unit_contract_document,
    roadmap_unit_contract_identity,
)

PACKAGE = Path(runner.__file__).resolve().parents[1]
_LINUX = sys.platform == "linux"
_QUEUE = "docs/roadmap/active-work.md"
_CLEAN = b"### [ ] AAA-001 \xe2\x80\x94 Work\n\n- **Completion prerequisites:** none\n"


def _toolchain():
    from literate_ai.adapters.builders.python import discover_python_toolchain

    return discover_python_toolchain({}, pinned_command=(sys.executable,))


def _expired_after_entry():
    """A clock at 100 on entry and 102 afterwards, as after module pinning."""

    readings = iter((100.0,))
    return lambda: next(readings, 102.0)


def _copy_unit(target: Path) -> Path:
    for approved in APPROVED_UNIT_MODULES:
        destination = target / approved.relative_path
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_bytes((PACKAGE / approved.relative_path).read_bytes())
    return target


class RoadmapUnitContractTests(unittest.TestCase):
    def test_contract_names_the_current_reviewed_bytes(self):
        # A unit or bootstrap edit must fail here until the contract is re-reviewed.
        for approved in APPROVED_UNIT_MODULES:
            with self.subTest(module=approved.name):
                content = (PACKAGE / approved.relative_path).read_bytes()
                self.assertEqual(
                    f"sha256:{hashlib.sha256(content).hexdigest()}", approved.digest
                )
                self.assertEqual(
                    approved.relative_path,
                    approved.name.removeprefix("literate_ai.").replace(".", "/")
                    + ".py",
                )
        self.assertEqual(roadmap_unit_bootstrap_digest(), APPROVED_BOOTSTRAP_DIGEST)

    def test_contract_document_is_closed_and_identified(self):
        document = roadmap_unit_contract_document()
        self.assertEqual(document["schema"], ROADMAP_UNIT_CONTRACT_SCHEMA)
        self.assertEqual(
            [item["name"] for item in document["modules"]],
            [item.name for item in APPROVED_UNIT_MODULES],
        )
        self.assertTrue(document["extension_modules_refused"])
        self.assertIn("no sandbox", " ".join(document["not_claimed"]))
        self.assertTrue(roadmap_unit_contract_identity().startswith("sha256:"))
        # No ambient variable belongs to the constructed environment.
        self.assertFalse(
            {"PATH", "HOME", "TMPDIR", "PYTHONPATH"}
            & dict(CONSTRUCTED_ENVIRONMENT).keys()
        )

    def test_posix_string_check_equals_pure_posix_path(self):
        coordinates = (
            "",
            ".",
            "..",
            "/",
            "//a",
            "///a",
            "a",
            "a/",
            "a//b",
            "./a",
            "a/./b",
            "a/..",
            "a/../b",
            "../a",
            "...",
            "a/...",
            "..a",
            "a..",
            "a/..b",
            "..\\a",
            "a\\..\\b",
            "C:/a",
            "C:\\a",
            " /a",
            "a/ ..",
            "a/.. ",
            "\x00/..",
            "\u2024\u2024",
        )
        for coordinate in coordinates:
            with self.subTest(coordinate=coordinate):
                path = PurePosixPath(coordinate)
                self.assertEqual(
                    posix_coordinate_unsafe(coordinate),
                    path.is_absolute() or ".." in path.parts,
                )


class RoadmapUnitParentCheckTests(unittest.TestCase):
    def test_inventory_rejects_parent_packages_extensions_and_missing_units(self):
        served = [[item.name, "served", None] for item in APPROVED_UNIT_MODULES]
        self.assertIsNone(runner._inventory_reason({"modules": served})[1])
        cases = (
            ("parent_package_present", [*served, ["literate_ai", "none", None]]),
            (
                "parent_package_present",
                [*served, ["literate_ai.application", "none", None]],
            ),
            ("extension_module_loaded", [*served, ["_json", "extension", "/x.so"]]),
            ("served_modules_mismatch", served[:-1]),
            ("child_protocol", [*served, ["bad"]]),
        )
        for reason, inventory in cases:
            with self.subTest(reason=reason):
                self.assertEqual(
                    runner._inventory_reason({"modules": inventory})[1], reason
                )

    def test_runtime_checks_flags_and_exact_environment(self):
        toolchain = dataclasses.make_dataclass(
            "Toolchain", [("version", str), ("cache_tag", str)]
        )("3.x", "tag")
        good = {
            "runtime": {
                "version": "3.x",
                "cache_tag": "tag",
                "flags": dict(EXPECTED_RUNTIME_FLAGS),
            },
            "environment": sorted([k, v] for k, v in CONSTRUCTED_ENVIRONMENT),
        }
        self.assertIsNone(runner._runtime_reason(good, toolchain))
        flags = dict(EXPECTED_RUNTIME_FLAGS, hash_randomization=1)
        self.assertEqual(
            runner._runtime_reason(
                {**good, "runtime": {**good["runtime"], "flags": flags}}, toolchain
            ),
            "runtime_flags_mismatch",
        )
        self.assertEqual(
            runner._runtime_reason(
                {**good, "environment": [*good["environment"], ["HOME", "/h"]]},
                toolchain,
            ),
            "environment_mismatch",
        )


@unittest.skipUnless(_LINUX, "the standalone unit is a restricted Linux form")
class RoadmapUnitUnknownControlTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.toolchain = _toolchain()

    def run_unit(self, files=None, **keywords):
        files = {_QUEUE: _CLEAN} if files is None else files
        keywords.setdefault("toolchain", self.toolchain)
        return run_roadmap_unit(
            files.get, framework_directory=None, prefetch=None, **keywords
        )

    def test_approved_unit_observes_a_pass(self):
        observation = self.run_unit()
        self.assertFalse(observation.unknown, observation.to_dict())
        self.assertEqual(observation.outcome.status, "pass")
        self.assertEqual(
            observation.reads, (("literate.release.json", False), (_QUEUE, True))
        )
        kinds = {name: kind for name, kind, _ in observation.loaded_modules}
        self.assertNotIn("literate_ai", kinds)
        self.assertNotIn("literate_ai.application", kinds)
        self.assertNotIn("extension", kinds.values())
        for approved in APPROVED_UNIT_MODULES:
            self.assertEqual(kinds[approved.name], "served")

    def test_unapproved_module_bytes_are_unknown(self):
        with tempfile.TemporaryDirectory() as raw:
            root = _copy_unit(Path(raw).resolve())
            path = root / "application/roadmap_paths.py"
            path.write_bytes(path.read_bytes() + b"\n")
            observation = self.run_unit(package_root=root)
        self.assertTrue(observation.unknown)
        self.assertEqual(
            observation.reason,
            "unit_module_unapproved:literate_ai.application.roadmap_paths",
        )
        self.assertEqual(observation.child_runs, 0)

    def test_missing_or_linked_module_is_unknown(self):
        with tempfile.TemporaryDirectory() as raw:
            root = _copy_unit(Path(raw).resolve())
            path = root / "application/roadmap_unit.py"
            moved = root / "elsewhere.py"
            path.rename(moved)
            os.symlink(moved, path)
            observation = self.run_unit(package_root=root)
        self.assertTrue(observation.unknown)
        self.assertTrue(observation.reason.startswith("unit_module_unavailable:"))

    def test_module_changed_during_the_run_is_unknown(self):
        with tempfile.TemporaryDirectory() as raw:
            root = _copy_unit(Path(raw).resolve())
            path = root / "application/roadmap_dependencies.py"

            def read(relative):
                path.write_bytes(path.read_bytes() + b"# drift\n")
                return {_QUEUE: _CLEAN}.get(relative)

            observation = run_roadmap_unit(
                read,
                framework_directory=None,
                package_root=root,
                toolchain=self.toolchain,
            )
        self.assertTrue(observation.unknown)
        self.assertTrue(observation.reason.startswith("unit_module_changed:"))

    def test_unapproved_bootstrap_is_unknown(self):
        with patch.object(
            runner, "ROADMAP_UNIT_BOOTSTRAP", runner.ROADMAP_UNIT_BOOTSTRAP + "\n"
        ):
            observation = self.run_unit()
        self.assertEqual(observation.reason, "bootstrap_unapproved")

    def test_other_platform_is_unknown(self):
        with patch.object(sys, "platform", "darwin"):
            observation = self.run_unit()
        self.assertEqual(observation.reason, "unsupported_platform")

    def test_injected_child_environment_is_unknown(self):
        with patch("literate_ai.diagnostics.verbose_enabled", return_value=True):
            observation = self.run_unit()
        self.assertEqual(observation.reason, "environment_mismatch")

    def test_different_runtime_is_unknown(self):
        toolchain = dataclasses.replace(self.toolchain, version="3.0.0 (other)")
        observation = self.run_unit(toolchain=toolchain)
        self.assertEqual(observation.reason, "runtime_mismatch")

    def test_non_string_coordinate_is_unknown(self):
        files = {
            "literate.release.json": b'{"contributions": {"roadmap_goal_manifest": 5}}'
        }
        observation = self.run_unit(files)
        self.assertEqual(observation.reason, "unit_unsupported:non_string_coordinate")

    def test_one_deadline_bounds_every_restart(self):
        """Restarts share one deadline; each child gets only what remains."""

        import literate_ai.adapters.builders._process as process

        now = [1000.0]
        grants = []
        original = process.run_bounded_process

        def spy(command, **keywords):
            grants.append(
                (keywords["timeout_seconds"], keywords["deadline_monotonic"], now[0])
            )
            return original(command, **keywords)

        files = {
            "literate.release.json": (
                b'{"contributions": {"roadmap_goal_manifest": "goals.json"}}'
            ),
            "goals.json": b'{"roadmap": "custom.md", "releases": {}}',
            "custom.md": _CLEAN,
        }

        def read(relative):
            now[0] += 40.0  # each served coordinate costs 40 s of the budget
            return files.get(relative)

        with patch.object(process, "run_bounded_process", spy):
            observation = run_roadmap_unit(
                read,
                framework_directory=None,
                toolchain=self.toolchain,
                timeout_seconds=100.0,
                clock=lambda: now[0],
            )
        # Four reads would need five children; the budget allows only three.
        self.assertEqual(observation.reason, "deadline_expired")
        self.assertEqual(observation.child_runs, 3)
        self.assertEqual([grant for grant, _, _ in grants], [100.0, 60.0, 20.0])
        for grant, deadline, launched in grants:
            self.assertEqual(deadline, 1100.0)
            self.assertEqual(grant, deadline - launched)
        # A reset per child would have granted 100 s three times.
        self.assertLessEqual(
            max(launched + grant for grant, _, launched in grants), 1100.0
        )

    def test_total_wall_time_stays_within_the_call_budget(self):
        import time

        def read(relative):
            time.sleep(0.6)
            return {_QUEUE: _CLEAN}.get(relative)

        started = time.monotonic()
        observation = run_roadmap_unit(
            read,
            framework_directory=None,
            additional_queue="extra.md",
            toolchain=self.toolchain,
            timeout_seconds=1.0,
        )
        elapsed = time.monotonic() - started
        self.assertTrue(observation.unknown)
        self.assertIn(
            observation.reason,
            {"deadline_expired", "child_process:roadmap_unit.child_timeout"},
        )
        # Bound: the budget, one in-flight read and process teardown.
        self.assertLess(elapsed, 1.0 + 0.6 + 1.5)

    def test_budget_spent_before_discovery_is_unknown_without_any_process(self):
        import literate_ai.adapters.builders._process as process

        with (
            patch.object(runner, "_default_toolchain") as discovery,
            patch.object(process, "run_bounded_process") as child,
        ):
            observation = run_roadmap_unit(
                {}.get,
                framework_directory=None,
                timeout_seconds=1.0,
                clock=_expired_after_entry(),
            )
        self.assertEqual(observation.reason, "deadline_expired")
        self.assertEqual(observation.child_runs, 0)
        discovery.assert_not_called()
        child.assert_not_called()

    def test_budget_spent_before_real_discovery_is_unknown_not_an_error(self):
        # Unmocked default discovery: an expired budget must never reach it.
        observation = run_roadmap_unit(
            {}.get,
            framework_directory=None,
            timeout_seconds=1.0,
            clock=_expired_after_entry(),
        )
        self.assertEqual(observation.reason, "deadline_expired")
        self.assertEqual(observation.child_runs, 0)

    def test_non_positive_budget_is_refused(self):
        with self.assertRaises(ValueError):
            run_roadmap_unit({}.get, framework_directory=None, timeout_seconds=0)

    def test_owned_working_directory_is_removed(self):
        created = []
        original = tempfile.mkdtemp

        def mkdtemp(*arguments, **keywords):
            created.append(original(*arguments, **keywords))
            return created[-1]

        with patch.object(runner.tempfile, "mkdtemp", mkdtemp):
            observation = self.run_unit()
        self.assertFalse(observation.unknown)
        self.assertEqual(len(created), 1)
        self.assertFalse(Path(created[0]).exists())

    def test_symlinked_roadmap_is_unknown_not_absent(self):
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw).resolve()
            (root / "docs/roadmap").mkdir(parents=True)
            (root / "real.md").write_bytes(_CLEAN)
            os.symlink(root / "real.md", root / _QUEUE)
            observation, identity = observe_project_roadmap_unit(
                root, toolchain=self.toolchain
            )
        self.assertTrue(observation.unknown)
        self.assertTrue(observation.reason.startswith("read_refused:"))
        self.assertIsNone(identity)

    def test_non_directory_ancestor_is_unknown_not_absent(self):
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw).resolve()
            (root / "docs").write_bytes(b"not a directory")
            observation, _ = observe_project_roadmap_unit(
                root, toolchain=self.toolchain
            )
        self.assertTrue(observation.unknown)
        self.assertTrue(observation.reason.startswith("read_refused:"))

    def test_wrapper_tails_never_observe_after_the_original_expiry(self):
        # Codex counter (codex-r2-roadmap-wrapper-final-deadline-counter.json):
        # real children, a valid _CLEAN queue, and the clock passing the
        # ORIGINAL expiry (160) in each wrapper tail. Every case refuses.
        from literate_ai.projects import PinnedInputClosure

        now = [100.0]

        def clock():
            return now[0]

        original_fresh = runner.run_fresh_unit
        original_identity = PinnedInputClosure.identity.fget
        original_unit = runner.run_roadmap_unit
        original_context = runner._framework_directory

        def fresh_then_expire(*arguments, **keywords):
            run = original_fresh(*arguments, **keywords)
            now[0] = 1000.0
            return run

        def identity_then_expire(closure):
            value = original_identity(closure)
            now[0] = 1000.0
            return value

        def unit_then_expire(*arguments, **keywords):
            observation = original_unit(*arguments, **keywords)
            now[0] = 1000.0
            return observation

        def context_then_expire(root):
            value = original_context(root)
            now[0] = 1000.0
            return value

        cases = {
            "run after the shared loop": (
                patch.object(runner, "run_fresh_unit", fresh_then_expire),
                False,
            ),
            "run during the module identity": (
                patch.object(
                    PinnedInputClosure, "identity", property(identity_then_expire)
                ),
                False,
            ),
            "observe after the unit": (
                patch.object(runner, "run_roadmap_unit", unit_then_expire),
                True,
            ),
            "observe during the context capture": (
                patch.object(runner, "_framework_directory", context_then_expire),
                True,
            ),
        }
        for name, (patcher, observe) in cases.items():
            with self.subTest(case=name), tempfile.TemporaryDirectory() as raw:
                now[0] = 100.0
                root = Path(raw).resolve()
                queue = root / _QUEUE
                queue.parent.mkdir(parents=True)
                queue.write_bytes(_CLEAN)
                with patcher:
                    if observe:
                        observation, identity = observe_project_roadmap_unit(
                            root,
                            toolchain=self.toolchain,
                            clock=clock,
                            deadline_monotonic=160.0,
                        )
                        self.assertIsNone(identity)
                    else:
                        observation = self.run_unit(
                            clock=clock, deadline_monotonic=160.0
                        )
                self.assertTrue(observation.unknown, name)
                self.assertEqual(observation.reason, "deadline_expired")

    def test_data_changed_before_close_is_unknown(self):
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw).resolve()
            queue = root / _QUEUE
            queue.parent.mkdir(parents=True)
            queue.write_bytes(_CLEAN)
            original = runner.run_roadmap_unit

            def mutate_after(*arguments, **keywords):
                observation = original(*arguments, **keywords)
                queue.write_bytes(_CLEAN + b"\n")
                return observation

            with patch.object(runner, "run_roadmap_unit", mutate_after):
                observation, identity = observe_project_roadmap_unit(
                    root, toolchain=self.toolchain
                )
        self.assertTrue(observation.unknown)
        self.assertTrue(observation.reason.startswith("data_changed:"))
        self.assertIsNone(identity)

    def test_absence_appearing_before_close_is_unknown(self):
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw).resolve()
            queue = root / _QUEUE
            queue.parent.mkdir(parents=True)
            queue.write_bytes(_CLEAN)
            original = runner.run_roadmap_unit

            def create_policy(*arguments, **keywords):
                observation = original(*arguments, **keywords)
                (root / "literate.release.json").write_bytes(b"{}")
                return observation

            with patch.object(runner, "run_roadmap_unit", create_policy):
                observation, _ = observe_project_roadmap_unit(
                    root, toolchain=self.toolchain
                )
        self.assertTrue(observation.unknown)
        self.assertTrue(observation.reason.startswith("data_changed:"))


if __name__ == "__main__":
    unittest.main()

"""The `litai update` layout envelope (PROJECT-LAYOUT-001 S9, §6-§7).

Exact closure equality, reverse compensation through the real metadata owner,
the committed archival boundary, crash recovery and the framework
self-authoring exclusion. The metadata owner is real; a second owner is an
injected composition step that records calls only.
"""

from __future__ import annotations

import os
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from literate_ai.adapters import project_layout_update as composer
from literate_ai.adapters.project_layout_migration import ROOT_COORDINATION
from literate_ai.adapters.project_layout_planning import ProjectLayoutPlanError
from literate_ai.adapters.project_layout_update_envelope import archived_envelope_path
from literate_ai.adapters.project_scaffold_placement import ScaffoldLayout
from tests.support.fixtures_test_repository_initialization_e2e import initialize_root
from tests.support.legacy_131_projects import framework_self_authoring_checkout

_REFERENCE = "docs/user/project-layout.md"
_DECISIONS = {"rewrite_reference": (_REFERENCE,)}


def census(root: Path) -> dict:
    result = {}
    for directory, names, files in os.walk(root):
        for name in (*names, *files):
            path = Path(directory) / name
            value = path.lstat()
            result[path.relative_to(root).as_posix()] = (
                value.st_mode,
                value.st_ino,
                path.read_bytes() if path.is_file() and not path.is_symlink() else None,
            )
    return result


class InjectedStep(composer.OwnerStep):
    """A successor owner that records calls; it writes no project file."""

    name = "injected"

    def __init__(self):
        self.effect = "planned"
        self.wrote = False
        self.calls = []

    def plan(self, root, decisions):
        effects = ({"kind": "edit", "path": "x", "after": self.effect, "proof": "P2"},)
        return composer.StepPlan(self.name, "sha256:" + "1" * 64, effects)

    def apply(self, root, plan, decisions):
        self.calls.append("apply")
        self.wrote = True
        return {}

    def applied(self, root, identity):
        return self.wrote

    def compensate(self, root, identity):
        self.calls.append("compensate")
        self.wrote = False
        return {}

    def archive(self, root, identity):
        self.calls.append("archive")
        return {}


def passing_audit(root, *, held=()):
    return ()


@unittest.skipUnless(os.name == "posix", "exclusive migration POSIX writers")
class ComposerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temporary = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temporary.cleanup)
        cls.template = Path(temporary.name).resolve() / "template"
        initialize_root(cls.template, _layout=ScaffoldLayout.LEGACY_ROOT_FIXTURE)

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve() / "project"
        shutil.copytree(self.template, self.root)
        self.manifest = (self.root / "literate.project.json").read_bytes()
        self.injected = InjectedStep()
        self.steps = (composer.MetadataStep(), self.injected)

    def plan(self):
        return composer.plan_update_layout(self.root, _DECISIONS, steps=self.steps)

    def apply(self, plan, **options):
        return composer.apply_update_layout(
            self.root,
            plan["update_plan_identity"],
            _DECISIONS,
            steps=self.steps,
            **options,
        )

    def assert_restored(self):
        self.assertEqual(
            (self.root / "literate.project.json").read_bytes(), self.manifest
        )
        self.assertFalse((self.root / "litai").exists())

    def test_legacy_plan_is_owner_planned_stable_and_writes_nothing(self):
        before = census(self.root)
        first = composer.plan_update_layout(self.root, _DECISIONS)
        second = composer.plan_update_layout(self.root / "docs", _DECISIONS)
        self.assertEqual(first, second)
        self.assertEqual(first["state"], composer.LEGACY)
        self.assertEqual([row["owner"] for row in first["steps"]], ["metadata"])
        # Owners without predecessor-bound planning stay typed blockers; the
        # plan is never applicable on a partial closure.
        self.assertFalse(first["applicable"])
        self.assertIn(
            "project.layout.owner_planning_pending",
            {row["code"] for row in first["blockers"]},
        )
        self.assertEqual(census(self.root), before)

    def test_blocked_plan_refuses_before_any_write(self):
        plan = composer.plan_update_layout(self.root, _DECISIONS)
        before = census(self.root)
        with self.assertRaises(ProjectLayoutPlanError) as raised:
            composer.apply_update_layout(
                self.root, plan["update_plan_identity"], _DECISIONS
            )
        self.assertEqual(raised.exception.code, "project.layout.plan_blocked")
        self.assertEqual(
            {k: v for k, v in census(self.root).items() if "write.lock" not in k},
            {k: v for k, v in before.items() if "write.lock" not in k}
            | {
                k: v
                for k, v in census(self.root).items()
                if k.startswith(".litai-locks")
            },
        )

    def test_stale_identity_refuses_before_any_write(self):
        plan = self.plan()
        with self.assertRaises(ProjectLayoutPlanError) as raised:
            composer.apply_update_layout(
                self.root, "sha256:" + "0" * 64, _DECISIONS, steps=self.steps
            )
        self.assertEqual(raised.exception.code, "project.layout.plan_stale")
        self.assertTrue(plan["applicable"])
        self.assertFalse(os.path.lexists(self.root / ROOT_COORDINATION))

    def test_changed_successor_closure_compensates_through_metadata(self):
        plan = self.plan()

        def change(owner):
            if owner == "metadata":
                self.injected.effect = "changed"

        result = self.apply(plan, after_step=change, audit=passing_audit)
        self.assertEqual(result["status"], "compensated")
        self.assertEqual(result["exit_status"], 1)
        self.assertEqual(result["error"]["code"], "project.layout.closure_changed")
        self.assertEqual(self.injected.calls, [])  # refused before it wrote
        self.assertEqual(
            [row["status"] for row in result["compensation"]],
            ["refused_before_write", "compensated"],
        )
        self.assert_restored()
        self.assertFalse(result["full_containment"])
        self.assertTrue(result["retained"])  # rolled-back journal + envelope

    def test_audit_failure_compensates_in_reverse(self):
        plan = self.plan()
        result = self.apply(plan)  # the real audit: framework files remain
        self.assertEqual(
            result["error"]["code"], "project.layout.containment_incomplete"
        )
        self.assertEqual(self.injected.calls, ["apply", "compensate"])
        self.assert_restored()
        self.assertEqual(
            composer.detect_layout_state(self.root).state,
            composer.RECOVERY_REQUIRED,
        )

    def test_success_archives_every_journal_and_leaves_no_root_coordinate(self):
        plan = self.plan()
        result = self.apply(plan, audit=passing_audit)
        self.assertEqual(result["status"], "applied")
        self.assertEqual(result["exit_status"], 0)
        self.assertEqual(self.injected.calls, ["apply", "archive"])
        self.assertFalse(os.path.lexists(self.root / ROOT_COORDINATION))
        self.assertTrue(
            archived_envelope_path(self.root, result["envelope_identity"]).is_dir()
        )
        self.assertFalse(result["qualification"])

    def test_crash_after_commit_never_compensates_and_recovery_archives(self):
        plan = self.plan()

        class Crash(BaseException):
            pass

        def crash(owner):
            if owner == "committed":
                raise Crash

        with self.assertRaises(Crash):
            self.apply(plan, after_step=crash, audit=passing_audit)
        state = composer.detect_layout_state(self.root)
        self.assertEqual(state.state, composer.RECOVERY_REQUIRED)
        self.assertIn("committed", state.reasons[0])
        # A crash between the metadata archive and the envelope archive.
        from literate_ai.adapters import project_layout_update_envelope as envelope

        original = envelope.archive_envelope
        with patch.object(envelope, "archive_envelope", side_effect=Crash):
            with self.assertRaises(Crash):
                composer.recover_update_layout(
                    self.root, plan["update_plan_identity"], steps=self.steps
                )
        result = composer.recover_update_layout(
            self.root, plan["update_plan_identity"], steps=self.steps
        )
        self.assertIs(envelope.archive_envelope, original)
        self.assertEqual(result["status"], "applied")
        self.assertNotIn("compensate", self.injected.calls)
        self.assertTrue((self.root / "litai/literate.project.json").is_file())
        self.assertFalse(os.path.lexists(self.root / ROOT_COORDINATION))

    def test_crash_inside_the_envelope_is_recovered_by_compensation(self):
        plan = self.plan()

        class Crash(BaseException):
            pass

        def crash(owner):
            if owner == "metadata":
                raise Crash

        with self.assertRaises(Crash):
            self.apply(plan, after_step=crash, audit=passing_audit)
        self.assertEqual(
            composer.detect_layout_state(self.root).state,
            composer.RECOVERY_REQUIRED,
        )
        with self.assertRaises(ProjectLayoutPlanError):
            composer.recover_update_layout(
                self.root, "sha256:" + "0" * 64, steps=self.steps
            )
        result = composer.recover_update_layout(
            self.root, plan["update_plan_identity"], steps=self.steps
        )
        self.assertEqual(result["status"], "compensated")
        self.assertEqual(result["exit_status"], 1)
        self.assert_restored()


class SelfAuthoringExclusionTests(unittest.TestCase):
    def test_framework_checkout_is_not_derived_and_untouched(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = framework_self_authoring_checkout(Path(temporary.name).resolve())
        before = census(root)
        state = composer.detect_layout_state(root)
        self.assertEqual(state.state, composer.NOT_DERIVED)
        plan = composer.plan_update_layout(root)
        self.assertEqual(plan["steps"], [])
        self.assertFalse(plan["applicable"])
        self.assertEqual(census(root), before)


if __name__ == "__main__":
    unittest.main()

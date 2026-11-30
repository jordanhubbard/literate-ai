"""Project-scoped metadata journals for Git-subdirectory and no-Git projects.

PROJECT-LAYOUT-001 S5 (G5): one canonical root dot-coordinate, prefix-scoped
Git guards, native root custody without Git, and history archival.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from literate_ai.adapters.project_layout_migration import (
    ROOT_COORDINATION,
    apply_legacy_layout_migration,
    archive_completed_migration,
    history_path,
    layout_coordination,
    plan_legacy_layout_migration,
    recover_legacy_layout_migration,
)
from literate_ai.adapters.project_layout_planning import ProjectLayoutPlanError
from literate_ai.adapters.project_scaffold_placement import ScaffoldLayout
from tests.critical.test_update_layout_generated_admission import commit_fixture
from tests.support.fixtures_test_repository_initialization_e2e import initialize_root

_REFERENCE = "docs/user/project-layout.md"


@unittest.skipUnless(os.name == "posix", "exclusive migration POSIX writers")
class ProjectScopedJournalTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temporary = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temporary.cleanup)
        cls.template = Path(temporary.name).resolve() / "template"
        initialize_root(cls.template, _layout=ScaffoldLayout.LEGACY_ROOT_FIXTURE)

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.base = Path(temporary.name).resolve()

    def no_git(self) -> Path:
        root = self.base / "project"
        shutil.copytree(self.template, root)
        return root

    def subdirectory(self) -> tuple[Path, Path]:
        outer = self.base / "monorepo"
        root = outer / "services/project"
        shutil.copytree(self.template, root)
        (outer / "sibling").mkdir()
        (outer / "sibling/data.txt").write_text("sibling\n")
        commit_fixture(outer)
        return outer, root

    def plan(self, root):
        return plan_legacy_layout_migration(
            root, (_REFERENCE,), place_forward_skills=False
        )

    def apply(self, root, plan):
        return apply_legacy_layout_migration(
            root,
            plan["plan_identity"],
            acknowledge=True,
            references=(_REFERENCE,),
            place_forward_skills=False,
        )

    def test_no_git_journal_uses_the_root_coordinate_and_archives(self):
        root = self.no_git()
        before = sorted(os.listdir(root))
        plan = self.plan(root)
        self.assertEqual(plan["coordination_scope"], "no-git")
        self.assertIsNone(plan["git_state"])
        self.assertEqual(sorted(os.listdir(root)), before, "planning wrote")
        self.apply(root, plan)
        coordination = layout_coordination(root)
        self.assertEqual(coordination.container, root / ROOT_COORDINATION)
        self.assertTrue((coordination.journal / "completed").is_file())
        self.assertEqual(
            sorted(
                name for name in os.listdir(root) if name.startswith(".literate-layout")
            ),
            [ROOT_COORDINATION],
        )
        result = archive_completed_migration(root, plan["plan_identity"])
        self.assertEqual(result["retained_coordination"], [])
        self.assertFalse(os.path.lexists(root / ROOT_COORDINATION))
        archived = history_path(root, plan["plan_identity"])
        self.assertTrue((archived / "intent.json").is_file())
        # Idempotent across a crash after the move: validated where it is.
        self.assertEqual(
            archive_completed_migration(root, plan["plan_identity"])["journal"],
            str(archived),
        )

    def test_no_git_recovery_restores_and_retains_the_rolled_back_journal(self):
        root = self.no_git()
        manifest = (root / "literate.project.json").read_bytes()
        plan = self.plan(root)
        self.apply(root, plan)
        recover_legacy_layout_migration(root, plan["plan_identity"], acknowledge=True)
        self.assertEqual((root / "literate.project.json").read_bytes(), manifest)
        self.assertFalse((root / "litai").exists())
        retained = os.listdir(root / ROOT_COORDINATION)
        self.assertEqual(len(retained), 1)
        self.assertTrue(retained[0].startswith("rolled-back-"))
        # A retained rollback archive does not block a fresh placement.
        plan = self.plan(root)
        self.apply(root, plan)
        result = archive_completed_migration(root, plan["plan_identity"])
        self.assertEqual(
            result["retained_coordination"], [f"{ROOT_COORDINATION}/{retained[0]}"]
        )

    def test_foreign_root_coordinate_refuses_before_any_write(self):
        root = self.no_git()
        (root / ROOT_COORDINATION).mkdir(mode=0o700)
        (root / ROOT_COORDINATION / "foreign").write_text("keep\n")
        plan = self.plan(root)
        with self.assertRaises(ProjectLayoutPlanError) as raised:
            self.apply(root, plan)
        self.assertEqual(raised.exception.code, "project.layout.recovery_pending")
        self.assertTrue((root / "literate.project.json").is_file())
        self.assertEqual((root / ROOT_COORDINATION / "foreign").read_text(), "keep\n")

    def test_git_subdirectory_is_prefix_scoped(self):
        outer, root = self.subdirectory()
        plan = self.plan(root)
        self.assertEqual(plan["coordination_scope"], "git-subdirectory")
        # Unrelated sibling index activity does not stale the plan ...
        (outer / "sibling/data.txt").write_text("changed sibling\n")
        subprocess.run(["git", "-C", str(outer), "add", "sibling"], check=True)
        self.assertEqual(self.plan(root)["plan_identity"], plan["plan_identity"])
        self.apply(root, plan)
        coordination = layout_coordination(root)
        self.assertEqual(coordination.container, root / ROOT_COORDINATION)
        self.assertFalse((outer / ".git" / "literate-layout-migration").exists())
        archive_completed_migration(root, plan["plan_identity"])
        self.assertFalse(os.path.lexists(root / ROOT_COORDINATION))
        self.assertEqual((outer / "sibling/data.txt").read_text(), "changed sibling\n")

    def test_git_subdirectory_prefix_index_change_stales_the_plan(self):
        outer, root = self.subdirectory()
        plan = self.plan(root)
        (root / "docs/user/getting-started.md").write_text("changed\n")
        subprocess.run(["git", "-C", str(root), "add", "docs"], check=True)
        with self.assertRaises(ProjectLayoutPlanError) as raised:
            self.apply(root, plan)
        self.assertEqual(raised.exception.code, "project.layout.plan_stale")
        self.assertFalse(os.path.lexists(root / ROOT_COORDINATION / "journal"))


if __name__ == "__main__":
    unittest.main()

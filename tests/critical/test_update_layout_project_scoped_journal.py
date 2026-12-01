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
from contextlib import contextmanager
from pathlib import Path
from unittest.mock import patch

from literate_ai.adapters import project_layout_migration as migration
from literate_ai.adapters.lifecycle_lock import hold_project_lifecycle_lock
from literate_ai.adapters.project_layout_migration import (
    ROOT_COORDINATION,
    apply_legacy_layout_migration,
    archive_completed_migration,
    archive_root_coordination,
    history_path,
    layout_coordination,
    plan_legacy_layout_migration,
    recover_legacy_layout_migration,
)
from literate_ai.adapters.project_layout_planning import ProjectLayoutPlanError
from literate_ai.adapters.project_layout_update_envelope import (
    archive_envelope,
    mark_envelope,
    publish_envelope,
)
from literate_ai.adapters.project_scaffold_placement import ScaffoldLayout
from literate_ai.projects import ProjectConfigurationStore
from tests.critical.test_update_layout_generated_admission import commit_fixture
from tests.support.fixtures_test_repository_initialization_e2e import initialize_root

_REFERENCE = "docs/user/project-layout.md"


@contextmanager
def committed(root: Path, identity: str):
    """Live typed owner context plus a committed envelope naming the step."""
    with ProjectConfigurationStore.layout_lock(root):
        with hold_project_lifecycle_lock(root, operation="layout.test"):
            coordination = layout_coordination(root)
            envelope = publish_envelope(
                coordination,
                {
                    "pending_qualification": [],
                    "project": str(root),
                    "update_plan_identity": identity,
                    "steps": [{"owner": "metadata", "plan_identity": identity}],
                },
            )
            mark_envelope(coordination, root, "committed")
            yield coordination, envelope


def archive_all(root: Path, identity: str) -> dict:
    with committed(root, identity) as (coordination, envelope):
        archive_completed_migration(root, identity)
        archive_envelope(coordination, root, envelope["identity"])
        return archive_root_coordination(root, identity, envelope["identity"])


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
        with self.assertRaises(ProjectLayoutPlanError) as raised:
            # No live owner context and no committed envelope: refused.
            archive_completed_migration(root, plan["plan_identity"])
        self.assertEqual(raised.exception.code, "project.layout.recovery_conflict")
        result = archive_all(root, plan["plan_identity"])
        self.assertEqual(result["histories"], [])
        self.assertFalse(os.path.lexists(root / ROOT_COORDINATION))
        archived = history_path(root, plan["plan_identity"])
        self.assertTrue((archived / "intent.json").is_file())
        self.assertTrue(Path(result["archived"]).is_dir())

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
        # A validated retained rollback archive does not block a fresh
        # placement, and successful completion preserves it under history.
        plan = self.plan(root)
        self.apply(root, plan)
        result = archive_all(root, plan["plan_identity"])
        self.assertEqual(result["histories"], [f"{ROOT_COORDINATION}/{retained[0]}"])
        self.assertFalse(os.path.lexists(root / ROOT_COORDINATION))
        self.assertTrue(
            (Path(result["archived"]) / retained[0] / "rolled-back").is_file()
        )

    def test_name_prefix_alone_never_admits_a_retained_entry(self):
        root = self.no_git()
        (root / ROOT_COORDINATION).mkdir(mode=0o700)
        (root / ROOT_COORDINATION / "rolled-back-1").mkdir()
        plan = self.plan(root)
        with self.assertRaises(ProjectLayoutPlanError) as raised:
            self.apply(root, plan)
        self.assertEqual(raised.exception.code, "project.layout.recovery_pending")
        self.assertTrue((root / "literate.project.json").is_file())

    def test_replaced_root_coordinate_is_refused_and_preserved(self):
        root = self.no_git()
        plan = self.plan(root)
        self.apply(root, plan)
        container = root / ROOT_COORDINATION
        moved_aside = root / "original-coordinate"
        original_validation = migration._require_owned_container

        def replace_after_validation(coordination):
            names = original_validation(coordination)
            os.rename(container, moved_aside)
            container.mkdir(mode=0o700)
            return names

        with committed(root, plan["plan_identity"]) as (coordination, envelope):
            archive_completed_migration(root, plan["plan_identity"])
            archive_envelope(coordination, root, envelope["identity"])
            with patch.object(
                migration, "_require_owned_container", replace_after_validation
            ):
                with self.assertRaises(ProjectLayoutPlanError) as raised:
                    archive_root_coordination(
                        root, plan["plan_identity"], envelope["identity"]
                    )
        self.assertEqual(raised.exception.code, "project.layout.recovery_conflict")
        # Neither the replacement nor the original was removed.
        self.assertTrue(container.is_dir())
        self.assertTrue(moved_aside.is_dir())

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
        archive_all(root, plan["plan_identity"])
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

    def test_weak_rolled_back_record_is_not_admitted(self):
        """Codex counter: schema + project + identity alone is not a journal."""
        from literate_ai.contracts import canonical_identity, canonical_json_bytes

        root = self.no_git()
        container = root / ROOT_COORDINATION
        container.mkdir(mode=0o700)
        weak = container / "placeholder"
        weak.mkdir()
        intent = {
            "schema": migration.JOURNAL_SCHEMA,
            "plan": {"project": str(root)},
        }
        intent["identity"] = canonical_identity(intent).uri
        (weak / "intent.json").write_bytes(canonical_json_bytes(intent))
        (weak / "rolled-back").write_bytes(b"rolled back\n")
        weak.rename(container / f"rolled-back-{weak.stat().st_ino}")
        plan = self.plan(root)
        with self.assertRaises(ProjectLayoutPlanError) as raised:
            self.apply(root, plan)
        self.assertEqual(raised.exception.code, "project.layout.recovery_pending")

    def test_archived_envelope_step_change_is_refused(self):
        """Codex counter: a changed step under the old identity and marker."""
        import json

        from literate_ai.adapters.project_layout_update_envelope import (
            archived_envelope_path,
            require_archived_committed_step,
        )

        root = self.no_git()
        plan = self.plan(root)
        self.apply(root, plan)
        identity = plan["plan_identity"]
        with committed(root, identity) as (coordination, envelope):
            archive_completed_migration(root, identity)
            archive_envelope(coordination, root, envelope["identity"])
            target = archived_envelope_path(root, envelope["identity"])
            record = json.loads((target / "envelope.json").read_text())
            record["steps"][0]["plan_identity"] = "sha256:" + "2" * 64
            (target / "envelope.json").write_text(json.dumps(record))
            with self.assertRaises(ProjectLayoutPlanError):
                require_archived_committed_step(
                    root, envelope["identity"], "metadata", "sha256:" + "2" * 64
                )
            with self.assertRaises(ProjectLayoutPlanError):
                archive_root_coordination(root, identity, envelope["identity"])
        self.assertTrue((root / ROOT_COORDINATION).is_dir())

    def test_envelope_write_failure_leaves_no_final_coordinate(self):
        from literate_ai.adapters import project_layout_update_envelope as module

        root = self.no_git()
        (root / ROOT_COORDINATION).mkdir(mode=0o700)
        coordination = layout_coordination(root)
        with patch.object(module, "write_migration_file", side_effect=OSError):
            with self.assertRaises(OSError):
                module.publish_envelope(
                    coordination,
                    {
                        "pending_qualification": [],
                        "project": str(root),
                        "update_plan_identity": "x",
                        "steps": [],
                    },
                )
        self.assertFalse(os.path.lexists(module.envelope_path(coordination)))

    def test_root_archival_is_idempotent_and_detects_lost_state(self):
        root = self.no_git()
        plan = self.plan(root)
        self.apply(root, plan)
        identity = plan["plan_identity"]
        with committed(root, identity) as (coordination, envelope):
            archive_completed_migration(root, identity)
            archive_envelope(coordination, root, envelope["identity"])
            first = archive_root_coordination(root, identity, envelope["identity"])
            # A crash after the move re-runs archival: validated, not redone.
            again = archive_root_coordination(root, identity, envelope["identity"])
            self.assertEqual(first["state"], "archived")
            self.assertEqual(again["state"], "already-archived")
            self.assertEqual(again["archived"], first["archived"])
            moved = Path(first["archived"])
            moved.rename(moved.with_name("elsewhere"))
            with self.assertRaises(ProjectLayoutPlanError) as raised:
                archive_root_coordination(root, identity, envelope["identity"])
            self.assertEqual(raised.exception.code, "project.layout.recovery_conflict")


if __name__ == "__main__":
    unittest.main()

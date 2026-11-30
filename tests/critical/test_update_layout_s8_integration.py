"""S8 output/config integration into the core composer (source level only).

G8 (metadata rollback admission of S8 residue) is OPEN: nothing is admitted
until the S8 journal records owner-issued custody of each created file.

CURRENT-source ``LEGACY_ROOT_FIXTURE``; NOT published 1.3.1, NOT native.
"""

from __future__ import annotations

import os
import shutil
import tempfile
import unittest
from pathlib import Path

from literate_ai.adapters import project_layout_update as composer
from literate_ai.adapters.project_scaffold_placement import ScaffoldLayout
from tests.support.fixtures_test_repository_initialization_e2e import initialize_root


@unittest.skipUnless(os.name == "posix", "metadata owner fixture")
class ComposerOutputRegistrationTests(unittest.TestCase):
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

    def test_output_owner_registered_and_its_coordinates_not_pending(self):
        (self.root / "logs").mkdir()
        (self.root / "logs" / "unknown.bin").write_bytes(b"x")
        plan = composer.plan_update_layout(self.root, {})
        self.assertEqual(
            [row["owner"] for row in plan["steps"]], ["metadata", "output/config"]
        )
        self.assertNotIn("output/config", composer.PENDING_OWNERS)
        pending = {
            row["path"]
            for row in plan["blockers"]
            if row["code"] == "project.layout.owner_planning_pending"
        }
        # ``logs`` is the output owner's own typed decision, not "pending".
        self.assertNotIn("logs", pending)
        self.assertIn(
            "logs",
            {
                row.get("path")
                for row in plan["blockers"]
                if row["code"] != "project.layout.owner_planning_pending"
            },
        )

    def test_foreign_s8_shaped_residue_refuses_rollback_and_stays(self):
        """Codex G8 foreign-residue counter: with NO issued S8 operation, an
        S8-shaped file inside the placed directory is never admitted; the
        metadata rollback refuses before moving it and it stays in place."""
        from literate_ai.adapters.project_layout_migration import (
            apply_legacy_layout_migration,
            plan_legacy_layout_migration,
            recover_legacy_layout_migration,
        )
        from literate_ai.adapters.project_layout_planning import (
            ProjectLayoutPlanError,
        )

        references = ("docs/user/project-layout.md",)
        plan = plan_legacy_layout_migration(
            self.root, references, place_forward_skills=False
        )
        apply_legacy_layout_migration(
            self.root,
            plan["plan_identity"],
            acknowledge=True,
            references=references,
            place_forward_skills=False,
        )
        for name in ("codegraph-gate-123.lock", ".codegraph-gate-7-0123456789abcdef"):
            with self.subTest(name=name):
                foreign = self.root / "litai" / ".literate" / name
                foreign.write_bytes(b"application notes\n")
                before = foreign.stat()
                with self.assertRaises(ProjectLayoutPlanError) as raised:
                    recover_legacy_layout_migration(
                        self.root, plan["plan_identity"], acknowledge=True
                    )
                self.assertEqual(
                    raised.exception.code, "project.layout.recovery_conflict"
                )
                after = foreign.stat()
                self.assertEqual(
                    (after.st_dev, after.st_ino), (before.st_dev, before.st_ino)
                )
                self.assertEqual(foreign.read_bytes(), b"application notes\n")
                foreign.unlink()

    def test_contained_manifest_names_contained_outputs(self):
        from literate_ai.adapters.project_layout_migration import (
            plan_legacy_layout_migration,
        )
        from literate_ai.adapters.project_layout_predecessor import (
            metadata_predecessor,
        )

        plan = plan_legacy_layout_migration(
            self.root, ("docs/user/project-layout.md",), place_forward_skills=False
        )
        self.assertTrue(plan["applicable"])
        value, _plan = metadata_predecessor(self.root, ("docs/user/project-layout.md",))
        definition = value.snapshot.definition
        self.assertEqual(definition.log_dir, "litai/logs")
        self.assertEqual(definition.framework_directory, "litai")


if __name__ == "__main__":
    unittest.main()

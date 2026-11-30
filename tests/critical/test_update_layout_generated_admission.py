"""Generated legacy roots are admitted by the metadata owner (PROJECT-LAYOUT-001 S2)."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from literate_ai.adapters.project_layout_migration import (
    apply_legacy_layout_migration,
    plan_legacy_layout_migration,
    recover_legacy_layout_migration,
)
from literate_ai.adapters.project_layout_planning import (
    ProjectLayoutPlanError,
    plan_project_layout,
)
from literate_ai.adapters.project_scaffold_placement import ScaffoldLayout
from tests.e2e import test_retained_harness_receipts as converted
from tests.support.fixtures_test_repository_initialization_e2e import initialize_root

_REFERENCE = "docs/user/project-layout.md"


def _git(root: Path, *arguments: str) -> str:
    return subprocess.run(
        ["git", "-C", str(root), *arguments],
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()


def commit_fixture(root: Path) -> None:
    _git(root, "init", "-q", "-b", "main")
    _git(root, "add", ".")
    _git(
        root,
        "-c",
        "user.name=Fixture",
        "-c",
        "user.email=layout@example.invalid",
        "-c",
        "commit.gpgsign=false",
        "commit",
        "-qm",
        "Original",
    )


class GeneratedAdmissionTests(unittest.TestCase):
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

    def test_generated_partition_keeps_product_documents_as_application(self):
        (self.root / "docs/guide.md").write_text("# Product guide\n")
        commit_fixture(self.root)
        inventory = plan_project_layout(self.root)
        self.assertEqual(inventory["application_partition"], "generated")
        members = {row["path"]: row for row in inventory["members"]}
        # A product document without framework provenance is application by
        # construction: it is never opened, only named in its parent census.
        self.assertNotIn("docs/guide.md", members)
        self.assertIn("docs/user", inventory["parent_census"])
        self.assertNotIn(
            "profile has no supported retained application partition",
            {row["reason"] for row in inventory["blockers"]},
        )
        # Provenance never becomes permission: the framework document still
        # needs its owner's transition.
        self.assertEqual(members[_REFERENCE]["role"], "unresolved")

    @unittest.skipUnless(os.name == "posix", "exclusive migration POSIX writers")
    def test_generated_metadata_round_trip_without_conversion_authority(self):
        commit_fixture(self.root)
        manifest = (self.root / "literate.project.json").read_bytes()
        plan = plan_legacy_layout_migration(self.root, (), place_forward_skills=False)
        self.assertFalse(plan["applicable"])
        self.assertEqual(
            {row["path"] for row in plan["blocked_references"]}, {_REFERENCE}
        )
        plan = plan_legacy_layout_migration(
            self.root, (_REFERENCE,), place_forward_skills=False
        )
        self.assertTrue(plan["applicable"])
        self.assertNotIn(".literate/conversion-authority.json", plan["move"])
        self.assertIn("literate.project.json", plan["move"])
        self.assertEqual(plan["receipt_coordinate"], "litai/verification/current.json")
        result = apply_legacy_layout_migration(
            self.root,
            plan["plan_identity"],
            acknowledge=True,
            references=(_REFERENCE,),
            place_forward_skills=False,
        )
        self.assertTrue(result["applied"])
        contained = json.loads((self.root / "litai/literate.project.json").read_text())
        self.assertEqual(contained["framework_directory"], "litai")
        self.assertFalse((self.root / "literate.project.json").exists())
        recover_legacy_layout_migration(
            self.root, plan["plan_identity"], acknowledge=True
        )
        self.assertEqual((self.root / "literate.project.json").read_bytes(), manifest)
        self.assertFalse((self.root / "litai").exists())

    def test_stray_conversion_record_without_authority_is_refused(self):
        (self.root / ".literate/harness-inventory.json").write_text("{}\n")
        commit_fixture(self.root)
        with self.assertRaises(ProjectLayoutPlanError) as raised:
            plan_legacy_layout_migration(self.root, (), place_forward_skills=False)
        self.assertEqual(raised.exception.code, "project.layout.migration_profile")
        self.assertEqual(
            plan_project_layout(self.root)["application_partition"], "unsupported"
        )


class ConvertedProvenanceLossTests(unittest.TestCase):
    """A converted project that lost every live conversion record stays converted."""

    _RECORDS = (
        "conversion-authority.json",
        "harness-inventory.json",
        "legacy-harness-baseline.json",
        "legacy-wrapper-parity.json",
        "legacy-lift-shift.json",
    )

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve() / "converted"
        converted._legacy_project(self.root)
        converted._adapter().initialize(
            self.root,
            flavor_selectors=converted._selectors(self.root),
            source_intelligence_provider="none",
            convert=True,
        )

    def test_complete_conversion_record_loss_refuses_typed(self):
        for name in self._RECORDS:
            path = self.root / ".literate" / name
            if path.exists():
                path.unlink()
        commit_fixture(self.root)
        inventory = plan_project_layout(self.root)
        self.assertEqual(inventory["application_partition"], "unsupported")
        self.assertIn(
            "conversion authority", {row["owner"] for row in inventory["blockers"]}
        )
        with self.assertRaises(ProjectLayoutPlanError) as raised:
            plan_legacy_layout_migration(self.root, (), place_forward_skills=False)
        self.assertEqual(raised.exception.code, "project.layout.conversion_provenance")


if __name__ == "__main__":
    unittest.main()

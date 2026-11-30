"""S8 output/config integration into the core composer (source level only).

CURRENT-source ``LEGACY_ROOT_FIXTURE``; NOT published 1.3.1, NOT native.
"""

from __future__ import annotations

import json
import os
import shutil
import tempfile
import unittest
from pathlib import Path

from literate_ai.adapters import project_layout_update as composer
from literate_ai.adapters.project_layout_output_owner import (
    admit_output_config_residue,
)
from literate_ai.adapters.project_scaffold_placement import ScaffoldLayout
from tests.support.fixtures_test_repository_initialization_e2e import initialize_root

_HEX = "a" * 64


class OutputResidueAdmissionTests(unittest.TestCase):
    """G8: the metadata rollback admits ONLY the output owner's own residue."""

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.framework = self.root / "litai"

    def test_owner_shapes_admitted_unknown_and_forged_refused(self):
        observed = {
            ".litai-cache-locks": {"kind": "directory"},
            f".litai-cache-locks/{_HEX}": {"kind": "directory"},
            f".litai-cache-locks/{_HEX}/lifecycle.lock": {"kind": "file"},
            ".literate/codegraph-gate-1234.lock": {"kind": "file"},
            ".literate/.codegraph-gate-77-0123456789abcdef": {"kind": "file"},
            # Not the owner's: unknown lock, wrong kind, unrelated name.
            f".litai-cache-locks/{_HEX}/notes.txt": {"kind": "file"},
            ".literate/codegraph-gate-1234.lock/x": {"kind": "file"},
            ".literate/unrelated.json": {"kind": "file"},
            f".litai-cache-locks/{_HEX}/lifecycle.lock/": {"kind": "directory"},
        }
        # A forged journal (intent that does not decode) is never admitted.
        forged = self.framework / ".literate" / "output-config-forged"
        forged.mkdir(parents=True)
        (forged / "intent.json").write_text(json.dumps({"plan": {}}))
        observed[".literate/output-config-forged"] = {"kind": "directory"}
        observed[".literate/output-config-forged/intent.json"] = {"kind": "file"}
        admitted = admit_output_config_residue(self.root, self.framework, observed)
        self.assertEqual(
            admitted,
            {
                ".litai-cache-locks",
                f".litai-cache-locks/{_HEX}",
                f".litai-cache-locks/{_HEX}/lifecycle.lock",
                ".literate/codegraph-gate-1234.lock",
                ".literate/.codegraph-gate-77-0123456789abcdef",
            },
        )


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

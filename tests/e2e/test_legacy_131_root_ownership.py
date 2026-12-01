"""Published-1.3.1 FIXTURE evidence for root ownership (DESIGN §3.1 row 11a, §3.3).

Projects are produced by the PINNED published 1.3.1 wheel through
``tests.support.legacy_131_projects`` (offline cache, explicit
``LITAI_LEGACY_131_CACHE``). The CURRENT-source update plan then runs on them.
This is published-1.3.1 FIXTURE evidence only: not native, not installed and not
qualification of a 1.4 artifact. A missing cache is a typed setup FAILURE.
"""

from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path

from tests.support import legacy_131_projects as legacy


@unittest.skipUnless(os.name == "posix", "published 1.3.1 fixture builder")
class Legacy131RootOwnershipTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temporary = tempfile.TemporaryDirectory(prefix="legacy131-root-")
        cls.addClassCleanup(temporary.cleanup)
        work = Path(temporary.name).resolve()
        cls.env = legacy.Legacy131Environment(work / "env")
        cls.projects = {
            "generated": cls.env.generated(work / "generated"),
            "generated-no-git": cls.env.generated_without_git(
                work / "generated-no-git"
            ),
        }

    def project(self, name):
        project = self.projects[name]
        if isinstance(project, legacy.Refusal):
            self.fail(f"published 1.3.1 refused the {name} shape: {project}")
        return project

    def layout(self, root: Path) -> dict:
        from tests.critical.test_update_layout_cli import invoke

        code, value = invoke("update", str(root))
        self.assertIn("result", value, value)
        layout = value["result"]["layout"]
        # The operator's reference decisions the metadata owner names (the
        # published docs cite the old root coordinates), then the bound plan.
        references = sorted(
            {
                row["path"]
                for row in layout["blockers"]
                if row.get("code") == "project.layout.reference_authority"
            }
        )
        if references:
            arguments = ["update", str(root)]
            for path in references:
                arguments += ["--rewrite-reference", path]
            code, value = invoke(*arguments)
            self.assertIn("result", value, value)
            layout = value["result"]["layout"]
        return layout

    def assert_placeholders_owned(self, name):
        from literate_ai.adapters.project_initialization import (
            INITIALIZER_PLACEHOLDER_ROOTS,
        )

        root = self.project(name).root
        written = sorted(
            f"{directory}/.gitkeep"
            for directory in INITIALIZER_PLACEHOLDER_ROOTS
            if (root / directory / ".gitkeep").is_file()
        )
        # The published initializer actually wrote its unrecorded placeholders.
        self.assertTrue(written, "published 1.3.1 wrote no .gitkeep placeholder")
        for path in written:
            self.assertEqual((root / path).read_bytes(), b"")
        layout = self.layout(root)
        metadata = layout["steps"][0]
        self.assertEqual(metadata["owner"], "metadata")
        moves = {
            row["path"]: row["to"]
            for row in metadata["effects"]
            if row["kind"] == "move"
        }
        for path in written:
            self.assertEqual(moves.get(path), "litai/" + path, layout)
        pending = {
            row["path"]
            for row in layout["blockers"]
            if row.get("code") == "project.layout.owner_planning_pending"
        }
        self.assertFalse(pending & set(written), layout["blockers"])
        dump = os.environ.get("LITAI_S1_PLAN_DUMP")
        if dump:
            import json

            Path(dump, name + ".json").write_text(json.dumps(layout, indent=1))
        return layout

    def test_generated_git_toplevel_placeholders_are_owned(self):
        self.assert_placeholders_owned("generated")

    def test_generated_without_git_placeholders_are_owned(self):
        self.assert_placeholders_owned("generated-no-git")


if __name__ == "__main__":
    unittest.main()

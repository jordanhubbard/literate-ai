"""S6: the framework owner after (and planned against) the metadata owner.

PROJECT-LAYOUT-001. Fixture: CURRENT-source ``LEGACY_ROOT_FIXTURE`` real
owner round-trips, NOT the published 1.3.1 fixtures
(``tests.support.legacy_131_projects``), whose provenance is never rewritten.
The current-source fixture is initialized by a fixed placeholder test origin (``https://example.test/literate-ai.git``). The framework resource
owner compares the initializing origin with the RUNNING initializer's origin
(``_read_current_origin``) and refuses a different distribution. The framework
suites model exactly that boundary; these journeys do the same, and the
unmodeled boundary still refuses (the product check is unchanged).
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

from literate_ai.adapters import project_layout_framework_resources as resources
from literate_ai.adapters import project_layout_predecessor as predecessor
from literate_ai.adapters.project_layout_framework_ingress import (
    close_observed_framework_selection,
    read_existing_framework_authority,
)
from literate_ai.adapters.project_layout_planning import ProjectLayoutPlanError
from literate_ai.adapters.project_scaffold_placement import ScaffoldLayout
from tests.support.fixtures_test_repository_initialization_e2e import (
    initialize_root,
    origin,
)

_REFERENCE = "docs/user/project-layout.md"


@contextmanager
def modeled_origin():
    """The fixture's initializing origin is the running initializer's origin."""
    with patch.object(resources, "_read_current_origin", return_value=origin()):
        yield


def _git(root, *arguments):
    subprocess.run(
        ["git", "-C", str(root), *arguments], check=True, capture_output=True
    )


def commit(root):
    _git(root, "init", "-q")
    _git(root, "add", ".")
    _git(
        root,
        "-c",
        "user.name=Layout Fixture",
        "-c",
        "user.email=layout@example.test",
        "-c",
        "commit.gpgsign=false",
        "commit",
        "-qm",
        "legacy fixture",
    )


class LegacyFixture(unittest.TestCase):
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

    def code(self, call):
        with self.assertRaises(ProjectLayoutPlanError) as raised:
            call()
        return raised.exception.code

    def apply_metadata(self):
        from literate_ai.adapters.project_layout_migration import (
            apply_legacy_layout_migration,
        )

        _value, plan = predecessor.metadata_predecessor(self.root, (_REFERENCE,))
        apply_legacy_layout_migration(
            self.root,
            plan["plan_identity"],
            acknowledge=True,
            references=(_REFERENCE,),
            place_forward_skills=False,
        )
        return plan

    def read_native(self):
        public, selection = read_existing_framework_authority(self.root)
        self.addCleanup(close_observed_framework_selection, selection)
        return public, selection


@unittest.skipUnless(os.name == "posix", "metadata owner fixture")
class FixtureOriginBoundaryTests(LegacyFixture):
    """Finding F2: the fixture origin is modeled, never the product check."""

    def check(self):
        self.apply_metadata()
        self.assertEqual(
            self.code(self.read_native),
            "project.layout.framework_resource_unavailable",
        )
        with modeled_origin():
            public, _selection = self.read_native()
        self.assertEqual(public["framework_directory"], "litai")
        self.assertTrue(public["placements"] and public["owned_placements"])
        return public

    def test_framework_owner_reads_the_applied_metadata_without_git(self):
        public = self.check()
        # Residue finding (pending, like F1): without Git the metadata owner's
        # journal stays at the transient root coordinate until the envelope
        # archives it, and the framework owner's source scope reports its
        # reference-bearing records as owners required. Nothing else blocks.
        self.assertFalse(public["applicable"])
        self.assertTrue(public["required_owners"])
        self.assertTrue(
            all(
                row["path"].startswith(".literate-layout-migration/journal/")
                for row in public["required_owners"]
            )
        )

    def test_framework_owner_reads_the_applied_metadata_in_git(self):
        commit(self.root)
        public = self.check()
        self.assertTrue(public["applicable"])
        self.assertEqual(public["required_owners"], [])


if __name__ == "__main__":
    unittest.main()

"""S6: the framework owner after (and planned against) the metadata owner.

PROJECT-LAYOUT-001. Fixture: CURRENT-source ``LEGACY_ROOT_FIXTURE`` real
owner round-trips, NOT the published 1.3.1 fixtures
(``tests.support.legacy_131_projects``); no wheel provenance is rewritten.
The current-source fixture is initialized by a fixed placeholder test origin
(``https://example.test/literate-ai.git``). The framework resource owner
compares the initializing origin with the RUNNING initializer's origin
(``_read_current_origin``) and refuses a different distribution. The
framework suites model exactly that boundary; these journeys do the same,
and the unmodeled boundary still refuses (the product check is unchanged).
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
        # TEMPORARY INVENTORY FINDING, not acceptance: without Git the
        # metadata owner's journal stays at the transient root coordinate
        # until the envelope archives it, and the framework owner's source
        # scope reports its reference-bearing records as owners required.
        # Nothing else blocks. Codex: exclude ONLY the actual owner's current,
        # canonically validated journal bound to an active envelope; then this
        # case becomes a genuine applicable no-Git planning case.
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


@unittest.skipUnless(os.name == "posix", "metadata owner fixture")
class MetadataCoordinationAdmissionTests(LegacyFixture):
    """The no-Git root journal residue, by the F1(a) ownership principle.

    The active envelope is published after the metadata apply here (the
    container is the owner's own creation); it names the metadata step with
    the applied plan identity, as the composer's envelope does.
    """

    def applied(self, *, envelope=True, identity=None):
        from literate_ai.adapters.project_layout_migration import (
            layout_coordination,
        )
        from literate_ai.adapters.project_layout_update_envelope import (
            publish_envelope,
        )

        plan = self.apply_metadata()
        self.identity = plan["plan_identity"]
        self.coordination = layout_coordination(self.root)
        if envelope:
            publish_envelope(
                self.coordination,
                {
                    "project": str(self.root),
                    "update_plan_identity": "sha256:" + "0" * 64,
                    "steps": [
                        {
                            "owner": "metadata",
                            "plan_identity": identity or self.identity,
                        }
                    ],
                },
            )
        return plan

    def read(self):
        with modeled_origin():
            public, selection = read_existing_framework_authority(
                self.root, metadata_journal=self.identity
            )
        self.addCleanup(close_observed_framework_selection, selection)
        return public

    def test_admitted_owner_journal_leaves_no_git_planning_applicable(self):
        self.applied()
        public = self.read()
        self.assertTrue(public["applicable"])
        self.assertEqual(public["required_owners"], [])
        # Without the composite context nothing is skipped (never by name).
        with modeled_origin():
            plain, _selection = self.read_native()
        self.assertFalse(plain["applicable"])

    def test_git_toplevel_journal_is_outside_the_root(self):
        commit(self.root)
        plan = self.apply_metadata()
        self.identity = plan["plan_identity"]
        public = self.read()
        self.assertTrue(public["applicable"])

    def test_unknown_container_entry_still_blocks(self):
        self.applied()
        container = self.coordination.container
        shutil.copyfile(container / "journal" / "intent.json", container / "x.json")
        public = self.read()
        self.assertFalse(public["applicable"])
        self.assertEqual(
            [row["path"] for row in public["required_owners"]],
            [".literate-layout-migration/x.json"],
        )

    def test_foreign_container_refuses(self):
        self.applied()
        os.chmod(self.coordination.container, 0o755)
        self.assertEqual(self.code(self.read), "project.layout.foreign_state")

    def substitute(self, directory):
        """Replace ``directory`` by an intact copy; keep the original aside."""
        original = directory.with_name(directory.name + "-original")
        aside = self.root.parent / "aside"
        shutil.copytree(directory, original, symlinks=True)
        os.rename(directory, aside / directory.name if aside.is_dir() else aside)
        os.rename(original, directory)
        return aside

    def test_copied_container_refuses_and_original_is_untouched(self):
        self.applied()
        container = self.coordination.container
        before = container.lstat().st_ino
        aside = self.substitute(container)
        self.assertNotEqual(container.lstat().st_ino, before)
        self.assertEqual(self.code(self.read), "project.layout.foreign_state")
        self.assertEqual(aside.lstat().st_ino, before)
        self.assertTrue((aside / "journal" / "intent.json").is_file())

    def test_copied_journal_refuses(self):
        self.applied()
        journal = self.coordination.journal
        before = journal.lstat().st_ino
        aside = self.substitute(journal)
        self.assertEqual(self.code(self.read), "project.layout.foreign_state")
        self.assertEqual(aside.lstat().st_ino, before)

    def test_copied_envelope_refuses(self):
        from literate_ai.adapters.project_layout_update_envelope import (
            envelope_path,
        )

        self.applied()
        self.substitute(envelope_path(self.coordination))
        self.assertEqual(self.code(self.read), "project.layout.foreign_state")

    def test_envelope_must_be_active_and_name_this_step(self):
        self.applied(identity="sha256:" + "1" * 64)
        self.assertEqual(self.code(self.read), "project.layout.foreign_state")

    def test_missing_envelope_refuses(self):
        self.applied(envelope=False)
        self.assertEqual(self.code(self.read), "project.layout.foreign_state")


if __name__ == "__main__":
    unittest.main()

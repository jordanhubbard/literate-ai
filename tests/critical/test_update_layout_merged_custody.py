"""S4 (Windows writers) merged with G5 (project-scoped journals).

The metadata owner binds Windows namespace custody by the REAL coordination
scope: a Git worktree toplevel binds its genuine Git administration; a Git
subdirectory or a project without Git binds the project-scoped root
dot-container inside the held root, and never passes it off as Git admin.

POSIX yields no namespace owner, so these cells run the merged owner end to
end on POSIX and MODEL the Windows owner with a recording namespace that
enforces the same confinement as ``_MigrationNamespaces.mutation_parents``.
This is source-level evidence only, never native Windows qualification.
"""

from __future__ import annotations

import os
import shutil
import tempfile
import unittest
from contextlib import contextmanager, nullcontext
from pathlib import Path
from unittest.mock import patch

from literate_ai.adapters import project_layout_migration as migration
from literate_ai.adapters.project_layout_migration import (
    ROOT_COORDINATION,
    apply_legacy_layout_migration,
    plan_legacy_layout_migration,
    recover_legacy_layout_migration,
)
from literate_ai.adapters.project_layout_operation_custody import (
    _MigrationNamespaces,
)
from literate_ai.adapters.project_scaffold_placement import ScaffoldLayout
from tests.critical.test_update_layout_generated_admission import commit_fixture
from tests.support.fixtures_test_repository_initialization_e2e import initialize_root

_REFERENCE = "docs/user/project-layout.md"


class RecordingNamespace(_MigrationNamespaces):
    """The real binding rules; parent pinning recorded instead of native."""

    def __init__(self, root):
        super().__init__(Path(root), lambda path: lambda: None, [])
        self.events = []
        self.parents = []

    def hold_git_admin(self, directory):
        self.events.append(("git-admin", Path(directory)))
        super().hold_git_admin(directory)

    def hold_project_scoped(self, container):
        self.events.append(("project-scoped", Path(container)))
        super().hold_project_scoped(container)

    @contextmanager
    def mutation_parents(self, source_parent, destination_parent):
        self.require_current()
        if self.admin is None and not self.scoped:
            raise ValueError("migration Git admin not bound")
        for parent in (Path(source_parent), Path(destination_parent)):
            if not (
                parent.is_relative_to(self.root)
                or (self.admin is not None and parent.is_relative_to(self.admin))
            ):
                raise ValueError("mutation parent outside original namespaces")
            self.parents.append(parent)
        with nullcontext():
            yield


@unittest.skipUnless(os.name == "posix", "merged owner runs natively on POSIX")
class MergedCustodyTests(unittest.TestCase):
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

    def project(self, kind):
        if kind == "no-git":
            root = self.base / "project"
            shutil.copytree(self.template, root)
            return root, root
        if kind == "git-subdirectory":
            outer = self.base / "monorepo"
            root = outer / "services/project"
            shutil.copytree(self.template, root)
            commit_fixture(outer)
            return root, outer
        root = self.base / "project"
        shutil.copytree(self.template, root)
        commit_fixture(root)
        return root, root

    def run_owner(self, root):
        recorded = []
        markers = []

        @contextmanager
        def modelled(path, *, git_marker=True):
            markers.append(git_marker)
            owner = RecordingNamespace(path)
            recorded.append(owner)
            yield owner

        plan = plan_legacy_layout_migration(
            root, (_REFERENCE,), place_forward_skills=False
        )
        with patch.object(migration, "hold_migration_namespaces", modelled):
            apply_legacy_layout_migration(
                root,
                plan["plan_identity"],
                acknowledge=True,
                references=(_REFERENCE,),
                place_forward_skills=False,
            )
            self.assertTrue((root / "litai/literate.project.json").is_file())
            recover_legacy_layout_migration(
                root, plan["plan_identity"], acknowledge=True
            )
        self.assertFalse((root / "litai").exists())
        self.assertTrue((root / "literate.project.json").is_file())
        return recorded, markers

    def test_no_git_and_subproject_bind_project_scoped_never_git_admin(self):
        for kind in ("no-git", "git-subdirectory"):
            with self.subTest(kind=kind):
                root, outer = self.project(kind)
                recorded, markers = self.run_owner(root)
                self.assertEqual(markers, [False, False])  # no .git marker held
                for owner in recorded:
                    self.assertEqual(
                        owner.events, [("project-scoped", root / ROOT_COORDINATION)]
                    )
                    self.assertIsNone(owner.admin)
                    self.assertTrue(owner.parents)
                    self.assertTrue(
                        all(parent.is_relative_to(root) for parent in owner.parents)
                    )
                if kind == "git-subdirectory":
                    self.assertFalse(
                        (outer / ".git/literate-layout-migration").exists()
                    )
                retained = os.listdir(root / ROOT_COORDINATION)
                self.assertEqual(len(retained), 1)
                self.assertTrue(retained[0].startswith("rolled-back-"))

    def test_git_toplevel_binds_the_genuine_git_admin(self):
        root, _ = self.project("git-toplevel")
        recorded, markers = self.run_owner(root)
        self.assertEqual(markers, [True, True])
        for owner in recorded:
            self.assertEqual(owner.events, [("git-admin", root / ".git")])
        self.assertFalse(os.path.lexists(root / ROOT_COORDINATION))

    def test_root_container_is_never_accepted_as_git_admin(self):
        root, _ = self.project("no-git")
        coordination = migration.layout_coordination(root)
        owner = RecordingNamespace(root)
        migration.bind_coordination_custody(owner, coordination)
        with self.assertRaises(ValueError):
            owner.hold_git_admin(coordination.container)
        other = RecordingNamespace(root)
        with self.assertRaises(ValueError):
            other.hold_project_scoped(root / "nested" / ROOT_COORDINATION)
        with self.assertRaises(ValueError):
            with owner.mutation_parents(root, self.base / "elsewhere"):
                pass


class WindowsCoordinationPrivacyModelTests(unittest.TestCase):
    """MODELLED Windows admission (injected NT reader); not a native run."""

    USER = "S-1-5-21-1-2-3-1001"
    FULL = 0x001F01FF

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.container = Path(temporary.name).resolve() / ROOT_COORDINATION
        # An ordinary, world-readable directory: on Windows st_mode is no
        # DACL proof, so the decision must come from the descriptor alone.
        self.container.mkdir(mode=0o755)
        os.chmod(self.container, 0o755)

    def admit(self, owner, aces):
        migration._require_private_coordination(
            self.container, security=lambda path: (owner, aces), user_sid=self.USER
        )

    def test_private_dacl_is_admitted_regardless_of_st_mode(self):
        self.admit(
            self.USER,
            [
                (0, self.FULL, "S-1-5-18"),
                (0, self.FULL, "S-1-5-32-544"),
                (0, self.FULL, self.USER),
            ],
        )
        self.admit("S-1-5-32-544", [(0, self.FULL, self.USER)])

    def test_untrusted_writer_owner_or_null_dacl_refuses(self):
        from literate_ai.adapters.project_layout_planning import (
            ProjectLayoutPlanError,
        )

        cases = (
            (self.USER, [(0, self.FULL, self.USER), (0, 0x0002, "S-1-5-32-545")]),
            (self.USER, [(0, self.FULL, "S-1-5-11")]),  # Authenticated Users
            # Read-only / list / traverse for Everyone or Users: still not
            # private (the shared writer custody policy would pass these).
            (self.USER, [(0, self.FULL, self.USER), (0, 0x00120089, "S-1-1-0")]),
            # Codex counter (codex-project-layout-windows-read-privacy-counter):
            # Everyone 0x001200A9 read/list/traverse was admitted by 5f158d0b1.
            (self.USER, [(0, self.FULL, self.USER), (0, 0x001200A9, "S-1-1-0")]),
            (self.USER, [(0, self.FULL, self.USER), (0, 0x00000001, "S-1-5-32-545")]),
            (self.USER, [(0, self.FULL, self.USER), (0, 0x00000020, "S-1-5-32-545")]),
            ("S-1-5-21-9-9-9-500", [(0, self.FULL, self.USER)]),  # foreign owner
            (self.USER, None),  # NULL DACL
        )
        for owner, aces in cases:
            with self.subTest(owner=owner, aces=aces):
                with self.assertRaises(ProjectLayoutPlanError) as raised:
                    self.admit(owner, aces)
                self.assertEqual(
                    raised.exception.code, "project.layout.recovery_pending"
                )

    def test_shared_writer_policy_is_unchanged_and_differs(self):
        from literate_ai.adapters.release_runner_channel import nt_untrusted_writers

        read_only = [(0, self.FULL, self.USER), (0, 0x00120089, "S-1-1-0")]
        self.assertEqual(
            nt_untrusted_writers(self.USER, read_only, custodian_sid=self.USER), []
        )
        self.assertEqual(
            migration.nt_private_violations(self.USER, read_only, user_sid=self.USER),
            ["S-1-1-0"],
        )
        # A deny ACE grants nothing and does not violate privacy.
        self.assertEqual(
            migration.nt_private_violations(
                self.USER, [(1, self.FULL, "S-1-1-0")], user_sid=self.USER
            ),
            [],
        )

    def test_posix_keeps_mode_and_uid_policy(self):
        from literate_ai.adapters.project_layout_planning import (
            ProjectLayoutPlanError,
        )

        if os.name != "posix":
            self.skipTest("POSIX policy cell")  # platform cell, not an outcome
        with self.assertRaises(ProjectLayoutPlanError):
            migration._require_private_coordination(self.container)
        os.chmod(self.container, 0o700)
        migration._require_private_coordination(self.container)

    def test_owner_admission_and_claim_use_the_platform_decision(self):
        calls = []
        with patch.object(
            migration, "_require_private_coordination", side_effect=calls.append
        ):
            root = self.container.parent
            coordination = migration.LayoutCoordination(
                root, self.container, self.container / "journal", "no-git"
            )
            migration._require_owned_container(coordination)
            fresh = root / "fresh" / ROOT_COORDINATION
            fresh.parent.mkdir()
            migration._claim_container(
                migration.LayoutCoordination(
                    fresh.parent, fresh, fresh / "journal", "no-git"
                )
            )
        self.assertEqual(calls, [self.container, fresh])


if __name__ == "__main__":
    unittest.main()

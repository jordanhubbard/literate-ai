"""Integration-4: owners for the initializer's root files and placeholders.

The PUBLIC default plan used to leave the root ``.gitignore``, ``CHANGELOG.md``
and the ``components``/``mcps``/``samples``/``verification`` ``.gitkeep``
placeholders as ``owner_planning_pending`` with no owner. Design §3.3 keeps
the root ``.gitignore`` and ``CHANGELOG.md`` (never edited): the framework
owner reports them as exact RETAINED rows (bytes and mode bound into its
closure). The placeholders are placed by the metadata owner under the
reviewed P1-placeholder rule (design §3.1 row 11a), whose negative controls
are here: a root the manifest no longer declares, an application-partition
member, a non-empty file, a symbolic link, a hard link and an independent
child, plus the stated semantic boundary (a LATER empty ``.gitkeep`` beside
a custom file is placed; the custom file is not).

Evidence: CURRENT-source LEGACY_ROOT_FIXTURE (the CURRENT initializer's legacy
projection), NOT published 1.3.1 (the pinned-wheel S1 cache is not available on
this host; that positive stays REQUIRED), NOT native Windows/Darwin.
"""

from __future__ import annotations

import hashlib
import os
import unittest
from dataclasses import replace
from pathlib import Path

from literate_ai.adapters import project_layout_migration as migration
from literate_ai.adapters import project_layout_update as composer
from literate_ai.adapters.project_initialization import INITIALIZER_PLACEHOLDER_ROOTS
from literate_ai.projects import ProjectConfigurationStore
from tests.critical.test_update_layout_framework_predecessor import (
    _REFERENCE,
    LegacyFixture,
    modeled_origin,
)

_PLACEHOLDERS = tuple(name + "/.gitkeep" for name in INITIALIZER_PLACEHOLDER_ROOTS)
_EMPTY = "sha256:" + hashlib.sha256(b"").hexdigest()


def _members(root: Path) -> dict:
    from literate_ai.adapters.project_layout_planning import plan_project_layout

    return {row["path"]: row for row in plan_project_layout(root)["members"]}


@unittest.skipUnless(os.name == "posix", "metadata owner fixture")
class InitializerPlaceholderProofTests(LegacyFixture):
    def selected(self, definition=None):
        snapshot = ProjectConfigurationStore.discover(self.root)
        return migration._initializer_placeholders(
            self.root, definition or snapshot.definition, _members(self.root)
        )

    def present(self):
        return {path for path in _PLACEHOLDERS if (self.root / path).is_file()}

    def test_finite_inventory_is_the_v131_initializer_inventory(self):
        self.assertEqual(
            INITIALIZER_PLACEHOLDER_ROOTS, migration._V131_PLACEHOLDER_ROOTS
        )
        self.assertEqual(
            INITIALIZER_PLACEHOLDER_ROOTS,
            ("components", "samples", "mcps", "verification"),
        )

    def test_initializer_placeholders_in_declared_empty_roots_are_placed(self):
        present = self.present()
        self.assertTrue(present, "the fixture initializer wrote placeholders")
        self.assertEqual(self.selected(), present)
        plan = migration.plan_legacy_layout_migration(
            self.root, (_REFERENCE,), place_forward_skills=False
        )
        for path in present:
            self.assertEqual(
                (plan["move"][path]["from"], plan["move"][path]["to"]), (_EMPTY, _EMPTY)
            )
            self.assertNotIn(path, {row["path"] for row in plan["held"]})

    def test_boundary_later_empty_placeholder_beside_a_custom_file(self):
        """Semantically FOREIGN counter (stated boundary, design §3.1 row 11a):
        a pre-existing non-framework file in a declared root, then a LATER
        empty ``.gitkeep``. The rule is a current semantic rule: the empty
        placeholder is reclassified and placed (bytes cannot tell histories
        apart); the custom file is NOT covered and stays a held member."""
        name = INITIALIZER_PLACEHOLDER_ROOTS[0]
        (self.root / name).mkdir(exist_ok=True)
        (self.root / name / "notes.txt").write_bytes(b"operator notes\n")
        path = name + "/.gitkeep"
        (self.root / path).unlink(missing_ok=True)
        (self.root / path).write_bytes(b"")
        self.assertIn(path, self.selected())
        plan = migration.plan_legacy_layout_migration(
            self.root, (_REFERENCE,), place_forward_skills=False
        )
        self.assertIn(path, plan["move"])
        self.assertNotIn(name + "/notes.txt", plan["move"])
        self.assertIn(name + "/notes.txt", {row["path"] for row in plan["held"]})

    def test_application_partition_placeholder_stays_held(self):
        present = sorted(self.present())
        members = _members(self.root)
        members[present[0]] = {**members[present[0]], "role": "application"}
        snapshot = ProjectConfigurationStore.discover(self.root)
        self.assertNotIn(
            present[0],
            migration._initializer_placeholders(
                self.root, snapshot.definition, members
            ),
        )

    def test_root_no_longer_declared_stays_held(self):
        present = sorted(self.present())
        snapshot = ProjectConfigurationStore.discover(self.root)
        definition = snapshot.definition
        undeclared = replace(
            definition,
            component_roots=(),
            mcp_roots=(),
            test_receipt=None,
            repository_policy=replace(
                definition.repository_policy, sample_component_roots=()
            ),
        )
        self.assertEqual(self.selected(undeclared), set(), present)

    def outcome(self):
        """The selection, or the observation's typed refusal (fail-closed
        before any owner selection)."""
        from literate_ai.adapters.project_layout_planning import (
            ProjectLayoutPlanError,
        )

        try:
            return self.selected()
        except ProjectLayoutPlanError as error:
            self.assertTrue(error.code.startswith("project.layout."), error.code)
            return frozenset()

    def test_edited_link_hardlink_and_independent_child_stay_held(self):
        present = sorted(self.present())
        self.assertGreaterEqual(len(present), 1)
        target = self.root / present[0]
        cases = {}
        target.write_bytes(b"x")
        cases["non-empty"] = self.outcome()
        target.write_bytes(b"")
        os.link(target, self.root / "outside-link")
        cases["hard link"] = self.outcome()
        os.unlink(self.root / "outside-link")
        (target.parent / ".git").mkdir()
        cases["independent child"] = self.outcome()
        (target.parent / ".git").rmdir()
        target.unlink()
        target.symlink_to(self.root / "CHANGELOG.md")
        cases["symbolic link"] = self.outcome()
        for label, selected in cases.items():
            self.assertNotIn(present[0], selected, label)


@unittest.skipUnless(os.name == "posix", "metadata owner fixture")
class RetainedRootOwnershipTests(LegacyFixture):
    """The DEFAULT steps' public plan: no owner_planning_pending row; the
    root ``.gitignore``/``CHANGELOG.md`` are the framework owner's exact
    retained rows; every placeholder is a metadata move."""

    def test_default_plan_covers_root_files_exactly(self):
        from literate_ai.adapters.project_layout_content_step import content_step
        from tests.critical.test_update_layout_content import _origin

        with modeled_origin():
            origin = _origin(self.root)
            steps = tuple(
                content_step(origin_provider=lambda: origin)
                if step.name == "content"
                else step
                for step in composer.default_steps()
            )
            plan = composer.plan_update_layout(
                self.root, {"rewrite_reference": (_REFERENCE,)}, steps=steps
            )
            pending = composer._pending_owner_blockers(
                composer.MetadataStep().plan(
                    self.root, {"rewrite_reference": (_REFERENCE,)}
                ),
                frozenset(),
                {row["path"]: row for row in plan.get("retained_in_place", [])},
            )
        self.assertNotIn(
            "project.layout.owner_planning_pending",
            {row.get("code") for row in plan["blockers"]},
        )
        retained = {row["path"]: row for row in plan.get("retained_in_place", [])}
        self.assertEqual(set(retained), {".gitignore", "CHANGELOG.md"})
        for path, row in retained.items():
            content = (self.root / path).read_bytes()
            self.assertEqual(
                row["identity"], "sha256:" + hashlib.sha256(content).hexdigest()
            )
            self.assertEqual(row["mode"], (self.root / path).lstat().st_mode & 0o7777)
            self.assertEqual(row["owner"], "framework")
        self.assertEqual(retained["CHANGELOG.md"]["role"], "application-seed")
        self.assertEqual(
            retained["CHANGELOG.md"]["contained_coordinate"], "CHANGELOG.md"
        )
        self.assertEqual(retained[".gitignore"]["role"], "framework-ignore")
        self.assertEqual(
            retained[".gitignore"]["contained_coordinate"], "litai/.gitignore"
        )
        metadata = next(row for row in plan["steps"] if row["owner"] == "metadata")
        moved = {row["path"] for row in metadata["effects"] if row["kind"] == "move"}
        for path in _PLACEHOLDERS:
            if (self.root / path).exists():
                self.assertIn(path, moved)
        # A retained row covers only the SAME bytes the metadata owner held.
        held = {row["path"] for row in pending}
        self.assertFalse(held & {".gitignore", "CHANGELOG.md", *_PLACEHOLDERS}, held)
        (self.root / "CHANGELOG.md").write_bytes(b"changed after planning\n")
        with modeled_origin():
            replanned = composer.MetadataStep().plan(
                self.root, {"rewrite_reference": (_REFERENCE,)}
            )
        stale = composer._pending_owner_blockers(replanned, frozenset(), retained)
        self.assertIn("CHANGELOG.md", {row["path"] for row in stale})
        self.assertNotIn(".gitignore", {row["path"] for row in stale})


@unittest.skipUnless(os.name == "posix", "metadata owner fixture")
class CompletedMetadataCustodyTests(LegacyFixture):
    """PARTIAL custody counter (Codex int4 counter, reproduced): after a REAL
    metadata-only placement, mutating the retired original backup, the
    journal intent or a moved after-image must refuse; the live contained
    manifest alone never proves the completed placement."""

    def setUp(self):
        super().setUp()
        self.applied = self.apply_metadata()
        coordination = migration.layout_coordination(self.root)
        self.journal = coordination.journal

    def code(self, call):
        from literate_ai.adapters.project_layout_planning import ProjectLayoutPlanError

        with self.assertRaises(ProjectLayoutPlanError) as raised:
            call()
        return raised.exception.code

    def custody(self):
        return migration.completed_metadata_placement(self.root)

    def test_untouched_completed_placement_is_custody(self):
        value = self.custody()
        self.assertEqual(value["plan_identity"], self.applied["plan_identity"])

    def test_codex_counter_original_manifest_backup_refuses(self):
        """Codex int4 counter: ONLY ``<journal>/original/literate.project.json``
        changes; intent and live contained manifest stay unchanged."""
        backup = self.journal / "original" / "literate.project.json"
        data = backup.read_bytes()
        backup.write_bytes(data.replace(b"{", b"{ ", 1))
        self.assertEqual(self.code(self.custody), "project.layout.recovery_conflict")

    def test_same_bytes_new_inode_original_refuses(self):
        backup = self.journal / "original" / "literate.project.json"
        data, mode = backup.read_bytes(), backup.lstat().st_mode & 0o7777
        replacement = backup.with_name("replacement")
        replacement.write_bytes(data)
        os.chmod(replacement, mode)
        os.replace(replacement, backup)
        self.assertEqual(backup.read_bytes(), data)
        self.assertEqual(self.code(self.custody), "project.layout.recovery_conflict")

    def test_custody_keeps_the_journal_plan_identity(self):
        value = self.custody()
        self.assertEqual(value["plan_identity"], self.applied["plan_identity"])
        self.assertTrue(value["plan_identity"].startswith("sha256:"))

    def test_mutated_retired_original_refuses(self):
        backup = self.journal / "original" / ".literate/initialization-origin.json"
        data = backup.read_bytes()
        backup.write_bytes(data[:-1] + (b"X" if data[-1:] != b"X" else b"Y"))
        self.assertEqual(self.code(self.custody), "project.layout.recovery_conflict")

    def test_mutated_journal_intent_refuses(self):
        intent = self.journal / "intent.json"
        intent.write_bytes(intent.read_bytes().replace(b'"', b'"', 1) + b" ")
        self.assertEqual(self.code(self.custody), "project.layout.recovery_conflict")

    def test_mutated_after_image_refuses(self):
        target = self.root / "litai/.literate/initialization-origin.json"
        data = target.read_bytes()
        target.write_bytes(data[:-1] + (b"X" if data[-1:] != b"X" else b"Y"))
        self.assertTrue(self.code(self.custody).startswith("project.layout."))

    def test_missing_completion_marker_is_not_completed(self):
        (self.journal / "completed").unlink()
        self.assertEqual(self.code(self.custody), "project.layout.recovery_pending")


class RestoredClosureOwnerPinTests(unittest.TestCase):
    """The post-restoration closure-record owner is bound at TRUSTED module
    initialization (Codex int4 first-use counter): substitution BEFORE first
    use, later substitution, rebinding the guard and a fresh process all
    refuse or return only the original."""

    def test_substitution_before_first_use_refuses_in_a_fresh_process(self):
        import subprocess
        import sys

        script = (
            "from literate_ai.adapters import component_namespace_closing as c\n"
            "c.restored_source_closure_records = lambda *a, **k: {'foreign.json'}\n"
            "try:\n"
            "    c.require_restored_closure_owner()\n"
            "except Exception as e:\n"
            "    print(type(e).__name__, getattr(e, 'code', None))\n"
            "else:\n"
            "    print('ACCEPTED')\n"
        )
        out = subprocess.run(
            [sys.executable, "-c", script],
            capture_output=True,
            text=True,
            check=True,
            env=dict(os.environ),
        ).stdout.strip()
        self.assertEqual(
            out, "ProjectLayoutPlanError project.layout.source_namespace_closure"
        )

    def test_consumer_bound_before_a_replaced_checker_in_a_fresh_process(self):
        """Consumer-level (Codex guard-fix review): a checker replaced BEFORE a
        residue consumer initializes is refused at that consumer's binding;
        replaced AFTER, the consumer's bound checker refuses with its own
        typed code and never calls the foreign owner."""
        import subprocess
        import sys

        script = (
            "import importlib\n"
            "from literate_ai.adapters import component_namespace_closing as c\n"
            "foreign = lambda *a, **k: {'foreign-record.json'}\n"
            "original = c.require_restored_closure_owner\n"
            "c.require_restored_closure_owner = lambda: foreign\n"
            "for name in ('project_layout_continuation', "
            "'project_layout_framework_transaction'):\n"
            "    try:\n"
            "        importlib.import_module('literate_ai.adapters.' + name)\n"
            "    except Exception as e:\n"
            "        print(name, 'BEFORE', type(e).__name__, "
            "getattr(e, 'code', None))\n"
            "    else:\n"
            "        print(name, 'BEFORE', 'ACCEPTED')\n"
            "c.require_restored_closure_owner = original\n"
            "for name in ('project_layout_continuation', "
            "'project_layout_framework_transaction'):\n"
            "    m = importlib.import_module('literate_ai.adapters.' + name)\n"
            "    c.require_restored_closure_owner = lambda: foreign\n"
            "    try:\n"
            "        m._restored_closure_records(None, None, None)\n"
            "    except Exception as e:\n"
            "        print(name, 'AFTER', type(e).__name__, getattr(e, 'code', None))\n"
            "    else:\n"
            "        print(name, 'AFTER', 'ACCEPTED')\n"
            "    c.require_restored_closure_owner = original\n"
        )
        out = subprocess.run(
            [sys.executable, "-c", script],
            capture_output=True,
            text=True,
            check=True,
            env=dict(os.environ),
        ).stdout.split("\n")
        self.assertEqual(
            [line for line in out if line],
            [
                "project_layout_continuation BEFORE ProjectLayoutPlanError "
                "project.layout.recovery_conflict",
                # The framework owner imports the catalog owner first, whose
                # own binding refuses before the framework binding runs.
                "project_layout_framework_transaction BEFORE ProjectLayoutPlanError "
                "project.layout.recovery_conflict",
                "project_layout_continuation AFTER ProjectLayoutPlanError "
                "project.layout.recovery_conflict",
                "project_layout_framework_transaction AFTER ProjectLayoutPlanError "
                "project.layout.framework_transaction_conflict",
            ],
        )

    def test_mutated_keyword_default_contents_refuse(self):
        from literate_ai.adapters import component_namespace_closing as closing
        from literate_ai.adapters.project_layout_planning import ProjectLayoutPlanError

        guard = closing.require_restored_closure_owner
        keywords = closing._residual.__kwdefaults__
        keywords["complete"] = True
        try:
            with self.assertRaises(ProjectLayoutPlanError):
                guard()
        finally:
            keywords["complete"] = False
        self.assertIs(guard(), closing.restored_source_closure_records)

    def test_changed_delegate_or_rebound_guard_refuses(self):
        from unittest.mock import patch

        from literate_ai.adapters import component_namespace_closing as closing
        from literate_ai.adapters.project_layout_planning import ProjectLayoutPlanError

        original = closing.require_restored_closure_owner()
        self.assertIs(original, closing.restored_source_closure_records)
        guard = closing.require_restored_closure_owner
        for name in ("restored_source_closure_records", "_residual", "_fixed_paths"):
            with patch.object(closing, name, lambda *a, **k: set()):
                with self.assertRaises(ProjectLayoutPlanError) as raised:
                    guard()
                self.assertEqual(
                    raised.exception.code, "project.layout.source_namespace_closure"
                )
        with patch.object(closing, "require_restored_closure_owner", lambda: None):
            with self.assertRaises(ProjectLayoutPlanError):
                guard()
        self.assertIs(guard(), original)

    def test_strict_mode_is_opt_in(self):
        import inspect

        from literate_ai.adapters import component_namespace_closing as closing

        parameters = inspect.signature(closing._residual).parameters
        self.assertIs(parameters["complete"].default, False)


if __name__ == "__main__":
    unittest.main()

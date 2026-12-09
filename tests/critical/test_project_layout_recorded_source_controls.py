"""Actual control-only closing and rollback; historical execution modeled.

The application directory is never a closing object. Native POSIX handles here
are source evidence, not installed or supported-platform release qualification.
"""

from __future__ import annotations

import os
import unittest
from unittest.mock import patch

from literate_ai.adapters import component_locks
from literate_ai.adapters import project_layout_framework_finalization as finalization
from literate_ai.adapters import project_layout_framework_ingress as ingress
from literate_ai.adapters import project_layout_framework_source_controls as controls
from literate_ai.adapters import project_layout_framework_transaction as frame
from literate_ai.adapters.component_locks import ComponentLockStoreError
from literate_ai.adapters.project_layout_planning import ProjectLayoutPlanError
from literate_ai.projects import ProjectConfigurationStore
from tests.critical import test_project_layout_framework_cli as support


class SyntheticCrash(Exception):
    """A synthetic in-process crash (never an OSError the lock would wrap)."""


@unittest.skipUnless(
    os.name == "posix", "actual POSIX control handles; Windows remains required"
)
class RecordedSourceControlTests(unittest.TestCase):
    def fixture(self):
        helper = support.FrameworkMigrationCliTests("runTest")
        self.addCleanup(helper.doCleanups)
        project = helper.fixture()
        public, selected = ingress.read_existing_framework_authority(project.root)
        self.addCleanup(ingress.close_observed_framework_selection, selected)
        self.assertTrue(public["applicable"], public["required_owners"])
        (endpoint,) = selected.component_endpoints
        original = dict(selected.original_contents)
        with ProjectConfigurationStore.layout_lock(project.root):
            frame.apply_framework_authority(selected, public["plan_identity"])
        journal, intent = frame._decode(project.root, public["plan_identity"])
        native = {
            path: (project.root / path).stat().st_ino
            for path in endpoint.coordination_paths
        }
        return project, public, endpoint, original, journal, intent, native

    def finish(self, project, public):
        with ProjectConfigurationStore.layout_lock(project.root):
            return finalization.finalize_framework_components(
                project.root, public["plan_identity"]
            )

    def recover(self, project, public, original, native):
        for _repeat in range(2):
            with ProjectConfigurationStore.layout_lock(project.root):
                self.assertTrue(
                    frame.recover_framework_authority(
                        project.root, public["plan_identity"]
                    )["rolled_back"]
                )
        for path, content in original.items():
            self.assertEqual((project.root / path).read_bytes(), content)
        for path, inode in native.items():
            self.assertEqual((project.root / path).stat().st_ino, inode)

    def test_actual_controls_close_restart_and_restore_without_app_directory_move(self):
        project, public, endpoint, original, journal, intent, before = self.fixture()
        source = project.root / endpoint.source_root
        implementation = source / "implementation/main.py"
        private = source / ".env"
        private.write_bytes(b"synthetic private fixture, never credentials\n")
        nodes = source.stat().st_ino, implementation.stat().st_ino
        history = (journal / "intent.json").read_bytes()
        real = controls.os.open
        opened = []

        def guarded(path, *args, **kwargs):
            if str(path) in (str(private), private.name):
                opened.append(path)
                raise AssertionError("application private file opened")
            return real(path, *args, **kwargs)

        with patch.object(controls.os, "open", guarded):
            for _restart in range(2):
                result = self.finish(project, public)
                self.assertTrue(result["components_finalized"])
                self.assertFalse(result["full_containment"])
                self.assertEqual(result["normal_producers"], [])
        self.assertEqual(opened, [])
        self.assertEqual((source.stat().st_ino, implementation.stat().st_ino), nodes)
        self.assertEqual((journal / "intent.json").read_bytes(), history)
        ((record, path, rows),) = controls.records(project.root, journal, intent)
        self.assertTrue(all(archived for _, _, archived in rows))
        self.assertEqual(record["source_root"], endpoint.source_root)
        for coordinate, actual, _archived in rows:
            self.assertEqual(actual.stat().st_ino, before[coordinate])
            self.assertFalse((project.root / coordinate).exists())
        with patch.object(
            component_locks,
            "exclusive_cache_lock",
            side_effect=AssertionError("retired normal store creating open"),
        ) as opener:
            with self.assertRaises(ComponentLockStoreError):
                with endpoint.original_lock_store.operation():
                    self.fail("retired original store accepted")
        opener.assert_not_called()
        self.assertTrue(all(not (project.root / name).exists() for name in before))
        self.recover(project, public, original, before)
        self.assertEqual(
            private.read_bytes(), b"synthetic private fixture, never credentials\n"
        )
        self.assertEqual((source.stat().st_ino, implementation.stat().st_ino), nodes)

    def test_equal_byte_foreign_control_does_not_replace_archived_inode(self):
        project, public, endpoint, original, journal, intent, before = self.fixture()
        self.finish(project, public)
        ((record, _path, rows),) = controls.records(project.root, journal, intent)
        coordinate, archive, _ = rows[0]
        foreign = project.root / coordinate
        payload = archive.read_bytes()
        foreign.write_bytes(payload)
        node = foreign.stat().st_ino
        with self.assertRaises(ProjectLayoutPlanError):
            self.finish(project, public)
        self.assertEqual(foreign.read_bytes(), payload)
        self.assertEqual(foreign.stat().st_ino, node)
        self.assertEqual(archive.stat().st_ino, before[coordinate])
        foreign.unlink()  # only this test's synthetic foreign leaf
        self.recover(project, public, original, before)

    def test_new_source_git_boundary_refuses_before_control_archive_creation(self):
        project, public, endpoint, original, journal, intent, before = self.fixture()
        boundary = project.root / endpoint.source_root / ".git"
        boundary.mkdir()
        path = controls._path(
            project.root,
            controls._expected(project.root, intent, intent["components"][0]),
        )
        with self.assertRaises(ProjectLayoutPlanError):
            self.finish(project, public)
        self.assertFalse(path.exists())
        for coordinate, inode in before.items():
            self.assertEqual((project.root / coordinate).stat().st_ino, inode)
        boundary.rmdir()  # only this test's synthetic marker
        self.recover(project, public, original, before)

    # int13: the framework residue decoder admits a ROLLED-BACK control journal
    # only through the control owner's ONE canonical decoder; exact names.
    def test_restored_control_journal_is_exact_framework_residue(self):
        import shutil

        project, public, endpoint, original, journal, intent, before = self.fixture()
        root, base = project.root, project.root / "litai"
        self.finish(project, public)
        ((_record, path, _rows),) = controls.records(root, journal, intent)
        # Archived controls are NOT restorable residue.
        with self.assertRaises(ProjectLayoutPlanError):
            controls.admit_restored_controls(root, base, intent, journal)
        self.recover(project, public, original, before)
        prefix = path.relative_to(base).as_posix()
        owner = journal.relative_to(base).as_posix()
        expected = {prefix, f"{prefix}/intent.json", f"{prefix}/controls"}
        # int14: the framework owner's anchor + closed record for index 0.
        expected |= {
            f"{owner}/source-controls-00000",
            f"{owner}/source-controls-00000-closed",
        }
        self.assertEqual(
            controls.admit_restored_controls(root, base, intent, journal), expected
        )
        # Retained evidence: nothing in the journal is removed by admission.
        self.assertTrue((path / "intent.json").exists())

        def refused():
            with self.assertRaises(ProjectLayoutPlanError):
                controls.admit_restored_controls(root, base, intent, journal)

        # A foreign member in the journal, and an extra archive member.
        for extra in (path / "foreign.txt", path / "controls" / "00000"):
            extra.write_bytes(b"x")
            refused()
            extra.unlink()  # only this test's synthetic leaf
        # A changed journal or archive security policy.
        for directory in (path, path / "controls"):
            mode = directory.stat().st_mode & 0o7777
            directory.chmod(0o750)
            refused()
            directory.chmod(mode)
        # An unrelated same-prefix sibling is never admitted by name.
        sibling = path.parent / (path.name[:-8] + "deadbeef")
        sibling.mkdir()
        self.assertEqual(
            controls.admit_restored_controls(root, base, intent, journal), expected
        )
        sibling.rmdir()  # only this test's synthetic directory
        # Anchored facts (exact name, _expected from the framework intent, the
        # ORIGINAL control inodes restored live, empty archive) and (int14) the
        # framework owner's creation anchor refuse a recomputed record.
        import json

        from literate_ai.adapters import project_layout_migration as filesystem
        from literate_ai.contracts import canonical_identity, canonical_json_bytes

        original = json.loads((path / "intent.json").read_bytes())
        original.pop("identity")

        def rewrite(record):
            def build(node, security):
                record["intent_node"], record["intent_security"] = node, security
                return (
                    canonical_json_bytes(
                        {**record, "identity": canonical_identity(record).uri}
                    )
                    + b"\n"
                )

            filesystem._write_witnessed(path / "intent.replacement", build)
            os.replace(path / "intent.replacement", path / "intent.json")

        # A recomputed record that changes ANY anchored fact refuses.
        coordinate = sorted(original["controls"])[0]
        for field, value in (
            ("source_node", [0, 0, 0]),
            ("plan_identity", "sha256:" + "1" * 64),
            (
                "controls",
                {
                    **original["controls"],
                    coordinate: {**original["controls"][coordinate], "slot": "99999"},
                },
            ),
        ):
            rewrite({**original, field: value})
            refused()
        # A replaced (same-bytes, new-node) intent is not the recorded node.
        copy = path / "intent.json.copy"
        shutil.copy2(path / "intent.json", copy)
        os.replace(copy, path / "intent.json")
        refused()

    # int14 (DESIGN.md §7.2): the framework owner's anchor, written into the
    # framework journal while the control journal is unpublished staging and
    # flushed before publication, is what a successor-declared control
    # journal is verified against, inside the framework canonical decoder.
    def _recompute(self, path, *, closed=True):
        """The Codex counters (int13 92b7f582 / 957129b2): replace the child
        ``intent.json`` (and add a child ``closed``) with NEW nodes whose
        self-described witnesses are recomputed; every anchored fact kept."""
        import json

        from literate_ai.adapters import project_layout_migration as filesystem
        from literate_ai.contracts import canonical_identity, canonical_json_bytes

        record = json.loads((path / "intent.json").read_bytes())
        record.pop("identity")

        def build(node, security):
            record["intent_node"], record["intent_security"] = node, security
            return (
                canonical_json_bytes(
                    {**record, "identity": canonical_identity(record).uri}
                )
                + b"\n"
            )

        filesystem._write_witnessed(path / "intent-replacement", build)
        os.replace(path / "intent-replacement", path / "intent.json")
        if closed:
            identity = canonical_identity(record).uri

            def marker(node, security):
                return (
                    canonical_json_bytes(
                        controls._closed_record(identity, node, security)
                    )
                    + b"\n"
                )

            filesystem._write_witnessed(path / "closed-replacement", marker)
            os.replace(path / "closed-replacement", path / "closed")

    def _refuses(self, project, public, journal, intent):
        with self.assertRaises(ProjectLayoutPlanError):
            frame._decode(project.root, public["plan_identity"])
        with self.assertRaises(ProjectLayoutPlanError):
            controls.admit_restored_controls(
                project.root, project.root / "litai", intent, journal
            )

    def test_recomputed_child_record_after_recovery_refuses_in_owner_decode(self):
        project, public, endpoint, original, journal, intent, before = self.fixture()
        self.finish(project, public)
        self.recover(project, public, original, before)
        ((_record, path, _rows),) = controls.records(project.root, journal, intent)
        frame._decode(project.root, public["plan_identity"])
        history = (journal / "intent.json").read_bytes()
        self._recompute(path)
        self._refuses(project, public, journal, intent)
        # Intent-only replacement (no child closed) refuses on the anchor.
        os.unlink(path / "closed")  # only this test's synthetic leaf
        self._refuses(project, public, journal, intent)
        self.assertEqual((journal / "intent.json").read_bytes(), history)
        for coordinate, inode in before.items():
            self.assertEqual((project.root / coordinate).stat().st_ino, inode)

    def test_recomputed_child_record_while_archived_before_recovery_refuses(self):
        project, public, endpoint, original, journal, intent, before = self.fixture()
        self.finish(project, public)
        ((_record, path, rows),) = controls.records(project.root, journal, intent)
        self.assertTrue(all(archived for _, _, archived in rows))
        held = project.root / "litai" / "held-original-intent"
        os.link(path / "intent.json", held)  # keep the ORIGINAL node
        self._recompute(path, closed=False)
        with self.assertRaises(ProjectLayoutPlanError):
            frame._decode(project.root, public["plan_identity"])
        with self.assertRaises(ProjectLayoutPlanError):
            controls.records(project.root, journal, intent)
        with self.assertRaises(ProjectLayoutPlanError):
            with ProjectConfigurationStore.layout_lock(project.root):
                frame.recover_framework_authority(project.root, public["plan_identity"])
        # Refused before any control moved: still archived as the original nodes.
        for coordinate, actual, _archived in rows:
            self.assertEqual(actual.stat().st_ino, before[coordinate])
            self.assertFalse((project.root / coordinate).exists())
        os.replace(held, path / "intent.json")  # the original node back
        self.recover(project, public, original, before)

    def test_anchor_is_created_before_publication_and_owner_bound(self):
        import json

        project, public, endpoint, original, journal, intent, before = self.fixture()
        expected = controls._expected(project.root, intent, intent["components"][0])
        path = controls._path(project.root, expected)
        listing = sorted(os.listdir(path.parent))
        real = controls.native._parent_scope
        seen = []

        def crash(namespace, parent):
            # The publication scope of the control journal's parent: the
            # anchor is durable in the framework journal BEFORE publication.
            if parent == path.parent and (journal / "source-controls-00000").exists():
                seen.append(True)
                raise SyntheticCrash("crash before control journal publication")
            return real(namespace, parent)

        # Not a pinned delegate: the finalizer's binding check stays intact.
        with patch.object(controls.native, "_parent_scope", crash):
            with self.assertRaises(SyntheticCrash):
                self.finish(project, public)
        self.assertEqual(seen, [True])
        self.assertFalse(path.exists())
        # Staging lives in the framework journal's own custody, exact name;
        # the metadata directory gained no sibling.
        self.assertEqual(sorted(os.listdir(path.parent)), listing)
        anchor = json.loads((journal / "source-controls-00000").read_bytes())
        staging = journal / anchor["staging"]
        self.assertEqual(staging.name, "source-controls-00000-staging")
        self.assertTrue((staging / "intent.json").is_file())
        # The canonical decoder accepts an anchor whose child is unpublished.
        frame._decode(project.root, public["plan_identity"])
        for coordinate, inode in before.items():
            self.assertEqual((project.root / coordinate).stat().st_ino, inode)
        # Restart publishes THAT anchored staging (same node), then closes.
        node = staging.stat().st_ino
        self.assertIs(controls.native._parent_scope, real)
        self.finish(project, public)
        self.assertEqual(path.stat().st_ino, node)
        self.assertFalse(staging.exists())
        self.assertTrue((journal / "source-controls-00000-closed").exists())
        # A published control journal without its owner anchor refuses.
        moved = project.root / "litai" / "held-anchor"
        os.rename(journal / "source-controls-00000", moved)
        with self.assertRaises(ProjectLayoutPlanError):
            frame._decode(project.root, public["plan_identity"])
        os.rename(moved, journal / "source-controls-00000")
        self.recover(project, public, original, before)

    def _crash_before_anchor(self, project, public, journal):
        real = controls.native._parent_scope
        staging = journal / "source-controls-00000-staging"

        def crash(namespace, parent):
            # The anchor's own write scope, after the staged record exists.
            if parent == journal and (staging / "intent.json").exists():
                raise SyntheticCrash("crash before the owner anchor")
            return real(namespace, parent)

        with patch.object(controls.native, "_parent_scope", crash):
            with self.assertRaises(SyntheticCrash):
                self.finish(project, public)
        self.assertFalse((journal / "source-controls-00000").exists())
        self.assertTrue((staging / "intent.json").is_file())
        return staging

    def test_crash_before_anchor_recovers_with_exact_owner_staging(self):
        project, public, endpoint, original, journal, intent, before = self.fixture()
        expected = controls._expected(project.root, intent, intent["components"][0])
        path = controls._path(project.root, expected)
        listing = sorted(os.listdir(path.parent))
        staging = self._crash_before_anchor(project, public, journal)
        # No published journal, no unknown sibling, no control moved.
        self.assertFalse(path.exists())
        self.assertEqual(sorted(os.listdir(path.parent)), listing)
        for coordinate, inode in before.items():
            self.assertEqual((project.root / coordinate).stat().st_ino, inode)
        frame._decode(project.root, public["plan_identity"])
        self.recover(project, public, original, before)
        base = project.root / "litai"
        owner = journal.relative_to(base).as_posix()
        self.assertEqual(
            controls.admit_restored_controls(project.root, base, intent, journal),
            {
                f"{owner}/{staging.name}",
                f"{owner}/{staging.name}/intent.json",
                f"{owner}/{staging.name}/controls",
            },
        )
        # Unanchored staging holding unrecorded data refuses (no waiver).
        extra = staging / "foreign"
        extra.write_bytes(b"x")
        with self.assertRaises(ProjectLayoutPlanError):
            frame._decode(project.root, public["plan_identity"])
        extra.unlink()  # only this test's synthetic leaf

    def test_crash_before_anchor_resumes_the_same_staged_record(self):
        project, public, endpoint, original, journal, intent, before = self.fixture()
        staging = self._crash_before_anchor(project, public, journal)
        node = (staging / "intent.json").stat().st_ino
        self.finish(project, public)
        ((_record, path, rows),) = controls.records(project.root, journal, intent)
        self.assertEqual((path / "intent.json").stat().st_ino, node)
        self.assertTrue(all(archived for _, _, archived in rows))
        self.assertFalse(staging.exists())
        self.recover(project, public, original, before)

    # int14 (Codex exact-census audit): a completed framework prefix is only
    # the placed journal BEFORE any native close; every control-owner state
    # (staged before the anchor, anchored unpublished staging, published
    # control journal + closed record) refuses typed, never admitted by name.
    def _prefix_refuses(self, project):
        with self.assertRaises(ProjectLayoutPlanError):
            frame.completed_framework_prefix(project.root)

    def test_completed_prefix_refuses_staging_before_anchor(self):
        project, public, endpoint, original, journal, intent, before = self.fixture()
        self.assertIsNotNone(frame.completed_framework_prefix(project.root))
        self._crash_before_anchor(project, public, journal)
        self._prefix_refuses(project)
        self.recover(project, public, original, before)

    def test_completed_prefix_refuses_anchored_unpublished_staging(self):
        project, public, endpoint, original, journal, intent, before = self.fixture()
        expected = controls._expected(project.root, intent, intent["components"][0])
        path = controls._path(project.root, expected)
        real = controls.native._parent_scope

        def crash(namespace, parent):
            if parent == path.parent and (journal / "source-controls-00000").exists():
                raise SyntheticCrash("crash before control journal publication")
            return real(namespace, parent)

        with patch.object(controls.native, "_parent_scope", crash):
            with self.assertRaises(SyntheticCrash):
                self.finish(project, public)
        self.assertTrue((journal / "source-controls-00000-staging").is_dir())
        self._prefix_refuses(project)
        self.recover(project, public, original, before)

    def test_completed_prefix_refuses_published_control_journal(self):
        project, public, endpoint, original, journal, intent, before = self.fixture()
        self.finish(project, public)
        ((_record, path, _rows),) = controls.records(project.root, journal, intent)
        self.assertTrue(path.is_dir())
        self.assertTrue((journal / "source-controls-00000-closed").exists())
        self._prefix_refuses(project)
        self.recover(project, public, original, before)

    def test_unknown_framework_identity_is_a_typed_owner_conflict(self):
        from literate_ai.contracts import canonical_identity

        project, public, endpoint, original, journal, intent, before = self.fixture()
        listing = sorted(os.listdir(journal.parent))
        unknown = canonical_identity({"unknown": "framework plan"}).uri
        with self.assertRaises(ProjectLayoutPlanError):
            frame._decode(project.root, unknown)
        self.assertEqual(sorted(os.listdir(journal.parent)), listing)
        self.recover(project, public, original, before)

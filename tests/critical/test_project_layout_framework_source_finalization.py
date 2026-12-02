"""Actual normal producers/source control closure and exact native recovery.

Current distribution lookup/initialization lineage are fixture seams. POSIX
source handle coverage is not installed or Windows release qualification.
"""

from __future__ import annotations

import os
import unittest

from literate_ai.adapters import project_layout_framework_finalization as finalization
from literate_ai.adapters import project_layout_framework_source_closure as closing
from literate_ai.adapters import project_layout_framework_transaction as framework
from literate_ai.adapters.component_locks import ComponentLockStoreError
from literate_ai.adapters.lifecycle_lock import hold_project_lifecycle_lock
from literate_ai.adapters.project_layout_planning import ProjectLayoutPlanError
from literate_ai.projects import ProjectConfigurationStore
from tests.critical import test_project_layout_framework_producer_renewal as support
from tests.critical.test_update_layout_compensation_census import secure_census


@unittest.skipUnless(
    os.name == "posix", "POSIX source handle coverage; Windows remains required"
)
class FrameworkSourceFinalizationTests(unittest.TestCase):
    def journey(self, *, renew):
        helper = support.FrameworkProducerRenewalTests("runTest")
        self.addCleanup(helper.doCleanups)
        project, public, endpoint, original = helper.fixture(alternate=renew)
        before = {
            path: (project.root / path).stat().st_ino
            for path in endpoint.coordination_paths
        }
        with ProjectConfigurationStore.layout_lock(project.root):
            prepared = helper.prepare(project, endpoint, alternate=renew)
            if renew:
                self.assertTrue(
                    helper.renew(project, public, endpoint, prepared)["current"]
                )
            result = finalization.finalize_framework_components(
                project.root, public["plan_identity"]
            )
            self.assertTrue(result["components_finalized"])
            self.assertFalse(result["full_containment"])
            self.assertFalse((project.root / endpoint.source_root).exists())
            journal, intent = framework._decode(project.root, public["plan_identity"])
            ((record, archive, archived),) = closing.records(
                project.root, journal, intent
            )
            self.assertTrue(archived)
            for path, inode in before.items():
                self.assertEqual(
                    (archive / path.removeprefix(endpoint.source_root + "/"))
                    .stat()
                    .st_ino,
                    inode,
                )
            self.assertEqual(record["source_root"], endpoint.source_root)
            # Under the lifecycle owner, so the archived-source refusal is what
            # fires, not the lifecycle owner requirement.
            with hold_project_lifecycle_lock(project.root, operation="test-fixture"):
                with self.assertRaises(ComponentLockStoreError) as refused:
                    endpoint.original_lock_store.update(prepared.result.lock)
            self.assertNotEqual(refused.exception.code, "lifecycle.owner_required")
            self.assertFalse((project.root / endpoint.source_root).exists())
        # A separate lease and new real preparations establish restart behavior;
        # original source proof/currentness is never restored from stored data.
        with ProjectConfigurationStore.layout_lock(project.root):
            self.assertTrue(
                finalization.finalize_framework_components(
                    project.root, public["plan_identity"]
                )["components_finalized"]
            )
        helper.recover(project, public, original)
        for path, inode in before.items():
            self.assertEqual((project.root / path).stat().st_ino, inode)

    def test_current_original_pair_closes_controls_and_fresh_restart_recovers(self):
        self.journey(renew=False)

    def test_actually_renewed_pair_closes_controls_and_recovers_original_history(self):
        self.journey(renew=True)


@unittest.skipUnless(
    os.name == "posix", "POSIX source handle coverage; Windows remains required"
)
class FrameworkSourceClosureResidueTests(unittest.TestCase):
    """A ROLLED-BACK framework journal's ``retired-source`` evidence is the
    metadata rollback's successor residue ONLY through this owner's durable
    facts. A ``.pending-*`` leaf the intent did not RESERVE (any other name)
    holding the EXACT canonical record bytes still refuses typed as
    unsupported residue, and nothing changes; the RESERVED pending leaf is
    admitted only as its recorded node (a same-bytes new node refuses)."""

    def rolled_back(self):
        helper = support.FrameworkProducerRenewalTests("runTest")
        self.addCleanup(helper.doCleanups)
        project, public, _endpoint, original = helper.fixture(alternate=False)
        with ProjectConfigurationStore.layout_lock(project.root):
            finalization.finalize_framework_components(
                project.root, public["plan_identity"]
            )
        helper.recover(project, public, original)
        journal, intent = framework._decode(project.root, public["plan_identity"])
        record = closing._expected(
            project.root, journal, intent, intent["components"][0]
        )
        return project, public, journal, intent, closing._paths(
            project.root, journal, record
        )

    def test_restored_published_record_is_the_owners_residue(self):
        project, _public, journal, intent, (source, archive, path) = (
            self.rolled_back()
        )
        self.assertTrue(source.is_dir())
        self.assertFalse(archive.exists())
        self.assertTrue(path.is_file())
        self.assertEqual(
            closing.restored_closure_records(project.root, journal, intent),
            {path.name},
        )

    def _reserved_pending(self):
        """The rolled-back journal with its record moved back (same node) to
        the RESERVED pending coordinate: exactly the state an interrupted
        close leaves before publishing its record."""
        project, public, journal, intent, (source, archive, path) = (
            self.rolled_back()
        )
        reservations = closing.framework_closure_reservations(intent)
        self.assertEqual(
            set(reservations), {intent["components"][0]["source_root"]}
        )
        (row,) = reservations.values()
        self.assertFalse((journal / row["leaf"]).exists())
        self.assertEqual(
            list(framework._live_witness(path)), [row["node"], row["security"]]
        )
        pending = path.parent / row["pending"]
        os.rename(path, pending)
        return project, public, journal, intent, pending, row

    def test_reserved_pending_leaf_is_admitted_by_its_node(self):
        project, _public, journal, intent, pending, _row = self._reserved_pending()
        census = secure_census(project.root)
        self.assertEqual(
            closing.restored_closure_records(project.root, journal, intent),
            {pending.name},
        )
        self.assertEqual(secure_census(project.root), census)

    def test_same_bytes_new_node_at_the_reserved_pending_refuses(self):
        project, public, journal, intent, pending, _row = self._reserved_pending()
        payload = pending.read_bytes()
        before = os.lstat(pending)
        # The same-bytes substitute is created WHILE the reserved node still
        # exists (no inode reuse), proved distinct, then renamed over it.
        substitute = pending.with_name("substitute-" + pending.name)
        substitute.write_bytes(payload)
        os.chmod(substitute, 0o600)
        node = os.lstat(substitute)
        self.assertNotEqual((node.st_dev, node.st_ino), (before.st_dev, before.st_ino))
        os.replace(substitute, pending)
        self.assertEqual(os.lstat(pending).st_ino, node.st_ino)
        census = secure_census(project.root)
        with self.assertRaises(ProjectLayoutPlanError) as raised:
            closing.restored_closure_records(project.root, journal, intent)
        self.assertEqual(
            raised.exception.code, "project.layout.framework_source_closure_conflict"
        )
        self.assertIn("owner-reserved node", str(raised.exception))
        with self.assertRaises(ProjectLayoutPlanError):
            framework.admit_framework_residue(
                project.root, project.root / "litai", public["plan_identity"]
            )
        self.assertEqual(secure_census(project.root), census)
        self.assertEqual(os.lstat(pending).st_ino, node.st_ino)
        self.assertEqual(pending.read_bytes(), payload)

    def test_exact_bytes_pending_leaf_is_unsupported_residue(self):
        project, public, journal, intent, (_source, archive, path) = (
            self.rolled_back()
        )
        pending = path.parent / ("." + archive.name + ".pending-forged0")
        pending.write_bytes(path.read_bytes())
        os.chmod(pending, 0o600)
        census = secure_census(project.root)
        with self.assertRaises(ProjectLayoutPlanError) as raised:
            closing.restored_closure_records(project.root, journal, intent)
        self.assertEqual(
            raised.exception.code, "project.layout.framework_source_closure_conflict"
        )
        self.assertIn("unsupported residue", str(raised.exception))
        # The metadata rollback's successor-residue decoder refuses the same.
        with self.assertRaises(ProjectLayoutPlanError) as raised:
            framework.admit_framework_residue(
                project.root, project.root / "litai", public["plan_identity"]
            )
        self.assertEqual(
            raised.exception.code, "project.layout.framework_source_closure_conflict"
        )
        self.assertEqual(secure_census(project.root), census)

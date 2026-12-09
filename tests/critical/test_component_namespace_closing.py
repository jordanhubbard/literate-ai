"""Real original FD/directory custody; Component admission/currentness is modeled.

These controls do not qualify a public Component or native Windows retirement.
"""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from literate_ai._cache_lock import exclusive_cache_lock
from literate_ai.adapters import component_namespace_closing as closing
from literate_ai.adapters import project_layout_continuation as catalog
from literate_ai.adapters import project_layout_framework_transaction as framework
from literate_ai.adapters.component_locks import (
    ComponentLockStore,
    ComponentLockStoreError,
)
from literate_ai.adapters.project_layout_continuation import journal_path
from literate_ai.contracts import canonical_identity, canonical_json_bytes
from literate_ai.projects import ProjectConfigurationStore


@unittest.skipUnless(os.name == "posix", "actual POSIX rename/FD controls only")
class SourceNamespaceClosingTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name).resolve()
        self.source_relative = "components/example"
        self.destination_relative = "litai/components/example"
        self.source = self.root / self.source_relative
        self.destination = self.root / self.destination_relative
        self.source.mkdir(parents=True)
        self.destination.mkdir(parents=True)
        config = json.loads(
            (Path(__file__).resolve().parents[2] / "literate.project.json").read_bytes()
        )
        config["framework_directory"] = "litai"
        config["component_roots"] = ["components", "litai/components"]
        manifest = self.root / "litai/literate.project.json"
        manifest.write_bytes(canonical_json_bytes(config) + b"\n")
        subprocess.run(
            ["git", "init", "-q", "-b", "main", str(self.root)],
            check=True,
            capture_output=True,
            timeout=15,
        )
        self.payload = b"original imported public Component metadata\n"
        authored = self.source / "component.md"
        authored.write_bytes(self.payload)
        node = authored.stat()
        self.payloads = {
            "component.md": {
                "node": [node.st_dev, node.st_ino, node.st_mode],
                "mode": node.st_mode & 0o7777,
                "identity": "sha256:" + hashlib.sha256(self.payload).hexdigest(),
            }
        }
        self.store = ComponentLockStore(self.source)
        self.paths = (self.store.operation_lock_path, self.store.write_lock_path)
        with ProjectConfigurationStore.layout_lock(self.root):
            for path in self.paths:
                with exclusive_cache_lock(path):
                    pass
        self.expected_coordination = {}
        for path in self.paths:
            descriptor = os.open(
                path,
                os.O_RDWR | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0),
            )
            try:
                self.expected_coordination[path.relative_to(self.root).as_posix()] = (
                    closing._file_record(descriptor)
                )
            finally:
                os.close(descriptor)
        authored.rename(self.destination / "component.md")
        self.snapshot = ProjectConfigurationStore(self.root).read()
        plan = {
            "schema": "literate-ai/project-layout-catalog-continuation@1",
            "mode": "read-only",
            "transaction_mode": "contained-catalog-continuation",
            "project": str(self.root),
            "project_id": config["project_id"],
            "framework_directory": "litai",
            "inventory_identity": canonical_identity(
                {"modeled": "Component classification"}
            ).uri,
            "root_node": list(closing.directory_node(self.root)),
            "framework_node": list(closing.directory_node(self.root / "litai")),
            "git_state": None,
            "framework_git_state": None,
            "placements": {
                self.source_relative + "/component.md": {
                    "destination": self.destination_relative + "/component.md",
                    "from": self.payloads["component.md"]["identity"],
                    "to": self.payloads["component.md"]["identity"],
                    "mode": self.payloads["component.md"]["mode"],
                }
            },
            "resident_edits": {},
            "reference_edits": {},
            "held": [],
            "blockers": [],
            "blocked_references": [],
            "renewal": [],
            "applicable": True,
            "writes": False,
            "full_containment": False,
        }
        plan["plan_identity"] = canonical_identity(plan).uri
        self.journal = journal_path(self.root, plan["plan_identity"])
        (self.journal / "retired-source").mkdir(parents=True)
        self.result = {
            "schema": "literate-ai/project-layout-catalog-continuation-result@1",
            "operation": "apply",
            "plan": plan,
            "writes": True,
            "full_containment": False,
            "qualification": False,
            "journal": str(self.journal),
            "retained_scaffolding": [],
            "applied": True,
        }
        self.transition = SimpleNamespace(
            source_root=self.source_relative,
            manifest_identity=self.payloads["component.md"]["identity"],
            original_lock_store=self.store,
            coordination_paths=tuple(self.expected_coordination),
        )

        def admit(value):
            if value is not self.transition:
                raise ValueError("modeled original admission differs")

        def destination_current(value, snapshot):
            admit(value)
            self.assertEqual(snapshot.content, self.snapshot.content)
            self.assertEqual(
                (self.destination / "component.md").read_bytes(), self.payload
            )

        original_intent = {
            "plan": plan,
            "components": [
                {
                    "source_root": self.source_relative,
                    "manifest_identity": self.transition.manifest_identity,
                }
            ],
            "entries": {
                self.source_relative + "/component.md": {
                    "node": self.payloads["component.md"]["node"],
                    "mode": self.payloads["component.md"]["mode"],
                    "from": self.payloads["component.md"]["identity"],
                }
            },
            "original_directories": {
                self.source_relative: list(closing.directory_node(self.source)),
                "components": list(closing.directory_node(self.source.parent)),
            },
            "source_coordination": self.expected_coordination,
            "journal_directories": {
                "retired-source": list(
                    closing.directory_node(self.journal / "retired-source")
                )
            },
        }

        def original_journal(root, expected):
            self.assertEqual(root, self.root)
            self.assertEqual(expected, plan["plan_identity"])
            return original_intent

        # int23 (PC v2): the catalog placement owner's ORIGINAL reservation,
        # made by the same owner function ``_stage`` calls before intent.json
        # (journal decoding is modeled by this fixture). Dormant: a top-level
        # journal leaf, ``retired-source`` stays empty.
        original_intent["closure_reservations"] = {
            self.source_relative: closing.reserve_closure_leaf(
                self.root,
                self.journal,
                original_intent,
                self.source_relative,
                self.journal / "closure-00000",
            )
        }
        self.original_intent = original_intent
        third = patch.object(closing, "_original_intent", original_journal)
        third.start()
        self.addCleanup(third.stop)
        first = patch.object(closing, "_admit", admit)
        second = patch.object(closing, "_destination_current", destination_current)
        first.start()
        second.start()
        self.addCleanup(first.stop)
        self.addCleanup(second.stop)

    def enter_closing(self):
        return closing.source_namespace_closing(
            self.transition,
            result=self.result,
            snapshot=self.snapshot,
            expected_coordination=self.expected_coordination,
            empty_directories={},
            payloads=self.payloads,
        )

    def test_retirement_preserves_locked_inodes_and_normal_store_is_not_retargeted(
        self,
    ):
        before = {path.name: path.stat().st_ino for path in self.paths}
        original_root = self.store.root
        with self.enter_closing() as owner:
            record = closing.source_namespace_record(owner)
            closing.retire_source_namespace(owner)
            source, archive, intent = closing._fixed_paths(self.root, record)
            self.assertFalse(source.exists())
            self.assertEqual(
                {name: (archive / name).stat().st_ino for name in before}, before
            )
            self.assertTrue(intent.is_file())
            closing.require_source_closing_current(owner)
            with self.assertRaises(ComponentLockStoreError):
                with self.store.operation():
                    self.fail("old normal source store entered mutation")
            self.assertFalse(source.exists())
            self.assertIs(self.store.root, original_root)
        with self.assertRaises(ValueError):
            closing.require_source_closing_current(owner)
        self.assertTrue(archive.is_dir())

    def test_restore_original_directory_precedes_normal_source_fences_and_repeats(self):
        with self.enter_closing() as owner:
            record = closing.source_namespace_record(owner)
            closing.retire_source_namespace(owner)
        source, archive, intent = closing._fixed_paths(self.root, record)
        reopened = closing.read_source_namespace_record(
            self.root, self.result["plan"], intent
        )
        with closing.restored_source_namespace(self.root, reopened) as restored:
            self.assertEqual(restored, source)
            self.assertFalse(archive.exists())
            for path in self.paths:
                with exclusive_cache_lock(path, timeout_seconds=0):
                    self.assertTrue(path.is_file())
            (self.destination / "component.md").rename(source / "component.md")
        with closing.restored_source_namespace(self.root, reopened):
            self.assertEqual((source / "component.md").read_bytes(), self.payload)
        self.assertEqual(self.store.root, source)

    def _rolled_back(self):
        """Actual retire + restore of the closing record (owner journal
        decoding modeled by this fixture): the record stays as evidence in
        ``retired-source`` beside the restored source."""
        with self.enter_closing() as owner:
            record = closing.source_namespace_record(owner)
            closing.retire_source_namespace(owner)
        _, _, path = closing._fixed_paths(self.root, record)
        reopened = closing.read_source_namespace_record(
            self.root, self.result["plan"], path
        )
        with closing.restored_source_namespace(self.root, reopened):
            (self.destination / "component.md").rename(self.source / "component.md")
        intent = closing._original_intent(
            self.root, self.result["plan"]["plan_identity"]
        )
        return intent, path.name

    def _consumers(self):
        return (
            (catalog, "project.layout.recovery_conflict"),
            (framework, "project.layout.framework_transaction_conflict"),
        )

    def test_rolled_back_record_is_residue_through_each_bound_consumer(self):
        intent, name = self._rolled_back()
        self.assertEqual(
            closing.restored_source_closure_records(self.root, self.journal, intent),
            self._admitted(name),
        )
        for consumer, _code in self._consumers():
            self.assertEqual(
                consumer._restored_closure_records(self.root, self.journal, intent),
                self._admitted(name),
            )

    def _refuses(self, intent, error=ValueError):
        with self.assertRaises(error):
            closing.restored_source_closure_records(self.root, self.journal, intent)
        for consumer, _code in self._consumers():
            with self.assertRaises(error):
                consumer._restored_closure_records(self.root, self.journal, intent)

    def test_rolled_back_missing_payload_refuses(self):
        intent, _ = self._rolled_back()
        (self.source / "component.md").unlink()
        self._refuses(intent)

    def test_rolled_back_replaced_node_refuses(self):
        intent, _ = self._rolled_back()
        payload = self.source / "component.md"
        replacement = self.source / "replacement.tmp"
        replacement.write_bytes(payload.read_bytes())
        os.chmod(replacement, payload.stat().st_mode & 0o7777)
        os.replace(replacement, payload)
        self._refuses(intent)

    def _admitted(self, name):
        """A published record's residue names: the record (the reserved
        inode, renamed); the dormant leaf no longer exists."""
        return {name}

    def _interrupted(self):
        """int23 (PC v2): the REAL closing owner interrupted at its record
        publication: the ORIGINAL reserved leaf was renamed to its recorded
        pending coordinate, no record was published, the source was never
        retired. The modeled rollback hands the payload back to the source."""
        container = self.journal / "retired-source"
        self.assertEqual(list(container.iterdir()), [])
        self.assertTrue((self.journal / "closure-00000").is_file())
        real = closing.move_file_between_owned_parents_exclusive

        def crash(source, target, **kwargs):
            if Path(target).suffix == ".json":
                raise RuntimeError("process boundary at record publication")
            return real(source, target, **kwargs)

        with patch.object(closing, "move_file_between_owned_parents_exclusive", crash):
            with self.assertRaisesRegex(RuntimeError, "process boundary"):
                with self.enter_closing():
                    self.fail("record published")
        (self.destination / "component.md").rename(self.source / "component.md")
        intent = closing._original_intent(
            self.root, self.result["plan"]["plan_identity"]
        )
        row = intent["closure_reservations"][self.source_relative]
        self.assertFalse((self.journal / "closure-00000").exists())
        self.assertEqual([p.name for p in container.iterdir()], [row["pending"]])
        return intent, container, row["pending"]

    def _unadmitted(self, intent):
        """The consumers' closing membership (present == admitted): names in
        ``retired-source`` the closing owner does NOT return, which the
        consumer refuses typed (``admit_catalog_residue``)."""
        container = self.journal / "retired-source"
        admitted = closing.restored_source_closure_records(
            self.root, self.journal, intent
        )
        for consumer, _code in self._consumers():
            self.assertEqual(
                consumer._restored_closure_records(self.root, self.journal, intent),
                admitted,
            )
        return {p.name for p in container.iterdir()} - admitted

    def _replace(self, path, content):
        """Same name, NEW inode, same mode."""
        copy = path.parent / "replacement.tmp"
        copy.write_bytes(content)
        os.chmod(copy, path.stat().st_mode & 0o7777)
        os.replace(copy, path)

    def test_dormant_reservation_is_outside_started_close(self):
        intent = self.original_intent
        self.assertEqual(list((self.journal / "retired-source").iterdir()), [])
        self.assertEqual(
            closing.closure_leaves_admitted(self.root, self.journal, intent),
            {"closure-00000"},
        )
        self.assertEqual(
            closing.restored_source_closure_records(self.root, self.journal, intent),
            set(),
        )
        leaf = self.journal / "closure-00000"
        self._replace(leaf, leaf.read_bytes())
        with self.assertRaises(ValueError):
            closing.closure_leaves_admitted(self.root, self.journal, intent)

    def test_owner_reserved_pending_is_residue(self):
        intent, container, pending = self._interrupted()
        row = intent["closure_reservations"][self.source_relative]
        node = (container / pending).stat()
        self.assertEqual(row["node"][:2], [node.st_dev, node.st_ino])
        self.assertEqual(
            closing.restored_source_closure_records(self.root, self.journal, intent),
            {pending},
        )
        for consumer, _code in self._consumers():
            self.assertEqual(
                consumer._restored_closure_records(self.root, self.journal, intent),
                {pending},
            )
        self.assertEqual(self._unadmitted(intent), set())
        self.assertEqual(
            closing.closure_leaves_admitted(self.root, self.journal, intent), set()
        )

    def test_same_bytes_in_a_new_inode_refuses(self):
        intent, container, pending = self._interrupted()
        self._replace(container / pending, (container / pending).read_bytes())
        self._refuses(intent)

    def test_extra_clone_under_an_arbitrary_uuid_is_refused(self):
        intent, container, pending = self._interrupted()
        clone = pending[:-32] + "e" * 32
        (container / clone).write_bytes((container / pending).read_bytes())
        os.chmod(container / clone, 0o600)
        self.assertEqual(self._unadmitted(intent), {clone})

    def test_foreign_and_substituted_entries_refuse(self):
        intent, container, pending = self._interrupted()
        foreign = pending[:-32] + "f" * 32
        (container / foreign).write_bytes(b"{}\n")
        self.assertEqual(self._unadmitted(intent), {foreign})
        (container / foreign).unlink()
        original = (container / pending).read_bytes()
        value = json.loads(original)
        value["payloads"] = {}
        value["identity"] = canonical_identity(
            {k: v for k, v in value.items() if k != "identity"}
        ).uri
        with open(container / pending, "r+b") as stream:  # SAME node
            stream.truncate(0)
            stream.write(canonical_json_bytes(value) + b"\n")
        self._refuses(intent)
        with open(container / pending, "r+b") as stream:
            stream.truncate(0)
            stream.write(original)
        self.assertEqual(self._unadmitted(intent), set())

    def test_recomputed_replacement_pair_refuses(self):
        """Codex HOLD negative: a re-created pending AND a re-created
        self-describing reservation, both carrying their own recomputed node
        and security, are refused: authority is the ORIGINAL intent only."""
        intent, container, pending = self._interrupted()
        self._replace(container / pending, (container / pending).read_bytes())
        live = (container / pending).stat()
        forged = container / ("." + pending[1:65] + ".reserved")
        forged.write_bytes(
            canonical_json_bytes(
                {
                    "pending": pending,
                    "pending_node": [live.st_dev, live.st_ino, live.st_mode],
                }
            )
            + b"\n"
        )
        self._refuses(intent)
        forged.unlink()
        self._refuses(intent)

    def test_reservation_location_invariant_refuses(self):
        """Codex location invariant: EXACTLY ONE intent-witnessed location."""
        intent = self.original_intent
        leaf = self.journal / "closure-00000"
        content = leaf.read_bytes()
        # (1) missing at all three locations (leaf deleted, never closed).
        leaf.unlink()
        with self.assertRaises(ValueError):
            closing.closure_leaves_admitted(self.root, self.journal, intent)
        self._refuses(intent)
        leaf.write_bytes(content)  # a re-created leaf is another inode
        with self.assertRaises(ValueError):
            closing.closure_leaves_admitted(self.root, self.journal, intent)

    def test_reserved_record_replacement_and_duplicate_refuse(self):
        intent, name = self._rolled_back()
        record = self.journal / "retired-source" / name
        content = record.read_bytes()
        self.assertEqual(
            closing.closure_leaves_admitted(self.root, self.journal, intent), set()
        )
        # (2) present at two locations: a duplicate dormant leaf.
        (self.journal / "closure-00000").write_bytes(content)
        self._refuses(intent)
        with self.assertRaises(ValueError):
            closing.closure_leaves_admitted(self.root, self.journal, intent)
        (self.journal / "closure-00000").unlink()
        self.assertEqual(
            closing.restored_source_closure_records(self.root, self.journal, intent),
            {name},
        )
        # (3) a same-bytes replacement of the PUBLISHED record: no fallback to
        # self-hash decoding while the original anchor exists.
        self._replace(record, content)
        self._refuses(intent)
        with self.assertRaises(ValueError):
            closing.source_closure_records(self.root, self.journal, intent)

    def test_reservation_proof_is_bound_at_the_owner_boundary(self):
        """Codex: the catalog owner's normal/prefix/residue membership
        (``_closure_leaves``) and its intent validator use ORIGINAL closing
        exports bound at module initialization, never late imports."""
        from literate_ai.adapters.project_layout_planning import ProjectLayoutPlanError

        intent = self.original_intent
        self.assertEqual(
            catalog._closure_leaves(self.root, self.journal, intent), {"closure-00000"}
        )
        catalog._closure_reservations_owner(intent)
        foreign_leaves = lambda *a, **k: {"closure-00000", "closure-00001"}  # noqa: E731
        foreign_valid = lambda *a, **k: intent["closure_reservations"]  # noqa: E731
        for replaced in (
            {"closure_leaves_admitted": foreign_leaves},
            {"closure_reservations": foreign_valid},
            {
                "closure_leaves_admitted": foreign_leaves,
                "closure_reservations": foreign_valid,
            },
        ):
            with patch.multiple(closing, **replaced):
                with self.assertRaises(ProjectLayoutPlanError) as raised:
                    catalog._closure_leaves(self.root, self.journal, intent)
                # Own export: the proof's inline raise; the other export: the
                # re-proved sealed closing guard. Both typed.
                self.assertIn(
                    raised.exception.code,
                    {
                        "project.layout.recovery_conflict",
                        "project.layout.source_namespace_closure",
                    },
                )
                with self.assertRaises(ProjectLayoutPlanError) as raised:
                    catalog._closure_reservations_owner(intent)
                # Own export: the proof's inline raise; the other export: the
                # re-proved sealed closing guard. Both typed.
                self.assertIn(
                    raised.exception.code,
                    {
                        "project.layout.recovery_conflict",
                        "project.layout.source_namespace_closure",
                    },
                )
        bound = catalog._closure_leaves_owner
        with patch.object(catalog, "_closure_leaves_owner", foreign_leaves):
            with self.assertRaises(ProjectLayoutPlanError) as raised:
                bound(self.root, self.journal, intent)
            self.assertEqual(raised.exception.code, "project.layout.recovery_conflict")
            # Codex use boundary: the ACTUAL consumer, not the old bound object.
            with self.assertRaises(ProjectLayoutPlanError) as raised:
                catalog._closure_leaves(self.root, self.journal, intent)
            self.assertEqual(raised.exception.code, "project.layout.recovery_conflict")
        with patch.object(catalog, "_closure_reservations_owner", foreign_valid):
            with self.assertRaises(ProjectLayoutPlanError) as raised:
                catalog._closure_reservations_valid(intent)
            self.assertEqual(raised.exception.code, "project.layout.recovery_conflict")
        # A same-object recode of the installed proof's code.
        for name, consumer, args in (
            (
                "_closure_leaves_owner",
                catalog._closure_leaves,
                (self.root, self.journal, intent),
            ),
            (
                "_closure_reservations_owner",
                catalog._closure_reservations_valid,
                (intent,),
            ),
        ):
            proof = getattr(catalog, name)
            original = proof.__code__
            proof.__code__ = original.replace(co_name="forged_proof")
            try:
                with self.assertRaises(ProjectLayoutPlanError) as raised:
                    consumer(*args)
                self.assertEqual(
                    raised.exception.code, "project.layout.recovery_conflict"
                )
            finally:
                proof.__code__ = original
        self.assertEqual(
            catalog._closure_leaves(self.root, self.journal, intent), {"closure-00000"}
        )

    def test_recoded_export_with_recoded_refusals_refuses(self):
        """Codex HOLD negative (G/BF mutable-failure-path gap): the ORIGINAL
        export recoded IN PLACE to forge an answer, AND both refusal callbacks
        (closing ``_fail`` and the consumer's ``_fail``) recoded in place to
        no-ops, same objects, checker and cells: the proof still refuses."""
        from literate_ai.adapters.project_layout_planning import ProjectLayoutPlanError

        intent = self.original_intent
        targets = (
            (closing.closure_leaves_admitted, (lambda *a, **k: {"forged"}).__code__),
            (closing._fail, (lambda *a, **k: None).__code__),
            (catalog._fail, (lambda *a, **k: None).__code__),
        )
        saved = [(function, function.__code__) for function, _code in targets]
        try:
            for function, replacement in targets:
                function.__code__ = replacement
            with self.assertRaises(ProjectLayoutPlanError) as raised:
                catalog._closure_leaves(self.root, self.journal, intent)
            self.assertEqual(raised.exception.code, "project.layout.recovery_conflict")
            for function, replacement in targets[1:]:
                function.__code__ = replacement
            saved[0][0].__code__ = saved[0][1]
            # Export intact, only the refusal paths recoded: still refused
            # BEFORE the legacy guard runs on a mutated failure path.
            with self.assertRaises(ProjectLayoutPlanError) as raised:
                catalog._closure_leaves(self.root, self.journal, intent)
            self.assertEqual(raised.exception.code, "project.layout.recovery_conflict")
        finally:
            for function, code in saved:
                function.__code__ = code
        self.assertEqual(
            catalog._closure_leaves(self.root, self.journal, intent), {"closure-00000"}
        )

    def test_builtin_shadow_in_the_proof_resolution_refuses(self):
        """Codex negative: a module-global ``len`` shadow that answers 1 would
        make a leaf + published duplicate look like exactly one location; the
        sealed proof resolution refuses it. Baseline checked before/after."""
        from literate_ai.adapters.project_layout_planning import ProjectLayoutPlanError

        intent = self.original_intent
        self.assertEqual(
            catalog._closure_leaves(self.root, self.journal, intent), {"closure-00000"}
        )
        leaf = self.journal / "closure-00000"
        slot = intent["closure_reservations"][self.source_relative]["pending"][1:65]
        duplicate = self.journal / "retired-source" / (slot + ".json")
        duplicate.write_bytes(leaf.read_bytes())
        with self.assertRaises(ProjectLayoutPlanError):
            catalog._closure_leaves(self.root, self.journal, intent)
        closing.len = lambda value: 1
        try:
            with self.assertRaises(ProjectLayoutPlanError) as raised:
                catalog._closure_leaves(self.root, self.journal, intent)
            self.assertEqual(raised.exception.code, "project.layout.recovery_conflict")
            self.assertIn("resolution", str(raised.exception))
        finally:
            del closing.len
        duplicate.unlink()
        self.assertEqual(
            catalog._closure_leaves(self.root, self.journal, intent), {"closure-00000"}
        )

    def test_external_security_reader_recoded_in_place_refuses(self):
        """Codex negative: the SAME imported Literate AI security reader object
        (``closing._native_security_identity``) recoded IN PLACE, not an alias
        replacement: the proof's finite read closure refuses."""
        from literate_ai.adapters.project_layout_planning import ProjectLayoutPlanError

        intent = self.original_intent
        reader = closing._native_security_identity
        self.assertTrue(reader.__module__.startswith("literate_ai"))
        self.assertEqual(
            catalog._closure_leaves(self.root, self.journal, intent), {"closure-00000"}
        )
        original = reader.__code__
        reader.__code__ = (
            (lambda *a, **k: None).__code__.replace(co_name=original.co_name)
            if not original.co_freevars
            else original
        )
        self.assertIsNot(reader.__code__, original)
        try:
            with self.assertRaises(ProjectLayoutPlanError) as raised:
                catalog._closure_leaves(self.root, self.journal, intent)
            self.assertEqual(raised.exception.code, "project.layout.recovery_conflict")
            self.assertIn("function changed", str(raised.exception))
        finally:
            reader.__code__ = original
        self.assertIs(closing._native_security_identity, reader)
        self.assertEqual(
            catalog._closure_leaves(self.root, self.journal, intent), {"closure-00000"}
        )

    def test_changed_external_acl_delegate_refuses_before_proof(self):
        """Codex negative: the external security reader's OWN module-global
        ACL delegate, rebound or recoded in place while the outer reader,
        its code and closing's globals stay unchanged, refuses BEFORE the
        proof returns (the read closure follows each callable's own globals)."""
        from literate_ai.adapters import project_layout_native_security as security
        from literate_ai.adapters.project_layout_planning import ProjectLayoutPlanError

        intent = self.original_intent
        delegate = security._posix_acl_attributes
        baseline = catalog._closure_leaves(self.root, self.journal, intent)
        self.assertEqual(baseline, {"closure-00000"})
        stale = lambda *a, **k: {}  # noqa: E731
        with patch.object(security, "_posix_acl_attributes", stale):
            with self.assertRaises(ProjectLayoutPlanError) as raised:
                catalog._closure_leaves(self.root, self.journal, intent)
            self.assertIn("resolution", str(raised.exception))
        original = delegate.__code__
        try:
            if not original.co_freevars:
                delegate.__code__ = stale.__code__
                with self.assertRaises(ProjectLayoutPlanError) as raised:
                    catalog._closure_leaves(self.root, self.journal, intent)
                self.assertIn("function changed", str(raised.exception))
        finally:
            delegate.__code__ = original
        self.assertEqual(
            catalog._closure_leaves(self.root, self.journal, intent), baseline
        )

    def test_read_closure_follows_each_functions_own_module_edges(self):
        """Codex coverage negative (dedup): ``root`` reads ``io.first`` and
        calls ``helper``, which reads ``io.second`` in the SAME globals; the
        finite closure must capture BOTH attribute edges."""
        import types as _types

        model = _types.ModuleType("literate_ai._pc_closure_model")
        io = _types.ModuleType("literate_ai._pc_closure_io")
        io.first = lambda: 1
        io.second = lambda: 2
        model.io = io
        exec(
            "def helper():\n    return io.second()\n"
            "def root():\n    return io.first() + helper()\n",
            vars(model),
        )
        states, bindings, attributes = closing._read_closure((model.root,))
        rows = {(holder is io, name): value for holder, name, value in attributes}
        self.assertIs(rows[(True, "first")], io.first)
        self.assertIs(rows[(True, "second")], io.second)
        self.assertIn(model.helper, [row[0] for row in states])
        io.second = lambda: 1000
        self.assertTrue(
            any(
                getattr(holder, name) is not value for holder, name, value in attributes
            )
        )

    def test_absent_string_constant_port_records_its_absence(self):
        """Codex portability: a conditional port absent at capture (as
        ``os.getxattr`` on Windows) is recorded as ABSENT and re-proved;
        capture never requires it to exist."""
        import types as _types

        model = _types.ModuleType("literate_ai._pc_absent_model")
        io = _types.ModuleType("literate_ai._pc_absent_io")
        model.io = io
        exec(
            "def root():\n"
            "    reader = getattr(io, 'maybe', None)\n"
            "    return None if reader is None else reader()\n",
            vars(model),
        )
        _states, _bindings, attributes = closing._read_closure((model.root,))
        self.assertIn((io, "maybe", closing._MISSING), attributes)
        missing = closing._MISSING
        self.assertFalse(any(getattr(h, n, missing) is not v for h, n, v in attributes))
        io.maybe = lambda: "stale"
        self.assertTrue(any(getattr(h, n, missing) is not v for h, n, v in attributes))

    def test_string_constant_native_read_port_is_sealed(self):
        """Codex coverage negative: ``_posix_acl_attributes`` reads
        ``getattr(os, "getxattr", None)`` (a string constant, not a co_name);
        replacing that stdlib port refuses before the proof returns."""
        from literate_ai.adapters.project_layout_planning import ProjectLayoutPlanError

        intent = self.original_intent
        self.assertEqual(
            catalog._closure_leaves(self.root, self.journal, intent), {"closure-00000"}
        )
        _states, _bindings, attributes = closing._read_closure(
            (closing._native_security_identity,)
        )
        self.assertIn(
            (os, "getxattr"), [(holder, name) for holder, name, _value in attributes]
        )
        with patch.object(os, "getxattr", lambda *a, **k: b""):
            with self.assertRaises(ProjectLayoutPlanError) as raised:
                catalog._closure_leaves(self.root, self.journal, intent)
            self.assertEqual(raised.exception.code, "project.layout.recovery_conflict")
        self.assertEqual(
            catalog._closure_leaves(self.root, self.journal, intent), {"closure-00000"}
        )

    def test_mutation_during_proof_read_refuses_before_use(self):
        """Codex post-I/O re-proof: a callback DURING the original proof's
        read (the root's ``__str__``, once) installs a behavior-preserving
        ``len`` shadow in the
        sealed resolution; the SAME finite closure is re-proved after the
        I/O and before the answer is handed back, so it refuses."""
        from literate_ai.adapters.project_layout_planning import ProjectLayoutPlanError

        intent = self.original_intent
        tripped = []

        class Root(type(self.root)):
            def __str__(inner):
                if not tripped:
                    tripped.append(True)
                    # BEHAVIOR-PRESERVING shadow: only the post-I/O re-proof
                    # of the sealed resolution can refuse it.
                    closing.len = lambda value, _len=len: _len(value)
                return super().__str__()

        self.assertEqual(
            catalog._closure_leaves(self.root, self.journal, intent), {"closure-00000"}
        )
        try:
            with self.assertRaises(ProjectLayoutPlanError) as raised:
                catalog._closure_leaves(Root(self.root), self.journal, intent)
            self.assertEqual(raised.exception.code, "project.layout.recovery_conflict")
            self.assertIn("resolution", str(raised.exception))
            self.assertEqual(tripped, [True])
        finally:
            vars(closing).pop("len", None)
        self.assertEqual(
            catalog._closure_leaves(self.root, self.journal, intent), {"closure-00000"}
        )

    def test_legacy_pending_without_reservation_keeps_membership_refusal(self):
        legacy = dict(self.original_intent)
        legacy.pop("closure_reservations")
        (self.journal / "closure-00000").unlink()
        with patch.object(closing, "_original_intent", lambda root, expected: legacy):
            with patch.object(
                closing,
                "move_file_between_owned_parents_exclusive",
                lambda *a, **k: (_ for _ in ()).throw(RuntimeError("process boundary")),
            ):
                with self.assertRaisesRegex(RuntimeError, "process boundary"):
                    with self.enter_closing():
                        self.fail("record published")
        (self.destination / "component.md").rename(self.source / "component.md")
        (pending,) = [p.name for p in (self.journal / "retired-source").iterdir()]
        self.assertIn(".pending-", pending)
        self.assertEqual(
            closing.restored_source_closure_records(self.root, self.journal, legacy),
            set(),
        )
        self.assertEqual(self._unadmitted(legacy), {pending})

    def test_reservation_field_is_one_to_one_and_in_the_wire(self):
        from literate_ai.adapters import project_layout_native_identity as codec

        row = self.original_intent["closure_reservations"][self.source_relative]
        bad = []
        for change in (
            {"leaf": "closure-0"},
            {"pending": row["pending"][:-1] + "g"},
            {"pending": "." + "0" * 64 + ".pending-" + "a" * 32},
            {"node": row["node"][:2]},
        ):
            broken = dict(self.original_intent)
            broken["closure_reservations"] = {self.source_relative: {**row, **change}}
            bad.append(broken)
        extra = dict(self.original_intent)
        extra["closure_reservations"] = {
            **self.original_intent["closure_reservations"],
            "components/other": dict(row),
        }
        bad.append(extra)
        for broken in bad:
            with self.assertRaises(ValueError):
                closing.closure_reservations(broken)
        self.assertEqual(
            closing.closure_reservations(self.original_intent),
            self.original_intent["closure_reservations"],
        )
        base = {
            "schema": "literate-ai/project-layout-catalog-continuation-journal@3",
            "entries": {},
            "coordination": {},
            "source_coordination": {},
            "history": {},
            "new_directories": {},
            "original_directories": {},
            "journal_directories": {},
            "journal_node": row["node"],
        }
        legacy = codec.catalog_intent_wire(base)
        self.assertNotIn("closure_reservations", legacy)
        with_field = codec.catalog_intent_wire(
            {
                **base,
                "closure_reservations": self.original_intent["closure_reservations"],
            }
        )
        self.assertEqual(
            with_field["closure_reservations"],
            self.original_intent["closure_reservations"],
        )
        self.assertEqual(
            codec.catalog_intent_native(with_field)["closure_reservations"],
            self.original_intent["closure_reservations"],
        )
        self.assertNotEqual(
            canonical_identity(legacy).uri, canonical_identity(with_field).uri
        )

    def test_rolled_back_changed_security_refuses(self):
        intent, _ = self._rolled_back()
        payload = self.source / "component.md"
        os.chmod(payload, (payload.stat().st_mode & 0o7777) ^ 0o040)
        self._refuses(intent)

    def test_rolled_back_foreign_members_refuse(self):
        intent, _ = self._rolled_back()
        foreign = self.journal / "retired-source" / ("0" * 64 + ".json")
        foreign.write_bytes(b"{}\n")
        self._refuses(intent)
        foreign.unlink()
        (self.source / "foreign.txt").write_bytes(b"independent data\n")
        self._refuses(intent)

    def test_rolled_back_changed_delegate_refuses_in_each_consumer(self):
        from literate_ai.adapters.project_layout_planning import ProjectLayoutPlanError

        intent, name = self._rolled_back()
        for delegate in ("_residual", "source_closure_records", "_fixed_paths"):
            with patch.object(closing, delegate, lambda *a, **k: set()):
                for consumer, _code in self._consumers():
                    with self.assertRaises(ProjectLayoutPlanError) as raised:
                        consumer._restored_closure_records(
                            self.root, self.journal, intent
                        )
                    self.assertEqual(
                        raised.exception.code, "project.layout.source_namespace_closure"
                    )
        kwdefaults = closing._residual.__kwdefaults__
        kwdefaults["complete"] = True
        try:
            for consumer, _code in self._consumers():
                with self.assertRaises(ProjectLayoutPlanError):
                    consumer._restored_closure_records(self.root, self.journal, intent)
        finally:
            kwdefaults["complete"] = False
        for consumer, _code in self._consumers():
            self.assertEqual(
                consumer._restored_closure_records(self.root, self.journal, intent),
                self._admitted(name),
            )

    def test_replaced_checker_refuses_in_each_consumer(self):
        """Codex guard-fix review: rebinding the exported checker must not make
        a consumer call a foreign one (consumer-level negative)."""
        from literate_ai.adapters.project_layout_planning import ProjectLayoutPlanError

        intent, name = self._rolled_back()
        foreign_owner = lambda *a, **k: {"foreign-record.json"}  # noqa: E731
        with patch.object(
            closing, "require_restored_closure_owner", lambda: foreign_owner
        ):
            for consumer, code in self._consumers():
                with self.assertRaises(ProjectLayoutPlanError) as raised:
                    consumer._restored_closure_records(self.root, self.journal, intent)
                self.assertEqual(raised.exception.code, code)
        for consumer, code in self._consumers():
            bound = consumer._restored_closure_records
            with patch.object(consumer, "_restored_closure_records", foreign_owner):
                with self.assertRaises(ProjectLayoutPlanError) as raised:
                    bound(self.root, self.journal, intent)
                self.assertEqual(raised.exception.code, code)
            self.assertEqual(
                bound(self.root, self.journal, intent), self._admitted(name)
            )

    def test_foreign_old_name_preserves_original_archive_and_foreign_data(self):
        with self.enter_closing() as owner:
            record = closing.source_namespace_record(owner)
            closing.retire_source_namespace(owner)
        _, archive, _ = closing._fixed_paths(self.root, record)
        self.source.mkdir()
        foreign = self.source / "foreign"
        foreign.write_bytes(b"independent new data\n")
        with self.assertRaises(ValueError):
            with closing.restored_source_namespace(self.root, record):
                self.fail("foreign namespace overwritten")
        self.assertEqual(foreign.read_bytes(), b"independent new data\n")
        self.assertTrue(archive.is_dir())

    def test_foreign_or_application_residual_refuses_before_record_or_move(self):
        (self.source / "implementation.c").write_bytes(b"native implementation\n")
        with self.assertRaisesRegex(ValueError, "application, foreign or unselected"):
            with self.enter_closing():
                self.fail("application residual admitted to whole-directory archive")
        self.assertTrue(self.source.is_dir())
        self.assertEqual(
            (self.source / "implementation.c").read_bytes(), b"native implementation\n"
        )
        self.assertEqual(list((self.journal / "retired-source").iterdir()), [])

    def test_interruption_after_durable_record_before_move_is_recoverable(self):
        with self.assertRaisesRegex(RuntimeError, "process boundary"):
            with self.enter_closing() as owner:
                record = closing.source_namespace_record(owner)
                raise RuntimeError("process boundary before rename")
        self.assertTrue(self.source.is_dir())
        with closing.restored_source_namespace(self.root, record):
            (self.destination / "component.md").rename(self.source / "component.md")
        self.assertEqual((self.source / "component.md").read_bytes(), self.payload)

    def test_interruption_after_rename_restores_exact_coordination_before_fences(self):
        with self.assertRaisesRegex(RuntimeError, "process boundary"):
            with self.enter_closing() as owner:
                record = closing.source_namespace_record(owner)
                closing.retire_source_namespace(owner)
                raise RuntimeError("process boundary after rename")
        self.assertFalse(self.source.exists())
        with closing.restored_source_namespace(self.root, record):
            for path in self.paths:
                self.assertTrue(path.is_file())
            (self.destination / "component.md").rename(self.source / "component.md")
        self.assertEqual((self.source / "component.md").read_bytes(), self.payload)

    def test_concurrent_archive_child_refuses_restoration_without_deletion(self):
        with self.enter_closing() as owner:
            record = closing.source_namespace_record(owner)
            closing.retire_source_namespace(owner)
        _, archive, _ = closing._fixed_paths(self.root, record)
        extra = archive / "foreign"
        extra.write_bytes(b"foreign archived child\n")
        with self.assertRaises(ValueError):
            with closing.restored_source_namespace(self.root, record):
                self.fail("foreign archive content admitted")
        self.assertFalse(self.source.exists())
        self.assertEqual(extra.read_bytes(), b"foreign archived child\n")


class RecordedFutureJournalParentTests(unittest.TestCase):
    """int21 (B(2)) counters for ``_fixed_paths``' journal parent. The LIVE
    ``litai/.literate`` is accepted. An arbitrary caller-built ``future`` (no
    metadata journal) is REFUSED with and without a metadata scope naming a
    plan identity; a changed owner registration refuses. int22: a changed or
    in-place recoded journal loader, and a changed coordination, native-node or
    existence reader, refuse with the reader seal's exact message (a forged
    loader whose journal matches root and the future's node is the Codex
    model that the seal must stop). The positive (the canonical recorded
    future of a REAL metadata journal) is proved by the owner-recovery
    interrupted acceptance test (v3), not modelled here."""

    SEAL = "original metadata recorded-future reader changed"

    NAME = "catalog-placement-" + "a" * 64
    RECORD = {"source_root": "catalogs/x", "plan_identity": "sha256:" + "b" * 64}

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve() / "project"
        self.future = Path(temporary.name).resolve() / "migration" / "future"
        (self.future / ".literate" / self.NAME).mkdir(parents=True)
        self.root.mkdir()

    def paths(self, journal):
        return closing._fixed_paths(self.root, self.RECORD, journal)

    def assert_refused(self, journal):
        with self.assertRaises(closing.ProjectLayoutPlanError) as raised:
            self.paths(journal)
        self.assertEqual(
            raised.exception.code, "project.layout.source_namespace_closure"
        )

    def test_live_parent_is_accepted(self):
        journal = self.root / "litai/.literate" / self.NAME
        _source, archive, record = self.paths(journal)
        self.assertEqual(archive.parent, journal / "retired-source")
        self.assertEqual(record, archive.with_suffix(".json"))

    def test_arbitrary_future_is_refused_even_inside_a_metadata_scope(self):
        from literate_ai.adapters import project_layout_migration as migration

        journal = self.future / ".literate" / self.NAME
        self.assert_refused(journal)
        token = migration._FUTURE_SCOPE.set((str(self.root), "sha256:" + "c" * 64))
        try:
            self.assert_refused(journal)
        finally:
            migration._FUTURE_SCOPE.reset(token)

    def assert_sealed(self, journal):
        with self.assertRaises(closing.ProjectLayoutPlanError) as raised:
            self.paths(journal)
        self.assertEqual(
            raised.exception.code, "project.layout.source_namespace_closure"
        )
        self.assertEqual(raised.exception.message, self.SEAL)

    def assert_baseline(self, journal):
        """Restored: the original reader answers ``None`` (no journal) and the
        consumer refuses generically, NOT through the seal; live is accepted."""
        with self.assertRaises(closing.ProjectLayoutPlanError) as raised:
            self.paths(journal)
        self.assertNotEqual(raised.exception.message, self.SEAL)
        self.paths(self.root / "litai/.literate" / self.NAME)

    def forged(self):
        from literate_ai.adapters.exclusive_directory import directory_node

        intent = {
            "plan": {"project": str(self.root)},
            "future_node": list(directory_node(self.future)),
        }
        return self.future.parent, intent

    def test_replaced_journal_loader_refuses(self):
        from literate_ai.adapters import project_layout_migration as migration

        journal = self.future / ".literate" / self.NAME
        forged = self.forged()
        token = migration._FUTURE_SCOPE.set((str(self.root), "sha256:" + "c" * 64))
        try:
            with patch.object(migration, "_load_journal", lambda *a, **k: forged):
                self.assert_sealed(journal)
            self.assert_baseline(journal)
        finally:
            migration._FUTURE_SCOPE.reset(token)

    def test_in_place_recoded_journal_loader_refuses(self):
        from literate_ai.adapters import project_layout_migration as migration

        journal = self.future / ".literate" / self.NAME
        parent, intent = self.forged()
        loader = migration._load_journal
        held = loader.__code__
        self.assertEqual(held.co_freevars, ())
        scope = {}
        exec(
            "def forged(*args, **kwargs):\n"
            "    from pathlib import Path\n"
            f"    return Path({str(parent)!r}), {intent!r}\n",
            scope,
        )
        token = migration._FUTURE_SCOPE.set((str(self.root), "sha256:" + "c" * 64))
        loader.__code__ = scope["forged"].__code__
        try:
            self.assert_sealed(journal)
        finally:
            loader.__code__ = held
            migration._FUTURE_SCOPE.reset(token)
        self.assert_baseline(journal)

    def test_changed_coordination_node_and_existence_readers_refuse(self):
        """Behavior-preserving substitutes still refuse: the seal is on the
        ORIGINAL readers, not on their answers."""
        import os

        from literate_ai.adapters import exclusive_directory
        from literate_ai.adapters import project_layout_migration as migration

        journal = self.future / ".literate" / self.NAME
        coordination = migration.layout_coordination
        node = migration.directory_node
        exists = os.path.lexists
        for module, name, value in (
            (migration, "layout_coordination", lambda root: coordination(root)),
            (migration, "directory_node", lambda path: node(path)),
            (os.path, "lexists", lambda path: exists(path)),
        ):
            with self.subTest(reader=name):
                with patch.object(module, name, value):
                    self.assert_sealed(journal)
                self.assert_baseline(journal)
        self.assertIs(exclusive_directory.directory_node, node)
        held = node.__code__
        names = [f"v{index}" for index in range(len(held.co_freevars))]
        scope = {}
        exec(
            "def outer():\n"
            + "".join(f"    {name} = None" + "\n" for name in names)
            + "    def inner(*args, **kwargs):\n"
            + (f"        ({', '.join(names)},)" + "\n" if names else "")
            + "        return (0, 0)\n"
            + "    return inner\n",
            scope,
        )
        node.__code__ = scope["outer"]().__code__
        try:
            self.assert_sealed(journal)
        finally:
            node.__code__ = held
        self.assert_baseline(journal)

    def test_mutation_during_read_refuses_before_use(self):
        """A dependency replaced DURING the live read (here from a root whose
        ``__str__`` runs inside the reader and installs a forged loader whose
        journal matches root and the future's node) is refused by the
        post-read re-proof before the answer is used."""
        import sys

        from literate_ai.adapters import project_layout_migration as migration

        journal = self.future / ".literate" / self.NAME
        forged = self.forged()
        reader_code = migration.recorded_future_literate.__code__
        real = str(self.root)
        tripped = []

        class Tripping(type(self.root)):
            def __str__(inner):
                if not tripped and sys._getframe(1).f_code is reader_code:
                    tripped.append(True)
                    migration._load_journal = lambda *a, **k: forged
                return real

        token = migration._FUTURE_SCOPE.set((real, "sha256:" + "c" * 64))
        try:
            with patch.object(migration, "_load_journal", migration._load_journal):
                with self.assertRaises(closing.ProjectLayoutPlanError) as raised:
                    closing._owner_journal_parent(Tripping(self.root), journal.parent)
            self.assertEqual(tripped, [True])
            self.assertEqual(raised.exception.message, self.SEAL)
        finally:
            migration._FUTURE_SCOPE.reset(token)
        self.assert_baseline(journal)

    def test_guard_tampering_refuses(self):
        """The reader seal has no callable failure path, refuses a module
        global shadowing a builtin the sealed reader reads, and refuses an
        in-place no-op recode of each helper its checker calls."""
        import types

        from literate_ai.adapters import project_layout_migration as migration

        journal = self.future / ".literate" / self.NAME
        check = migration._recorded_future_bindings
        cells = dict(zip(check.__code__.co_freevars, check.__closure__, strict=True))
        self.assertNotIn("fail", cells)
        self.assertNotIn("refuse", cells)
        helpers = {row[0].__name__: row[0] for row in cells["helpers"].cell_contents}
        self.assertEqual(set(helpers), {"state_of", "cells_of"})
        direct = {
            name
            for name, cell in cells.items()
            if isinstance(cell.cell_contents, types.FunctionType)
        }
        self.assertLessEqual(direct - {"check"}, set(helpers))

        migration.list = lambda values: [*values]
        try:
            self.assert_sealed(journal)
        finally:
            del migration.list
        self.assert_baseline(journal)

        def noop(count):
            names = [f"v{index}" for index in range(count)]
            source = (
                "def outer():\n"
                + "".join(f"    {name} = None\n" for name in names)
                + "    def inner(*args, **kwargs):\n"
                + (f"        ({', '.join(names)},)\n" if names else "")
                + "        return ()\n"
                + "    return inner\n"
            )
            scope = {}
            exec(source, scope)
            code = scope["outer"]().__code__
            self.assertEqual(len(code.co_freevars), count)
            return code

        for name, helper in sorted(helpers.items()):
            with self.subTest(helper=name):
                held = helper.__code__
                helper.__code__ = noop(len(held.co_freevars))
                try:
                    self.assert_sealed(journal)
                finally:
                    helper.__code__ = held
                self.assert_baseline(journal)

    def test_changed_owner_registration_refuses(self):
        from literate_ai.adapters import project_layout_migration as migration

        journal = self.future / ".literate" / self.NAME
        with patch.object(
            migration, "recorded_future_literate", lambda root: journal.parent
        ):
            self.assert_refused(journal)
        owner = migration.recorded_future_literate
        held = owner.__code__
        owner.__code__ = (lambda root: None).__code__
        try:
            self.assert_refused(journal)
        finally:
            owner.__code__ = held

"""S8 output/config integration into the core composer (source level only).

G8: the metadata rollback admits ONLY residue the output/config owner issued
(journal custody records: native node, bytes, security; exact membership),
decoded by that owner's one canonical decoder; everything else refuses and
stays in place.

CURRENT-source ``LEGACY_ROOT_FIXTURE``; NOT published 1.3.1, NOT native.
"""

from __future__ import annotations

import os
import shutil
import tempfile
import unittest
from pathlib import Path

from literate_ai.adapters import project_layout_update as composer
from literate_ai.adapters.project_scaffold_placement import ScaffoldLayout
from tests.support.fixtures_test_repository_initialization_e2e import initialize_root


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
            [row["owner"] for row in plan["steps"]],
            [
                "metadata",
                "catalog",
                "framework",
                "renewal",
                "finalization",
                "output/config",
                "content",
                "source intelligence",
            ],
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

    def test_foreign_s8_shaped_residue_refuses_rollback_and_stays(self):
        """Codex G8 foreign-residue counter: with NO issued S8 operation, an
        S8-shaped file inside the placed directory is never admitted; the
        metadata rollback refuses before moving it and it stays in place."""
        from literate_ai.adapters.project_layout_migration import (
            apply_legacy_layout_migration,
            plan_legacy_layout_migration,
            recover_legacy_layout_migration,
        )
        from literate_ai.adapters.project_layout_planning import (
            ProjectLayoutPlanError,
        )

        references = ("docs/user/project-layout.md",)
        plan = plan_legacy_layout_migration(
            self.root, references, place_forward_skills=False
        )
        apply_legacy_layout_migration(
            self.root,
            plan["plan_identity"],
            acknowledge=True,
            references=references,
            place_forward_skills=False,
        )
        for name in ("codegraph-gate-123.lock", ".codegraph-gate-7-0123456789abcdef"):
            with self.subTest(name=name):
                foreign = self.root / "litai" / ".literate" / name
                foreign.write_bytes(b"application notes\n")
                before = foreign.stat()
                with self.assertRaises(ProjectLayoutPlanError) as raised:
                    recover_legacy_layout_migration(
                        self.root, plan["plan_identity"], acknowledge=True
                    )
                self.assertEqual(
                    raised.exception.code, "project.layout.recovery_conflict"
                )
                after = foreign.stat()
                self.assertEqual(
                    (after.st_dev, after.st_ino), (before.st_dev, before.st_ino)
                )
                self.assertEqual(foreign.read_bytes(), b"application notes\n")
                foreign.unlink()

    # ------------------------------------------------------------------
    # G8: owner-issued S8 residue in the metadata rollback

    def metadata_apply(self):
        from literate_ai.adapters.project_layout_migration import (
            apply_legacy_layout_migration,
            plan_legacy_layout_migration,
        )

        references = ("docs/user/project-layout.md",)
        plan = plan_legacy_layout_migration(
            self.root, references, place_forward_skills=False
        )
        apply_legacy_layout_migration(
            self.root,
            plan["plan_identity"],
            acknowledge=True,
            references=references,
            place_forward_skills=False,
        )
        return plan

    def custody(self):
        from contextlib import ExitStack

        from literate_ai.adapters.lifecycle_lock import (
            _lock_coordinate,
            hold_lifecycle_lock_coordinate,
        )
        from literate_ai.projects import ProjectConfigurationStore

        stack = ExitStack()
        stack.enter_context(ProjectConfigurationStore.layout_lock(self.root))
        stack.enter_context(
            hold_lifecycle_lock_coordinate(
                _lock_coordinate(self.root, self.root / "litai"),
                operation="test.update",
            )
        )
        return stack

    def s8_apply_then_compensate(self, *, crash_after=None):
        """A REAL output/config apply (cache root + CodeGraph gates) and its
        own compensation, leaving only owner-issued residue under litai/."""
        import json

        from literate_ai.adapters import project_layout_output_owner as owner
        from literate_ai.contracts import canonical_json_bytes

        manifest = self.root / "litai" / "literate.project.json"
        original = manifest.read_bytes()
        value = json.loads(original)
        value["source_intelligence"] = {
            **value["source_intelligence"],
            "provider_id": "codegraph-cli",
            "command": "codegraph",
            "minimum_version": "1.6.0",
            "artifact_path": "litai/codegraph.db",
        }
        manifest.write_bytes(json.dumps(value).encode())
        (self.root / "_build").mkdir()
        (self.root / "_build" / ".litai-cache-root.json").write_bytes(
            canonical_json_bytes(
                {
                    "schema": "literate-ai/cache-root@1",
                    "kind": "object",
                    "project_owner": "project:" + value["project_id"],
                }
            )
        )
        (self.root / ".codegraph").mkdir()
        (self.root / ".codegraph" / "codegraph.db").write_bytes(b"sqlite")
        held = composer._held_root_coordination(self.root)
        plan = owner.plan_output_config(self.root, held=held)
        self.assertTrue(plan["applicable"], plan["blockers"])
        with self.custody():
            try:
                owner.apply_output_config(
                    self.root,
                    plan["plan_identity"],
                    held=held,
                    after_effect=crash_after,
                )
            except (RuntimeError, ValueError):  # refusals are typed ValueErrors
                pass
            owner.recover_output_config(self.root, plan["plan_identity"])
        manifest.write_bytes(original)
        return owner.journal_path(self.root, plan["plan_identity"])

    def rollback(self, plan):
        from literate_ai.adapters.project_layout_migration import (
            recover_legacy_layout_migration,
        )

        return recover_legacy_layout_migration(
            self.root, plan["plan_identity"], acknowledge=True
        )

    def test_owner_issued_s8_residue_is_carried_by_the_metadata_rollback(self):
        plan = self.metadata_apply()
        journal = self.s8_apply_then_compensate()
        self.assertTrue((journal / "created").is_dir())
        self.assertTrue(
            any(
                p.name.endswith(".issued.json") for p in (journal / "created").iterdir()
            )
        )
        self.assertTrue((self.root / "litai" / ".litai-cache-locks").exists())
        result = self.rollback(plan)
        self.assertTrue(result["rolled_back"])
        self.assertFalse((self.root / "litai").exists())
        self.assertTrue((self.root / "literate.project.json").is_file())
        # The issued residue travelled with litai/ into the metadata journal.
        moved = list(Path(result["journal"]).rglob(journal.name))
        self.assertEqual(len(moved), 1)

    def test_replaced_issued_gate_refuses_rollback_and_stays(self):
        from literate_ai.adapters.project_layout_planning import ProjectLayoutPlanError

        plan = self.metadata_apply()
        journal = self.s8_apply_then_compensate()
        gates = [
            p
            for p in (journal / "retired-locks").iterdir()
            if p.name.startswith("codegraph-gate-")
        ]
        self.assertTrue(gates)
        gate = gates[0]
        content = gate.read_bytes()
        gate.rename(gate.with_name("moved-away"))
        gate.write_bytes(content)  # same name and bytes, new inode
        node = gate.stat()
        with self.assertRaises(ProjectLayoutPlanError) as raised:
            self.rollback(plan)
        self.assertIn(
            raised.exception.code,
            {"project.layout.recovery_conflict", "project.layout.foreign_state"},
        )
        self.assertEqual(gate.stat().st_ino, node.st_ino)
        self.assertTrue((self.root / "litai").is_dir())

    def test_unissued_and_foreign_residue_refuse_and_stay(self):
        from literate_ai.adapters.project_layout_planning import ProjectLayoutPlanError

        plan = self.metadata_apply()
        journal = self.s8_apply_then_compensate()
        for target in (
            journal / "custody" / ".codegraph-gate-7-0123456789abcdef",
            self.root / "litai" / ".litai-cache-locks" / "application-notes.txt",
            journal / "retired-locks" / "codegraph-gate-99.lock",
        ):
            with self.subTest(target=target.name):
                target.write_bytes(b"application notes\n")
                before = target.stat()
                with self.assertRaises(ProjectLayoutPlanError):
                    self.rollback(plan)
                after = target.stat()
                self.assertEqual(
                    (after.st_dev, after.st_ino), (before.st_dev, before.st_ino)
                )
                target.unlink()
        self.assertTrue(self.rollback(plan)["rolled_back"])

    def lost_race_journal(self):
        """S8 apply whose LEGACY CodeGraph gate publication loses the race:
        the complete-pid stage stays in the journal's custody area."""
        from unittest.mock import patch

        from literate_ai.adapters import exclusive_directory

        real = exclusive_directory._native_rename
        racer = self.root / ".codegraph" / "codegraph.lock"

        def race(parent, source, destination, *rest):
            if destination == b"codegraph.lock" and not racer.exists():
                racer.write_bytes(b"4242")
            return real(parent, source, destination, *rest)

        with patch.object(exclusive_directory, "_native_rename", race):
            journal = self.s8_apply_then_compensate()
        racer.unlink()  # the racing writer finished and released its lock
        stages = list((journal / "custody").iterdir())
        self.assertEqual(len(stages), 1)
        return journal, stages[0]

    def test_lost_race_stage_is_issued_and_carried(self):
        plan = self.metadata_apply()
        journal, stage = self.lost_race_journal()
        self.assertEqual(stage.read_bytes(), str(os.getpid()).encode())
        result = self.rollback(plan)
        self.assertTrue(result["rolled_back"])
        self.assertEqual(len(list(Path(result["journal"]).rglob(stage.name))), 1)

    def test_created_node_without_an_issued_record_refuses_and_stays(self):
        """Crash after the stage node exists but before its issued record:
        the durable intent alone grants nothing (fail closed, kept)."""
        from literate_ai.adapters.project_layout_planning import ProjectLayoutPlanError

        plan = self.metadata_apply()
        journal, stage = self.lost_race_journal()
        node = stage.stat()
        for record in (journal / "created").glob("*.issued.json"):
            if '"codegraph gate stage"' in record.read_text():
                os.chmod(record, 0o600)
                record.unlink()  # models the crash window
        with self.assertRaises(ProjectLayoutPlanError):
            self.rollback(plan)
        self.assertEqual(stage.stat().st_ino, node.st_ino)
        self.assertTrue((self.root / "litai").is_dir())

    def test_codex_foreign_gate_with_no_s8_operation_refuses(self):
        """Codex G8 counter: no issued S8 operation, a foreign
        codegraph-gate-123.lock in litai/.literate refuses and stays."""
        from literate_ai.adapters.project_layout_planning import ProjectLayoutPlanError

        plan = self.metadata_apply()
        foreign = self.root / "litai" / ".literate" / "codegraph-gate-123.lock"
        foreign.write_bytes(b"application notes\n")
        before = foreign.stat()
        with self.assertRaises(ProjectLayoutPlanError) as raised:
            self.rollback(plan)
        self.assertEqual(raised.exception.code, "project.layout.recovery_conflict")
        self.assertEqual(foreign.stat().st_ino, before.st_ino)
        self.assertEqual(foreign.read_bytes(), b"application notes\n")

    def test_lock_custody_reads_held_locks_through_their_holders(self):
        """F3 source contract: held lock files' security is read through the
        holder's descriptor (a second Windows open without write sharing would
        conflict); unheld coordinates (directories) keep the path reader."""
        from unittest.mock import patch

        from literate_ai.adapters import project_layout_native_security as security

        through_handle, through_path = [], []
        real_handle = security.native_security_identity_of_handle
        real_path = security.native_security_identity

        def by_handle(handle):
            through_handle.append(handle)
            return real_handle(handle)

        def by_path(path, **kwargs):
            through_path.append(Path(path))
            return real_path(path, **kwargs)

        with (
            patch.object(security, "native_security_identity_of_handle", by_handle),
            patch.object(security, "native_security_identity", by_path),
        ):
            plan = self.metadata_apply()
        import json

        from literate_ai.adapters.project_layout_migration import (
            LOCK_CUSTODY,
            layout_coordination,
        )

        journal = layout_coordination(self.root).journal
        record = json.loads((journal / LOCK_CUSTODY).read_bytes())
        files = [
            relative
            for relative, row in record["rows"].items()
            if row["kind"] == "file"
        ]
        self.assertTrue(files)
        self.assertGreaterEqual(len(through_handle), len(files))
        self.assertFalse(
            [p for p in through_path if p.relative_to(self.root).as_posix() in files]
        )
        for relative in files:  # the same identity as a path read
            self.assertEqual(
                record["rows"][relative]["security"],
                real_path(self.root / relative),
            )
        del plan

    def forge(self, journal, path, kind="file", owner="codegraph gate"):
        """Codex counter: a valid-SHAPED intent/issued pair whose fields copy
        the real node, bytes and security of an arbitrary file."""
        import json

        from literate_ai.adapters.project_layout_native_security import (
            native_security_identity,
        )
        from literate_ai.contracts import canonical_json_bytes

        created = journal / "created"
        sequence = 1 + max((int(p.name[:5]) for p in created.iterdir()), default=0)
        identity = json.loads((journal / "intent.json").read_bytes())["plan"][
            "plan_identity"
        ]
        common = {
            "schema": "literate-ai/project-layout-output-config-custody@1",
            "project": str(self.root),
            "plan_identity": identity,
            "sequence": sequence,
            "owner": owner,
            "kind": kind,
            "path": path,
        }
        target = self.root / path
        issued = dict(common, node=None, content=None, security=None)
        if target.exists():
            node = target.lstat()
            issued.update(
                node=[node.st_dev, node.st_ino, node.st_mode],
                content=target.read_bytes().hex(),
                security=native_security_identity(target),
            )
        (created / f"{sequence:05d}.intent.json").write_bytes(
            canonical_json_bytes(common) + b"\n"
        )
        (created / f"{sequence:05d}.issued.json").write_bytes(
            canonical_json_bytes(issued) + b"\n"
        )

    def test_forged_record_for_an_unissued_file_refuses_and_stays(self):
        from literate_ai.adapters.project_layout_planning import ProjectLayoutPlanError

        plan = self.metadata_apply()
        journal = self.s8_apply_then_compensate()
        notes = self.root / "litai" / "application-notes.txt"
        notes.write_bytes(b"4242")
        before = notes.stat()
        self.forge(journal, "litai/application-notes.txt")
        with self.assertRaises(ProjectLayoutPlanError) as raised:
            self.rollback(plan)
        self.assertEqual(raised.exception.code, "project.layout.recovery_conflict")
        self.assertEqual(notes.stat().st_ino, before.st_ino)
        self.assertEqual(notes.read_bytes(), b"4242")

    def test_escaping_record_path_refuses_before_any_outside_io(self):
        from unittest.mock import patch

        from literate_ai.adapters import project_layout_output_owner as owner
        from literate_ai.adapters.project_layout_planning import ProjectLayoutPlanError

        plan = self.metadata_apply()
        journal = self.s8_apply_then_compensate()
        outside = self.root.parent / "outside-notes.txt"
        outside.write_bytes(b"4242")
        self.forge(journal, "litai/../../outside-notes.txt")
        touched = []
        real_read, real_issued = owner._read_bounded_file, owner._require_issued

        def spy_read(path):
            touched.append(Path(path))
            return real_read(path)

        def spy_issued(path, record):
            touched.append(Path(path))
            return real_issued(path, record)

        with (
            patch.object(owner, "_read_bounded_file", spy_read),
            patch.object(owner, "_require_issued", spy_issued),
        ):
            with self.assertRaises(ProjectLayoutPlanError):
                self.rollback(plan)
        self.assertFalse(
            [p for p in touched if not p.resolve().is_relative_to(self.root)]
        )
        self.assertEqual(outside.read_bytes(), b"4242")

    def test_substitution_at_issuance_refuses_and_preserves_both(self):
        from unittest.mock import patch

        from literate_ai.adapters import project_layout_output_owner as owner
        from literate_ai.adapters.project_layout_planning import ProjectLayoutPlanError

        plan = self.metadata_apply()
        real = owner._Issuer.issue
        state = {}

        def substitute(issuer, sequence, path, own, kind, **witness):
            if own == "codegraph gate stage" and not state:
                path = Path(path)
                state["original"] = self.root / "original-stage"
                os.rename(path, state["original"])
                path.write_bytes(b"4242")
                state["foreign"] = path
                state["inodes"] = (
                    state["original"].stat().st_ino,
                    path.stat().st_ino,
                )
            return real(issuer, sequence, path, own, kind, **witness)

        with patch.object(owner._Issuer, "issue", substitute):
            journal = self.s8_apply_then_compensate()
        self.assertTrue(state)
        original, foreign = state["original"], state["foreign"]
        self.assertEqual(
            (original.stat().st_ino, foreign.stat().st_ino), state["inodes"]
        )
        self.assertFalse(
            [
                p
                for p in (journal / "created").glob("*.issued.json")
                if '"codegraph gate stage"' in p.read_text()
            ]
        )
        with self.assertRaises(ProjectLayoutPlanError):
            self.rollback(plan)
        self.assertEqual(foreign.read_bytes(), b"4242")  # kept in place
        self.assertTrue(original.exists())

    def test_lock_custody_binds_the_held_fstat_witness_to_the_path(self):
        """Codex: a custody row never mixes a replacement node with the held
        descriptor's security; a replaced held lock refuses."""
        from literate_ai.adapters.project_layout_migration import _held_witness
        from literate_ai.adapters.project_layout_planning import ProjectLayoutPlanError

        lock = self.root / "held.lock"
        lock.write_bytes(b"\0")
        descriptor = os.open(lock, os.O_RDWR)
        try:
            witness = _held_witness(lock, descriptor)
            self.assertEqual(witness.st_ino, lock.stat().st_ino)
            lock.rename(self.root / "held.lock.away")
            lock.write_bytes(b"\0")  # a replacement at the named path
            with self.assertRaises(ProjectLayoutPlanError) as raised:
                _held_witness(lock, descriptor)
            self.assertEqual(raised.exception.code, "project.layout.recovery_conflict")
        finally:
            os.close(descriptor)

    def test_directory_substitution_at_issuance_refuses_and_preserves_both(self):
        """Codex directory counter: the created ``litai/.litai-cache-locks`` is
        swapped for an empty foreign directory at the native-identity read
        seam. Its issued record must carry the CREATION witness, so the
        foreign directory is never admitted; both directories are kept."""
        from unittest.mock import patch

        from literate_ai.adapters import project_layout_output_owner as owner
        from literate_ai.adapters.project_layout_planning import ProjectLayoutPlanError

        plan = self.metadata_apply()
        real = owner._node
        target = self.root / "litai" / ".litai-cache-locks"
        state = {}

        def substitute(path, kind):
            if Path(path) == target and kind == "directory" and not state:
                state["original"] = self.root / "litai" / ".private-original"
                os.rename(target, state["original"])
                target.mkdir()
                state["inodes"] = (
                    state["original"].stat().st_ino,
                    target.stat().st_ino,
                )
            return real(path, kind)

        with patch.object(owner, "_node", substitute):
            journal = self.s8_apply_then_compensate()
        self.assertTrue(state)
        self.assertEqual(
            (state["original"].stat().st_ino, target.stat().st_ino), state["inodes"]
        )
        issued = [p.read_text() for p in (journal / "created").glob("*.issued.json")]
        self.assertFalse(
            [text for text in issued if '"litai/.litai-cache-locks"' in text]
        )
        with self.assertRaises(ProjectLayoutPlanError):
            self.rollback(plan)
        self.assertEqual(target.stat().st_ino, state["inodes"][1])  # kept
        self.assertTrue(state["original"].is_dir())  # original preserved

    def test_directory_open_boundary_substitution_is_never_issued(self):
        """Codex open-boundary counter: substitute the created directory at
        the first by-path O_DIRECTORY open of it after creation. The owner's
        witness comes from private owned staging and the no-replace
        publication, never from such an open: the foreign directory is never
        issued, the rollback refuses, and both directories are kept."""
        import json
        from unittest.mock import patch

        from literate_ai.adapters.project_layout_planning import ProjectLayoutPlanError

        plan = self.metadata_apply()
        target = self.root / "litai" / ".litai-cache-locks"
        original = self.root / "litai" / ".private-original"
        real_open = os.open
        state = {}

        def open_seam(path, flags, *args, **kwargs):
            if (
                flags & getattr(os, "O_DIRECTORY", 0)
                and "dir_fd" not in kwargs
                and Path(os.fsdecode(path)) == target
                and not state
            ):
                os.rename(target, original)
                target.mkdir()
                state["inodes"] = (original.stat().st_ino, target.stat().st_ino)
            return real_open(path, flags, *args, **kwargs)

        with patch.object(os, "open", open_seam):
            journal = self.s8_apply_then_compensate()
        self.assertTrue(state)  # the seam was reached
        nodes = [
            json.loads(p.read_bytes())["node"][1]
            for p in (journal / "created").glob("*.issued.json")
        ]
        self.assertNotIn(state["inodes"][1], nodes)  # foreign never issued
        self.assertIn(state["inodes"][0], nodes)  # the created one was
        with self.assertRaises(ProjectLayoutPlanError):
            self.rollback(plan)
        self.assertEqual(
            (original.stat().st_ino, target.stat().st_ino), state["inodes"]
        )

    def test_occupied_directory_at_publication_refuses_and_is_kept(self):
        """A foreign directory appearing at the target right at the no-replace
        publication refuses; it is kept, and nothing is issued for it."""
        from unittest.mock import patch

        from literate_ai.adapters import exclusive_directory
        from literate_ai.adapters.project_layout_planning import ProjectLayoutPlanError

        plan = self.metadata_apply()
        target = self.root / "litai" / ".litai-cache-locks"
        real = exclusive_directory._native_rename
        state = {}

        def occupy(parent, source, destination, *rest):
            if destination == b".litai-cache-locks" and not state:
                target.mkdir()
                state["foreign"] = target.stat().st_ino
            return real(parent, source, destination, *rest)

        with patch.object(exclusive_directory, "_native_rename", occupy):
            journal = self.s8_apply_then_compensate()
        self.assertEqual(target.stat().st_ino, state["foreign"])
        issued = [p.read_text() for p in (journal / "created").glob("*.issued.json")]
        self.assertFalse([t for t in issued if '"litai/.litai-cache-locks"' in t])
        with self.assertRaises(ProjectLayoutPlanError):
            self.rollback(plan)
        self.assertEqual(target.stat().st_ino, state["foreign"])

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

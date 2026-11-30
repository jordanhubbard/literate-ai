"""Output/config owner step of the layout UPDATE (PROJECT-LAYOUT-001 S8).

Matrix rows 10, 11, 12, 26, 27 and 33 at U level: real files, real cache
markers, real lock files, the real exclusive movers, and the real L1 layout
lease plus L2 lifecycle owner. The project starts legacy and is then
"contained" by moving its manifest, which is the state the metadata owner
leaves before this step runs (the composer wiring is core's S9 contract).
"""

from __future__ import annotations

import json
import os
import shutil
import stat
import tempfile
import unittest
from contextlib import ExitStack, contextmanager
from pathlib import Path
from unittest.mock import patch

from literate_ai._cache_lock import (
    CacheLockError,
    IdleLockRetirementError,
    exclusive_cache_lock,
    retire_idle_lock,
)
from literate_ai.adapters import exclusive_directory
from literate_ai.adapters import project_layout_output_owner as owner
from literate_ai.adapters.lifecycle_lock import (
    _lock_coordinate,
    hold_lifecycle_lock_coordinate,
)
from literate_ai.adapters.project_layout_native_security import (
    native_security_identity,
    native_security_identity_of_handle,
)
from literate_ai.adapters.project_layout_planning import ProjectLayoutPlanError
from literate_ai.adapters.project_layout_update import audit_root
from literate_ai.adapters.user_assets import (
    UserAssetPathError,
    repo_local_asset_coordinates,
    resolve_worker_config_path,
)
from literate_ai.adapters.user_config_migration import plan_user_config_migration
from literate_ai.adapters.user_paths import UserPaths
from literate_ai.cache_directories import (
    cache_root_lock_coordinates,
    cache_root_ownership,
    ensure_cache_directory,
)
from literate_ai.contracts import WorkerHardwareObservationCatalog
from literate_ai.projects import ProjectConfigurationStore

REPOSITORY = Path(__file__).resolve().parents[2]
HELD = (".literate-layout.write.lock", ".litai-locks")
CONFIGS = (
    "literate.test.json",
    "literate.workers.json",
    "literate.worker-observations.json",
)


class _Crash(RuntimeError):
    """A modeled process death between two native effects."""


def _node(path: Path) -> tuple[int, int]:
    value = path.lstat()
    return value.st_dev, value.st_ino


class OutputOwnerFixture(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.base = Path(temporary.name).resolve()
        manifest = json.loads((REPOSITORY / "literate.project.json").read_bytes())
        manifest["source_intelligence"] = {
            **manifest["source_intelligence"],
            "provider_id": "codegraph-cli",
            "command": "codegraph",
            "minimum_version": "1.6.0",
            "artifact_path": ".codegraph/codegraph.db",
        }
        self.manifest = manifest
        self.generation = 0
        self.fresh()

    def fresh(self):
        """A new legacy project root holding every owned output kind."""
        self.generation += 1
        self.root = self.base / f"project-{self.generation}"
        self.root.mkdir()
        (self.root / "literate.project.json").write_text(json.dumps(self.manifest))
        # Real cache owner roots: markers and lifecycle locks by the owner.
        ensure_cache_directory(
            self.root / "_build", kind="object", project_root=self.root
        )
        ensure_cache_directory(
            self.root / "generated", kind="generated-source", project_root=self.root
        )
        (self.root / "_build" / "entry.bin").write_bytes(b"object")
        (self.root / "logs").mkdir()
        (self.root / "logs" / "profile.ndjson").write_bytes(b'{"event":"x"}\n')
        (self.root / ".codegraph").mkdir()
        (self.root / ".codegraph" / "codegraph.db").write_bytes(b"sqlite")
        (self.root / ".codegraph" / "errors.log").write_bytes(b"")
        (self.root / "literate.workers.json").write_bytes(
            (REPOSITORY / "literate.workers.example.json").read_bytes()
        )
        (self.root / "literate.test.json").write_bytes(
            (REPOSITORY / "literate.test.example.json").read_bytes()
        )
        (self.root / "literate.worker-observations.json").write_text(
            json.dumps(WorkerHardwareObservationCatalog(()).to_dict()) + "\n"
        )
        for name in CONFIGS:
            os.chmod(self.root / name, 0o600)
        (self.root / ".literate").mkdir()
        (self.root / ".literate" / "conversion-authority.lock").write_bytes(b"\0")
        (self.root / ".literate.project.json.write.lock").write_bytes(b"")
        self.bytes = {name: (self.root / name).read_bytes() for name in CONFIGS}

    def contain(self):
        """The metadata owner's end state: manifest under litai/."""
        (self.root / "litai").mkdir(exist_ok=True)
        contained = dict(self.manifest, framework_directory="litai")
        (self.root / "litai" / "literate.project.json").write_text(
            json.dumps(contained)
        )
        (self.root / "literate.project.json").unlink()
        (self.root / "litai" / ".literate").mkdir(exist_ok=True)

    @contextmanager
    def custody(self):
        """The composer's L1 (layout lease) and L2 (legacy lifecycle owner)."""
        with ExitStack() as stack:
            stack.enter_context(ProjectConfigurationStore.layout_lock(self.root))
            stack.enter_context(
                hold_lifecycle_lock_coordinate(
                    _lock_coordinate(self.root, self.root), operation="test.update"
                )
            )
            yield

    def plan(self, **options):
        options.setdefault("held", HELD)
        return owner.plan_output_config(self.root, **options)

    def apply(self, plan=None, **options):
        plan = self.plan(declared=options.get("declared", ())) if plan is None else plan
        with self.custody():
            return owner.apply_output_config(
                self.root, plan["plan_identity"], held=HELD, **options
            )

    def recover(self, plan):
        with self.custody():
            return owner.recover_output_config(self.root, plan["plan_identity"])


class OutputOwnerJourneyTests(OutputOwnerFixture):
    def test_plan_is_read_only_and_closure_equal_across_the_manifest_move(self):
        before = sorted(
            p.relative_to(self.root).as_posix() for p in self.root.rglob("*")
        )
        legacy = self.plan()
        self.assertEqual(
            sorted(p.relative_to(self.root).as_posix() for p in self.root.rglob("*")),
            before,
        )
        self.assertTrue(legacy["applicable"], legacy["blockers"])
        self.contain()
        contained = self.plan()
        self.assertEqual(contained["plan_identity"], legacy["plan_identity"])
        proofs = {
            row["path"]: row["proof"]
            for row in contained["effects"]
            if row["kind"] == "move"
        }
        self.assertEqual(proofs["_build"], "P7")
        self.assertEqual(proofs["literate.workers.json"], "P8")
        self.assertEqual(contained["manifest_requirements"]["log_dir"], "litai/logs")
        locks = {
            row["path"]: row
            for row in contained["effects"]
            if row["kind"].startswith("retire-lock")
        }
        self.assertTrue(locks[".literate.project.json.write.lock"]["on_demand"])
        self.assertTrue(locks[".litai-cache-locks"]["on_demand"])

    def test_apply_moves_owned_state_keeps_bytes_security_and_audits_clean(self):
        self.contain()
        security = {
            name: native_security_identity(self.root / name) for name in CONFIGS
        }
        nodes = {name: _node(self.root / name) for name in CONFIGS}
        build = _node(self.root / "_build")
        result = self.apply()
        for name in CONFIGS:
            target = self.root / "litai" / name
            self.assertEqual(target.read_bytes(), self.bytes[name])
            self.assertEqual(native_security_identity(target), security[name])
            self.assertEqual(_node(target), nodes[name])
            self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o600)
        self.assertEqual(_node(self.root / "litai/_build"), build)
        self.assertEqual(
            cache_root_ownership(
                self.root / "litai/_build", project_root=self.root, kind="object"
            ),
            "owned",
        )
        self.assertEqual((self.root / "litai/codegraph.db").read_bytes(), b"sqlite")
        self.assertTrue((self.root / "litai/logs/profile.ndjson").is_file())
        self.assertFalse((self.root / ".codegraph").exists())
        self.assertFalse((self.root / ".litai-cache-locks").exists())
        self.assertFalse((self.root / ".literate.project.json.write.lock").exists())
        retained = {row["path"]: row for row in result["retired_locks"]}
        self.assertEqual(
            retained[".literate/conversion-authority.lock"]["state"], "retired"
        )
        journal = Path(result["journal"])
        self.assertTrue((journal / "completed").is_file())
        for row in retained.values():  # retired, never deleted
            if row["state"] == "retired":
                self.assertTrue((journal / "retired-locks" / row["retained"]).exists())
        findings, unknown = audit_root(self.root, held=HELD)
        self.assertEqual((findings, unknown), ((), ()))

    def test_moved_configs_keep_project_anchored_meaning_and_owner_discovery(self):
        self.contain()
        self.apply()
        coordinates = repo_local_asset_coordinates(self.root, "literate.workers.json")
        self.assertIn(self.root / "litai" / "literate.workers.json", coordinates)
        paths = UserPaths(self.base / "config", self.base / "state")
        migration = plan_user_config_migration(
            self.root, paths=paths, legacy_home=self.base
        )
        sources = {entry.source for entry in migration.entries}
        self.assertIn(self.root / "litai" / "literate.workers.json", sources)
        self.assertIn(self.root / "litai" / "literate.test.json", sources)
        with self.assertRaises(UserAssetPathError) as raised:
            resolve_worker_config_path(
                project_root=self.root, paths=paths, environment={}
            )
        self.assertEqual(raised.exception.code, "user_assets.migration_required")

    def test_recover_after_apply_restores_every_node(self):
        self.contain()
        nodes = {
            name: _node(self.root / name)
            for name in (*CONFIGS, "_build", "generated", "logs", ".codegraph")
        }
        plan = self.plan()
        self.apply(plan)
        result = self.recover(plan)
        self.assertTrue(result["rolled_back"])
        for name, node in nodes.items():
            self.assertEqual(_node(self.root / name), node)
        self.assertEqual(
            (self.root / ".codegraph/codegraph.db").read_bytes(), b"sqlite"
        )
        for name in CONFIGS:
            self.assertEqual((self.root / name).read_bytes(), self.bytes[name])
        self.recover(plan)  # idempotent

    def test_crash_after_each_effect_recovers_through_the_owner(self):
        self.contain()
        moves = [row for row in self.plan()["effects"] if row["kind"] == "move"]
        for stop in range(1, len(moves) + 1):
            with self.subTest(stop=stop):
                if stop > 1:
                    self.fresh()
                    self.contain()
                plan = self.plan()
                calls = []

                def crash(effect, calls=calls, stop=stop):
                    calls.append(effect)
                    if len(calls) == stop:
                        raise _Crash("modeled crash after a native move")

                with self.assertRaises(_Crash):
                    self.apply(plan, after_effect=crash)
                self.assertTrue(
                    owner.applied_output_config(self.root, plan["plan_identity"])
                )
                self.recover(plan)
                for name in CONFIGS:
                    self.assertEqual((self.root / name).read_bytes(), self.bytes[name])
                self.assertTrue((self.root / "_build/entry.bin").is_file())


class OutputOwnerStepContractTests(OutputOwnerFixture):
    def test_composer_step_binds_the_owner_plan_and_declarations(self):
        step = owner.output_config_step()
        self.assertEqual(step.name, "output/config")
        shutil.rmtree(self.root / "logs")
        (self.root / "logs").mkdir()
        (self.root / "logs" / "app.txt").write_bytes(b"application log")
        blocked = step.plan(self.root, {})
        self.assertFalse(blocked.applicable)
        declared = step.plan(self.root, {"declare_application": ["logs"]})
        self.assertTrue(declared.applicable, declared.blockers)
        self.contain()
        again = step.plan(self.root, {"declare_application": ["logs"]})
        self.assertEqual(again.to_dict(), declared.to_dict())  # exact closure

    def test_security_identity_of_an_open_node_equals_the_path_form(self):
        path = self.root / "literate.workers.json"
        descriptor = os.open(path, os.O_RDONLY)
        try:
            self.assertEqual(
                native_security_identity_of_handle(descriptor),
                native_security_identity(path),
            )
        finally:
            os.close(descriptor)


class OutputOwnerCustodyTests(OutputOwnerFixture):
    def test_every_mutating_entrypoint_requires_layout_lease_and_lifecycle(self):
        self.contain()
        plan = self.plan()
        for call in (
            lambda: owner.apply_output_config(
                self.root, plan["plan_identity"], held=HELD
            ),
            lambda: owner.recover_output_config(self.root, plan["plan_identity"]),
            lambda: owner.archive_output_config(self.root, plan["plan_identity"]),
        ):
            with self.assertRaises(ProjectLayoutPlanError) as raised:
                call()
            self.assertEqual(raised.exception.code, "project.layout.recovery_conflict")
        self.assertFalse(owner.applied_output_config(self.root, plan["plan_identity"]))
        with ProjectConfigurationStore.layout_lock(self.root):  # L1 without L2
            with self.assertRaises(ProjectLayoutPlanError):
                owner.apply_output_config(self.root, plan["plan_identity"], held=HELD)
        self.assertTrue((self.root / "_build").is_dir())

    def test_legacy_cache_gate_is_acquired_even_when_absent_then_retired(self):
        self.contain()
        shutil.rmtree(self.root / ".litai-cache-locks")
        plan = self.plan()
        legacy, _contained = cache_root_lock_coordinates(
            self.root, self.root / "_build", (self.root, self.root / "litai")
        )
        observed = []

        def probe(effect):
            if effect["path"] == "_build":
                observed.append(legacy.exists())
                with self.assertRaises(CacheLockError):
                    with exclusive_cache_lock(legacy, timeout_seconds=0):
                        pass

        self.apply(plan, after_effect=probe)
        self.assertEqual(observed, [True])
        self.assertFalse((self.root / ".litai-cache-locks").exists())


class OutputOwnerBlockerTests(OutputOwnerFixture):
    def codes(self, plan):
        return {
            (row["code"].removeprefix("project.layout."), row["path"])
            for row in plan["blockers"]
        }

    def test_unmarked_application_build_output_is_undecided_and_kept(self):
        # Codex counter e4f0369a: an unmarked Sphinx ``_build`` is application
        # output; the conventional name and a safe tree are not provenance.
        shutil.rmtree(self.root / "_build")
        (self.root / "_build" / "html").mkdir(parents=True)
        (self.root / "_build" / "html" / "index.html").write_bytes(b"<html/>")
        self.assertEqual(
            cache_root_ownership(
                self.root / "_build", project_root=self.root, kind="object"
            ),
            "unmarked",
        )
        plan = self.plan()
        self.assertIn(("unknown_member", "_build"), self.codes(plan))
        row = next(r for r in plan["blockers"] if r["path"] == "_build")
        self.assertIn("--declare-application", row["decision"])
        declared = self.plan(declared=("_build",))
        self.assertNotIn(("unknown_member", "_build"), self.codes(declared))
        self.assertNotIn("_build", [r.get("path") for r in declared["effects"]])
        self.contain()
        self.apply(declared=("_build",))
        self.assertEqual(
            (self.root / "_build/html/index.html").read_bytes(), b"<html/>"
        )
        self.assertFalse((self.root / "litai/_build").exists())

    def test_foreign_notes_in_the_lock_namespace_block_and_stay(self):
        # Codex counter: an empty application file in .litai-cache-locks is
        # not a lock coordinate; it blocks and is never moved.
        notes = self.root / ".litai-cache-locks" / "application-notes.txt"
        notes.write_bytes(b"")
        node = _node(notes)
        self.contain()
        plan = self.plan()
        self.assertIn(
            ("unknown_member", ".litai-cache-locks/application-notes.txt"),
            self.codes(plan),
        )
        with self.assertRaises(ProjectLayoutPlanError) as raised:
            self.apply(plan)
        self.assertEqual(raised.exception.code, "project.layout.plan_blocked")
        self.assertEqual(_node(notes), node)
        self.assertFalse(owner.applied_output_config(self.root, plan["plan_identity"]))

    def test_foreign_marker_and_unknown_members_block_before_any_write(self):
        marker = self.root / "generated" / ".litai-cache-root.json"
        marker.write_bytes(
            marker.read_bytes().replace(b"literate-ai", b"other-project")
        )
        (self.root / "logs" / "random.bin").write_bytes(b"x")
        (self.root / ".codegraph" / "config.json").write_bytes(b"{}")
        (self.root / "literate.workers.json").write_bytes(b"{not json")
        codes = self.codes(self.plan())
        self.assertIn(("foreign_state", "generated"), codes)
        self.assertIn(("unknown_member", "logs"), codes)
        self.assertIn(("unknown_member", ".codegraph"), codes)
        self.assertIn(("unknown_member", "literate.workers.json"), codes)

    def test_codegraph_state_without_project_policy_is_unknown(self):
        manifest = json.loads((self.root / "literate.project.json").read_bytes())
        manifest["source_intelligence"]["provider_id"] = "none"
        for key in ("command", "minimum_version", "artifact_path"):
            manifest["source_intelligence"][key] = None
        (self.root / "literate.project.json").write_text(json.dumps(manifest))
        self.assertIn(("unknown_member", ".codegraph"), self.codes(self.plan()))

    def test_live_codegraph_writer_blocks(self):
        (self.root / ".codegraph" / "codegraph.db-wal").write_bytes(b"wal")
        self.assertIn(
            ("live_state", ".codegraph/codegraph.db-wal"), self.codes(self.plan())
        )

    def test_occupied_target_blocks(self):
        (self.root / "litai").mkdir()
        (self.root / "litai" / "logs").mkdir()
        self.assertIn(("target_occupied", "logs"), self.codes(self.plan()))

    def test_held_cache_lock_refuses_live_before_any_effect(self):
        self.contain()
        plan = self.plan()
        _legacy, contained = cache_root_lock_coordinates(
            self.root, self.root / "_build", (self.root, self.root / "litai")
        )
        before = self.snapshot()
        with exclusive_cache_lock(contained):
            with self.assertRaises(ProjectLayoutPlanError) as raised:
                self.apply(plan)
        self.assertEqual(raised.exception.code, "project.layout.live_state")
        self.assert_untouched(plan, before)

    def assert_untouched(self, plan, snapshot):
        """Refused before any user/config effect. The owner's journal (G8:
        it exists before any gate or stage) holds intent and custody only."""
        journal = owner.journal_path(self.root, plan["plan_identity"])
        if journal.exists():
            self.assertFalse((journal / "completed").exists())
            self.assertFalse(any((journal / "retired").iterdir()))
        self.assertEqual(self.snapshot(), snapshot)

    def snapshot(self):
        return {
            p.relative_to(self.root).as_posix(): (
                _node(p),
                p.read_bytes()
                if p.is_file() and not p.name.endswith(".lock")
                else None,
            )
            for p in sorted(self.root.rglob("*"))
            if not p.relative_to(self.root)
            .as_posix()
            # Lock coordinates are created on demand by their owners and are
            # on-demand rows; user and framework files must not change.
            .startswith(
                (
                    ".litai-locks",
                    ".litai-cache-locks",
                    ".literate-layout.write.lock",
                    "litai/.litai",
                    "litai/codegraph.lock",
                    "litai/.literate/output-config-",
                )
            )
            and p.name not in {"lifecycle.lock"}
        }

    def test_held_existing_lock_refuses_before_any_write(self):
        # Codex counter: a pre-existing held .literate.project.json.write.lock
        # must refuse BEFORE the journal and before any user file moves.
        self.contain()
        lock = self.root / ".literate.project.json.write.lock"
        lock.write_bytes(b"\0")
        plan = self.plan()
        before = self.snapshot()
        with exclusive_cache_lock(lock, existing_only=True):
            with self.assertRaises(ProjectLayoutPlanError) as raised:
                self.apply(plan)
        self.assertEqual(raised.exception.code, "project.layout.live_state")
        self.assert_untouched(plan, before)
        self.assertTrue((self.root / "literate.workers.json").is_file())

    def test_live_cache_runtime_entry_lock_refuses_before_any_write(self):
        self.contain()
        legacy, _contained = cache_root_lock_coordinates(
            self.root, self.root / "_build", (self.root, self.root / "litai")
        )
        entry = legacy.parent / "build-results" / ("a" * 64 + ".lock")
        entry.parent.mkdir(parents=True)
        entry.write_bytes(b"\0")
        plan = self.plan()
        self.assertTrue(plan["applicable"], plan["blockers"])
        before = self.snapshot()
        with exclusive_cache_lock(entry, existing_only=True):
            with self.assertRaises(ProjectLayoutPlanError) as raised:
                self.apply(plan)
        self.assertEqual(raised.exception.code, "project.layout.live_state")
        self.assert_untouched(plan, before)

    @unittest.skipIf(os.name == "nt", "FIFO creation is a POSIX model detail")
    def test_unknown_cache_entry_type_refuses_under_the_gate(self):
        self.contain()
        plan = self.plan()
        os.mkfifo(self.root / "_build" / "pipe")
        before = self.snapshot()
        with self.assertRaises(ProjectLayoutPlanError) as raised:
            self.apply(plan)
        self.assertEqual(raised.exception.code, "project.layout.foreign_state")
        self.assert_untouched(plan, before)

    def test_codegraph_writer_gate_refuses_a_live_writer_and_excludes_new_ones(self):
        self.contain()
        plan = self.plan()
        writer = self.root / ".codegraph" / "codegraph.lock"
        writer.write_bytes(str(os.getpid()).encode())  # a live CodeGraph writer
        before = self.snapshot()
        with self.assertRaises(ProjectLayoutPlanError) as raised:
            self.apply(plan)
        self.assertEqual(raised.exception.code, "project.layout.live_state")
        self.assert_untouched(plan, before)
        writer.unlink()
        refused = []

        def writer_starts(effect):
            # CodeGraph's FileLock: exclusive create of its pid lock file.
            for directory in (self.root / ".codegraph", self.root / "litai"):
                path = directory / "codegraph.lock"
                if not directory.exists():
                    continue
                try:
                    os.close(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL))
                except FileExistsError:
                    refused.append(path.parent.name)
                else:
                    self.fail("a CodeGraph writer started inside the update")

        self.apply(plan, after_effect=writer_starts)
        self.assertIn("litai", refused)
        self.assertFalse((self.root / "litai" / "codegraph.lock").exists())
        self.assertFalse((self.root / ".codegraph").exists())


class OutputOwnerSubstitutionTests(OutputOwnerFixture):
    def test_replaced_source_after_review_is_stale_before_any_write(self):
        self.contain()
        plan = self.plan()
        path = self.root / "literate.test.json"
        replacement = self.root / "replacement"
        replacement.write_bytes(path.read_bytes())
        os.chmod(replacement, 0o600)
        os.replace(replacement, path)  # same bytes, new inode
        with self.assertRaises(ProjectLayoutPlanError) as raised:
            self.apply(plan)
        self.assertEqual(raised.exception.code, "project.layout.plan_stale")
        self.assertFalse(owner.applied_output_config(self.root, plan["plan_identity"]))

    def test_permission_change_after_review_is_refused(self):
        self.contain()
        plan = self.plan()
        os.chmod(self.root / "literate.workers.json", 0o644)
        with self.assertRaises(ProjectLayoutPlanError) as raised:
            self.apply(plan)
        self.assertEqual(raised.exception.code, "project.layout.plan_stale")

    def test_mid_operation_changes_refuse_and_recover(self):
        for mutate in ("replace", "chmod", "same-inode-edit"):
            with self.subTest(mutate=mutate):
                self.fresh()
                self.contain()
                plan = self.plan()
                moves = [r for r in plan["effects"] if r["kind"] == "move"]
                victim = self.root / moves[-1]["path"]
                self.assertEqual(moves[-1]["proof"], "P8")
                original = victim.read_bytes()

                def hook(effect, victim=victim, mutate=mutate, first=moves[0]):
                    if effect != first:
                        return
                    if mutate == "replace":
                        stand_in = victim.with_name(victim.name + ".new")
                        stand_in.write_bytes(victim.read_bytes())
                        os.chmod(stand_in, 0o600)
                        os.replace(stand_in, victim)
                    elif mutate == "chmod":
                        os.chmod(victim, 0o640)
                    else:  # same inode, mode and size; different bytes
                        with victim.open("r+b") as stream:
                            data = bytearray(stream.read())
                            index = data.rindex(b"}")
                            data[index - 1 : index] = b" "
                            stream.seek(0)
                            stream.write(bytes(data))

                with self.assertRaises(ProjectLayoutPlanError) as raised:
                    self.apply(plan, after_effect=hook)
                self.assertEqual(raised.exception.code, "project.layout.foreign_state")
                result = self.recover(plan)
                self.assertTrue(victim.exists())  # the foreign change is preserved
                self.assertTrue((self.root / moves[0]["path"]).exists())
                if mutate == "same-inode-edit":
                    self.assertNotEqual(victim.read_bytes(), original)
                    self.assertEqual(result["foreign_preserved"], [])
                else:
                    self.assertEqual(result["foreign_preserved"], [moves[-1]["path"]])

    def test_altered_journal_effect_is_refused_before_recovery_moves(self):
        self.contain()
        plan = self.plan()
        self.apply(plan)
        journal = owner.journal_path(self.root, plan["plan_identity"])
        intent = json.loads((journal / "intent.json").read_bytes())
        intent.pop("identity")
        # Keep the expected plan_identity string; point an effect elsewhere and
        # recompute the outer intent hash (an attacker can do both).
        for effect in intent["plan"]["effects"]:
            if effect.get("kind") == "move" and effect["path"] == "logs":
                effect["to"] = "litai/elsewhere"
        from literate_ai.contracts import canonical_identity, canonical_json_bytes

        payload = {**intent, "identity": canonical_identity(intent).uri}
        os.chmod(journal / "intent.json", 0o600)
        (journal / "intent.json").write_bytes(canonical_json_bytes(payload) + b"\n")
        with self.assertRaises(ProjectLayoutPlanError) as raised:
            self.recover(plan)
        self.assertEqual(raised.exception.code, "project.layout.recovery_conflict")
        self.assertTrue((self.root / "litai/logs").is_dir())  # nothing moved


class IdleLockRetirementCounters(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.archive = self.root / "archive"
        self.archive.mkdir()
        self.lock = self.root / "locks" / "lifecycle.lock"
        self.lock.parent.mkdir()
        self.lock.write_bytes(b"\0")

    def test_idle_lock_moves_into_owned_history_never_unlinked(self):
        node = _node(self.lock)
        self.assertEqual(retire_idle_lock(self.lock, self.archive / "0"), "retired")
        self.assertFalse(self.lock.exists())
        self.assertEqual(_node(self.archive / "0"), node)
        self.assertEqual(retire_idle_lock(self.lock, self.archive / "1"), "absent")

    def test_held_lock_refuses_live(self):
        with exclusive_cache_lock(self.lock, existing_only=True):
            with self.assertRaises(IdleLockRetirementError) as raised:
                retire_idle_lock(self.lock, self.archive / "0")
        self.assertEqual(raised.exception.state, "live")
        self.assertTrue(self.lock.exists())

    def test_foreign_content_refuses(self):
        self.lock.write_bytes(b"application data")
        with self.assertRaises(IdleLockRetirementError) as raised:
            retire_idle_lock(self.lock, self.archive / "0")
        self.assertEqual(raised.exception.state, "foreign")
        self.assertEqual(self.lock.read_bytes(), b"application data")

    @unittest.skipIf(os.name == "nt", "POSIX native rename seam")
    def test_substitution_at_the_rename_is_refused_and_preserved(self):
        original_rename = exclusive_directory._native_rename
        moved_original = self.root / "original-elsewhere"

        def substitute(*args, **kwargs):
            os.rename(self.lock, moved_original)
            self.lock.write_bytes(b"\0")  # a foreign stand-in at the name
            return original_rename(*args, **kwargs)

        original = _node(self.lock)
        with patch.object(exclusive_directory, "_native_rename", substitute):
            with self.assertRaises(IdleLockRetirementError) as raised:
                retire_idle_lock(self.lock, self.archive / "0")
        self.assertEqual(raised.exception.state, "foreign")
        self.assertEqual(_node(moved_original), original)
        self.assertTrue((self.archive / "0").exists())  # preserved, not deleted


@unittest.skipIf(os.name == "nt", "POSIX native rename seam")
class LockDirectoryRetirementCounter(OutputOwnerFixture):
    def test_substituted_empty_directory_is_refused_and_preserved(self):
        # Codex counter 1273ac61: a different empty directory substituted right
        # at the retirement must not be deleted, and the original survives.
        self.contain()
        plan = self.plan()
        cache_locks = self.root / ".litai-cache-locks"
        target = sorted(p for p in cache_locks.iterdir())[0]
        elsewhere = self.base / "original-lock-directory"
        real_rename = exclusive_directory._native_rename
        state = {"done": False}

        def substitute(parent, source, destination, *rest):
            if not state["done"] and source == os.fsencode(target.name):
                state["done"] = True
                state["original"] = _node(target)
                os.rename(target, elsewhere)
                target.mkdir()
            return real_rename(parent, source, destination, *rest)

        with patch.object(exclusive_directory, "_native_rename", substitute):
            with self.assertRaises(ProjectLayoutPlanError) as raised:
                self.apply(plan)
        self.assertEqual(raised.exception.code, "project.layout.foreign_state")
        self.assertTrue(state["done"])
        self.assertEqual(_node(elsewhere), state["original"])  # original survives
        journal = owner.journal_path(self.root, plan["plan_identity"])
        retained = list((journal / "retired-locks").iterdir())
        self.assertTrue(any(p.is_dir() for p in retained))  # substitute kept


@unittest.skipUnless(
    os.name == "nt", "native Windows mandatory lock, no-share DELETE and handle rename"
)
class IdleLockRetirementNativeWindows(unittest.TestCase):
    def test_idle_lock_moves_by_exclusive_handle_and_held_lock_refuses(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            lock = root / "lifecycle.lock"
            lock.write_bytes(b"\0")
            with exclusive_cache_lock(lock, existing_only=True):
                with self.assertRaises(IdleLockRetirementError) as raised:
                    retire_idle_lock(lock, root / "retired")
            self.assertEqual(raised.exception.state, "live")
            self.assertEqual(retire_idle_lock(lock, root / "retired"), "retired")
            self.assertTrue((root / "retired").is_file())
            self.assertFalse(lock.exists())


from tests.critical.test_codegraph_writer_gate import (  # noqa: E402
    INSTALLED,
    _node_acquire,
)


class CodeGraphCutoverTests(OutputOwnerFixture):
    """Codex counter: writer exclusion must survive the ``.codegraph`` cutover."""

    def boundary(self, action):
        real = exclusive_directory._native_rename
        seen = []

        def at_cutover(parent, source, destination, *rest):
            if source == os.fsencode(".codegraph") and not seen:
                seen.append(action())
            return real(parent, source, destination, *rest)

        return patch.object(exclusive_directory, "_native_rename", at_cutover), seen

    @unittest.skipUnless(
        INSTALLED, "no installed CodeGraph bundle (vendored node + utils.js) found"
    )
    def test_real_filelock_at_the_directory_cutover_is_refused(self):
        self.contain()
        plan = self.plan()
        lock = self.root / ".codegraph" / "codegraph.lock"
        patched, seen = self.boundary(lambda: _node_acquire(lock))
        with patched:
            result = self.apply(plan)
        self.assertEqual(seen, [3])  # the real writer could not take the gate
        self.assertTrue(result["applied"])
        self.assertFalse((self.root / ".codegraph").exists())
        journal = Path(result["journal"])
        # Only this update's own gate travelled; it was then retired by node.
        self.assertEqual(list((journal / "retired" / ".codegraph").iterdir()), [])
        self.assertTrue(
            any(
                p.name.startswith("codegraph-gate-")
                for p in (journal / "retired-locks").iterdir()
            )
        )

    def test_foreign_entry_at_the_cutover_is_kept_in_place_and_refused(self):
        self.contain()
        plan = self.plan()
        notes = self.root / ".codegraph" / "application-notes.txt"
        patched, seen = self.boundary(lambda: notes.write_bytes(b"live"))
        with patched:
            with self.assertRaises(ProjectLayoutPlanError) as raised:
                self.apply(plan)
        self.assertEqual(raised.exception.code, "project.layout.foreign_state")
        self.assertEqual(notes.read_bytes(), b"live")  # preserved in place
        self.assertTrue((self.root / ".codegraph").is_dir())
        self.assertFalse((self.root / ".codegraph" / "codegraph.lock").exists())
        self.recover(plan)
        self.assertEqual(
            (self.root / ".codegraph" / "codegraph.db").read_bytes(), b"sqlite"
        )


if __name__ == "__main__":
    unittest.main()

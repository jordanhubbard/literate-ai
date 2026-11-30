"""Output/config owner step of the layout UPDATE (PROJECT-LAYOUT-001 S8).

Matrix rows 10, 11, 12, 26 and 33 at U level: real files, real cache markers,
real lock files and the real exclusive movers; the project starts legacy and is
then "contained" by moving its manifest, which is the state the metadata owner
leaves before this step runs (the composer wiring is core's S9 contract).
"""

from __future__ import annotations

import json
import os
import shutil
import stat
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from literate_ai._cache_lock import (
    IdleLockRetirementError,
    exclusive_cache_lock,
    retire_idle_lock,
)
from literate_ai.adapters import exclusive_directory
from literate_ai.adapters import project_layout_output_owner as owner
from literate_ai.adapters.project_layout_native_security import (
    native_security_identity,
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
from literate_ai.cache_directories import cache_root_ownership, ensure_cache_directory
from literate_ai.contracts import WorkerHardwareObservationCatalog

REPOSITORY = Path(__file__).resolve().parents[2]
HELD = (".literate-layout.write.lock", ".litai-locks")
CONFIGS = (
    "literate.test.json",
    "literate.workers.json",
    "literate.worker-observations.json",
)


def _node(path: Path) -> tuple[int, int]:
    value = path.lstat()
    return value.st_dev, value.st_ino


class OutputOwnerFixture(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.base = Path(temporary.name).resolve()
        self.manifest = json.loads((REPOSITORY / "literate.project.json").read_bytes())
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

    def plan(self, **options):
        return owner.plan_output_config(self.root, **options)

    def apply(self, plan=None, **options):
        plan = self.plan() if plan is None else plan
        return owner.apply_output_config(
            self.root, plan["plan_identity"], held=HELD, **options
        )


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
        kinds = {
            row["path"]: row["proof"] for row in contained["effects"] if "path" in row
        }
        self.assertEqual(kinds["_build"], "P7")
        self.assertEqual(kinds["literate.workers.json"], "P8")
        self.assertEqual(contained["manifest_requirements"]["log_dir"], "litai/logs")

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
        self.assertIn(".literate/conversion-authority.lock", retained)
        journal = Path(result["journal"])
        self.assertTrue((journal / "completed").is_file())
        for row in retained.values():  # retired, never deleted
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
        result = owner.recover_output_config(self.root, plan["plan_identity"])
        self.assertTrue(result["rolled_back"])
        for name, node in nodes.items():
            self.assertEqual(_node(self.root / name), node)
        self.assertEqual(
            (self.root / ".codegraph/codegraph.db").read_bytes(), b"sqlite"
        )
        for name in CONFIGS:
            self.assertEqual((self.root / name).read_bytes(), self.bytes[name])
        # Repeated recovery is idempotent.
        owner.recover_output_config(self.root, plan["plan_identity"])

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
                        raise OSError("modeled crash after a native move")

                with self.assertRaises(OSError):
                    self.apply(plan, after_effect=crash)
                self.assertTrue(
                    owner.applied_output_config(self.root, plan["plan_identity"])
                )
                owner.recover_output_config(self.root, plan["plan_identity"])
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
        self.assertNotEqual(blocked.plan_identity, declared.plan_identity)
        self.contain()
        again = step.plan(self.root, {"declare_application": ["logs"]})
        self.assertEqual(again.to_dict(), declared.to_dict())  # exact closure

    def test_security_identity_of_an_open_node_equals_the_path_form(self):
        from literate_ai.adapters.project_layout_native_security import (
            native_security_identity_of_handle,
        )

        path = self.root / "literate.workers.json"
        descriptor = os.open(path, os.O_RDONLY)
        try:
            self.assertEqual(
                native_security_identity_of_handle(descriptor),
                native_security_identity(path),
            )
        finally:
            os.close(descriptor)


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
        self.apply(self.plan(declared=("_build",)), declared=("_build",))
        self.assertEqual(
            (self.root / "_build/html/index.html").read_bytes(), b"<html/>"
        )
        self.assertFalse((self.root / "litai/_build").exists())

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
        self.contain()
        plan = self.plan()
        with self.assertRaises(ProjectLayoutPlanError) as raised:
            self.apply(plan)
        self.assertEqual(raised.exception.code, "project.layout.plan_blocked")
        self.assertFalse(owner.applied_output_config(self.root, plan["plan_identity"]))
        self.assertTrue((self.root / "literate.test.json").is_file())

    def test_live_codegraph_writer_blocks(self):
        (self.root / ".codegraph" / "codegraph.db-wal").write_bytes(b"wal")
        self.assertIn(
            ("live_state", ".codegraph/codegraph.db-wal"), self.codes(self.plan())
        )

    def test_occupied_target_blocks(self):
        (self.root / "litai").mkdir()
        (self.root / "litai" / "logs").mkdir()
        self.assertIn(("target_occupied", "logs"), self.codes(self.plan()))

    def test_held_cache_lock_refuses_live_before_the_journal(self):
        self.contain()
        plan = self.plan()
        from literate_ai.cache_directories import cache_root_lock_coordinates

        _legacy, contained = cache_root_lock_coordinates(
            self.root, self.root / "_build", (self.root, self.root / "litai")
        )
        with exclusive_cache_lock(contained):
            with self.assertRaises(ProjectLayoutPlanError) as raised:
                self.apply(plan)
        self.assertEqual(raised.exception.code, "project.layout.live_state")
        self.assertFalse(owner.applied_output_config(self.root, plan["plan_identity"]))

    def test_held_idle_lock_refuses_live_and_recovery_restores(self):
        self.contain()
        plan = self.plan()
        lock = self.root / ".literate.project.json.write.lock"
        lock.write_bytes(b"\0")
        with exclusive_cache_lock(lock, existing_only=True):
            with self.assertRaises(ProjectLayoutPlanError) as raised:
                self.apply(plan)
        self.assertEqual(raised.exception.code, "project.layout.live_state")
        self.assertTrue(lock.exists())
        owner.recover_output_config(self.root, plan["plan_identity"])
        for name in CONFIGS:
            self.assertEqual((self.root / name).read_bytes(), self.bytes[name])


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

    def test_mid_operation_substitution_and_acl_change_refuse_and_recover(self):
        for mutate in ("replace", "chmod"):
            with self.subTest(mutate=mutate):
                self.fresh()
                self.contain()
                plan = self.plan()
                moves = [r for r in plan["effects"] if r["kind"] == "move"]
                victim = self.root / moves[-1]["path"]

                def hook(effect, victim=victim, mutate=mutate, first=moves[0]):
                    if effect != first:
                        return
                    if mutate == "replace":
                        stand_in = victim.with_name(victim.name + ".new")
                        stand_in.write_bytes(victim.read_bytes())
                        os.chmod(stand_in, 0o600)
                        os.replace(stand_in, victim)
                    else:
                        os.chmod(victim, 0o640)

                with self.assertRaises(ProjectLayoutPlanError) as raised:
                    self.apply(plan, after_effect=hook)
                self.assertEqual(raised.exception.code, "project.layout.foreign_state")
                result = owner.recover_output_config(self.root, plan["plan_identity"])
                self.assertTrue(victim.exists())  # the foreign change is preserved
                # The never-moved victim changed (inode or mode): foreign,
                # preserved and reported; the moved nodes are restored.
                self.assertEqual(result["foreign_preserved"], [moves[-1]["path"]])
                self.assertEqual(
                    stat.S_IMODE(victim.stat().st_mode),
                    0o640 if mutate == "chmod" else 0o600,
                )
                self.assertTrue((self.root / moves[0]["path"]).exists())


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
        original = _node(target)
        elsewhere = self.base / "original-lock-directory"
        real_rename = exclusive_directory._native_rename
        state = {"done": False}

        def substitute(parent, source, destination, *rest):
            if not state["done"] and source == os.fsencode(target.name):
                state["done"] = True
                os.rename(target, elsewhere)
                target.mkdir()
            return real_rename(parent, source, destination, *rest)

        with patch.object(exclusive_directory, "_native_rename", substitute):
            with self.assertRaises(ProjectLayoutPlanError) as raised:
                self.apply(plan)
        self.assertEqual(raised.exception.code, "project.layout.foreign_state")
        self.assertTrue(state["done"])
        self.assertEqual(_node(elsewhere), original)  # original survives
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


if __name__ == "__main__":
    unittest.main()

"""The `litai update` layout envelope (PROJECT-LAYOUT-001 S9, §6-§7).

Exact closure equality, reverse compensation through the real metadata owner,
the committed archival boundary, crash recovery and the framework
self-authoring exclusion. The metadata owner is real; a second owner is an
injected composition step that records calls only.
"""

from __future__ import annotations

import os
import shutil
import stat
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from literate_ai.adapters import project_layout_update as composer
from literate_ai.adapters.project_layout_migration import ROOT_COORDINATION
from literate_ai.adapters.project_layout_planning import ProjectLayoutPlanError
from literate_ai.adapters.project_layout_update_envelope import archived_envelope_path
from literate_ai.adapters.project_scaffold_placement import ScaffoldLayout
from tests.support.fixtures_test_repository_initialization_e2e import initialize_root
from tests.support.legacy_131_projects import framework_self_authoring_checkout

_REFERENCE = "docs/user/project-layout.md"
_DECISIONS = {"rewrite_reference": (_REFERENCE,)}


def census(root: Path) -> dict:
    result = {}
    for directory, names, files in os.walk(root):
        for name in (*names, *files):
            path = Path(directory) / name
            value = path.lstat()
            result[path.relative_to(root).as_posix()] = (
                value.st_mode,
                value.st_ino,
                path.read_bytes() if path.is_file() and not path.is_symlink() else None,
            )
    return result


class InjectedStep(composer.OwnerStep):
    """A successor owner that records calls; it writes no project file."""

    name = "injected"

    def __init__(self):
        self.effect = "planned"
        self.wrote = False
        self.calls = []

    def plan(self, root, decisions):
        effects = ({"kind": "edit", "path": "x", "after": self.effect, "proof": "P2"},)
        return composer.StepPlan(self.name, "sha256:" + "1" * 64, effects)

    def apply(self, root, plan, decisions):
        self.calls.append("apply")
        self.wrote = True
        return {}

    def applied(self, root, identity):
        return self.wrote

    def compensate(self, root, identity):
        self.calls.append("compensate")
        self.wrote = False
        return {}

    def archive(self, root, identity):
        self.calls.append("archive")
        return {}


def passing_audit(root, *, held=()):
    return ()


@unittest.skipUnless(os.name == "posix", "exclusive migration POSIX writers")
class ComposerTests(unittest.TestCase):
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
        self.manifest = (self.root / "literate.project.json").read_bytes()
        self.injected = InjectedStep()
        self.steps = (composer.MetadataStep(), self.injected)

    def plan(self):
        return composer.plan_update_layout(self.root, _DECISIONS, steps=self.steps)

    def apply(self, plan, **options):
        return composer.apply_update_layout(
            self.root,
            plan["update_plan_identity"],
            _DECISIONS,
            steps=self.steps,
            **options,
        )

    def assert_restored(self):
        self.assertEqual(
            (self.root / "literate.project.json").read_bytes(), self.manifest
        )
        self.assertFalse((self.root / "litai").exists())

    def assert_metadata_only_residue(self, result):
        """int21 (DESIGN 6.5) on THIS metadata-only fixture: the successor
        owner is injected and moves no framework file, so the canonical
        post-commit audit genuinely reports the legacy root framework files
        the template placed. The committed update stays ``applied`` (never
        compensated) and exits NONZERO; the residue is exactly the live
        canonical audit, only pre-existing template members, and never the
        root coordinate, the lock roots or the moved metadata record."""
        from literate_ai.adapters.project_layout_planning import (
            LEGACY_FRAMEWORK_DIRECTORIES,
            LEGACY_FRAMEWORK_FILES,
        )

        residue = result.get("post_commit_residue")
        self.assertTrue(residue, result)
        self.assertEqual(result["status"], "applied", result)
        self.assertNotIn("compensation", result)
        self.assertFalse(result["full_containment"], result)
        self.assertIs(result["qualification"], False, result)
        self.assertEqual(result["exit_status"], 1, result)
        self.assertEqual(residue, list(composer.containment_audit(self.root)))
        # Independent of the audit implementation: EVERY legacy root
        # framework file this metadata-only fixture leaves in place (the
        # injected successor moves none) is residue, and residue is ONLY
        # legacy root framework files or members of the legacy framework
        # directories (e.g. ``.literate/`` records left at the root).
        left = {
            name for name in LEGACY_FRAMEWORK_FILES if os.path.lexists(self.root / name)
        }
        self.assertTrue(left, result)
        self.assertLessEqual(left, set(residue), result)
        for name in residue:
            self.assertTrue(
                name in LEGACY_FRAMEWORK_FILES
                or name.split("/", 1)[0] in LEGACY_FRAMEWORK_DIRECTORIES,
                (name, result),
            )
        # Every residue member pre-exists in the template EXCEPT the metadata
        # owner's own L4 reservation coordinates: ``_reserve`` (F3) creates
        # them during the update by design and records them as its root lock
        # custody; their retirement belongs to the output/config owner
        # (``IDLE_LOCK_FILES``), which this metadata-only fixture does not
        # run. Only that closed set, as regular lock files absent from the
        # template, may appear.
        from literate_ai.adapters.project_layout_output_owner import IDLE_LOCK_FILES

        for name in residue:
            if os.path.lexists(self.template / name):
                continue
            self.assertIn(name, IDLE_LOCK_FILES, (name, result))
            node = (self.root / name).lstat()
            self.assertTrue(stat.S_ISREG(node.st_mode), name)
        for name in (ROOT_COORDINATION, ".litai-locks", "literate.project.json"):
            self.assertNotIn(name, residue)
        self.assertTrue((self.root / "litai/literate.project.json").is_file())

    def test_legacy_plan_is_owner_planned_stable_and_writes_nothing(self):
        before = census(self.root)
        first = composer.plan_update_layout(self.root, _DECISIONS)
        second = composer.plan_update_layout(self.root / "docs", _DECISIONS)
        self.assertEqual(first, second)
        self.assertEqual(first["state"], composer.LEGACY)
        # S8 integration: the output/config owner is registered after metadata
        # (S6: the framework owner is the metadata step's successor).
        self.assertEqual(
            [row["owner"] for row in first["steps"]],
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
        # Members no registered owner's plan covers stay typed blockers (here
        # the framework owner blocks without a modelled origin; since the
        # renewal merge PENDING_OWNERS is empty, so their ``owners`` is []);
        # the plan is never applicable on a partial closure.
        self.assertFalse(first["applicable"])
        self.assertIn(
            "project.layout.owner_planning_pending",
            {row["code"] for row in first["blockers"]},
        )
        self.assertEqual(census(self.root), before)

    def test_blocked_plan_refuses_before_any_write(self):
        plan = composer.plan_update_layout(self.root, _DECISIONS)
        before = census(self.root)
        with self.assertRaises(ProjectLayoutPlanError) as raised:
            composer.apply_update_layout(
                self.root, plan["update_plan_identity"], _DECISIONS
            )
        self.assertEqual(raised.exception.code, "project.layout.plan_blocked")
        self.assertEqual(
            {k: v for k, v in census(self.root).items() if "write.lock" not in k},
            {k: v for k, v in before.items() if "write.lock" not in k}
            | {
                k: v
                for k, v in census(self.root).items()
                if k.startswith(".litai-locks")
            },
        )

    def test_stale_identity_refuses_before_any_write(self):
        plan = self.plan()
        with self.assertRaises(ProjectLayoutPlanError) as raised:
            composer.apply_update_layout(
                self.root, "sha256:" + "0" * 64, _DECISIONS, steps=self.steps
            )
        self.assertEqual(raised.exception.code, "project.layout.plan_stale")
        self.assertTrue(plan["applicable"])
        self.assertFalse(os.path.lexists(self.root / ROOT_COORDINATION))

    def test_changed_successor_closure_compensates_through_metadata(self):
        plan = self.plan()

        def change(owner):
            if owner == "metadata":
                self.injected.effect = "changed"

        result = self.apply(plan, after_step=change, audit=passing_audit)
        self.assertEqual(result["status"], "compensated")
        self.assertEqual(result["exit_status"], 1)
        self.assertEqual(result["error"]["code"], "project.layout.closure_changed")
        self.assertEqual(self.injected.calls, [])  # refused before it wrote
        self.assertEqual(
            [row["status"] for row in result["compensation"]],
            ["refused_before_write", "compensated"],
        )
        self.assert_restored()
        self.assertFalse(result["full_containment"])
        self.assertTrue(result["retained"])  # rolled-back journal + envelope

    def test_audit_failure_compensates_in_reverse(self):
        plan = self.plan()
        result = self.apply(plan)  # the real audit: framework files remain
        self.assertEqual(
            result["error"]["code"], "project.layout.containment_incomplete"
        )
        self.assertEqual(self.injected.calls, ["apply", "compensate"])
        self.assert_restored()
        # Codex lifecycle finding 2 (contract change, was RECOVERY_REQUIRED):
        # a fully compensated envelope is retired from the canonical
        # coordinate into retained history, so the project is legacy again.
        self.assertEqual(composer.detect_layout_state(self.root).state, composer.LEGACY)
        retired = [
            name
            for name in os.listdir(self.root / ROOT_COORDINATION)
            if name.startswith("compensated-update-")
        ]
        self.assertEqual(len(retired), 1)
        self.assertIn(
            str(self.root / ROOT_COORDINATION / retired[0]), result["retained"]
        )

    def test_success_archives_every_journal_and_leaves_no_root_coordinate(self):
        plan = self.plan()
        result = self.apply(plan, audit=passing_audit)
        self.assertEqual(result["status"], "applied")
        self.assert_metadata_only_residue(result)
        self.assertEqual(self.injected.calls, ["apply", "archive"])
        self.assertFalse(os.path.lexists(self.root / ROOT_COORDINATION))
        self.assertTrue(
            archived_envelope_path(self.root, result["envelope_identity"]).is_dir()
        )
        self.assertFalse(result["qualification"])

    def test_crash_after_commit_never_compensates_and_recovery_archives(self):
        plan = self.plan()

        class Crash(BaseException):
            pass

        def crash(owner):
            if owner == "committed":
                raise Crash

        with self.assertRaises(Crash):
            self.apply(plan, after_step=crash, audit=passing_audit)
        state = composer.detect_layout_state(self.root)
        self.assertEqual(state.state, composer.RECOVERY_REQUIRED)
        self.assertIn("committed", state.reasons[0])
        # A crash between the metadata archive and the envelope archive.
        from literate_ai.adapters import project_layout_update_envelope as envelope

        original = envelope.archive_envelope
        with patch.object(envelope, "archive_envelope", side_effect=Crash):
            with self.assertRaises(Crash):
                composer.recover_update_layout(
                    self.root, plan["update_plan_identity"], steps=self.steps
                )
        result = composer.recover_update_layout(
            self.root, plan["update_plan_identity"], steps=self.steps
        )
        self.assertIs(envelope.archive_envelope, original)
        self.assertEqual(result["status"], "applied")
        self.assertNotIn("compensate", self.injected.calls)
        self.assertTrue((self.root / "litai/literate.project.json").is_file())
        self.assertFalse(os.path.lexists(self.root / ROOT_COORDINATION))

    def crash_at(self, stage):
        plan = self.plan()

        class Crash(BaseException):
            pass

        def crash(owner):
            if owner == stage:
                raise Crash

        with self.assertRaises(Crash):
            self.apply(plan, after_step=crash, audit=passing_audit)
        # Codex finalization counter: every post-commit stage resumes from the
        # one canonically validated committed envelope; never compensates.
        result = composer.recover_update_layout(
            self.root, plan["update_plan_identity"], steps=self.steps
        )
        self.assertEqual(result["status"], "applied", result)
        self.assertNotIn("compensate", self.injected.calls)
        self.assertTrue((self.root / "litai/literate.project.json").is_file())
        self.assertFalse(os.path.lexists(self.root / ROOT_COORDINATION))
        self.assertFalse(os.path.lexists(self.root / ".litai-locks"))
        self.assertNotIn(".litai-locks", result.get("post_commit_residue", []))
        self.assertEqual(
            result["full_containment"], not result.get("post_commit_residue")
        )
        self.assertEqual(result["exit_status"], 0 if result["full_containment"] else 1)

    def test_crash_after_root_archive_resumes_finalization(self):
        self.crash_at("root-archived")

    def test_crash_after_lock_release_resumes_finalization(self):
        self.crash_at("locks-released")

    def test_crash_after_lock_retirement_resumes_finalization(self):
        self.crash_at("locks-retired")

    def test_foreign_lock_member_stays_and_blocks_full_containment(self):
        # Codex lock-directory counter: a foreign entry that arrives in the
        # held lock parent after release is never archived with it; the
        # directory stays at its original coordinate and the canonical audit
        # reports it (no silent full containment).
        plan = self.plan()

        def arrive(owner):
            if owner == "locks-released":
                (self.root / ".litai-locks" / "foreign").write_bytes(b"x")

        result = self.apply(plan, after_step=arrive, audit=passing_audit)
        self.assertEqual(result["status"], "applied", result)
        self.assertTrue((self.root / ".litai-locks" / "foreign").is_file())
        self.assertIn(
            {"path": ".litai-locks", "state": "live"},
            [{k: row[k] for k in ("path", "state")} for row in result["retired_locks"]],
        )
        self.assertFalse(result["full_containment"])
        self.assertIn(".litai-locks", result["post_commit_residue"])
        # int21 (DESIGN 6.5): audit residue is a nonzero exit; still applied.
        self.assertEqual(result["exit_status"], 1, result)

    def test_crash_inside_the_envelope_is_recovered_by_compensation(self):
        plan = self.plan()

        class Crash(BaseException):
            pass

        def crash(owner):
            if owner == "metadata":
                raise Crash

        with self.assertRaises(Crash):
            self.apply(plan, after_step=crash, audit=passing_audit)
        self.assertEqual(
            composer.detect_layout_state(self.root).state,
            composer.RECOVERY_REQUIRED,
        )
        with self.assertRaises(ProjectLayoutPlanError):
            composer.recover_update_layout(
                self.root, "sha256:" + "0" * 64, steps=self.steps
            )
        result = composer.recover_update_layout(
            self.root, plan["update_plan_identity"], steps=self.steps
        )
        self.assertEqual(result["status"], "compensated")
        self.assertEqual(result["exit_status"], 1)
        self.assert_restored()

    def test_compensated_then_fresh_plan_applies_and_keeps_history(self):
        """Codex lifecycle finding 2: compensated -> fresh plan -> apply."""
        first = self.plan()
        failed = self.apply(first)  # real audit fails -> compensated
        self.assertEqual(failed["status"], "compensated")
        retired = sorted(
            name
            for name in os.listdir(self.root / ROOT_COORDINATION)
            if name.startswith(("compensated-update-", "rolled-back-"))
        )
        self.assertEqual(len(retired), 2)
        fresh = self.plan()
        self.assertEqual(fresh["state"], composer.LEGACY)
        result = self.apply(fresh, audit=passing_audit)
        self.assertEqual(result["status"], "applied", result)
        self.assertFalse(os.path.lexists(self.root / ROOT_COORDINATION))
        archived = Path(result["archived"]["root_coordination"]["archived"])
        self.assertEqual(sorted(os.listdir(archived)), retired)
        self.assertEqual(
            sorted(result["archived"]["root_coordination"]["histories"]),
            [f"{ROOT_COORDINATION}/{name}" for name in retired],
        )

    def test_recover_retires_a_compensated_envelope_left_by_a_crash(self):
        from literate_ai.adapters import project_layout_update_envelope as envelope

        plan = self.plan()

        class Crash(BaseException):
            pass

        with patch.object(envelope, "retire_compensated_envelope", side_effect=Crash):
            with self.assertRaises(Crash):
                self.apply(plan)
        state = composer.detect_layout_state(self.root)
        self.assertEqual(state.state, composer.RECOVERY_REQUIRED)
        self.assertEqual(state.update_plan_identity, plan["update_plan_identity"])
        result = composer.recover_update_layout(
            self.root, plan["update_plan_identity"], steps=self.steps
        )
        self.assertEqual(result["status"], "compensated")
        self.assertEqual(composer.detect_layout_state(self.root).state, composer.LEGACY)

    def test_crash_after_envelope_archival_is_recovered_from_the_plan(self):
        """Codex lifecycle finding 1: the envelope moved, root archival not."""
        plan = self.plan()

        class Crash(BaseException):
            pass

        def crash(owner):
            if owner == "envelope-archived":
                raise Crash

        with self.assertRaises(Crash):
            self.apply(plan, after_step=crash, audit=passing_audit)
        self.assertTrue(os.path.lexists(self.root / ROOT_COORDINATION))
        state = composer.detect_layout_state(self.root)
        self.assertEqual(state.state, composer.RECOVERY_REQUIRED)
        self.assertEqual(state.update_plan_identity, plan["update_plan_identity"])
        result = composer.recover_update_layout(
            self.root, plan["update_plan_identity"], steps=self.steps
        )
        self.assertEqual(result["status"], "applied")
        self.assert_metadata_only_residue(result)
        self.assertNotIn("compensate", self.injected.calls)
        self.assertFalse(os.path.lexists(self.root / ROOT_COORDINATION))
        # No recovery remains; this metadata-only fixture still has framework
        # files at the root (their owners are injected), hence partial.
        self.assertEqual(
            composer.detect_layout_state(self.root).state, composer.PARTIAL
        )

    def test_moved_initialization_records_are_recovery_not_self_authoring(self):
        """Codex lifecycle finding 3: recovery discovery precedes provenance."""
        from literate_ai.adapters import project_layout_migration as metadata

        plan = self.plan()

        class Crash(BaseException):
            pass

        original = metadata._move_file
        moved = []

        def move_some(source, target, item, **options):
            if len(moved) == 2:
                raise Crash
            original(source, target, item, **options)
            moved.append(source.name)

        with patch.object(metadata, "_move_file", side_effect=move_some):
            with self.assertRaises(Crash):
                self.apply(plan, audit=passing_audit)
        self.assertTrue((self.root / "literate.project.json").is_file())
        self.assertFalse(
            (self.root / ".literate/initialization-origin.json").exists()
            and (self.root / ".literate/initialization-baseline.json").exists()
        )
        self.assertEqual(
            composer.detect_layout_state(self.root).state, composer.RECOVERY_REQUIRED
        )
        result = composer.recover_update_layout(
            self.root, plan["update_plan_identity"], steps=self.steps
        )
        self.assertEqual(result["status"], "compensated")
        self.assert_restored()

    def test_partial_or_malformed_provenance_is_blocked_not_self_authoring(self):
        origin = self.root / ".literate/initialization-origin.json"
        saved = origin.read_bytes()
        origin.unlink()
        state = composer.detect_layout_state(self.root)
        self.assertEqual(state.state, composer.BLOCKED)
        self.assertEqual(state.reasons, ("project.layout.provenance_invalid",))
        origin.write_bytes(b"{not json")
        self.assertEqual(
            composer.detect_layout_state(self.root).state, composer.BLOCKED
        )
        origin.write_bytes(saved)
        self.assertEqual(composer.detect_layout_state(self.root).state, composer.LEGACY)

    def test_interrupted_commit_marker_never_leaves_an_undecodable_marker(self):
        """Codex lifecycle finding 5: creation, write and flush interruption."""
        from literate_ai.adapters import project_layout_update_envelope as envelope
        from literate_ai.adapters.project_layout_migration import layout_coordination

        class Crash(BaseException):
            pass

        real_write = envelope.write_migration_file
        real_flush = envelope.flush_migration_directory

        def partial_write(path, content, mode=0o600):
            if Path(path).parent.name == "staging":
                with Path(path).open("xb") as stream:
                    stream.write(content[:5])  # torn write, then crash
                raise Crash
            return real_write(path, content, mode)

        def failing_flush(directory):
            if Path(directory).name == "staging" and os.listdir(directory):
                raise Crash  # after the marker leaf was written
            return real_flush(directory)

        from literate_ai.adapters import exclusive_directory

        real_mover = exclusive_directory.move_file_between_owned_parents_exclusive

        def failing_move(source, destination, **options):
            if Path(source).parent.name == "staging":
                raise Crash
            return real_mover(source, destination, **options)

        cases = (
            ("write_migration_file", partial_write, envelope),
            ("flush_migration_directory", failing_flush, envelope),
            (
                "move_file_between_owned_parents_exclusive",
                failing_move,
                exclusive_directory,
            ),
        )
        for name, replacement, module in cases:
            with self.subTest(interrupted=name):
                self.setUp()
                plan = self.plan()
                with patch.object(module, name, side_effect=replacement):
                    with self.assertRaises(Crash):
                        self.apply(plan, audit=passing_audit)
                coordination = layout_coordination(self.root)
                value = envelope.load_envelope(coordination, self.root)
                self.assertEqual(value["state"], "pending")  # decodable
                staging = envelope.envelope_path(coordination) / "staging"
                self.assertEqual(len(os.listdir(staging)), 1)  # retained leaf
                state = composer.detect_layout_state(self.root)
                self.assertEqual(state.state, composer.RECOVERY_REQUIRED)
                # Pre-commit: recovery compensates and never sees a marker.
                result = composer.recover_update_layout(
                    self.root, plan["update_plan_identity"], steps=self.steps
                )
                self.assertEqual(result["status"], "compensated")
                self.assert_restored()


_PENDING = {
    "path": "litai/literate.project.json",
    "owner": "source intelligence",
    "reason": "not invoked inside the containment update; renewed afterwards",
    "renewal_command": "litai project source-intelligence sync",
}


class PendingStep(InjectedStep):
    """An injected owner whose plan leaves one row pending qualification."""

    def __init__(self, rows=(_PENDING,)):
        super().__init__()
        self.rows = rows

    def plan(self, root, decisions):
        plan = super().plan(root, decisions)
        return composer.StepPlan(
            plan.owner,
            plan.plan_identity,
            plan.effects,
            pending_qualification=self.rows,
        )


@unittest.skipUnless(os.name == "posix", "exclusive migration POSIX writers")
class PendingQualificationChannelTests(unittest.TestCase):
    """The StepPlan pending channel (content-4 spec, BATCH-PLAN core-12):
    a step's rows reach the public plan after the fixed rows, in step order,
    bind ``update_plan_identity`` and reach the public apply result."""

    setUpClass = ComposerTests.__dict__["setUpClass"]
    setUp = ComposerTests.setUp
    plan = ComposerTests.plan
    apply = ComposerTests.apply

    def _with(self, rows):
        self.injected = PendingStep(rows)
        self.steps = (composer.MetadataStep(), self.injected)
        return self.plan()

    def test_step_rows_follow_the_fixed_rows_and_reach_the_public_result(self):
        plan = self._with((_PENDING,))
        rows = plan["pending_qualification"]
        self.assertEqual(
            [row["owner"] for row in rows],
            ["test receipt", "documentation authority", "source intelligence"],
        )
        self.assertEqual(rows[-1], _PENDING)
        self.assertEqual(plan["steps"][-1]["pending_qualification"], [_PENDING])
        result = self.apply(plan, audit=passing_audit)
        self.assertEqual(result["status"], "applied")
        self.assertIn(_PENDING, result["pending_qualification"])

    def test_rows_bind_the_update_plan_identity(self):
        with_row = self._with((_PENDING,))
        without = self._with(())
        self.assertNotEqual(
            with_row["update_plan_identity"], without["update_plan_identity"]
        )
        self.assertNotEqual(
            with_row["steps"][-1]["closure"], without["steps"][-1]["closure"]
        )
        # An empty channel leaves the pre-channel closure byte-identical.
        self.assertEqual(
            without["steps"][-1]["closure"],
            composer.canonical_identity(
                {
                    "owner": "injected",
                    "plan_identity": "sha256:" + "1" * 64,
                    "effects": list(self.injected.plan(self.root, {}).effects),
                }
            ).uri,
        )

    def _crash_then_recover(self, stage, *, envelope_view=None):
        plan = self._with((_PENDING,))

        class Crash(BaseException):
            pass

        def crash(owner):
            if owner == stage:
                raise Crash

        with self.assertRaises(Crash):
            self.apply(plan, after_step=crash, audit=passing_audit)
        if envelope_view is None:
            result = composer.recover_update_layout(
                self.root, plan["update_plan_identity"], steps=self.steps
            )
        else:
            from literate_ai.adapters import project_layout_update_envelope as stored

            original = stored.load_envelope

            def load(*arguments):
                value = original(*arguments)
                return None if value is None else envelope_view(value)

            with patch.object(stored, "load_envelope", load):
                result = composer.recover_update_layout(
                    self.root, plan["update_plan_identity"], steps=self.steps
                )
        return plan, result

    def test_committed_crash_recovery_reports_exactly_the_reviewed_pending(self):
        for stage in ("committed", "envelope-archived"):
            with self.subTest(stage=stage):
                self.setUp()
                plan, result = self._crash_then_recover(stage)
                self.assertEqual(result["status"], "applied", result)
                self.assertEqual(
                    result["pending_qualification"], plan["pending_qualification"]
                )
                self.assertIn(_PENDING, result["pending_qualification"])
                self.assertNotIn("pending_qualification_unrecorded", result)

    def test_legacy_envelope_recovery_reports_unrecorded_typed_never_empty(self):
        """BRANCH-MODEL evidence only: a decoded @2 value with the field
        removed stands in for a decoded @1 envelope (no real canonical @1
        envelope is created or decoded here; the strict decoder test covers
        @1 decoding separately). A real @1 fixture remains to be added."""

        def legacy(value):
            value = dict(value)
            value.pop("pending_qualification")
            return value

        _plan, result = self._crash_then_recover("committed", envelope_view=legacy)
        self.assertEqual(result["status"], "applied", result)
        self.assertIsNone(result["pending_qualification"])
        self.assertEqual(
            result["pending_qualification_unrecorded"]["code"],
            "project.layout.pending_qualification_unrecorded",
        )

    def test_real_canonical_v1_envelope_recovers_unrecorded_typed(self):
        """REAL @1 fixture (CURRENT-source, not published 1.3.1): the apply
        publishes a genuine canonical @1 envelope through the actual staged
        exclusive publisher with the @1 schema and the @1 record (no
        ``pending_qualification`` field; the historical @1 publisher at
        5799fba28^ differs from today's only by that field's check and the
        schema constant). The process crashes after commit (live envelope) or
        after the envelope's archival (decoded from history); recovery decodes
        the on-disk @1 record with the real strict decoder (no decoded-value
        substitution) and reports ``pending_qualification: null`` plus the
        typed ``pending_qualification_unrecorded``."""
        import json

        from literate_ai.adapters import project_layout_update_envelope as stored
        from literate_ai.adapters.project_layout_migration import layout_coordination

        original = stored.publish_envelope

        def publish_v1(coordination, record):
            record = {
                key: value
                for key, value in record.items()
                if key != "pending_qualification"
            }
            with (
                patch.object(stored, "SCHEMA", stored.SCHEMA_V1),
                patch.object(stored, "_pending_rows_valid", lambda _rows: True),
            ):
                return original(coordination, record)

        class Crash(BaseException):
            pass

        for stage in ("committed", "envelope-archived"):
            with self.subTest(stage=stage):
                self.setUp()
                plan = self._with((_PENDING,))

                def crash(owner, stage=stage):
                    if owner == stage:
                        raise Crash

                with patch.object(stored, "publish_envelope", publish_v1):
                    with self.assertRaises(Crash):
                        self.apply(plan, after_step=crash, audit=passing_audit)
                if stage == "committed":
                    record = stored.envelope_path(layout_coordination(self.root))
                    raw = json.loads((record / "envelope.json").read_bytes())
                else:
                    (raw,) = stored.find_archived_committed(
                        self.root, update_plan_identity=plan["update_plan_identity"]
                    )
                self.assertEqual(raw["schema"], stored.SCHEMA_V1)
                self.assertNotIn("pending_qualification", raw)
                result = composer.recover_update_layout(
                    self.root, plan["update_plan_identity"], steps=self.steps
                )
                self.assertEqual(result["status"], "applied", result)
                self.assertIsNone(result["pending_qualification"])
                self.assertEqual(
                    result["pending_qualification_unrecorded"]["code"],
                    "project.layout.pending_qualification_unrecorded",
                )

    def test_envelope_decoder_is_strict_about_the_pending_aggregate(self):
        import json

        from literate_ai.adapters import project_layout_update_envelope as envelope
        from literate_ai.contracts import canonical_json_bytes

        base = {
            "project": str(self.root),
            "update_plan_identity": "sha256:" + "2" * 64,
            "declared_application": [],
            "lock_directories": {},
            "steps": [],
            "node": [1, 2, 3],
        }
        cases = {
            "v2-ok": (
                {"schema": envelope.SCHEMA, "pending_qualification": [_PENDING]},
                True,
            ),
            "v1-ok": ({"schema": envelope.SCHEMA_V1}, True),
            "v2-missing": ({"schema": envelope.SCHEMA}, False),
            "v2-malformed": (
                {"schema": envelope.SCHEMA, "pending_qualification": [{"path": "x"}]},
                False,
            ),
            "v1-with-field": (
                {"schema": envelope.SCHEMA_V1, "pending_qualification": []},
                False,
            ),
        }
        for name, (fields, admitted) in cases.items():
            with self.subTest(case=name):
                directory = self.root.parent / f"envelope-{name}"
                directory.mkdir(mode=0o700)
                # §7.3 rev10 §3.3: the decoder compares the recorded
                # publication node with the live directory node, so the
                # hand-written record names THIS directory's node (the subject
                # here is the pending aggregate, not the node).
                from literate_ai.adapters.exclusive_directory import directory_node

                value = {**base, **fields, "node": list(directory_node(directory))}
                value["identity"] = composer.canonical_identity(value).uri
                (directory / "envelope.json").write_bytes(
                    canonical_json_bytes(value) + b"\n"
                )
                os.chmod(directory / "envelope.json", 0o600)
                if admitted:
                    decoded = envelope._validated(directory, self.root)
                    self.assertEqual(
                        decoded.get("pending_qualification"),
                        fields.get("pending_qualification"),
                    )
                    self.assertEqual(
                        "pending_qualification" in decoded,
                        fields["schema"] == envelope.SCHEMA,
                    )
                else:
                    with self.assertRaises(ProjectLayoutPlanError):
                        envelope._validated(directory, self.root)
                json.loads((directory / "envelope.json").read_text())

    def test_malformed_rows_refuse_typed_never_dropped(self):
        for rows in (
            [_PENDING],
            ({**_PENDING, "extra": "x"},),
            ({key: value for key, value in _PENDING.items() if key != "reason"},),
            ({**_PENDING, "path": ""},),
            ({**_PENDING, "owner": 1},),
        ):
            with self.subTest(rows=rows):
                with self.assertRaises(ProjectLayoutPlanError) as raised:
                    self._with(rows)
                self.assertEqual(
                    raised.exception.code,
                    "project.layout.pending_qualification_invalid",
                )


class SelfAuthoringExclusionTests(unittest.TestCase):
    def test_framework_checkout_is_not_derived_and_untouched(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = framework_self_authoring_checkout(Path(temporary.name).resolve())
        before = census(root)
        state = composer.detect_layout_state(root)
        self.assertEqual(state.state, composer.NOT_DERIVED)
        plan = composer.plan_update_layout(root)
        self.assertEqual(plan["steps"], [])
        self.assertFalse(plan["applicable"])
        self.assertEqual(census(root), before)


if __name__ == "__main__":
    unittest.main()

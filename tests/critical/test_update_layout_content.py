"""Content owner step in predecessor mode and its durable journal (PROJECT-LAYOUT-001).

Evidence: CURRENT-source ``LEGACY_ROOT_FIXTURE`` projects driven through the
REAL metadata (and framework) owners. NOT published 1.3.1, NOT native-platform.

- The prospective content plan (``PredecessorUpdateObservation`` over an issued
  predecessor chain) equals the content owner's fresh native plan after those
  owners actually apply.
- Reads are bounded by ONE shared live-node budget charged before the I/O.
- The content choices join the real owner before any write; a prospective
  selection never applies.
- G7: crash at every journal phase, foreign change, same-bytes substitution
  and permission change.
"""

from __future__ import annotations

import os
import shutil
import stat
import tempfile
import unittest
from contextlib import ExitStack
from pathlib import Path
from types import SimpleNamespace

from literate_ai.adapters import project_layout_predecessor as predecessor
from literate_ai.adapters.project_layout_content_observation import (
    _MAX_LIVE_NODES,
    PredecessorUpdateObservation,
)
from literate_ai.adapters.project_layout_content_step import (
    content_inputs,
    content_step,
)
from literate_ai.adapters.project_layout_planning import ProjectLayoutPlanError
from literate_ai.adapters.project_layout_update import content_decisions
from literate_ai.adapters.project_update_apply import apply_project_update
from literate_ai.adapters.project_update_journal import (
    ContentJournal,
    journal_path,
    recover_content_update,
)
from literate_ai.adapters.project_updates import (
    FilesystemProjectUpdateAdapter,
    ProjectUpdateError,
    _read_contract,
)
from literate_ai.contracts import ProjectInitializationOrigin
from literate_ai.projects import ProjectConfigurationStore
from tests.critical.test_update_layout_composer import census
from tests.critical.test_update_layout_framework_predecessor import (
    _REFERENCE,
    LegacyFixture,
    modeled_origin,
)

_ORIGIN = ".literate/initialization-origin.json"


class _Crash(BaseException):
    """A killed process: no in-process recovery may run."""


def _origin(root):
    return _read_contract(root, _ORIGIN, ProjectInitializationOrigin)


class _Content(LegacyFixture):
    def setUp(self):
        super().setUp()
        self.origin = _origin(self.root)

    def adapter(self, observation=None):
        options = {"origin_provider": lambda: self.origin}
        if observation is not None:
            options["_observation"] = observation
        return FilesystemProjectUpdateAdapter(**options)

    def issue(self):
        return predecessor.metadata_predecessor(self.root, (_REFERENCE,))

    def held(self):
        """The composer's custody: L1 layout lease and contained L2."""
        from literate_ai.adapters.lifecycle_lock import (
            hold_lifecycle_lock_coordinate,
        )
        from literate_ai.adapters.project_layout_update import _lifecycle_coordinate

        stack = ExitStack()
        stack.enter_context(ProjectConfigurationStore.layout_lock(self.root))
        stack.enter_context(
            hold_lifecycle_lock_coordinate(
                _lifecycle_coordinate(self.root, self.root / "litai"),
                operation="update.layout",
            )
        )
        return stack


@unittest.skipUnless(os.name == "posix", "metadata owner fixture")
class PredecessorObservationTests(_Content):
    def test_prospective_plan_equals_native_after_metadata(self):
        value, _plan = self.issue()
        before = census(self.root)
        observation = PredecessorUpdateObservation(value)
        # The initialization pair is read THROUGH the planned namespace: the
        # planned framework root does not exist live (no live is_file probe).
        self.assertFalse(os.path.lexists(self.root / "litai"))
        self.assertEqual(
            _read_contract(
                self.root, _ORIGIN, ProjectInitializationOrigin, observation
            ),
            self.origin,
        )
        prospective = self.adapter(observation).plan(self.root)
        observation.close()
        self.assertEqual(census(self.root), before)  # planning wrote nothing
        self.apply_metadata()
        native = self.adapter().plan(self.root)
        self.assertEqual(prospective.to_dict(), native.to_dict())

    def test_shared_live_read_bound_is_charged_before_io(self):
        # Codex counter: 200 directories x 25 files outside the framework.
        assets = self.root / "application-assets"
        for index in range(200):
            directory = assets / f"d{index:03}"
            directory.mkdir(parents=True)
            for leaf in range(25):
                (directory / f"f{leaf:02}").write_bytes(b"")
        value, _plan = self.issue()
        observation = PredecessorUpdateObservation(value)
        with self.assertRaises(ProjectUpdateError) as raised:
            observation.paths_beneath(assets)
        self.assertEqual(
            raised.exception.code, "project.update_predecessor_unsupported"
        )
        self.assertEqual(len(observation._charged), _MAX_LIVE_NODES)

    def test_predecessor_source_change_refuses_at_close(self):
        value, _plan = self.issue()
        observation = PredecessorUpdateObservation(value)
        self.adapter(observation).plan(self.root)
        path = self.root / _ORIGIN
        path.write_bytes(path.read_bytes() + b" ")
        with self.assertRaises(ProjectLayoutPlanError) as raised:
            observation.close()
        self.assertEqual(raised.exception.code, "project.layout.plan_stale")

    def test_untouched_live_input_change_refuses_at_close(self):
        (self.root / "app.txt").write_text("application\n")
        value, _plan = self.issue()
        observation = PredecessorUpdateObservation(value)
        self.assertEqual(observation.read("app.txt"), b"application\n")
        (self.root / "app.txt").write_text("changed\n")
        with self.assertRaises(ProjectUpdateError) as raised:
            observation.close()
        self.assertEqual(raised.exception.code, "project.update_local_changed")


@unittest.skipUnless(os.name == "posix", "metadata owner fixture")
class ObservationFactTests(_Content):
    """Every live existence, alias and absence answer is bound and re-proved
    at the reader's closing boundary (Codex bounded review). The probes sit in
    an application directory outside the metadata owner's own inputs, so the
    refusal is this reader's, not the predecessor's currentness."""

    def setUp(self):
        super().setUp()
        (self.root / "app").mkdir()

    def reader(self):
        value, _plan = self.issue()
        return PredecessorUpdateObservation(value)

    def refuses_at_close(self, observation):
        with self.assertRaises(ProjectUpdateError) as raised:
            observation.close()
        self.assertEqual(raised.exception.code, "project.update_local_changed")

    def test_unchanged_facts_close(self):
        observation = self.reader()
        self.assertFalse(observation._exists("app/appears.txt"))
        observation.close()

    def test_path_appearing_after_the_answer_refuses(self):
        observation = self.reader()
        self.assertFalse(observation._exists("app/appears.txt"))
        (self.root / "app" / "appears.txt").write_text("late\n")
        self.refuses_at_close(observation)

    def test_path_vanishing_after_the_answer_refuses(self):
        (self.root / "app" / "vanishes.txt").write_text("here\n")
        observation = self.reader()
        self.assertTrue(observation._exists("app/vanishes.txt"))
        (self.root / "app" / "vanishes.txt").unlink()
        self.refuses_at_close(observation)

    def test_absent_catalog_directory_appearing_refuses(self):
        observation = self.reader()
        self.assertEqual(observation.paths_beneath(self.root / "app" / "absent"), ())
        (self.root / "app" / "absent").mkdir()
        self.refuses_at_close(observation)

    def test_alias_collision_change_refuses(self):
        observation = self.reader()
        self.assertFalse(observation._occupied("app/probe/alias.json"))
        (self.root / "app" / "PROBE").mkdir()
        self.refuses_at_close(observation)


@unittest.skipUnless(os.name == "posix", "metadata owner fixture")
class ContentStepTests(_Content):
    def step(self, **options):
        return content_step(origin_provider=lambda: self.origin, **options)

    def planned(self, step, choices=None, raw=None):
        value, plan = self.issue()
        chain = (SimpleNamespace(owner="metadata", predecessor=value),)
        with content_inputs(choices or content_decisions(), raw):
            return step.plan_after(self.root, {}, chain), plan

    def test_parent_choices_are_refused_by_the_owner_contract(self):
        for choices in (
            content_decisions(take_upstream=("docs/x.md",)),
            content_decisions(unpin=True),
            content_decisions(record_work_items=True, queue="q.md"),
        ):
            with self.subTest(choices=choices):
                planned, _ = self.planned(self.step(), choices)
                self.assertFalse(planned.applicable)
                self.assertEqual(
                    planned.blockers[0]["code"], "project.native_update_options"
                )

    def test_resolution_bytes_must_equal_the_bound_choice(self):
        path = self.root.parent / "reviews.json"
        path.write_bytes(b'{"conflict_reviews": []}')
        choices = content_decisions(resolutions=path)
        with self.assertRaises(ProjectLayoutPlanError) as raised:
            self.planned(self.step(), choices, b'{"conflict_reviews": [ ]}')
        self.assertEqual(raised.exception.code, "project.layout.plan_stale")

    def test_prospective_selection_never_applies(self):
        planned, _ = self.planned(self.step())
        self.assertTrue(planned.applicable, planned.blockers)
        with self.assertRaises(ProjectLayoutPlanError) as raised:
            apply_project_update(planned.private, self.root)
        self.assertEqual(raised.exception.code, "project.layout.prospective_apply")

    def test_bound_plan_applies_natively_through_the_journal(self):
        step = self.step(validator=lambda root: None)
        planned, _ = self.planned(step)
        self.assertTrue(planned.effects)
        self.apply_metadata()
        bound = planned.to_dict()
        with self.held():
            result = step.apply_bound(
                self.root, bound, {}, {"content_decisions": content_decisions()}
            )
            self.assertTrue(result["applied"] or result["adopted"])
            self.assertTrue(step.applied(self.root, planned.plan_identity))
            self.assertTrue(step.archive(self.root, planned.plan_identity)["retained"])

    def test_changed_live_input_refuses_before_any_write(self):
        step = self.step(validator=lambda root: None)
        planned, _ = self.planned(step)
        self.apply_metadata()
        target = self.root / planned.effects[0]["path"]
        if target.exists():
            target.write_bytes(target.read_bytes() + b"\nlocal\n")
        else:
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text("appeared\n")
        before = census(self.root)
        with self.held():
            with self.assertRaises(ProjectLayoutPlanError) as raised:
                step.apply_bound(
                    self.root,
                    planned.to_dict(),
                    {},
                    {"content_decisions": content_decisions()},
                )
        self.assertEqual(raised.exception.code, "project.layout.closure_changed")
        self.assertFalse(os.path.lexists(journal_path(self.root, planned.plan_identity)))
        self.assertEqual(census(self.root), before)

    def test_validator_failure_restores_exact_pre_images(self):
        def fail(root):
            raise ProjectUpdateError("project.validation_failed", "injected")

        step = self.step(validator=fail)
        planned, _ = self.planned(step)
        self.apply_metadata()
        before = census(self.root)
        with self.held():
            with self.assertRaises(ProjectLayoutPlanError):
                step.apply_bound(
                    self.root,
                    planned.to_dict(),
                    {},
                    {"content_decisions": content_decisions()},
                )
            # Idempotent compensation after the in-process recovery.
            self.assertTrue(step.compensate(self.root, planned.plan_identity)["complete"])
        journal = journal_path(self.root, planned.plan_identity)
        self.assertTrue((journal / "rolled-back").exists())
        after = {
            key: value
            for key, value in census(self.root).items()
            if not key.startswith(journal.relative_to(self.root).as_posix())
        }
        self.assertEqual(after, before)


@unittest.skipUnless(os.name == "posix", "metadata owner fixture")
class ContentJournalTests(_Content):
    """G7 on a contained project after the REAL metadata owner applied."""

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        temporary = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temporary.cleanup)
        contained = Path(temporary.name).resolve() / "contained"
        shutil.copytree(cls.template, contained)
        from literate_ai.adapters.project_layout_migration import (
            apply_legacy_layout_migration,
        )

        _value, plan = predecessor.metadata_predecessor(contained, (_REFERENCE,))
        apply_legacy_layout_migration(
            contained,
            plan["plan_identity"],
            acknowledge=True,
            references=(_REFERENCE,),
            place_forward_skills=False,
        )
        sub = contained / "litai" / "sub"
        sub.mkdir()
        (sub / "x.md").write_text("x\n")
        (sub / "y.md").write_text("y\n")
        (sub / "a.md").write_text("a\n")
        cls.template = contained

    def setUp(self):
        super().setUp()
        with self.held():  # the composer's lock files exist before any census
            pass

    # entry 0 replaces, entry 1 creates (two new directories), entry 2 removes
    PHASES = (
        "intent",
        "before:0",
        "staged:0",
        "placed:0",
        "directory:0",
        "directory:1",
        "staged:1",
        "placed:1",
        "before:2",
        "validated",
        "completed",
    )

    def writes(self, replaced="litai/sub/a.md", created=None):
        target = self.root / replaced
        removed = self.root / "litai" / "sub" / "y.md"
        return [
            {
                "path": replaced,
                "before": target.read_bytes(),
                "after": target.read_bytes() + b"\n",
            },
            {
                "path": created or "litai/new/deeper/added.md",
                "before": None,
                "after": b"new\n",
            },
            {"path": "litai/sub/y.md", "before": removed.read_bytes(), "after": None},
        ]

    def journal(self, identity="sha256:test", hook=None, expected=None):
        return ContentJournal(
            self.root, identity, expected=expected, after_phase=hook
        )

    def crash(self, phase, writes=None, identity="sha256:test"):
        def hook(name):
            if name == phase:
                raise _Crash(name)

        with self.held():
            with self.assertRaises(_Crash):
                self.journal(identity, hook).apply(writes or self.writes())

    def recover(self, identity="sha256:test"):
        with self.held():
            return recover_content_update(self.root, identity)

    def outside_journal(self):
        prefix = journal_path(self.root, "sha256:test").relative_to(self.root).as_posix()
        return {k: v for k, v in census(self.root).items() if not k.startswith(prefix)}

    def test_crash_at_every_phase_recovers_exact_pre_images(self):
        for phase in self.PHASES:
            with self.subTest(phase=phase):
                self.setUp()
                before = census(self.root)
                nodes = {
                    row["path"]: (self.root / row["path"]).stat().st_ino
                    for row in self.writes()
                    if row["before"] is not None
                }
                self.crash(phase)
                report = self.recover()
                self.assertTrue(report["complete"], report)
                self.assertEqual(self.outside_journal(), before)
                for path, inode in nodes.items():
                    # The pre-image is the ORIGINAL node, not a copy.
                    self.assertEqual((self.root / path).stat().st_ino, inode)
                self.assertEqual(self.recover()["status"], "rolled-back")

    def test_modified_journaled_pre_image_is_foreign_and_kept(self):
        # Codex counter: after a successful replace, before/0 is modified IN
        # PLACE (node, mode and security kept). It must never be restored.
        with self.held():
            self.journal().apply(self.writes())
        held = journal_path(self.root, "sha256:test") / "before" / "0"
        mode = held.stat().st_mode
        with open(held, "r+b") as stream:
            stream.write(b"X")
        os.chmod(held, stat.S_IMODE(mode))
        report = self.recover()
        self.assertFalse(report["complete"])
        self.assertIn("litai/sub/a.md", [r["path"] for r in report["foreign"]])
        self.assertTrue(held.exists())  # preserved in place
        self.assertFalse((self.root / "litai/sub/a.md").exists())
        self.assertFalse(
            (journal_path(self.root, "sha256:test") / "rolled-back").exists()
        )

    def test_foreign_marker_from_another_journal_refuses(self):
        # Codex counter: B's genuine rolled-back marker renamed into A.
        other = self.writes(
            replaced="litai/sub/x.md", created="litai/other/added.md"
        )[:2]
        with self.held():
            self.journal("sha256:A").apply(self.writes())
        with self.held():
            self.journal("sha256:B").apply(other)
        self.assertTrue(self.recover("sha256:B")["complete"])
        a, b = (journal_path(self.root, i) for i in ("sha256:A", "sha256:B"))
        os.rename(b / "rolled-back", a / "rolled-back")
        with self.held():
            with self.assertRaises(ProjectUpdateError) as raised:
                recover_content_update(self.root, "sha256:A")
        self.assertEqual(raised.exception.code, "project.update_journal_foreign")
        self.assertTrue((a / "before" / "0").exists())

    def test_same_bytes_substitution_is_foreign_and_preserved(self):
        target = self.root / "litai" / "sub" / "a.md"
        original = target.stat().st_ino
        self.crash("placed:1")
        content = target.read_bytes()
        os.rename(target, target.with_name("kept-aside"))  # no inode reuse
        target.write_bytes(content)
        report = self.recover()
        self.assertFalse(report["complete"])
        self.assertEqual(
            [r["path"] for r in report["foreign"]], ["litai/sub/a.md"]
        )
        self.assertFalse((self.root / "litai/new/deeper/added.md").exists())
        self.assertNotEqual(target.stat().st_ino, original)

    def test_permission_change_is_foreign(self):
        target = self.root / "litai" / "new" / "deeper" / "added.md"
        self.crash("placed:1")
        os.chmod(target, 0o644)
        report = self.recover()
        self.assertFalse(report["complete"])
        self.assertIn("litai/new/deeper/added.md", [r["path"] for r in report["foreign"]])
        self.assertTrue(target.exists())  # preserved, not removed

    def test_foreign_directory_is_never_claimed(self):
        # (a): a directory replaced after publication is not this journal's.
        self.crash("directory:1")
        created = self.root / "litai" / "new" / "deeper"
        os.rename(created, self.root / "litai" / "ours-aside")
        created.mkdir()
        report = self.recover()
        self.assertFalse(report["complete"])
        self.assertTrue(created.is_dir())  # the foreign directory stays

    def test_moves_pin_the_recorded_original_parent(self):
        # (b): the parent is swapped (same file node moved into a new parent)
        # after the intent; a fresh parent capture would accept it.
        sub = self.root / "litai" / "sub"

        def swap(name):
            if name == "intent":
                os.rename(sub, sub.with_name("sub-aside"))
                sub.mkdir()
                os.rename(sub.with_name("sub-aside") / "x.md", sub / "x.md")

        writes = self.writes(replaced="litai/sub/x.md")
        node = (sub / "x.md").stat().st_ino
        with self.held():
            with self.assertRaises(ValueError):
                self.journal(hook=swap).apply(writes)
        self.assertEqual((sub / "x.md").stat().st_ino, node)  # never moved

    def test_unbound_checkpoint_output_refuses_before_the_journal(self):
        # (c): the actual writes must equal the bound effect set exactly.
        from literate_ai.adapters.project_update_journal import effect_rows

        writes = self.writes()
        with self.held():
            with self.assertRaises(ProjectUpdateError) as raised:
                self.journal(expected=effect_rows(writes)[:-1]).apply(writes)
        self.assertEqual(raised.exception.code, "project.update_local_changed")
        self.assertFalse(os.path.lexists(journal_path(self.root, "sha256:test")))

    def test_edited_intent_refuses_recovery(self):
        self.crash("before:0")
        intent = journal_path(self.root, "sha256:test") / "intent.json"
        intent.write_bytes(intent.read_bytes().replace(b"litai/sub/y.md", b"litai/sub/z.md"))
        with self.held():
            with self.assertRaises(ProjectUpdateError) as raised:
                recover_content_update(self.root, "sha256:test")
        self.assertEqual(raised.exception.code, "project.update_journal_foreign")

    def test_writes_require_the_update_custody(self):
        with self.assertRaises(ProjectUpdateError) as raised:
            ContentJournal(self.root, "sha256:test").apply(self.writes())
        self.assertEqual(raised.exception.code, "project.update_journal_custody")
        self.assertFalse(os.path.lexists(journal_path(self.root, "sha256:test")))

    def test_changed_pre_image_refuses_before_the_journal(self):
        writes = self.writes()
        (self.root / "litai" / "sub" / "y.md").write_text("changed\n")
        with self.held():
            with self.assertRaises(ProjectUpdateError) as raised:
                self.journal().apply(writes)
        self.assertEqual(raised.exception.code, "project.update_local_changed")
        self.assertFalse(os.path.lexists(journal_path(self.root, "sha256:test")))

    def test_residue_admission_is_the_canonical_decoder(self):
        from literate_ai.adapters.project_update_journal import (
            admit_content_residue,
        )

        self.crash("placed:1")
        base = self.root / "litai"
        journal = journal_path(self.root, "sha256:test")
        name = journal.relative_to(base).as_posix()
        self.assertNotIn(name, admit_content_residue(self.root, base))  # not rolled back
        self.assertTrue(self.recover()["complete"])
        admitted = admit_content_residue(self.root, base)
        self.assertIn(name, admitted)
        self.assertIn(f"{name}/after/0", admitted)  # post-image back in custody
        (journal / "after" / "planted").write_bytes(b"foreign\n")
        self.assertNotIn(name, admit_content_residue(self.root, base))


@unittest.skipUnless(os.name == "posix", "metadata owner fixture")
class FrameworkChainTests(_Content):
    def test_prospective_plan_against_pfw_equals_native_after_both_owners(self):
        from tests.critical.test_update_layout_framework_pfw import (
            FrameworkPredecessorClosureTests,
        )

        helper = FrameworkPredecessorClosureTests("test_pfw_closure_without_git")
        helper.root = self.root
        helper.addCleanup = self.addCleanup
        helper.assertTrue, helper.assertIs = self.assertTrue, self.assertIs
        meta, plan, value = helper.chain(git=False)
        with modeled_origin():
            observation = PredecessorUpdateObservation(value)
            prospective = self.adapter(observation).plan(self.root)
            observation.close()
        helper.apply_chain(plan, git=False)
        native = self.adapter().plan(self.root)
        self.assertEqual(prospective.to_dict(), native.to_dict())


def _content_registered() -> bool:
    """Core registration (work/project-layout-001-core): the composer must
    plan successors against issued predecessors AND list framework + content."""
    from literate_ai.adapters import project_layout_update as composer

    names = [step.name for step in composer.default_steps()]
    return (
        hasattr(composer, "planned_steps")
        and "framework" in names
        and "content" in names
    )


_PENDING = (
    "PENDING core registration: default_steps() must register the framework and "
    "content successors (StepPlan.predecessor / planned_steps / apply_bound); "
    "this journey is not claimed until then"
)


@unittest.skipUnless(os.name == "posix", "metadata owner fixture")
@unittest.skipUnless(_content_registered(), _PENDING)
class LegacyRootUpdateJourneyTests(LegacyFixture):
    """PUBLIC ``litai update`` on a CURRENT-source legacy root (no parents):
    one envelope binds containment and the three-way content merge; a
    validation failure after the content writes compensates every step."""

    EDITED = "docs/user/getting-started.md"

    def setUp(self):
        super().setUp()
        from unittest.mock import patch

        self.origin = _origin(self.root)
        for target in (
            "literate_ai.adapters.project_initialization."
            "discover_installed_initialization_origin",
        ):
            patcher = patch(target, return_value=self.origin)
            patcher.start()
            self.addCleanup(patcher.stop)
        modeled = modeled_origin()
        modeled.__enter__()
        self.addCleanup(modeled.__exit__, None, None, None)
        # A local edit beside an upstream change: the owner merges it.
        path = self.root / self.EDITED
        path.write_bytes(path.read_bytes() + b"\nLocal operator note.\n")

    def plan(self):
        from tests.critical.test_update_layout_cli import invoke

        code, value = invoke("update", str(self.root))
        self.assertEqual(code, 0, value)
        plan = value["layout"]
        self.assertTrue(plan["applicable"], plan["blockers"])
        owners = [row["owner"] for row in plan["steps"]]
        self.assertEqual(owners[-1], "content")
        return value["update_plan_identity"]

    def test_public_update_contains_and_merges_in_one_envelope(self):
        from tests.critical.test_update_layout_cli import invoke

        identity = self.plan()
        code, value = invoke(
            "update", str(self.root), "--apply", "--acknowledge",
            "--expect-plan", identity,
        )
        self.assertEqual(code, 0, value)
        self.assertEqual(value["status"], "applied")
        merged = (self.root / "litai" / self.EDITED).read_bytes()
        self.assertIn(b"Local operator note.", merged)
        self.assertFalse((self.root / self.EDITED).exists())

    def test_validation_failure_compensates_every_step_exactly(self):
        from unittest.mock import patch

        from tests.critical.test_update_layout_cli import invoke

        identity = self.plan()
        before = census(self.root)

        def fail(root):
            raise ProjectUpdateError("project.validation_failed", "injected")

        with patch(
            "literate_ai.adapters.project_layout_content_step._validator", fail
        ):
            code, value = invoke(
                "update", str(self.root), "--apply", "--acknowledge",
                "--expect-plan", identity,
            )
        self.assertNotEqual(code, 0)
        self.assertEqual(value["status"], "compensated", value)
        retained = tuple(
            os.path.relpath(r, self.root) if os.path.isabs(r) else r
            for r in value.get("retained") or ()
        )
        after = {
            key: row
            for key, row in census(self.root).items()
            if not any(key == r or key.startswith(r.rstrip("/") + "/") for r in retained)
        }
        expected = {
            key: row
            for key, row in before.items()
            if not any(key == r or key.startswith(r.rstrip("/") + "/") for r in retained)
        }
        self.assertEqual(after, expected)


@unittest.skip(
    "PENDING: inherited-catalog (parent) content is not owner-planned against a "
    "layout predecessor (typed project.layout.content_owner_pending); the "
    "legacy-root composite merge + rollback journey is OPEN"
)
class LegacyCompositeUpdateJourneyTests(unittest.TestCase):
    def test_public_update_merges_framework_and_catalog_and_rolls_back(self):
        raise AssertionError("not implemented: composite content predecessor mode")


if __name__ == "__main__":
    unittest.main()

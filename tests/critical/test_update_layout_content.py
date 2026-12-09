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
import subprocess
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
from tests.critical.test_update_layout_compensation_census import secure_census
from tests.critical.test_update_layout_composer import census
from tests.critical.test_update_layout_framework_predecessor import (
    _REFERENCE,
    LegacyFixture,
    modeled_origin,
)

_ORIGIN = ".literate/initialization-origin.json"


class _Crash(BaseException):
    """A killed process: no in-process recovery may run."""


def _bounded(value) -> dict:
    """Diagnostic only (a failure message): a public CLI value reduced to its
    error and a bounded blocker summary (count per code, the first rows'
    code/owner/path), never the whole plan."""
    from collections import Counter

    if not isinstance(value, dict):
        return {"value": repr(value)[:2000]}
    result = value.get("result") if isinstance(value.get("result"), dict) else {}
    layout = result.get("layout") if isinstance(result.get("layout"), dict) else {}
    blockers = [row for row in layout.get("blockers", []) if isinstance(row, dict)]
    return {
        "ok": value.get("ok"),
        "error": value.get("error"),
        "status": result.get("status"),
        "applicable": layout.get("applicable"),
        "blocker_count": len(blockers),
        "blockers_by_code": dict(Counter(str(row.get("code")) for row in blockers)),
        "first_blockers": [
            {key: row.get(key) for key in ("code", "owner", "path")}
            for row in blockers[:12]
        ],
    }


def _origin(root):
    return _read_contract(root, _ORIGIN, ProjectInitializationOrigin)


def assert_check_only(case, validator):
    """Census bracket of ONE validator call on each side of containment: the
    legacy tree first, then (after the REAL metadata apply) the contained
    tree. The outcome is not the subject; the census is."""
    for phase in ("legacy", "contained"):
        if phase == "contained":
            case.apply_metadata()
            case.assertTrue((case.root / "litai").is_dir())
        else:
            case.assertFalse(os.path.lexists(case.root / "litai"))
        before = census(case.root)
        try:
            report = validator(case.root)
        except Exception as error:  # noqa: BLE001 - outcome is not the subject
            report = error
        case.assertEqual(census(case.root), before, (phase, report))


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

    def test_prospective_lineage_selection_never_applies(self):
        """MODEL-GUARD unit test only (a manually marked value, NOT a planner
        selection): the NATIVE adapter's FIRST write entry refuses a marked
        repository-lineage selection after the predecessor published, before
        any read or write. The real-planner acceptance is
        ``ParentContentStepTests.test_real_parent_plan_is_prospective_and_refused``
        (planner-produced selections on a real legacy-root parent fixture)."""
        from literate_ai.adapters.repository_updates import (
            FilesystemRepositoryUpdateAdapter,
            PlannedRepositoryLineageUpdate,
        )

        value, _plan = self.issue()
        planned = PlannedRepositoryLineageUpdate(None, None)
        predecessor.mark_prospective(planned, value)
        self.apply_metadata()
        before = census(self.root)

        def forbidden(*_args, **_kwargs):
            raise AssertionError("a prospective selection reached planning")

        adapter = FilesystemRepositoryUpdateAdapter(
            lineage_resolver=forbidden, catalog_planner=forbidden
        )
        with self.assertRaises(ProjectLayoutPlanError) as raised:
            adapter.apply(self.root, planned)
        self.assertEqual(raised.exception.code, "project.layout.prospective_apply")
        self.assertEqual(census(self.root), before)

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

    def test_content_validator_is_check_only_on_this_fixture(self):
        """PROVED on the legacy-root fixture: the content step's validator
        writes nothing on the legacy tree (before containment) and on the
        contained tree (after the real metadata apply). Provider "none"."""
        from literate_ai.adapters.project_layout_content_step import _validator

        assert_check_only(self, _validator)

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
        self.assertFalse(
            os.path.lexists(journal_path(self.root, planned.plan_identity))
        )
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
            self.assertTrue(
                step.compensate(self.root, planned.plan_identity)["complete"]
            )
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
        return ContentJournal(self.root, identity, expected=expected, after_phase=hook)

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
        prefix = (
            journal_path(self.root, "sha256:test").relative_to(self.root).as_posix()
        )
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
        other = self.writes(replaced="litai/sub/x.md", created="litai/other/added.md")[
            :2
        ]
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
        self.assertEqual([r["path"] for r in report["foreign"]], ["litai/sub/a.md"])
        self.assertFalse((self.root / "litai/new/deeper/added.md").exists())
        self.assertNotEqual(target.stat().st_ino, original)

    def test_permission_change_is_foreign(self):
        target = self.root / "litai" / "new" / "deeper" / "added.md"
        self.crash("placed:1")
        os.chmod(target, 0o644)
        report = self.recover()
        self.assertFalse(report["complete"])
        self.assertIn(
            "litai/new/deeper/added.md", [r["path"] for r in report["foreign"]]
        )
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
        intent.write_bytes(
            intent.read_bytes().replace(b"litai/sub/y.md", b"litai/sub/z.md")
        )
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
        self.assertNotIn(
            name, admit_content_residue(self.root, base)
        )  # not rolled back
        self.assertTrue(self.recover()["complete"])
        admitted = admit_content_residue(self.root, base)
        self.assertIn(name, admitted)
        self.assertIn(f"{name}/after/0", admitted)  # post-image back in custody
        (journal / "after" / "planted").write_bytes(b"foreign\n")
        self.assertNotIn(name, admit_content_residue(self.root, base))

    def test_step_residue_admits_only_the_expected_identity(self):
        """CONTENT->CORE RESIDUE: the metadata rollback's CLOSED successor
        dispatch carries the content owner's identity-bound adapter. It admits
        exactly the expected step's rolled-back journal (canonical decoder,
        exact membership); an UNRELATED journal, a FORGED copy at another
        identity's coordinate and a FOREIGN member are not admitted (the
        metadata ``_inspect`` then refuses ``recovery_conflict`` with them in
        place); every journal is preserved. ADAPTER-ONLY evidence: the
        integrated metadata refusal of these three cases is OPEN (d5-local
        predates this adapter and does not prove it)."""
        import shutil

        from literate_ai.adapters import project_layout_migration as migration
        from literate_ai.adapters.project_update_journal import (
            admit_content_step_residue,
        )

        self.assertIn("content", migration._SUCCESSOR_OWNERS)
        self.assertIs(
            migration._residue_delegates()["content"], admit_content_step_residue
        )
        self.crash("placed:1")
        base = self.root / "litai"
        journal = journal_path(self.root, "sha256:test")
        name = journal.relative_to(base).as_posix()
        self.assertTrue(self.recover()["complete"])
        admitted = admit_content_step_residue(self.root, base, "sha256:test")
        self.assertIn(name, admitted)
        self.assertIn(f"{name}/after/0", admitted)
        self.assertTrue(all(row.startswith(name) for row in admitted))
        # Unrelated: another identity admits nothing of this journal.
        self.assertEqual(
            admit_content_step_residue(self.root, base, "sha256:other"), set()
        )
        # Forged: this journal copied to the OTHER identity's coordinate.
        forged = journal_path(self.root, "sha256:other")
        shutil.copytree(journal, forged, symlinks=True)
        self.assertEqual(
            admit_content_step_residue(self.root, base, "sha256:other"), set()
        )
        self.assertNotIn(
            forged.relative_to(base).as_posix(),
            admit_content_step_residue(self.root, base, "sha256:test"),
        )
        # Foreign member in the expected journal.
        (journal / "after" / "planted").write_bytes(b"foreign\n")
        self.assertNotIn(
            name, admit_content_step_residue(self.root, base, "sha256:test")
        )
        self.assertEqual((journal / "after" / "planted").read_bytes(), b"foreign\n")
        self.assertTrue(forged.is_dir())
        self.assertTrue((journal / "intent.json").is_file())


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


@unittest.skipUnless(os.name == "posix", "converted owner fixture")
class ConvertedPredecessorTests(unittest.TestCase):
    """Retained conversion shim in predecessor mode (CURRENT-source converted
    e2e fixture with Component endpoints in P_fw, Git; NOT published 1.3.1,
    NOT native-platform): the prospective content plan and the retained shim
    authority over P_fw equal the owner's native answers after the REAL
    metadata + framework owners apply."""

    @classmethod
    def setUpClass(cls):
        from tests.critical.test_update_layout_framework_pfw import (
            FrameworkComponentCoordinationClosureTests as Converted,
        )

        Converted.setUpClass()
        cls.addClassCleanup(Converted.doClassCleanups)

    def setUp(self):
        from tests.critical.test_update_layout_framework_pfw import (
            FrameworkComponentCoordinationClosureTests as Converted,
        )

        helper = Converted("test_component_coordination_is_predicted_and_closes")
        helper.setUp()
        self.addCleanup(helper.doCleanups)
        self.helper, self.root = helper, helper.root
        self.origin = _origin(self.root)

    def adapter(self, observation=None):
        options = {"origin_provider": lambda: self.origin}
        if observation is not None:
            options["_observation"] = observation
        return FilesystemProjectUpdateAdapter(**options)

    def shim(self, observation=None):
        from literate_ai.adapters.project_updates import (
            _retained_legacy_shim_authority_paths,
        )

        return {
            flag: _retained_legacy_shim_authority_paths(
                self.root, observation, preserve_evidence=flag
            )
            for flag in (False, True)
        }

    def test_converted_prospective_plan_equals_native_after_both_owners(self):
        helper = self.helper
        meta, plan, value = helper.chain(git=True)
        self.assertTrue((self.root / ".literate/harness-inventory.json").is_file())
        with helper.origin():
            observation = PredecessorUpdateObservation(value)
            prospective = self.adapter(observation).plan(self.root)
            shim = self.shim(observation)
            observation.close()
        self.assertTrue(shim[False], "converted fixture retains shim authority")
        helper.apply_chain(plan, git=True)
        native = self.adapter().plan(self.root)
        self.assertEqual(prospective.to_dict(), native.to_dict())
        self.assertEqual(shim, self.shim())

    def test_redirected_planned_implementation_refuses_typed(self):
        helper = self.helper
        meta, plan, value = helper.chain(git=True)
        implementation = self.root / "components/legacy-project-wrapper/implementation"
        if not implementation.is_dir():
            self.skipTest("fixture implementation coordinate is declared elsewhere")
        with helper.origin():
            observation = PredecessorUpdateObservation(value)
            # Redirect AFTER the predecessor capture: the content reader's own
            # planned-directory fact must refuse it (typed), and close fails.
            moved = implementation.with_name("moved-away")
            implementation.rename(moved)
            implementation.symlink_to(moved, target_is_directory=True)
            with self.assertRaises(ProjectUpdateError) as raised:
                self.shim(observation)
            self.assertEqual(
                raised.exception.code, "project.update_retained_layout_invalid"
            )
            with self.assertRaises((ProjectUpdateError, ProjectLayoutPlanError)):
                observation.close()


def _public_pending() -> str | None:
    """Why the PUBLIC default composition cannot apply yet, or None.

    Content is registered in ``default_steps()`` (asserted below). The public
    journey is still PENDING while the composer itself lists owners that are
    not registered (core: renewal/finalization), because their unplanned
    members are typed ``owner_planning_pending`` blockers of every legacy
    plan. This is a static composer fact, never a runtime outcome."""
    from literate_ai.adapters import project_layout_update as composer

    names = [step.name for step in composer.default_steps()]
    if "content" not in names or not hasattr(composer, "planned_steps"):
        return "PENDING: content successor is not registered in default_steps()"
    if composer.PENDING_OWNERS:
        return (
            "PENDING core registration of "
            + ", ".join(composer.PENDING_OWNERS)
            + ": the default public composition blocks every legacy plan with "
            "owner_planning_pending until those owners are registered"
        )
    return None


_DECISIONS = {"rewrite_reference": (_REFERENCE,)}


def _content_row(plan):
    """The content owner's row (the source-intelligence owner follows it)."""
    (row,) = [row for row in plan["steps"] if row["owner"] == "content"]
    return row


def assert_effects_published(case, root, effects):
    """Every bound content effect's post-image is the live file's bytes."""
    import hashlib

    case.assertTrue(effects)
    for row in effects:
        path = Path(root) / row["path"]
        if row["after"] is None:
            case.assertFalse(os.path.lexists(path), row["path"])
            continue
        case.assertEqual(
            "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest(),
            row["after"],
            row["path"],
        )


def _no_findings(*_args, **_kwargs):
    return ()


class _Journey(LegacyFixture):
    """A CURRENT-source legacy root with a local edit beside an upstream change."""

    EDITED = "docs/user/getting-started.md"

    def setUp(self):
        super().setUp()
        # The framework owner pins the initializer's callbacks (patching
        # ``discover_installed_initialization_origin`` is refused as a changed
        # resource owner), so the origin is modelled only through the
        # resources reader, as in the core framework-step tests.
        self.origin = _origin(self.root)
        modeled = modeled_origin()
        modeled.__enter__()
        self.addCleanup(modeled.__exit__, None, None, None)
        # A LOCAL EDIT beside the upstream change: the three-way owner must
        # preserve it at the contained coordinate.
        path = self.root / self.EDITED
        path.write_bytes(path.read_bytes() + b"\nLocal operator note.\n")

    def assert_merged_and_moved(self):
        merged = (self.root / "litai" / self.EDITED).read_bytes()
        self.assertIn(b"Local operator note.", merged)
        self.assertFalse((self.root / self.EDITED).exists())

    def assert_compensated_exactly(self, before, value):
        """Core-16's canonical exact census (BATCH-PLAN "CORE->CONTENT
        EXACT-CENSUS HELPER SPEC"): ``before`` is ``secure_census`` (mode,
        inode, bytes, uid/gid/ACL); only the EXACT non-recursive
        ``retained_coordination`` rows and the retained journals created
        inside the coordination container are exempt. No prefix waiver."""
        from tests.critical.test_update_layout_compensation_census import (
            census_delta,
        )

        self.assertEqual(
            census_delta(self, self.root, before, value),
            [],
            "census differences outside the reported retained set",
        )


@unittest.skipUnless(os.name == "posix", "metadata owner fixture")
class LegacyRootComposerJourneyTests(_Journey):
    """The composer's envelope with the REGISTERED real owners (metadata,
    catalog, framework, content) through its ``steps``/``audit`` seams: one
    bound plan contains the project and merges content; a validation failure
    after the content writes compensates content, framework and metadata.
    Composer seam, not the public front door."""

    def steps(self, **content):
        from literate_ai.adapters import project_layout_update as composer
        from literate_ai.adapters.project_layout_catalog_step import catalog_step
        from literate_ai.adapters.project_layout_framework_step import (
            framework_step,
        )

        return (
            composer.MetadataStep(),
            catalog_step(),
            framework_step(),
            content_step(origin_provider=lambda: self.origin, **content),
        )

    def plan(self, steps):
        from literate_ai.adapters import project_layout_update as composer

        with content_inputs(content_decisions()):
            plan = composer.plan_update_layout(
                self.root, _DECISIONS, steps=steps, content=content_decisions()
            )
        self.assertTrue(plan["applicable"], plan["blockers"])
        self.assertEqual(_content_row(plan)["owner"], "content")
        self.assertTrue(_content_row(plan)["effects"])
        return plan

    def apply(self, plan, steps):
        from literate_ai.adapters import project_layout_update as composer

        with content_inputs(content_decisions()):
            return composer.apply_update_layout(
                self.root,
                plan["update_plan_identity"],
                _DECISIONS,
                steps=steps,
                audit=_no_findings,
                content=content_decisions(),
            )

    def test_default_steps_register_content_last(self):
        from literate_ai.adapters import project_layout_update as composer

        names = [step.name for step in composer.default_steps()]
        # C2: the source-intelligence owner follows content (it indexes the
        # final tree); content is the last TREE-writing step.
        self.assertEqual(names[-2:], ["content", "source intelligence"])
        self.assertTrue(composer.default_steps()[-2].successor)

    def test_one_envelope_contains_and_merges(self):
        steps = self.steps(validator=lambda root: None)
        plan = self.plan(steps)
        result = self.apply(plan, steps)
        self.assertEqual(result["status"], "applied", result)
        self.assertIn("content", result["archived"])
        assert_effects_published(self, self.root, _content_row(plan)["effects"])
        self.assert_merged_and_moved()

    def test_validation_failure_compensates_every_step_exactly(self):
        def fail(root):
            raise ProjectUpdateError("project.validation_failed", "injected")

        steps = self.steps(validator=fail)
        plan = self.plan(steps)
        before = secure_census(self.root)
        result = self.apply(plan, steps)
        self.assertEqual(result["status"], "compensated", result)
        self.assertEqual(
            [row["owner"] for row in result["compensation"]][:1], ["content"]
        )
        self.assert_compensated_exactly(before, result)


_NOTE = b"\nLocal operator note.\n"


def _registered(step):
    """Every REGISTERED real owner in ``default_steps()`` order, with the
    given content step in its slot (before source intelligence)."""
    from literate_ai.adapters import project_layout_update as composer

    registered = composer.default_steps()
    return tuple(step if item.name == "content" else item for item in registered)


class _LocalEdit(_Journey):
    """The REAL registered chain (metadata, catalog, framework, finalization,
    output/config) issues the P2-local placement of the locally edited
    framework file; the real content owner classifies it at the contained
    destination. The upstream side is chosen only through the owner's own
    recorded update BASE, never by patching the classifier. CURRENT-source."""

    CONTAINED = "litai/" + _Journey.EDITED

    def step(self, **options):
        return content_step(origin_provider=lambda: self.origin, **options)

    def write_base(self, base: bytes):
        import base64
        import hashlib
        import json

        key = "sha256:" + hashlib.sha256(base).hexdigest()
        (self.root / ".literate/update-bases.json").write_text(
            json.dumps(
                {
                    "schema": "literate-ai/update-bases@1",
                    "framework": {self.EDITED: key},
                    "catalog": {},
                    "sources": {},
                    "blobs": {key: base64.b64encode(base).decode()},
                },
                indent=2,
                sort_keys=True,
            )
            + "\n"
        )

    def base(self, conflict: bool):
        """A recorded base differing from both sides in one sentence
        (mergeable), or with the local side rewriting that sentence too
        (conflict)."""
        edited = self.root / self.EDITED
        upstream = edited.read_bytes().removesuffix(_NOTE)
        lines = upstream.split(b"\n")
        index = next(
            i
            for i, line in enumerate(lines)
            if line.strip() and not line.startswith(b"#")
        )
        recorded = list(lines)
        recorded[index] = b"Original base sentence."
        if conflict:
            local = list(lines)
            local[index] = b"Locally rewritten sentence."
            edited.write_bytes(b"\n".join(local))
        self.write_base(b"\n".join(recorded))

    def chain(self, step, choices=None, raw=None, registered=True):
        from literate_ai.adapters import project_layout_update as composer

        steps = _registered(step) if registered else (composer.MetadataStep(), step)
        with content_inputs(choices or content_decisions(), raw):
            with composer.planned_steps(self.root, _DECISIONS, steps) as planned:
                return list(planned)

    def planned(self, step, choices=None, raw=None, registered=True):
        self.issued = self.chain(step, choices, raw, registered)
        return self.issued[-1]

    def classified(self):
        """The REAL content classification of the contained destination
        (predecessor observation + the owner's update adapter), for a chain
        whose content plan is blocked; taken while the issued chain is live
        (the predecessors' currentness is checked at the read)."""
        from literate_ai.adapters import project_layout_update as composer

        with content_inputs(content_decisions()):
            with composer.planned_steps(
                self.root, _DECISIONS, _registered(self.step())
            ) as chain:
                chain = list(chain)
                previous = next(
                    item.predecessor
                    for item in reversed(chain[:-1])
                    if item.predecessor is not None
                )
                observation = PredecessorUpdateObservation(previous)
                try:
                    files = (
                        FilesystemProjectUpdateAdapter(
                            origin_provider=lambda: self.origin,
                            _observation=observation,
                        )
                        .plan(self.root)
                        .files
                    )
                finally:
                    observation.close()
        (item,) = [i for i in files if i.path == self.CONTAINED]
        return item

    def local_only_base(self):
        """local-only = upstream unchanged: the recorded base IS the contained
        upstream rendering. Derived from the real mergeable plan (merged text
        minus the local note), and checked against the owner's own upstream
        identity before use."""
        import hashlib

        planned = self.planned(self.step())
        (item,) = [i for i in planned.private.files if i.path == self.CONTAINED]
        self.assertEqual(str(item.classification), "mergeable")
        upstream = item.merged_text.encode("utf-8").removesuffix(_NOTE)
        self.assertEqual(
            hashlib.sha256(upstream).hexdigest(), item.upstream_identity.digest
        )
        self.write_base(upstream)

    def review(self, decision="keep-local"):
        import json

        item = self.classified()
        self.assertEqual(str(item.classification), "conflict")
        review = self.root.parent / "reviews.json"
        review.write_text(
            json.dumps(
                {
                    "conflict_reviews": [
                        {
                            "schema": "literate-ai/project-update-conflict-review@1",
                            "path": self.CONTAINED,
                            "file_identity": item.identity.to_dict(),
                            "decision": decision,
                            "rationale": "the operator reviewed the local rewrite",
                        }
                    ]
                }
            )
        )
        return content_decisions(resolutions=review), review.read_bytes()


@unittest.skipUnless(os.name == "posix", "metadata owner fixture")
class LocalEditDispositionTests(_LocalEdit):
    """``ContentStep.binds_local_edits`` (CORE->CONTENT LOCAL-EDIT SPEC) over
    the REAL registered chain: the framework owner's P2-local placement is
    joined to the content classification EXACTLY through its P_fw row
    (source -> ``destination``), verified against the issued P_fw link; the
    disposition is keyed by the composer's old coordinate and bound into the
    content plan identity together with that mapping."""

    def assert_bound_in_identity(self, planned, choices=None, resolutions=None):
        from literate_ai.adapters.project_layout_content_step import (
            _identity,
            local_edit_dispositions,
            local_edit_placements,
        )

        placements = local_edit_placements(self.issued[:-1])
        self.assertEqual(placements, {self.CONTAINED: self.EDITED})
        bound = dict(self.step().binds_local_edits(planned))
        self.assertEqual(
            bound,
            local_edit_dispositions(
                planned.private.files, resolutions or {}, placements
            ),
        )
        choices = choices or content_decisions()
        pending = tuple(planned.pending_qualification)
        self.assertEqual(
            _identity(
                planned.private, choices, planned.effects, pending, bound, placements
            ),
            planned.plan_identity,
        )
        for forged in ((bound, None), ({}, placements)):
            self.assertNotEqual(
                _identity(planned.private, choices, planned.effects, pending, *forged),
                planned.plan_identity,
            )
        return bound

    def writes(self, planned):
        return [row for row in planned.effects if row["path"] == self.CONTAINED]

    def test_local_only_is_bound_explicitly_and_writes_nothing(self):
        self.local_only_base()
        planned = self.planned(self.step())
        self.assertTrue(planned.applicable, planned.blockers)
        bound = self.assert_bound_in_identity(planned)
        self.assertEqual(bound, {self.EDITED: "local-only"})
        self.assertEqual(self.writes(planned), [])

    def test_mergeable_is_bound_with_its_merged_write(self):
        self.base(conflict=False)
        planned = self.planned(self.step())
        self.assertTrue(planned.applicable, planned.blockers)
        bound = self.assert_bound_in_identity(planned)
        self.assertEqual(bound, {self.EDITED: "mergeable"})
        self.assertEqual(len(self.writes(planned)), 1)

    def test_unresolved_conflict_is_contents_own_typed_blocker(self):
        self.base(conflict=True)
        planned = self.planned(self.step())
        self.assertFalse(planned.applicable)
        self.assertEqual(
            planned.blockers[0]["code"],
            "project.layout.local_edit_conflict_unresolved",
        )
        self.assertEqual(dict(self.step().binds_local_edits(planned)), {})

    def test_coordinate_outside_the_issued_chain_is_never_bound(self):
        """Counter: a chain WITHOUT the framework owner issues no P2-local
        placement; the content owner classifies the file (at its old
        coordinate) but binds nothing for it."""
        planned = self.planned(self.step(), registered=False)
        self.assertTrue(planned.applicable, planned.blockers)
        self.assertTrue(any(i.path == self.EDITED for i in planned.private.files))
        self.assertEqual(dict(self.step().binds_local_edits(planned)), {})

    def test_reviewed_conflict_is_bound_with_its_resolution(self):
        from literate_ai.adapters.update_merge import parse_resolutions

        self.base(conflict=True)
        choices, raw = self.review()
        planned = self.planned(self.step(), choices, raw)
        self.assertTrue(planned.applicable, planned.blockers)
        bound = self.assert_bound_in_identity(
            planned, choices, parse_resolutions(raw, planned.private.files)
        )
        self.assertEqual(bound, {self.EDITED: "conflict"})

    def test_custody_refuses_foreign_fabricated_and_forged_plans(self):
        """Counter (Codex custody): only the exact issued plan object, with
        the identity recomputed from it, binds. A foreign owner, a COPY of the
        issued plan object (fabricated dispositions source) and a forged
        identity refuse typed; a blocked plan binds nothing."""
        import dataclasses

        step = self.step()
        planned = self.planned(step)
        self.assertEqual(
            dict(step.binds_local_edits(planned)), {self.EDITED: "mergeable"}
        )
        cases = {
            "foreign owner": dataclasses.replace(planned, owner="framework"),
            "fabricated plan object": dataclasses.replace(
                planned,
                private=dataclasses.replace(
                    planned.private,
                    files=tuple(
                        item
                        for item in planned.private.files
                        if item.path != self.CONTAINED
                    ),
                ),
            ),
            "copied plan object": dataclasses.replace(
                planned, private=dataclasses.replace(planned.private)
            ),
            "forged identity": dataclasses.replace(
                planned, plan_identity="sha256:" + "0" * 64
            ),
        }
        for name, forged in cases.items():
            with self.subTest(case=name):
                with self.assertRaises(ProjectLayoutPlanError) as raised:
                    step.binds_local_edits(forged)
                self.assertEqual(
                    raised.exception.code, "project.layout.local_edit_binding_invalid"
                )
        blocked = dataclasses.replace(planned, applicable=False)
        self.assertEqual(dict(step.binds_local_edits(blocked)), {})

    def test_outer_plan_with_changed_effects_refuses(self):
        """Counter (Codex): same issued private object, copied OUTER StepPlan
        with changed effects (same identity) -> typed refusal."""
        import dataclasses

        step = self.step()
        planned = self.planned(step)
        changed = dataclasses.replace(planned, effects=tuple(planned.effects[:-1]))
        with self.assertRaises(ProjectLayoutPlanError) as raised:
            step.binds_local_edits(changed)
        self.assertEqual(
            raised.exception.code, "project.layout.local_edit_binding_invalid"
        )

    def test_issued_registry_entry_dies_with_the_plan(self):
        """Counter (Codex lifecycle): the registry never keeps an issued plan
        alive; dropping the plan removes its entry."""
        import gc
        import weakref

        from literate_ai.adapters import project_layout_content_step as module

        planned = self.planned(self.step())
        key = id(planned.private)
        alive = weakref.ref(planned.private)
        self.assertIn(key, module._ISSUED_PLANS)
        del planned
        self.issued = None
        gc.collect()
        self.assertIsNone(alive())
        self.assertNotIn(key, module._ISSUED_PLANS)

    def test_placement_join_is_the_exact_issued_p_fw_row(self):
        """Counters (Codex join): the REAL framework placement row, varied
        one field at a time. A malformed P2-local row, a row whose destination
        is not ``litai/<source>`` (no prefix rule on the content side: the
        row's own ``destination`` is the join), two rows for one destination
        or one source, and a row not carried by the issued P_fw link of the
        chain content plans against all refuse typed."""
        import dataclasses

        from literate_ai.adapters.project_layout_content_step import (
            local_edit_placements,
        )

        chain = self.chain(self.step())[:-1]
        previous = next(
            i.predecessor for i in reversed(chain) if i.predecessor is not None
        )
        self.assertEqual(
            local_edit_placements(chain, previous), {self.CONTAINED: self.EDITED}
        )
        index, framework = next(
            (n, i)
            for n, i in enumerate(chain)
            if any(
                (e.get("row") or {}).get("owner") == "local-edit-framework-file"
                for e in i.effects
            )
        )
        (effect,) = [
            e
            for e in framework.effects
            if (e.get("row") or {}).get("owner") == "local-edit-framework-file"
        ]
        self.assertEqual(effect["proof"], "P_fw")
        self.assertEqual(effect["row"]["destination"], self.CONTAINED)

        def varied(**changes):
            row = {**effect["row"], **changes.pop("row", {})}
            return {**effect, **changes, "row": row}

        def chain_with(*effects, item=framework):
            replaced = dataclasses.replace(
                item,
                effects=tuple(e for e in item.effects if e is not effect) + effects,
            )
            return [*chain[:index], replaced, *chain[index + 1 :]]

        cases = {
            "no destination": chain_with(varied(row={"destination": None})),
            "other destination": chain_with(
                varied(row={"destination": "litai/docs/other.md"})
            ),
            "other logical": chain_with(varied(row={"logical": "docs/other.md"})),
            "projected bytes": chain_with(varied(row={"projection": "rewritten"})),
            "unproved": chain_with(varied(proof="P_cat")),
            "two rows one destination": chain_with(effect, dict(effect)),
            "foreign link": chain_with(
                effect, item=dataclasses.replace(framework, predecessor=None)
            ),
            "changed bytes": chain_with(
                varied(row={"from": "sha256:" + "5" * 64, "to": "sha256:" + "5" * 64})
            ),
        }
        for name, steps in cases.items():
            with self.subTest(case=name):
                with self.assertRaises(ProjectLayoutPlanError) as raised:
                    local_edit_placements(steps, previous)
                self.assertEqual(
                    raised.exception.code, "project.layout.local_edit_binding_invalid"
                )


@unittest.skipUnless(os.name == "posix", "metadata owner fixture")
class LocalEditCompositeJourneyTests(_LocalEdit):
    """REAL composite local-edit journeys through the composer's envelope
    (``plan_update_layout`` then ``apply_update_layout`` with its locked
    whole-plan re-plan and the issued ``LocalEditAuthorization``) with EVERY
    registered real owner: the framework owner moves the user's exact bytes
    (P2-local) and the content owner applies its bound disposition at
    ``litai/<path>``. Seams: ``steps`` (the registered owners; renewal is
    unregistered, see ``_public_pending``), ``audit`` and the content
    validator. CURRENT-source; NOT published 1.3.1; NOT native."""

    def plan(self, step, choices=None, raw=None):
        from literate_ai.adapters import project_layout_update as composer

        steps = _registered(step)
        choices = choices or content_decisions()
        with content_inputs(choices, raw):
            plan = composer.plan_update_layout(
                self.root, _DECISIONS, steps=steps, content=choices
            )
        return plan, steps

    def apply(self, plan, steps, choices=None, raw=None, after_step=None):
        from literate_ai.adapters import project_layout_update as composer

        choices = choices or content_decisions()
        with content_inputs(choices, raw):
            return composer.apply_update_layout(
                self.root,
                plan["update_plan_identity"],
                _DECISIONS,
                steps=steps,
                audit=_no_findings,
                content=choices,
                after_step=after_step,
            )

    def journey(self, disposition, choices=None, raw=None):
        local = (self.root / self.EDITED).read_bytes()
        plan, steps = self.plan(self.step(validator=lambda root: None), choices, raw)
        self.assertTrue(plan["applicable"], plan["blockers"])
        self.assertEqual(
            plan["local_edit_dispositions"][self.EDITED]["disposition"], disposition
        )
        content = _content_row(plan)
        self.assertEqual(
            plan["local_edit_dispositions"][self.EDITED]["plan_identity"],
            content["plan_identity"],
        )
        result = self.apply(plan, steps, choices, raw)
        self.assertEqual(result["status"], "applied", result)
        self.assertFalse(os.path.lexists(self.root / self.EDITED))
        if content["effects"]:
            assert_effects_published(self, self.root, content["effects"])
        return local, content, (self.root / self.CONTAINED).read_bytes()

    def test_local_only_keeps_the_exact_local_bytes_without_a_content_write(self):
        self.local_only_base()
        local, content, moved = self.journey("local-only")
        self.assertNotIn(self.CONTAINED, [row["path"] for row in content["effects"]])
        self.assertEqual(moved, local)
        self.assertTrue(moved.endswith(_NOTE))

    def test_mergeable_applies_the_merged_disposition(self):
        local, content, moved = self.journey("mergeable")
        (write,) = [r for r in content["effects"] if r["path"] == self.CONTAINED]
        self.assertIn(b"Local operator note.", moved)
        self.assertNotEqual(moved, local)  # the upstream side was merged in

    def test_conflict_with_keep_local_keeps_the_local_bytes(self):
        self.base(conflict=True)
        choices, raw = self.review("keep-local")
        local, content, moved = self.journey("conflict", choices, raw)
        self.assertEqual(moved, local)
        self.assertIn(b"Locally rewritten sentence.", moved)

    def test_injected_failure_compensates_the_composite_exactly(self):
        def fail(root):
            raise ProjectUpdateError("project.validation_failed", "injected")

        local = (self.root / self.EDITED).read_bytes()
        plan, steps = self.plan(self.step(validator=fail))
        self.assertTrue(plan["applicable"], plan["blockers"])
        before = secure_census(self.root)
        result = self.apply(plan, steps)
        self.assertEqual(result["status"], "compensated", result)
        self.assertEqual(
            [row["owner"] for row in result["compensation"]][:1], ["content"]
        )
        self.assert_compensated_exactly(before, result)
        self.assertEqual((self.root / self.EDITED).read_bytes(), local)
        self.assertFalse(os.path.lexists(self.root / self.CONTAINED))

    def test_omitted_coordinate_is_disposition_pending_before_any_write(self):
        """Counter (composer omission): a content step that leaves the
        P2-local coordinate out of ``binds_local_edits`` -> the composer's
        typed ``local_edit_disposition_pending``; the plan is not applicable
        and its apply refuses before any owner writes."""
        from types import MappingProxyType

        real = self.step(validator=lambda root: None)

        class Omitting(type(real)):
            def binds_local_edits(self, plan):
                super().binds_local_edits(plan)
                return MappingProxyType({})

        plan, steps = self.plan(Omitting())
        self.assertFalse(plan["applicable"])
        self.assertIn(
            ("project.layout.local_edit_disposition_pending", self.EDITED),
            {(row.get("code"), row.get("path")) for row in plan["blockers"]},
        )
        self.assertEqual(plan.get("local_edit_dispositions"), {})
        local = (self.root / self.EDITED).read_bytes()
        with self.assertRaises(ProjectLayoutPlanError) as raised:
            self.apply(plan, steps)
        self.assertEqual(raised.exception.code, "project.layout.plan_blocked")
        self.assertFalse(os.path.lexists(self.root / "litai"))
        self.assertEqual((self.root / self.EDITED).read_bytes(), local)

    def test_post_framework_drift_at_the_destination_is_preserved_unwithdrawn(self):
        """Drift of the MOVED bytes at ``litai/<path>`` after the framework
        owner applied (injected just before content), NOT withdrawn: content's
        native re-plan refuses typed (``closure_changed``) before its journal
        exists; the framework owner's recovery then refuses to touch the
        foreign edit (``framework_transaction_conflict``), so the envelope is
        ``recovery_required`` and the exact drifted bytes AND node stay at
        ``litai/<path>`` (the established foreign-edit contract)."""
        from literate_ai.adapters.project_update_journal import journal_path

        plan, steps = self.plan(self.step(validator=lambda root: None))
        self.assertTrue(plan["applicable"], plan["blockers"])
        content = _content_row(plan)
        before_content = [s.name for s in steps][-2]
        drift = b"\nDrift after the framework move.\n"
        seen = {}

        def after(owner):
            if owner == before_content:
                moved = self.root / self.CONTAINED
                seen["bytes"] = moved.read_bytes() + drift
                moved.write_bytes(seen["bytes"])
                node = moved.lstat()
                seen["node"] = (node.st_dev, node.st_ino, node.st_mode)

        result = self.apply(plan, steps, after_step=after)
        self.assertEqual(result["status"], "recovery_required", result)
        self.assertEqual(
            result["error"]["code"], "project.layout.closure_changed", result
        )
        self.assertFalse(
            os.path.lexists(journal_path(self.root, content["plan_identity"]))
        )
        self.assertEqual(
            result["compensation"],
            [
                {"owner": "content", "status": "refused_before_write"},
                {"owner": "output/config", "status": "compensated"},
                {"owner": "finalization", "status": "refused_before_write"},
                # The renewal owner is REGISTERED in ``default_steps()``
                # (``_RENEWAL_REGISTERED``), so ``_registered`` selects it
                # between framework and finalization; this fixture binds no
                # renewal journal, so its ``applied()`` is False and the
                # reverse walk records it refused before any write.
                {"owner": "renewal", "status": "refused_before_write"},
                {
                    "owner": "framework",
                    "status": "recovery_required",
                    "error": "project.layout.framework_transaction_conflict",
                },
            ],
        )
        moved = self.root / self.CONTAINED
        node = moved.lstat()
        self.assertEqual(moved.read_bytes(), seen["bytes"])
        self.assertEqual((node.st_dev, node.st_ino, node.st_mode), seen["node"])
        self.assertFalse(os.path.lexists(self.root / self.EDITED))


@unittest.skipUnless(os.name == "posix", "metadata owner fixture")
class LocalEditPublicPlanTests(_LocalEdit):
    """PUBLIC ``litai update`` front door (parser, layout stage, composer):
    the content owner's P2-local disposition is bound in the PUBLIC plan.
    A PUBLIC apply cannot succeed on this branch while the default
    composition lists unregistered owners (``_public_pending``): it refuses
    exactly ``plan_blocked`` before any owner writes. Public apply success is
    OPEN (renewal registration)."""

    def invoke(self, *arguments):
        from unittest.mock import patch

        from literate_ai.adapters import project_layout_content_step as module
        from tests.critical.test_update_layout_cli import invoke

        registered = module.content_step
        with patch.object(
            module,
            "content_step",
            lambda: registered(origin_provider=lambda: self.origin),
        ):
            return invoke("update", str(self.root), *arguments)

    def test_public_plan_binds_the_disposition_and_apply_is_gated(self):
        code, value = self.invoke("--rewrite-reference", _REFERENCE)
        result = value["result"]
        layout = result["layout"]
        self.assertEqual(
            layout["local_edit_dispositions"][self.EDITED]["disposition"], "mergeable"
        )
        self.assertNotIn(
            "project.layout.local_edit_disposition_pending",
            {row.get("code") for row in layout["blockers"]},
        )
        local = (self.root / self.EDITED).read_bytes()
        code, value = self.invoke(
            "--rewrite-reference",
            _REFERENCE,
            "--apply",
            "--acknowledge",
            "--expect-plan",
            result["update_plan_identity"],
        )
        if _public_pending() is None:
            self.assertEqual(code, 0, value)
            self.assertEqual(value["result"]["status"], "applied", value)
            return
        self.assertNotEqual(code, 0)
        self.assertEqual(value["error"]["code"], "project.layout.plan_blocked", value)
        self.assertFalse(os.path.lexists(self.root / "litai"))
        self.assertEqual((self.root / self.EDITED).read_bytes(), local)


@unittest.skipUnless(os.name == "posix", "metadata owner fixture")
@unittest.skipIf(_public_pending() is not None, str(_public_pending()))
class LegacyRootUpdateJourneyTests(_Journey):
    """PUBLIC ``litai update`` on a CURRENT-source legacy root (no parents).
    The registered content step is bound to the fixture's initializing origin
    exactly as ``LocalEditPublicPlanTests`` binds it (its default provider
    reads the installed origin, which this fixture does not model)."""

    def invoke(self, *arguments):
        from unittest.mock import patch

        from literate_ai.adapters import project_layout_content_step as module
        from tests.critical.test_update_layout_cli import invoke

        registered = module.content_step

        def bound():
            return registered(origin_provider=lambda: self.origin)

        with patch.object(module, "content_step", bound):
            return invoke(*arguments)

    def plan(self):
        code, value = self.invoke(
            "update", str(self.root), "--rewrite-reference", _REFERENCE
        )
        self.assertEqual(code, 0, value)
        # The public CLI envelope (``command``/``ok``/``result``), exactly as
        # LocalEditPublicPlanTests reads it.
        self.assertIs(value["ok"], True, value)
        result = value["result"]
        plan = result["layout"]
        self.assertTrue(plan["applicable"], plan["blockers"])
        self.assertEqual(_content_row(plan)["owner"], "content")
        return result["update_plan_identity"]

    def test_public_update_contains_and_merges_in_one_envelope(self):
        identity = self.plan()
        code, value = self.invoke(
            "update",
            str(self.root),
            "--rewrite-reference",
            _REFERENCE,
            "--apply",
            "--acknowledge",
            "--expect-plan",
            identity,
        )
        self.assertEqual(code, 0, value)
        self.assertEqual(value["result"]["status"], "applied", value)
        self.assert_merged_and_moved()

    def test_validation_failure_compensates_every_step_exactly(self):
        from unittest.mock import patch

        identity = self.plan()
        before = secure_census(self.root)

        def fail(root):
            raise ProjectUpdateError("project.validation_failed", "injected")

        with patch("literate_ai.adapters.project_layout_content_step._validator", fail):
            code, value = self.invoke(
                "update",
                str(self.root),
                "--rewrite-reference",
                _REFERENCE,
                "--apply",
                "--acknowledge",
                "--expect-plan",
                identity,
            )
        self.assertNotEqual(code, 0)
        self.assertEqual(value["result"]["status"], "compensated", value)
        self.assert_compensated_exactly(before, value["result"])


@unittest.skipUnless(os.name == "posix", "metadata owner fixture")
class PartialAndRecoveryPublicPathTests(LegacyRootUpdateJourneyTests):
    """Integration-4 (design §5.1 state distinction, both PUBLIC paths).

    PARTIAL: the real metadata owner applied ALONE (a prior development
    ladder) leaves its COMPLETED journal; plain ``litai update`` reports
    ``partial`` and the metadata step is the original owner's typed
    already-applied statement bound to that journal's own plan identity,
    never the removed unconditional ``path: "."`` stub. It ISSUES an APPLIED
    predecessor link (completed journal custody); every successor plans over
    it against the NATIVE framework directory, the bound apply completes the
    containment in one envelope, a successor failure compensates exactly
    while preserving the completed placement, and a changed retired original
    or same-bytes new native node refuses typed with nothing written.

    RECOVERY_REQUIRED: an envelope interrupted inside the metadata move is a
    retained envelope (not ``partial``); plain ``update`` reports
    ``recovery-required`` with the exact ``--recover`` command, and
    ``update --recover`` compensates it to the exact census."""

    test_public_update_contains_and_merges_in_one_envelope = None
    test_validation_failure_compensates_every_step_exactly = None

    def test_partial_is_planned_by_plain_update_without_the_stub(self):
        from literate_ai.adapters import project_layout_update as composer

        applied = self.apply_metadata()
        state = composer.detect_layout_state(self.root)
        self.assertEqual(state.state, composer.PARTIAL)
        before = secure_census(self.root)
        code, value = self.invoke("update", str(self.root))
        result = value["result"]
        layout = result["layout"]
        self.assertEqual(layout["state"], "partial", value)
        metadata = layout["steps"][0]
        self.assertEqual(metadata["owner"], "metadata")
        self.assertEqual(metadata["plan_identity"], applied["plan_identity"])
        self.assertEqual(
            [row["kind"] for row in metadata["effects"]], ["already-applied"]
        )
        # Never the removed unconditional stub row (path ".", owners []).
        self.assertNotIn(
            ("project.layout.owner_planning_pending", "."),
            {(row.get("code"), row.get("path")) for row in layout["blockers"]},
        )
        # The metadata owner's ISSUED applied predecessor is consumed by every
        # successor's plan_after (int6): the catalog owner plans its no-op,
        # the framework owner plans over the NATIVE framework directory (its
        # token is the native node the applied link vouches for), and the
        # plan is applicable. A plain (read-only) update writes nothing.
        self.assertTrue(layout["applicable"], layout["blockers"])
        steps = {step["owner"]: step for step in layout["steps"]}
        self.assertEqual(
            [row["kind"] for row in steps["catalog"]["effects"]], ["catalog-no-op"]
        )
        self.assertEqual(steps["framework"]["blockers"], [])
        token = steps["framework"]["effects"][0]["token"]
        node = (self.root / "litai").lstat()
        self.assertEqual(token, [node.st_dev, node.st_ino, node.st_mode])
        self.assertEqual(code, 0, value)
        self.assertEqual(secure_census(self.root), before)

    def test_public_partial_metadata_prefix_resumes_and_completes(self):
        """PUBLIC-PARTIAL POSITIVE (design §4.2): after the real metadata owner
        applied ALONE, plain ``litai update`` plans every remaining owner over
        the metadata owner's ISSUED applied predecessor and the bound apply
        completes the containment, merging content in one envelope."""
        from literate_ai.adapters import project_layout_update as composer

        applied = self.apply_metadata()
        self.assertEqual(
            composer.detect_layout_state(self.root).state, composer.PARTIAL
        )
        code, value = self.invoke("update", str(self.root))
        self.assertEqual(code, 0, value)
        result = value["result"]
        layout = result["layout"]
        self.assertEqual(layout["state"], "partial", value)
        self.assertTrue(layout["applicable"], layout["blockers"])
        self.assertEqual(layout["steps"][0]["plan_identity"], applied["plan_identity"])
        self.assertEqual(layout["steps"][-1]["owner"], "content")
        code, value = self.invoke(
            "update",
            str(self.root),
            "--apply",
            "--acknowledge",
            "--expect-plan",
            result["update_plan_identity"],
        )
        self.assertEqual(code, 0, value)
        self.assertEqual(value["result"]["status"], "applied", value)
        self.assert_merged_and_moved()
        self.assertIn(
            composer.detect_layout_state(self.root).state,
            {composer.CONTAINED, composer.NATIVE},
        )

    def test_public_partial_failure_compensates_and_preserves_the_predecessor(self):
        """PARTIAL apply/compensation of the APPLIED link: a successor failure
        compensates every successor exactly (core-16 census, own envelope
        decoded) while the metadata owner's completed placement is PRESERVED
        (never rolled back by this envelope); the project stays PARTIAL."""
        from unittest.mock import patch

        from literate_ai.adapters import project_layout_update as composer
        from literate_ai.adapters.project_layout_migration import (
            completed_metadata_placement,
        )

        applied = self.apply_metadata()
        custody = completed_metadata_placement(self.root)
        code, value = self.invoke("update", str(self.root))
        self.assertEqual(code, 0, value)
        identity = value["result"]["update_plan_identity"]
        before = secure_census(self.root)

        def fail(root):
            raise ProjectUpdateError("project.validation_failed", "injected")

        with patch("literate_ai.adapters.project_layout_content_step._validator", fail):
            code, value = self.invoke(
                "update",
                str(self.root),
                "--apply",
                "--acknowledge",
                "--expect-plan",
                identity,
            )
        self.assertNotEqual(code, 0)
        result = value["result"]
        self.assertEqual(result["status"], "compensated", value)
        self.assertEqual(
            result["compensation"][-1],
            {"owner": "metadata", "status": "preserved_predecessor"},
        )
        self.assert_compensated_exactly(before, result)
        self.assertEqual(completed_metadata_placement(self.root), custody)
        self.assertEqual(custody["plan_identity"], applied["plan_identity"])
        self.assertEqual(
            composer.detect_layout_state(self.root).state, composer.PARTIAL
        )

    def _compensated_partial(self, *, first=True):
        """A real compensated PARTIAL attempt (injected content validation
        failure after every successor wrote), census-checked EXACTLY against
        the state before its apply; returns the compensated result."""
        from unittest.mock import patch

        if first:
            self.apply_metadata()
        code, value = self.invoke("update", str(self.root))
        self.assertEqual(code, 0, value)
        self.assertTrue(value["result"]["layout"]["applicable"], value)
        before = secure_census(self.root)
        reached = []

        def fail(root):
            reached.append(str(root))
            raise ProjectUpdateError("project.validation_failed", "injected")

        with patch("literate_ai.adapters.project_layout_content_step._validator", fail):
            code, value = self.invoke(
                "update",
                str(self.root),
                "--apply",
                "--acknowledge",
                "--expect-plan",
                value["result"]["update_plan_identity"],
            )
        # resume4 (Codex): the compensation must come from THE injected
        # content validation failure, after every successor applied, never an
        # earlier owner refusal. Compact diagnostic of the actual payload.
        result = value.get("result") or {}
        diagnostic = {
            "code": code,
            "status": result.get("status"),
            "steps": result.get("steps"),
            "compensation": result.get("compensation"),
            "error": value.get("error") or result.get("error"),
            "keys": sorted(result),
        }
        self.assertEqual(len(reached), 1, diagnostic)
        self.assertEqual(value["result"]["status"], "compensated", value)
        self.assertEqual(
            value["result"]["compensation"][-1],
            {"owner": "metadata", "status": "preserved_predecessor"},
        )
        self.assert_compensated_exactly(before, value["result"])
        return value["result"]

    def _rolled_back_journals(self):
        """The successors' identity-named rolled-back journals in the
        preserved ``litai/.literate`` (framework, content, output/config)."""
        literate = self.root / "litai" / ".literate"
        found = {
            prefix: sorted(
                path
                for path in literate.iterdir()
                if path.name.startswith(prefix) and "-after-" not in path.name
            )
            for prefix in ("framework-placement-", "content-update-", "output-config-")
        }
        for prefix, paths in found.items():
            self.assertEqual(len(paths), 1, (prefix, paths))
            self.assertTrue((paths[0] / "rolled-back").exists(), paths[0])
        return {prefix: paths[0] for prefix, paths in found.items()}

    def test_compensated_partial_resumes_and_completes(self):
        """COMPENSATED PARTIAL RESUME (int7): after TWO compensated PARTIAL
        attempts in a row (each census-exact against its own before-state:
        the second reports only its OWN residue, the first attempt's
        evidence is unchanged before-state) the same completed placement
        plans again and the bound apply completes. Each successor's
        rolled-back journal is admitted ONLY as this operation's own
        compensated predecessor (its canonical decoder plus a retained
        compensated envelope that preserved this metadata placement); the new
        attempt journals at the chain's successor coordinate
        (``<name>-after-<recorded inode>``). Earlier evidence never moves."""
        self._compensated_partial()
        earlier = {
            prefix: (path.name, path.lstat().st_ino)
            for prefix, path in self._rolled_back_journals().items()
        }
        second = self._compensated_partial(first=False)
        self.assertIn(
            "retained_residue",
            second,
            {key: second.get(key) for key in ("status", "steps", "compensation")},
        )
        self.assertTrue(second["retained_residue"], second)
        for prefix, (name, inode) in earlier.items():
            self.assertEqual(
                (self.root / "litai/.literate" / name).lstat().st_ino, inode
            )
            self.assertTrue(
                any(
                    path.startswith(f"litai/.literate/{name}-after-{inode}")
                    for path in second["retained_residue"]
                ),
                (prefix, second["retained_residue"]),
            )
            self.assertFalse(
                any(
                    path == f"litai/.literate/{name}"
                    or path.startswith(f"litai/.literate/{name}/")
                    for path in second["retained_residue"]
                ),
                "earlier evidence is never this envelope's residue",
            )
        code, value = self.invoke("update", str(self.root))
        self.assertEqual(code, 0, value)
        self.assertTrue(value["result"]["layout"]["applicable"], value)
        code, value = self.invoke(
            "update",
            str(self.root),
            "--apply",
            "--acknowledge",
            "--expect-plan",
            value["result"]["update_plan_identity"],
        )
        self.assertEqual(code, 0, value)
        self.assertEqual(value["result"]["status"], "applied", value)
        self.assert_merged_and_moved()
        # Evidence retained in place: every earlier rolled-back journal is
        # the SAME native directory at its original coordinate.
        literate = self.root / "litai" / ".literate"
        for prefix, (name, inode) in earlier.items():
            self.assertEqual((literate / name).lstat().st_ino, inode, prefix)
            self.assertTrue((literate / name / "rolled-back").exists(), prefix)

    def _resume_refuses(self, tamper):
        """After a compensated PARTIAL, ``tamper`` changes one successor's
        rolled-back journal; the resumed plan or apply refuses typed and the
        tampered evidence is neither retired nor deleted."""
        self._compensated_partial()
        journals = self._rolled_back_journals()
        code, value = self.invoke("update", str(self.root))
        self.assertEqual(code, 0, value)
        identity = value["result"]["update_plan_identity"]
        tamper(journals)
        after_tamper = secure_census(self.root)
        code, value = self.invoke("update", str(self.root))
        if code == 0:
            # Plan-time refusal is not required; the bound apply must refuse.
            identity = value["result"]["update_plan_identity"]
        code, value = self.invoke(
            "update",
            str(self.root),
            "--apply",
            "--acknowledge",
            "--expect-plan",
            identity,
        )
        self.assertNotEqual(code, 0, value)
        self.assertNotEqual(value.get("result", {}).get("status"), "applied", value)
        for path in journals.values():
            self.assertTrue(path.is_dir(), path)
        # Nothing new (no successor attempt) and the tampered evidence,
        # including any foreign sibling, preserved exactly.
        self.assertEqual(secure_census(self.root), after_tamper)
        return after_tamper

    def test_compensated_partial_resume_refuses_a_foreign_successor_sibling(self):
        """FOREIGN SIBLING: a directory carrying the chain prefix that no
        owner issued (not the successor of the recorded inode) refuses the
        resume and stays preserved exactly."""

        def tamper(journals):
            original = journals["framework-placement-"]
            foreign = original.with_name(original.name + "-after-1")
            foreign.mkdir(mode=0o700)

        self._resume_refuses(tamper)

    def test_crash_after_successor_admission_recovers_exactly(self):
        """CRASH after the successor-attempt admission, before the new
        journal exists: the retained envelope is recovered by ``update
        --recover`` to the EXACT census of the state before that apply (the
        earlier evidence never moved; nothing new remains but the recovered
        envelope)."""
        from unittest.mock import patch

        from literate_ai.adapters import project_layout_rolled_back as chain
        from literate_ai.adapters import project_layout_update as composer

        self._compensated_partial()
        code, value = self.invoke("update", str(self.root))
        self.assertEqual(code, 0, value)
        identity = value["result"]["update_plan_identity"]
        before = secure_census(self.root)

        class Crash(BaseException):
            pass

        original = chain.next_attempt

        def crash(*args, **options):
            target = original(*args, **options)
            raise Crash(str(target))

        with patch.object(chain, "next_attempt", side_effect=crash):
            with self.assertRaises(Crash):
                self.invoke(
                    "update",
                    str(self.root),
                    "--apply",
                    "--acknowledge",
                    "--expect-plan",
                    identity,
                )
        self.assertEqual(
            composer.detect_layout_state(self.root).state, composer.RECOVERY_REQUIRED
        )
        code, value = self.invoke(
            "update",
            str(self.root),
            "--recover",
            "--acknowledge",
            "--expect-plan",
            identity,
        )
        self.assertIn("result", value, value)
        self.assertEqual(value["result"]["status"], "compensated", value)
        self.assert_compensated_exactly(before, value["result"])
        self.assertEqual(
            composer.detect_layout_state(self.root).state, composer.PARTIAL
        )

    def test_compensated_partial_resume_refuses_a_changed_rolled_back_journal(self):
        """CHANGED: an unissued member inside the framework owner's own
        rolled-back journal refuses (canonical decoder closing membership)."""

        def tamper(journals):
            (journals["framework-placement-"] / "foreign").write_bytes(b"x\n")

        self._resume_refuses(tamper)

    def test_compensated_partial_resume_refuses_a_same_bytes_foreign_journal(self):
        """FOREIGN: the content owner's rolled-back journal replaced by a
        same-bytes copy (a NEW directory node no owner issued) refuses; the
        recorded journal node binds the original only."""

        def tamper(journals):
            original = journals["content-update-"]
            copy = original.with_name(original.name + ".copy")
            shutil.copytree(original, copy, symlinks=True)
            shutil.rmtree(original)  # fixture tamper: the original node is gone
            os.rename(copy, original)

        self._resume_refuses(tamper)

    def test_unissued_rolled_back_journal_is_never_retired(self):
        """FOREIGN (no issuing envelope): a genuine rolled-back journal whose
        (owner, identity) no retained compensated envelope binds beside the
        live completed placement is refused by the successor-attempt
        authority itself; nothing is written."""
        from literate_ai.adapters.project_layout_rolled_back import next_attempt

        self._compensated_partial()
        journal = self._rolled_back_journals()["framework-placement-"]
        node = journal.lstat()
        before = secure_census(self.root)

        class Refused(Exception):
            pass

        def refuse(message):
            raise Refused(message)

        with self.assertRaises(Refused):
            next_attempt(
                self.root,
                "framework",
                "literate-ai:sha256:" + "0" * 64,
                journal,
                [node.st_dev, node.st_ino, node.st_mode],
                refuse,
            )
        self.assertEqual(secure_census(self.root), before)

    def _tamper_refuses(self, tamper):
        """A changed completed placement refuses typed with NOTHING written,
        both at plan time and between plan and apply."""
        applied = self.apply_metadata()
        self.assertTrue(applied["plan_identity"])
        code, value = self.invoke("update", str(self.root))
        self.assertEqual(code, 0, value)
        identity = value["result"]["update_plan_identity"]
        tamper()
        after_tamper = secure_census(self.root)
        code, value = self.invoke("update", str(self.root))
        self.assertNotEqual(code, 0, value)
        self.assertEqual(value["error"]["code"], "project.layout.recovery_conflict")
        code, value = self.invoke(
            "update",
            str(self.root),
            "--apply",
            "--acknowledge",
            "--expect-plan",
            identity,
        )
        self.assertNotEqual(code, 0, value)
        self.assertEqual(value["error"]["code"], "project.layout.recovery_conflict")
        self.assertEqual(secure_census(self.root), after_tamper)

    def test_partial_with_a_changed_retired_original_refuses(self):
        from literate_ai.adapters.project_layout_migration import layout_coordination

        def tamper():
            journal = layout_coordination(self.root).journal
            originals = sorted(
                path for path in (journal / "original").rglob("*") if path.is_file()
            )
            self.assertTrue(originals)
            target = originals[0]
            mode = target.stat().st_mode
            target.chmod(0o600)
            target.write_bytes(target.read_bytes() + b"\nchanged\n")
            target.chmod(stat.S_IMODE(mode))

        self._tamper_refuses(tamper)

    def test_partial_with_a_same_bytes_new_native_node_refuses(self):
        def tamper():
            # A placed after-image replaced by a same-bytes, same-mode NEW node.
            target = self.root / "litai" / "literate.project.json"
            data, mode = target.read_bytes(), target.stat().st_mode
            replacement = target.with_name(target.name + ".new")
            replacement.write_bytes(data)
            replacement.chmod(stat.S_IMODE(mode))
            os.replace(replacement, target)

        self._tamper_refuses(tamper)

    # ---- int8: completed FRAMEWORK prefix (metadata + framework applied
    # alone by a prior development ladder, Git fixture, no local edit).

    def _framework_prefix(self):
        """metadata, then the REAL framework owner applied ALONE (its own
        native selection with the metadata journal's admissions, under the
        layout lock): leaves its COMPLETED (placed) journal. Returns
        ``(metadata plan, framework journal)``."""
        from literate_ai.adapters.project_layout_framework_ingress import (
            close_observed_framework_selection,
            read_existing_framework_authority,
        )
        from literate_ai.adapters.project_layout_framework_step import (
            _metadata_admissions,
        )
        from literate_ai.adapters.project_layout_framework_transaction import (
            apply_framework_authority,
        )
        from literate_ai.projects import ProjectConfigurationStore
        from tests.critical.test_update_layout_framework_predecessor import commit

        # A standalone framework apply is not P2-local authorized: the ladder
        # fixture carries no local edit.
        (self.root / self.EDITED).write_bytes(
            (self.template / self.EDITED).read_bytes()
        )
        commit(self.root)
        meta = self.apply_metadata()
        options = _metadata_admissions(self.root, meta["plan_identity"])
        with ProjectConfigurationStore.layout_lock(self.root):
            public, selected = read_existing_framework_authority(self.root, **options)
            try:
                result = apply_framework_authority(
                    selected, public["plan_identity"], **options
                )
            finally:
                close_observed_framework_selection(selected)
        return meta, Path(result["journal"])

    def test_public_partial_framework_prefix_resumes_and_completes(self):
        """PARTIAL PREFIX POSITIVE (int8): the framework owner's COMPLETED
        journal issues an APPLIED link through its own decoder; the metadata
        guard overlays exactly that journal's after-images; plain ``update``
        plans every remaining owner and the bound apply completes."""
        from literate_ai.adapters import project_layout_update as composer
        from literate_ai.adapters.project_layout_migration import (
            completed_metadata_placement,
        )

        meta, journal = self._framework_prefix()
        node = journal.lstat().st_ino
        custody = completed_metadata_placement(self.root)
        self.assertEqual(custody["plan_identity"], meta["plan_identity"])
        self.assertEqual(sorted(custody["completed_successors"]), ["framework"])
        self.assertEqual(
            composer.detect_layout_state(self.root).state, composer.PARTIAL
        )
        before = secure_census(self.root)
        code, value = self.invoke("update", str(self.root))
        self.assertEqual(code, 0, value)
        layout = value["result"]["layout"]
        self.assertTrue(layout["applicable"], layout["blockers"])
        steps = {step["owner"]: step for step in layout["steps"]}
        self.assertEqual(
            [row["kind"] for row in steps["framework"]["effects"]], ["already-applied"]
        )
        self.assertEqual(
            steps["framework"]["plan_identity"],
            custody["completed_successors"]["framework"]["plan_identity"],
        )
        self.assertEqual(secure_census(self.root), before)
        code, value = self.invoke(
            "update",
            str(self.root),
            "--apply",
            "--acknowledge",
            "--expect-plan",
            value["result"]["update_plan_identity"],
        )
        self.assertEqual(code, 0, value)
        self.assertEqual(value["result"]["status"], "applied", value)
        self.assertIn(
            {"owner": "framework", "status": "already-applied"},
            value["result"]["steps"],
        )
        self.assertIn(
            composer.detect_layout_state(self.root).state,
            {composer.CONTAINED, composer.NATIVE},
        )
        # The completed journal is the SAME native directory, never re-applied.
        self.assertEqual(journal.lstat().st_ino, node)
        self.assertTrue((journal / "placed").exists())

    def _framework_prefix_refuses(self, tamper, codes):
        """A changed completed framework prefix refuses typed at plan time and
        between plan and apply, with NOTHING written (exact census)."""
        _meta, journal = self._framework_prefix()
        code, value = self.invoke("update", str(self.root))
        self.assertEqual(code, 0, value)
        self.assertTrue(value["result"]["layout"]["applicable"], value)
        identity = value["result"]["update_plan_identity"]
        tamper(journal)
        after_tamper = secure_census(self.root)
        code, value = self.invoke("update", str(self.root))
        self.assertNotEqual(code, 0, value)
        self.assertIn(value["error"]["code"], codes, value)
        code, value = self.invoke(
            "update",
            str(self.root),
            "--apply",
            "--acknowledge",
            "--expect-plan",
            identity,
        )
        self.assertNotEqual(code, 0, value)
        self.assertIn(value["error"]["code"], codes, value)
        self.assertEqual(secure_census(self.root), after_tamper)

    _PREFIX_REFUSED = (
        "project.layout.recovery_conflict",
        "project.layout.framework_transaction_conflict",
    )

    def _published(self, journal):
        import json as _json

        intent = _json.loads((journal / "intent.json").read_bytes())
        rows = sorted(
            row["destination"]
            for row in intent["entries"].values()
            if row["destination"].startswith("litai/docs/")
        )
        self.assertTrue(rows)
        return self.root / rows[0]

    def test_framework_prefix_with_a_changed_after_image_refuses(self):
        def tamper(journal):
            target = self._published(journal)
            mode = target.stat().st_mode
            target.chmod(0o600)
            target.write_bytes(target.read_bytes() + b"\nchanged\n")
            target.chmod(stat.S_IMODE(mode))

        self._framework_prefix_refuses(tamper, self._PREFIX_REFUSED)

    def test_framework_prefix_with_a_foreign_journal_refuses(self):
        def tamper(journal):
            # A same-bytes copy at a NEW native node replaces the owner's
            # journal (the original kept aside as evidence): foreign.
            aside = journal.with_name(journal.name + ".aside")
            os.rename(journal, aside)
            shutil.copytree(aside, journal, symlinks=True)
            os.rename(aside, self.root / ".foreign-aside")

        self._framework_prefix_refuses(tamper, self._PREFIX_REFUSED)

    def test_framework_prefix_with_a_second_completed_journal_refuses(self):
        def tamper(journal):
            shutil.copytree(
                journal,
                journal.with_name("framework-placement-" + "0" * 64),
                symlinks=True,
            )

        self._framework_prefix_refuses(tamper, self._PREFIX_REFUSED)

    def test_framework_prefix_with_a_changed_area_mode_refuses(self):
        def tamper(journal):
            area = journal / "before"
            area.chmod(stat.S_IMODE(area.stat().st_mode) ^ 0o050)

        self._framework_prefix_refuses(tamper, self._PREFIX_REFUSED)

    @unittest.skipUnless(shutil.which("setfacl"), "POSIX ACL tool")
    def test_framework_prefix_with_a_changed_journal_acl_refuses(self):
        def tamper(journal):
            subprocess.run(["setfacl", "-m", "u:nobody:rx", str(journal)], check=True)

        self._framework_prefix_refuses(tamper, self._PREFIX_REFUSED)

    @unittest.skipUnless(shutil.which("setfacl"), "POSIX ACL tool")
    def test_framework_prefix_with_a_changed_payload_security_refuses(self):
        def tamper(journal):
            # Same node, bytes and mode bits: only the security policy moves.
            subprocess.run(
                ["setfacl", "-m", "u:nobody:r", str(self._published(journal))],
                check=True,
            )

        self._framework_prefix_refuses(tamper, self._PREFIX_REFUSED)

    def _crash_mid_move(self):
        """A real public apply killed inside the metadata move (after two
        files moved); returns ``(identity, before-census)``."""
        from unittest.mock import patch

        from literate_ai.adapters import project_layout_migration as metadata
        from literate_ai.adapters import project_layout_update as composer

        identity = self.plan()
        before = secure_census(self.root)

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
                self.invoke(
                    "update",
                    str(self.root),
                    "--rewrite-reference",
                    _REFERENCE,
                    "--apply",
                    "--acknowledge",
                    "--expect-plan",
                    identity,
                )
        self.assertEqual(
            composer.detect_layout_state(self.root).state, composer.RECOVERY_REQUIRED
        )
        return identity, before

    def _recover(self, identity):
        return self.invoke(
            "update",
            str(self.root),
            "--recover",
            "--acknowledge",
            "--expect-plan",
            identity,
        )

    def _early_record(self):
        from literate_ai.adapters.project_layout_migration import (
            ROOT_LOCK_CUSTODY,
            layout_coordination,
        )

        record = layout_coordination(self.root).journal / ROOT_LOCK_CUSTODY
        self.assertTrue(record.is_file(), record)
        self.assertFalse((record.parent / "lock-custody.json").exists())
        return record

    def test_interrupted_envelope_is_recovered_by_update_recover(self):
        """EARLY-ONLY root lock custody positive (int7): the crash precedes
        placement completion, so only the early ``root-lock-custody.json``
        exists; every reported root lock row's creating witness IS that
        record, and recovery reaches the exact census."""
        from literate_ai.adapters import project_layout_update as composer
        from literate_ai.adapters.project_layout_migration import ROOT_LOCK_CUSTODY

        identity, before = self._crash_mid_move()
        self._early_record()
        code, value = self.invoke("update", str(self.root))
        self.assertIn("result", value, value)
        result = value["result"]
        self.assertEqual(result["mode"], "recovery-required", value)
        self.assertEqual(
            result["recover"],
            "litai update --recover --acknowledge --expect-plan " + identity,
        )
        code, value = self._recover(identity)
        self.assertIn("result", value, value)
        self.assertEqual(value["result"]["status"], "compensated", value)
        rows = [
            row
            for row in value["result"]["retained_coordination"]
            if row.get("owner") == "metadata"
        ]
        self.assertTrue(rows, value["result"]["retained_coordination"])
        for row in rows:
            self.assertEqual(Path(row["witness"]).name, ROOT_LOCK_CUSTODY, row)
            self.assertTrue(Path(row["witness"]).is_file(), row)
        self.assert_compensated_exactly(before, value["result"])
        self.assertEqual(composer.detect_layout_state(self.root).state, composer.LEGACY)

    def test_interrupted_recovery_with_a_missing_early_record_reports_nothing(self):
        """MISSING early record: no creating witness, so no root lock row is
        reported (never guessed); the created locks stay as census delta."""
        identity, before = self._crash_mid_move()
        self._early_record().unlink()
        code, value = self._recover(identity)
        self.assertIn("result", value, value)
        self.assertEqual(value["result"]["status"], "compensated", value)
        self.assertFalse(
            [
                row
                for row in value["result"]["retained_coordination"]
                if row.get("owner") == "metadata"
            ]
        )
        from tests.critical.test_update_layout_compensation_census import (
            census_delta,
        )

        self.assertTrue(census_delta(self, self.root, before, value["result"]))

    def test_interrupted_recovery_with_a_wrong_early_record_refuses(self):
        """WRONG early record (another plan's identity): its decoder refuses
        typed; the record is preserved, never trusted."""
        import json

        identity, _before = self._crash_mid_move()
        record = self._early_record()
        value = json.loads(record.read_bytes())
        value["plan_identity"] = "sha256:" + "0" * 64
        mode = record.stat().st_mode
        record.chmod(0o600)
        record.write_bytes(json.dumps(value).encode() + b"\n")
        record.chmod(stat.S_IMODE(mode))
        changed = record.read_bytes()
        code, value = self._recover(identity)
        self.assertNotEqual(code, 0, value)
        self.assertNotEqual(value.get("result", {}).get("status"), "compensated", value)
        self.assertEqual(record.read_bytes(), changed)

    def test_preexisting_root_lock_is_never_reported(self):
        """PRE-EXISTING root lock control: a root lock coordinate present
        before the apply is not created by its reservation, so it is never a
        custody row; recovery leaves it exactly as it was."""
        lock = self.root / ".literate.project.json.write.lock"
        if not lock.exists():
            lock.write_bytes(b"")
            lock.chmod(0o600)
        identity, before = self._crash_mid_move()
        code, value = self._recover(identity)
        self.assertIn("result", value, value)
        self.assertEqual(value["result"]["status"], "compensated", value)
        self.assertNotIn(
            ".literate.project.json.write.lock",
            [row["path"] for row in value["result"]["retained_coordination"]],
        )
        self.assertEqual(
            secure_census(self.root)[".literate.project.json.write.lock"],
            before[".literate.project.json.write.lock"],
        )


_PARENT_FLAVOR = "flavors/lang-python/flavor.md"


def _parent_template(target: Path):
    """A CURRENT-source LEGACY_ROOT_FIXTURE project WITH repository parents,
    initialized by the REAL initialization owner (recorded parent selection,
    resolved lineage, inherited flavor catalog and its imports.json). The
    parent snapshot source is modeled (no network); every project file is the
    owner's own output."""
    from literate_ai.adapters.project_initialization import (
        FilesystemProjectInitializationAdapter,
    )
    from literate_ai.adapters.project_scaffold_placement import ScaffoldLayout
    from literate_ai.adapters.repository_catalogs import InheritedCatalogPlan
    from tests.support.fixtures_test_repository_updates import (
        fixture,
        flavor_item,
        origin,
    )

    selection, _root_node, child, lineage = fixture()
    item = flavor_item(child, "lang-python", "lang-python")
    catalogs = InheritedCatalogPlan(lineage, (item,))
    FilesystemProjectInitializationAdapter(
        standard_binding_provider=lambda: None,
        initialization_origin_provider=origin,
        repository_lineage_resolver=lambda _: lineage,
        repository_catalog_planner=lambda _: catalogs,
    ).initialize(
        target,
        empty=True,
        source_intelligence_provider="none",
        parent_selection=selection,
        flavor_selectors=("+python", "+macos"),
        _layout=ScaffoldLayout.LEGACY_ROOT_FIXTURE,
    )
    return lineage, catalogs, child


class _Parent(unittest.TestCase):
    """A legacy root WITH parents: a local catalog edit beside an upstream
    parent change (a clean three-way catalog merge)."""

    @classmethod
    def setUpClass(cls):
        temporary = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temporary.cleanup)
        cls.template = Path(temporary.name).resolve() / "template"
        cls.lineage, catalogs, cls.child = _parent_template(cls.template)
        from dataclasses import replace

        (item,) = catalogs.items
        cls.upstream = replace(
            catalogs,
            items=(
                replace(
                    item,
                    files=tuple(
                        replace(
                            file,
                            content=file.content.replace(b"\n", b"\n# Parent\n", 1),
                        )
                        if file.destination == _PARENT_FLAVOR
                        else file
                        for file in item.files
                    ),
                ),
            ),
        )

    def setUp(self):
        from tests.support.fixtures_test_repository_updates import origin

        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve() / "project"
        shutil.copytree(self.template, self.root)
        self.origin = origin()
        target = self.root / _PARENT_FLAVOR
        target.write_bytes(target.read_bytes() + b"\nLocal policy\n")
        self.lineages = {self.lineage.selection: self.lineage}
        self.provider = SimpleNamespace(
            update_blobs=lambda *_args: {},
            deadline_evidence={},
            list_remote_heads=lambda _url: (),
        )
        self.sources = ExitStack()
        self.addCleanup(self.sources.close)
        from unittest.mock import patch

        # The modeled parent snapshot source (no network): the owners'
        # resolver and catalog planner answer from these fixtures only.
        self.sources.enter_context(
            patch(
                "literate_ai.application.repository_lineage.resolve_repository_lineage",
                lambda selection, _provider: self.lineages[selection],
            )
        )
        self.sources.enter_context(
            patch(
                "literate_ai.adapters.repository_catalogs.plan_inherited_catalogs",
                lambda lineage, _provider: replace_lineage(self.upstream, lineage),
            )
        )

    def follow(self, revision):
        """Model a parent that also advertises ``revision`` (same project)."""
        from dataclasses import replace

        from literate_ai.contracts import (
            RepositoryLineage,
            RepositoryParentReference,
            RepositoryParentSelection,
        )

        child = replace(self.child, requested_revision=revision)
        selection = RepositoryParentSelection.inherit(
            (RepositoryParentReference(child.repository_url, revision),)
        )
        root_node = self.lineage.nodes[0]
        followed = RepositoryLineage(selection, (root_node, child), (child.identity,))
        self.lineages[selection] = followed
        return followed

    def step(self, **options):
        return content_step(origin_provider=lambda: self.origin, **options)

    def issue(self):
        return predecessor.metadata_predecessor(self.root, (_REFERENCE,))

    def planned(self, step, choices=None):
        value, _plan = self.issue()
        chain = (SimpleNamespace(owner="metadata", predecessor=value),)
        with content_inputs(
            choices or content_decisions(), None, provider=self.provider
        ):
            return step.plan_after(self.root, {}, chain)

    def apply_metadata(self):
        return LegacyFixture.apply_metadata(self)

    @staticmethod
    def bound(meta, choices=None):
        """The composer's update plan as a successor sees it: the reviewed
        content choices and the bound metadata step identity."""
        return {
            "content_decisions": choices or content_decisions(),
            "steps": [{"owner": "metadata", "plan_identity": meta["plan_identity"]}],
        }

    held = _Content.held


def replace_lineage(plan, lineage):
    from dataclasses import replace

    return replace(
        plan,
        lineage=lineage,
        items=tuple(replace(item, source=lineage.nodes[-1]) for item in plan.items),
    )


@unittest.skipUnless(os.name == "posix", "metadata owner fixture")
class ParentContentStepTests(_Parent):
    """The composite content (repository parents) planned by the REAL owners
    against the issued metadata predecessor and applied natively through ONE
    content journal. CURRENT-source parent fixture; not 1.3.1; not native."""

    def test_real_parent_plan_is_prospective_and_refused(self):
        """PLANNER-PRODUCED (not a manual mark): the predecessor-bound
        repository, framework and reparent selections are refused by every
        native mutating entry after the predecessor published, before any
        read or write."""
        from literate_ai.adapters.project_reparenting import (
            FilesystemRepositoryReparentAdapter,
        )
        from literate_ai.adapters.repository_updates import (
            FilesystemRepositoryUpdateAdapter,
        )

        self.follow("release-2")
        planned = self.planned(self.step(), content_decisions(follow_ref="release-2"))
        self.assertTrue(planned.applicable, planned.blockers)
        composite = planned.private
        self.assertIsNotNone(composite.follow)
        self.apply_metadata()
        before = census(self.root)
        for call in (
            lambda: FilesystemRepositoryUpdateAdapter().apply(
                self.root, composite.lineage
            ),
            lambda: apply_project_update(composite.framework, self.root),
            lambda: FilesystemRepositoryReparentAdapter().apply(
                self.root, composite.follow
            ),
            lambda: FilesystemRepositoryReparentAdapter.rollback_staged_update(
                self.root, composite.follow
            ),
        ):
            with self.subTest(call=call):
                with self.assertRaises(ProjectLayoutPlanError) as raised:
                    call()
                self.assertEqual(
                    raised.exception.code, "project.layout.prospective_apply"
                )
        self.assertEqual(census(self.root), before)

    def test_composite_effects_bind_catalog_provenance_framework_checkpoint(self):
        planned = self.planned(self.step())
        self.assertTrue(planned.applicable, planned.blockers)
        proofs = [row["proof"] for row in planned.effects]
        self.assertIn("catalog", proofs)
        self.assertIn("provenance", proofs)
        self.assertEqual(
            planned.effects[-1]["path"], "litai/.literate/update-bases.json"
        )
        # ONE checkpoint write: every path once.
        paths = [row["path"] for row in planned.effects]
        self.assertEqual(len(paths), len(set(paths)))
        catalog = next(row for row in planned.effects if row["proof"] == "catalog")
        self.assertEqual(catalog["path"], _PARENT_FLAVOR)
        # A clean merge keeps the pre-image mode: no explicit mode is bound.
        self.assertNotIn("mode", catalog)

    def test_prospective_composite_equals_native_after_metadata(self):
        from literate_ai.adapters.project_layout_composite_content import (
            plan_composite_content,
        )
        from literate_ai.adapters.project_update_journal import effect_rows

        planned = self.planned(self.step())
        self.apply_metadata()
        native = plan_composite_content(
            self.root,
            content_decisions(),
            None,
            provider=self.provider,
            origin_provider=lambda: self.origin,
            materialized_at=next(
                row["bound"]["materialized_at"]
                for row in planned.effects
                if row["proof"] == "provenance"
            ),
        )
        self.assertEqual(effect_rows(list(native.writes)), list(planned.effects))
        self.assertEqual(native.record(), planned.private.record())

    def test_follow_ref_is_bound_into_the_identity_and_journaled(self):
        followed = self.follow("release-2")
        plain = self.planned(self.step())
        planned = self.planned(
            self.step(validator=lambda root: None),
            content_decisions(follow_ref="release-2"),
        )
        self.assertTrue(planned.applicable, planned.blockers)
        self.assertNotEqual(plain.plan_identity, planned.plan_identity)
        lineage_rows = [row for row in planned.effects if row["proof"] == "lineage"]
        self.assertEqual(len(lineage_rows), 2)
        meta = self.apply_metadata()
        with (
            self.held(),
            content_inputs(
                content_decisions(follow_ref="release-2"), None, provider=self.provider
            ),
        ):
            self.step(validator=lambda root: None).apply_bound(
                self.root,
                planned.to_dict(),
                {},
                self.bound(meta, content_decisions(follow_ref="release-2")),
            )
        from literate_ai.adapters.repository_lineage import (
            FilesystemRepositoryLineageStore,
        )

        self.assertEqual(
            FilesystemRepositoryLineageStore(self.root).load(),
            (followed.selection, followed),
        )
        assert_effects_published(self, self.root, planned.effects)

    def test_unpin_of_a_moving_selector_is_refused_typed(self):
        planned = self.planned(self.step(), content_decisions(unpin=True))
        self.assertFalse(planned.applicable)
        self.assertEqual(
            planned.blockers[0]["code"], "repository_update.parent_not_pinned"
        )

    def test_take_upstream_must_name_a_planned_conflict(self):
        planned = self.planned(
            self.step(), content_decisions(take_upstream=(_PARENT_FLAVOR,))
        )
        self.assertFalse(planned.applicable)
        self.assertEqual(
            planned.blockers[0]["code"],
            "repository_update.take_upstream_not_conflict",
        )

    def test_record_work_items_is_refused_typed(self):
        planned = self.planned(
            self.step(), content_decisions(record_work_items=True, queue="q.md")
        )
        self.assertFalse(planned.applicable)
        self.assertEqual(
            planned.blockers[0]["code"], "project.layout.update_option_unsupported"
        )

    def test_composite_merges_through_one_journal(self):
        """Merge acceptance with an injected PASSING validator: after the
        metadata step alone the tree is partial (the framework owner has not
        moved framework docs), so the real validator cannot pass here; see
        ``test_real_validator_refusal_rolls_the_composite_back_exactly``."""
        step = self.step(validator=lambda root: None)
        planned = self.planned(step)
        meta = self.apply_metadata()
        with (
            self.held(),
            content_inputs(content_decisions(), None, provider=self.provider),
        ):
            result = step.apply_bound(
                self.root,
                planned.to_dict(),
                {},
                self.bound(meta),
            )
        self.assertIn(_PARENT_FLAVOR, result["applied"])
        merged = (self.root / _PARENT_FLAVOR).read_bytes()
        self.assertIn(b"# Parent", merged)
        self.assertTrue(merged.endswith(b"Local policy\n"))
        assert_effects_published(self, self.root, planned.effects)
        self.assertTrue(step.applied(self.root, planned.plan_identity))

    def test_real_validator_refusal_rolls_the_composite_back_exactly(self):
        """The REAL composite validator (no sync writes) refuses the partial
        metadata-only tree; the journal restores every pre-image exactly."""
        step = self.step()
        planned = self.planned(step)
        meta = self.apply_metadata()
        before = census(self.root)
        with (
            self.held(),
            content_inputs(content_decisions(), None, provider=self.provider),
        ):
            with self.assertRaises(ProjectLayoutPlanError) as raised:
                step.apply_bound(
                    self.root,
                    planned.to_dict(),
                    {},
                    self.bound(meta),
                )
        self.assertEqual(raised.exception.code, "project.layout.content_refused")
        self.assertIn("project.documentation_link_missing", raised.exception.message)
        self.assert_restored(before, planned.plan_identity)

    def assert_restored(self, before, identity):
        journal = journal_path(self.root, identity)
        prefix = journal.relative_to(self.root).as_posix()

        def outside(rows):
            # The journal is retained evidence. Nothing else is exempt: the
            # lineage writer's lock endpoint is the metadata owner's issued
            # node (present in ``before``) and must be EXACTLY unchanged.
            return {
                key: row
                for key, row in rows.items()
                if key != prefix and not key.startswith(prefix + "/")
            }

        self.assertEqual(outside(census(self.root)), outside(before))
        self.assertTrue(os.path.lexists(journal / "rolled-back"))

    def test_composite_validator_is_check_only_on_this_fixture(self):
        """PROVED on this fixture, not assumed: the composite validator leaves
        every node, mode and byte unchanged on the LEGACY tree (before
        containment) and on the CONTAINED tree (after the real metadata
        apply). Scope: provider "none"; configured CodeGraph policies are
        ``SourceIntelligenceGateTests``."""
        from literate_ai.adapters.project_layout_composite_content import (
            composite_validator,
        )

        assert_check_only(self, composite_validator)

    def test_validation_failure_restores_the_exact_composite_pre_images(self):
        def fail(root):
            raise ProjectUpdateError("project.validation_failed", "injected")

        step = self.step(validator=fail)
        planned = self.planned(step)
        meta = self.apply_metadata()
        before = census(self.root)
        with (
            self.held(),
            content_inputs(content_decisions(), None, provider=self.provider),
        ):
            with self.assertRaises(ProjectLayoutPlanError) as raised:
                step.apply_bound(
                    self.root,
                    planned.to_dict(),
                    {},
                    self.bound(meta),
                )
        self.assertEqual(raised.exception.code, "project.layout.content_refused")
        self.assert_restored(before, planned.plan_identity)


@unittest.skipUnless(os.name == "posix", "metadata owner fixture")
class LineageLockCustodyTests(_Parent):
    """The lineage writer's lock endpoint (``litai/.literate/repository-
    lineage.lock``) is the METADATA owner's issued L3 coordinate: its journal's
    recorded lock custody grants it, never its name. The composite opens it
    existing-only and proves the issued node and security before, while held
    and after release."""

    def prepared(self):
        step = self.step(validator=lambda root: None)
        planned = self.planned(step)
        meta = self.apply_metadata()
        return step, planned, meta

    def apply(self, step, planned, plan):
        with (
            self.held(),
            content_inputs(content_decisions(), None, provider=self.provider),
        ):
            return step.apply_bound(self.root, planned.to_dict(), {}, plan)

    def lock(self):
        from literate_ai.adapters.repository_lineage import _lineage_writer_lock_path

        return _lineage_writer_lock_path(self.root)

    def test_issued_lock_is_the_recorded_node_and_unchanged(self):
        step, planned, meta = self.prepared()
        lock = self.lock()
        before = lock.lstat()
        self.apply(step, planned, self.bound(meta))
        after = lock.lstat()
        self.assertEqual(
            (before.st_dev, before.st_ino, before.st_mode, before.st_size),
            (after.st_dev, after.st_ino, after.st_mode, after.st_size),
        )
        assert_effects_published(self, self.root, planned.effects)

    def test_replaced_lock_node_refuses_before_any_write(self):
        step, planned, meta = self.prepared()
        lock = self.lock()
        content = lock.read_bytes()
        # The issued node stays ALIVE (moved aside), so the substitute cannot
        # reuse its inode: same bytes and mode, a genuinely different node.
        aside = lock.with_name("issued-lineage-lock-aside")
        lock.rename(aside)
        lock.write_bytes(content)
        os.chmod(lock, stat.S_IMODE(aside.lstat().st_mode))
        issued, substitute = aside.lstat(), lock.lstat()
        self.assertNotEqual(
            (issued.st_dev, issued.st_ino), (substitute.st_dev, substitute.st_ino)
        )
        before = census(self.root)
        with self.assertRaises(ProjectLayoutPlanError) as raised:
            self.apply(step, planned, self.bound(meta))
        self.assertEqual(raised.exception.code, "project.layout.foreign_state")
        # Both nodes preserved exactly; nothing written, no journal.
        self.assertEqual(census(self.root), before)
        self.assertEqual(aside.lstat().st_ino, issued.st_ino)
        self.assertEqual(lock.lstat().st_ino, substitute.st_ino)
        self.assertEqual(lock.read_bytes(), content)
        self.assertEqual(aside.read_bytes(), content)
        self.assertFalse(
            os.path.lexists(journal_path(self.root, planned.plan_identity))
        )

    def test_removed_lock_is_never_created(self):
        step, planned, meta = self.prepared()
        self.lock().unlink()
        before = census(self.root)
        with self.assertRaises(ProjectLayoutPlanError) as raised:
            self.apply(step, planned, self.bound(meta))
        self.assertEqual(raised.exception.code, "project.layout.foreign_state")
        self.assertEqual(census(self.root), before)
        self.assertFalse(os.path.lexists(self.lock()))

    def test_unbound_metadata_custody_refuses(self):
        step, planned, _meta = self.prepared()
        before = census(self.root)
        with self.assertRaises(ProjectLayoutPlanError) as raised:
            self.apply(step, planned, {"content_decisions": content_decisions()})
        self.assertEqual(raised.exception.code, "project.layout.lineage_lock_unissued")
        self.assertEqual(census(self.root), before)


_CONTENT_PENDING = {
    "path": "litai/literate.project.json",
    "owner": "source intelligence",
    "reason": "not invoked inside the containment update (read-only "
    "authority); renewed by its owner afterwards",
    "renewal_command": "litai project source-intelligence sync",
}


def _configure_source_intelligence(root: Path, mode: str):
    """A CONFIGURED CodeGraph policy (the shape the S8 tests use) with the
    project-maintenance stage at ``mode``; the manifest is the project's own."""
    import json

    manifest = root / "literate.project.json"
    value = json.loads(manifest.read_bytes())
    stages = dict(value["source_intelligence"]["stages"])
    stages = {name: "off" for name in stages}
    stages["project-maintenance"] = mode
    value["source_intelligence"] = {
        **value["source_intelligence"],
        "provider_id": "codegraph-cli",
        "command": "codegraph",
        "minimum_version": "1.6.0",
        "artifact_path": ".codegraph/codegraph.db",
        "stages": stages,
    }
    manifest.write_bytes(json.dumps(value, indent=2).encode() + b"\n")


@unittest.skipUnless(os.name == "posix", "metadata owner fixture")
class SourceIntelligenceGateTests(_Parent):
    """CodeGraph policies inside the envelope: the provider is NEVER invoked
    by the content validators (neither ``sync`` nor ``check``, which stages
    shadow files and a cache lock under the project). A required policy is
    refused typed at PLAN time; a preferred one validates read-only and is
    reported pending renewal by its owner. CURRENT-source parent fixture."""

    def forbid_provider(self):
        from unittest.mock import patch

        def forbidden(*_args, **_kwargs):
            raise AssertionError("the source-intelligence provider was invoked")

        return patch(
            "literate_ai.adapters.project_validation."
            "CodeGraphProjectSourceIntelligence",
            forbidden,
        )

    def test_required_policy_is_refused_typed_at_plan_time(self):
        _configure_source_intelligence(self.root, "required")
        planned = self.planned(self.step())
        self.assertFalse(planned.applicable)
        self.assertEqual(
            planned.blockers[0]["code"], "project.layout.source_intelligence_unbound"
        )
        self.assertEqual(planned.effects, ())

    def test_preferred_policy_validators_never_invoke_the_provider(self):
        from literate_ai.adapters.project_layout_composite_content import (
            composite_validator,
        )
        from literate_ai.adapters.project_layout_content_step import _validator

        _configure_source_intelligence(self.root, "preferred")
        planned = self.planned(self.step())
        self.assertTrue(planned.applicable, planned.blockers)
        reports = []
        for phase in ("legacy", "contained"):
            if phase == "contained":
                self.apply_metadata()
            for validator in (_validator, composite_validator):
                before = census(self.root)
                with self.forbid_provider():
                    try:
                        reports.append(validator(self.root))
                    except AssertionError:
                        raise
                    except Exception as error:  # noqa: BLE001 - not the subject
                        reports.append(error)
                self.assertEqual(census(self.root), before, (phase, validator.__name__))
        statuses = [
            report["source_intelligence"]["status"]
            for report in reports
            if isinstance(report, dict)
        ]
        self.assertTrue(statuses)
        for status in statuses:
            self.assertEqual(status["state"], "unavailable")
            self.assertEqual(
                status["reason_code"],
                "project.source_intelligence_readonly_unsupported",
            )

    def test_preferred_policy_pending_renewal_is_bound_in_the_plan(self):
        """The pending renewal is a PLAN fact bound in the content identity
        (and equal in the native re-plan, which then applies)."""
        _configure_source_intelligence(self.root, "preferred")
        step = self.step(validator=lambda root: None)
        planned = self.planned(step)
        self.assertTrue(planned.applicable, planned.blockers)
        from literate_ai.adapters.project_layout_content_step import (
            _composite_identity,
        )

        self.assertNotEqual(
            planned.plan_identity,
            _composite_identity(
                planned.private, content_decisions(), planned.effects, ()
            ),
        )
        (row,) = planned.pending_qualification
        self.assertEqual(row, _CONTENT_PENDING)
        # The renewal command is a REAL command of the owner's parser.
        import shlex

        from literate_ai.adapters.project_layout_content_step import (
            SOURCE_INTELLIGENCE_RENEWAL,
        )
        from literate_ai.cli.dispatch import _parser

        words = shlex.split(SOURCE_INTELLIGENCE_RENEWAL)
        self.assertEqual(words[0], "litai")
        parsed = _parser().parse_args(words[1:])
        self.assertEqual(parsed.source_intelligence_command, "sync")
        meta = self.apply_metadata()
        with (
            self.forbid_provider(),
            self.held(),
            content_inputs(content_decisions(), None, provider=self.provider),
        ):
            step.apply_bound(self.root, planned.to_dict(), {}, self.bound(meta))
        assert_effects_published(self, self.root, planned.effects)

    def test_preferred_policy_pending_renewal_reaches_the_public_plan(self):
        from literate_ai.adapters import project_layout_update as composer

        _configure_source_intelligence(self.root, "preferred")
        with content_inputs(content_decisions(), None, provider=self.provider):
            plan = composer.plan_update_layout(
                self.root,
                _DECISIONS,
                steps=(composer.MetadataStep(), self.step()),
                content=content_decisions(),
            )
        rows = plan["pending_qualification"]
        # Core channel (2bf0ab861): after the two fixed rows, in step order,
        # and bound in the whole update plan identity.
        self.assertEqual(
            [row["owner"] for row in rows[:2]],
            ["test receipt", "documentation authority"],
        )
        self.assertEqual(rows[2:], [_CONTENT_PENDING])
        self.assertEqual(
            _content_row(plan)["pending_qualification"], [_CONTENT_PENDING]
        )


_STAMP = "2026-11-30T12:00:00+00:00"


class _PublicParent(_Parent):
    """The PUBLIC ``litai update`` front door (parser, layout stage, composer
    plan and its locked re-plan) on the parent fixture. The only seams are the
    modeled parent source (no network), the framework resource origin, and the
    fixture's initializing origin given to the REGISTERED content step (the
    fixture has no installed origin); every owner and the composer are real."""

    def invoke(self, *arguments):
        from unittest.mock import patch

        from literate_ai.adapters import project_layout_content_step as module
        from tests.critical.test_update_layout_cli import invoke

        registered = module.content_step
        with ExitStack() as stack:
            stack.enter_context(modeled_origin())
            stack.enter_context(
                patch(
                    "literate_ai.cli.project._repository_fetch_provider",
                    return_value=self.provider,
                )
            )
            stack.enter_context(
                patch.object(
                    module,
                    "content_step",
                    lambda: registered(origin_provider=lambda: self.origin),
                )
            )
            return invoke("update", str(self.root), *arguments)


@unittest.skipUnless(os.name == "posix", "metadata owner fixture")
class ParentPublicPathTests(_PublicParent):
    """Public-path counters for the composite content's bound inputs."""

    def plan(self, *extra):
        code, value = self.invoke("--rewrite-reference", _REFERENCE, *extra)
        self.assertIn(code, (0, 1), value)
        result = value["result"]
        content = next(
            row for row in result["layout"]["steps"] if row["owner"] == "content"
        )
        self.assertTrue(content["applicable"], content["blockers"])
        self.assertTrue(content["effects"])
        return result, content

    def test_rewrite_reference_with_content_effects_is_typed(self):
        """Counter (Codex): ``--rewrite-reference`` beside non-empty content
        rows (no ``kind``) is a typed plan, not a raw KeyError."""
        result, content = self.plan()
        self.assertTrue(any("kind" not in row for row in content["effects"]))
        self.assertEqual(result["mode"], "read-only-plan")
        self.assertIn("update_plan_identity", result)

    def reviewed(self):
        first, content = self.plan()
        stamp = first["provenance_time"]
        self.assertTrue(
            any(
                row.get("bound", {}).get("materialized_at") == stamp
                for row in content["effects"]
            )
        )
        apply = (
            "--rewrite-reference",
            _REFERENCE,
            "--apply",
            "--acknowledge",
            "--expect-plan",
            first["update_plan_identity"],
        )
        return first, content, stamp, apply

    def test_reviewed_provenance_time_reproduces_the_public_identity(self):
        """Counter (Codex, ea4157f37), FRONT DOOR: the instant is bound and
        REVIEWED. Separate plan invocations with the reviewed instant give the
        same identity, another instant another identity; the generated
        apply_command carries the exact reviewed values. A separate apply
        invocation WITHOUT it is a typed ``provenance_time_required`` naming the
        flag, with another instant a typed ``plan_stale`` naming that instant;
        no owner writes."""
        first, content, stamp, apply = self.reviewed()
        before = census(self.root)
        again, _content = self.plan("--provenance-time", stamp)
        self.assertEqual(again["update_plan_identity"], first["update_plan_identity"])
        other, _content = self.plan("--provenance-time", _STAMP)
        self.assertNotEqual(
            other["update_plan_identity"], first["update_plan_identity"]
        )
        self.assertIn("--provenance-time " + stamp, first["apply_command"])
        self.assertIn(
            "--expect-plan " + first["update_plan_identity"], first["apply_command"]
        )
        code, value = self.invoke(*apply)
        self.assertNotEqual(code, 0)
        self.assertEqual(
            value["error"]["code"], "project.layout.provenance_time_required"
        )
        self.assertIn("--provenance-time", value["error"]["message"])
        code, value = self.invoke(*apply, "--provenance-time", _STAMP)
        self.assertNotEqual(code, 0)
        self.assertEqual(value["error"]["code"], "project.layout.plan_stale")
        self.assertIn(_STAMP, value["error"]["message"])
        # Both refusals are the FRONT DOOR's, before the composer takes any
        # lock: the whole tree is unchanged.
        self.assertEqual(census(self.root), before)

    def test_reviewed_instant_passes_the_composers_locked_comparison(self):
        """Counter (Codex, ea4157f37), COMPOSER: a separate apply invocation
        with the exact reviewed instant passes the composer's locked
        whole-plan re-plan comparison; it then applies, or (while core's
        pending owners keep the default composition non-applicable) refuses
        ONLY as ``plan_blocked``. The former locked framework re-plan
        mismatch is repaired by core 45856eff3 (probe p-core2 at fa3782350:
        passes); a successful default PUBLIC apply is still OPEN."""
        first, content, stamp, apply = self.reviewed()
        code, value = self.invoke(*apply, "--provenance-time", stamp)
        if first["applicable"]:
            self.assertEqual(code, 0, value)
            self.assertEqual(value["result"]["status"], "applied", value)
        else:
            self.assertNotEqual(code, 0)
            self.assertEqual(
                value["error"]["code"], "project.layout.plan_blocked", value
            )
            self.assertFalse(os.path.lexists(self.root / "litai"))

    def test_preferred_policy_pending_renewal_reaches_the_public_result(self):
        """C1 on the PUBLIC front door: the content owner's bound renewal row
        reaches the public plan's ``pending_qualification``; every
        source-intelligence renewal in it (content's and the S8 output
        owner's) is the REAL parser command."""
        import shlex

        from literate_ai.cli.dispatch import _parser

        _configure_source_intelligence(self.root, "preferred")
        result, _content = self.plan()
        rows = result["layout"]["pending_qualification"]
        self.assertIn(_CONTENT_PENDING, rows)
        commands = {
            row["renewal_command"]
            for row in rows
            if "source-intelligence" in row["renewal_command"]
        }
        self.assertEqual(commands, {"litai project source-intelligence sync"})
        parsed = _parser().parse_args(shlex.split(commands.pop())[1:])
        self.assertEqual(parsed.source_intelligence_command, "sync")

    def test_invalid_provenance_time_is_refused_typed(self):
        for stamp in ("2026-11-30T12:00:00", "2026-11-30T13:00:00+01:00", "now"):
            with self.subTest(stamp=stamp):
                code, value = self.invoke(
                    "--rewrite-reference", _REFERENCE, "--provenance-time", stamp
                )
                self.assertNotEqual(code, 0)
                self.assertEqual(
                    value["error"]["code"], "project.layout.provenance_time_invalid"
                )


@unittest.skipUnless(os.name == "posix", "metadata owner fixture")
class ParentComposerJourneyTests(_Parent):
    """The composer's envelope (``plan_update_layout`` then
    ``apply_update_layout``, which RE-PLANS under L1/L2 and compares the WHOLE
    update plan identity) with the metadata and content owners, on the parent
    fixture. Composer seam: steps, audit and an injected passing validator
    (the real validator refuses this partial metadata-only tree; see
    ``test_real_validator_refusal_rolls_the_composite_back_exactly``)."""

    def steps(self):
        from literate_ai.adapters import project_layout_update as composer

        return (
            composer.MetadataStep(),
            self.step(validator=lambda root: None),
        )

    def run_envelope(self, plan_stamp, apply_stamp):
        from literate_ai.adapters import project_layout_update as composer

        steps = self.steps()
        with content_inputs(
            content_decisions(),
            None,
            provider=self.provider,
            provenance_time=plan_stamp,
        ):
            plan = composer.plan_update_layout(
                self.root, _DECISIONS, steps=steps, content=content_decisions()
            )
        self.assertTrue(plan["applicable"], plan["blockers"])
        before = census(self.root)
        with content_inputs(
            content_decisions(),
            None,
            provider=self.provider,
            provenance_time=apply_stamp,
        ):
            try:
                result = composer.apply_update_layout(
                    self.root,
                    plan["update_plan_identity"],
                    _DECISIONS,
                    steps=steps,
                    audit=_no_findings,
                    content=content_decisions(),
                )
            except ProjectLayoutPlanError as error:
                result = error
        return plan, before, result

    def test_unchanged_inputs_apply_through_the_locked_re_plan(self):
        plan, _before, result = self.run_envelope(_STAMP, _STAMP)
        self.assertIsInstance(result, dict, result)
        self.assertEqual(result["status"], "applied", result)
        merged = (self.root / _PARENT_FLAVOR).read_bytes()
        self.assertIn(b"# Parent", merged)
        self.assertTrue(merged.endswith(b"Local policy\n"))
        assert_effects_published(self, self.root, _content_row(plan)["effects"])

    def test_another_instant_is_plan_stale_before_any_write(self):
        """The composer's whole-plan comparison refuses another instant before
        any OWNER writes: no ``litai/`` placed. The composer's own L1/L2
        coordination endpoints exist from the first attempt on; a SECOND
        refused attempt leaves the whole tree exactly unchanged."""
        for attempt in (1, 2):
            _plan, before, result = self.run_envelope(
                _STAMP, "2026-11-30T12:00:01+00:00"
            )
            self.assertIsInstance(result, ProjectLayoutPlanError)
            self.assertEqual(result.code, "project.layout.plan_stale")
            self.assertFalse(os.path.lexists(self.root / "litai"))
            if attempt == 2:
                self.assertEqual(census(self.root), before)


@unittest.skipUnless(os.name == "posix", "metadata owner fixture")
@unittest.skipIf(_public_pending() is not None, str(_public_pending()))
class LegacyCompositeUpdateJourneyTests(_Parent):
    """PUBLIC ``litai update`` on a CURRENT-source legacy root WITH parents:
    the default composition contains the project and merges framework AND
    catalog content in one envelope; a validation failure compensates exactly.
    Skipped ONLY while core's ``PENDING_OWNERS`` blocks every legacy plan
    (static composer fact, see ``_public_pending``).

    The REAL catalog owner moves an imported item only while its CURRENT
    bytes are the recorded import (``catalog_item_blocked`` otherwise, as
    ``CatalogPredecessorTests`` and the continuation's own guard tests pin),
    so this journey keeps the imported catalog bytes current: the catalog
    side of the merge is the modeled parent's upstream change. The local
    edit sits beside it on a framework-owned file (``_Journey``'s
    coordinate), which the framework owner places and content preserves.
    The registered content step is bound to the fixture's initializing
    origin exactly as ``_PublicParent`` and ``LegacyRootUpdateJourneyTests``
    bind it (its default provider reads the installed origin, which this
    fixture does not model)."""

    EDITED = _Journey.EDITED

    def setUp(self):
        super().setUp()
        target = self.root / _PARENT_FLAVOR
        target.write_bytes((self.template / _PARENT_FLAVOR).read_bytes())
        edited = self.root / self.EDITED
        edited.write_bytes(edited.read_bytes() + _NOTE)

    def invoke(self, *arguments, validator=None):
        from unittest.mock import patch

        from literate_ai.adapters import project_layout_content_step as module
        from tests.critical.test_update_layout_cli import invoke

        registered = module.content_step
        with ExitStack() as stack:
            stack.enter_context(modeled_origin())
            stack.enter_context(
                patch(
                    "literate_ai.cli.project._repository_fetch_provider",
                    return_value=self.provider,
                )
            )
            stack.enter_context(
                patch.object(
                    module,
                    "content_step",
                    lambda: registered(origin_provider=lambda: self.origin),
                )
            )
            if validator is not None:
                stack.enter_context(
                    patch(
                        "literate_ai.adapters.project_layout_composite_content."
                        "composite_validator",
                        validator,
                    )
                )
            return invoke("update", str(self.root), *arguments)

    def plan(self):
        code, value = self.invoke("--rewrite-reference", _REFERENCE)
        self.assertEqual(code, 0, _bounded(value))
        self.assertIs(value["ok"], True, _bounded(value))
        result = value["result"]
        plan = result["layout"]
        self.assertTrue(plan["applicable"], _bounded(value))
        self.assertEqual(_content_row(plan)["owner"], "content")
        self.plan_result = result
        return result["update_plan_identity"], result["provenance_time"]

    def test_local_edit_to_an_imported_catalog_file_is_a_typed_refusal(self):
        """The ORIGINAL scenario of this journey, kept as an explicit oracle:
        a local edit to an IMPORTED catalog file (the inherited _Parent
        fixture's Local policy on the imported flavor) is not a supported
        three-way merge on the public legacy path. Under the existing owner
        contract the catalog owner refuses an imported item whose current
        bytes are not the recorded import, so the public plan is a typed,
        non-applicable refusal naming that file, and nothing is written."""
        import json

        target = self.root / _PARENT_FLAVOR
        target.write_bytes(target.read_bytes() + b"\nLocal policy\n")
        before = secure_census(self.root)
        code, value = self.invoke("--rewrite-reference", _REFERENCE)
        self.assertEqual(code, 1, value)
        plan = value["result"]["layout"]
        self.assertIs(plan["applicable"], False, plan)
        blockers = json.dumps(plan["blockers"], sort_keys=True)
        self.assertIn(_PARENT_FLAVOR, blockers)
        self.assertIn("current imported source bytes changed or unavailable", blockers)
        self.assertTrue(target.read_bytes().endswith(b"\nLocal policy\n"))
        self.assertEqual(secure_census(self.root), before)

    def test_public_update_merges_framework_and_catalog_and_rolls_back(self):
        identity, stamp = self.plan()
        # Core-16's canonical exact census (mode, inode, bytes, uid/gid/ACL);
        # only the reported non-recursive coordination rows and the retained
        # journals are exempt (the composer's retained evidence is never
        # deleted, so a raw walk can never equal ``before``).
        before = secure_census(self.root)

        def fail(root):
            raise ProjectUpdateError("project.validation_failed", "injected")

        code, value = self.invoke(
            "--rewrite-reference",
            _REFERENCE,
            "--apply",
            "--acknowledge",
            "--expect-plan",
            identity,
            "--provenance-time",
            stamp,
            validator=fail,
        )
        self.assertNotEqual(code, 0)
        self.assertEqual(value["result"]["status"], "compensated", value)
        from tests.critical.test_update_layout_compensation_census import (
            census_delta,
        )

        self.assertEqual(
            census_delta(self, self.root, before, value["result"]),
            [],
            "census differences outside the reported retained set",
        )
        # The compensation RETAINS its evidence (rolled-back journals and the
        # compensated envelope, never deleted; int7 chain coordinates), and
        # the next attempt's owners plan over it, so the plan reviewed BEFORE
        # the failed attempt is stale by contract (DESIGN §6.2 step 1): the
        # old identity refuses plan_stale with nothing written. Re-planned
        # under the SAME reviewed instant, a real owner closure differs (not
        # the instant); the fresh review then applies.
        reviewed = self.plan_result
        after_compensation = secure_census(self.root)
        code, value = self.invoke(
            "--rewrite-reference",
            _REFERENCE,
            "--apply",
            "--acknowledge",
            "--expect-plan",
            identity,
            "--provenance-time",
            stamp,
        )
        self.assertNotEqual(code, 0, value)
        self.assertEqual(value["error"]["code"], "project.layout.plan_stale", value)
        self.assertEqual(secure_census(self.root), after_compensation)
        code, value = self.invoke(
            "--rewrite-reference", _REFERENCE, "--provenance-time", stamp
        )
        # The compensation's own retained history (the compensated envelope,
        # the rolled-back journal and its preserved future) records moved
        # framework coordinates; admitted by its owners' decoders it is
        # history, never a resident consumer the content owner must retire.
        self.assertEqual(code, 0, _bounded(value))
        self.assertIs(value["result"]["layout"]["applicable"], True, _bounded(value))
        self.assertEqual(value["result"]["provenance_time"], stamp, _bounded(value))
        self.assertNotEqual(value["result"]["update_plan_identity"], identity)
        history = self.root / ".literate-layout-migration"
        self.assertTrue(
            any(name.startswith("compensated-update-") for name in os.listdir(history))
        )
        self.assertTrue(
            any(name.startswith("rolled-back-") for name in os.listdir(history))
        )
        changed = [
            old["owner"]
            for old, new in zip(
                reviewed["layout"]["steps"],
                value["result"]["layout"]["steps"],
                strict=True,
            )
            if old["owner"] == new["owner"] and old["closure"] != new["closure"]
        ]
        self.assertTrue(changed, "a stale plan names a changed owner closure")
        # Not nondeterminism: the same inputs and instant re-plan identically.
        code, again = self.invoke(
            "--rewrite-reference", _REFERENCE, "--provenance-time", stamp
        )
        self.assertEqual(code, 0, _bounded(again))
        self.assertEqual(
            again["result"]["update_plan_identity"],
            value["result"]["update_plan_identity"],
            changed,
        )
        self.assertEqual(secure_census(self.root), after_compensation)
        identity, stamp = self.plan()
        code, value = self.invoke(
            "--rewrite-reference",
            _REFERENCE,
            "--apply",
            "--acknowledge",
            "--expect-plan",
            identity,
            "--provenance-time",
            stamp,
        )
        self.assertEqual(code, 0, value)
        self.assertEqual(value["result"]["status"], "applied", value)
        merged = (self.root / "litai" / _PARENT_FLAVOR).read_bytes()
        self.assertIn(b"# Parent", merged)
        self.assertFalse(os.path.lexists(self.root / _PARENT_FLAVOR))
        local = (self.root / "litai" / self.EDITED).read_bytes()
        self.assertTrue(local.endswith(_NOTE))
        self.assertFalse(os.path.lexists(self.root / self.EDITED))


class CompositeProducerPairWiringTests(unittest.TestCase):
    """Codex #12b (gap d control): the composite (parented) content owner
    binds the SAME producer pairs as the contained owner: its bound native
    apply hands ``plan_composite_content`` exactly the pairs
    ``renewed_producer_records`` proves from the bound framework producer
    placement and renewal rows (current and renew alike), and its identity
    binds them (a different binding is a different identity)."""

    LOCK = "litai/samples/c/component.lock.json"
    AUDIT = "litai/samples/c/component.resolution-audit.host.json"

    def steps(self, action):
        before = {self.LOCK: "sha256:" + "a" * 64, self.AUDIT: "sha256:" + "b" * 64}
        after = (
            dict(before)
            if action == "current"
            else {self.LOCK: "sha256:" + "c" * 64, self.AUDIT: "sha256:" + "d" * 64}
        )
        producer = [
            {
                "kind": "placements",
                "row": {"owner": "original-component-producer", "destination": path},
            }
            for path in (self.LOCK, self.AUDIT)
        ]
        renewal = {
            "kind": "producer-renewal",
            "path": "litai/samples/c",
            "placed_by": "framework",
            "action": action,
            "outputs": [self.LOCK, self.AUDIT],
            "before": before,
            "after": after,
        }
        return [
            {"owner": "framework", "effects": producer},
            {"owner": "renewal", "effects": [renewal]},
        ]

    def test_bound_composite_apply_plans_with_the_bound_pairs(self):
        from unittest import mock

        from literate_ai.adapters import project_layout_composite_content as composite
        from literate_ai.adapters import project_layout_content_step as module

        class Planned(Exception):
            pass

        for action in ("current", "renew"):
            with self.subTest(action):
                steps = self.steps(action)
                expected = module.renewed_producer_records(steps)
                self.assertEqual(set(expected), {self.LOCK, self.AUDIT})
                seen = []

                def plan(*_args, seen=seen, **kwargs):
                    seen.append(kwargs.get("producer_renewals"))
                    raise Planned()

                step = module.content_step(origin_provider=lambda: None)
                with (
                    mock.patch.object(composite, "plan_composite_content", plan),
                    mock.patch.object(module, "_provider", lambda: object()),
                    self.assertRaises(Planned),
                ):
                    step._apply_composite(
                        Path("/nonexistent-root"),
                        {"effects": [], "plan_identity": "sha256:" + "0" * 64},
                        dict(module._DEFAULT_CHOICES),
                        None,
                        {"steps": steps},
                    )
                self.assertEqual(seen, [expected])

    def test_composite_identity_binds_the_pairs(self):
        from types import SimpleNamespace

        from literate_ai.adapters import project_layout_content_step as module

        composite = SimpleNamespace(record=lambda: {"schema": "x"})
        choices = dict(module._DEFAULT_CHOICES)
        unbound = module._composite_identity(composite, choices, [])
        current = module._composite_identity(
            composite,
            choices,
            [],
            renewals=module.renewed_producer_records(self.steps("current")),
        )
        renewed = module._composite_identity(
            composite,
            choices,
            [],
            renewals=module.renewed_producer_records(self.steps("renew")),
        )
        self.assertEqual(len({unbound, current, renewed}), 3)
        # No pairs bind nothing: the identity bytes are unchanged.
        self.assertEqual(
            module._composite_identity(composite, choices, [], renewals={}), unbound
        )


if __name__ == "__main__":
    unittest.main()

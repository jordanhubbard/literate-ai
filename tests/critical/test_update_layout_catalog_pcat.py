"""S6 P_cat: a NON-EMPTY catalog continuation in the update composer.

Evidence: CURRENT-source generated ``LEGACY_ROOT_FIXTURE`` initialized with a
real inherited imported Flavor (``flavors/lang-python``, recorded in the
``.literate/imports.json`` producer record), as
``tests.e2e.test_project_update_merge._initialize_catalog_project`` builds it.
NOT the published 1.3.1 fixtures, NOT native-platform qualification. The
initializing origin is modeled as the running initializer's (the framework
resource owner's boundary; see ``test_update_layout_framework_predecessor``).
"""

from __future__ import annotations

import json
import os
import stat
import unittest
from contextlib import contextmanager
from pathlib import Path
from unittest.mock import patch

from literate_ai.adapters import project_layout_framework_resources as resources
from literate_ai.adapters import project_layout_update as composer
from literate_ai.adapters.project_layout_catalog_step import catalog_step
from literate_ai.adapters.project_layout_framework_step import framework_step
from literate_ai.adapters.project_layout_planning import (
    ProjectLayoutPlanError,
    plan_contained_catalog_continuation,
)
from literate_ai.adapters.project_layout_predecessor import (
    normalize_owner_lock_inventory,
)
from literate_ai.adapters.project_scaffold_placement import ScaffoldLayout
from tests.critical.test_update_layout_framework_predecessor import _REFERENCE, commit

_DECISIONS = {"rewrite_reference": (_REFERENCE,)}
_ITEM = "flavors/lang-python"


@contextmanager
def modeled_origin():
    from tests.support.fixtures_test_repository_updates import origin

    with patch.object(resources, "_read_current_origin", return_value=origin()):
        yield


def _no_findings(*_args, **_kwargs):
    return ()


@unittest.skipUnless(os.name == "posix", "metadata owner fixture")
class CatalogPredecessorTests(unittest.TestCase):
    def setUp(self):
        from tests.e2e.test_project_update_merge import _initialize_catalog_project

        _initialize_catalog_project(self, ScaffoldLayout.LEGACY_ROOT_FIXTURE)
        self.root = self.root.resolve()
        # The helper adds a local edit; the imported bytes must be current.
        self.target.write_bytes(self.base)
        commit(self.root)
        self.manifest = (self.root / "literate.project.json").read_bytes()
        self.steps = (composer.MetadataStep(), catalog_step(), framework_step())

    def plan(self):
        with modeled_origin():
            return composer.plan_update_layout(self.root, _DECISIONS, steps=self.steps)

    def apply(self, plan, **options):
        options.setdefault("audit", _no_findings)
        with modeled_origin():
            return composer.apply_update_layout(
                self.root,
                plan["update_plan_identity"],
                _DECISIONS,
                steps=self.steps,
                **options,
            )

    def test_catalog_is_no_longer_a_pending_owner(self):
        self.assertNotIn("catalog", composer.PENDING_OWNERS)

    def test_catalog_issues_p_cat_and_framework_plans_against_it(self):
        with modeled_origin():
            with composer.planned_steps(self.root, _DECISIONS, self.steps) as planned:
                metadata, catalog, framework = planned
                self.assertTrue(catalog.applicable, catalog.blockers)
                value = catalog.predecessor
                self.assertEqual(value.owner, "catalog")
                self.assertIs(value.previous, metadata.predecessor)
                # The framework owner plans against the LATEST link (P_cat).
                self.assertIs(framework.predecessor.previous, value)
                self.assertTrue(framework.applicable, framework.blockers)
                # Copy model: placed coordinates are CREATED, sources REMOVED,
                # contained producer records REWRITTEN in place.
                self.assertIn(f"litai/{_ITEM}/flavor.md", value.created)
                self.assertIn(f"{_ITEM}/flavor.md", value.removed)
                self.assertIn("litai/.literate/imports.json", value.rewritten)
                self.assertEqual(value.created[f"litai/{_ITEM}"]["kind"], "directory")
                # The step's first effect binds the planned framework token of
                # the link creating ``litai`` (P_meta).
                token = catalog.effects[0]
                self.assertEqual(token["kind"], "framework-node")
                self.assertEqual(
                    token["token"]["planned"], metadata.predecessor.identity
                )
                self.assertEqual(
                    {
                        row["path"]
                        for row in catalog.effects
                        if row["kind"] == "placements"
                    },
                    {path for path in value.removed if path.startswith(_ITEM + "/")},
                )
        self.assertFalse((self.root / "litai").exists())

    def test_real_prospective_selections_refuse_at_the_writers(self):
        from literate_ai.adapters.project_layout_continuation import (
            apply_catalog_continuation,
        )
        from literate_ai.adapters.project_layout_framework_ingress import (
            close_observed_framework_selection,
            observe_existing_framework_authority,
        )
        from literate_ai.adapters.project_layout_framework_transaction import (
            apply_framework_authority,
        )
        from literate_ai.adapters.project_layout_planning import (
            observe_project_layout,
        )

        with modeled_origin():
            with composer.planned_steps(self.root, _DECISIONS, self.steps) as planned:
                p_meta, p_cat = planned[0].predecessor, planned[1].predecessor
                # The catalog owner's REAL prospective selection (not decoded).
                public, selection = plan_contained_catalog_continuation(
                    self.root, (), predecessor=p_meta
                )
                self.assertTrue(public["applicable"])
                with self.assertRaises(ProjectLayoutPlanError) as raised:
                    apply_catalog_continuation(selection, public["plan_identity"])
                self.assertEqual(
                    raised.exception.code, "project.layout.prospective_apply"
                )
                # The framework owner's REAL selection planned against P_cat.
                framework, chosen = observe_existing_framework_authority(
                    observe_project_layout(self.root, predecessor=p_cat)
                )
                try:
                    with self.assertRaises(ProjectLayoutPlanError) as raised:
                        apply_framework_authority(chosen, framework["plan_identity"])
                    self.assertEqual(
                        raised.exception.code, "project.layout.prospective_apply"
                    )
                finally:
                    close_observed_framework_selection(chosen)
        self.assertFalse((self.root / "litai").exists())
        self.assertEqual(
            (self.root / "literate.project.json").read_bytes(), self.manifest
        )

    def test_full_chain_applies_with_the_bound_catalog_journal(self):
        from literate_ai.adapters.project_layout_continuation import (
            _decode_intent,
            journal_path,
        )

        plan = self.plan()
        self.assertTrue(plan["applicable"], plan["blockers"])
        bound = plan["steps"][1]["plan_identity"]
        result = self.apply(plan)
        self.assertEqual(result["status"], "applied", result)
        self.assertEqual(
            [row["owner"] for row in result["steps"]],
            ["metadata", "catalog", "framework"],
        )
        journal, intent = _decode_intent(self.root, bound)
        self.assertEqual(journal, journal_path(self.root, bound))
        self.assertEqual(
            intent["schema"],
            "literate-ai/project-layout-catalog-continuation-journal@3",
        )
        self.assertEqual(intent["bound"]["plan_identity"], bound)
        native = intent["plan"]["plan_identity"]
        self.assertNotEqual(native, bound)
        self.assertFalse(journal_path(self.root, native).exists())
        self.assertTrue((journal / "completed").is_file())
        self.assertEqual(
            (self.root / "litai" / _ITEM / "flavor.md").read_bytes(), self.base
        )
        self.assertFalse((self.root / _ITEM / "flavor.md").exists())
        imports = json.loads((self.root / "litai/.literate/imports.json").read_bytes())
        self.assertIn(
            f"litai/{_ITEM}/flavor.md",
            {row["path"] for item in imports["imports"] for row in item["files"]},
        )

    def test_changed_imported_source_after_metadata_refuses_at_catalog(self):
        plan = self.plan()
        source = self.root / _ITEM / "flavor.md"

        def change(step):
            if step == "metadata":
                source.write_bytes(source.read_bytes() + b"\nchanged\n")

        result = self.apply(plan, after_step=change)
        self.assertEqual(result["status"], "compensated", result)
        self.assertEqual(result["error"]["code"], "project.layout.closure_changed")
        self.assertEqual(
            result["compensation"],
            [
                {"owner": "framework", "status": "refused_before_write"},
                {"owner": "catalog", "status": "refused_before_write"},
                {"owner": "metadata", "status": "compensated"},
            ],
        )
        self.assertEqual(
            (self.root / "literate.project.json").read_bytes(), self.manifest
        )
        self.assertFalse((self.root / "litai").exists())

    def test_forged_bound_step_refuses_before_the_catalog_journal(self):
        from literate_ai.adapters.project_layout_continuation import (
            apply_catalog_continuation,
        )
        from literate_ai.adapters.project_layout_framework_step import (
            _metadata_admissions,
        )
        from literate_ai.adapters.project_layout_migration import (
            apply_legacy_layout_migration,
        )
        from literate_ai.adapters.project_layout_predecessor import (
            metadata_predecessor,
        )
        from literate_ai.projects import ProjectConfigurationStore

        _value, metadata = metadata_predecessor(self.root, (_REFERENCE,))
        apply_legacy_layout_migration(
            self.root,
            metadata["plan_identity"],
            acknowledge=True,
            references=(_REFERENCE,),
            place_forward_skills=False,
        )
        options = _metadata_admissions(self.root, metadata["plan_identity"])
        with ProjectConfigurationStore.layout_lock(self.root):
            public, selection = plan_contained_catalog_continuation(
                self.root, (), lock_custody=options["lock_custody"]
            )
            self.assertTrue(public["applicable"])
            # The lock-normalized native plan carries no owner-lock row.
            self.assertFalse([row for row in public["held"] if row["identity"] is None])
            for forged in (
                {
                    "plan_identity": "sha256:" + "0" * 64,
                    "framework_node": {"planned": "sha256:" + "1" * 64, "mode": 0o755},
                },
                {"plan_identity": public["plan_identity"], "framework_node": None},
            ):
                with self.subTest(forged=forged):
                    with self.assertRaises(ProjectLayoutPlanError):
                        apply_catalog_continuation(
                            selection, public["plan_identity"], bound=forged
                        )
        self.assertFalse(
            [
                name
                for name in os.listdir(self.root / "litai/.literate")
                if name.startswith("catalog-placement-")
            ]
        )
        self.assertTrue((self.root / _ITEM / "flavor.md").is_file())

    def test_audit_failure_compensates_framework_catalog_then_metadata(self):
        # G8 / design §7.2: the metadata rollback admits the framework's and
        # the catalog's RETAINED rolled-back journals (and their recorded
        # coordination/scaffolding) only through each owner's canonical
        # decoder bound to the composer's step identity.
        plan = self.plan()
        result = self.apply(plan, audit=lambda *a, **k: ("residue",))
        self.assertEqual(result["status"], "compensated", result)
        self.assertEqual(
            [row["owner"] for row in result["compensation"]],
            ["framework", "catalog", "metadata"],
        )
        self.assertEqual(
            (self.root / "literate.project.json").read_bytes(), self.manifest
        )
        self.assertEqual((self.root / _ITEM / "flavor.md").read_bytes(), self.base)
        self.assertFalse((self.root / "litai").exists())

    def test_invalidated_retained_layout_input_is_a_typed_currentness_refusal(self):
        # Codex c10 trace: an owner input invalidated after issue (the
        # retained-layout resolver raising its internal error inside
        # P_meta.current) surfaces at the predecessor currentness boundary as
        # the typed public layout refusal, cause preserved; never raw.
        from literate_ai.adapters import project_layout_migration as metadata
        from literate_ai.adapters.project_layout_predecessor import (
            metadata_predecessor,
        )
        from literate_ai.adapters.retained_layout import RetainedLayoutError

        value, _plan = metadata_predecessor(self.root, (_REFERENCE,))
        value.require_current()

        def invalid(_root):
            raise RetainedLayoutError("recorded implementation was redirected")

        with patch.object(metadata, "plan_project_layout", invalid):
            with self.assertRaises(ProjectLayoutPlanError) as raised:
                value.require_current()
        self.assertEqual(raised.exception.code, "project.layout.plan_stale")
        self.assertIsInstance(raised.exception.__cause__, RetainedLayoutError)

    def test_residue_member_disappearing_at_close_refuses(self):
        # Codex closing counter: the framework residue's CLOSING membership is
        # the actual journal listing only; a validated marker that disappears
        # after validation (before the closing check) refuses the metadata
        # rollback instead of being masked by the expected names.
        from literate_ai.adapters import project_layout_framework_transaction as tx

        original_witness = tx.marker_witness
        removed = []

        def vanish(journal, intent, name):
            value = original_witness(journal, intent, name)
            if name == "rolled-back" and not removed:
                aside = self.root.parent / "rolled-back-aside"
                os.rename(journal / name, aside)
                removed.append(aside)
            return value

        metadata = self.steps[0]
        compensate_after = metadata.compensate_after

        def guarded(root, identity, successors):
            with patch.object(tx, "marker_witness", vanish):
                return compensate_after(root, identity, successors)

        plan = self.plan()
        with patch.object(metadata, "compensate_after", guarded):
            result = self.apply(plan, audit=lambda *a, **k: ("residue",))
        self.assertTrue(removed)
        self.assertEqual(result["status"], "recovery_required", result)
        self.assertEqual(
            result["compensation"][-1]["owner"], "metadata", result["compensation"]
        )
        self.assertEqual(result["compensation"][-1]["status"], "recovery_required")
        self.assertTrue((self.root / "litai").exists())

    def test_same_bytes_catalog_control_substitution_refuses(self):
        # Codex counter (framework v4 pattern): a same-bytes, same-policy
        # substitute of the v3 ``completed`` marker or ``intent.json`` is
        # ANOTHER native node and refuses at the canonical readers (archive
        # and journal guard); the originals restored by node are accepted.
        from literate_ai.adapters.project_layout_continuation import (
            _decode_intent,
            _guard_journal,
            journal_path,
        )
        from literate_ai.adapters.project_layout_native_security import (
            native_security_identity,
        )

        plan = self.plan()
        bound = plan["steps"][1]["plan_identity"]
        self.assertEqual(self.apply(plan)["status"], "applied")
        journal = journal_path(self.root, bound)
        step = self.steps[1]
        for name in ("completed", "intent.json"):
            with self.subTest(name=name):
                control = journal / name
                data, original = control.read_bytes(), control.stat()
                aside = self.root.parent / ("original-" + name)
                os.rename(control, aside)  # keep the original node alive
                descriptor = os.open(
                    control, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600
                )
                try:
                    os.write(descriptor, data)
                finally:
                    os.close(descriptor)
                self.assertNotEqual(control.stat().st_ino, original.st_ino)
                self.assertEqual(
                    native_security_identity(control), native_security_identity(aside)
                )
                with self.assertRaises(ProjectLayoutPlanError) as raised:
                    step.archive(self.root, bound)
                self.assertEqual(
                    raised.exception.code, "project.layout.recovery_conflict"
                )
                _journal, intent = _decode_intent(self.root, bound)
                with self.assertRaises(ProjectLayoutPlanError):
                    _guard_journal(self.root, journal, intent)
                os.rename(control, self.root.parent / ("substitute-" + name))
                os.rename(aside, control)
        self.assertTrue(step.archive(self.root, bound)["retained"])

    def test_staged_payload_substitution_refuses_before_publication(self):
        # Codex G8 file-substitution family: the staged payload's witness is
        # its CREATING descriptor's; a same-bytes, same-mode substitute placed
        # at the staging path afterwards is another node and is refused
        # before publication, for BOTH owners (catalog, then framework).
        from literate_ai.adapters import project_layout_filesystem as common

        original = common.write_secured_copy
        for prefix in (".catalog-placement-", ".framework-placement-"):
            with self.subTest(owner=prefix):
                self.setUp()
                substituted = []

                def substitute(
                    path, content, mode, wanted=None, prefix=prefix, seen=substituted
                ):
                    witness = original(path, content, mode, wanted)
                    if not seen and path.parent.parent.name.startswith(prefix):
                        aside = path.with_name(path.name + ".original")
                        os.rename(path, aside)  # keep the original node alive
                        descriptor = os.open(
                            path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode
                        )
                        try:
                            os.write(descriptor, content)
                        finally:
                            os.close(descriptor)
                        seen.append((path, path.stat().st_ino))
                    return witness

                plan = self.plan()
                with patch.object(common, "write_secured_copy", substitute):
                    result = self.apply(plan)
                self.assertTrue(substituted)
                self.assertNotEqual(result["status"], "applied", result)
                inode = substituted[0][1]
                published = (
                    [
                        path
                        for path in (self.root / "litai").rglob("*")
                        if path.is_file() and path.stat().st_ino == inode
                    ]
                    if (self.root / "litai").exists()
                    else []
                )
                self.assertFalse(
                    [p for p in published if ".literate" not in p.parts], published
                )

    def _stage_swap_counter(self, prefix, arm):
        """Real substitution of an owner's top stage (core-15 Codex leads):
        the stage path is renamed outside and a FOREIGN 0700 stage with
        pre-made 0700 areas is installed, so that any path-based staged write
        would land in it. ``arm(swap)`` decides WHEN. Returns the outcome."""
        from literate_ai.adapters import project_layout_filesystem as common

        record = {}

        def swap():
            held = [root for root, _fds in common._HELD_STAGE.get()]
            if record or len(held) != 1 or not held[0].name.startswith(prefix):
                return
            stage = held[0]
            original = self.root.parent / f"original{prefix}"
            record.update(stage=stage, original=original)
            os.rename(stage, original)
            stage.mkdir(mode=0o700)
            for area in os.listdir(original):
                (stage / area).mkdir(mode=0o700)
            record["foreign"] = self._foreign_snapshot(stage)
            record["original_members"] = sorted(os.listdir(original))

        plan = self.plan()
        with arm(swap):
            try:
                record["result"] = self.apply(plan)
            except Exception as error:  # the outcome is asserted below
                record["error"] = error
        return record

    @staticmethod
    def _foreign_snapshot(stage):
        """Inode, mode and complete native security of the foreign stage and
        each foreign area: a chmod or ACL side effect is a difference."""
        from literate_ai.adapters.project_layout_native_security import (
            native_security_identity,
        )

        return {
            str(path.relative_to(stage)): (
                path.lstat().st_ino,
                stat.S_IMODE(path.lstat().st_mode),
                native_security_identity(path),
            )
            for path in [stage, *stage.iterdir()]
        }

    def _assert_stage_swap_refused(self, record):
        outcome = record.get("result")
        if outcome is not None:
            self.assertNotEqual(outcome.get("status"), "applied", outcome)
        text = repr(record.get("error")) + repr(outcome)
        self.assertIn("project.layout.directory_creation_unproved", text)
        self._assert_stage_preserved(record)

    def _assert_stage_preserved(self, record):
        self.assertIn("stage", record, "the substitution was never injected")
        stage = record["stage"]
        # The foreign stage and every foreign area are untouched (empty).
        self.assertEqual(self._foreign_snapshot(stage), record["foreign"])
        for area in stage.iterdir():
            self.assertEqual(os.listdir(area), [], area)
        # The owner's original stage is preserved with its areas.
        self.assertTrue(record["original"].is_dir())
        self.assertTrue(
            set(record["original_members"]) <= set(os.listdir(record["original"]))
        )

    def test_stage_swapped_after_the_helper_returns_is_never_written(self):
        from contextlib import contextmanager

        from literate_ai.adapters import project_layout_filesystem as common

        real = common.hold_witnessed_staging
        for prefix in (".catalog-placement-", ".framework-placement-"):
            with self.subTest(owner=prefix):
                self.setUp()

                @contextmanager
                def arm(swap, real=real):
                    @contextmanager
                    def holding(*arguments, **keywords):
                        with real(*arguments, **keywords) as value:
                            swap()
                            yield value

                    with patch.object(common, "hold_witnessed_staging", holding):
                        yield

                self._assert_stage_swap_refused(self._stage_swap_counter(prefix, arm))

    def test_stage_swapped_at_the_first_source_read_is_never_written(self):
        # Codex lead: the replacement is injected in the FIRST source read
        # AFTER the initial stage binding, before the first payload open.
        from contextlib import contextmanager

        from literate_ai.adapters import project_layout_migration as migration

        real = migration._file
        for prefix in (".catalog-placement-", ".framework-placement-"):
            with self.subTest(owner=prefix):
                self.setUp()

                @contextmanager
                def arm(swap, real=real):
                    def reading(path):
                        swap()
                        return real(path)

                    with patch.object(migration, "_file", reading):
                        yield

                self._assert_stage_swap_refused(self._stage_swap_counter(prefix, arm))

    def test_stage_swapped_at_journal_metadata_capture_is_never_published(self):
        # Codex lead: the swap is injected while the intent's journal metadata
        # is assembled (after the last stage binding). The journal node is the
        # HELD stage's creation witness, so the strict native publication
        # refuses the foreign stage, which is left unchanged.
        from contextlib import contextmanager

        from literate_ai.adapters import project_layout_continuation as catalog
        from literate_ai.adapters import project_layout_framework_transaction as tx

        for prefix, module, name in (
            (".catalog-placement-", catalog, "_source_coordination"),
            (".framework-placement-", tx, "_creation_witnesses"),
        ):
            with self.subTest(owner=prefix):
                self.setUp()

                @contextmanager
                def arm(swap, module=module, name=name):
                    real = getattr(module, name)

                    def capturing(*arguments, **keywords):
                        swap()
                        return real(*arguments, **keywords)

                    with patch.object(module, name, capturing):
                        yield

                record = self._stage_swap_counter(prefix, arm)
                # Preservation (foreign inode/mode/security, empty areas,
                # original kept), then the EXACT structured refusal below.
                self._assert_stage_preserved(record)
                # The EXACT refusal (probe c15-probe-metadata-codes): no
                # exception escapes; the strict publication refuses the
                # substituted stage (``retained.publication.stage-changed``),
                # the swapped owner refuses before any write, and the metadata
                # compensation keeps the foreign stage (recovery_conflict).
                self.assertNotIn("error", record)
                result = record["result"]
                self.assertEqual(result["status"], "recovery_required")
                self.assertEqual(
                    result["error"],
                    {
                        "code": "project.layout.update_failed",
                        "message": "retained.publication.stage-changed",
                    },
                )
                metadata = {
                    "owner": "metadata",
                    "status": "recovery_required",
                    "error": "project.layout.recovery_conflict",
                }
                steps, compensation = {
                    ".catalog-placement-": (
                        [{"owner": "metadata", "status": "applied"}],
                        [
                            {"owner": "framework", "status": "refused_before_write"},
                            {"owner": "catalog", "status": "refused_before_write"},
                            metadata,
                        ],
                    ),
                    ".framework-placement-": (
                        [
                            {"owner": "metadata", "status": "applied"},
                            {"owner": "catalog", "status": "applied"},
                        ],
                        [
                            {"owner": "framework", "status": "refused_before_write"},
                            {"owner": "catalog", "status": "compensated"},
                            metadata,
                        ],
                    ),
                }[prefix]
                self.assertEqual(result["steps"], steps)
                self.assertEqual(result["compensation"], compensation)


@unittest.skipUnless(os.name == "posix", "metadata owner fixture")
class CompletedCatalogPrefixTests(CatalogPredecessorTests):
    """int8 PARTIAL PREFIX: metadata, then the REAL catalog owner applied
    ALONE (a prior development ladder; its standalone journal is the
    witnessed v3 record with ``bound`` null). The catalog owner ISSUES an
    APPLIED link for its completed journal through its own decoder; the
    metadata guard overlays exactly that journal's after-images; the
    framework owner plans over it and the bound apply completes. Changed
    after-image, foreign journal and changed security refuse typed with
    nothing written. CURRENT-source fixture, DEV; NOT published 1.3.1."""

    def _catalog_prefix(self):
        from literate_ai.adapters.project_layout_catalog_step import _plan
        from literate_ai.adapters.project_layout_continuation import (
            apply_catalog_continuation,
        )
        from literate_ai.adapters.project_layout_framework_step import (
            _metadata_admissions,
        )
        from literate_ai.adapters.project_layout_migration import (
            apply_legacy_layout_migration,
        )
        from literate_ai.adapters.project_layout_predecessor import (
            metadata_predecessor,
        )
        from literate_ai.projects import ProjectConfigurationStore

        _value, meta = metadata_predecessor(self.root, _DECISIONS["rewrite_reference"])
        apply_legacy_layout_migration(
            self.root,
            meta["plan_identity"],
            acknowledge=True,
            references=_DECISIONS["rewrite_reference"],
            place_forward_skills=False,
        )
        options = _metadata_admissions(self.root, meta["plan_identity"])
        with modeled_origin(), ProjectConfigurationStore.layout_lock(self.root):
            public, selection, _references = _plan(
                self.root, _DECISIONS, lock_custody=options["lock_custody"]
            )
            result = apply_catalog_continuation(selection, public["plan_identity"])
        return meta, public, Path(result["journal"])

    def prefix_plan(self):
        with modeled_origin():
            return composer.plan_update_layout(self.root, {}, steps=self.steps)

    def test_completed_catalog_prefix_resumes_and_completes(self):
        from literate_ai.adapters.project_layout_migration import (
            completed_metadata_placement,
        )

        meta, public, journal = self._catalog_prefix()
        node = journal.lstat().st_ino
        intent = json.loads((journal / "intent.json").read_bytes())
        self.assertEqual(
            intent["schema"],
            "literate-ai/project-layout-catalog-continuation-journal@3",
        )
        self.assertIsNone(intent["bound"])
        custody = completed_metadata_placement(self.root)
        self.assertEqual(custody["plan_identity"], meta["plan_identity"])
        self.assertEqual(
            custody["completed_successors"]["catalog"]["plan_identity"],
            public["plan_identity"],
        )
        plan = self.prefix_plan()
        self.assertEqual(plan["state"], composer.PARTIAL)
        self.assertTrue(plan["applicable"], plan["blockers"])
        kinds = [[row["kind"] for row in step["effects"]] for step in plan["steps"]]
        self.assertEqual(kinds[0], ["already-applied"])
        self.assertEqual(kinds[1], ["already-applied"])
        self.assertEqual(plan["steps"][1]["plan_identity"], public["plan_identity"])
        with modeled_origin():
            result = composer.apply_update_layout(
                self.root,
                plan["update_plan_identity"],
                {},
                steps=self.steps,
                audit=_no_findings,
            )
        self.assertEqual(result["status"], "applied", result)
        self.assertIn(
            {"owner": "catalog", "status": "already-applied"}, result["steps"]
        )
        self.assertEqual(journal.lstat().st_ino, node)
        self.assertEqual(
            (self.root / "litai" / _ITEM / "flavor.md").read_bytes(), self.base
        )

    def test_completed_catalog_and_framework_prefix_resumes_and_completes(self):
        """COMBINED prefix (Codex int8): metadata, catalog, then the REAL
        framework owner applied ALONE over both. Both completed journals issue
        APPLIED links in order; the metadata guard overlays both (ordered
        node/hash continuation where their write sets meet); the apply
        completes with neither re-applied."""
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
        from literate_ai.adapters.project_layout_migration import (
            completed_metadata_placement,
        )
        from literate_ai.projects import ProjectConfigurationStore

        meta, public, catalog_journal = self._catalog_prefix()
        options = _metadata_admissions(self.root, meta["plan_identity"])
        with modeled_origin(), ProjectConfigurationStore.layout_lock(self.root):
            framework, selected = read_existing_framework_authority(
                self.root, **options
            )
            try:
                self.assertTrue(framework["applicable"], framework["required_owners"])
                result = apply_framework_authority(
                    selected, framework["plan_identity"], **options
                )
            finally:
                close_observed_framework_selection(selected)
        framework_journal = Path(result["journal"])
        nodes = (catalog_journal.lstat().st_ino, framework_journal.lstat().st_ino)
        with modeled_origin():
            custody = completed_metadata_placement(self.root)
        self.assertEqual(
            sorted(custody["completed_successors"]), ["catalog", "framework"]
        )
        plan = self.prefix_plan()
        self.assertEqual(plan["state"], composer.PARTIAL)
        self.assertTrue(plan["applicable"], plan["blockers"])
        self.assertEqual(
            [[row["kind"] for row in step["effects"]] for step in plan["steps"]],
            [["already-applied"]] * 3,
        )
        with modeled_origin():
            applied = composer.apply_update_layout(
                self.root,
                plan["update_plan_identity"],
                {},
                steps=self.steps,
                audit=_no_findings,
            )
        self.assertEqual(applied["status"], "applied", applied)
        self.assertEqual(
            (catalog_journal.lstat().st_ino, framework_journal.lstat().st_ino), nodes
        )

    def _renewal_steps(self):
        """The default order through the renewal owner (metadata, catalog,
        framework, renewal): the renewal step must NOT re-plan an applied
        catalog prospectively (int9 catalog-only prefix)."""
        from literate_ai.adapters.project_layout_renewal_step import renewal_step

        return (*self.steps, renewal_step())

    def test_completed_catalog_only_prefix_under_default_steps(self):
        """int9: catalog-ONLY completed prefix (framework NOT applied) under
        the default step order. The renewal owner takes the applied catalog's
        rows natively from its placed journal (``native_renewal_rows`` catalog
        branch) and plans only the framework prospectively; the bound apply
        re-derives the same rows and completes. The catalog journal keeps its
        node and nothing is re-applied."""
        from literate_ai.adapters import project_layout_renewal_step as renewal

        _meta, public, journal = self._catalog_prefix()
        node = journal.lstat().st_ino
        steps = self._renewal_steps()
        with modeled_origin():
            plan = composer.plan_update_layout(self.root, {}, steps=steps)
        self.assertEqual(plan["state"], composer.PARTIAL)
        self.assertTrue(plan["applicable"], plan["blockers"])
        owners = [step["owner"] for step in plan["steps"]]
        self.assertEqual(owners, ["metadata", "catalog", "framework", "renewal"])
        self.assertEqual(
            [row["kind"] for row in plan["steps"][1]["effects"]], ["already-applied"]
        )
        self.assertNotEqual(
            [row["kind"] for row in plan["steps"][2]["effects"]], ["already-applied"]
        )
        native, _prepared = renewal.native_renewal_rows(
            self.root, None, public["plan_identity"]
        )
        catalog_rows = [
            row
            for row in plan["steps"][3]["effects"]
            if row.get("placed_by") == "catalog"
        ]
        self.assertEqual(catalog_rows, native)
        with modeled_origin():
            result = composer.apply_update_layout(
                self.root,
                plan["update_plan_identity"],
                {},
                steps=steps,
                audit=_no_findings,
            )
        self.assertEqual(result["status"], "applied", result)
        self.assertIn(
            {"owner": "catalog", "status": "already-applied"}, result["steps"]
        )
        self.assertEqual(journal.lstat().st_ino, node)

    def test_catalog_only_prefix_renewal_refuses_changed_catalog_journal(self):
        """Negative: the native catalog rows are read ONLY through the catalog
        owner's decoder; a same-bytes foreign copy of its journal (new node)
        refuses typed at plan and apply under the default order, with the
        census unchanged."""
        import shutil

        def tamper(journal):
            aside = self.root / ".foreign-aside"
            os.rename(journal, aside)
            shutil.copytree(aside, journal, symlinks=True)

        self._refuses(tamper, steps=self._renewal_steps())

    def test_catalog_only_native_rows_refuse_unissued_identity(self):
        """Negative (owner level): native catalog renewal rows are decoded only
        for the catalog owner's OWN completed journal identity; an identity no
        catalog journal binds refuses typed."""
        from literate_ai.adapters import project_layout_continuation as continuation
        from literate_ai.adapters import project_layout_renewal_step as renewal

        _meta, public, journal = self._catalog_prefix()
        parent, intent = continuation._decode_intent(self.root, public["plan_identity"])
        self.assertTrue(continuation.marker_present(parent, intent, "completed"))
        with self.assertRaises(ProjectLayoutPlanError) as raised:
            renewal.native_renewal_rows(self.root, None, "sha256:" + "0" * 64)
        self.assertTrue(raised.exception.code.startswith("project.layout."))

    def _refuses(self, tamper, steps=None):
        from tests.critical.test_update_layout_compensation_census import (
            secure_census,
        )

        steps = self.steps if steps is None else steps
        _meta, _public, journal = self._catalog_prefix()
        with modeled_origin():
            plan = composer.plan_update_layout(self.root, {}, steps=steps)
        self.assertTrue(plan["applicable"], plan["blockers"])
        tamper(journal)
        after = secure_census(self.root)
        with self.assertRaises(ProjectLayoutPlanError) as raised:
            with modeled_origin():
                composer.plan_update_layout(self.root, {}, steps=steps)
        self.assertEqual(raised.exception.code, "project.layout.recovery_conflict")
        with self.assertRaises(ProjectLayoutPlanError) as raised:
            with modeled_origin():
                composer.apply_update_layout(
                    self.root,
                    plan["update_plan_identity"],
                    {},
                    steps=steps,
                    audit=_no_findings,
                )
        self.assertIn(
            raised.exception.code,
            {"project.layout.recovery_conflict", "project.layout.plan_stale"},
        )
        self.assertEqual(secure_census(self.root), after)

    def test_changed_catalog_after_image_refuses(self):
        def tamper(_journal):
            target = self.root / "litai" / _ITEM / "flavor.md"
            mode = target.stat().st_mode
            target.chmod(0o600)
            target.write_bytes(target.read_bytes() + b"\nchanged\n")
            target.chmod(stat.S_IMODE(mode))

        self._refuses(tamper)

    def test_foreign_catalog_journal_refuses(self):
        import shutil

        def tamper(journal):
            aside = self.root / ".foreign-aside"
            os.rename(journal, aside)
            shutil.copytree(aside, journal, symlinks=True)

        self._refuses(tamper)

    def test_changed_catalog_journal_mode_refuses(self):
        def tamper(journal):
            area = journal / "history"
            area.chmod(stat.S_IMODE(area.stat().st_mode) ^ 0o050)

        self._refuses(tamper)

    @unittest.skipUnless(__import__("shutil").which("setfacl"), "POSIX ACL tool")
    def test_changed_catalog_payload_security_refuses(self):
        import subprocess

        def tamper(_journal):
            subprocess.run(
                [
                    "setfacl",
                    "-m",
                    "u:nobody:r",
                    str(self.root / "litai" / _ITEM / "flavor.md"),
                ],
                check=True,
            )

        self._refuses(tamper)


for _name in list(vars(CatalogPredecessorTests)):
    if _name.startswith("test_"):
        setattr(CompletedCatalogPrefixTests, _name, None)


class SuccessorOverlayChainTests(unittest.TestCase):
    """int9 (Codex source condition): the metadata guard's ordered overlay
    merge (``merge_successor_overlays``, the code completed_metadata_placement
    runs) chains provenance by SOURCE coordinate: catalog writes X, framework
    then MOVES X to Y -> X leaves the overlay, Y carries the earliest original,
    X is retired; a broken continuation or a double claim refuses typed.
    Modeled decoded custody rows (the decoders are exercised elsewhere)."""

    def row(self, source, node, frm, to, after_node, mode=0o644):
        return {
            "source": source,
            "node": node,
            "from": frm,
            "to": to,
            "after_node": after_node,
            "mode": mode,
        }

    def custody(self, rows, names=()):
        return {"journal_names": list(names), "replaced": rows}

    def test_catalog_writes_then_framework_moves_retires_intermediate(self):
        from literate_ai.adapters.project_layout_migration import (
            merge_successor_overlays,
        )

        catalog = self.custody(
            {"litai/x.md": self.row("litai/x.md", [1, 1], "h0", "h1", [1, 2])},
            ("catalog-placement-a",),
        )
        framework = self.custody(
            {"litai/y.md": self.row("litai/x.md", [1, 2], "h1", "h2", [1, 3])},
            ("framework-placement-b",),
        )
        replaced, overlay, admitted, moved = merge_successor_overlays(
            {"catalog": catalog, "framework": framework}
        )
        self.assertNotIn("litai/x.md", replaced)
        self.assertNotIn("x.md", overlay)
        self.assertEqual(overlay["y.md"], (0o644, "h2"))
        chained = replaced["litai/y.md"]
        self.assertEqual(
            (chained["source"], chained["node"], chained["from"]),
            ("litai/x.md", [1, 1], "h0"),
        )
        self.assertIs(moved["litai/x.md"], chained)
        self.assertEqual(admitted, {"catalog-placement-a", "framework-placement-b"})

    def test_moved_then_moved_again_keys_by_earliest_source(self):
        from literate_ai.adapters.project_layout_migration import (
            merge_successor_overlays,
        )

        catalog = self.custody(
            {"litai/x.md": self.row("s.md", [1, 1], "h0", "h1", [1, 2])}
        )
        framework = self.custody(
            {"litai/y.md": self.row("litai/x.md", [1, 2], "h1", "h2", [1, 3])}
        )
        replaced, overlay, _admitted, moved = merge_successor_overlays(
            {"catalog": catalog, "framework": framework}
        )
        self.assertEqual(sorted(moved), ["s.md"])
        self.assertEqual(moved["s.md"]["to"], "h2")
        self.assertEqual(sorted(replaced), ["litai/y.md"])
        self.assertEqual(sorted(overlay), ["y.md"])

    def merge(self, catalog_rows, framework_rows):
        from literate_ai.adapters.project_layout_migration import (
            merge_successor_overlays,
        )

        return merge_successor_overlays(
            {
                "catalog": self.custody(catalog_rows),
                "framework": self.custody(framework_rows),
            }
        )

    def test_move_then_replace_same_lineage_accepts(self):
        """Codex int9 counter: catalog moves A->B, framework rewrites B in
        place with the exact prior after-image -> accepted, one lineage."""
        replaced, overlay, _admitted, moved = self.merge(
            {"litai/b.md": self.row("a.md", [1, 1], "h0", "h1", [1, 2])},
            {"litai/b.md": self.row("litai/b.md", [1, 2], "h1", "h2", [1, 3])},
        )
        self.assertEqual(sorted(moved), ["a.md"])
        self.assertIs(moved["a.md"], replaced["litai/b.md"])
        self.assertEqual(
            (moved["a.md"]["node"], moved["a.md"]["from"], moved["a.md"]["to"]),
            ([1, 1], "h0", "h2"),
        )
        self.assertEqual(overlay, {"b.md": (0o644, "h2")})

    def test_move_then_move_same_lineage_accepts(self):
        replaced, overlay, _admitted, moved = self.merge(
            {"litai/b.md": self.row("a.md", [1, 1], "h0", "h1", [1, 2])},
            {"litai/c.md": self.row("litai/b.md", [1, 2], "h1", "h2", [1, 3])},
        )
        self.assertEqual(sorted(moved), ["a.md"])
        self.assertEqual(sorted(replaced), ["litai/c.md"])
        self.assertEqual(overlay, {"c.md": (0o644, "h2")})

    def test_write_then_move_same_lineage_accepts(self):
        replaced, overlay, _admitted, moved = self.merge(
            {"litai/a.md": self.row("litai/a.md", [1, 1], "h0", "h1", [1, 2])},
            {"litai/b.md": self.row("litai/a.md", [1, 2], "h1", "h2", [1, 3])},
        )
        self.assertEqual(sorted(moved), ["litai/a.md"])
        self.assertEqual(sorted(replaced), ["litai/b.md"])
        self.assertEqual(overlay, {"b.md": (0o644, "h2")})

    def test_unrelated_overlap_refuses(self):
        """Two lineages claiming one original source refuse: catalog moved
        A->B, framework independently moves A->C (not B's continuation)."""
        with self.assertRaises(ProjectLayoutPlanError) as raised:
            self.merge(
                {"litai/b.md": self.row("a.md", [1, 1], "h0", "h1", [1, 2])},
                {"litai/c.md": self.row("a.md", [1, 1], "h0", "h2", [1, 3])},
            )
        self.assertEqual(raised.exception.code, "project.layout.recovery_conflict")
        # Same destination but a foreign original (not the prior after-image).
        with self.assertRaises(ProjectLayoutPlanError) as raised:
            self.merge(
                {"litai/b.md": self.row("a.md", [1, 1], "h0", "h1", [1, 2])},
                {"litai/b.md": self.row("litai/b.md", [9, 9], "h1", "h2", [1, 3])},
            )
        self.assertEqual(raised.exception.code, "project.layout.recovery_conflict")

    def test_broken_or_double_continuation_refuses(self):
        from literate_ai.adapters.project_layout_migration import (
            merge_successor_overlays,
        )

        catalog = self.custody(
            {"litai/x.md": self.row("litai/x.md", [1, 1], "h0", "h1", [1, 2])}
        )
        for framework in (
            # recorded original is NOT the catalog's after-image
            self.custody(
                {"litai/y.md": self.row("litai/x.md", [1, 9], "h1", "h2", [1, 3])}
            ),
            self.custody(
                {"litai/y.md": self.row("litai/x.md", [1, 2], "hX", "h2", [1, 3])}
            ),
        ):
            with self.assertRaises(ProjectLayoutPlanError) as raised:
                merge_successor_overlays({"catalog": catalog, "framework": framework})
            self.assertEqual(raised.exception.code, "project.layout.recovery_conflict")
        both = self.custody(
            {
                "litai/x.md": self.row("litai/x.md", [1, 2], "h1", "h3", [1, 4]),
                "litai/y.md": self.row("litai/x.md", [1, 2], "h1", "h2", [1, 3]),
            }
        )
        with self.assertRaises(ProjectLayoutPlanError) as raised:
            merge_successor_overlays({"catalog": catalog, "framework": both})
        self.assertEqual(raised.exception.code, "project.layout.recovery_conflict")


class OwnerLockNormalizationTests(unittest.TestCase):
    """The ONE declared lock normalization is exact (synthetic inventories)."""

    def inventory(self, members, topology, locks):
        from literate_ai.contracts import canonical_identity

        body = {"members": members, "topology": topology, "owner_lock_custody": locks}
        return {**body, "plan_identity": canonical_identity(body).uri}

    def test_exact_custody_rows_are_removed_and_identity_recomputed(self):
        from literate_ai.contracts import canonical_identity

        keep = {"path": "litai/a.md", "decision": "keep"}
        lock = {"path": "litai/x.lock", "decision": "recorded owner lock custody"}
        directory = {"path": "litai/.litai-locks", "kind": "directory"}
        inventory = self.inventory(
            [keep, lock], [directory], ["litai/.litai-locks", "litai/x.lock"]
        )
        result, observations, contents = normalize_owner_lock_inventory(
            inventory,
            {"litai/x.lock": {}, "litai/a.md": {}},
            {"litai/a.md": b"a"},
        )
        body = {"members": [keep], "topology": []}
        self.assertEqual(
            result, {**body, "plan_identity": canonical_identity(body).uri}
        )
        self.assertEqual(set(observations), {"litai/a.md"})
        self.assertEqual(contents, {"litai/a.md": b"a"})

    def test_non_custody_or_unaccounted_rows_refuse(self):
        keep = {"path": "litai/a.md", "decision": "keep"}
        for members, locks in (
            ([keep], ["litai/a.md"]),  # not a custody row
            ([keep], ["litai/missing.lock"]),  # named, absent
        ):
            with self.subTest(locks=locks):
                with self.assertRaises(ProjectLayoutPlanError) as raised:
                    normalize_owner_lock_inventory(
                        self.inventory(members, [], locks), {}, {}
                    )
                self.assertEqual(
                    raised.exception.code, "project.layout.predecessor_invalid"
                )


@unittest.skipUnless(os.name == "posix", "metadata owner fixture")
class TransientEarlierInputCounterTests(unittest.TestCase):
    setUp = CatalogPredecessorTests.setUp  # same fixture, no inherited tests
    """Codex counter for the bracketed currentness proof (ae6949e91): an
    earlier link's bound input (P_meta: the legacy root census) CHANGES inside
    the later link's callback (P_cat re-plan) BEFORE that re-plan's nested
    P_meta proof, and is RESTORED before the outer proof exits. The nested
    proof must detect it (typed plan_stale); a transient invalid earlier input
    is never silently consumed."""

    def test_transient_earlier_input_inside_the_later_callback_is_refused(self):
        from literate_ai.adapters import project_layout_predecessor as pred

        original = pred.issue_predecessor
        transient = self.root / "transient-metadata-input.txt"
        armed = []

        def issue(**values):
            if values["owner"] == "catalog":
                callback = values["current"]

                def current():
                    if not armed:
                        return callback()
                    transient.write_bytes(b"transient\n")
                    try:
                        return callback()
                    finally:
                        transient.unlink()

                values["current"] = current
            return original(**values)

        with modeled_origin(), patch.object(pred, "issue_predecessor", issue):
            with composer.planned_steps(
                self.root, _DECISIONS, self.steps[:2]
            ) as planned:
                _metadata, catalog = planned
                self.assertTrue(catalog.applicable, catalog.blockers)
                catalog.predecessor.require_current()  # unarmed: current
                armed.append(True)
                with self.assertRaises(ProjectLayoutPlanError) as caught:
                    catalog.predecessor.require_current()
        self.assertEqual(caught.exception.code, "project.layout.plan_stale")
        self.assertIn("metadata predecessor", caught.exception.message)
        self.assertFalse(transient.exists())


if __name__ == "__main__":
    unittest.main()


@unittest.skipUnless(os.name == "posix", "metadata owner fixture")
class ComponentCatalogPrefixTests(unittest.TestCase):
    """int11 item 6: a COMPONENT-placing completed catalog prefix under the
    FULL ``composer.default_steps()`` order (metadata, catalog, framework,
    renewal, finalization, output/config, content, source intelligence).

    Fixture: ``_initialize_component_catalog_project`` (the REAL initializer
    with an inherited imported Flavor AND an inherited imported Component
    ``components/peer`` whose lock/audit pair the normal producer wrote), so
    the catalog's NATIVE renewal row set is NOT empty. Metadata, then the REAL
    catalog owner, are applied ALONE (a prior ladder); the composer resumes
    through every registered owner. CURRENT-source, modeled origin; DEV; NOT
    published 1.3.1, NOT native-platform qualification."""

    PEER = "litai/components/peer"
    OWNERS = [
        "metadata",
        "catalog",
        "framework",
        "renewal",
        "finalization",
        "output/config",
        "content",
        "source intelligence",
    ]

    def setUp(self):
        from literate_ai.adapters.project_layout_content_step import content_step
        from tests.critical.test_update_layout_content import _origin
        from tests.critical.test_update_layout_renewal_step import (
            _initialize_component_catalog_project,
        )

        _initialize_component_catalog_project(self)
        registered = composer.default_steps()
        self.assertEqual([step.name for step in registered], self.OWNERS)
        origin = _origin(self.root)
        self.steps = tuple(
            content_step(origin_provider=lambda: origin)
            if step.name == "content"
            else step
            for step in registered
        )

    _catalog_prefix = CompletedCatalogPrefixTests._catalog_prefix

    def modeled(self):
        """The modeled initializing origin AND the modeled parent snapshot
        source for the content owner (resolver + catalog planner; no network),
        with ONE reviewed provenance instant for plan and apply (as
        ``CatalogRenewalCompensationCensusTests.modeled``)."""
        from contextlib import ExitStack
        from types import SimpleNamespace

        from literate_ai.adapters.project_layout_content_step import content_inputs
        from tests.critical.test_update_layout_content import _STAMP, replace_lineage

        stack = ExitStack()
        stack.enter_context(modeled_origin())
        stack.enter_context(
            patch(
                "literate_ai.application.repository_lineage.resolve_repository_lineage",
                lambda selection, _provider: self.lineage,
            )
        )
        stack.enter_context(
            patch(
                "literate_ai.adapters.repository_catalogs.plan_inherited_catalogs",
                lambda lineage, _provider: replace_lineage(self.catalogs, lineage),
            )
        )
        provider = SimpleNamespace(
            update_blobs=lambda *_args: {},
            deadline_evidence={},
            list_remote_heads=lambda _url: (),
        )
        stack.enter_context(
            content_inputs(
                composer.content_decisions(),
                None,
                provider=provider,
                provenance_time=_STAMP,
            )
        )
        return stack

    def prefix_plan(self):
        with self.modeled():
            return composer.plan_update_layout(
                self.root, {}, steps=self.steps, content=composer.content_decisions()
            )

    def prefix_apply(self, plan):
        with self.modeled():
            return composer.apply_update_layout(
                self.root,
                plan["update_plan_identity"],
                {},
                steps=self.steps,
                audit=_no_findings,
                content=composer.content_decisions(),
            )

    def test_component_catalog_prefix_resumes_through_every_default_owner(self):
        from literate_ai.adapters import project_layout_renewal_step as renewal

        _meta, public, journal = self._catalog_prefix()
        node = journal.lstat().st_ino
        self.assertTrue((self.root / self.PEER / "component.md").is_file())
        plan = self.prefix_plan()
        self.assertEqual(plan["state"], composer.PARTIAL)
        self.assertTrue(plan["applicable"], plan["blockers"])
        rows = {step["owner"]: step for step in plan["steps"]}
        self.assertEqual([step["owner"] for step in plan["steps"]], self.OWNERS)
        self.assertEqual(
            [row["kind"] for row in rows["metadata"]["effects"]], ["already-applied"]
        )
        self.assertEqual(
            [row["kind"] for row in rows["catalog"]["effects"]], ["already-applied"]
        )
        self.assertEqual(rows["catalog"]["plan_identity"], public["plan_identity"])
        for owner in self.OWNERS[2:]:
            self.assertNotEqual(
                [row.get("kind") for row in rows[owner]["effects"]],
                ["already-applied"],
                owner,
            )
        catalog_rows = [
            row
            for row in rows["renewal"]["effects"]
            if row.get("placed_by") == "catalog"
        ]
        # The catalog's renewal row set is NOT empty: the placed Component.
        self.assertEqual([row["path"] for row in catalog_rows], [self.PEER])
        self.assertEqual(catalog_rows[0]["source"], "components/peer")
        # int11 counter: planned under the framework predecessor's PLANNED
        # manifest (flavor roots after the framework rewrite), never the live
        # pre-framework manifest.
        self.assertEqual(catalog_rows[0]["context"]["flavor_roots"], ["litai/flavors"])
        live, _prepared = renewal.native_renewal_rows(
            self.root, None, public["plan_identity"]
        )
        self.assertNotEqual(live, catalog_rows)
        result = self.prefix_apply(plan)
        self.assertEqual(result["status"], "applied", result)
        self.assertEqual(
            [row["owner"] for row in result["steps"]], self.OWNERS, result["steps"]
        )
        self.assertIn(
            {"owner": "catalog", "status": "already-applied"}, result["steps"]
        )
        self.assertEqual(journal.lstat().st_ino, node)
        for path in catalog_rows[0]["outputs"]:
            self.assertTrue((self.root / path).is_file(), path)
        self.assertFalse(os.path.lexists(self.root / "components/peer"))

    def _refuses(self, tamper):
        from tests.critical.test_update_layout_compensation_census import (
            secure_census,
        )

        _meta, _public, journal = self._catalog_prefix()
        plan = self.prefix_plan()
        self.assertTrue(plan["applicable"], plan["blockers"])
        tamper(journal)
        after = secure_census(self.root)
        with self.assertRaises(ProjectLayoutPlanError) as raised:
            self.prefix_plan()
        self.assertEqual(raised.exception.code, "project.layout.recovery_conflict")
        with self.assertRaises(ProjectLayoutPlanError) as raised:
            self.prefix_apply(plan)
        self.assertIn(
            raised.exception.code,
            {"project.layout.recovery_conflict", "project.layout.plan_stale"},
        )
        self.assertEqual(secure_census(self.root), after)

    def test_changed_placed_component_refuses_under_default_steps(self):
        def tamper(_journal):
            target = self.root / self.PEER / "component.md"
            mode = target.stat().st_mode
            target.chmod(0o600)
            target.write_bytes(target.read_bytes() + b"\nchanged\n")
            target.chmod(stat.S_IMODE(mode))

        self._refuses(tamper)

    def test_foreign_component_catalog_journal_refuses_under_default_steps(self):
        import shutil

        def tamper(journal):
            aside = self.root / ".foreign-aside"
            os.rename(journal, aside)
            shutil.copytree(aside, journal, symlinks=True)

        self._refuses(tamper)

    def test_removed_placed_component_lock_refuses_under_default_steps(self):
        def tamper(_journal):
            (self.root / self.PEER / "component.lock.json").unlink()

        self._refuses(tamper)

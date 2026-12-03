"""int15 (DESIGN.md row 16, §7.1, §7.3): native-close orphan and crash states.

Owner journals left WITHOUT an update envelope by a prior development ladder
(metadata, then the placing owners and their native close applied alone). A
native close that BEGAN, in either original closing owner (recorded source
controls; genuine source-namespace retirement) and in either placing journal
(framework; catalog), is public ``recovery-required`` with a canonically bound
owner-recovery plan. ``litai update --recover`` runs exactly the §7.1 rows in
reverse envelope order (framework, catalog, metadata), each once, never a
separate finalization or renewal recovery, then a fresh full update plans.
The row-16 PARTIAL continuation (placed framework, nothing closed) is
unchanged, and an archived successful migration repeats ``update`` without a
layout refusal. CURRENT-source, modeled origin; DEV; not qualification.
"""

from __future__ import annotations

import os
import tempfile
import unittest
from contextlib import contextmanager
from pathlib import Path
from unittest.mock import patch

from literate_ai.adapters import project_layout_continuation as native
from literate_ai.adapters import project_layout_framework_transaction as tx
from literate_ai.adapters import project_layout_update as composer
from literate_ai.adapters.project_layout_planning import ProjectLayoutPlanError
from literate_ai.projects import ProjectConfigurationStore
from tests.critical import test_update_layout_catalog_pcat as pcat
from tests.critical.test_update_layout_cli import invoke
from tests.critical.test_update_layout_compensation_census import secure_census
from tests.critical.test_update_layout_framework_predecessor import _REFERENCE, commit
from tests.support.native_parent_scope_fault import parent_scope_fault


def _template_lock_child(template):
    """The template's OWN path-keyed L2 lock child (``.litai-locks/<sha256 of
    the template path>``), checked: the ONLY ``.litai-locks`` member, a real
    directory holding exactly one empty regular ``lifecycle.lock``. Shape
    only: an empty lock file is NOT proof that no process holds it (int21)."""
    import hashlib
    import stat as stat_module

    base = Path(template) / ".litai-locks"
    name = hashlib.sha256(str(Path(template)).encode()).hexdigest()
    if sorted(os.listdir(base)) != [name]:
        raise AssertionError(f"unexpected template coordination: {os.listdir(base)}")
    child = base / name
    lock = child / "lifecycle.lock"
    node = os.lstat(child)
    if not stat_module.S_ISDIR(node.st_mode) or os.listdir(child) != ["lifecycle.lock"]:
        raise AssertionError("template lock child is not its owner's lock directory")
    node = os.lstat(lock)
    if not stat_module.S_ISREG(node.st_mode) or node.st_size != 0:
        raise AssertionError("template lifecycle.lock is not an empty regular file")
    return child


def _template_coordination(template):
    """int20 (E): ``copytree`` must not carry the TEMPLATE's path-keyed
    lifecycle coordination into the project (it belongs to the template root,
    not to the project; the composer correctly never retires another root's
    lock child). Leaving it out rests on PRODUCER COMPLETION, not on the
    lock's emptiness: the template is this class's PRIVATE temporary
    fixture, whose only producer (the synchronous ``initialize`` in
    ``setUpClass``) returned before any copy, so nothing else can hold it.
    Only that shape-checked, template-path-keyed child is left out, BEFORE
    the preservation census; anything else in the template's ``.litai-locks``
    refuses the fixture."""
    template = Path(template)
    proved = (
        _template_lock_child(template)
        if os.path.lexists(template / ".litai-locks")
        else None
    )

    def ignore(directory, names):
        if (
            proved is not None
            and Path(directory) == template
            and ".litai-locks" in names
        ):
            return {".litai-locks"}
        return set()

    return ignore


class SyntheticCrash(Exception):
    """An in-process crash (never an OSError an owner lock would wrap)."""


def _crash(state, placing):
    """A crash injected at an owner's own parent scope, by closing state.

    ``placing`` is the placing journal prefix whose closing is interrupted.
    Recorded controls: ``staging`` (staged record, no anchor), ``anchored``
    (anchor, unpublished staging), ``published`` (published control journal,
    no closed record). Genuine/catalog namespaces: ``pending`` (pending
    staging, no closure record), ``record`` (closure record, root not yet
    archived).

    int20 (C): injected BELOW the pinned ``native._parent_scope`` (never
    replacing a delegate pinned by ``catalog_finalization._bindings`` or
    ``framework_renewal._bindings``) through ``parent_scope_fault``. The
    context yields the list of crash states actually raised, which callers
    assert positively."""
    raised = []

    def owned(parent):
        return parent.name.startswith(placing)

    def check(namespace, parent):
        try:
            crash(namespace, parent)
        except SyntheticCrash:
            raised.append(state)
            raise

    def crash(namespace, parent):
        parent = Path(parent)
        if state == "staging" and owned(parent):
            staged = parent / "source-controls-00000-staging" / "intent.json"
            if staged.exists() and not (parent / "source-controls-00000").exists():
                raise SyntheticCrash(state)
        if state == "anchored" and parent.name == ".literate":
            for journal in parent.iterdir():
                if (
                    owned(journal)
                    and (journal / "source-controls-00000").exists()
                    and (journal / "source-controls-00000-staging").exists()
                ):
                    raise SyntheticCrash(state)
        if state == "published" and owned(parent):
            if (parent / "source-controls-00000").exists() and not (
                parent / "source-controls-00000-staging"
            ).exists():
                if not (parent / "source-controls-00000-closed").exists():
                    raise SyntheticCrash(state)
        if (
            state in {"pending", "record"}
            and parent.name == "retired-source"
            and owned(parent.parent)
        ):
            names = os.listdir(parent)
            pending = [name for name in names if ".pending-" in name]
            records = [name for name in names if name.endswith(".json")]
            if state == "pending" and pending and not records:
                raise SyntheticCrash(state)
            if state == "record" and any(
                not (parent / name[: -len(".json")]).exists() for name in records
            ):
                raise SyntheticCrash(state)

    @contextmanager
    def injected():
        with parent_scope_fault(check) as reached:
            yield raised, reached

    return injected()


def _recording_steps():
    """``default_steps()`` whose owner recovery entry points record each call
    (owner, entry point, identity, successors) and then run the real one."""
    calls = []
    steps = composer.default_steps()
    for step in steps:
        for name in ("compensate", "compensate_after"):
            real = getattr(step, name)

            def record(root, identity, *rest, step=step, name=name, real=real):
                calls.append((step.name, name, identity, tuple(rest)))
                return real(root, identity, *rest)

            setattr(step, name, record)
    return steps, calls


def _interrupt_after(owner):
    """``default_steps()`` whose ``owner`` recovery raises a synthetic crash
    (the earlier reverse owners have completed), recording every call."""
    steps, calls = _recording_steps()
    for step in steps:
        if step.name == owner:

            def crash(root, identity, *rest, step=step):
                calls.append((step.name, "crashed", identity, tuple(rest)))
                raise SyntheticCrash(f"crash before {step.name} recovery")

            step.compensate_after = crash
    return steps, calls


class OwnerRecoveryAssertions:
    def assert_recovery_required(self, plan_owners):
        state = composer.detect_layout_state(self.root)
        self.assertEqual(state.state, composer.RECOVERY_REQUIRED, state)
        self.assertEqual(state.reasons, (composer.NATIVE_CLOSE_NOT_FINALIZED,))
        plan = state.recovery_plan
        self.assertEqual(plan["update_plan_identity"], state.update_plan_identity)
        self.assertEqual([row["owner"] for row in plan["recoveries"]], plan_owners)
        # Public guidance carries the REAL identity, never a placeholder.
        code, value = invoke("update", str(self.root))
        result = value["result"]
        self.assertEqual(result["mode"], "recovery-required", value)
        self.assertEqual(
            result["recover"],
            "litai update --recover --acknowledge --expect-plan "
            + state.update_plan_identity,
        )
        self.assertEqual(result["layout"]["recovery_plan"], plan)
        return state

    def recover_exactly(self, state, plan_owners):
        before = secure_census(self.root)
        steps, calls = _recording_steps()
        with self.assertRaises(ProjectLayoutPlanError):
            composer.recover_update_layout(self.root, "sha256:" + "0" * 64, steps=steps)
        self.assertEqual(calls, [])  # a stale identity writes nothing
        self.assertEqual(secure_census(self.root), before)
        result = composer.recover_update_layout(
            self.root, state.update_plan_identity, steps=steps
        )
        self.assertEqual(result["status"], "compensated", result)
        self.assertEqual([row["owner"] for row in result["compensation"]], plan_owners)
        # EXACT reverse sequence: each §7.1 owner ONCE, through
        # compensate_after with the later chain members; no finalization or
        # renewal recovery; nothing twice.
        chain = [tuple(row) for row in state.recovery_plan["chain"]]
        # The default ``compensate_after`` delegates to the SAME owner's
        # ``compensate`` (one recovery, recorded twice); the metadata owner
        # overrides it. Each delegation directly follows its own entry.
        for index, row in enumerate(calls):
            if row[1] == "compensate":
                self.assertEqual(
                    calls[index - 1][:3], (row[0], "compensate_after", row[2])
                )
        entry = [row for row in calls if row[1] == "compensate_after"]
        self.assertEqual([row[0] for row in entry], plan_owners)
        for owner, _name, identity, (successors,) in entry:
            index = chain.index((owner, identity))
            self.assertEqual(successors, tuple(chain[index + 1 :]))
        self.assertFalse({row[0] for row in calls} & {"finalization", "renewal"}, calls)
        self.assertEqual(composer.detect_layout_state(self.root).state, composer.LEGACY)
        return result

    def resume_after_interruption(self, detected):
        """Interrupt the recovery AFTER EACH owner's recovery (before the next
        owner), then inside the metadata recovery before its journal ARCHIVE.
        Every time: the SAME public identity and bound plan (chain, rows,
        standalone renewals, the metadata owner's ORIGINAL successor residue
        ``chain[1:]``); the recovered owners are observed rolled back and are
        never recovered again. The resume reports each earlier owner
        ``already_recovered``, recovers the metadata owner once with the
        original successors and reaches LEGACY."""
        from literate_ai.adapters import project_layout_migration as migration

        identity = detected.update_plan_identity
        bound = _bound_plan(detected.recovery_plan)
        owners = [row["owner"] for row in detected.recovery_plan["recoveries"]]
        chain = [tuple(row) for row in detected.recovery_plan["chain"]]
        self.assertEqual(owners[-1], "metadata")
        self.assertEqual(
            detected.recovery_plan["recoveries"][-1]["successor_residue"],
            [list(row) for row in chain[1:]],
        )
        for index in range(1, len(owners)):
            steps, calls = _interrupt_after(owners[index])
            with self.assertRaises(SyntheticCrash):
                composer.recover_update_layout(self.root, identity, steps=steps)
            self.assertEqual(
                [row[0] for row in calls if row[1] != "compensate"],
                [owners[index - 1], owners[index]],
            )
            again = composer.detect_layout_state(self.root)
            self.assertEqual(again.state, composer.RECOVERY_REQUIRED, again)
            self.assertEqual(again.update_plan_identity, identity)
            self.assertEqual(_bound_plan(again.recovery_plan), bound)
            for owner in owners[:index]:
                self.assertTrue(again.recovery_plan["observed"][owner]["rolled_back"])
            for owner in owners[index:-1]:
                self.assertFalse(again.recovery_plan["observed"][owner]["rolled_back"])
        # Crash INSIDE the metadata recovery, before its journal archive: the
        # placed directory is in the metadata journal's ``future`` (the
        # FUTURE base); the identity is still the same.
        real = migration._move_directory

        def archive_crash(source, target, *args, **kwargs):
            if "rolled-back-" in Path(target).name:
                raise SyntheticCrash("crash before the metadata archive")
            return real(source, target, *args, **kwargs)

        steps, calls = _recording_steps()
        with patch.object(migration, "_move_directory", archive_crash):
            with self.assertRaises(SyntheticCrash):
                composer.recover_update_layout(self.root, identity, steps=steps)
        self.assertEqual([row[0] for row in calls], ["metadata"])
        again = composer.detect_layout_state(self.root)
        self.assertEqual(again.state, composer.RECOVERY_REQUIRED, again)
        self.assertEqual(again.update_plan_identity, identity)
        self.assertEqual(_bound_plan(again.recovery_plan), bound)
        steps, calls = _recording_steps()
        result = composer.recover_update_layout(self.root, identity, steps=steps)
        self.assertEqual(result["status"], "compensated", result)
        self.assertEqual(
            result["compensation"],
            [{"owner": owner, "status": "already_recovered"} for owner in owners[:-1]]
            + [{"owner": "metadata", "status": "compensated"}],
        )
        self.assertEqual(
            calls,
            [("metadata", "compensate_after", chain[0][1], (tuple(chain[1:]),))],
        )
        self.assertEqual(composer.detect_layout_state(self.root).state, composer.LEGACY)


def _bound_plan(plan):
    """The identity-bound plan body (``observed`` progress is never bound)."""
    return {key: value for key, value in plan.items() if key != "observed"}


class LadderMixin:
    """Shared NON-TestCase ladder (int17 P1). A prior development ladder is
    applied owner by owner WITHOUT an update envelope, each through its REAL
    original owner entry point: metadata, the placing owner(s), the REAL
    native producer renewal (``native_renewal_rows`` then
    ``renew_placed_framework_component`` / ``renew_placed_catalog_component``
    exactly as the renewal step's ``apply_bound`` runs them, without a bound
    step: standalone journals), then the native close. No intent, closure or
    lock data is written by the test. Subclasses provide ``_build`` (the
    fixture, created through the real initializer) and ``fresh_update``."""

    def setUp(self):
        super().setUp()
        self._build()
        self.before = secure_census(self.root)

    # -- fixture-independent rungs -------------------------------------
    def _modeled(self):
        from literate_ai.adapters import project_layout_framework_resources as res

        return patch.object(res, "_read_current_origin", return_value=self.origin)

    def _references(self):
        return (_REFERENCE,) if (self.root / _REFERENCE).is_file() else ()

    def _apply_metadata(self):
        from literate_ai.adapters.project_layout_migration import (
            apply_legacy_layout_migration,
        )
        from literate_ai.adapters.project_layout_predecessor import (
            metadata_predecessor,
        )

        references = self._references()
        _value, plan = metadata_predecessor(self.root, references)
        with self._modeled():
            apply_legacy_layout_migration(
                self.root,
                plan["plan_identity"],
                acknowledge=True,
                references=references,
                place_forward_skills=False,
            )
        return plan

    def _apply_framework(self, meta):
        from literate_ai.adapters.project_layout_framework_ingress import (
            close_observed_framework_selection,
            read_existing_framework_authority,
        )
        from literate_ai.adapters.project_layout_framework_step import (
            _metadata_admissions,
        )

        options = _metadata_admissions(self.root, meta["plan_identity"])
        with self._modeled(), ProjectConfigurationStore.layout_lock(self.root):
            public, selected = read_existing_framework_authority(self.root, **options)
            try:
                self.assertTrue(public["applicable"], public.get("required_owners"))
                tx.apply_framework_authority(
                    selected, public["plan_identity"], **options
                )
            finally:
                close_observed_framework_selection(selected)
        _journal, intent = tx._decode(self.root, public["plan_identity"])
        self.intent = intent
        self.roots = sorted(row["source_root"] for row in intent["components"])
        return public

    def _renew(self, framework, catalog=None):
        """The REAL native renewal before closure (``apply_bound`` without a
        bound step): one producer call per native row; ``current`` is True
        after every call and a write happens exactly for ``renew``."""
        from literate_ai.adapters import project_layout_renewal_step as step
        from literate_ai.adapters.lifecycle_lock import project_lifecycle_lock
        from literate_ai.adapters.project_layout_catalog_renewal import (
            renew_placed_catalog_component,
        )
        from literate_ai.adapters.project_layout_framework_renewal import (
            renew_placed_framework_component,
        )
        from literate_ai.adapters.project_layout_lease import current_layout_lease

        results = []
        with (
            self._modeled(),
            ProjectConfigurationStore.layout_lock(self.root),
            project_lifecycle_lock(
                self.root, operation="test.ladder.renew", layout_locked=True
            ),
        ):
            rows, prepared = step.native_renewal_rows(self.root, framework, catalog)
            self.assertTrue(rows, "the ladder must carry a native renewal row")
            lease = current_layout_lease(self.root)
            for row, value in zip(rows, prepared, strict=True):
                if row["placed_by"] == "catalog":
                    result = renew_placed_catalog_component(
                        self.root,
                        catalog,
                        prepared=value,
                        layout_lease=lease,
                        successor_plan_identity=framework,
                    )
                else:
                    result = renew_placed_framework_component(
                        self.root, framework, prepared=value, layout_lease=lease
                    )
                self.assertIs(result["current"], True, result)
                self.assertIs(result["writes"], row["action"] == "renew", row)
                results.append((row, result))
        self.renewals = results
        return results

    def _close_framework(self, public, state=None):
        from literate_ai.adapters import (
            project_layout_framework_finalization as finalization,
        )

        def run():
            with ProjectConfigurationStore.layout_lock(self.root):
                finalization.finalize_framework_components(
                    self.root, public["plan_identity"]
                )

        self._interrupted(run, state, "framework-placement-")

    def _close_catalog(self, public, framework, state=None):
        """The REAL catalog native close, as production ``apply_finalization``
        runs it: the canonically observed framework (successor) plan identity
        is threaded explicitly (never omitted; ``framework`` is the public
        framework plan the ladder applied)."""
        from literate_ai.adapters.project_layout_catalog_finalization import (
            finalize_catalog_components,
        )

        successor = framework["plan_identity"]

        def run():
            with ProjectConfigurationStore.layout_lock(self.root):
                finalize_catalog_components(
                    self.root,
                    public["plan_identity"],
                    successor_plan_identity=successor,
                )

        self._interrupted(run, state, "catalog-placement-")

    def _interrupted(self, run, state, placing):
        if state is None:
            run()
            return
        census = secure_census(self.root)
        with _crash(state, placing) as (raised, reached):
            with self.assertRaises(SyntheticCrash):
                run()
        # Positive proof the fault fired at the original parent scope, exactly
        # once, then that the interrupted close changed the census (a genuine
        # mid-close state, not an untouched tree) before recovery runs.
        self.assertTrue(reached, "original _parent_scope never reached")
        self.assertEqual(raised, [state])
        self.assertNotEqual(secure_census(self.root), census)

    def _standalone_names(self, owner):
        prefix = f"{owner}-renewal-"
        return sorted(
            Path(row[1]["journal"]).name
            for row in self.renewals
            if row[1]["writes"] and Path(row[1]["journal"]).name.startswith(prefix)
        )

    def assert_standalone_rows(self, detected):
        """Each placing owner's recovery row lists EXACTLY the standalone
        renewal journals its real renewal wrote (bound into the identity)."""
        for row in detected.recovery_plan["recoveries"][:-1]:
            self.assertEqual(
                row["standalone_renewals"], self._standalone_names(row["owner"])
            )
        self.assertNotIn("renewal", [r[0] for r in detected.recovery_plan["chain"]])

    def assert_restored(self, prefixes):
        after = secure_census(self.root)
        for prefix in prefixes:
            subset = {
                path: row
                for path, row in self.before.items()
                if path == prefix or path.startswith(prefix + "/")
            }
            self.assertTrue(subset, prefix)
            self.assertEqual(
                {
                    path: row
                    for path, row in after.items()
                    if path == prefix or path.startswith(prefix + "/")
                },
                subset,
                prefix,
            )


class FrameworkLadderMixin(LadderMixin):
    """metadata -> framework -> REAL renewal -> framework native close."""

    def _build(self):
        import shutil

        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve() / "project"
        shutil.copytree(
            self.template, self.root, ignore=_template_coordination(self.template)
        )
        self._prepare()
        commit(self.root)

    def _prepare(self):
        """Fixture-specific producer work before the commit (none)."""

    def _ladder(self):
        meta = self._apply_metadata()
        public = self._apply_framework(meta)
        self._renew(public["plan_identity"])
        return meta, public

    def _check_state(self, state, *, check=None):
        _meta, public = self._ladder()
        if check is not None:
            check()
        self._close_framework(public, state)
        detected = self.assert_recovery_required(["framework", "metadata"])
        row = detected.recovery_plan["recoveries"][0]
        # A LADDER journal is unbound: its identity is the native plan's.
        self.assertFalse(row["bound"])
        self.assertEqual(row["plan_identity"], public["plan_identity"])
        self.assert_standalone_rows(detected)
        self.assertTrue(
            detected.recovery_plan["observed"]["framework"]["native_close_records"]
        )
        self.recover_exactly(detected, ["framework", "metadata"])
        self.assert_restored(self.roots)
        self.fresh_update()
        return detected

    def fresh_update(self, expected_state=composer.LEGACY):
        """A fresh FULL UPDATE over the recovered project through the actual
        registered route: ``composer.default_steps()`` (metadata, catalog,
        framework, renewal, finalization, output/config, content, source
        intelligence) with the
        content owner's real initializing origin, planned and APPLIED. The
        only seams are the modeled framework-resource origin and the modeled
        parent source (this fixture has no parent: an empty lineage and no
        inherited catalog; no network), with ONE reviewed provenance instant
        for plan and apply."""
        from contextlib import ExitStack
        from types import SimpleNamespace

        from literate_ai.adapters.project_layout_content_step import (
            content_inputs,
            content_step,
        )
        from literate_ai.adapters.repository_catalogs import InheritedCatalogPlan
        from literate_ai.contracts import RepositoryLineage
        from tests.critical.test_update_layout_content import _STAMP, _origin

        registered = composer.default_steps()
        self.assertEqual(
            [step.name for step in registered],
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
        content = _origin(self.root)
        self.content_origin = content
        steps = tuple(
            content_step(origin_provider=lambda: content)
            if step.name == "content"
            else step
            for step in registered
        )
        decisions = {"rewrite_reference": self._references()}

        def modeled():
            stack = ExitStack()
            stack.enter_context(self._modeled())
            stack.enter_context(
                patch(
                    "literate_ai.application.repository_lineage."
                    "resolve_repository_lineage",
                    lambda selection, _provider: RepositoryLineage(selection, (), ()),
                )
            )
            stack.enter_context(
                patch(
                    "literate_ai.adapters.repository_catalogs.plan_inherited_catalogs",
                    lambda lineage, _provider: InheritedCatalogPlan(lineage, ()),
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

        with modeled():
            plan = composer.plan_update_layout(
                self.root, decisions, steps=steps, content=composer.content_decisions()
            )
        # ``expected_state``: LEGACY by default; PARTIAL only for the row-16
        # renewed-prefix continuation (int21 G), asserted exactly either way.
        self.assertEqual(plan["state"], expected_state, plan)
        self.assertTrue(plan["applicable"], plan["blockers"])
        self.update_plan = plan
        with modeled():
            result = composer.apply_update_layout(
                self.root,
                plan["update_plan_identity"],
                decisions,
                steps=steps,
                audit=pcat._no_findings,
                content=composer.content_decisions(),
            )
        self.assertEqual(result["status"], "applied", result)
        self.assertEqual(
            [row["owner"] for row in result["steps"]],
            [step.name for step in steps],
            result["steps"],
        )
        return result


@unittest.skipUnless(os.name == "posix", "POSIX ladder fixture")
class RecordedOwnerRecoveryTests(
    OwnerRecoveryAssertions, FrameworkLadderMixin, unittest.TestCase
):
    """Converted fixture (the template ``NonEmptyIssueTests`` builds through
    the REAL initializer in convert mode): the recorded wrapper Component's
    source controls are the native close."""

    @classmethod
    def setUpClass(cls):
        from tests.e2e import test_retained_harness_receipts as converted

        temporary = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temporary.cleanup)
        cls.template = Path(temporary.name).resolve() / "template"
        converted._legacy_project(cls.template)
        converted._adapter().initialize(
            cls.template,
            flavor_selectors=converted._selectors(cls.template),
            source_intelligence_provider="none",
            convert=True,
        )
        cls.origin = converted._origin()

    def _recorded(self):
        return [
            row
            for row in self.intent["components"]
            if self.intent["entries"][row["source_root"] + "/component.md"]["owner"]
            == "recorded-converter-file"
        ]

    def test_recorded_controls_staging_is_recovery_required(self):
        self._check_state("staging", check=lambda: self.assertTrue(self._recorded()))

    def test_recorded_controls_anchored_is_recovery_required(self):
        self._check_state("anchored")

    def test_recorded_controls_published_is_recovery_required(self):
        self._check_state("published")

    def test_closed_native_close_is_recovery_required_and_cli_recovers(self):
        _meta, public = self._ladder()
        self._close_framework(public)
        detected = self.assert_recovery_required(["framework", "metadata"])
        self.assert_standalone_rows(detected)
        code, value = invoke(
            "update",
            str(self.root),
            "--recover",
            "--acknowledge",
            "--expect-plan",
            detected.update_plan_identity,
        )
        result = value["result"]
        self.assertEqual(result["status"], "compensated", value)
        self.assertEqual(
            [row["owner"] for row in result["compensation"]], ["framework", "metadata"]
        )
        self.assertIsNone(result["envelope_identity"])
        self.assertEqual(composer.detect_layout_state(self.root).state, composer.LEGACY)
        self.assert_restored(self.roots)

    def test_interrupted_recovery_resumes_with_the_same_identity(self):
        _meta, public = self._ladder()
        self._close_framework(public)
        detected = self.assert_recovery_required(["framework", "metadata"])
        self.resume_after_interruption(detected)
        self.assert_restored(self.roots)
        self.fresh_update()

    def test_row16_placed_framework_stays_partial(self):
        _meta, public = self._ladder()
        self.assertIsNone(tx.native_close_started(self.root))
        state = composer.detect_layout_state(self.root)
        self.assertEqual(state.state, composer.PARTIAL, state)
        self.assertIsNone(state.recovery_plan)
        self.assertIsNone(state.update_plan_identity)
        custody = tx.native_close_started(self.root, decode_always=True)
        self.assertFalse(custody["native_close"])
        self.assertFalse(custody["bound"])
        self.assertIsNotNone(tx.completed_framework_prefix(self.root))

    def test_row16_bare_placed_framework_stays_partial(self):
        """DESIGN row 16 without the ladder renewal (int20 G, ADDED; the
        renewed-ladder ``test_row16_placed_framework_stays_partial`` above is
        UNCHANGED and remains an OPEN/BLOCKING continuation obligation):
        metadata then the REAL framework placement, nothing renewed or
        closed: PARTIAL, no recovery plan, completed prefix proved."""
        meta = self._apply_metadata()
        self._apply_framework(meta)
        self.assertIsNone(tx.native_close_started(self.root))
        state = composer.detect_layout_state(self.root)
        self.assertEqual(state.state, composer.PARTIAL, state)
        self.assertIsNone(state.recovery_plan)
        self.assertIsNone(state.update_plan_identity)
        custody = tx.native_close_started(self.root, decode_always=True)
        self.assertFalse(custody["native_close"])
        self.assertFalse(custody["bound"])
        self.assertIsNotNone(tx.completed_framework_prefix(self.root))

    def test_row16_renewed_coordinates_are_the_renewal_owners(self):
        """DIAGNOSTIC (int20 G; characterizes, never accepts the gap): after
        the REAL standalone renewal, the framework journal's own per-action
        view (``_state``) leaves EXACTLY the renewal owner's written
        coordinates off their recorded framework after-image; every other
        action is ``published``. It asserts nothing about whether
        ``completed_framework_prefix`` accepts them (that is the OPEN
        renewed-state continuation obligation)."""
        _meta, public = self._ladder()
        renewed = sorted(
            row["path"] for row, result in self.renewals if result["writes"]
        )
        self.assertTrue(renewed, "the ladder renewal must write")
        journal = tx.journal_path(self.root, public["plan_identity"])
        census = secure_census(self.root)
        unresolved = []
        for source, row in self.intent["entries"].items():
            try:
                state = tx._state(self.root, journal, source, row)
            except ProjectLayoutPlanError as error:
                if (
                    error.code != "project.layout.framework_transaction_conflict"
                    or str(error)
                    != "original framework action has an unresolved native state"
                ):
                    raise
                unresolved.append(row["destination"])
                continue
            self.assertEqual(state, "published", source)
        self.assertEqual(secure_census(self.root), census)
        self.assertTrue(unresolved)
        within = lambda d, p: d == p or d.startswith(p + "/")  # noqa: E731
        for destination in unresolved:
            self.assertTrue(any(within(destination, p) for p in renewed), destination)
        for path in renewed:
            self.assertTrue(any(within(d, path) for d in unresolved), path)

    def _renewal_journals(self):
        import json

        found = []
        for _row, result in self.renewals:
            if result["writes"]:
                journal = Path(result["journal"])
                record = json.loads((journal / "intent.json").read_bytes())
                found.append((journal, record))
        self.assertTrue(found, "the ladder renewal must write")
        return found

    def test_row16_renewed_prefix_is_the_renewal_owners_projection(self):
        """int21 (G product): the completed prefix admits the renewed actions
        ONLY as the original renewal owner's proved projection, READ-ONLY:
        nothing written; each renewed destination keeps the framework
        original (node/from) and reports the renewal's after-image; the
        renewal journal and its closing members join ``journal_names``."""
        self._ladder()
        census = secure_census(self.root)
        custody = tx.completed_framework_prefix(self.root)
        self.assertEqual(secure_census(self.root), census)
        self.assertIsNotNone(custody)
        for journal, record in self._renewal_journals():
            prefix = journal.relative_to(self.root / "litai").as_posix()
            self.assertIn(prefix, custody["journal_names"])
            self.assertIn(prefix + "/renewed", custody["journal_names"])
            for coordinate, row in record["entries"].items():
                original = self.intent["entries"][row["source"]]
                self.assertEqual(
                    custody["replaced"][coordinate],
                    {
                        "source": row["source"],
                        "node": original["node"],
                        "from": original["from"],
                        "to": row["to"],
                        "mode": row["after_mode"],
                        "after_node": row["after_node"],
                    },
                )
        # The SAME renewed PARTIAL continues through a user's plain UPDATE
        # (Codex int21 scope): all registered owners in order, the reviewed
        # rewrite decision and ONE provenance instant for plan and apply
        # (``fresh_update``), applied with full containment and exit 0.
        # Source-DEV evidence only (modeled origins), never installed proof.
        result = self.fresh_update(expected_state=composer.PARTIAL)
        self.assertIs(result["full_containment"], True, result)
        self.assertEqual(result["exit_status"], 0, result)
        self.assertNotIn("post_commit_residue", result)
        self.assertFalse(os.path.lexists(self.root / ".litai-locks"))

    def test_row16_renewed_prefix_refuses_a_substituted_after_image(self):
        """SUBSTITUTION NEGATIVE (int21 G): the SAME bytes at a NEW inode at a
        renewed destination are not the renewal's recorded after-image; the
        projection refuses typed and writes nothing."""
        self._ladder()
        (journal, record), *_ = self._renewal_journals()
        coordinate = sorted(record["entries"])[0]
        target = self.root / coordinate
        data, mode = target.read_bytes(), target.lstat().st_mode & 0o7777
        swap = target.with_name(target.name + ".swap")
        swap.write_bytes(data)
        os.chmod(swap, mode)
        os.replace(swap, target)
        census = secure_census(self.root)
        with self.assertRaises(ProjectLayoutPlanError) as raised:
            tx.completed_framework_prefix(self.root)
        self.assertEqual(
            raised.exception.code, "project.layout.framework_producer_renewal_conflict"
        )
        self.assertEqual(secure_census(self.root), census)

    def test_row16_renewed_prefix_needs_the_completed_marker(self):
        """NO-PRESENCE-AUTHORITY NEGATIVE (int21 G): without the renewal
        owner's ``renewed`` marker the journal is never projected (its
        presence and the current bytes grant nothing); the framework owner's
        own unresolved-state refusal stands, typed, nothing written."""
        self._ladder()
        (journal, _record), *_ = self._renewal_journals()
        os.unlink(journal / "renewed")
        census = secure_census(self.root)
        with self.assertRaises(ProjectLayoutPlanError) as raised:
            tx.completed_framework_prefix(self.root)
        self.assertEqual(
            raised.exception.code, "project.layout.framework_transaction_conflict"
        )
        self.assertEqual(
            str(raised.exception),
            "original framework action has an unresolved native state",
        )
        self.assertEqual(secure_census(self.root), census)

    def test_unrelated_content_journal_is_untouched_and_refuses_typed(self):
        """FOREIGN-DATA NEGATIVE (labelled, int17): the ``content-update-``
        member is deliberately foreign bytes (``{}``), never a content-owner
        journal; the claim is only that an envelope-less chain cannot adopt
        any content-prefixed member (typed, nothing written)."""
        _meta, public = self._ladder()
        self._close_framework(public)
        foreign = self.root / "litai/.literate" / ("content-update-" + "a" * 64)
        foreign.mkdir()
        (foreign / "intent.json").write_bytes(b"{}\n")
        census = secure_census(self.root)
        state = composer.detect_layout_state(self.root)
        self.assertEqual(state.state, composer.BLOCKED, state)
        self.assertEqual(state.reasons[0], "project.layout.owner_recovery_ambiguous")
        steps, calls = _recording_steps()
        with self.assertRaises(ProjectLayoutPlanError) as raised:
            composer.recover_update_layout(self.root, "sha256:" + "1" * 64, steps=steps)
        self.assertEqual(
            raised.exception.code, "project.layout.owner_recovery_ambiguous"
        )
        self.assertEqual(calls, [])
        self.assertEqual(secure_census(self.root), census)

    def test_foreign_lock_child_is_reported_residue_never_retired(self):
        """Foreign-lock COUNTER (int20, E): another root's path-keyed lock
        child (the template's own, copied in exactly as a naive copy did) is
        never retired or deleted by this project's update; the result reports
        ``full_containment`` False with ``.litai-locks`` residue, a NONZERO
        ``exit_status`` (DESIGN 6.5: exit 0 only when the steps AND the audit
        succeed; int21), and the foreign child keeps its full secure census
        (mode, inode, bytes, native security) plus its own directory node and
        security."""
        import json
        import shutil

        from literate_ai.adapters.project_layout_native_security import (
            native_security_identity,
        )

        child = _template_lock_child(self.template)
        planted = self.root / ".litai-locks" / child.name
        planted.parent.mkdir(mode=0o700, exist_ok=True)
        shutil.copytree(child, planted)

        def foreign_state():
            node = planted.lstat()
            return (
                (node.st_mode, node.st_ino, native_security_identity(planted)),
                secure_census(planted),
            )

        foreign = foreign_state()
        self.assertEqual(list(foreign[1]), ["lifecycle.lock"])
        result = self.fresh_update()
        self.assertEqual(result["status"], "applied", result)
        self.assertIs(result["full_containment"], False, result)
        self.assertIn(".litai-locks", json.dumps(result.get("post_commit_residue")))
        self.assertNotEqual(result["exit_status"], 0, result)
        self.assertEqual(foreign_state(), foreign)

    def test_second_closing_framework_journal_is_ambiguous_and_typed(self):
        """FOREIGN-DATA NEGATIVE (labelled, int17): the second
        ``framework-placement-`` member holds a deliberately foreign control
        record (``{}``), never an owner-issued journal; the claim is only
        that two closing placing candidates refuse typed with nothing
        written."""
        _meta, public = self._ladder()
        self._close_framework(public, "staging")
        other = self.root / "litai/.literate" / ("framework-placement-" + "b" * 64)
        other.mkdir()
        (other / "source-controls-00000").write_bytes(b"{}\n")
        census = secure_census(self.root)
        with self.assertRaises(ProjectLayoutPlanError):
            tx.native_close_started(self.root)
        self.assertEqual(
            composer.detect_layout_state(self.root).state, composer.BLOCKED
        )
        self.assertEqual(secure_census(self.root), census)

    def test_archived_migration_repeats_update_without_refusal(self):
        from literate_ai.cli.project import _update_layout_stage
        from tests.critical import test_update_layout_finalization_step as fin
        from tests.critical.test_update_layout_cli import namespace

        result = self.fresh_update()
        self.assertEqual(result["status"], "applied", result)
        # int20 (E): the post-commit finalization's honest report, BEFORE any
        # later read: full containment, no residue, and the root
        # ``.litai-locks`` retired by node (never left or re-created).
        self.assertIs(result["full_containment"], True, result)
        self.assertNotIn("post_commit_residue", result)
        self.assertEqual(result["exit_status"], 0, result)
        self.assertIn(
            {"path": ".litai-locks", "state": "retired"},
            [
                {"path": row.get("path"), "state": row.get("state")}
                for row in result.get("retired_locks", ())
            ],
            result.get("retired_locks"),
        )
        self.assertFalse(os.path.lexists(self.root / ".litai-locks"))
        # The composer-BOUND journal: its identity is the bound one, never
        # the journal's native plan identity.
        custody = tx.native_close_started(self.root, decode_always=True)
        self.assertTrue(custody["bound"])
        self.assertTrue(custody["native_close"])
        self.assertEqual(
            custody["plan_identity"], fin.NonEmptyIssueTests._framework_identity(self)
        )
        self.assertNotEqual(custody["native_plan_identity"], custody["plan_identity"])
        state = composer.detect_layout_state(self.root)
        self.assertIn(state.state, {composer.CONTAINED, composer.NATIVE}, state)
        census = secure_census(self.root)
        self.assertIsNone(_update_layout_stage(namespace(self.root)))
        self.assertEqual(secure_census(self.root), census)


class GenuineLadderMixin(FrameworkLadderMixin):
    """A GENUINE framework Component: the REAL initializer with
    ``empty=False, project_type="application"`` writes the starter
    ``samples/hello-component`` and its lock/audit pair through the normal
    producer (``update_component_lock``); its source namespace is retired by
    the native close."""

    STALE = False

    @classmethod
    def setUpClass(cls):
        from literate_ai.adapters.project_initialization import (
            FilesystemProjectInitializationAdapter,
        )
        from literate_ai.adapters.project_scaffold_placement import ScaffoldLayout
        from literate_ai.contracts import RepositoryLineage, RepositoryParentSelection
        from tests.support.fixtures_test_repository_initialization_e2e import origin

        temporary = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temporary.cleanup)
        cls.template = Path(temporary.name).resolve() / "template"
        FilesystemProjectInitializationAdapter(
            standard_binding_provider=lambda: None,
            initialization_origin_provider=origin,
            repository_lineage_resolver=lambda selection: RepositoryLineage(
                selection, (), ()
            ),
        ).initialize(
            cls.template,
            flavor_selectors=("+python", "+macos"),
            source_intelligence_provider="none",
            empty=False,
            project_type="application",
            parent_selection=RepositoryParentSelection.root(),
            _layout=ScaffoldLayout.LEGACY_ROOT_FIXTURE,
        )
        cls.origin = origin()

    def _prepare(self):
        """``STALE``: the starter pair is produced by the NORMAL producer, as
        the initializer produced it (target ``host``, no selectors, the
        framework Flavor roots), against an EARLIER revision of every
        framework Flavor specification; the Flavor bytes are restored, so the
        placed pair is genuine producer history that must RENEW."""
        if not self.STALE:
            return
        from literate_ai.adapters.component_lock_application import (
            update_component_lock,
        )

        specs = sorted((self.root / "flavors").glob("*/openspec/spec.md"))
        self.assertTrue(specs)
        saved = {path: path.read_bytes() for path in specs}
        try:
            for path, value in saved.items():
                path.write_bytes(value + b"\nEarlier Flavor revision.\n")
            update_component_lock(
                self.root / "samples/hello-component",
                target_name="host",
                flavor_selectors=(),
                flavor_roots=(self.root / "flavors",),
            )
        finally:
            for path, value in saved.items():
                path.write_bytes(value)

    def _genuine(self):
        self.assertIn("samples/hello-component", self.roots)

    def assert_producer_pair_kept(self, action):
        """After a full continuation: the bound renewal row of the genuine
        Component has ``action``; BOTH records exist with exactly the row's
        recorded ``after`` bytes (never retired by the content owner); both
        historical records are kept exactly. Returns the row."""
        import hashlib

        (renewal,) = [
            row for row in self.update_plan["steps"] if row["owner"] == "renewal"
        ]
        rows = [
            effect
            for effect in renewal["effects"]
            if effect["path"] == "litai/samples/hello-component"
            and effect["placed_by"] == "framework"
        ]
        self.assertEqual(len(rows), 1, renewal["effects"])
        (row,) = rows
        self.assertEqual(row["action"], action, row)
        self.assertEqual(len(row["outputs"]), 2, row)
        for path in row["outputs"]:
            self.assertTrue((self.root / path).is_file(), path)
            self.assertEqual(
                "sha256:" + hashlib.sha256((self.root / path).read_bytes()).hexdigest(),
                row["after"][path],
            )
        (content,) = [
            row for row in self.update_plan["steps"] if row["owner"] == "content"
        ]
        for effect in content["effects"]:
            self.assertNotIn(effect.get("path"), row["outputs"], effect)
        return row

    def original_check(self, row):
        """(status, report, audit delta) of the ORIGINAL native producer
        checker (``prepare_component_lock`` + ``operate_component_lock(
        check=True)``, the producer API the CLI ``lock --check`` runs) under
        the live project's own flavor roots; the delta (stored vs freshly
        prepared catalog audit, field by field) only when not current."""
        from literate_ai.adapters import component_lock_operations as operations
        from literate_ai.adapters.component_lock_planning import (
            FilesystemComponentLockPlanner,
        )

        component = self.root / row["path"]
        definition = ProjectConfigurationStore(self.root).read().definition
        with self._modeled(), ProjectConfigurationStore.layout_lock(self.root):
            planner = FilesystemComponentLockPlanner()
            roots = tuple(self.root / path for path in definition.flavor_roots)
            prepared = operations.prepare_component_lock(
                component,
                target=row["target"],
                flavors=(),
                flavor_roots=roots,
                planner=planner,
            )
            self.assertEqual(
                sorted(
                    path.relative_to(self.root).as_posix()
                    for path in (
                        operations.ComponentLockStore(prepared.component_root).path,
                        operations.ComponentResolutionAuditStore(
                            prepared.component_root, row["target"]
                        ).path,
                    )
                ),
                sorted(row["outputs"]),
            )
            report, status = operations.operate_component_lock(
                prepared,
                target=row["target"],
                flavors=(),
                flavor_roots=roots,
                planner=planner,
                check=True,
                difference=False,
            )
        delta = (
            {}
            if status == 0
            else _audit_delta(
                operations.ComponentResolutionAuditStore(
                    prepared.component_root, row["target"]
                )
                .read()
                .to_dict(),
                prepared.result.catalog_audit.to_dict(),
            )
        )
        return status, report, delta

    def assert_pending_then_renewed(self, row):
        """DESIGN §10 / ADR0071:93-96, :109: the pair moved as HISTORY; its
        path-bound catalog audit is STALE once the update changed the
        catalog inputs it binds, and renewal is the ordinary producer's
        POST-MIGRATION step, never an automatic rewrite. Asserted exactly:
        the historical lock is still CURRENT, the audit is stale ONLY in its
        catalog inputs (its lock and resolver bindings unchanged); then the
        public ``litai lock`` renewal re-issues it and the ORIGINAL checker
        reports the pair current, the current lock bytes untouched."""
        status, report, delta = self.original_check(row)
        detail = {
            "report": report,
            "audit_delta": delta,
            "catalog_effects": _catalog_effects(self.update_plan),
        }
        self.assertEqual(status, 1, detail)
        self.assertIs(report["current"], False, detail)
        self.assertEqual(report["lock"]["state"], "current", detail)
        self.assertEqual(report["catalog_audit"]["state"], "stale", detail)
        self.assertTrue(delta, detail)
        self.assertLessEqual(set(delta), {"catalog_identity", "candidates"}, detail)
        (lock,) = [
            path for path in row["outputs"] if path.endswith("component.lock.json")
        ]
        held = (self.root / lock).read_bytes()
        with self._modeled():
            code, value = invoke(
                "lock", str(self.root / row["path"]), "--target", row["target"]
            )
        self.assertEqual(code, 0, value)
        status, report, delta = self.original_check(row)
        self.assertEqual(
            (status, report["current"]), (0, True), {"report": report, "delta": delta}
        )
        self.assertEqual((self.root / lock).read_bytes(), held)


@unittest.skipUnless(os.name == "posix", "POSIX ladder fixture")
class GenuineOwnerRecoveryTests(
    OwnerRecoveryAssertions, GenuineLadderMixin, unittest.TestCase
):
    """The genuine starter Component, its pair current or renewed as the REAL
    producer decides."""

    def test_genuine_framework_namespace_pending_is_recovery_required(self):
        detected = self._check_state("pending", check=self._genuine)
        self.assertTrue(
            any(
                ".pending-" in name
                for name in detected.recovery_plan["observed"]["framework"][
                    "native_close_records"
                ]
            )
        )

    def test_genuine_framework_namespace_record_is_recovery_required(self):
        self._check_state("record", check=self._genuine)

    def test_genuine_framework_namespace_archived_is_recovery_required(self):
        detected = self._check_state(None, check=self._genuine)
        records = detected.recovery_plan["observed"]["framework"][
            "native_close_records"
        ]
        self.assertTrue(any(name.startswith("retired-source/") for name in records))


def _audit_delta(stored: dict, expected: dict) -> dict:
    """Diagnostic only (a failure message): the exact field-level delta
    between the stored catalog audit and the one the original producer
    prepares now; list fields report what each side has that the other
    lacks."""
    import json

    delta = {}
    for key in sorted(set(stored) | set(expected)):
        old, new = stored.get(key), expected.get(key)
        if old == new:
            continue
        if isinstance(old, list) and isinstance(new, list):
            olds = {json.dumps(item, sort_keys=True) for item in old}
            news = {json.dumps(item, sort_keys=True) for item in new}
            delta[key] = {
                "stored_only": sorted(olds - news),
                "expected_only": sorted(news - olds),
            }
        else:
            delta[key] = {"stored": old, "expected": new}
    return delta


def _catalog_effects(plan: dict) -> dict:
    """Diagnostic only: each owner's effect paths below a Component or Flavor
    catalog coordinate (the inputs a catalog audit binds)."""
    marks = ("samples/", "components/", "flavors/")
    return {
        row["owner"]: sorted(
            {
                str(effect.get("path") or effect.get("destination"))
                for effect in row["effects"]
                if isinstance(effect, dict)
                and any(
                    mark in str(effect.get("path") or effect.get("destination"))
                    for mark in marks
                )
            }
        )[:200]
        for row in plan["steps"]
    }


@unittest.skipUnless(os.name == "posix", "POSIX ladder fixture")
class CurrentGenuinePairContinuationTests(
    OwnerRecoveryAssertions, GenuineLadderMixin, unittest.TestCase
):
    """Codex #12-1: the genuine starter pair is CURRENT (the initializer's own
    producer output; local == baseline and the template lacks it). A full
    continuation keeps BOTH records (the renewal row's ``current`` binding,
    joined to the framework owner's original-component-producer placement),
    never a catalog retirement, and the original checker reports them
    current."""

    STALE = False

    def test_current_pair_full_continuation_keeps_both_records(self):
        self.fresh_update()
        row = self.assert_producer_pair_kept("current")
        (content,) = [
            row for row in self.update_plan["steps"] if row["owner"] == "content"
        ]
        self.assertTrue(content["applicable"], content)
        self.assert_pending_then_renewed(row)

    def test_later_ordinary_update_keeps_the_current_pair(self):
        """Codex #12b-1: after the layout continuation, a later ORDINARY
        contained update (the original content owner's plan and apply, no
        renewal chain) still classifies the producer pair from the producer's
        OWN durable records (lock store binding, audit bound to that lock):
        preserved-dynamic, never retired; both records stay exact and the
        original checker reports them current."""
        from literate_ai.adapters.project_update_apply import apply_project_update
        from literate_ai.adapters.project_updates import (
            FilesystemProjectUpdateAdapter,
        )

        self.fresh_update()
        self.assert_producer_pair_kept("current")
        origin = self.content_origin
        with self._modeled():
            plan = FilesystemProjectUpdateAdapter(origin_provider=lambda: origin).plan(
                self.root
            )
        pair = {
            item.path: item.classification.value
            for item in plan.files
            if item.path.endswith("samples/hello-component/component.lock.json")
            or item.path.endswith(
                "samples/hello-component/component.resolution-audit.host.json"
            )
        }
        self.assertEqual(len(pair), 2, pair)
        self.assertEqual(set(pair.values()), {"preserved-dynamic"}, pair)
        with self._modeled():
            apply_project_update(plan, self.root)
        row = self.assert_producer_pair_kept("current")
        self.assert_pending_then_renewed(row)


@unittest.skipUnless(os.name == "posix", "POSIX ladder fixture")
class StaleGenuineOwnerRecoveryTests(
    OwnerRecoveryAssertions, GenuineLadderMixin, unittest.TestCase
):
    """int17 P2: the genuine starter pair is stale, so the REAL renewal writes
    a STANDALONE witnessed framework renewal journal (v2, ``bound`` null)
    that the framework owner recovers and admits as ITS residue under F."""

    STALE = True

    def test_standalone_framework_renewal_is_owner_recovered_residue(self):
        import json

        from literate_ai.adapters import project_layout_framework_renewal as renewal

        meta, public = self._ladder()
        renewed = [
            Path(result["journal"])
            for row, result in self.renewals
            if row["path"] == "litai/samples/hello-component"
        ]
        self.assertEqual(len(renewed), 1, self.renewals)
        (journal,) = renewed
        record = json.loads((journal / "intent.json").read_bytes())
        self.assertEqual(
            record["schema"], "literate-ai/project-layout-framework-producer-renewal@2"
        )
        self.assertIsNone(record["bound"])
        self.assertEqual(record["plan_identity"], public["plan_identity"])
        self.assertEqual(
            renewal.standalone_renewal_journals(self.root, public["plan_identity"]),
            [journal],
        )
        self._close_framework(public)
        detected = self.assert_recovery_required(["framework", "metadata"])
        self.assertEqual(
            detected.recovery_plan["recoveries"][0]["standalone_renewals"],
            [journal.name],
        )
        self.resume_after_interruption(detected)
        self.assert_restored(self.roots)
        self.fresh_update()


@unittest.skipUnless(os.name == "posix", "POSIX ladder fixture")
class StandaloneUnderBoundFrameworkTests(
    OwnerRecoveryAssertions, GenuineLadderMixin, unittest.TestCase
):
    """Partition (int17): the framework renewal producer refuses a standalone
    call against the composer-BOUND framework journal of the REAL full update
    at its entry, before any write (the transition entry likewise routes
    through ``_stage``'s refusal)."""

    STALE = True

    def test_standalone_framework_renewal_under_a_bound_journal_refuses(self):
        import hashlib

        from literate_ai.adapters import project_layout_renewal_step as step
        from literate_ai.adapters.lifecycle_lock import project_lifecycle_lock
        from literate_ai.adapters.project_layout_framework_renewal import (
            renew_placed_framework_component,
        )
        from literate_ai.adapters.project_layout_lease import current_layout_lease

        self.fresh_update()
        # Both renewed records are kept exactly as the renewal issued them.
        renewed_row = self.assert_producer_pair_kept("renew")
        # The bound renewal RENEWED the stale genuine pair; the content owner
        # of the same update keeps exactly those recorded after-images
        # (producer-owned, preserved-dynamic), never retires them.
        (renewal,) = [
            row for row in self.update_plan["steps"] if row["owner"] == "renewal"
        ]
        renewed = [
            effect
            for effect in renewal["effects"]
            if effect["action"] == "renew"
            and effect["path"] == "litai/samples/hello-component"
        ]
        self.assertEqual(len(renewed), 1, renewal["effects"])
        for path, after in renewed[0]["after"].items():
            self.assertNotEqual(after, renewed[0]["before"][path])
            self.assertEqual(
                "sha256:" + hashlib.sha256((self.root / path).read_bytes()).hexdigest(),
                after,
            )
        framework = next(
            row["plan_identity"]
            for row in self.update_plan["steps"]
            if row["owner"] == "framework"
        )
        _journal, intent = tx._decode(self.root, framework)
        self.assertIsNotNone(intent["bound"])
        census = secure_census(self.root)
        with (
            self._modeled(),
            ProjectConfigurationStore.layout_lock(self.root),
            project_lifecycle_lock(
                self.root, operation="test.partition", layout_locked=True
            ),
        ):
            rows, prepared = step.native_renewal_rows(
                self.root, framework, step._catalog_identity(self.update_plan)
            )
            indices = [
                i for i, row in enumerate(rows) if row["placed_by"] == "framework"
            ]
            self.assertTrue(indices, rows)
            with self.assertRaises(ProjectLayoutPlanError) as raised:
                renew_placed_framework_component(
                    self.root,
                    framework,
                    prepared=prepared[indices[0]],
                    layout_lease=current_layout_lease(self.root),
                )
        self.assertEqual(
            raised.exception.code, "project.layout.framework_producer_renewal_conflict"
        )
        self.assertIn("composer-bound framework journal", str(raised.exception))
        self.assertEqual(secure_census(self.root), census)
        # Post-migration: the audit's honest pending state, then the
        # ordinary producer's renewal makes the pair current.
        self.assert_pending_then_renewed(renewed_row)


class CatalogLadderMixin(LadderMixin):
    """The Component catalog fixture with a STALE peer pair (``"flavor"``: the
    normal producer wrote it against an earlier Flavor revision): metadata ->
    catalog -> framework (a 3-owner chain) -> REAL renewal (the catalog pair
    RENEWS: a standalone witnessed @4 journal) -> catalog native close."""

    PEER = "litai/components/peer"
    # The catalog peer pair's producer state at build: "flavor" = STALE (the
    # REAL renewal renews it). ReconstructedLegacyPlacingTests (the promised
    # NO-renewal chain) builds it producer-CURRENT instead (int20 G2): the
    # normal-current guard is never relaxed and no renewal is added.
    STALE = "flavor"

    def _build(self):
        from literate_ai.adapters.project_layout_content_step import content_step
        from tests.critical.test_update_layout_content import _origin
        from tests.critical.test_update_layout_renewal_step import (
            _initialize_component_catalog_project,
        )
        from tests.support.fixtures_test_repository_updates import origin

        _initialize_component_catalog_project(self, stale=self.STALE)
        registered = composer.default_steps()
        content = _origin(self.root)
        self.steps = tuple(
            content_step(origin_provider=lambda: content)
            if step.name == "content"
            else step
            for step in registered
        )
        self.origin = origin()

    def modeled(self):
        return pcat.ComponentCatalogPrefixTests.modeled(self)

    def _ladder(self):
        meta, catalog, _journal = pcat.CompletedCatalogPrefixTests._catalog_prefix(self)
        public = self._apply_framework(meta)
        self._renew(public["plan_identity"], catalog["plan_identity"])
        return meta, catalog, public

    def _peer_journal(self):
        (journal,) = [
            Path(result["journal"])
            for row, result in self.renewals
            if row["path"] == self.PEER
        ]
        return journal

    def _check_state(self, state):
        _meta, catalog, framework = self._ladder()
        self._close_catalog(catalog, framework, state)
        detected = self.assert_recovery_required(["framework", "catalog", "metadata"])
        rows = {row["owner"]: row for row in detected.recovery_plan["recoveries"]}
        self.assertFalse(rows["catalog"]["bound"])
        self.assertEqual(rows["catalog"]["plan_identity"], catalog["plan_identity"])
        self.assertEqual(rows["framework"]["plan_identity"], framework["plan_identity"])
        self.assert_standalone_rows(detected)
        self.assertEqual(
            rows["catalog"]["standalone_renewals"], [self._peer_journal().name]
        )
        self.assertTrue(
            detected.recovery_plan["observed"]["catalog"]["native_close_records"]
        )
        self.recover_exactly(detected, ["framework", "catalog", "metadata"])
        self.assert_restored(["components/peer"])
        self.fresh_update()
        return detected

    def fresh_update(self):
        """A fresh FULL UPDATE (every default owner) plans and APPLIES, with
        the SAME reviewed ``--rewrite-reference`` decision the ladder's
        metadata owner applied (``_references``; int20 B), carried into the
        plan and the apply exactly (never a global allow)."""
        decisions = {"rewrite_reference": self._references()}
        self.assertEqual(decisions["rewrite_reference"], (_REFERENCE,))
        with self.modeled():
            plan = composer.plan_update_layout(
                self.root,
                decisions,
                steps=self.steps,
                content=composer.content_decisions(),
            )
        self.assertEqual(plan["state"], composer.LEGACY, plan)
        self.assertTrue(plan["applicable"], plan["blockers"])
        with self.modeled():
            result = composer.apply_update_layout(
                self.root,
                plan["update_plan_identity"],
                decisions,
                steps=self.steps,
                audit=pcat._no_findings,
                content=composer.content_decisions(),
            )
        self.assertEqual(result["status"], "applied", result)
        return result


@unittest.skipUnless(os.name == "posix", "POSIX ladder fixture")
class CatalogOwnerRecoveryTests(
    OwnerRecoveryAssertions, CatalogLadderMixin, unittest.TestCase
):
    """Catalog source-namespace retirement under the catalog placement journal
    (inherited imported Component ``components/peer``) in the 3-owner chain,
    with the REAL standalone catalog renewal (@4) recovered by the catalog
    owner and admitted as ITS residue under C."""

    def test_catalog_namespace_pending_is_recovery_required(self):
        self._check_state("pending")

    def test_catalog_namespace_record_is_recovery_required(self):
        self._check_state("record")

    def test_catalog_namespace_archived_is_recovery_required(self):
        self._check_state(None)

    def _refused_close(self, catalog, **successor):
        from literate_ai.adapters.project_layout_catalog_finalization import (
            finalize_catalog_components,
        )

        census = secure_census(self.root)
        with ProjectConfigurationStore.layout_lock(self.root):
            with self.assertRaises(ProjectLayoutPlanError) as raised:
                finalize_catalog_components(
                    self.root, catalog["plan_identity"], **successor
                )
        self.assertEqual(secure_census(self.root), census)
        return raised.exception

    def test_catalog_close_without_successor_identity_refuses(self):
        """Negative control (int20, B): the REAL catalog native close with the
        successor identity OMITTED refuses before any write while a standalone
        normal renewal names a successor epoch (``catalog_renewal._guard``)."""
        _meta, catalog, _framework = self._ladder()
        refused = self._refused_close(catalog)
        self.assertIn(
            "explicit original successor identity required for normal renewal",
            str(refused),
        )

    def test_catalog_close_with_a_different_successor_identity_refuses(self):
        """Negative control (int20, B): a successor identity that is NOT the
        canonically observed framework plan refuses before any write."""
        _meta, catalog, framework = self._ladder()
        other = "sha256:" + "c" * 64
        self.assertNotEqual(other, framework["plan_identity"])
        self._refused_close(catalog, successor_plan_identity=other)

    def test_standalone_catalog_renewal_is_witnessed_at4(self):
        import json

        from literate_ai.adapters import project_layout_catalog_renewal as renewal

        _meta, catalog, _framework = self._ladder()
        journal = self._peer_journal()
        record = json.loads((journal / "intent.json").read_bytes())
        self.assertEqual(record["schema"], "literate-ai/catalog-producer-renewal@4")
        self.assertIsNone(record["bound"])
        self.assertEqual(record["catalog_journal"], catalog["plan_identity"])
        for name in ("journal_security", "intent_node", "intent_security"):
            self.assertIn(name, record)
        for row in record["entries"].values():
            self.assertIn("after_security", row)
            self.assertIn("before_security", row)
        marker = json.loads((journal / "renewed").read_bytes())
        self.assertEqual(marker["marker"], "renewed")
        self.assertEqual(
            renewal.standalone_catalog_renewal_journals(
                self.root, catalog["plan_identity"]
            ),
            [journal],
        )
        # Disjoint partitions: never a bound journal of any step.
        self.assertEqual(
            renewal.bound_catalog_renewal_journals(self.root, "sha256:" + "d" * 64),
            [],
        )

    def test_interrupted_after_each_owner_resumes_to_a_fresh_full_update(self):
        _meta, catalog, framework = self._ladder()
        self._close_catalog(catalog, framework)
        detected = self.assert_recovery_required(["framework", "catalog", "metadata"])
        self.assert_standalone_rows(detected)
        self.resume_after_interruption(detected)
        self.assert_restored(["components/peer"])
        self.fresh_update()

    def _refused_plan(self, message):
        census = secure_census(self.root)
        state = composer.detect_layout_state(self.root)
        self.assertEqual(state.state, composer.BLOCKED, state)
        self.assertEqual(state.reasons[0], "project.layout.owner_recovery_ambiguous")
        with self.assertRaises(ProjectLayoutPlanError) as raised:
            composer.orphan_recovery_plan(
                self.root, _coordination(self.root), completed=True
            )
        self.assertEqual(
            raised.exception.code, "project.layout.owner_recovery_ambiguous"
        )
        self.assertIn(message, str(raised.exception))
        steps, calls = _recording_steps()
        with self.assertRaises(ProjectLayoutPlanError):
            composer.recover_update_layout(self.root, "sha256:" + "2" * 64, steps=steps)
        self.assertEqual(calls, [])
        self.assertEqual(secure_census(self.root), census)

    def test_bound_renewal_under_a_standalone_catalog_journal_refuses_typed(self):
        """Cross-partition: the REAL catalog renewal owner run with an explicit
        composer step identity (no composer step exists: a test-chosen
        ``bound``, as ``RenewalJournalWitnessTests.BOUND``) writes a genuine
        @3 journal under the UNBOUND ladder catalog journal; envelope-less
        recovery never adopts it (typed, nothing written)."""
        from literate_ai.adapters import project_layout_renewal_step as step
        from literate_ai.adapters.lifecycle_lock import project_lifecycle_lock
        from literate_ai.adapters.project_layout_catalog_renewal import (
            renew_placed_catalog_component,
        )
        from literate_ai.adapters.project_layout_lease import current_layout_lease

        meta, catalog, _journal = pcat.CompletedCatalogPrefixTests._catalog_prefix(self)
        framework = self._apply_framework(meta)
        with (
            self._modeled(),
            ProjectConfigurationStore.layout_lock(self.root),
            project_lifecycle_lock(
                self.root, operation="test.ladder.renew", layout_locked=True
            ),
        ):
            rows, prepared = step.native_renewal_rows(
                self.root, framework["plan_identity"], catalog["plan_identity"]
            )
            (index,) = [i for i, row in enumerate(rows) if row["path"] == self.PEER]
            result = renew_placed_catalog_component(
                self.root,
                catalog["plan_identity"],
                prepared=prepared[index],
                layout_lease=current_layout_lease(self.root),
                successor_plan_identity=framework["plan_identity"],
                bound="sha256:" + "e" * 64,
            )
        self.assertTrue(result["writes"], result)
        self._close_catalog(catalog, framework)
        self._refused_plan("a bound renewal names a standalone catalog journal")

    def test_historical_unwitnessed_at2_keeps_its_typed_refusal(self):
        """COMPATIBILITY GAP (recorded, int17): a historical @2 standalone
        catalog renewal carries NO owner-issued witness. Its historical wire
        representation is written over the SAME genuine native files of a
        real @4 journal by REMOVING the @4-only witness fields and markers'
        witness records (nothing fabricated; the owner's historical @2 marker
        bytes); envelope-less recovery keeps the exact typed refusal and
        never rebaselines security on observation."""
        import json

        from literate_ai.adapters import project_layout_catalog_renewal as renewal
        from literate_ai.contracts import canonical_identity, canonical_json_bytes

        _meta, catalog, framework = self._ladder()
        journal = self._peer_journal()
        path = journal / "intent.json"
        record = json.loads(path.read_bytes())
        record.pop("identity")
        for name in renewal._V3_FIELDS:
            record.pop(name)
        for row in record["entries"].values():
            row.pop("after_security")
            row.pop("before_security")
        record["schema"] = "literate-ai/catalog-producer-renewal@2"
        record["identity"] = canonical_identity(record).uri
        os.chmod(path, 0o600)
        path.unlink()
        path.write_bytes(canonical_json_bytes(record) + b"\n")
        marker = journal / "renewed"
        marker.unlink()
        marker.write_bytes(renewal._MARKERS["renewed"])
        self._close_catalog(catalog, framework)
        self._refused_plan(f"renewal journal binds no renewal step: {journal.name}")

    def test_misplaced_renewal_candidate_refuses_typed(self):
        """Exact, complete candidate equality: the genuine @4 journal copied
        to a second ``catalog-renewal-`` name is not at its owner coordinate,
        so discovery refuses typed and nothing is adopted."""
        import shutil

        _meta, catalog, framework = self._ladder()
        journal = self._peer_journal()
        self._close_catalog(catalog, framework)
        shutil.copytree(
            journal,
            journal.parent / ("catalog-renewal-" + "f" * 64),
            symlinks=True,
        )
        census = secure_census(self.root)
        state = composer.detect_layout_state(self.root)
        self.assertEqual(state.state, composer.BLOCKED, state)
        self.assertEqual(secure_census(self.root), census)


def _coordination(root):
    from literate_ai.adapters.project_layout_migration import layout_coordination

    return layout_coordination(Path(root))


@unittest.skipUnless(os.name == "posix", "POSIX ladder fixture")
class StandaloneUnderBoundPlacingTests(unittest.TestCase):
    """@4 partition (Codex int17): the catalog renewal producer refuses a
    standalone call against a composer-BOUND catalog journal BEFORE any write
    (the composer's own bound @3 catalog journal from the REAL chain over the
    Component catalog fixture)."""

    def setUp(self):
        from literate_ai.adapters.project_layout_catalog_step import catalog_step
        from literate_ai.adapters.project_layout_framework_step import framework_step
        from tests.critical.test_update_layout_renewal_step import (
            _initialize_component_catalog_project,
        )

        _initialize_component_catalog_project(self)
        self.steps = (composer.MetadataStep(), catalog_step(), framework_step())

    def test_standalone_catalog_renewal_under_a_bound_journal_refuses_unwritten(self):
        from literate_ai.adapters import project_layout_renewal_step as step
        from literate_ai.adapters.lifecycle_lock import project_lifecycle_lock
        from literate_ai.adapters.project_layout_catalog_renewal import (
            renew_placed_catalog_component,
        )
        from literate_ai.adapters.project_layout_continuation import _decode_intent
        from literate_ai.adapters.project_layout_lease import current_layout_lease

        with pcat.modeled_origin():
            plan = composer.plan_update_layout(
                self.root, pcat._DECISIONS, steps=self.steps
            )
            self.assertTrue(plan["applicable"], plan["blockers"])
            result = composer.apply_update_layout(
                self.root,
                plan["update_plan_identity"],
                pcat._DECISIONS,
                steps=self.steps,
                audit=pcat._no_findings,
            )
        self.assertEqual(result["status"], "applied", result)
        rows = {row["owner"]: row["plan_identity"] for row in plan["steps"]}
        _journal, intent = _decode_intent(self.root, rows["catalog"])
        self.assertIsNotNone(intent["bound"])
        census = secure_census(self.root)
        with (
            pcat.modeled_origin(),
            ProjectConfigurationStore.layout_lock(self.root),
            project_lifecycle_lock(
                self.root, operation="test.partition", layout_locked=True
            ),
        ):
            renewal_rows, prepared = step.native_renewal_rows(
                self.root, rows["framework"], rows["catalog"]
            )
            indices = [
                i for i, row in enumerate(renewal_rows) if row["placed_by"] == "catalog"
            ]
            self.assertTrue(indices, renewal_rows)
            with self.assertRaises(ProjectLayoutPlanError) as raised:
                renew_placed_catalog_component(
                    self.root,
                    rows["catalog"],
                    prepared=prepared[indices[0]],
                    layout_lease=current_layout_lease(self.root),
                    successor_plan_identity=rows["framework"],
                )
        self.assertEqual(
            raised.exception.code, "project.layout.catalog_producer_renewal_conflict"
        )
        self.assertIn("composer-bound catalog journal", str(raised.exception))
        self.assertEqual(secure_census(self.root), census)


class SuccessorResidueRegistrationTests(unittest.TestCase):
    """int17 (Codex: no trust on first use): the metadata owner's successor
    residue decoders are REGISTERED by each owner's own module body at import;
    a substitution before the first use and any other registration refuse
    typed. Memory-only (no fixture)."""

    def setUp(self):
        from literate_ai.adapters import project_layout_migration as migration

        self.migration = migration
        self.delegates = migration._residue_delegates()

    def test_every_owner_is_registered_at_import_and_reproved(self):
        self.assertEqual(set(self.migration._RESIDUE_PINS), set(self.delegates))
        for owner, function in self.delegates.items():
            self.assertIs(self.migration._RESIDUE_PINS[owner][0], function)
        self.assertEqual(
            self.migration._successor_residue(Path("/nonexistent"), Path("/x"), ()),
            set(),
        )

    def test_forged_decoder_before_first_use_refuses(self):
        import sys

        for function in self.delegates.values():
            module = sys.modules[function.__module__]

            def forged(*_args, **_kwargs):
                return set()

            with patch.object(module, function.__name__, forged):
                with self.assertRaises(ProjectLayoutPlanError) as raised:
                    self.migration._successor_residue(
                        Path("/nonexistent"), Path("/x"), ()
                    )
            self.assertEqual(raised.exception.code, "project.layout.recovery_conflict")

    def test_foreign_registration_refuses(self):
        saved = dict(self.migration._RESIDUE_PINS)
        self.addCleanup(self.migration._RESIDUE_PINS.update, saved)
        for owner, function in self.delegates.items():
            with self.assertRaises(ProjectLayoutPlanError):
                self.migration.register_successor_residue(owner, function)
            self.migration._RESIDUE_PINS.pop(owner)
            with self.assertRaises(ProjectLayoutPlanError):
                self.migration.register_successor_residue(owner, function)
            self.assertNotIn(owner, self.migration._RESIDUE_PINS)
            self.migration._RESIDUE_PINS[owner] = saved[owner]
        with self.assertRaises(ProjectLayoutPlanError):
            self.migration.register_successor_residue("foreign", lambda *a: set())


class StandaloneRegistrationTests(unittest.TestCase):
    """Codex int17 (no trust on first use): each placing owner's standalone
    residue decoder is REGISTERED by the renewal owner's own module body at
    import; a substitution before OR after the first use, and any other
    registration, refuse typed. Memory-only (no fixture)."""

    def _owners(self):
        from literate_ai.adapters import project_layout_catalog_renewal as catalog
        from literate_ai.adapters import project_layout_framework_renewal as frame

        return (
            (tx, frame, "rolled_back_standalone_renewal_residue", "_standalone_owner"),
            (
                native,
                catalog,
                "rolled_back_standalone_catalog_renewal_residue",
                "_standalone_catalog_owner",
            ),
        )

    def test_registered_at_owner_import_and_reproved(self):
        for placing, owner, name, accessor in self._owners():
            self.assertIs(placing._STANDALONE_PINS["residue"][0], vars(owner)[name])
            self.assertIs(getattr(placing, accessor)(), vars(owner)[name])

    def test_substitution_before_first_use_refuses(self):
        # The pin is the import-time registration, so a forged attribute
        # installed before ANY use is refused, never baselined.
        for placing, owner, name, accessor in self._owners():
            saved = dict(placing._STANDALONE_PINS)
            self.addCleanup(placing._STANDALONE_PINS.update, saved)

            def forged(*_args, **_kwargs):
                return []

            with patch.object(owner, name, forged):
                with self.assertRaises(ProjectLayoutPlanError):
                    getattr(placing, accessor)()
            self.assertEqual(placing._STANDALONE_PINS, saved)

    def test_registration_outside_the_owner_import_refuses(self):
        for placing, owner, name, _accessor in self._owners():
            saved = dict(placing._STANDALONE_PINS)
            with self.assertRaises(ProjectLayoutPlanError):
                placing.register_standalone_residue(vars(owner)[name])
            placing._STANDALONE_PINS.clear()
            try:
                with self.assertRaises(ProjectLayoutPlanError):
                    placing.register_standalone_residue(vars(owner)[name])
            finally:
                placing._STANDALONE_PINS.update(saved)


@unittest.skipUnless(os.name == "posix", "POSIX FIFO/symlink leaves")
class PreDecodeBoundsTests(unittest.TestCase):
    """int16 (Codex read-bound audit): envelope-less discovery reads each owner
    intent ONLY through the original owners' bounded direct-file reader and
    scans each coordinate ONLY through the owners' budgeted entry scan. A
    FIFO, a symlinked leaf and an oversized intent refuse typed BEFORE any
    open of the leaf; a scan over the explicit budget refuses typed. No ladder
    fixture (a few directory entries)."""

    def setUp(self):
        import tempfile

        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve() / "project"
        self.literate = self.root / "litai" / ".literate"
        self.literate.mkdir(parents=True)

    def _refused_unopened(self, call, leaf, code="project.layout.path_unsafe"):
        real, opened = os.open, []

        def recording(path, *args, **kwargs):
            opened.append(Path(path))
            return real(path, *args, **kwargs)

        with patch.object(os, "open", recording):
            with self.assertRaises(ProjectLayoutPlanError) as raised:
                call()
        self.assertEqual(raised.exception.code, code)
        self.assertNotIn(leaf, opened)

    def _journals(self, kind):
        journal = self.literate / f"{kind}-{'c' * 64}"
        journal.mkdir()
        return journal, journal / "intent.json"

    def _catalog(self, leaf_maker):
        journal, leaf = self._journals("catalog-placement")
        leaf_maker(leaf)
        self._refused_unopened(
            lambda: composer._catalog_custody(self.root, journal, live=True), leaf
        )

    def _renewal(self, leaf_maker):
        _journal, leaf = self._journals("framework-renewal")
        leaf_maker(leaf)
        self._refused_unopened(
            lambda: composer._orphan_renewal(self.literate, None), leaf
        )

    def _fifo(self, leaf):
        os.mkfifo(leaf)

    def _symlink(self, leaf):
        target = self.root / "outside.json"
        target.write_bytes(b'{"plan": {"plan_identity": "x"}}\n')
        os.symlink(target, leaf)

    def _oversized(self, leaf):
        leaf.write_bytes(b"{" + b" " * 62 + b"}")

    def test_fifo_intent_refuses_typed_unread(self):
        self._catalog(self._fifo)
        self._renewal(self._fifo)

    def test_symlinked_intent_refuses_typed_unread(self):
        self._catalog(self._symlink)
        self._renewal(self._symlink)

    def test_oversized_intent_refuses_typed_unread(self):
        from literate_ai.adapters import project_layout_migration as migration

        with patch.object(migration, "_MAX_FILE_BYTES", 16):
            self._catalog(self._oversized)
            self._renewal(self._oversized)

    def _owner_queries(self):
        from literate_ai.adapters import project_layout_catalog_renewal as catalog
        from literate_ai.adapters import project_layout_framework_renewal as frame

        identity = "sha256:" + "a" * 64
        return (
            lambda: frame.standalone_renewal_journals(self.root, identity),
            lambda: frame.bound_renewal_journals(self.root, identity),
            lambda: catalog.standalone_catalog_renewal_journals(self.root, identity),
            lambda: catalog.bound_catalog_renewal_journals(self.root, identity),
        )

    def test_owner_renewal_discovery_refuses_an_unsafe_directory(self):
        """int17 (Codex): the renewal owners' DIRECT discovery uses the
        budgeted safe scan: a linked ``.literate`` refuses typed."""
        outside = self.root / "outside"
        outside.mkdir()
        self.literate.rmdir()
        os.symlink(outside, self.literate)
        for call in self._owner_queries():
            with self.assertRaises(ProjectLayoutPlanError) as raised:
                call()
            self.assertEqual(raised.exception.code, "project.layout.recovery_conflict")

    def test_owner_renewal_discovery_over_the_entry_budget_refuses(self):
        for index in range(12):
            (self.literate / f"unrelated-{index:02d}").mkdir()
        with patch.object(native, "_MAX_ENTRIES", 4):
            for call in self._owner_queries():
                with self.assertRaises(ProjectLayoutPlanError) as raised:
                    call()
                self.assertEqual(raised.exception.code, "project.layout.entry_limit")

    def test_scan_over_the_entry_budget_refuses_typed(self):
        for index in range(12):
            (self.literate / f"framework-placement-{index:064d}").mkdir()
        with patch.object(native, "_MAX_ENTRIES", 4):
            for call in (
                lambda: composer._owner_journals(
                    self.literate, "framework-placement-", set()
                ),
                lambda: composer._orphan_renewal(self.literate, None),
                lambda: tx.native_close_started(self.root),
            ):
                with self.assertRaises(ProjectLayoutPlanError) as raised:
                    call()
                self.assertEqual(raised.exception.code, "project.layout.entry_limit")


# --------------------------------------------------------------------------
# int19 (F-1, LEGACY-LADDER-73 recommendation 9): placing-schema preflight.
#
# The schema constants below are the OWNERS' authentic constants, read from
# the owner modules (never restated). A placing journal the owners' metadata
# residue admission cannot accept (framework v1-v3, catalog @1/@2) refuses
# typed ``legacy_ladder_unproven`` INSIDE ``orphan_recovery_plan``: before any
# recovery/compensation payload write (the public recover still takes the
# standard layout/lifecycle coordination; no whole-filesystem zero-write claim
# is made). The historical RENEWAL refusal keeps its int17 code and message.

_LEGACY = "project.layout.legacy_ladder_unproven"
_FAKE = Path("/int19-modelled-never-created/project")
_NODE = [1, 2, 0o40755]


def _legacy_placing():
    return (
        ("framework", tx._JOURNAL_V1),
        ("framework", tx._JOURNAL_V2),
        ("framework", tx._JOURNAL_V3),
        ("catalog", native._JOURNAL_V1),
        ("catalog", native._JOURNAL),
    )


def _custody(owner, schema, *, close=True):
    identity = "sha256:" + ("f" if owner == "framework" else "c") * 64
    value = {
        "plan_identity": identity,
        "schema": schema,
        "bound": False,
        "journal_identity": "sha256:" + "9" * 64,
        "framework_node": list(_NODE),
        "native_close": close,
        "rolled_back": False,
        "records": ["retired-source/closure.json"] if close else [],
    }
    if owner == "framework":
        value["native_plan_identity"] = identity
    return value


class _Modelled:
    """MODELLED orchestration (memory-only; no fixture, no filesystem): every
    I/O seam of ``orphan_recovery_plan`` and of the public
    ``recover_update_layout`` is replaced, and the canonical custody
    decoders are modelled to return what the canonical decoders return for
    the given AUTHENTIC owner schema. Every filesystem mutator records."""

    def __init__(self, test, framework=None, catalog=None):
        from contextlib import ExitStack

        from literate_ai.adapters import exclusive_directory
        from literate_ai.adapters import project_layout_catalog_renewal as cren
        from literate_ai.adapters import project_layout_framework_renewal as fren
        from literate_ai.adapters import project_layout_migration as migration
        from literate_ai.adapters import project_layout_native_identity as ident
        from literate_ai.adapters import project_layout_update_envelope as envelope

        self.literate = _FAKE / "litai" / ".literate"
        self.paths = {
            "framework": self.literate / ("framework-placement-" + "f" * 64),
            "catalog": self.literate / ("catalog-placement-" + "c" * 64),
        }
        custodies = {"framework": framework, "catalog": catalog}
        self.mutations, self.compensated = [], []
        self.stack = stack = ExitStack()
        test.addCleanup(stack.close)

        def journals(_literate, prefix, _excluded):
            owner = prefix.split("-", 1)[0]
            return [self.paths[owner]] if custodies[owner] is not None else []

        def evidence(path, owner):
            custody = custodies[owner]
            return custody["records"] if path == self.paths[owner] and custody else []

        def custody_of(owner):
            def decode(_root, path, *, live=True):
                test.assertEqual(path, self.paths[owner])
                return dict(custodies[owner])

            return decode

        def mutator(name):
            def record(*args, **kwargs):
                self.mutations.append((name, args))
                raise AssertionError(f"modelled recovery wrote: {name}")

            return record

        for target, name, value in (
            (composer, "_orphan_base", lambda root, c: (_FAKE / "litai", True)),
            (composer, "_exists", lambda path: True),
            (composer, "_owner_journals", journals),
            (
                composer,
                "_catalog_evidence",
                lambda path: evidence(path, "catalog"),
            ),
            (
                composer,
                "_orphan_metadata",
                lambda root, c, completed: {
                    "plan_identity": "sha256:" + "a" * 64,
                    "journal_identity": "sha256:" + "b" * 64,
                    "future_node": list(_NODE),
                },
            ),
            (composer, "_envelope_bound_names", lambda c, identity: set()),
            (composer, "_scan", lambda directory: []),
            (composer, "_catalog_custody", custody_of("catalog")),
            (composer, "detect_layout_state", self._detected),
            (composer, "_recover_orphan", self._recover),
            (tx, "framework_journal_custody", custody_of("framework")),
            (tx, "close_evidence", lambda path: evidence(path, "framework")),
            (exclusive_directory, "directory_node", lambda path: list(_NODE)),
            (ident, "native_node", lambda value: value),
            (fren, "standalone_renewal_journals", lambda *a: []),
            (cren, "standalone_catalog_renewal_journals", lambda *a: []),
            (
                migration,
                "layout_coordination",
                lambda root: _Coordination(_FAKE / ".literate-layout"),
            ),
            (envelope, "load_envelope", lambda c, root: None),
            (
                ProjectConfigurationStore,
                "layout_lock",
                staticmethod(lambda root: _NullLock()),
            ),
            (os, "mkdir", mutator("mkdir")),
            (os, "rename", mutator("rename")),
            (os, "replace", mutator("replace")),
            (os, "unlink", mutator("unlink")),
            (os, "rmdir", mutator("rmdir")),
        ):
            stack.enter_context(patch.object(target, name, value))

    def _detected(self, start, **_kwargs):
        return composer.LayoutState(composer.BLOCKED, _FAKE)

    def _recover(self, root, selected, orphan, expected, coordination, locks):
        self.compensated.append(orphan)
        return {"status": "compensated", "recovery_plan": orphan}

    def plan(self):
        return composer.orphan_recovery_plan(
            _FAKE, _Coordination(_FAKE / ".literate-layout"), completed=True
        )

    def recover(self, expected):
        return composer.recover_update_layout(_FAKE, expected, steps=())


class _Coordination:
    def __init__(self, base):
        self.journal = base / "journal"


class _NullLock:
    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class PlacingSchemaPreflightTests(unittest.TestCase):
    """int19 F-1. MODELLED canonical decoders (memory-only, runnable under
    the capacity hold): an old placing journal with NO renewal refuses typed
    at plan time, before any recovery/compensation payload write; the
    modern framework v4 / catalog @3 controls still plan."""

    def assert_refused(self, owner, schema, modelled):
        with self.assertRaises(ProjectLayoutPlanError) as raised:
            modelled.plan()
        self.assertEqual(raised.exception.code, _LEGACY)
        (row,) = raised.exception.legacy
        self.assertEqual(row["owner"], owner)
        self.assertEqual(row["kind"], "placing")
        self.assertEqual(row["placing_schema"], schema)
        self.assertEqual(row["journal"], ".literate/" + modelled.paths[owner].name)
        self.assertIn(modelled.paths[owner].name, str(raised.exception))
        return raised.exception

    def test_each_old_placing_schema_refuses_typed_at_plan_time(self):
        for owner, schema in _legacy_placing():
            with self.subTest(owner=owner, schema=schema):
                modelled = _Modelled(self, **{owner: _custody(owner, schema)})
                self.assert_refused(owner, schema, modelled)
                modelled.stack.close()

    def test_old_placing_refuses_before_any_compensation_payload_write(self):
        """The no-write COUNTER (modelled): the PUBLIC recover refuses the
        old placing (framework v1-v3, catalog @1/@2; no renewal) inside
        ``orphan_recovery_plan``; owner compensation is never entered and
        no filesystem mutator is called."""
        for owner, schema in _legacy_placing():
            with self.subTest(owner=owner, schema=schema):
                modelled = _Modelled(self, **{owner: _custody(owner, schema)})
                with self.assertRaises(ProjectLayoutPlanError) as raised:
                    modelled.recover("sha256:" + "1" * 64)
                self.assertEqual(raised.exception.code, _LEGACY)
                self.assertEqual(modelled.compensated, [])
                self.assertEqual(modelled.mutations, [])
                modelled.stack.close()

    def test_old_placing_with_a_closed_modern_partner_still_refuses(self):
        """Catalog @2 placing beside a natively closed framework v4 (and the
        reverse): the preflight names exactly the old journal."""
        modelled = _Modelled(
            self,
            framework=_custody("framework", tx._JOURNAL_V4),
            catalog=_custody("catalog", native._JOURNAL, close=False),
        )
        self.assert_refused("catalog", native._JOURNAL, modelled)
        modelled.stack.close()
        modelled = _Modelled(
            self,
            framework=_custody("framework", tx._JOURNAL_V3, close=False),
            catalog=_custody("catalog", native._JOURNAL_V3),
        )
        self.assert_refused("framework", tx._JOURNAL_V3, modelled)

    def test_modern_witnessed_placing_still_plans_and_recovers(self):
        """POSITIVE CONTROLS (modelled): framework v4 plans [framework,
        metadata]; catalog @3 plans [catalog, metadata]; both plan
        [framework, catalog, metadata]; recover enters owner recovery with
        the exact plan."""
        cases = (
            ({"framework": _custody("framework", tx._JOURNAL_V4)}, ["framework"]),
            ({"catalog": _custody("catalog", native._JOURNAL_V3)}, ["catalog"]),
            (
                {
                    "framework": _custody("framework", tx._JOURNAL_V4),
                    "catalog": _custody("catalog", native._JOURNAL_V3),
                },
                ["framework", "catalog"],
            ),
        )
        for custodies, owners in cases:
            with self.subTest(owners=owners):
                modelled = _Modelled(self, **custodies)
                plan = modelled.plan()
                self.assertEqual(
                    [row["owner"] for row in plan["recoveries"]], [*owners, "metadata"]
                )
                result = modelled.recover(plan["update_plan_identity"])
                self.assertEqual(result["status"], "compensated")
                self.assertEqual(
                    [p["update_plan_identity"] for p in modelled.compensated],
                    [plan["update_plan_identity"]],
                )
                self.assertEqual(modelled.mutations, [])
                modelled.stack.close()

    def test_preflight_reads_the_schema_only_from_the_canonical_decoder(self):
        """Decoder failure (modelled), no read-bounds bypass: when the
        canonical custody decoder refuses, the refusal is the DECODER'S own
        typed code; the preflight is never reached and the composer never
        reads a placing intent itself."""
        for owner, code in (
            ("framework", "framework_transaction_conflict"),
            ("catalog", "recovery_conflict"),
        ):
            with self.subTest(owner=owner):
                modelled = _Modelled(
                    self, **{owner: _custody(owner, _legacy_placing()[0][1])}
                )

                def refuse(*_args, code=code, **_kwargs):
                    raise ProjectLayoutPlanError(code, "canonical decoder refused")

                target = tx if owner == "framework" else composer
                name = (
                    "framework_journal_custody"
                    if owner == "framework"
                    else "_catalog_custody"
                )
                reads = []
                with (
                    patch.object(target, name, refuse),
                    patch.object(
                        composer,
                        "_bounded_record",
                        lambda path, reads=reads: reads.append(path),
                    ),
                    patch.object(
                        composer,
                        "_placing_preflight",
                        lambda placing: self.fail("preflight reached"),
                    ),
                ):
                    with self.assertRaises(ProjectLayoutPlanError) as raised:
                        modelled.plan()
                self.assertEqual(raised.exception.code, "project.layout." + code)
                self.assertIsNone(getattr(raised.exception, "legacy", None))
                self.assertEqual(reads, [])
                modelled.stack.close()

    def test_preflight_uses_the_owners_authentic_schema_constants(self):
        """The supported pairing is exactly the owners' witnessed schemas the
        residue admissions accept (framework v4, catalog @3)."""
        for owner, schema in (
            ("framework", tx._JOURNAL_V4),
            ("catalog", native._JOURNAL_V3),
        ):
            self.assertIsNone(
                composer._placing_preflight(
                    {owner: (Path("x"), _custody(owner, schema))}
                )
            )


class HistoricalRenewalDiagnosticTests(unittest.TestCase):
    """int19: a historical unwitnessed renewal keeps its int17 typed code
    (``owner_recovery_ambiguous``) and EXACT message; the classification is
    a SEPARATE read-only diagnostic (``legacy``). Memory-only (modelled
    bounded reader; the metadata ``future`` base, so no row is observed)."""

    def test_historical_catalog_renewal_keeps_code_and_message(self):
        from literate_ai.adapters import project_layout_catalog_renewal as cren

        literate = _FAKE / "litai" / ".literate"
        name = "catalog-renewal-" + "d" * 64
        custody = _custody("catalog", native._JOURNAL_V3)
        record = {
            "schema": cren._SCHEMA,
            "plan_identity": custody["plan_identity"],
            "bound": None,
        }
        with (
            patch.object(composer, "_scan", lambda directory: [name]),
            patch.object(composer, "_bounded_record", lambda path: record),
            patch.object(composer, "_exists", lambda path: path.name == "renewed"),
        ):
            with self.assertRaises(ProjectLayoutPlanError) as raised:
                composer._orphan_renewal(
                    literate, None, custody, root=_FAKE, live=False
                )
        self.assertEqual(
            raised.exception.code, "project.layout.owner_recovery_ambiguous"
        )
        self.assertEqual(
            str(raised.exception), f"renewal journal binds no renewal step: {name}"
        )
        self.assertEqual(
            raised.exception.legacy,
            [
                {
                    "owner": "catalog",
                    "kind": "renewal",
                    "journal": ".literate/" + name,
                    "renewal_schema": cren._SCHEMA,
                    "placing_schema": native._JOURNAL_V3,
                    "markers": ["renewed"],
                    "rows": "unobserved",
                }
            ],
        )

    def test_unknown_schema_gains_no_legacy_classification(self):
        """FOREIGN-DATA NEGATIVE (labelled): an unknown schema is never
        classified as a development-build journal."""
        literate = _FAKE / "litai" / ".literate"
        name = "framework-renewal-" + "e" * 64
        with (
            patch.object(composer, "_scan", lambda directory: [name]),
            patch.object(composer, "_bounded_record", lambda path: {"schema": "x"}),
        ):
            with self.assertRaises(ProjectLayoutPlanError) as raised:
                composer._orphan_renewal(literate, None, root=_FAKE, live=False)
        self.assertEqual(
            raised.exception.code, "project.layout.owner_recovery_ambiguous"
        )
        self.assertIsNone(getattr(raised.exception, "legacy", None))


class LegacyLadderGuidanceTests(unittest.TestCase):
    """int19: CLI operator guidance (memory-only, the public update stage
    with the layout detection modelled): the found state, not recoverable
    automatically, refused before any recovery/compensation payload write.
    It names no supported resolution and claims no scope change."""

    ROW = {
        "owner": "framework",
        "kind": "placing",
        "journal": ".literate/framework-placement-" + "f" * 64,
        "placing_schema": tx._JOURNAL_V3,
        "supported_schema": tx._JOURNAL_V4,
        "bound": False,
        "native_close": True,
        "rolled_back": False,
    }

    def _args(self, **values):
        import argparse

        defaults = dict(
            path=str(_FAKE),
            apply=False,
            acknowledge=False,
            expect_plan=None,
            recover=False,
            rewrite_reference=[],
            declare_application=[],
        )
        defaults.update(values)
        return argparse.Namespace(**defaults)

    def assert_guidance(self, message):
        self.assertIn(self.ROW["journal"], message)
        self.assertIn(tx._JOURNAL_V3, message)
        self.assertIn("not recoverable automatically", message)
        self.assertIn("Nothing was recovered or compensated", message)
        for claim in ("§7.3", "deferred", "supported resolution", "git "):
            self.assertNotIn(claim, message)

    def test_blocked_state_reports_the_guidance(self):
        from literate_ai.cli.errors import CliFailure
        from literate_ai.cli.project import _update_layout_stage

        state = composer.LayoutState(
            composer.BLOCKED,
            _FAKE,
            (_LEGACY, composer.NATIVE_CLOSE_NOT_FINALIZED),
            legacy=(dict(self.ROW),),
        )
        self.assertEqual(state.to_dict()["legacy"], [self.ROW])
        with patch.object(composer, "detect_layout_state", lambda *a, **k: state):
            with self.assertRaises(CliFailure) as raised:
                _update_layout_stage(self._args())
        self.assertEqual(raised.exception.code, _LEGACY)
        self.assert_guidance(raised.exception.message)

    def test_recover_refusal_reports_the_guidance(self):
        from literate_ai.cli.errors import CliFailure
        from literate_ai.cli.project import _update_layout_stage

        def refuse(*_args, **_kwargs):
            error = ProjectLayoutPlanError("legacy_ladder_unproven", "refused")
            error.legacy = [dict(self.ROW)]
            raise error

        state = composer.LayoutState(composer.BLOCKED, _FAKE)
        with (
            patch.object(composer, "detect_layout_state", lambda *a, **k: state),
            patch.object(composer, "recover_update_layout", refuse),
        ):
            with self.assertRaises(CliFailure) as raised:
                _update_layout_stage(
                    self._args(
                        recover=True, acknowledge=True, expect_plan="sha256:" + "1" * 64
                    )
                )
        self.assertEqual(raised.exception.code, _LEGACY)
        self.assertTrue(raised.exception.message.startswith("refused. Found"))
        self.assert_guidance(raised.exception.message)


def _rewrite_intent(journal, reconstruct, markers):
    """RECONSTRUCTED legacy wire shape over the SAME genuine native files:
    owner-witness fields REMOVED from the real owner's intent (nothing
    fabricated), identity recomputed by the canonical identity function,
    present terminal markers replaced by the owner's historical fixed bytes."""
    import json

    from literate_ai.contracts import canonical_identity, canonical_json_bytes

    path = journal / "intent.json"
    record = json.loads(path.read_bytes())
    record.pop("identity")
    reconstruct(record)
    record["identity"] = canonical_identity(record).uri
    os.chmod(path, 0o600)
    path.unlink()
    path.write_bytes(canonical_json_bytes(record) + b"\n")
    for name, content in markers.items():
        marker = journal / name
        if marker.exists():
            marker.unlink()
            marker.write_bytes(content)


def _framework_v3(record):
    for name in ("bound", "intent_node", "intent_security", "witnesses"):
        record.pop(name)
    record["schema"] = tx._JOURNAL_V3


def _framework_v2(record):
    _framework_v3(record)
    record.pop("journal_security")
    for row in record["entries"].values():
        row.pop("security")
    record["schema"] = tx._JOURNAL_V2


def _framework_v1(record):
    _framework_v2(record)
    record["journal_directories"].pop("retired-source")
    record["schema"] = tx._JOURNAL_V1


def _catalog_at2(record):
    for name in (
        "bound",
        "intent_node",
        "intent_security",
        "journal_security",
        "witnesses",
    ):
        record.pop(name)
    # int23 (PC v2): closure reservations exist only in a v3 intent; an
    # authentic @2 never recorded them (the decoder admits them on v3 only).
    record.pop("closure_reservations", None)
    record["schema"] = native._JOURNAL


@unittest.skipUnless(os.name == "posix", "POSIX ladder fixture")
class ReconstructedLegacyPlacingTests(CatalogLadderMixin, unittest.TestCase):
    """RECONSTRUCTED (labelled; fixture; UNRUN under the capacity hold).
    The 3-owner catalog chain WITHOUT any renewal; the catalog native close
    runs through its REAL owner; then ONE placing journal's wire is rewritten
    to an older owner schema by REMOVING its witness fields. Proves the
    preflight on the reconstructed SHAPE only, never an authentic historical
    pairing (see ``HistoricalPlacingFixtureGateTests``)."""

    STALE = False  # producer-CURRENT pair: the chain needs no renewal (G2)

    def _chain(self):
        meta, catalog, _journal = pcat.CompletedCatalogPrefixTests._catalog_prefix(self)
        public = self._apply_framework(meta)
        self._close_catalog(catalog, public)
        return catalog, public

    def _journal(self, prefix):
        (journal,) = (self.root / "litai/.literate").glob(prefix + "*")
        return journal

    def assert_refused_before_compensation(self, owner, schema):
        census = secure_census(self.root)
        coordinates = _coordination_coordinates(self.root)
        state = composer.detect_layout_state(self.root)
        self.assertEqual(state.state, composer.BLOCKED, state)
        self.assertEqual(state.reasons[0], _LEGACY)
        self.assertEqual(
            [(row["owner"], row["placing_schema"]) for row in state.legacy],
            [(owner, schema)],
        )
        steps, calls = _recording_steps()
        with self.assertRaises(ProjectLayoutPlanError) as raised:
            composer.recover_update_layout(self.root, "sha256:" + "3" * 64, steps=steps)
        self.assertEqual(raised.exception.code, _LEGACY)
        self.assertEqual(calls, [])  # owner compensation never entered
        _assert_no_payload_write(self, self.root, census, coordinates)
        # Full CLI (held): the public refusal carries the guidance.
        for arguments in (
            ("update", str(self.root)),
            (
                "update",
                str(self.root),
                "--recover",
                "--acknowledge",
                "--expect-plan",
                "sha256:" + "3" * 64,
            ),
        ):
            _code, packet = invoke(*arguments)
            self.assertEqual(packet["error"]["code"], _LEGACY, packet)
            self.assertIn("not recoverable automatically", packet["error"]["message"])
        _assert_no_payload_write(self, self.root, census, coordinates)

    def test_reconstructed_catalog_at2_placing_refuses(self):
        catalog, _public = self._chain()
        _rewrite_intent(
            self._journal("catalog-placement-"), _catalog_at2, native._MARKER_BYTES
        )
        self.assert_refused_before_compensation("catalog", native._JOURNAL)

    def test_reconstructed_framework_v1_v2_v3_placing_refuses(self):
        for schema, reconstruct in (
            (tx._JOURNAL_V3, _framework_v3),
            (tx._JOURNAL_V2, _framework_v2),
            (tx._JOURNAL_V1, _framework_v1),
        ):
            with self.subTest(schema=schema):
                self._build()
                _catalog, _public = self._chain()
                journal = self._journal("framework-placement-")
                _rewrite_intent(journal, reconstruct, tx._MARKERS)
                if schema == tx._JOURNAL_V1:
                    (journal / "retired-source").rmdir()  # v1 had no such area
                self.assert_refused_before_compensation("framework", schema)

    def test_reconstructed_decoder_failure_keeps_the_decoders_refusal(self):
        """Decoder failure (fixture): a reconstructed framework v2 intent
        whose identity no longer matches its bytes refuses with the canonical
        decoder's own typed code; the preflight is not reached."""
        self._chain()
        journal = self._journal("framework-placement-")
        _rewrite_intent(journal, _framework_v2, tx._MARKERS)
        path = journal / "intent.json"
        raw = path.read_bytes().replace(b'"mode"', b'"mode" ', 1)
        os.chmod(path, 0o600)
        path.unlink()
        path.write_bytes(raw)
        census = secure_census(self.root)
        coordinates = _coordination_coordinates(self.root)
        steps, calls = _recording_steps()
        with self.assertRaises(ProjectLayoutPlanError) as raised:
            composer.recover_update_layout(self.root, "sha256:" + "4" * 64, steps=steps)
        self.assertNotEqual(raised.exception.code, _LEGACY)
        self.assertEqual(calls, [])
        _assert_no_payload_write(self, self.root, census, coordinates)

    def test_witnessed_placing_without_renewal_still_recovers(self):
        """POSITIVE CONTROL (fixture): catalog @3 x framework v4, no renewal:
        plans [framework, catalog, metadata], recovers exactly, restores."""
        self._chain()
        detected = OwnerRecoveryAssertions.assert_recovery_required(
            self, ["framework", "catalog", "metadata"]
        )
        OwnerRecoveryAssertions.recover_exactly(
            self, detected, ["framework", "catalog", "metadata"]
        )


# Required authentic cases (LEGACY-LADDER-73 §1.2/§5), each with its
# PINNED historical producer window: the producer commit must descend from
# ``first`` and must contain NONE of ``superseded`` (the commits that
# replaced that schema). Coverage is validated exactly; arbitrary directories are
# never accepted.
_HISTORICAL_CASES = {
    # L3: catalog placing @2 x renewal @2-B, natively closed.
    "L3": {"first": "0d6fc7b4b", "superseded": ("af915305b",), "owner": "catalog"},
    # L4: framework placing v4 x renewal v1 (core line before the v2 merge).
    "L4": {
        "first": "723241eed",
        "superseded": ("4d36e83f5", "20d6dcfe2"),
        "owner": "framework",
    },
    # L5a: framework placing v2, native close, no renewal.
    "L5a": {"first": "ddbd8640f", "superseded": ("e525a0b14",), "owner": "framework"},
    # L5b: framework placing v3, native close, no renewal.
    "L5b": {"first": "e525a0b14", "superseded": ("723241eed",), "owner": "framework"},
}
_HELD = (
    "HELD: authentic historical fixtures required (LITAI_LEGACY_LADDER_FIXTURES "
    "unset); this historical gate is UNEXECUTED, never a pass"
)


def _coordination_coordinates(root):
    """The PRECISE layout/lifecycle coordination the public recover takes for
    THIS root (relative paths; nothing else is ever excluded from the
    payload claim): the L1 layout lock file (``ProjectConfigurationStore.
    layout_lock``: ``(layout_metadata_directory(root) or root) /
    "literate-layout"`` under the manifest lock's ``.<name>.write.lock``
    rule, ``projects._lock``), and the lifecycle lock file
    (``composer._lifecycle_coordinate(root, root)``) with the two lock
    directories its owner may create. Returns ``(files, directories)``."""
    root = Path(root).resolve()
    metadata = ProjectConfigurationStore.layout_metadata_directory(root)
    layout = (metadata or root) / "literate-layout"
    layout = layout.with_name(f".{layout.name}.write.lock")
    lifecycle = composer._lifecycle_coordinate(root, root)
    files = {
        path.relative_to(root).as_posix()
        for path in (layout, lifecycle)
        if path.is_relative_to(root)
    }
    directories = {
        path.relative_to(root).as_posix()
        for path in (lifecycle.parent, lifecycle.parent.parent)
        if path.is_relative_to(root)
    }
    return frozenset(files), frozenset(directories)


def _split_census(census, coordinates):
    """PURE: ``(payload, coordination)``. Only the EXACT coordinate paths are
    coordination; every other path (an application ``app.lock``, any
    ``.git`` member) stays in the payload claim."""
    owned = coordinates[0] | coordinates[1]
    return (
        {path: row for path, row in census.items() if path not in owned},
        {path: row for path, row in census.items() if path in owned},
    )


def _coordination_transitions(before, after, coordinates):
    """PURE: the coordination entries' violations of the allowed transitions
    (empty when allowed). A coordinate may stay, appear (lock files as
    regular files, lock directories as directories) or be retired. A
    retained one keeps its identity: inode, mode and native security (a
    lock file's record bytes may change)."""
    import stat as kinds

    files, directories = coordinates
    violations = []
    for path in sorted(set(before) | set(after)):
        if path not in files | directories:
            violations.append((path, "not a coordination coordinate"))
        elif path in before and path in after:
            old, new = before[path], after[path]
            if (old[0], old[1], old[3]) != (new[0], new[1], new[3]):
                violations.append((path, "retained coordinate changed identity"))
        elif path in after:
            mode = after[path][0]
            regular = kinds.S_ISREG(mode) and path in files
            if not (regular or (kinds.S_ISDIR(mode) and path in directories)):
                violations.append((path, "new coordinate has the wrong kind"))
    return violations


def _assert_no_payload_write(test, root, before, coordinates):
    """The PAYLOAD claim (every path except the exact coordinates, unchanged)
    and, separately, the coordination transitions."""
    after = secure_census(root)
    payload, coordination = _split_census(before, coordinates)
    payload_after, coordination_after = _split_census(after, coordinates)
    test.assertEqual(payload_after, payload)
    test.assertEqual(
        _coordination_transitions(coordination, coordination_after, coordinates), []
    )


class LockMembershipCounterTests(unittest.TestCase):
    """Memory-only counters for ``_lock_membership`` (int20, M): EXACT
    recorded membership of the held ``.litai-locks`` tree. The native node and
    listing readers are modelled in memory; nothing touches disk."""

    NODES = {".": (1, 10, 0o40700), "a": (1, 11, 0o40700), "b": (1, 12, 0o40700)}

    def membership(self, listing):
        base = Path("/model/.litai-locks")

        def node(path):
            name = "." if path == base else path.name
            return self.NODES.get(name, (1, 99, 0o40700))

        def listdir(path):
            return list(listing) if Path(path) == base else []

        from literate_ai.adapters import exclusive_directory

        with (
            patch.object(exclusive_directory, "directory_node", node),
            patch.object(composer.os, "listdir", listdir),
        ):
            return composer._lock_membership(base, self.NODES)

    def test_exact_recorded_membership_is_accepted(self):
        self.assertIs(self.membership(["a", "b"]), True)

    def test_missing_recorded_child_is_refused(self):
        self.assertIs(self.membership(["a"]), False)
        self.assertIs(self.membership([]), False)

    def test_foreign_entry_is_refused(self):
        self.assertIs(self.membership(["a", "b", "c"]), False)

    def test_substituted_child_is_refused(self):
        nodes = dict(self.NODES)
        self.NODES = {**nodes, "b": (1, 13, 0o40700)}
        try:
            recorded = nodes
            base = Path("/model/.litai-locks")
            from literate_ai.adapters import exclusive_directory

            with (
                patch.object(
                    exclusive_directory,
                    "directory_node",
                    lambda path: self.NODES["." if path == base else path.name],
                ),
                patch.object(
                    composer.os,
                    "listdir",
                    lambda path: ["a", "b"] if Path(path) == base else [],
                ),
            ):
                self.assertIs(composer._lock_membership(base, recorded), False)
        finally:
            self.NODES = nodes


class RenewalProjectionBindingCounterTests(unittest.TestCase):
    """In-process counters (int21, G) for the placing owner's use of the
    renewal owner's registered read-only projection: the ORIGINAL function and
    sealed checker are handed out; a changed projection, checker (object or a
    closure cell), decoder, state reader, terminal checker, cross-owner read
    delegate or policy constant refuses typed. Nothing touches disk."""

    TX = "project.layout.framework_transaction_conflict"
    RENEWAL = "project.layout.framework_producer_renewal_conflict"

    def setUp(self):
        from literate_ai.adapters import project_layout_framework_renewal as renewal

        self.renewal = renewal

    def owner(self):
        return tx._renewal_projection_owner()

    def assert_refused(self, module, name, value, code):
        with patch.object(module, name, value):
            with self.assertRaises(ProjectLayoutPlanError) as raised:
                self.owner()
        self.assertEqual(raised.exception.code, code)
        self.owner()  # the original binding is accepted again once restored

    def test_original_projection_and_checker_are_handed_out(self):
        project, check = self.owner()
        self.assertIs(project, self.renewal.completed_renewal_projection)
        self.assertIs(check, self.renewal._projection_bindings)

    def test_changed_projection_refuses(self):
        self.assert_refused(
            self.renewal,
            "completed_renewal_projection",
            lambda *args: ({}, set()),
            self.TX,
        )

    def test_changed_checker_refuses(self):
        self.assert_refused(self.renewal, "_projection_bindings", lambda: None, self.TX)

    def test_changed_checker_cell_refuses(self):
        check = self.renewal._projection_bindings
        cell = next(
            cell
            for name, cell in zip(
                check.__code__.co_freevars, check.__closure__, strict=True
            )
            if name == "graph"
        )
        held = cell.cell_contents
        cell.cell_contents = ()
        try:
            with self.assertRaises(ProjectLayoutPlanError) as raised:
                self.owner()
            self.assertEqual(raised.exception.code, self.TX)
        finally:
            cell.cell_contents = held
        self.owner()

    def test_changed_decoder_refuses(self):
        for name in (
            "_standalone_decoded",
            "_owner_decoded",
            "_decode",
            "_journal_proof",
        ):
            with self.subTest(name=name):
                self.assert_refused(
                    self.renewal, name, lambda *a, **k: [], self.RENEWAL
                )
        self.assert_refused(tx, "_decode", lambda *a, **k: None, self.RENEWAL)

    def test_changed_state_or_terminal_refuses(self):
        for name in ("_state", "_terminal", "_native_security", "_marker_current"):
            with self.subTest(name=name):
                self.assert_refused(
                    self.renewal, name, lambda *a, **k: "published", self.RENEWAL
                )
        self.assert_refused(native, "_view", lambda *a, **k: None, self.RENEWAL)

    def test_in_place_delegate_code_change_refuses(self):
        """Codex counterexample (1): a cross-owner read delegate's code
        replaced IN PLACE (same function object) is refused."""
        view = native._view
        held = view.__code__
        view.__code__ = (lambda path: None).__code__
        try:
            with self.assertRaises(ProjectLayoutPlanError) as raised:
                self.owner()
            self.assertEqual(raised.exception.code, self.RENEWAL)
        finally:
            view.__code__ = held
        self.owner()

    def test_shadowed_builtin_and_replaced_decoder_refuse(self):
        """Codex counterexample (2): a module global shadowing a builtin the
        sealed graph reads (``any``), alone and with ``_decode`` replaced, is
        refused (the checker's own lookups are captured, never shadowable)."""
        for replace in (False, True):
            with self.subTest(replace_decoder=replace):
                self.renewal.any = lambda values: False
                try:
                    with patch.object(
                        self.renewal,
                        "_decode",
                        (lambda *a, **k: None) if replace else self.renewal._decode,
                    ):
                        with self.assertRaises(ProjectLayoutPlanError) as raised:
                            self.owner()
                    self.assertEqual(raised.exception.code, self.RENEWAL)
                finally:
                    del self.renewal.any
        self.owner()

    def test_in_place_check_helper_recode_with_changed_policy_refuses(self):
        """Codex counter (int22): a check-time helper's code replaced IN PLACE
        by a no-op with the same free-variable count, together with a changed
        ``_SCHEMA``, refuses typed. The checker's code and every cell-content
        identity are unchanged, so only the helper seal can catch it. The
        checker captures no callable failure function: the only functions in
        its closure are itself and the sealed helpers."""
        import types

        check = self.renewal._projection_bindings
        cells = dict(zip(check.__code__.co_freevars, check.__closure__, strict=True))
        self.assertNotIn("refuse", cells)
        # No failure function: the checker's direct callable cells are itself
        # and the helpers it calls, each of which is a sealed helper row.
        helpers = {row[0].__name__: row[0] for row in cells["helpers"].cell_contents}
        self.assertEqual(set(helpers), {"state_of", "cells_of", "closure_current"})
        direct_functions = {
            name
            for name, cell in cells.items()
            if isinstance(cell.cell_contents, types.FunctionType)
        }
        self.assertLessEqual(direct_functions - {"check"}, set(helpers))
        for name in direct_functions - {"check"}:
            self.assertIs(cells[name].cell_contents, helpers[name])

        def noop(count):
            names = [f"v{index}" for index in range(count)]
            source = (
                "def outer():\n"
                + "".join(f"    {name} = None\n" for name in names)
                + "    def inner(*args, **kwargs):\n"
                + (f"        ({', '.join(names)},)\n" if names else "")
                + "        return True\n"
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
                    with patch.object(self.renewal, "_SCHEMA", object()):
                        with self.assertRaises(ProjectLayoutPlanError) as direct:
                            check()
                        with self.assertRaises(ProjectLayoutPlanError) as owned:
                            self.owner()
                    self.assertEqual(direct.exception.code, self.RENEWAL)
                    self.assertEqual(owned.exception.code, self.RENEWAL)
                finally:
                    helper.__code__ = held
                self.owner()

    def test_changed_policy_constant_refuses(self):
        with patch.dict(self.renewal._MARKERS, {"renewed": b"forged\n"}):
            with self.assertRaises(ProjectLayoutPlanError) as raised:
                self.owner()
        self.assertEqual(raised.exception.code, self.RENEWAL)
        self.owner()


class CoordinationCensusCounterTests(unittest.TestCase):
    """int19 (Codex): memory COUNTER for the census split. Arbitrary
    ``app.lock`` and ``.git/config`` mutations are still payload changes;
    only the exact coordinates are coordination, and a retained coordinate
    that changes identity is refused."""

    COORDINATES = (
        frozenset(
            {".git/.literate-layout.write.lock", ".litai-locks/x/lifecycle.lock"}
        ),
        frozenset({".litai-locks", ".litai-locks/x"}),
    )

    def census(self):
        regular, directory = 0o100600, 0o040700
        return {
            "app.lock": (regular, 10, b"app", "s"),
            ".git/config": (regular, 11, b"[core]", "s"),
            ".git/.literate-layout.write.lock": (regular, 12, b"", "s"),
            "litai/.literate/intent.json": (regular, 13, b"{}", "s"),
            ".litai-locks": (directory, 14, None, "s"),
        }

    def test_app_lock_and_git_config_mutations_are_detected(self):
        before = self.census()
        for path in ("app.lock", ".git/config"):
            with self.subTest(path=path):
                after = dict(before)
                after[path] = (*after[path][:2], b"changed", "s")
                self.assertNotEqual(
                    _split_census(after, self.COORDINATES)[0],
                    _split_census(before, self.COORDINATES)[0],
                )

    def test_only_exact_coordinates_are_coordination(self):
        before = self.census()
        after = dict(before)
        after[".git/.literate-layout.write.lock"] = (0o100600, 12, b"owner", "s")
        after[".litai-locks/x"] = (0o040700, 15, None, "s")
        after[".litai-locks/x/lifecycle.lock"] = (0o100600, 16, b"", "s")
        payload, coordination = _split_census(before, self.COORDINATES)
        payload_after, coordination_after = _split_census(after, self.COORDINATES)
        self.assertEqual(payload_after, payload)
        self.assertEqual(
            _coordination_transitions(
                coordination, coordination_after, self.COORDINATES
            ),
            [],
        )

    def test_retained_coordinate_identity_change_is_refused(self):
        before = self.census()
        after = dict(before)
        after[".git/.literate-layout.write.lock"] = (0o100600, 99, b"", "s")
        _payload, coordination = _split_census(before, self.COORDINATES)
        _payload, coordination_after = _split_census(after, self.COORDINATES)
        self.assertEqual(
            _coordination_transitions(
                coordination, coordination_after, self.COORDINATES
            ),
            [
                (
                    ".git/.literate-layout.write.lock",
                    "retained coordinate changed identity",
                )
            ],
        )


def _git_run(repository, *arguments):
    import subprocess

    return subprocess.run(
        ["git", "-C", str(repository), *arguments],
        capture_output=True,
        text=True,
        check=False,
        timeout=60,
    )


def _historical_receipt_problems(manifest, *, git=_git_run, node=None, read=None):
    """ONE validation of the historical gate inputs (shared by the gate test
    and the supervisor status; ``git``/``node``/``read`` injectable for the
    memory test). Returns the problems (empty when valid): exact case
    coverage {L3, L4, L5a, L5b}, each case's owner, and its producer receipt
    (40-hex commit resolved in the repository and inside the case's pinned
    window, receipt root equal to the absolute case root, live root node
    equal to the receipt's). Consistency evidence only (factory design §3.4)."""
    import json
    import re

    if node is None:
        from literate_ai.adapters.exclusive_directory import directory_node as node
    if read is None:

        def read(path):
            return json.loads(Path(path).read_bytes())

    problems = []
    try:
        repository, cases = Path(manifest["repository"]), manifest["cases"]
    except (KeyError, TypeError):
        return ["manifest lacks repository/cases"]
    if type(cases) is not dict or set(cases) != set(_HISTORICAL_CASES):
        return [f"case set is not exactly {sorted(_HISTORICAL_CASES)}"]
    for case, expected in sorted(cases.items()):
        window = _HISTORICAL_CASES[case]
        try:
            root = Path(expected["root"])
            if not root.is_absolute() or expected["owner"] != window["owner"]:
                problems.append(f"{case}: root/owner")
                continue
            receipt = read(root.with_name(root.name + ".producer-receipt.json"))
            commit = receipt["producer"]
            if receipt["root"] != str(root):
                problems.append(f"{case}: receipt root")
            if list(node(root)) != receipt["root_node"]:
                problems.append(f"{case}: root node differs from the receipt")
        except (KeyError, TypeError, ValueError, OSError) as error:
            problems.append(f"{case}: unreadable ({type(error).__name__})")
            continue
        if type(commit) is not str or not re.fullmatch(r"[0-9a-f]{40}", commit):
            problems.append(f"{case}: producer is not a 40-hex commit")
            continue
        resolved = git(repository, "rev-parse", "--verify", commit + "^{commit}")
        if resolved.returncode != 0 or resolved.stdout.strip() != commit:
            problems.append(f"{case}: producer commit does not resolve")
            continue
        if git(
            repository, "merge-base", "--is-ancestor", window["first"], commit
        ).returncode:
            problems.append(f"{case}: producer before its window")
        for superseded in window["superseded"]:
            if (
                git(
                    repository, "merge-base", "--is-ancestor", superseded, commit
                ).returncode
                != 1
            ):
                problems.append(f"{case}: producer contains {superseded}")
    return problems


def historical_gate_status(environ, outcome, **inject):
    """SUPERVISOR gate preflight (int19). The historical gate is reported
    ``"satisfied"`` ONLY when ``LITAI_LEGACY_LADDER_FIXTURES`` is set, the
    manifest's case set is exactly {L3, L4, L5a, L5b}, every receipt
    validates and the gate test's own ``outcome`` is ``"pass"``. An unset
    variable, a HELD skip or no outcome is ``"unexecuted"``, never a pass;
    a failed test is ``"failed"``; invalid inputs are ``"refused: ..."``.
    It never makes §7.3 complete."""
    import json

    location = environ.get("LITAI_LEGACY_LADDER_FIXTURES")
    if not location or outcome in (None, "skip"):
        return "unexecuted"
    try:
        manifest = (
            inject.pop("load", None)
            or (lambda path: json.loads(Path(path).read_bytes()))
        )(location)
    except (OSError, ValueError) as error:
        return f"refused: manifest unreadable ({type(error).__name__})"
    problems = _historical_receipt_problems(manifest, **inject)
    if problems:
        return "refused: " + "; ".join(problems)
    if outcome != "pass":
        return "failed"
    return "satisfied"


@unittest.skipUnless(os.environ.get("LITAI_LEGACY_LADDER_FIXTURES"), _HELD)
class HistoricalPlacingFixtureGateTests(unittest.TestCase):
    """AUTHENTIC historical-fixture GATE (prepared; HELD; never run under the
    capacity hold). An unset ``LITAI_LEGACY_LADDER_FIXTURES`` SKIPS with an
    explicit HELD reason: unexecuted, never a passing historical gate.

    ``LITAI_LEGACY_LADDER_FIXTURES`` names a JSON manifest ``{"repository":
    <framework Git checkout>, "cases": {<case>: {"root": <absolute final
    root>, "code", "owner", "schema"}}}``. Each ladder must be PRODUCED AT
    ITS FINAL ROOT by the historical producer (a git worktree at a commit in
    the case's pinned window); completed journals are NEVER copied (a copy
    changes the recorded absolute project path and native dev/inode
    witnesses, so the canonical decoders refuse it before the preflight; the
    canonical checks are never weakened to admit copies). Each root carries
    the factory's producer receipt ``<root>.producer-receipt.json`` (beside,
    never inside, the tree): ``{"producer": <40-hex commit>, "root": <root>,
    "root_node": [dev, ino, mode]}``. Validated here: exact required case
    coverage, the producer commit resolved in the repository and inside the
    pinned window, the receipt root, and the LIVE root node equal to the
    receipt's (produced at this root, not copied). The fixture factory that
    issues these receipts is OWED (design + Codex review) before any run."""

    def test_each_authentic_historical_tree_refuses_before_compensation(self):
        import json

        manifest = json.loads(
            Path(os.environ["LITAI_LEGACY_LADDER_FIXTURES"]).read_bytes()
        )
        self.assertEqual(_historical_receipt_problems(manifest), [])
        for case, expected in sorted(manifest["cases"].items()):
            with self.subTest(case=case):
                root = Path(expected["root"])
                census = secure_census(root)
                coordinates = _coordination_coordinates(root)
                state = composer.detect_layout_state(root)
                self.assertEqual(state.state, composer.BLOCKED, state)
                self.assertEqual(state.reasons[0], expected["code"])
                self.assertIn(
                    (expected["owner"], expected["schema"]),
                    [
                        (row["owner"], row.get(row["kind"] + "_schema"))
                        for row in state.legacy or ()
                    ],
                )
                steps, calls = _recording_steps()
                with self.assertRaises(ProjectLayoutPlanError) as raised:
                    composer.recover_update_layout(
                        root, "sha256:" + "5" * 64, steps=steps
                    )
                self.assertEqual(raised.exception.code, expected["code"])
                self.assertEqual(calls, [])  # owner compensation never entered
                _code, packet = invoke("update", str(root))
                self.assertEqual(packet["error"]["code"], expected["code"])
                self.assertIn(
                    "not recoverable automatically", packet["error"]["message"]
                )
                # PAYLOAD claim only: no recovery/compensation payload write.
                # Coordination the public recover takes is reported apart.
                _assert_no_payload_write(self, root, census, coordinates)


class HistoricalGateStatusTests(unittest.TestCase):
    """int19 SUPERVISOR preflight (memory-only; git, node, receipt and
    manifest reads injected). A HELD skip is ``unexecuted``, never a pass;
    ``satisfied`` needs the variable, the exact case set, valid receipts and
    a passing gate test."""

    COMMIT = "a" * 40

    def manifest(self, cases=None):
        cases = sorted(_HISTORICAL_CASES) if cases is None else cases
        return {
            "repository": "/repo",
            "cases": {
                case: {
                    "root": f"/fixtures/{case}/project",
                    "owner": _HISTORICAL_CASES.get(case, {}).get("owner", "x"),
                    "code": _LEGACY,
                    "schema": "s",
                }
                for case in cases
            },
        }

    def inject(self, manifest, *, commit=None, node=(1, 2, 3), outside=None):
        """Each case's producer is a distinct 40-hex commit inside ITS window
        (``outside``: a superseded commit the producer wrongly contains)."""
        from types import SimpleNamespace

        cases = sorted(_HISTORICAL_CASES)

        def producer(case):
            if commit is not None:
                return commit
            return "%040x" % (cases.index(case) + 1)

        def git(_repository, *arguments):
            if arguments[0] == "rev-parse":
                return SimpleNamespace(
                    returncode=0, stdout=arguments[2].removesuffix("^{commit}") + "\n"
                )
            ancestor, head = arguments[2], arguments[3]
            (case,) = [case for case in cases if producer(case) == head] or [None]
            window = _HISTORICAL_CASES.get(case, {"first": "", "superseded": ()})
            if ancestor == window["first"] or ancestor == outside:
                return SimpleNamespace(returncode=0)
            return SimpleNamespace(returncode=1)

        def read(path):
            root = str(path).removesuffix(".producer-receipt.json")
            case = Path(root).parent.name
            return {"producer": producer(case), "root": root, "root_node": [1, 2, 3]}

        return {
            "load": lambda location: manifest,
            "git": git,
            "node": lambda root: node,
            "read": read,
        }

    def status(self, outcome, environ=None, **kwargs):
        manifest = kwargs.pop("manifest", self.manifest())
        environ = (
            {"LITAI_LEGACY_LADDER_FIXTURES": "/m.json"} if environ is None else environ
        )
        return historical_gate_status(
            environ, outcome, **self.inject(manifest, **kwargs)
        )

    def test_held_skip_or_unset_is_unexecuted_never_a_pass(self):
        self.assertEqual(self.status("pass", environ={}), "unexecuted")
        self.assertEqual(self.status("skip"), "unexecuted")
        self.assertEqual(self.status(None), "unexecuted")

    def test_satisfied_only_with_exact_cases_valid_receipts_and_a_pass(self):
        self.assertEqual(self.status("pass"), "satisfied")
        self.assertEqual(self.status("fail"), "failed")

    def test_inexact_case_set_is_refused(self):
        for cases in (["L3", "L4", "L5a"], [*_HISTORICAL_CASES, "L6"]):
            with self.subTest(cases=cases):
                self.assertTrue(
                    self.status("pass", manifest=self.manifest(cases)).startswith(
                        "refused: case set"
                    )
                )

    def test_invalid_receipts_are_refused(self):
        for kwargs, reason in (
            ({"node": (9, 9, 9)}, "root node differs"),
            ({"commit": "abc"}, "not a 40-hex commit"),
            ({"outside": "723241eed"}, "contains 723241eed"),
        ):
            with self.subTest(reason=reason):
                status = self.status("pass", **kwargs)
                self.assertTrue(status.startswith("refused: "), status)
                self.assertIn(reason, status)


if __name__ == "__main__":
    unittest.main()

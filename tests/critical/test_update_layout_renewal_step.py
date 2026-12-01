"""The composer's renewal successor step (PROJECT-LAYOUT-001 S6, D1 = A).

Fixture: CURRENT-source converted e2e project (recorded wrapper Component with
its lock/audit pair, Git), the converted initializer origin modelled; NOT the
published 1.3.1 fixtures, NOT native-platform qualification. The composer is
driven through its ``steps``/``audit``/``after_step`` seams with the REAL
metadata, framework and renewal owners.
"""

from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from literate_ai.adapters import component_lock_operations as operations
from literate_ai.adapters import project_layout_framework_renewal as renewal
from literate_ai.adapters import project_layout_renewal_step as step_module
from literate_ai.adapters import project_layout_update as composer
from literate_ai.adapters.project_layout_framework_step import framework_step
from literate_ai.adapters.project_layout_lease import current_layout_lease
from literate_ai.adapters.project_layout_planning import ProjectLayoutPlanError
from literate_ai.adapters.project_layout_renewal_step import (
    producer_identity,
    renewal_journals,
    renewal_step,
)
from literate_ai.contracts import ContentIdentity, canonical_identity
from literate_ai.projects import ProjectConfigurationStore
from tests.critical.test_update_layout_framework_predecessor import (
    _REFERENCE,
    LegacyFixture,
    commit,
)

_DECISIONS = {"rewrite_reference": (_REFERENCE,)}


def _no_findings(*_args, **_kwargs):
    return ()


def _assert_published_rewrite_security(case, root, record):
    """Constraint 4 on a REAL renewal: each published after-image keeps its
    placed predecessor's owner, group and ACL at the normal producer's
    ordinary replacement mode 0o600, the journal binds exactly that, and the
    private staging directories carry the held-descriptor witnesses (0o700,
    no ACL)."""
    import stat

    from literate_ai.adapters.project_layout_native_security import (
        native_security_identity,
    )

    case.assertTrue(record["entries"])
    for coordinate, row in record["entries"].items():
        published = root / coordinate
        live = native_security_identity(published)
        case.assertEqual(int(row["after_node"][1]), published.stat().st_ino)
        case.assertEqual(
            row["after_security"], {**row["before_security"], "mode": 0o600}
        )
        case.assertEqual(row["after_mode"], 0o600)
        case.assertEqual(live, row["after_security"])
        case.assertEqual(stat.S_IMODE(published.stat().st_mode), 0o600)
        case.assertEqual(live["acl"], row["before_security"]["acl"])
        case.assertEqual(
            (published.stat().st_uid, published.stat().st_gid),
            (row["before_security"]["uid"], row["before_security"]["gid"]),
        )
    for name, witness in record["journal_security"].items():
        case.assertEqual(witness["mode"], 0o700, name)
        case.assertTrue(all(value is None for value in witness["acl"].values()))


def _restoring_renewal_step(path: Path, original: bytes):
    """The REAL renewal step; after its apply (refusal included) the test's
    in-place foreign edit of an owner-placed input is undone in place (same
    inode), so the placing owners' own recoveries are exercised against the
    state they placed. The drift is real at the renewal boundary."""
    base = type(renewal_step())

    class Restoring(base):
        def apply_bound(self, *args, **kwargs):
            try:
                return super().apply_bound(*args, **kwargs)
            finally:
                path.write_bytes(original)

    return Restoring()


def _identity_in_plan_context():
    """Spy on the REAL ``producer_identity`` call the renewal step makes
    INSIDE the composer's active plan context, recording how many live
    ``PreparedComponentLock`` issuances ``_PREPARED_ADMISSIONS`` holds at that
    moment (rs3: one; the identity refused typed on its weak reference)."""
    seen = []
    real = step_module.producer_identity

    def spy():
        live = sum(
            1
            for record in tuple(operations._PREPARED_ADMISSIONS.values())
            if record[0]() is not None
        )
        value = real()
        seen.append((live, value))
        return value

    return patch.object(step_module, "producer_identity", spy), seen


def _assert_identity_in_plan_context(case, seen, effects):
    case.assertTrue(seen)
    # The registry was populated as in the real journey ...
    case.assertTrue(any(live for live, _value in seen), seen)
    # ... and the identity is the same value every time, equal to the bound
    # effects' and to a call outside the plan context (registry drained).
    after = producer_identity()
    case.assertEqual({value for _live, value in seen}, {after})
    case.assertEqual({effect["producer"] for effect in effects}, {after})


@unittest.skipUnless(os.name == "posix", "converted owner fixture")
class RenewalStepTests(LegacyFixture):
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
        cls.converted_origin = converted._origin()

    def setUp(self):
        super().setUp()
        commit(self.root)
        self.steps = (composer.MetadataStep(), framework_step(), renewal_step())

    def origin(self):
        from literate_ai.adapters import project_layout_framework_resources as res

        return patch.object(
            res, "_read_current_origin", return_value=self.converted_origin
        )

    def plan(self):
        with self.origin():
            return composer.plan_update_layout(self.root, _DECISIONS, steps=self.steps)

    def apply(self, plan, **options):
        options.setdefault("audit", _no_findings)
        with self.origin():
            return composer.apply_update_layout(
                self.root,
                plan["update_plan_identity"],
                _DECISIONS,
                steps=self.steps,
                **options,
            )

    def renewal(self, plan):
        (row,) = [row for row in plan["steps"] if row["owner"] == "renewal"]
        return row

    def test_renewal_plans_one_closed_input_set_per_producer_pair(self):
        spy, seen = _identity_in_plan_context()
        with spy:
            plan = self.plan()
        self.assertTrue(plan["applicable"], plan["blockers"])
        row = self.renewal(plan)
        _assert_identity_in_plan_context(self, seen, row["effects"])
        framework = next(item for item in plan["steps"] if item["owner"] == "framework")
        self.assertTrue(row["effects"])
        for effect in row["effects"]:
            self.assertEqual(effect["kind"], "producer-renewal")
            self.assertEqual(effect["placed_by"], "framework")
            self.assertEqual(effect["proof"], "P7")
            self.assertTrue(effect["path"].startswith("litai/components/"))
            self.assertEqual(
                set(effect["inputs"]),
                {
                    "resolution_plan",
                    "target",
                    "target_profile",
                    "selection_policy",
                    "catalog",
                    "catalog_audit",
                    "root_authoring",
                    "resolver",
                    "derived_lock",
                    "derived_audit",
                },
            )
            for key, value in effect["inputs"].items():
                if key != "target":
                    ContentIdentity.parse_uri(value)
            self.assertEqual(effect["inputs"]["target"], effect["target"])
            self.assertEqual(effect["context"]["flavors"], [])
            self.assertTrue(
                all(
                    path.startswith("litai/")
                    for path in effect["context"]["flavor_roots"]
                )
            )
            self.assertEqual(effect["producer"], producer_identity())
            self.assertEqual(len(effect["outputs"]), 2)
            self.assertTrue(
                all(path.startswith(effect["path"] + "/") for path in effect["outputs"])
            )
            self.assertEqual(set(effect["before"]), set(effect["outputs"]))
            self.assertIn(effect["action"], {"current", "renew"})
        self.assertEqual(
            row["plan_identity"],
            canonical_identity(
                {
                    "owner": "renewal",
                    "framework": framework["plan_identity"],
                    "catalog": None,
                    "effects": row["effects"],
                }
            ).uri,
        )
        # Planning wrote nothing.
        self.assertFalse((self.root / "litai").exists())

    def test_apply_re_plans_natively_with_exact_equality(self):
        plan = self.plan()
        self.assertTrue(plan["applicable"], plan["blockers"])
        bound = self.renewal(plan)
        seen = {}
        original = step_module.native_renewal_rows

        def spy(root, framework, catalog=None):
            rows, prepared = original(root, framework, catalog)
            seen["rows"] = rows
            return rows, prepared

        with patch.object(step_module, "native_renewal_rows", spy):
            result = self.apply(plan)
        self.assertEqual(result["status"], "applied", result)
        self.assertEqual(seen["rows"], bound["effects"])
        for effect in bound["effects"]:
            for path in effect["outputs"]:
                self.assertTrue((self.root / path).is_file())

    def _changed_input_journey(self, *, withdraw):
        plan = self.plan()
        self.assertTrue(plan["applicable"], plan["blockers"])
        (effect,) = self.renewal(plan)["effects"][:1]
        component = self.root / effect["path"] / "component.md"
        legacy = (self.root / effect["source"] / "component.md").read_bytes()
        foreign = legacy + b"\nChanged.\n"
        seen = {}

        def after(name):
            if name == "framework":
                component.write_bytes(foreign)
                seen["node"] = component.stat().st_ino

        steps = self.steps
        if withdraw:
            self.steps = (*steps[:-1], _restoring_renewal_step(component, legacy))
        try:
            result = self.apply(plan, after_step=after)
        finally:
            self.steps = steps
        self.assertEqual(result["error"]["code"], "project.layout.closure_changed")
        statuses = {row["owner"]: row["status"] for row in result["compensation"]}
        self.assertEqual(statuses["renewal"], "refused_before_write")
        self.assertFalse(
            renewal_journals(self.root, self.renewal(plan)["plan_identity"])
        )
        return result, component, foreign, seen["node"]

    def test_changed_producer_input_after_framework_refuses_before_renewal(self):
        """The RETAINED foreign edit of a framework-placed input: the renewal
        refuses before any write; the framework owner's recovery never
        overwrites the foreign change, so the update stays
        ``recovery_required`` with the foreign bytes and node preserved."""
        result, component, foreign, node = self._changed_input_journey(withdraw=False)
        self.assertEqual(result["status"], "recovery_required", result)
        statuses = {row["owner"]: row["status"] for row in result["compensation"]}
        self.assertEqual(statuses["framework"], "recovery_required")
        self.assertEqual(component.read_bytes(), foreign)
        self.assertEqual(component.stat().st_ino, node)

    def test_withdrawn_foreign_edit_compensates_after_the_refusal(self):
        """SCOPE: wrapper-isolated. The test itself undoes its foreign edit
        (same inode) after the renewal refusal and BEFORE compensation, so
        this proves only the refusal plus the owners' compensation of the
        state they placed; it does not resolve the retained-foreign-edit
        journey above."""
        result, *_rest = self._changed_input_journey(withdraw=True)
        self.assertEqual(result["status"], "compensated", result)

    def test_prospective_preparation_is_refused_by_every_renewal_mutator(self):
        prepared = []
        original = step_module._prepare

        def spy(*args, **kwargs):
            value = original(*args, **kwargs)
            prepared.append(value[0])
            return value

        with patch.object(step_module, "_prepare", spy):
            plan = self.plan()
        self.assertTrue(plan["applicable"], plan["blockers"])
        self.assertTrue(prepared)
        framework = next(item for item in plan["steps"] if item["owner"] == "framework")
        with ProjectConfigurationStore.layout_lock(self.root):
            lease = current_layout_lease(self.root)
            for value in prepared:
                with self.assertRaises(ProjectLayoutPlanError) as raised:
                    renewal.renew_placed_framework_component(
                        self.root,
                        framework["plan_identity"],
                        prepared=value,
                        layout_lease=lease,
                    )
                self.assertEqual(
                    raised.exception.code, "project.layout.prospective_apply"
                )
                with self.assertRaises(ProjectLayoutPlanError) as raised:
                    renewal.renew_framework_component(
                        None,
                        None,
                        prepared=value,
                        layout_lease=lease,
                        plan_identity=framework["plan_identity"],
                    )
                self.assertEqual(
                    raised.exception.code, "project.layout.prospective_apply"
                )
        self.assertFalse((self.root / "litai").exists())

    def test_substituted_producer_code_changes_the_bound_producer_identity(self):
        before = producer_identity()

        def substitute(*args, **kwargs):  # pragma: no cover - never called
            raise AssertionError

        with patch.object(operations, "prepare_component_lock", substitute):
            self.assertNotEqual(producer_identity(), before)
        self.assertEqual(producer_identity(), before)

    def test_renewal_without_the_framework_predecessor_blocks_typed(self):
        steps = (composer.MetadataStep(), renewal_step())
        with self.origin():
            plan = composer.plan_update_layout(self.root, _DECISIONS, steps=steps)
        self.assertFalse(plan["applicable"])
        codes = {row["code"] for row in plan["blockers"]}
        self.assertIn("project.layout.predecessor_unavailable", codes)


class ForeignRenewalJournalTests(unittest.TestCase):
    """Codex counter (codex-renewal-foreign-intent-helper-counter.json): a
    foreign directory under the owner's journal prefix whose intent is only
    ``{"bound": <expected>}`` is never discovered, applied or archived."""

    def test_forged_bound_intent_refuses_at_every_entry(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name).resolve()
        expected = "sha256:" + "a" * 64
        journal = root / "litai/.literate/framework-renewal-foreign"
        journal.mkdir(parents=True)
        forged = json.dumps({"bound": expected}).encode()
        (journal / "intent.json").write_bytes(forged)
        step = renewal_step()
        for call in (
            lambda: renewal_journals(root, expected),
            lambda: step.applied(root, expected),
            lambda: step.compensate(root, expected),
            lambda: step.archive(root, expected),
        ):
            with self.assertRaises(ProjectLayoutPlanError) as raised:
                call()
            self.assertEqual(
                raised.exception.code,
                "project.layout.framework_producer_renewal_conflict",
            )
        self.assertEqual((journal / "intent.json").read_bytes(), forged)


@unittest.skipUnless(os.name == "posix", "recorded target fixture")
class RenewalJournalWitnessTests(unittest.TestCase):
    """A pair the producer must RENEW (a genuinely new local Flavor policy
    authored after placement): the v2 journal's owner-issued native witnesses
    and ``bound``, and the shared discovery / terminal-archive predicates."""

    BOUND = "sha256:" + "b" * 64

    def renewed(self):
        import shutil

        from literate_ai.adapters import project_layout_framework_transaction as tx
        from literate_ai.adapters.lifecycle_lock import project_lifecycle_lock
        from tests.critical import test_project_layout_recorded_target as support

        helper = support.RecordedTargetJourneyTests("runTest")
        self.addCleanup(helper.doCleanups)
        project, public, selected, endpoint = helper.fixture()
        root = project.root
        with ProjectConfigurationStore.layout_lock(root):
            tx.apply_framework_authority(selected, public["plan_identity"])
        alternate = root / "local-flavor-fixture/alternate"
        shutil.copytree(root / "litai/flavors/legacy-project-shim", alternate)
        flavor = alternate / "flavor.md"
        value = flavor.read_text()
        value = value.replace(
            'name: "build-legacy-shim"', 'name: "build-legacy-shim-alternate"', 1
        ).replace("../../skills/", "../../litai/skills/")
        flavor.write_text(value)
        spec = alternate / "openspec/spec.md"
        spec.write_bytes(spec.read_bytes() + b"\nAlternate local policy.\n")
        with (
            ProjectConfigurationStore.layout_lock(root),
            project_lifecycle_lock(root, operation="test.renew", layout_locked=True),
        ):
            prepared = helper.prepare(project, endpoint, alternate=True)
            result = renewal.renew_placed_framework_component(
                root,
                public["plan_identity"],
                prepared=prepared,
                layout_lease=current_layout_lease(root),
                bound=self.BOUND,
            )
        self.assertTrue(result["writes"], result)
        (journal,) = renewal.bound_renewal_journals(root, self.BOUND)
        return root, public, journal

    def test_v2_journal_binds_native_witnesses_and_its_step(self):
        root, _public, journal = self.renewed()
        record = json.loads((journal / "intent.json").read_bytes())
        _assert_published_rewrite_security(self, root, record)
        self.assertEqual(
            record["schema"], "literate-ai/project-layout-framework-producer-renewal@2"
        )
        self.assertEqual(record["bound"], self.BOUND)
        for row in record["entries"].values():
            self.assertIn("after_security", row)
            self.assertIn("before_security", row)
        marker = json.loads((journal / "renewed").read_bytes())
        self.assertEqual(marker["marker"], "renewed")
        self.assertEqual(renewal.terminal_renewal_journals(root, self.BOUND), [journal])
        self.assertEqual(renewal.bound_renewal_journals(root, "sha256:" + "c" * 64), [])

    def substitute(self, path):
        # Same bytes and mode, a NEW inode (the original kept alive aside).
        aside = path.with_name(path.name + ".aside")
        content = path.read_bytes()
        mode = path.stat().st_mode & 0o7777
        os.rename(path, aside)
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
        try:
            os.write(descriptor, content)
        finally:
            os.close(descriptor)
        # Keep the original node alive OUTSIDE the journal, so only the
        # substitution (never an unknown member) is what differs.
        keep = tempfile.mkdtemp(dir=path.parents[4])
        os.rename(aside, Path(keep) / path.name)

    def test_substituted_retained_slot_refuses(self):
        root, _public, journal = self.renewed()
        (slot,) = sorted((journal / "before").iterdir())[:1]
        self.substitute(slot)
        with self.assertRaises(ProjectLayoutPlanError) as raised:
            renewal.bound_renewal_journals(root, self.BOUND)
        self.assertEqual(
            raised.exception.code, "project.layout.framework_producer_renewal_conflict"
        )

    def test_substituted_marker_refuses(self):
        root, _public, journal = self.renewed()
        self.substitute(journal / "renewed")
        with self.assertRaises(ProjectLayoutPlanError):
            renewal.bound_renewal_journals(root, self.BOUND)

    def test_archive_requires_the_renewed_marker(self):
        root, _public, journal = self.renewed()
        os.rename(journal / "renewed", journal.parent / "renewed.aside")
        # Discovery (recovery) still finds the in-progress journal ...
        self.assertEqual(renewal.bound_renewal_journals(root, self.BOUND), [journal])
        # ... but the terminal archive proof refuses it.
        with self.assertRaises(ProjectLayoutPlanError) as raised:
            renewal.terminal_renewal_journals(root, self.BOUND)
        self.assertEqual(
            raised.exception.code, "project.layout.framework_producer_renewal_conflict"
        )
        with self.assertRaises(ProjectLayoutPlanError):
            renewal_step().archive(root, self.BOUND)


def _initialize_component_catalog_project(case, *, stale=False):
    """``tests.e2e.test_project_update_merge._initialize_catalog_project`` on
    ``LEGACY_ROOT_FIXTURE`` (the REAL initializer with a real inherited
    imported Flavor), plus ONE inherited imported Component ``components/peer``
    recorded by the same initializer in ``.literate/imports.json``; its
    lock/audit pair is then produced by the NORMAL producer at the legacy
    coordinate (derived evidence is never inherited).

    ``stale``:

    - ``"flavor"``: the pair is produced against an EARLIER revision of the
      inherited ``lang-python`` Flavor (one specification line; the imported
      bytes are restored afterwards, so the imports record stays exact). The
      Component's authoring is CURRENT, so the lock is typed history the
      catalog owner relocates, and the normal producer's check must RENEW it
      (selected Flavor revision changed). This is the renewal case.
    - ``"authoring"``: the pair is produced from an EARLIER authoring revision
      of the Component itself. The lock then selects an authoring ABSENT from
      the current catalog, so it is not decodable typed history and the
      catalog owner's original producer selection refuses it
      (``component_lock.stale``) before any renewal can plan (rs3,
      renewal-6 diagnosis: pl-renewal-obj/diag6/stale-*.log)."""
    from literate_ai.adapters.component_lock_application import (
        update_component_lock,
    )
    from literate_ai.adapters.project_initialization import (
        FilesystemProjectInitializationAdapter,
    )
    from literate_ai.adapters.project_scaffold_placement import ScaffoldLayout
    from literate_ai.adapters.repository_catalogs import (
        InheritedCatalogFile,
        InheritedCatalogItem,
        InheritedCatalogPlan,
    )
    from tests.support.fixtures_test_repository_updates import (
        TEMPLATE,
        fixture,
        flavor_item,
        origin,
    )

    temporary = tempfile.TemporaryDirectory()
    case.addCleanup(temporary.cleanup)
    case.root = (Path(temporary.name) / "project").resolve()
    selection, _root_node, child, lineage = fixture()
    content = (TEMPLATE / "samples/hello-component/component.md").read_bytes()
    content = content.replace(
        b"Portable greeting application", b"Independent peer application"
    )
    peer = InheritedCatalogItem(
        "component",
        "peer",
        child,
        (InheritedCatalogFile("components/peer/component.md", content, False),),
    )
    catalogs = InheritedCatalogPlan(
        lineage, (flavor_item(child, "lang-python", "lang-python"), peer)
    )
    # Exposed for successors that model the parent snapshot source (the
    # content owner's resolver/catalog planner; no network).
    case.lineage, case.catalogs = lineage, catalogs
    FilesystemProjectInitializationAdapter(
        standard_binding_provider=lambda: None,
        initialization_origin_provider=origin,
        repository_lineage_resolver=lambda _: lineage,
        repository_catalog_planner=lambda _: catalogs,
    ).initialize(
        case.root,
        empty=True,
        source_intelligence_provider="none",
        parent_selection=selection,
        flavor_selectors=("+python", "+macos"),
        _layout=ScaffoldLayout.LEGACY_ROOT_FIXTURE,
    )
    definition = ProjectConfigurationStore.discover(case.root).definition
    authoring = case.root / "components/peer/component.md"
    imported = authoring.read_bytes()
    flavor_spec = case.root / "flavors/lang-python/openspec/spec.md"
    flavor_bytes = flavor_spec.read_bytes()
    if stale == "authoring":
        authoring.write_bytes(imported + b"\nEarlier authoring revision.\n")
    elif stale == "flavor":
        flavor_spec.write_bytes(flavor_bytes + b"\nEarlier Flavor revision.\n")
    elif stale:
        raise AssertionError(f"unknown stale fixture {stale!r}")
    update_component_lock(
        case.root / "components/peer",
        target_name="macos-host",
        flavor_selectors=(),
        flavor_roots=tuple(case.root / path for path in definition.flavor_roots),
    )
    authoring.write_bytes(imported)
    flavor_spec.write_bytes(flavor_bytes)
    commit(case.root)


@unittest.skipUnless(os.name == "posix", "metadata owner fixture")
class CatalogRenewalStepTests(unittest.TestCase):
    """Catalog-placed renewals against the REAL issued P_cat (CURRENT source;
    not published 1.3.1; not native-platform qualification)."""

    PEER = "litai/components/peer"
    STALE = False

    def setUp(self):
        from literate_ai.adapters.project_layout_catalog_step import catalog_step

        _initialize_component_catalog_project(self, stale=self.STALE)
        self.steps = (
            composer.MetadataStep(),
            catalog_step(),
            framework_step(),
            renewal_step(),
        )

    def origin(self):
        from literate_ai.adapters import project_layout_framework_resources as res
        from tests.support.fixtures_test_repository_updates import origin

        return patch.object(res, "_read_current_origin", return_value=origin())

    def plan(self):
        with self.origin():
            return composer.plan_update_layout(self.root, _DECISIONS, steps=self.steps)

    def apply(self, plan, **options):
        options.setdefault("audit", _no_findings)
        with self.origin():
            return composer.apply_update_layout(
                self.root,
                plan["update_plan_identity"],
                _DECISIONS,
                steps=self.steps,
                **options,
            )

    def rows(self, plan):
        return {row["owner"]: row for row in plan["steps"]}

    def journey(self, action):
        spy, seen = _identity_in_plan_context()
        with spy:
            plan = self.plan()
        self.assertTrue(plan["applicable"], plan["blockers"])
        rows = self.rows(plan)
        bound = rows["renewal"]
        _assert_identity_in_plan_context(self, seen, bound["effects"])
        owners = [effect["placed_by"] for effect in bound["effects"]]
        self.assertIn("catalog", owners)
        # Catalog effects precede framework effects (planning order).
        self.assertEqual(owners, sorted(owners))
        (peer,) = [e for e in bound["effects"] if e["path"] == self.PEER]
        self.assertEqual(peer["placed_by"], "catalog")
        self.assertEqual(peer["source"], "components/peer")
        # MANDATORY: the fixture fixes the producer's action.
        self.assertEqual(peer["action"], action)
        self.assertEqual(
            bound["plan_identity"],
            canonical_identity(
                {
                    "owner": "renewal",
                    "framework": rows["framework"]["plan_identity"],
                    "catalog": rows["catalog"]["plan_identity"],
                    "effects": bound["effects"],
                }
            ).uri,
        )
        self.assertFalse((self.root / "litai").exists())
        seen = {}
        original = step_module.native_renewal_rows

        def spy(root, framework, catalog_identity=None):
            seen["catalog"] = catalog_identity
            rows, prepared = original(root, framework, catalog_identity)
            seen["rows"] = rows
            return rows, prepared

        with patch.object(step_module, "native_renewal_rows", spy):
            result = self.apply(plan)
        self.assertEqual(result["status"], "applied", result)
        self.assertEqual(seen["catalog"], rows["catalog"]["plan_identity"])
        # EXACT equality, no normalization.
        self.assertEqual(seen["rows"], bound["effects"])
        for path in peer["outputs"]:
            self.assertTrue((self.root / path).is_file())
        return rows, bound, peer

    def test_current_catalog_pair_is_bound_and_writes_no_journal(self):
        from literate_ai.adapters import project_layout_catalog_renewal as catalog

        _rows, bound, _peer = self.journey("current")
        self.assertEqual(
            catalog.bound_catalog_renewal_journals(self.root, bound["plan_identity"]),
            [],
        )

    def drift(self, *, withdraw):
        plan = self.plan()
        self.assertTrue(plan["applicable"], plan["blockers"])
        bound = self.rows(plan)["renewal"]
        component = self.root / self.PEER / "component.md"
        legacy = (self.root / "components/peer/component.md").read_bytes()
        foreign = legacy + b"\nChanged.\n"
        seen = {}

        def after(name):
            if name == "framework":
                component.write_bytes(foreign)
                seen["node"] = component.stat().st_ino

        if withdraw:
            self.steps = (
                *self.steps[:-1],
                _restoring_renewal_step(component, legacy),
            )
        result = self.apply(plan, after_step=after)
        self.assertEqual(result["error"]["code"], "project.layout.closure_changed")
        statuses = {row["owner"]: row["status"] for row in result["compensation"]}
        self.assertEqual(statuses["renewal"], "refused_before_write")
        self.assertFalse(renewal_journals(self.root, bound["plan_identity"]))
        return result, component, foreign, seen["node"]

    def test_catalog_input_drift_refuses_closure_changed_before_renewal(self):
        """The RETAINED foreign edit of a catalog-placed input: refused before
        renewal; no owner overwrites the foreign change (recovery_required,
        foreign bytes and node preserved)."""
        result, component, foreign, node = self.drift(withdraw=False)
        self.assertEqual(result["status"], "recovery_required", result)
        self.assertIn(
            "recovery_required", {row["status"] for row in result["compensation"]}
        )
        self.assertEqual(component.read_bytes(), foreign)
        self.assertEqual(component.stat().st_ino, node)

    def test_withdrawn_catalog_drift_compensates_after_the_refusal(self):
        """SCOPE: wrapper-isolated (the test undoes its own edit before
        compensation); proves the refusal and the owners' compensation of
        the state they placed, not the retained-foreign-edit journey."""
        result, *_rest = self.drift(withdraw=True)
        self.assertEqual(result["status"], "compensated", result)


@unittest.skipUnless(os.name == "posix", "metadata owner fixture")
class StaleCatalogRenewalStepTests(CatalogRenewalStepTests):
    """MANDATORY real RENEW: the catalog-placed pair is stale (produced against
    an earlier Flavor revision; authoring current), so the planned action is
    ``renew`` and a real @3 journal is created and proved."""

    STALE = "flavor"

    # Definition-time skips: unittest skips these BEFORE the inherited
    # (expensive) setUp; the base class keeps all three assertions.
    @unittest.skip("the current case is the base class's fixture")
    def test_current_catalog_pair_is_bound_and_writes_no_journal(self):
        raise AssertionError("skipped at definition time")

    @unittest.skip("drift is covered on the base class's fixture")
    def test_catalog_input_drift_refuses_closure_changed_before_renewal(self):
        raise AssertionError("skipped at definition time")

    @unittest.skip("drift is covered on the base class's fixture")
    def test_withdrawn_catalog_drift_compensates_after_the_refusal(self):
        raise AssertionError("skipped at definition time")

    def substitute(self, path):
        # Same bytes and mode, a NEW inode; the original is kept OUTSIDE the
        # journal and returned so the counter can be undone exactly.
        aside = self.root / ("aside-" + path.parent.name + "-" + path.name)
        content = path.read_bytes()
        mode = path.stat().st_mode & 0o7777
        os.rename(path, aside)
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
        try:
            os.write(descriptor, content)
        finally:
            os.close(descriptor)
        return aside

    def restore(self, path, aside):
        os.unlink(path)
        os.rename(aside, path)

    def test_stale_catalog_pair_renews_through_a_witnessed_v3_journal(self):
        from literate_ai.adapters import project_layout_catalog_renewal as catalog

        rows, bound, peer = self.journey("renew")
        identity = bound["plan_identity"]
        (journal,) = catalog.bound_catalog_renewal_journals(self.root, identity)
        record = json.loads((journal / "intent.json").read_bytes())
        self.assertEqual(record["schema"], "literate-ai/catalog-producer-renewal@3")
        self.assertEqual(record["bound"], identity)
        self.assertEqual(record["catalog_journal"], rows["catalog"]["plan_identity"])
        self.assertEqual(set(record["journal_security"]), {".", "before", "after"})
        # The intent binds its OWN creating node.
        self.assertEqual(
            record["intent_node"][1], (journal / "intent.json").stat().st_ino
        )
        self.assertEqual(
            {row["source"] for row in record["entries"].values()},
            {
                "components/peer/component.lock.json",
                "components/peer/component.resolution-audit.macos-host.json",
            },
        )
        for row in record["entries"].values():
            self.assertIn("after_security", row)
            self.assertIn("before_security", row)
        marker = json.loads((journal / "renewed").read_bytes())
        self.assertEqual(marker["marker"], "renewed")
        self.assertEqual(marker["node"][1], (journal / "renewed").stat().st_ino)
        self.assertEqual(
            catalog.terminal_catalog_renewal_journals(self.root, identity), [journal]
        )
        step = renewal_step()
        self.assertTrue(step.applied(self.root, identity))
        self.assertIn(str(journal), step.archive(self.root, identity)["retained"])
        # The published pair is the journal's staged after-images.
        for coordinate, row in record["entries"].items():
            self.assertEqual(
                (self.root / coordinate).stat().st_ino, int(row["after_node"][1])
            )
        _assert_published_rewrite_security(self, self.root, record)
        # Counter 1: a same-bytes substitute of a RETAINED slot refuses.
        (slot,) = sorted((journal / "before").iterdir())[:1]
        aside = self.substitute(slot)
        with self.assertRaises(ProjectLayoutPlanError) as raised:
            catalog.bound_catalog_renewal_journals(self.root, identity)
        self.assertEqual(
            raised.exception.code, "project.layout.catalog_producer_renewal_conflict"
        )
        self.restore(slot, aside)
        self.assertEqual(
            catalog.bound_catalog_renewal_journals(self.root, identity), [journal]
        )
        # Counter 2: a same-bytes substitute of the ``renewed`` marker refuses.
        aside = self.substitute(journal / "renewed")
        with self.assertRaises(ProjectLayoutPlanError):
            catalog.bound_catalog_renewal_journals(self.root, identity)
        with self.assertRaises(ProjectLayoutPlanError):
            step.archive(self.root, identity)
        self.restore(journal / "renewed", aside)
        # Counter 3: archive requires the canonical ``renewed`` marker.
        os.rename(journal / "renewed", self.root / "renewed.aside")
        self.assertEqual(
            catalog.bound_catalog_renewal_journals(self.root, identity), [journal]
        )
        with self.assertRaises(ProjectLayoutPlanError):
            catalog.terminal_catalog_renewal_journals(self.root, identity)


@unittest.skipUnless(os.name == "posix", "metadata owner fixture")
class AuthoringStaleCatalogBoundaryTests(unittest.TestCase):
    """CURRENT core boundary renewal relies on (renewal-6 diagnosis of the rs3
    RENEW failure): a pair produced from an EARLIER authoring revision selects
    an authoring absent from the current catalog, so the catalog owner's
    original producer selection refuses it typed (``component_lock.stale``),
    and renewal does not plan; nothing is written. Renewal renews only typed
    history its placing owner relocated (see StaleCatalogRenewalStepTests).
    Whether core should admit such a pair is routed to core (BATCH-PLAN
    RENEWAL->CORE, renewal-6)."""

    def test_authoring_stale_pair_is_refused_by_the_catalog_owner(self):
        from literate_ai.adapters.project_layout_catalog_step import catalog_step

        _initialize_component_catalog_project(self, stale="authoring")
        self.steps = (
            composer.MetadataStep(),
            catalog_step(),
            framework_step(),
            renewal_step(),
        )
        plan = CatalogRenewalStepTests.plan(self)
        self.assertFalse(plan["applicable"])
        refusals = {(row["owner"], row["code"]) for row in plan["blockers"]}
        self.assertIn(("catalog", "component_lock.stale"), refusals)
        self.assertIn(("renewal", "project.layout.predecessor_unavailable"), refusals)
        self.assertNotIn(
            "project.layout.renewal_identity_unsupported_value",
            {code for _owner, code in refusals},
        )
        self.assertFalse((self.root / "litai").exists())

    origin = CatalogRenewalStepTests.origin


class ForeignCatalogRenewalJournalTests(unittest.TestCase):
    """The forged-intent counter under the CATALOG renewal owner's prefix."""

    def test_forged_bound_intent_refuses_at_every_entry(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name).resolve()
        expected = "sha256:" + "a" * 64
        journal = root / "litai/.literate/catalog-renewal-foreign"
        journal.mkdir(parents=True)
        forged = json.dumps({"bound": expected}).encode()
        (journal / "intent.json").write_bytes(forged)
        step = renewal_step()
        for call in (
            lambda: renewal_journals(root, expected),
            lambda: step.applied(root, expected),
            lambda: step.compensate(root, expected),
            lambda: step.archive(root, expected),
            lambda: step_module.admit_renewal_residue(root, root / "litai", expected),
        ):
            with self.assertRaises(ProjectLayoutPlanError) as raised:
                call()
            self.assertEqual(
                raised.exception.code,
                "project.layout.catalog_producer_renewal_conflict",
            )
        self.assertEqual((journal / "intent.json").read_bytes(), forged)


if __name__ == "__main__":
    unittest.main()

"""S6 finalization owner step (design §5.2 order 5; S6-APPROACH §2.3).

Owner-level counters over issued in-memory predecessor facts in a temporary
root. Evidence: CURRENT-source only; NOT published 1.3.1, NOT native-platform
qualification. The composer journeys (catalog/framework step modules) apply
this step's native no-op through ``apply_bound``.
"""

from __future__ import annotations

import os
import tempfile
import unittest
from contextlib import ExitStack
from pathlib import Path
from types import SimpleNamespace

from literate_ai.adapters import project_layout_finalization_step as finalization
from literate_ai.adapters import project_layout_migration as migration
from literate_ai.adapters import project_layout_update as composer
from literate_ai.adapters.exclusive_directory import directory_node
from literate_ai.adapters.project_layout_planning import ProjectLayoutPlanError
from literate_ai.adapters.project_layout_predecessor import (
    issue_predecessor,
    mark_prospective,
)
from literate_ai.contracts import canonical_identity
from tests.critical.test_update_layout_framework_predecessor import LegacyFixture

_FRAMEWORK = canonical_identity({"framework": "plan"}).uri


def _record(source: str) -> dict:
    return {
        "source_root": source,
        "destination_root": "litai/" + source,
        "manifest_identity": canonical_identity({"m": source}).uri,
        "target_names": ["python"],
    }


class FinalizationStepTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name).resolve()
        (self.root / "litai").mkdir()
        self.snapshot = SimpleNamespace(
            root=self.root,
            definition=None,
            content=b"{}",
            manifest_path=self.root / "litai" / "literate.project.json",
        )
        self.context = SimpleNamespace(
            root=self.root, framework_root=self.root / "litai"
        )

    def tearDown(self):
        self._tmp.cleanup()

    def _issued(self, components=()):
        return issue_predecessor(
            owner="framework",
            plan_identity=_FRAMEWORK,
            root=self.root,
            root_node=tuple(directory_node(self.root)),
            created={},
            contents={},
            renamed={},
            removed={},
            snapshot=self.snapshot,
            context=self.context,
            current=lambda: None,
            components=components,
        )

    def _planned(self, previous):
        return (
            composer.StepPlan("framework", _FRAMEWORK, (), True, (), None, previous),
        )

    def test_registered_in_order_and_no_longer_pending(self):
        # Renewal integration merge: renewal sits between framework and
        # finalization (design §5.2) and no owner is pending any more.
        names = [step.name for step in composer.default_steps()]
        self.assertEqual(names.index("renewal"), names.index("framework") + 1)
        self.assertEqual(names.index("finalization"), names.index("renewal") + 1)
        self.assertEqual(composer.PENDING_OWNERS, ())

    def test_empty_closure_is_canonical_noop_and_issues_p_fin(self):
        previous = self._issued()
        step = finalization.finalization_step()
        plan = step.plan_after(self.root, {}, self._planned(previous))
        self.assertTrue(plan.applicable)
        (statement,) = plan.effects
        self.assertEqual(statement["kind"], "finalization-no-op")
        self.assertEqual(statement["framework"], _FRAMEWORK)
        self.assertEqual(plan.plan_identity, canonical_identity(statement).uri)
        issued = plan.predecessor
        self.assertEqual(issued.owner, "finalization")
        self.assertIs(issued.previous, previous)
        # Own snapshot/context objects: identity lookups stay unambiguous.
        self.assertIsNot(issued.snapshot, previous.snapshot)
        self.assertIsNot(issued.context, previous.context)
        # Deterministic: the same producer twice.
        again = step.plan_after(self.root, {}, self._planned(previous))
        self.assertEqual(again.to_dict(), plan.to_dict())

    def test_prospective_selection_never_applies(self):
        previous = self._issued()
        selection = finalization.plan_finalization(
            self.root, {"framework": _FRAMEWORK}, previous, recorded=frozenset()
        )
        with self.assertRaises(ProjectLayoutPlanError) as caught:
            finalization.apply_finalization(selection)
        self.assertEqual(caught.exception.code, "project.layout.prospective_apply")

    def test_forged_selection_refuses(self):
        forged = finalization.FinalizationSelection(
            self.root, (("framework", _FRAMEWORK),), {"effects": []}
        )
        with self.assertRaises(ProjectLayoutPlanError) as caught:
            finalization.apply_finalization(forged)
        self.assertEqual(caught.exception.code, "project.layout.predecessor_invalid")

    def test_admitted_closure_is_frozen_and_bound(self):
        previous = self._issued()
        selection = finalization.plan_finalization(
            self.root, {"framework": _FRAMEWORK}, previous, recorded=frozenset()
        )
        with self.assertRaises(TypeError):
            selection.statement["effects"] = ()
        # A field object swapped behind the frozen dataclass refuses.
        object.__setattr__(selection, "statement", selection.statement.copy())
        with self.assertRaises(ProjectLayoutPlanError) as caught:
            finalization.require_original_finalization(selection)
        self.assertEqual(caught.exception.code, "project.layout.predecessor_invalid")

    def test_nonempty_closure_without_renewal_is_typed_blocker(self):
        # Not reachable through default_steps since the renewal merge; kept
        # through an EXPLICIT planned tuple that omits the renewal step.
        (self.root / "components" / "app").mkdir(parents=True)
        previous = self._issued((_record("components/app"),))
        plan = finalization.finalization_step().plan_after(
            self.root, {}, self._planned(previous)
        )
        self.assertFalse(plan.applicable)
        self.assertIsNone(plan.predecessor)
        rows = [row for row in plan.blockers if row.get("path") == "components/app"]
        self.assertEqual(rows[0]["owners"], ["renewal"])

    def test_closure_rows_bind_live_source_nodes(self):
        (self.root / "components" / "app").mkdir(parents=True)
        previous = self._issued((_record("components/app"),))
        selection = finalization.plan_finalization(
            self.root, {"framework": _FRAMEWORK}, previous, recorded=frozenset()
        )
        (row,) = selection.plain()["effects"]
        self.assertEqual(
            row["node"], list(directory_node(self.root / "components" / "app"))
        )
        self.assertEqual(row["owner"], "framework")

    def test_recorded_component_row_closes_controls_only(self):
        # int13 contract correction: a recorded converter Component closes
        # ONLY its controls; any other framework/catalog row is a namespace
        # closure. The fact is explicit (never inferred from the live tree).
        (self.root / "components" / "app").mkdir(parents=True)
        previous = self._issued((_record("components/app"),))
        selection = finalization.plan_finalization(
            self.root,
            {"framework": _FRAMEWORK},
            previous,
            recorded=frozenset({"components/app"}),
        )
        (row,) = selection.plain()["effects"]
        self.assertEqual(row["closure"], "controls")
        other = finalization.plan_finalization(
            self.root,
            {"framework": _FRAMEWORK},
            previous,
            recorded=frozenset({"components/other"}),
        )
        (row,) = other.plain()["effects"]
        self.assertEqual(row["closure"], "namespace")
        # The fact is required and typed: no default, no list/set stand-in.
        with self.assertRaises(TypeError):
            finalization.plan_finalization(
                self.root, {"framework": _FRAMEWORK}, previous
            )
        with self.assertRaises(ProjectLayoutPlanError) as caught:
            finalization.plan_finalization(
                self.root,
                {"framework": _FRAMEWORK},
                previous,
                recorded={"components/app"},
            )
        self.assertEqual(caught.exception.code, "project.layout.closure_changed")
        # A catalog row can never be a control-only closure.
        with self.assertRaises(ProjectLayoutPlanError):
            finalization._record_row(
                "catalog", _record("components/app"), (1, 2), "controls"
            )

    def test_recorded_sources_reads_only_the_exact_recorded_owner(self):
        plan = {
            "placements": {
                "components/legacy-project-wrapper/component.md": {
                    "owner": "recorded-converter-file"
                },
                "components/app/component.md": {"owner": "initialized-file"},
                "components/x/notes.md": {"owner": "recorded-converter-file"},
            },
            "plan_identity": "sha256:" + "0" * 64,
        }
        self.assertEqual(
            finalization.recorded_sources(plan),
            frozenset({"components/legacy-project-wrapper"}),
        )
        self.assertEqual(finalization.recorded_sources({}), frozenset())

    def test_missing_source_namespace_is_typed(self):
        previous = self._issued((_record("components/gone"),))
        with self.assertRaises(ProjectLayoutPlanError) as caught:
            finalization.plan_finalization(
                self.root, {"framework": _FRAMEWORK}, previous, recorded=frozenset()
            )
        self.assertEqual(caught.exception.code, "project.layout.capture_changed")

    def test_components_are_frozen_issued_facts(self):
        previous = self._issued((_record("components/app"),))
        with self.assertRaises(TypeError):
            previous.components[0]["source_root"] = "elsewhere"

    def test_residue_dispatch_is_closed_and_admits_nothing(self):
        self.assertIn("finalization", migration._SUCCESSOR_OWNERS)
        self.assertIn("content", migration._SUCCESSOR_OWNERS)
        self.assertIn("renewal", migration._SUCCESSOR_OWNERS)
        self.assertEqual(
            set(migration._residue_delegates()), migration._SUCCESSOR_OWNERS
        )
        self.assertEqual(
            finalization.admit_finalization_residue(self.root, self.root, _FRAMEWORK),
            set(),
        )
        with self.assertRaises(ProjectLayoutPlanError):
            finalization.admit_finalization_residue(self.root, self.root, "x")

    def test_compensation_writes_nothing(self):
        step = finalization.finalization_step()
        before = sorted(os.listdir(self.root))
        self.assertFalse(step.applied(self.root, _FRAMEWORK))
        step.compensate(self.root, _FRAMEWORK)
        self.assertEqual(sorted(os.listdir(self.root)), before)

    # int12 (a)(i): the composer counts EXACTLY the finalization owner's bound
    # source coordination members (from its issued selection), never a name
    # pattern or the namespace prefix.
    _LOCKS = (
        "components/app/.component.lock.write.lock",
        "components/app/.component.operation.write.lock",
        "components/app/.component.resolution-audit.python.json.write.lock",
    )

    def _closing_plan(self):
        from literate_ai.adapters.project_layout_continuation import (
            _coordination_coordinates,
        )

        (self.root / "components" / "app").mkdir(parents=True)
        record = _record("components/app")
        previous = self._issued((record,))
        selection = finalization.plan_finalization(
            self.root, {"framework": _FRAMEWORK}, previous, recorded=frozenset()
        )
        statement = selection.plain()
        (row,) = statement["effects"]
        # The row's coordination IS the placing owners' one inventory.
        self.assertEqual(
            row["coordination"],
            sorted(_coordination_coordinates([record]).values()),
        )
        self.assertEqual(tuple(row["coordination"]), self._LOCKS)
        return composer.StepPlan(
            "finalization", canonical_identity(statement).uri, (statement,), True
        )

    def _held(self, paths):
        return composer.StepPlan(
            "metadata",
            "sha256:" + "0" * 64,
            (),
            True,
            (),
            {
                "move": {},
                "held": [
                    {"path": path, "role": "coordination candidate"} for path in paths
                ],
            },
        )

    def test_bound_coordination_members_are_owner_covered(self):
        plan = self._closing_plan()
        planned = (self._held(self._LOCKS), plan)
        covered = composer._owner_covered(planned)
        self.assertTrue(set(self._LOCKS) <= covered)
        # Not the namespace prefix: only the exact members.
        self.assertNotIn("components/app", covered)
        self.assertEqual(
            composer._pending_owner_blockers(planned[0], frozenset(covered)), ()
        )

    def test_foreign_or_extra_write_lock_in_the_namespace_stays_pending(self):
        plan = self._closing_plan()
        extra = (
            "components/app/.foreign.write.lock",
            # Same name family, a target the record does not select.
            "components/app/.component.resolution-audit.rust.json.write.lock",
            "components/app/nested/.component.lock.write.lock",
        )
        planned = (self._held((*self._LOCKS, *extra)), plan)
        pending = composer._pending_owner_blockers(
            planned[0], frozenset(composer._owner_covered(planned))
        )
        self.assertEqual(sorted(row["path"] for row in pending), sorted(extra))
        self.assertTrue(
            all(
                row["code"] == "project.layout.owner_planning_pending"
                for row in pending
            )
        )

    def test_unbound_or_forged_coordination_covers_nothing(self):
        plan = self._closing_plan()
        (statement,) = plan.effects
        blocked = composer.StepPlan(
            "finalization", plan.plan_identity, plan.effects, False
        )
        self.assertEqual(composer._closed_coordination(blocked), set())
        other = composer.StepPlan("content", plan.plan_identity, plan.effects, True)
        self.assertEqual(composer._closed_coordination(other), set())
        escaping = {
            **statement,
            "effects": [
                {
                    **statement["effects"][0],
                    "coordination": [
                        "components/other/.component.lock.write.lock",
                        "components/app/../x.write.lock",
                        "components/app/deeper/.component.lock.write.lock",
                    ],
                }
            ],
        }
        forged = composer.StepPlan(
            "finalization", plan.plan_identity, (escaping,), True
        )
        self.assertEqual(composer._closed_coordination(forged), set())

    def test_coordination_is_bound_into_the_closure_identity(self):
        plan = self._closing_plan()
        (statement,) = plan.effects
        changed = {
            **statement,
            "effects": [
                {**statement["effects"][0], "coordination": list(self._LOCKS[:2])}
            ],
        }
        self.assertNotEqual(
            canonical_identity(changed).uri, canonical_identity(statement).uri
        )


class ProspectiveProducerWriteTests(unittest.TestCase):
    def test_marked_preparation_never_reaches_the_write_path(self):
        from literate_ai.adapters import component_lock_operations as operations

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            previous = issue_predecessor(
                owner="framework",
                plan_identity=_FRAMEWORK,
                root=root,
                root_node=tuple(directory_node(root)),
                created={},
                contents={},
                renamed={},
                removed={},
                snapshot=SimpleNamespace(),
                context=SimpleNamespace(),
                current=lambda: None,
            )

            class _Prepared:  # weak-referenceable stand-in preparation
                component_root = root / "c"

            prepared = mark_prospective(_Prepared(), previous)
            with self.assertRaises(ProjectLayoutPlanError) as caught:
                operations.operate_component_lock(
                    prepared,
                    target="python",
                    flavors=(),
                    flavor_roots=(),
                    planner=None,
                    check=False,
                    difference=False,
                )
            self.assertEqual(caught.exception.code, "project.layout.prospective_apply")
            self.assertEqual(os.listdir(root), [])


@unittest.skipUnless(os.name == "posix", "metadata owner fixture")
class FinalizationJourneyTests(LegacyFixture):
    """REAL owners: metadata -> framework -> finalization through the
    composer (CURRENT-source LEGACY_ROOT_FIXTURE; its framework intent has no
    Component transitions, so the native closure is the canonical no-op)."""

    def setUp(self):
        from literate_ai.adapters.project_layout_framework_step import framework_step
        from tests.critical.test_update_layout_framework_predecessor import commit

        super().setUp()
        commit(self.root)
        self.manifest = (self.root / "literate.project.json").read_bytes()
        self.steps = (
            composer.MetadataStep(),
            framework_step(),
            finalization.finalization_step(),
        )

    def _run(self, audit):
        from tests.critical.test_update_layout_framework_predecessor import (
            _REFERENCE,
            modeled_origin,
        )

        decisions = {"rewrite_reference": (_REFERENCE,)}
        with modeled_origin():
            plan = composer.plan_update_layout(self.root, decisions, steps=self.steps)
            self.assertTrue(plan["applicable"], plan["blockers"])
            return plan, composer.apply_update_layout(
                self.root,
                plan["update_plan_identity"],
                decisions,
                steps=self.steps,
                audit=audit,
            )

    def test_native_noop_closure_applies_after_framework(self):
        plan, result = self._run(lambda *a, **k: ())
        self.assertEqual(result["status"], "applied", result)
        step = plan["steps"][2]
        self.assertEqual(step["owner"], "finalization")
        self.assertEqual(step["effects"][0]["kind"], "finalization-no-op")
        self.assertEqual(
            step["effects"][0]["framework"], plan["steps"][1]["plan_identity"]
        )
        self.assertEqual(
            result["archived"]["finalization"]["retained_in"], ["catalog", "framework"]
        )

    def test_failure_compensates_exactly_once_per_owner_in_reverse(self):
        _plan, result = self._run(lambda *a, **k: ("residue",))
        self.assertEqual(result["status"], "compensated", result)
        self.assertEqual(
            [row["owner"] for row in result["compensation"]],
            ["finalization", "framework", "metadata"],
        )
        self.assertEqual(
            (self.root / "literate.project.json").read_bytes(), self.manifest
        )
        self.assertFalse((self.root / "litai").exists())


class BudgetCompositionTests(unittest.TestCase):
    """G3-A merge (Codex nesting concern): ``finalization._budgeted`` composes
    with the operation ledger at RUNTIME. A nested budget reuses the active
    ledger, charges compose outermost first, each distinct node is recorded
    exactly once (the second, inner charge is a no-op), nothing resets on
    exit, and an exhausted outer ledger refuses before the inner charge or
    any read. Counters wrap the REAL ``_charge_framework_read``."""

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        (self.root / "d").mkdir()
        (self.root / "a.txt").write_bytes(b"a")
        (self.root / "d" / "b.txt").write_bytes(b"bb")
        self.nodes = {".", "a.txt", "d", "d/b.txt"}

    def _recorder(self):
        from unittest.mock import patch

        from literate_ai.adapters import project_layout_framework_observation as obs

        calls = []
        real = obs._charge_framework_read

        def recording(state, root, path):
            before = len(state["charged"])
            calls.append(["charge", id(state), (str(root), path), before, None])
            real(state, root, path)
            calls[-1][4] = len(state["charged"])

        stack = ExitStack()
        self.addCleanup(stack.close)
        stack.enter_context(patch.object(obs, "_charge_framework_read", recording))
        return calls

    def _assert_pairs(self, calls, state):
        # Every capture charge reaches the SAME ledger twice in a row (the
        # operation's own composed charge, then _budgeted's); the second is
        # always a no-op. The ledger grows by exactly one at the FIRST charge
        # of each distinct node and never again (the capture's own re-charge
        # of a listed directory is a no-op too). No other ledger is charged.
        self.assertEqual(len(calls) % 2, 0, calls)
        self.assertEqual({row[1] for row in calls}, {id(state)})
        seen = set()
        for first, second in zip(calls[::2], calls[1::2], strict=True):
            self.assertEqual(first[2], second[2])
            self.assertEqual(second[4], second[3], second)
            growth = 0 if first[2] in seen else 1
            self.assertEqual(first[4], first[3] + growth, first)
            seen.add(first[2])
        self.assertEqual({key[1] for key in seen}, self.nodes)
        self.assertEqual(len(state["charged"]), len(self.nodes))

    def test_nested_budget_reuses_the_outer_ledger_without_double_charge(self):
        from literate_ai.adapters import project_layout_framework_observation as obs
        from literate_ai.adapters import project_layout_planning as planning

        calls = self._recorder()
        with obs.framework_read_budget() as outer:
            outer_charge = planning._CAPTURE_CHARGE.get()
            self.assertIsNotNone(outer_charge)
            with finalization._budgeted() as budget:
                self.assertIs(budget, outer)
                self.assertIs(obs._OPERATION.get(), outer)
                planning._capture(self.root)
            self._assert_pairs(calls, outer)
            # Nothing reset on exit: the outer ledger keeps every charge and
            # its own (single) composed charge is active again.
            self.assertIs(planning._CAPTURE_CHARGE.get(), outer_charge)
            self.assertEqual(
                outer["charged"], {(str(self.root), node) for node in self.nodes}
            )
            # The same nodes captured again outside _budgeted: charged once
            # through the outer charge, and already recorded (no growth).
            del calls[:]
            planning._capture(self.root)
            self.assertEqual({row[2][1] for row in calls}, self.nodes)
            self.assertTrue(all(row[3] == row[4] for row in calls), calls)
        self.assertIsNone(obs._OPERATION.get())
        self.assertIsNone(planning._CAPTURE_CHARGE.get())

    def test_standalone_budget_opens_one_ledger_and_restores_nothing_active(self):
        from literate_ai.adapters import project_layout_framework_observation as obs
        from literate_ai.adapters import project_layout_planning as planning

        calls = self._recorder()
        with finalization._budgeted() as budget:
            planning._capture(self.root)
            self._assert_pairs(calls, budget)
        self.assertIsNone(obs._OPERATION.get())
        self.assertIsNone(planning._CAPTURE_CHARGE.get())

    def test_charges_compose_outermost_first_and_exhaustion_refuses_before_io(self):
        from unittest.mock import patch

        from literate_ai.adapters import project_layout_framework_observation as obs
        from literate_ai.adapters import project_layout_planning as planning

        calls = self._recorder()

        def probe(root, path):
            calls.append(["probe", None, (str(root), path), None, None])

        # Order: an enclosing foreign charge, then the operation ledger's
        # charge, then _budgeted's own (all before the read).
        with planning.charged_captures(probe), finalization._budgeted() as budget:
            planning._capture(self.root)
        self.assertEqual([row[0] for row in calls[:3]], ["probe", "charge", "charge"])
        self.assertEqual(len({row[2] for row in calls[:3]}), 1)
        self.assertEqual(len(budget["charged"]), len(self.nodes))
        # An exhausted outer ledger refuses at the FIRST (outer) charge: the
        # inner charge is never called and nothing is listed or opened.
        del calls[:]
        with obs.framework_read_budget() as outer:
            outer["charged"].update(("x", str(n)) for n in range(obs._MAX_ENTRIES))
            with (
                patch.object(
                    planning.os, "scandir", side_effect=AssertionError("listed")
                ),
                patch.object(planning.os, "open", side_effect=AssertionError("opened")),
                finalization._budgeted(),
                self.assertRaises(ProjectLayoutPlanError) as refused,
            ):
                planning._capture(self.root)
            self.assertEqual(len(outer["charged"]), obs._MAX_ENTRIES)
        self.assertIn("bounded source read set exceeded", refused.exception.message)
        # One call, refused inside the real charge (no recorded growth).
        self.assertEqual(len(calls), 1, calls)
        self.assertEqual(
            (calls[0][2][1], calls[0][3], calls[0][4]), (".", obs._MAX_ENTRIES, None)
        )


@unittest.skipUnless(os.name == "posix", "converted owner fixture")
class NonEmptyIssueTests(LegacyFixture):
    """REAL non-empty P_fin issuance over the REAL metadata -> framework chain
    of the CURRENT-source converted e2e project (recorded wrapper Component
    with its lock/audit pair; converted origin modelled). Planning-level: the
    native close needs the renewal step; this class's explicit chain omits it."""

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
        from literate_ai.adapters.project_layout_framework_step import framework_step
        from tests.critical.test_update_layout_framework_predecessor import commit

        super().setUp()
        commit(self.root)
        self.steps = (composer.MetadataStep(), framework_step())

    def _chain(self):
        from unittest.mock import patch

        from literate_ai.adapters import project_layout_framework_resources as res
        from tests.critical.test_update_layout_framework_predecessor import (
            _REFERENCE,
        )

        stack = ExitStack()
        self.addCleanup(stack.close)
        stack.enter_context(
            patch.object(
                res, "_read_current_origin", return_value=self.converted_origin
            )
        )
        return stack.enter_context(
            composer.planned_steps(
                self.root, {"rewrite_reference": (_REFERENCE,)}, self.steps
            )
        )

    def test_nonempty_p_fin_removes_the_old_namespaces_from_the_view(self):
        from literate_ai.adapters.project_layout_planning import _capture

        planned = self._chain()
        framework = planned[1]
        self.assertTrue(framework.applicable, framework.blockers)
        previous = framework.predecessor
        roots = sorted(row["source_root"] for row in previous.components)
        self.assertTrue(roots, "fixture must carry Component transitions")
        with finalization._budgeted() as budget:
            selection = finalization.plan_finalization(
                self.root,
                {"framework": framework.plan_identity},
                previous,
                recorded=finalization.recorded_sources(framework.private),
            )
            value = finalization._issue(self.root, previous, selection)
            self.assertTrue(budget["charged"])
        self.assertEqual(value.owner, "finalization")
        self.assertIs(value.previous, previous)
        rows = {row["path"]: row for row in selection.plain()["effects"]}
        implementation = self._retained_implementation()
        for source in roots:
            observed, _ = _capture(
                self.root, selected_scopes=(source,), predecessor=value
            )
            members = [
                path
                for path in observed
                if path == source or path.startswith(source + "/")
            ]
            if rows[source]["closure"] == "namespace":
                self.assertEqual(value.removed[source]["kind"], "directory")
                # A successor's capture through P_fin no longer sees it.
                self.assertFalse(members)
                continue
            # int13 contract correction: a recorded wrapper retains its native
            # application implementation; P_fin removes EXACTLY its bound
            # controls, and the namespace + implementation stay in the view.
            self.assertEqual(
                {path for path in value.removed if path.startswith(source + "/")}
                | ({source} & set(value.removed)),
                set(rows[source]["coordination"]),
            )
            self.assertIn(source, members)
            self.assertTrue(implementation.startswith(source + "/"))
            self.assertIn(implementation, members)
            self.assertFalse(set(rows[source]["coordination"]) & set(members))
        # The converted fixture's only Component is the recorded wrapper.
        self.assertEqual({row["closure"] for row in rows.values()}, {"controls"})
        # Every closed row binds the live, unrenamed source directory node.
        for row in selection.plain()["effects"]:
            self.assertEqual(row["node"], list(directory_node(self.root / row["path"])))
        # The step itself blocks typed when the chain omits the renewal step
        # (this explicit tuple has none).
        plan = finalization.finalization_step().plan_after(self.root, {}, planned)
        self.assertFalse(plan.applicable)
        self.assertEqual(
            {row["owners"][0] for row in plan.blockers if "owners" in row}, {"renewal"}
        )

    def test_foreign_member_in_closed_namespace_refuses_the_successor_view(self):
        from literate_ai.adapters.project_layout_planning import _capture

        planned = self._chain()
        previous = planned[1].predecessor
        source = sorted(row["source_root"] for row in previous.components)[0]
        with finalization._budgeted():
            selection = finalization.plan_finalization(
                self.root,
                {"framework": planned[1].plan_identity},
                previous,
                recorded=finalization.recorded_sources(planned[1].private),
            )
            value = finalization._issue(self.root, previous, selection)
        foreign = self.root / source / "foreign.txt"
        foreign.write_bytes(b"x")
        with self.assertRaises(ProjectLayoutPlanError) as caught:
            _capture(self.root, selected_scopes=(source,), predecessor=value)
        # Contract (project_layout_predecessor._apply_chain: the issuing owners'
        # FULL currentness is checked at the prospective-read boundary, before
        # any successor view): the FIRST link whose bound inputs changed
        # refuses. P_meta binds the legacy root census, so the foreign member
        # is refused by P_meta's currentness as plan_stale before P_fin's
        # closed-namespace view proof runs (probe13/foreign_member.py,
        # t13-foreign-probe.log). That later view guard is NOT exercised here.
        self.assertEqual(caught.exception.code, "project.layout.plan_stale")
        self.assertIn("metadata predecessor", caught.exception.message)
        self.assertEqual(foreign.read_bytes(), b"x")

    def _retained_implementation(self):
        """The producer-owned layout authority for the retained application
        (``.literate/legacy-lift-shift.json`` implementation_directory)."""
        import json

        for base in (self.root / ".literate", self.root / "litai" / ".literate"):
            path = base / "legacy-lift-shift.json"
            if path.exists():
                document = json.loads(path.read_bytes())
                self.assertEqual(document["schema"], "literate-ai/legacy-lift-shift@1")
                return document["implementation_directory"]
        self.fail("converted fixture lacks its legacy-lift-shift authority")

    def _census(self, paths):
        """FULL preservation census of each closed namespace (the source
        root itself and every node below it, no-follow): native node
        identity, type and mode, link count, exact bytes (a link's target),
        the complete entry set, and native security (POSIX uid/gid/mode and
        every ACL xattr; the Windows owner/group/control/DACL descriptor)."""
        import stat

        from literate_ai.adapters.project_layout_native_security import (
            native_security_identity,
        )

        rows = {}

        def record(path):
            value = path.lstat()
            if stat.S_ISREG(value.st_mode):
                payload = path.read_bytes()
            elif stat.S_ISLNK(value.st_mode):
                payload = os.readlink(path)
            else:
                payload = None
            rows[path.relative_to(self.root).as_posix()] = {
                "node": (value.st_dev, value.st_ino),
                "mode": value.st_mode,
                "nlink": value.st_nlink,
                "bytes": payload,
                "entries": sorted(os.listdir(path))
                if stat.S_ISDIR(value.st_mode)
                else None,
                "security": None
                if stat.S_ISLNK(value.st_mode)
                else native_security_identity(path),
            }

        for top in paths:
            base = self.root / top
            record(base)
            for directory, names, files in os.walk(base, followlinks=False):
                for name in (*names, *files):
                    record(Path(directory) / name)
        return rows

    def _journey(self, audit, before=None):
        # REAL non-empty native close through the composer, with the renewal
        # step REGISTERED (renewal integration merge): metadata -> framework
        # -> renewal -> finalization on the converted fixture. ``before`` is
        # called with the closed roots after planning, before apply.
        from unittest.mock import patch

        from literate_ai.adapters import project_layout_framework_resources as res
        from literate_ai.adapters.project_layout_framework_step import framework_step
        from literate_ai.adapters.project_layout_renewal_step import renewal_step
        from tests.critical.test_update_layout_framework_predecessor import (
            _REFERENCE,
        )

        steps = (
            composer.MetadataStep(),
            framework_step(),
            renewal_step(),
            finalization.finalization_step(),
        )
        decisions = {"rewrite_reference": (_REFERENCE,)}
        with patch.object(
            res, "_read_current_origin", return_value=self.converted_origin
        ):
            plan = composer.plan_update_layout(self.root, decisions, steps=steps)
            self.assertTrue(plan["applicable"], plan["blockers"])
            self.update_plan = plan
            closing = plan["steps"][3]
            self.assertEqual(closing["owner"], "finalization")
            self.closing_rows = {
                row["path"]: row for row in closing["effects"][0]["effects"]
            }
            roots = sorted(self.closing_rows)
            self.assertTrue(roots, "the converted fixture must close namespaces")
            if before is not None:
                before(roots)
            return roots, composer.apply_update_layout(
                self.root,
                plan["update_plan_identity"],
                decisions,
                steps=steps,
                audit=audit,
            )

    def test_real_nonempty_native_close_applies_with_renewal_registered(self):
        from literate_ai.adapters import (
            project_layout_framework_finalization as native_close,
        )
        from literate_ai.adapters import project_layout_framework_transaction as tx
        from literate_ai.projects import ProjectConfigurationStore

        implementation = self._retained_implementation()
        censuses = {}

        def before(roots):
            censuses["before"] = self._census(roots)

        roots, result = self._journey(lambda *a, **k: (), before)
        self.assertEqual(result["status"], "applied", result)
        for source in roots:
            row = self.closing_rows[source]
            if row["closure"] == "namespace":
                # A framework-only namespace really retires.
                self.assertFalse(os.path.lexists(self.root / source), source)
                continue
            # int13 CONTRACT CORRECTION (recorded converter wrapper): the
            # producer-declared retained application implementation keeps
            # its path, native nodes, bytes, modes, link counts and security;
            # exactly the framework members (moved by framework/renewal) and
            # the bound controls (archived) leave the namespace. Nothing is
            # added.
            self.assertTrue(implementation.startswith(source + "/"))
            after = self._census([source])
            before_rows = censuses["before"]
            _journal, intent = tx._decode(self.root, self._framework_identity())
            moved = {
                path: entry["destination"]
                for path, entry in intent["entries"].items()
                if path.startswith(source + "/")
            }
            # EXACT removal: the framework files its bound journal moved plus
            # the exact bound coordination controls; nothing else.
            self.assertEqual(
                set(before_rows) - set(after),
                set(moved) | set(row["coordination"]),
            )
            self.assertFalse(set(after) - set(before_rows), source)
            for _path, destination in moved.items():
                self.assertTrue(os.path.lexists(self.root / destination), destination)
            # The producer-declared implementation subtree: EXACT keyset and
            # full census equality (node, mode, nlink, bytes, entries, security).
            subtree = {
                path
                for path in before_rows
                if path == implementation or path.startswith(implementation + "/")
            }
            self.assertTrue(subtree)
            self.assertEqual(
                {
                    path
                    for path in after
                    if path == implementation or path.startswith(implementation + "/")
                },
                subtree,
            )
            for path in subtree:
                self.assertEqual(after[path], before_rows[path], path)
            # Nothing else remains in the namespace but its root.
            self.assertEqual(set(after), subtree | {source})
            # The source root keeps node, mode, link count and security; only
            # its entry set changes (intentionally).
            for key in ("node", "mode", "nlink", "security"):
                self.assertEqual(after[source][key], before_rows[source][key], key)
        # WRONG BINDING: the native close under the framework journal's own
        # (unbound) native plan identity is not the composer-bound journal;
        # it refuses before any write.
        identity = self._framework_identity()
        _journal, intent = tx._decode(self.root, identity)
        native = intent["plan"]["plan_identity"]
        self.assertNotEqual(native, identity)
        snapshot = self._census(["litai/.literate", *roots])
        with ProjectConfigurationStore.layout_lock(self.root):
            with self.assertRaises(ProjectLayoutPlanError):
                native_close.finalize_framework_components(self.root, native)
        self.assertEqual(self._census(["litai/.literate", *roots]), snapshot)

    def _framework_identity(self):
        return next(
            row["plan_identity"]
            for row in self.update_plan["steps"]
            if row["owner"] == "framework"
        )

    def test_real_nonempty_native_close_compensates_after_crash_before_anchor(self):
        # int14: a crash inside the native close AFTER the control record was
        # staged (in the framework journal's own custody) and BEFORE the
        # owner anchor exists: the FULL metadata -> framework -> finalization
        # compensation completes, the staging is exact owner residue, and
        # every closed namespace is preserved exactly.
        # int20 (A): the fault is injected BELOW the pinned native
        # ``_parent_scope`` (an original delegate of the catalog finalizer
        # and framework renewal bindings, which refuse a replacement), never
        # by replacing it; the hook must be reached and must fire once.
        from literate_ai.adapters import (
            project_layout_framework_source_controls as controls,
        )
        from tests.support.native_parent_scope_fault import parent_scope_fault

        censuses = {}
        real = controls.native._parent_scope
        crashed = []

        def before(roots):
            censuses["before"] = self._census(roots)

        def crash(namespace, parent):
            staged = parent / "source-controls-00000-staging" / "intent.json"
            if parent.name.startswith("framework-placement-") and staged.exists():
                crashed.append(parent)
                raise OSError("synthetic crash before the owner anchor")

        with parent_scope_fault(crash) as reached:
            roots, result = self._journey(lambda *a, **k: (), before)
        self.assertIs(controls.native._parent_scope, real)
        self.assertTrue(reached, "original _parent_scope never reached")
        self.assertEqual(len(crashed), 1, crashed)
        self.assertEqual(result["status"], "compensated", result)
        owners = {row["owner"] for row in result["compensation"]}
        self.assertTrue({"framework", "metadata"} <= owners, result)
        found = [
            Path(directory) / name
            for directory, names, _files in os.walk(self.root)
            for name in names
            if name.startswith("framework-source-controls-")
            or name == "source-controls-00000-staging"
        ]
        # Only the exact owner staging; never a published control journal.
        self.assertEqual(
            [path.name for path in found], ["source-controls-00000-staging"]
        )
        (staging,) = found
        placement = staging.parent
        self.assertFalse(os.path.lexists(placement / "source-controls-00000"))
        self.assertFalse((self.root / "litai").exists())
        import json

        intent = json.loads((placement / "intent.json").read_bytes())
        intent.pop("identity")
        base = placement.parent.parent
        owner = placement.relative_to(base).as_posix()
        self.assertEqual(
            controls.admit_restored_controls(self.root, base, intent, placement),
            {
                f"{owner}/{staging.name}",
                *(f"{owner}/{staging.name}/{name}" for name in os.listdir(staging)),
            },
        )
        after = self._census(roots)
        self.assertTrue(censuses["before"])
        self.assertEqual(sorted(after), sorted(censuses["before"]))
        for path, row in censuses["before"].items():
            self.assertEqual(after[path], row, path)

    def test_real_nonempty_native_close_recovers_by_compensation(self):
        from literate_ai.adapters.project_layout_native_security import (
            native_security_identity,
        )

        manifest_path = self.root / "literate.project.json"
        manifest = manifest_path.read_bytes()
        manifest_security = native_security_identity(manifest_path)
        censuses = {}

        def before(roots):
            censuses["before"] = self._census(roots)

        roots, result = self._journey(lambda *a, **k: ("residue",), before)
        self.assertEqual(result["status"], "compensated", result)
        owners = [row["owner"] for row in result["compensation"]]
        # Exactly once per applied owner, in reverse step order.
        order = ["finalization", "renewal", "framework", "metadata"]
        self.assertEqual(owners, [o for o in order if o in owners], result)
        self.assertTrue({"finalization", "framework", "metadata"} <= set(owners))
        # The manifest: exact bytes and native security (mode, uid/gid, ACL).
        # Its node identity is NOT asserted here: the metadata owner restores
        # it by publication, and whole-root original-node restoration is the
        # core compensation census (core-16), not this owner's closure.
        self.assertEqual(manifest_path.read_bytes(), manifest)
        self.assertEqual(native_security_identity(manifest_path), manifest_security)
        # Every closed namespace is preserved EXACTLY: same native nodes,
        # bytes, modes, link counts, entry sets and security, nothing added
        # or removed below it.
        # int13: the recorded wrapper's control journal is retained evidence
        # (never deleted) and, restored, is exactly the framework owner's
        # admitted residue (its own canonical decoder).
        # After a FULL metadata compensation ``litai`` is back in the metadata
        # journal's ``future`` custody (rename: same nodes), so locate the
        # journal there by exact name prefix under the project, never in
        # ``root/litai``. Its admission at the pre-metadata boundary is what
        # let ``compensated`` happen; re-prove it at the retained custody.
        import json

        from literate_ai.adapters import (
            project_layout_framework_source_controls as controls,
        )

        found = [
            Path(directory) / name
            for directory, names, _files in os.walk(self.root)
            for name in names
            if name.startswith("framework-source-controls-")
        ]
        if any(row["closure"] == "controls" for row in self.closing_rows.values()):
            self.assertEqual(len(found), 1, found)
            (journal,) = found
            self.assertFalse((self.root / "litai").exists())
            self.assertEqual(os.listdir(journal / "controls"), [])
            placements = [
                path
                for path in journal.parent.iterdir()
                if path.name.startswith("framework-placement-")
            ]
            self.assertEqual(len(placements), 1, placements)
            intent = json.loads((placements[0] / "intent.json").read_bytes())
            intent.pop("identity")
            base = journal.parent.parent
            prefix = journal.relative_to(base).as_posix()
            # int14: plus the framework owner's anchors it was decoded against.
            owner = placements[0].relative_to(base).as_posix()
            self.assertEqual(
                controls.admit_restored_controls(
                    self.root, base, intent, placements[0]
                ),
                {prefix, *(f"{prefix}/{name}" for name in os.listdir(journal))}
                | {
                    f"{owner}/{name}"
                    for name in os.listdir(placements[0])
                    if name.startswith("source-controls-")
                },
            )
        after = self._census(roots)
        before_rows = censuses["before"]
        self.assertTrue(before_rows)
        self.assertEqual(sorted(after), sorted(before_rows))
        for path, row in before_rows.items():
            self.assertEqual(after[path], row, path)


if __name__ == "__main__":
    unittest.main()

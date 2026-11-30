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
        names = [step.name for step in composer.default_steps()]
        self.assertEqual(names.index("finalization"), names.index("framework") + 1)
        self.assertNotIn("finalization", composer.PENDING_OWNERS)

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
            self.root, {"framework": _FRAMEWORK}, previous
        )
        with self.assertRaises(ProjectLayoutPlanError) as caught:
            finalization.apply_finalization(selection)
        self.assertEqual(caught.exception.code, "prospective_apply")

    def test_forged_selection_refuses(self):
        forged = finalization.FinalizationSelection(
            self.root, (("framework", _FRAMEWORK),), {"effects": []}
        )
        with self.assertRaises(ProjectLayoutPlanError) as caught:
            finalization.apply_finalization(forged)
        self.assertEqual(caught.exception.code, "predecessor_invalid")

    def test_nonempty_closure_without_renewal_is_typed_blocker(self):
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
            self.root, {"framework": _FRAMEWORK}, previous
        )
        (row,) = selection.statement["effects"]
        self.assertEqual(
            row["node"], list(directory_node(self.root / "components" / "app"))
        )
        self.assertEqual(row["owner"], "framework")

    def test_missing_source_namespace_is_typed(self):
        previous = self._issued((_record("components/gone"),))
        with self.assertRaises(ProjectLayoutPlanError) as caught:
            finalization.plan_finalization(
                self.root, {"framework": _FRAMEWORK}, previous
            )
        self.assertEqual(caught.exception.code, "capture_changed")

    def test_components_are_frozen_issued_facts(self):
        previous = self._issued((_record("components/app"),))
        with self.assertRaises(TypeError):
            previous.components[0]["source_root"] = "elsewhere"

    def test_residue_dispatch_is_closed_and_admits_nothing(self):
        self.assertIn("finalization", migration._SUCCESSOR_OWNERS)
        self.assertEqual(set(migration._residue_delegates()), migration._SUCCESSOR_OWNERS)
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
            prepared = mark_prospective(
                SimpleNamespace(component_root=root / "c"), previous
            )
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
            self.assertEqual(caught.exception.code, "prospective_apply")
            self.assertEqual(os.listdir(root), [])


if __name__ == "__main__":
    unittest.main()

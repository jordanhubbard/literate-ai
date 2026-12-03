"""Model controls for completed-prefix producer bindings.

The decoder and predecessor custody are explicit test seams. These controls
do not construct a historical tree or claim native journal acceptance; the
existing renewed-prefix recovery journey supplies that integration check.
"""

from __future__ import annotations

import copy
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from literate_ai.adapters import project_layout_content_step as content
from literate_ai.adapters import project_layout_framework_step as framework
from literate_ai.adapters.project_layout_framework_plan import ACTION_GROUPS
from literate_ai.adapters.project_layout_planning import ProjectLayoutPlanError
from literate_ai.adapters.project_layout_update import StepPlan


class CompletedFrameworkProducerBindingTests(unittest.TestCase):
    LOCK = "litai/components/example/component.lock.json"
    AUDIT = "litai/components/example/component.resolution-audit.host.json"
    IDENTITY = "sha256:" + "a" * 64

    def custody(self):
        public = {group: {} for group in ACTION_GROUPS}
        public["placements"]["components/example/component.lock.json"] = {
            "owner": "original-component-producer",
            "destination": self.LOCK,
        }
        public["owned_placements"][
            "components/example/component.resolution-audit.host.json"
        ] = {
            "owner": "original-component-producer",
            "destination": self.AUDIT,
        }
        return {
            "plan_identity": self.IDENTITY,
            "journal_identity": "sha256:" + "b" * 64,
            "public_plan": public,
        }

    def planned(self, custody, owner="framework"):
        previous = SimpleNamespace(applied=True)
        decoder = mock.Mock(return_value=custody)
        with mock.patch.object(framework, "already_applied_link"):
            plan = framework.already_applied_plan(
                owner, Path("model-root"), previous, decoder, "P_fw-journal"
            )
        decoder.assert_called_once_with(Path("model-root"))
        return plan

    def renewal(self, action="current"):
        before = {self.LOCK: self.IDENTITY, self.AUDIT: self.IDENTITY}
        after = (
            dict(before)
            if action == "current"
            else {self.LOCK: "sha256:" + "c" * 64, self.AUDIT: "sha256:" + "d" * 64}
        )
        return StepPlan(
            "renewal",
            self.IDENTITY,
            (
                {
                    "kind": "producer-renewal",
                    "placed_by": "framework",
                    "action": action,
                    "outputs": [self.LOCK, self.AUDIT],
                    "before": before,
                    "after": after,
                },
            ),
        )

    def test_current_and_renewed_pairs_survive_both_chain_representations(self):
        plan = self.planned(self.custody())
        self.assertEqual([row["kind"] for row in plan.effects], ["already-applied"])
        for action in ("current", "renew"):
            renewal = self.renewal(action)
            row = renewal.effects[0]
            expected = {
                path: (row["before"][path], row["after"][path])
                for path in row["outputs"]
            }
            for steps in ((plan, renewal), (plan.to_dict(), renewal.to_dict())):
                with self.subTest(action=action, serialized=type(steps[0]) is dict):
                    self.assertEqual(content.renewed_producer_records(steps), expected)

    def test_prefix_apply_refuses_changed_or_missing_bound_placements(self):
        custody = self.custody()
        bound = self.planned(custody).to_dict()
        decoder = mock.Mock(return_value=custody)
        self.assertEqual(
            framework.require_already_applied(
                "framework", Path("model-root"), bound, decoder
            ),
            {"owner": "framework", "status": "already-applied"},
        )
        changed = copy.deepcopy(bound)
        changed["effects"][0]["producer_effects"][0]["row"]["destination"] = "foreign"
        missing = copy.deepcopy(bound)
        del missing["effects"][0]["producer_effects"]
        for label, selected in (("changed", changed), ("missing", missing)):
            with (
                self.subTest(label=label),
                self.assertRaises(ProjectLayoutPlanError) as raised,
            ):
                framework.require_already_applied(
                    "framework", Path("model-root"), selected, decoder
                )
            self.assertEqual(raised.exception.code, "project.layout.closure_changed")

    def test_duplicate_completed_producer_placement_still_refuses(self):
        custody = self.custody()
        custody["public_plan"]["owned_placements"]["duplicate"] = {
            "owner": "original-component-producer",
            "destination": self.LOCK,
        }
        with self.assertRaises(ProjectLayoutPlanError) as raised:
            content.renewed_producer_records((self.planned(custody), self.renewal()))
        self.assertEqual(
            raised.exception.code, "project.layout.producer_renewal_binding_invalid"
        )

    def test_completed_successor_consumer_exclusion_still_refuses(self):
        custody = self.custody()
        custody["public_plan"]["successor_consumers"] = [
            {"path": self.LOCK, "identity": self.IDENTITY}
        ]
        with self.assertRaises(ProjectLayoutPlanError) as raised:
            content.renewed_producer_records((self.planned(custody), self.renewal()))
        self.assertEqual(
            raised.exception.code, "project.layout.producer_renewal_binding_invalid"
        )

    def test_absent_original_placement_still_refuses(self):
        custody = self.custody()
        custody["public_plan"]["owned_placements"].clear()
        with self.assertRaises(ProjectLayoutPlanError) as raised:
            content.renewed_producer_records((self.planned(custody), self.renewal()))
        self.assertEqual(
            raised.exception.code, "project.layout.producer_renewal_binding_invalid"
        )

    def test_malformed_completed_binding_list_refuses(self):
        bound = self.planned(self.custody()).to_dict()
        bound["effects"][0]["producer_effects"] = {self.LOCK: self.IDENTITY}
        with self.assertRaises(ProjectLayoutPlanError) as raised:
            content.renewed_producer_records((bound, self.renewal()))
        self.assertEqual(
            raised.exception.code, "project.layout.producer_renewal_binding_invalid"
        )

    def test_catalog_marker_cannot_supply_framework_placement_evidence(self):
        plan = self.planned(self.custody(), owner="catalog")
        self.assertNotIn("producer_effects", plan.effects[0])
        with self.assertRaises(ProjectLayoutPlanError) as raised:
            content.renewed_producer_records((plan, self.renewal()))
        self.assertEqual(
            raised.exception.code, "project.layout.producer_renewal_binding_invalid"
        )


if __name__ == "__main__":
    unittest.main()

"""§7.3 historical compatibility: planning and pre-write safety of the full protected V.

Split from ``test_layout_historical_recovery`` (which keeps the shared
fixtures and the fast cases) so the module-level parallel runner schedules
each slow full-V concern as its own module; the cases are unchanged. Unit
tests use SYNTHETIC trees under the process temporary root (TMPDIR must
point at the volume)."""

from __future__ import annotations

import json
import os
import unittest

from literate_ai.adapters.project_layout_planning import ProjectLayoutPlanError
from tests.critical.test_layout_historical_recovery import (
    _census,
    _ProtectedRootFixture,
)

# A slow full-V module: scheduled before the fast modules.
LITAI_TEST_PRIORITY = 10


class ProtectedFullVPlanTests(_ProtectedRootFixture):
    """Item 2 PLANNING (focused): every successor owner plans the FULL
    default-step V against the RETAINED-SHARED ``litai`` (its Q node token,
    Q re-proved below the unopened directory); nothing is written."""

    def test_full_v_plans_against_the_retained_litai(self):
        manifest = (self.root / "literate.project.json").read_bytes()
        litai = _census(self.root / "litai")
        plan = self.plan_only()
        self.assertTrue(
            plan["applicable"],
            json.dumps(
                {
                    "blockers": plan.get("blockers"),
                    "steps": [
                        {k: row.get(k) for k in ("owner", "applicable", "blockers")}
                        for row in plan["steps"]
                    ],
                },
                indent=1,
                default=str,
            ),
        )
        self.assertIn("historical_protects", plan)
        framework = next(row for row in plan["steps"] if row["owner"] == "framework")
        token = framework["effects"][0]["token"]
        self.assertEqual(set(token), {"retained", "node", "mode", "protects"})
        self.assertEqual((self.root / "literate.project.json").read_bytes(), manifest)
        self.assertEqual(_census(self.root / "litai"), litai)
        self.assertEqual(_census(self.journal), self.retained)


class ProtectedFullVSafetyTests(_ProtectedRootFixture):
    """The safety refusals the full V KEEPS (replacing the former pin of the
    item-2 refusal): a foreign child of the retained ``litai`` and a Q member
    changed between plan and apply refuse typed, before any write."""

    def test_foreign_child_of_retained_litai_refuses_before_any_write(self):
        (self.root / "litai" / "foreign.txt").write_text("not Q\n")
        manifest = (self.root / "literate.project.json").read_bytes()
        litai = _census(self.root / "litai")
        try:
            plan = self.plan_only()
        except ProjectLayoutPlanError as exc:
            self.assertEqual(exc.code, "project.layout.retained_member_changed", exc)
        else:
            self.assertFalse(plan["applicable"], plan)
            codes = {row["code"] for row in plan["blockers"]}
            self.assertIn("project.layout.retained_member_changed", codes, plan)
        self.assertEqual((self.root / "literate.project.json").read_bytes(), manifest)
        self.assertEqual(_census(self.root / "litai"), litai)
        self.assertEqual(_census(self.journal), self.retained)

    @unittest.skipUnless(os.name == "posix", "member-wise placement is POSIX-only")
    def test_q_member_changed_after_plan_refuses_apply_before_any_write(self):
        from literate_ai.adapters import project_layout_update as composer
        from tests.critical.test_update_layout_framework_predecessor import (
            modeled_origin,
        )

        plan = self.plan_only()
        self.assertTrue(plan["applicable"], plan.get("blockers"))
        member = self.root / "litai/.literate/framework-placement-x/intent.json"
        member.write_text('{"changed": true}\n')
        manifest = (self.root / "literate.project.json").read_bytes()
        litai = _census(self.root / "litai")
        decisions = {"rewrite_reference": ("docs/user/project-layout.md",)}
        with modeled_origin():
            try:
                result = composer.apply_update_layout(
                    self.root,
                    plan["update_plan_identity"],
                    decisions,
                    steps=self.default_steps(),
                )
            except ProjectLayoutPlanError as exc:
                code = exc.code
            else:
                self.assertNotEqual(result.get("status"), "applied", result)
                code = result.get("error", {}).get("code")
        self.assertEqual(code, "project.layout.retained_member_changed")
        self.assertEqual((self.root / "literate.project.json").read_bytes(), manifest)
        self.assertEqual(_census(self.root / "litai"), litai)
        self.assertEqual(_census(self.journal), self.retained)


if __name__ == "__main__":
    unittest.main()

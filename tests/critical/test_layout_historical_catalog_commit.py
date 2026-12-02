"""§7.3 historical compatibility: the genuine catalog/Component ladder V commits clean.

Split from ``test_layout_historical_recovery`` (which keeps the shared
fixtures and the fast cases) so the module-level parallel runner schedules
each slow full-V concern as its own module; the cases are unchanged. Unit
tests use SYNTHETIC trees under the process temporary root (TMPDIR must
point at the volume)."""

from __future__ import annotations

import json
import os
import unittest

from tests.critical.test_layout_historical_recovery import (
    _CatalogProtectedRootFixture,
    _census,
)

# A slow full-V module: scheduled before the fast modules.
LITAI_TEST_PRIORITY = 10


class ProtectedCatalogCommitTests(_CatalogProtectedRootFixture):
    """Item 2 (focused): the catalog (with its Component transition),
    framework, renewal and finalization owners carry NON-EMPTY effects
    into the retained-shared ``litai``; the full V commits clean."""

    @unittest.skipUnless(os.name == "posix", "member-wise placement is POSIX-only")
    def test_successors_carry_real_effects_and_v_commits_clean(self):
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
        effects = self._effects(plan)
        for owner in self.SUCCESSORS:
            self.assertTrue(effects.get(owner), (owner, sorted(effects)))
        catalog = json.dumps(effects["catalog"], default=str)
        self.assertIn("components/peer", catalog)
        result = self._apply(plan)
        self.assertEqual(
            (result["status"], result["exit_status"]), ("applied", 0), result
        )
        self.assertNotIn("unresolved", result)
        statuses = {
            row.get("owner"): row.get("status") for row in result.get("steps", ())
        }
        for owner in self.SUCCESSORS:
            self.assertNotEqual(statuses.get(owner), "refused_before_write", result)
        self.assertTrue((self.root / "litai/components/peer").is_dir())
        self.assertTrue((self.root / "litai/flavors/lang-python").is_dir())
        self.assertFalse((self.root / "components/peer").exists())
        self.assertEqual(_census(self.journal), self.retained)
        self.assertEqual(
            _census(self.root / "litai/.literate/framework-placement-x"), self.placement
        )


if __name__ == "__main__":
    unittest.main()

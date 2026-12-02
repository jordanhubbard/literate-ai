"""§7.3 historical compatibility: member-wise compensation.

Compensation of the protected V's successors.

Split from ``test_layout_historical_recovery`` (which keeps the shared
fixtures and the fast cases) so the module-level parallel runner schedules
each slow full-V concern as its own module; the cases are unchanged. Unit
tests use SYNTHETIC trees under the process temporary root (TMPDIR must
point at the volume)."""

from __future__ import annotations

import json
import os
import unittest
from pathlib import Path

from tests.critical.test_layout_historical_recovery import (
    _census,
    _Crash,
    _nodes,
    _ProtectedRootFixture,
)

# A slow full-V module: scheduled before the fast modules.
LITAI_TEST_PRIORITY = 10


class ProtectedSuccessorCompensationTests(_ProtectedRootFixture):
    """Item 4 + successor rollback hooks (focused, MODELLED full V): a
    failure injected AFTER the successors placed their effects in the
    retained-shared ``litai`` compensates every owner; the metadata owner
    relocates the successors' residue (proved by each successor's OWN
    residue decoder) member-wise into its ``future`` and never moves a
    shared directory. Q is untouched and nothing foreign is adopted."""

    @unittest.skipUnless(os.name == "posix", "member-wise placement is POSIX-only")
    def test_failure_after_output_config_compensates_member_wise(self):
        plan = self.plan_only()
        self.assertTrue(plan["applicable"], plan.get("blockers"))
        manifest = (self.root / "literate.project.json").read_bytes()
        litai = _nodes(self.root / "litai")
        seen = {}

        def boom(owner):
            if owner == "output/config":
                # The successors' effects are LIVE in the shared litai now.
                seen["litai"] = sorted(set(_nodes(self.root / "litai")) - set(litai))
                raise ValueError("injected after the successors placed")

        before = self._outside({})
        result = self._apply(plan, boom)
        self.assertTrue(seen["litai"], "no successor effect reached the shared litai")
        self.assertEqual(
            (result["status"], result["exit_status"]), ("compensated", 1), result
        )
        statuses = {row["owner"]: row["status"] for row in result["compensation"]}
        self.assertEqual(statuses["metadata"], "compensated", result)
        self.assertEqual(statuses["framework"], "compensated", result)
        self._assert_clean(before, litai, manifest, result)

    @unittest.skipUnless(os.name == "posix", "member-wise placement is POSIX-only")
    def test_crash_during_residue_relocation_resumes_clean(self):
        from unittest import mock

        from literate_ai.adapters import project_layout_migration as migration
        from literate_ai.adapters import project_layout_update as composer

        plan = self.plan_only()
        self.assertTrue(plan["applicable"], plan.get("blockers"))
        manifest = (self.root / "literate.project.json").read_bytes()
        litai = _nodes(self.root / "litai")
        original = migration._move_unit
        moved = []

        def crashing(source, target, row, *, namespace=None):
            original(source, target, row, namespace=namespace)
            if Path(source).is_relative_to(self.root / "litai") and "/future/" in str(
                target
            ):
                moved.append(row["path"])
                raise _Crash(row["path"])

        def boom(owner):
            if owner == "output/config":
                raise ValueError("injected after the successors placed")

        before = self._outside({})
        with mock.patch.object(migration, "_move_unit", crashing):
            with self.assertRaises(_Crash):
                self._apply(plan, boom)
        # The crash hit the FIRST member-wise move back, a residue unit
        # (relocated before the metadata units), after its record.
        record = self._residue_record(plan)
        self.assertTrue(record.is_file(), moved)
        units = json.loads(record.read_bytes())["units"]
        self.assertEqual(moved, [units[0]["path"]])
        self.assertEqual(_census(self.journal), self.retained)
        from tests.critical.test_update_layout_framework_predecessor import (
            modeled_origin,
        )

        with modeled_origin():
            result = composer.recover_update_layout(
                self.root, plan["update_plan_identity"], steps=self.default_steps()
            )
        self.assertEqual(result["status"], "compensated", result)
        self._assert_clean(before, litai, manifest, result)

    @unittest.skipUnless(os.name == "posix", "member-wise placement is POSIX-only")
    def test_unproven_residue_refuses_typed_and_stays(self):
        from literate_ai.adapters import project_layout_update as composer

        plan = self.plan_only()
        self.assertTrue(plan["applicable"], plan.get("blockers"))
        foreign = self.root / "litai/.literate/foreign-residue"

        def boom(owner):
            if owner == "output/config":
                foreign.write_text("no decoder proves this\n")
                raise ValueError("injected after the successors placed")

        result = self._apply(plan, boom)
        self.assertNotEqual(result.get("status"), "compensated", result)
        self.assertNotEqual(result.get("exit_status"), 0, result)
        # Never adopted, never moved; Q untouched; no relocation recorded.
        self.assertEqual(foreign.read_text(), "no decoder proves this\n")
        self.assertEqual(_census(self.journal), self.retained)
        self.assertEqual(
            _census(self.root / "litai/.literate/framework-placement-x"), self.placement
        )
        self.assertFalse(self._residue_record(plan).exists())
        self.assertEqual(
            composer.detect_layout_state(self.root).state, composer.RECOVERY_REQUIRED
        )


if __name__ == "__main__":
    unittest.main()

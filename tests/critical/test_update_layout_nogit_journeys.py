"""No-Git composer journeys under the composer's L1/L2 (PROJECT-LAYOUT-001 S6).

Regression for the no-Git locked re-plan: the layout lease's own root lock
file (``.literate-layout.write.lock``, present only while L1 is held) entered
the framework owner's reference coordinates and changed every
``projection_identity`` (diagnosed exactly: probe11 / t11-nogit-diff.log).
Only that exactly custody-proved coordinate is excluded.

Evidence: CURRENT-source ``LEGACY_ROOT_FIXTURE`` (no-op catalog) and the
imports-bearing catalog fixture, both WITHOUT Git; modelled origin. NOT the
published 1.3.1 fixtures, NOT native-platform qualification.
"""

from __future__ import annotations

import os
import unittest
from contextlib import ExitStack

from literate_ai.adapters import project_layout_update as composer
from literate_ai.adapters.lifecycle_lock import hold_lifecycle_lock_coordinate
from literate_ai.adapters.project_layout_catalog_step import catalog_step
from literate_ai.adapters.project_layout_finalization_step import finalization_step
from literate_ai.adapters.project_layout_framework_step import framework_step
from literate_ai.adapters.project_scaffold_placement import ScaffoldLayout
from literate_ai.projects import ProjectConfigurationStore
from tests.critical.test_update_layout_catalog_pcat import modeled_origin
from tests.critical.test_update_layout_framework_predecessor import (
    _REFERENCE,
    LegacyFixture,
)

_DECISIONS = {"rewrite_reference": (_REFERENCE,)}


def _no_findings(*_args, **_kwargs):
    return ()


class _Journey:
    def steps(self):
        return (
            composer.MetadataStep(),
            catalog_step(),
            framework_step(),
            finalization_step(),
        )

    def plan(self):
        return composer.plan_update_layout(self.root, _DECISIONS, steps=self.steps())

    def assert_locked_replan_equal(self):
        with modeled_origin():
            unlocked = self.plan()
            with ExitStack() as locks:
                locks.enter_context(ProjectConfigurationStore.layout_lock(self.root))
                locks.enter_context(
                    hold_lifecycle_lock_coordinate(
                        composer._lifecycle_coordinate(self.root, self.root),
                        operation="update.layout",
                    )
                )
                self.assertTrue(
                    (self.root / ".literate-layout.write.lock").exists(),
                    "no-Git L1 lives at the root",
                )
                locked = self.plan()
        self.assertEqual(
            unlocked["update_plan_identity"], locked["update_plan_identity"]
        )
        return unlocked

    def apply(self):
        plan = self.assert_locked_replan_equal()
        self.assertTrue(plan["applicable"], plan["blockers"])
        with modeled_origin():
            result = composer.apply_update_layout(
                self.root,
                plan["update_plan_identity"],
                _DECISIONS,
                steps=self.steps(),
                audit=_no_findings,
            )
        self.assertEqual(result["status"], "applied", result)
        self.assertTrue((self.root / "litai" / "literate.project.json").is_file())
        return plan, result


@unittest.skipUnless(os.name == "posix", "metadata owner fixture")
class NoGitNoOpCatalogJourney(_Journey, LegacyFixture):
    def test_no_git_noop_catalog_applies_after_a_locked_replan(self):
        self.assertFalse((self.root / ".git").exists())
        plan, _result = self.apply()
        self.assertEqual(plan["steps"][1]["effects"][0]["kind"], "catalog-no-op")


@unittest.skipUnless(os.name == "posix", "metadata owner fixture")
class NoGitImportsCatalogJourney(_Journey, unittest.TestCase):
    def setUp(self):
        from tests.e2e.test_project_update_merge import _initialize_catalog_project

        _initialize_catalog_project(self, ScaffoldLayout.LEGACY_ROOT_FIXTURE)
        self.root = self.root.resolve()
        self.target.write_bytes(self.base)

    def test_no_git_real_import_applies_after_a_locked_replan(self):
        self.assertFalse((self.root / ".git").exists())
        plan, _result = self.apply()
        self.assertEqual(plan["steps"][1]["effects"][0]["kind"], "framework-node")
        self.assertTrue(
            (self.root / "litai" / "flavors" / "lang-python" / "flavor.md").is_file()
        )


if __name__ == "__main__":
    unittest.main()

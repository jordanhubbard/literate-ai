"""S6 catalog-continuation step: predecessor-mode planning and refusals.

Evidence: CURRENT-source generated LEGACY_ROOT_FIXTURE only (NOT published
1.3.1, NOT native-platform). The fixture has no legacy-root imported catalog
item (no imports producer record), so the catalog step is the bound
imports-absent NO-OP. P_cat issuance, its bound apply and the REAL prospective
catalog selection refusal are covered on an imports-bearing legacy fixture in
``test_update_layout_catalog_pcat``.
"""

from __future__ import annotations

import os
import unittest

from literate_ai.adapters import project_layout_update as composer
from literate_ai.adapters.project_layout_catalog_step import catalog_step
from literate_ai.adapters.project_layout_framework_step import framework_step
from literate_ai.adapters.project_layout_planning import (
    ProjectLayoutPlanError,
    plan_contained_catalog_continuation,
)
from literate_ai.adapters.project_layout_predecessor import metadata_predecessor
from literate_ai.contracts import canonical_identity
from tests.critical.test_update_layout_framework_predecessor import (
    _REFERENCE,
    LegacyFixture,
    commit,
    modeled_origin,
)

_DECISIONS = {"rewrite_reference": (_REFERENCE,)}


def _no_findings(*_args, **_kwargs):
    return ()


@unittest.skipUnless(os.name == "posix", "metadata owner fixture")
class CatalogStepTests(LegacyFixture):
    def setUp(self):
        super().setUp()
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

    def prospective(self):
        value, _plan = metadata_predecessor(self.root, (_REFERENCE,))
        public, selection = plan_contained_catalog_continuation(
            self.root, (_REFERENCE,), predecessor=value
        )
        return value, public, selection

    def test_default_steps_order_catalog_before_framework(self):
        names = [step.name for step in composer.default_steps()]
        self.assertEqual(
            names,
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

    def test_catalog_plans_a_bound_no_op_against_the_metadata_predecessor(self):
        plan = self.plan()
        self.assertTrue(plan["applicable"], plan["blockers"])
        self.assertEqual(
            [row["owner"] for row in plan["steps"]],
            ["metadata", "catalog", "framework"],
        )
        catalog = plan["steps"][1]
        self.assertEqual(
            catalog["effects"],
            [
                {
                    "schema": "literate-ai/project-layout-catalog-no-op@1",
                    "kind": "catalog-no-op",
                    "path": "litai/.literate/imports.json",
                    "imports": None,
                }
            ],
        )
        # The step identity IS the canonical statement (no opaque ID carried
        # and later excluded).
        self.assertEqual(
            catalog["plan_identity"], canonical_identity(catalog["effects"][0]).uri
        )
        with modeled_origin():
            with composer.planned_steps(self.root, _DECISIONS, self.steps) as planned:
                # A no-op issues no predecessor: the framework owner plans
                # against the SAME P_meta (latest issued link).
                self.assertIsNone(planned[1].predecessor)
                self.assertIs(planned[2].predecessor.previous, planned[0].predecessor)
        self.assertEqual(plan, self.plan())

    def test_predecessor_mode_reaches_the_owner_input_check(self):
        # The catalog owner in P mode reads P's prospective view: no imports
        # producer record -> its own typed provenance refusal (no live read of
        # a framework directory that does not exist yet).
        with modeled_origin():
            value, _plan = metadata_predecessor(self.root, (_REFERENCE,))
            with self.assertRaises(ProjectLayoutPlanError) as raised:
                plan_contained_catalog_continuation(
                    self.root, (_REFERENCE,), predecessor=value
                )
        self.assertEqual(raised.exception.code, "project.layout.provenance_missing")
        self.assertFalse((self.root / "litai").exists())

    def test_foreign_predecessor_is_refused(self):
        with modeled_origin():
            metadata_predecessor(self.root, (_REFERENCE,))  # a genuine chain exists
            for forged in (object(), "P_meta"):
                with self.subTest(forged=forged):
                    with self.assertRaises(ProjectLayoutPlanError) as raised:
                        plan_contained_catalog_continuation(
                            self.root, (_REFERENCE,), predecessor=forged
                        )
                    self.assertEqual(
                        raised.exception.code, "project.layout.predecessor_invalid"
                    )

    def test_decoded_prospective_plan_never_reaches_the_writer(self):
        """Decoded-plan counter (NOT a real prospective selection: this
        fixture has no imported catalog). A plan carrying a planned framework
        token is refused by the writer's entry decoder before any node use."""
        from literate_ai.adapters.project_layout_continuation import _PLAN, _entries

        body = {
            "schema": _PLAN,
            "transaction_mode": "contained-catalog-continuation",
            "framework_directory": "litai",
            "root_node": [1, 2, 3],
            "framework_node": {"planned": "sha256:" + "a" * 64, "mode": 0o755},
        }
        plan = {**body, "plan_identity": canonical_identity(body).uri}
        with self.assertRaises(ProjectLayoutPlanError) as raised:
            _entries(plan)
        self.assertEqual(raised.exception.code, "project.layout.prospective_apply")

    def test_apply_replans_the_no_op_natively_then_framework_applies(self):
        plan = self.plan()
        result = self.apply(plan)
        self.assertEqual(result["status"], "applied", result)
        self.assertEqual(
            [row["owner"] for row in result["steps"]][:3],
            ["metadata", "catalog", "framework"],
        )

    def test_imports_record_appearing_after_metadata_refuses_at_catalog(self):
        plan = self.plan()
        record = self.root / "litai/.literate/imports.json"

        def change(step):
            if step == "metadata":
                record.write_bytes(b"{}\n")

        result = self.apply(plan, after_step=change)
        self.assertNotEqual(result["status"], "applied", result)
        # Reverse order: framework never ran; catalog refused before writing.
        self.assertEqual(
            result["compensation"][:2],
            [
                {"owner": "framework", "status": "refused_before_write"},
                {"owner": "catalog", "status": "refused_before_write"},
            ],
        )
        from literate_ai.adapters.project_layout_framework_transaction import (
            journal_path,
        )

        bound = plan["steps"][2]["plan_identity"]
        self.assertFalse(os.path.lexists(journal_path(self.root, bound)))


if __name__ == "__main__":
    unittest.main()

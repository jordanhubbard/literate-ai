"""The composer's framework successor step (PROJECT-LAYOUT-001 S6/S9).

CURRENT-source ``LEGACY_ROOT_FIXTURE`` with the modelled initialization origin;
NOT the published 1.3.1 fixtures, NOT native-platform qualification. The
composer is driven through its ``steps``/``audit``/``after_step`` seams with
the REAL metadata and framework owners (catalog/renewal/finalization owners
are not registered yet, so the default composition still blocks).
"""

from __future__ import annotations

import os
import unittest

from literate_ai.adapters import project_layout_update as composer
from literate_ai.adapters.project_layout_framework_step import framework_step
from literate_ai.adapters.project_layout_framework_transaction import (
    _bound,
    _decode,
    bound_plan_identity,
    journal_path,
)
from literate_ai.adapters.project_layout_planning import ProjectLayoutPlanError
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
class FrameworkStepTests(LegacyFixture):
    def setUp(self):
        super().setUp()
        commit(self.root)
        self.manifest = (self.root / "literate.project.json").read_bytes()
        self.steps = (composer.MetadataStep(), framework_step())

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

    def assert_restored(self):
        self.assertEqual(
            (self.root / "literate.project.json").read_bytes(), self.manifest
        )
        self.assertFalse((self.root / "litai").exists())

    def test_default_steps_register_the_framework_owner(self):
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
        self.assertNotIn("framework", composer.PENDING_OWNERS)

    def test_framework_plans_against_the_metadata_predecessor(self):
        plan = self.plan()
        self.assertTrue(plan["applicable"], plan["blockers"])
        metadata, framework = plan["steps"]
        self.assertEqual(framework["owner"], "framework")
        token = framework["effects"][0]
        self.assertEqual(token["kind"], "framework-node")
        # The token names the ISSUING predecessor link (P_meta's identity).
        with modeled_origin():
            with composer.planned_steps(self.root, _DECISIONS, self.steps) as planned:
                self.assertEqual(
                    token["token"]["planned"], planned[0].predecessor.identity
                )
                self.assertEqual(
                    planned[0].predecessor.plan_identity, metadata["plan_identity"]
                )
                self.assertEqual(planned[0].plan_identity, metadata["plan_identity"])
        self.assertEqual(plan, self.plan())

    def test_issued_chain_stays_live_for_the_planning_context_only(self):
        # Codex lifetime counter: P_fw's ``current`` re-proves the framework
        # owner's genuine selection, so the composer's planning context keeps
        # it live for successors and releases it when planning ends.
        from literate_ai.adapters.project_layout_planning import (
            observe_project_layout,
        )

        with modeled_origin():
            with composer.planned_steps(self.root, _DECISIONS, self.steps) as planned:
                value = planned[1].predecessor
                self.assertIs(value.previous, planned[0].predecessor)
                successor = observe_project_layout(self.root, predecessor=value)
                self.assertIsNotNone(successor)
            with self.assertRaises(ProjectLayoutPlanError):
                observe_project_layout(self.root, predecessor=value)

    def test_apply_replans_natively_and_names_the_journal_by_the_bound_step(self):
        plan = self.plan()
        bound = plan["steps"][1]["plan_identity"]
        result = self.apply(plan)
        self.assertEqual(result["status"], "applied", result)
        journal, intent = _decode(self.root, bound)
        self.assertEqual(journal, journal_path(self.root, bound))
        self.assertTrue((journal / "placed").is_file())
        native = intent["plan"]["plan_identity"]
        self.assertNotEqual(native, bound)
        self.assertEqual(intent["bound"]["plan_identity"], bound)
        self.assertEqual(
            bound_plan_identity(intent["plan"], intent["bound"]["framework_node"]),
            bound,
        )
        # The native identity never names (or decodes) the bound journal.
        self.assertFalse(journal_path(self.root, native).exists())
        self.assertEqual(result["archived"]["framework"]["journal"], str(journal))
        # Shared post-commit finalization: the emptied root ``.litai-locks``
        # retires BY NODE after release, and the canonical containment audit
        # (no held exclusion) reports whatever remains, never compensating.
        self.assertIn(
            {"path": ".litai-locks", "state": "retired"},
            [{k: row[k] for k in ("path", "state")} for row in result["retired_locks"]],
        )
        self.assertFalse(os.path.lexists(self.root / ".litai-locks"))
        self.assertEqual(
            result["full_containment"], not result.get("post_commit_residue")
        )
        self.assertEqual(result["exit_status"], 0 if result["full_containment"] else 1)
        self.assertNotIn(".litai-locks", result.get("post_commit_residue", []))
        # Codex bound-token codec counter: a malformed token is refused by the
        # canonical PUBLIC plan codec, never accepted by a weaker helper.
        for call in (
            lambda: bound_plan_identity(intent["plan"], {"not_a_planned_token": True}),
            lambda: _bound(
                {
                    "plan_identity": bound,
                    "framework_node": {"not_a_planned_token": True},
                },
                intent["plan"],
            ),
        ):
            with self.assertRaises(ProjectLayoutPlanError) as raised:
                call()
            self.assertEqual(
                raised.exception.code, "project.layout.framework_plan_invalid"
            )

    def test_audit_failure_compensates_framework_then_metadata(self):
        plan = self.plan()
        result = self.apply(plan, audit=lambda *a, **k: ("residue",))
        self.assertEqual(result["status"], "compensated", result)
        self.assertEqual(
            [row["owner"] for row in result["compensation"]],
            ["framework", "metadata"],
        )
        self.assert_restored()

    def test_changed_framework_input_after_metadata_refuses_and_compensates(self):
        plan = self.plan()
        source = self.root / "docs/architecture/skills.md"

        def change(step):
            if step == "metadata":
                source.write_bytes(source.read_bytes() + b"\nchanged\n")

        result = self.apply(plan, after_step=change)
        self.assertEqual(result["status"], "compensated", result)
        self.assertEqual(
            result["error"]["code"], "project.layout.closure_changed", result
        )
        self.assertEqual(
            result["compensation"][0],
            {"owner": "framework", "status": "refused_before_write"},
        )
        self.assertEqual(
            (self.root / "literate.project.json").read_bytes(), self.manifest
        )


if __name__ == "__main__":
    unittest.main()

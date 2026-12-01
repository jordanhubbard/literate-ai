"""P2-local: a locally edited initialized framework file (content §5).

CURRENT-source ``LEGACY_ROOT_FIXTURE`` with the modelled initialization
origin; NOT published 1.3.1, NOT native-platform. The content owner's
three-way disposition is modelled by ``DispositionStep`` (a successor that
declares ``binds_local_edits``); the real content step binds it at the
content merge.
"""

from __future__ import annotations

import hashlib
import os
import unittest
from unittest import mock

from literate_ai.adapters import project_layout_update as composer
from literate_ai.adapters.project_layout_framework_step import framework_step
from literate_ai.adapters.project_layout_planning import ProjectLayoutPlanError
from tests.critical.test_update_layout_framework_predecessor import (
    _REFERENCE,
    LegacyFixture,
    commit,
    modeled_origin,
)

_DECISIONS = {"rewrite_reference": (_REFERENCE,)}
_EDITED = "docs/user/getting-started.md"


def _no_findings(*_args, **_kwargs):
    return ()


class DispositionStep(composer.OwnerStep):
    """Models the content owner's bound three-way disposition; writes nothing."""

    name = "disposition"

    def __init__(self, bound=frozenset({_EDITED})):
        self.bound = bound
        self.calls = []

    def plan(self, root, decisions):
        return composer.StepPlan(self.name, "sha256:" + "3" * 64, ())

    def binds_local_edits(self, plan):
        return {path: "local-only" for path in self.bound}

    def apply(self, root, plan, decisions):
        self.calls.append("apply")
        return {}

    def applied(self, root, identity):
        return "apply" in self.calls

    def compensate(self, root, identity):
        self.calls.append("compensate")
        return {}

    def archive(self, root, identity):
        self.calls.append("archive")
        return {}


@unittest.skipUnless(os.name == "posix", "metadata owner fixture")
class LocalEditFrameworkFileTests(LegacyFixture):
    def setUp(self):
        super().setUp()
        self.edited = self.root / _EDITED
        self.bytes = self.edited.read_bytes() + b"\nA local project note.\n"
        self.edited.write_bytes(self.bytes)
        commit(self.root)

    def plan(self, *tail):
        steps = (composer.MetadataStep(), framework_step(), *tail)
        self.steps = steps
        with modeled_origin():
            return composer.plan_update_layout(self.root, _DECISIONS, steps=steps)

    def apply(self, plan):
        with modeled_origin():
            return composer.apply_update_layout(
                self.root,
                plan["update_plan_identity"],
                _DECISIONS,
                steps=self.steps,
                audit=_no_findings,
            )

    @staticmethod
    def local_rows(plan):
        framework = next(row for row in plan["steps"] if row["owner"] == "framework")
        return {
            effect["path"]: effect["row"]
            for effect in framework["effects"]
            if effect.get("row", {}).get("owner") == "local-edit-framework-file"
        }

    def test_local_edit_is_a_p2_local_exact_move_never_a_reference_consumer(self):
        plan = self.plan()
        rows = self.local_rows(plan)
        self.assertEqual(set(rows), {_EDITED})
        identity = "sha256:" + hashlib.sha256(self.bytes).hexdigest()
        self.assertEqual(rows[_EDITED]["from"], identity)
        self.assertEqual(rows[_EDITED]["to"], identity)
        self.assertEqual(rows[_EDITED]["projection"], "original-bytes")
        self.assertEqual(rows[_EDITED]["destination"], "litai/" + _EDITED)
        self.assertNotIn(
            (_EDITED, "original-reference-consumer"),
            {(row.get("path"), row.get("owner")) for row in plan["blockers"]},
        )
        # Conditional admission: no disposition bound -> typed blocker.
        self.assertIn(
            ("project.layout.local_edit_disposition_pending", _EDITED),
            {(row.get("code"), row.get("path")) for row in plan["blockers"]},
        )
        self.assertFalse(plan["applicable"])

    def test_disposition_before_the_framework_step_binds_nothing(self):
        steps = (DispositionStep(), composer.MetadataStep(), framework_step())
        self.steps = steps
        with modeled_origin():
            plan = composer.plan_update_layout(self.root, _DECISIONS, steps=steps)
        self.assertIn(
            ("project.layout.local_edit_disposition_pending", _EDITED),
            {(row.get("code"), row.get("path")) for row in plan["blockers"]},
        )

    def test_bound_disposition_moves_the_exact_bytes_and_security(self):
        """The node is BOUND (staging re-checks it); publication is the
        framework owner's security-preserving staged copy, as for every
        placement: exact bytes, mode, owner and group; old path gone."""
        node = self.edited.lstat()
        plan = self.plan(DispositionStep())
        self.assertTrue(plan["applicable"], plan["blockers"])
        self.assertEqual(
            plan["local_edit_dispositions"][_EDITED]["disposition"], "local-only"
        )
        result = self.apply(plan)
        self.assertEqual(result["status"], "applied", result)
        moved = self.root / "litai" / _EDITED
        self.assertEqual(moved.read_bytes(), self.bytes)
        after = moved.lstat()
        self.assertEqual(
            (after.st_mode, after.st_uid, after.st_gid),
            (node.st_mode, node.st_uid, node.st_gid),
        )
        self.assertFalse(os.path.lexists(self.edited))

    def test_failure_after_the_framework_step_compensates_the_local_move(self):
        plan = self.plan(DispositionStep())
        self.assertTrue(plan["applicable"], plan["blockers"])

        def fail(owner):
            if owner == "framework":
                raise ValueError("injected failure after the framework step")

        with modeled_origin():
            result = composer.apply_update_layout(
                self.root,
                plan["update_plan_identity"],
                _DECISIONS,
                steps=self.steps,
                audit=_no_findings,
                after_step=fail,
            )
        self.assertEqual(result["status"], "compensated", result)
        self.assertEqual(self.edited.read_bytes(), self.bytes)
        self.assertFalse(os.path.lexists(self.root / "litai" / _EDITED))

    def test_counter_mutating_owner_refuses_a_forged_or_absent_authorization(self):
        from literate_ai.adapters import project_layout_local_edit as local

        for name, forge in (
            ("absent", lambda *_args: None),
            (
                "forged",
                lambda issued, framework, _binding: local.LocalEditAuthorization(
                    issued.update_plan_identity,
                    framework.plan_identity,
                    local.MappingProxyType(
                        {
                            path: local.MappingProxyType(dict(row))
                            for path, row in issued.local_edit_dispositions.items()
                        }
                    ),
                    "sha256:" + "4" * 64,
                ),
            ),
        ):
            with self.subTest(token=name):
                plan = self.plan(DispositionStep())
                with mock.patch.object(local, "issue_local_edit_authorization", forge):
                    result = self.apply(plan)
                self.assertEqual(result["status"], "compensated", result)
                self.assertEqual(
                    result["error"]["code"],
                    "project.layout.local_edit_disposition_pending",
                )
                self.assertEqual(self.edited.read_bytes(), self.bytes)
                self.assertFalse(os.path.lexists(self.root / "litai" / _EDITED))

    def test_counter_bytes_changed_between_plan_and_apply_refuses(self):
        plan = self.plan(DispositionStep())
        self.assertTrue(plan["applicable"], plan["blockers"])
        self.edited.write_bytes(self.bytes + b"later\n")
        with self.assertRaises(ProjectLayoutPlanError) as raised:
            self.apply(plan)
        self.assertIn(
            raised.exception.code,
            {"project.layout.plan_stale", "project.layout.closure_changed"},
        )
        self.assertEqual(self.edited.read_bytes(), self.bytes + b"later\n")
        self.assertFalse(os.path.lexists(self.root / "litai" / _EDITED))

    def test_counter_application_file_at_the_contained_coordinate(self):
        collision = self.root / "litai" / _EDITED
        collision.parent.mkdir(parents=True)
        collision.write_bytes(b"application bytes\n")
        commit(self.root)
        with self.assertRaises(ProjectLayoutPlanError) as raised:
            self.plan(DispositionStep())
        self.assertTrue(raised.exception.code.startswith("project.layout."))
        self.assertEqual(collision.read_bytes(), b"application bytes\n")
        self.assertEqual(self.edited.read_bytes(), self.bytes)

    def test_counter_outside_the_initialization_baseline_stays_unknown(self):
        extra = self.root / "docs/user/local-notes.md"
        extra.write_bytes(b"# Notes\n\nSee [the skill](../../SKILL.md).\n")
        commit(self.root)
        plan = self.plan(
            DispositionStep(frozenset({_EDITED, "docs/user/local-notes.md"}))
        )
        self.assertNotIn("docs/user/local-notes.md", self.local_rows(plan))


class LocalEditGuardTests(unittest.TestCase):
    """Guard-level counters (no fixture): the issuer's ownership guards run
    BEFORE any join, and the composer gate never grants on a mismatch."""

    def test_protected_or_imported_coordinate_is_ownership_ambiguous(self):
        from literate_ai.adapters.project_layout_framework_source_proofs import (
            prove_locally_edited_framework_file,
        )

        for field in ("protected_paths", "imported_paths"):
            with self.subTest(field=field):
                with self.assertRaises(ProjectLayoutPlanError) as raised:
                    prove_locally_edited_framework_file(
                        None,
                        None,
                        logical=_EDITED,
                        source_path=_EDITED,
                        resources=None,
                        update_bases=None,
                        contents={},
                        observations={},
                        **{field: frozenset({_EDITED})},
                    )
                self.assertEqual(
                    raised.exception.code, "project.layout.ownership_ambiguous"
                )

    @staticmethod
    def _planned():
        row = {"owner": "local-edit-framework-file"}
        return (
            composer.StepPlan(
                "framework",
                "sha256:" + "5" * 64,
                ({"kind": "placements", "path": _EDITED, "row": row},),
            ),
            composer.StepPlan("disposition", "sha256:" + "3" * 64, ()),
        )

    def test_pairing_mismatch_refuses_typed_never_grants(self):
        planned = self._planned()
        for selected in ((DispositionStep(),), (DispositionStep(), DispositionStep())):
            with self.subTest(selected=len(selected)):
                with self.assertRaises(ProjectLayoutPlanError) as raised:
                    composer._local_edit_requirements(selected, planned)
                self.assertEqual(
                    raised.exception.code, "project.layout.local_edit_binding_invalid"
                )

    def test_malformed_or_missing_disposition(self):
        framework = composer.OwnerStep()
        framework.name = "framework"
        planned = self._planned()
        blockers, bound = composer._local_edit_requirements(
            (framework, DispositionStep(frozenset())), planned
        )
        self.assertEqual(bound, {})
        self.assertEqual(
            [row["code"] for row in blockers],
            ["project.layout.local_edit_disposition_pending"],
        )

        class Malformed(DispositionStep):
            def binds_local_edits(self, plan):
                return {_EDITED: "approve"}

        with self.assertRaises(ProjectLayoutPlanError):
            composer._local_edit_requirements((framework, Malformed()), planned)


@unittest.skipUnless(os.name == "posix", "metadata owner fixture")
class DirectIssuerCustodyTests(LegacyFixture):
    """Codex direct-issuer counter (codex-local-edit-direct-issuer-counter.json):
    invented identities, owner or dispositions never obtain an accepted token;
    only the composer's issued custody objects do (CORE ISSUER CUSTODY)."""

    def setUp(self):
        super().setUp()
        edited = self.root / _EDITED
        edited.write_bytes(edited.read_bytes() + b"\nA local project note.\n")
        commit(self.root)

    def issued(self, binder=None):
        steps = (
            composer.MetadataStep(),
            framework_step(),
            binder or DispositionStep(),
        )
        with modeled_origin():
            plan, issued = composer._plan_update_layout(
                self.root, _DECISIONS, steps=steps
            )
        self.assertTrue(plan["applicable"], plan["blockers"])
        self.assertEqual(issued.update_plan_identity, plan["update_plan_identity"])
        return issued, issued.planned[1], issued.planned[2]

    def refused(self, *args, **kwargs):
        from literate_ai.adapters import project_layout_local_edit as local

        with self.assertRaises(ProjectLayoutPlanError) as raised:
            local.issue_local_edit_authorization(*args, **kwargs)
        self.assertIn(
            raised.exception.code,
            {
                "project.layout.local_edit_disposition_pending",
                "project.layout.local_edit_binding_invalid",
            },
        )

    def test_codex_counter_invented_identities_and_owner_are_refused(self):
        from literate_ai.adapters import project_layout_local_edit as local

        invented = {
            "update_plan_identity": "sha256:" + "1" * 64,
            "framework_plan_identity": "sha256:" + "2" * 64,
            "dispositions": {
                _EDITED: {
                    "disposition": "local-only",
                    "owner": "invented-content-owner",
                    "plan_identity": "sha256:" + "3" * 64,
                }
            },
        }
        self.refused(**invented)
        # Nothing was registered, so the mutating owner's boundary refuses
        # a token built from the same invented data.
        token = local.LocalEditAuthorization(
            invented["update_plan_identity"],
            invented["framework_plan_identity"],
            local.MappingProxyType(
                {_EDITED: local.MappingProxyType(invented["dispositions"][_EDITED])}
            ),
            "sha256:" + "4" * 64,
        )
        with self.assertRaises(ProjectLayoutPlanError):
            local.require_local_edit_authorization(
                token,
                framework_plan_identity=invented["framework_plan_identity"],
                paths={_EDITED},
            )

    def test_constructed_update_plan_custody_is_refused(self):
        issued, framework, binding = self.issued()
        forged = composer.IssuedUpdatePlan(
            issued.update_plan_identity,
            issued.selected,
            issued.planned,
            issued.closures,
            issued.local_edit_dispositions,
        )
        self.refused(forged, framework, binding)

    def test_foreign_or_copied_step_plans_are_refused(self):
        import dataclasses

        issued, framework, binding = self.issued()
        self.refused(issued, dataclasses.replace(framework), binding)
        self.refused(issued, framework, dataclasses.replace(binding))
        self.refused(issued, binding, framework)  # order: binding after framework
        invented = composer.StepPlan("invented-content-owner", "sha256:" + "3" * 64, ())
        self.refused(issued, framework, invented)

    def test_mutated_closure_after_issue_is_refused(self):
        issued, framework, binding = self.issued()
        row = next(
            effect["row"]
            for effect in framework.effects
            if type(effect.get("row")) is dict
            and effect["row"].get("owner") == "local-edit-framework-file"
        )
        row["projection"] = "invented"
        self.refused(issued, framework, binding)

    def test_binding_step_that_no_longer_binds_is_refused(self):
        binder = DispositionStep()
        issued, framework, binding = self.issued(binder)
        binder.bound = frozenset()
        self.refused(issued, framework, binding)

    def test_issued_custody_yields_the_accepted_token(self):
        from literate_ai.adapters import project_layout_local_edit as local

        issued, framework, binding = self.issued()
        token = local.issue_local_edit_authorization(issued, framework, binding)
        self.assertEqual(
            {path: dict(row) for path, row in token.dispositions.items()},
            {
                _EDITED: {
                    "disposition": "local-only",
                    "owner": binding.owner,
                    "plan_identity": binding.plan_identity,
                }
            },
        )
        self.assertIs(
            local.require_local_edit_authorization(
                token,
                framework_plan_identity=framework.plan_identity,
                paths={_EDITED},
            ),
            token,
        )

    def test_registries_have_a_finite_lifetime(self):
        import gc

        from literate_ai.adapters import project_layout_local_edit as local

        issued, framework, binding = self.issued()
        token = local.issue_local_edit_authorization(issued, framework, binding)
        plan_key, token_key = id(issued), id(token)
        self.assertIn(plan_key, composer._ISSUED_UPDATE_PLANS)
        self.assertIn(token_key, local._ISSUED)
        del issued, framework, binding, token
        gc.collect()
        self.assertNotIn(plan_key, composer._ISSUED_UPDATE_PLANS)
        self.assertNotIn(token_key, local._ISSUED)


if __name__ == "__main__":
    unittest.main()

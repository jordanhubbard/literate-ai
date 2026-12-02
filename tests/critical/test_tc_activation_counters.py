"""TEST-CACHE-001 R1/R3 activation preparation (TC-ACTIVATION-REVIEW-BUNDLE.md).

Two groups:

* the OPTIONAL ``composition_profile`` configuration field and the route hint
  that reads it: absent or null is None (canonical), only a DEFINED profile
  name is accepted, anything else refuses; the hint maps a refusal to None;
* counter controls through the REAL composed route (real mediated roadmap
  unit, real documentation unit, real evidence owners) under LABELLED TEST
  TRUST patched inside each test, as in ``test_documentation_authority_run``:
  each listed closure input invalidates exactly its participants plus the
  composition, an input outside every closure reuses everything, and a
  conservative listing change re-executes ``P_D``. Nothing here is production
  evidence, and every source approval set stays EMPTY.
"""

from __future__ import annotations

import json
import tempfile
import unittest
from contextlib import ExitStack
from pathlib import Path
from unittest import mock

from literate_ai.adapters import development_evidence as owner
from literate_ai.adapters import development_evidence_configuration as configuration
from literate_ai.adapters import documentation_authority_run as run_module
from literate_ai.adapters import documentation_composition as composition
from literate_ai.contracts import documentation_composition as contract
from literate_ai.contracts import documentation_composition_approval as approval
from tests.critical.test_documentation_authority_run import ComposedTestCase
from tests.support.development_evidence_fixtures import (
    bound_project_files,
    bound_project_id,
)
from tests.support.documentation_authority_fixtures import TestTrust

COMPOSITION = "documentation-authority"
R, D = contract.ROADMAP_COORDINATE, contract.DOCUMENTATION_COORDINATE


class CompositionProfileFieldTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        base = Path(temporary.name).resolve()
        self.project_root = bound_project_files(base / "project")
        self.trust = TestTrust(base / "trust", project_id=bound_project_id())
        self.workflow = run_module.composition_consumer_identity()
        self.target = run_module.composition_target_identity()
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        self.paths_installed = False

    def configured(self, **changes):
        inputs = self.trust.register(
            workflow=self.workflow, target=self.target, **changes
        )
        if not self.paths_installed:
            # The loader's user paths are the loading configuration's own.
            self.trust.install_paths(self.stack, inputs)
            self.paths_installed = True
        return inputs

    def load(self):
        return self.trust(
            role="consumer",
            project_id=bound_project_id(),
            project_root=self.project_root,
            workflow=self.workflow,
            target=self.target,
        )

    def test_defined_names_and_source_sets(self) -> None:
        self.assertEqual(
            contract.DEFINED_COMPOSITION_PROFILES,
            frozenset({contract.COMPOSITION_PROFILE}),
        )
        self.assertEqual(composition.REVIEWED_COMPOSITION_PROFILES, frozenset())
        self.assertEqual(approval.REVIEWED_TCB_APPROVALS, ())
        self.assertEqual(owner.REGISTERED_PIN_SHAPES, (owner.ROADMAP_PIN_SHAPE,))

    def test_absent_and_null_are_canonical(self) -> None:
        for changes in ({}, {"composition_profile": None}):
            with self.subTest(changes=changes):
                self.trust.inputs.clear()
                inputs = self.configured(**changes)
                if not changes:
                    inputs.write()
                self.assertIsNone(
                    configuration.read_development_evidence_composition_profile(
                        path=inputs.path
                    )
                )
                self.assertIsNone(self.load().composition_profile)

    def test_a_defined_profile_is_held_and_grants_nothing(self) -> None:
        inputs = self.configured(composition_profile=contract.COMPOSITION_PROFILE)
        self.assertEqual(
            configuration.read_development_evidence_composition_profile(
                path=inputs.path
            ),
            contract.COMPOSITION_PROFILE,
        )
        held = self.load()
        self.assertEqual(held.composition_profile, contract.COMPOSITION_PROFILE)
        # Defined is not reviewed: the route stays canonical in source.
        from literate_ai.operation_purpose import DEVELOPMENT, resolve_operation_purpose

        with mock.patch.object(
            configuration,
            "development_evidence_configuration_path",
            lambda: inputs.path,
        ):
            self.assertEqual(
                run_module.configured_composition_profile(),
                contract.COMPOSITION_PROFILE,
            )
            decision = composition.documentation_review_route(
                resolve_operation_purpose(DEVELOPMENT, environ={}),
                profile_hint=run_module.configured_composition_profile,
            )
        self.assertFalse(decision.composed)
        self.assertEqual(decision.reason, "composition_profile_unreviewed")

    def test_unknown_values_refuse(self) -> None:
        for value in ("other@1", "", 1, ["documentation-authority@1"], True):
            with self.subTest(value=value):
                self.trust.inputs.clear()
                inputs = self.configured(composition_profile=value)
                with self.assertRaises(
                    configuration.DevelopmentEvidenceConfigurationError
                ) as refused:
                    configuration.read_development_evidence_composition_profile(
                        path=inputs.path
                    )
                self.assertEqual(
                    refused.exception.code,
                    "development_evidence.composition_profile_invalid",
                )
                with self.assertRaises(
                    configuration.DevelopmentEvidenceConfigurationError
                ) as loaded:
                    self.load()
                self.assertEqual(
                    loaded.exception.code,
                    "development_evidence.composition_profile_invalid",
                )
                # The route hint treats a refusal as canonical (unknown means
                # fresh execution), never as composed.
                with mock.patch.object(
                    configuration,
                    "development_evidence_configuration_path",
                    lambda inputs=inputs: inputs.path,
                ):
                    self.assertIsNone(run_module.configured_composition_profile())

    def test_disabled_or_missing_configuration_is_none(self) -> None:
        inputs = self.configured(composition_profile=contract.COMPOSITION_PROFILE)
        document = json.loads(inputs.path.read_text())
        document["enabled"] = False
        inputs.path.write_text(json.dumps(document))
        self.assertIsNone(
            configuration.read_development_evidence_composition_profile(
                path=inputs.path
            )
        )
        self.assertIsNone(
            configuration.read_development_evidence_composition_profile(
                path=inputs.path.with_name("absent.json")
            )
        )


class CompositionInvalidationCounterTests(ComposedTestCase):
    """Each change, after a cold run and a warm all-reuse run."""

    def setUp(self) -> None:
        super().setUp()
        # A directory outside every closure, present BEFORE the cold run so
        # the project-root listing is the same in every run.
        (self.root / "other").mkdir()
        (self.root / "other" / "notes.txt").write_text("v1\n")
        self.labelled_test_trust()
        cold = self.run_once()
        self.assertTrue(cold.accepted, cold.reason)
        self.assertEqual(cold.verdict, "pass")
        warm = self.run_once()
        self.assertTrue(warm.accepted, warm.reason)
        self.assertEqual(set(warm.sources.values()), {"reuse"}, warm.sources)
        self.assertEqual(warm.published, ())

    def assert_sources(self, result, expected) -> None:
        self.assertTrue(result.accepted, result.reason)
        self.assertEqual(result.verdict, "pass")
        self.assertEqual(result.sources, expected)

    def test_agent_skill_change_reruns_only_documentation_and_composition(self):
        self.touch_later()
        skill = self.root / "SKILL.md"
        skill.write_text(skill.read_text() + "\nMore guidance.\n")
        self.assert_sources(self.run_once(), {R: "reuse", D: "run", COMPOSITION: "run"})

    def test_new_linked_document_reruns_documentation_and_composition(self):
        self.touch_later()
        (self.root / "docs" / "sub" / "extra.md").write_text(
            "# Extra\n\n[Back](page.md#page)\n"
        )
        page = self.root / "docs" / "sub" / "page.md"
        page.write_text(page.read_text() + "\n[Extra](extra.md#extra)\n")
        self.assert_sources(self.run_once(), {R: "reuse", D: "run", COMPOSITION: "run"})

    def test_change_outside_every_closure_reuses_everything(self):
        self.touch_later()
        (self.root / "other" / "notes.txt").write_text("v2, longer\n")
        result = self.run_once()
        self.assert_sources(result, {R: "reuse", D: "reuse", COMPOSITION: "reuse"})
        self.assertEqual(result.published, ())

    def test_project_root_entry_added_is_never_reused_by_documentation(self):
        # The agent skill's link is resolved through HELD listings of the
        # project root, so a new root entry is conservative: P_D executes.
        self.touch_later()
        (self.root / "unrelated-root-file.txt").write_text("x\n")
        result = self.run_once()
        self.assertTrue(result.accepted, result.reason)
        self.assertNotEqual(result.sources[D], "reuse")
        self.assertNotEqual(result.sources[COMPOSITION], "reuse")

    def test_unregistered_shapes_never_reuse_after_a_warm_run(self):
        # Back to the SOURCE registry and approval set inside labelled trust.
        with (
            mock.patch.object(
                owner, "REGISTERED_PIN_SHAPES", (owner.ROADMAP_PIN_SHAPE,)
            ),
            mock.patch.object(approval, "REVIEWED_TCB_APPROVALS", ()),
        ):
            result = self.run_once()
        self.assertFalse(result.accepted)
        self.assertNotEqual(result.sources.get(D), "reuse")
        self.assertNotEqual(result.sources.get(COMPOSITION), "reuse")
        self.assertNotIn(D, result.published)
        self.assertNotIn(COMPOSITION, result.published)


if __name__ == "__main__":
    unittest.main()

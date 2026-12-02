"""TEST-CACHE-001 R1/R3 activation preparation (TC-ACTIVATION-REVIEW-BUNDLE.md).

Two groups:

* the OPTIONAL ``composition_profile`` configuration field and the route hint
  that reads it: absent or null is None (canonical), only a DEFINED profile
  name is accepted, anything else refuses; the hint maps a refusal to None;
* counter controls through the REAL composed route (real mediated roadmap
  unit, real documentation unit, real evidence owners) under LABELLED TEST
  TRUST patched inside each test (``enter_test_trust(real_participant_gates=
  True)``). Exactly these TEST overrides are in force, and nothing else:
  - the pin-shape registry (``C_D`` and ``C_C`` registered), the reviewed
    profile set and the external ``C_C`` TCB approval of the current bytes;
  - ``production_residual_gate``: the REAL gate for ``P_R`` and ``P_D``
    documents; a TEST gate (empty) for ``C_C`` documents only, because source
    keeps ``composition-participant-residual`` open;
  - ``production_key_purpose_gate``: a TEST gate (empty) for every
    participant (the source gate stays closed until review);
  - the stamp wall clock shifted by ``later_ns`` (+10 s), because fixtures
    are younger than the racy margin;
  - signing keys are the FIXED PUBLIC TEST SEED fixture files in a temporary
    directory: fixture credentials only, never operator, development-key or
    K0 provisioning.
  Each listed closure input invalidates exactly its participants plus the
  composition; the toolchain/policy flips (served stdlib, runtime target,
  ``C_D`` and ``C_C`` contract bytes) force execution or no reuse; an input
  outside every closure reuses everything. Nothing here is production
  evidence, and every source approval set stays EMPTY.
"""

from __future__ import annotations

import json
import os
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


def canonical_documentation_identity(document):
    from literate_ai.contracts.identity import canonical_identity

    return canonical_identity(document())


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
        self.labelled_test_trust(real_participant_gates=True)
        cold = self.run_once()
        self.assertTrue(cold.accepted, cold.reason)
        self.assertEqual(cold.verdict, "pass")
        warm, self.warm_pins = self.run_recording_pins()
        self.assertTrue(warm.accepted, warm.reason)
        self.assertEqual(set(warm.sources.values()), {"reuse"}, warm.sources)
        self.assertEqual(warm.published, ())
        self.assertIn(D, self.warm_pins)

    def run_recording_pins(self):
        """One run, recording each participant's issued pin (observation only:
        the owner's ``issue`` runs unchanged)."""
        pins: dict[str, str] = {}
        original = composition.OperationResourceScope.issue

        def issue(scope, **kwargs):
            pins[kwargs["participant"]] = kwargs["pin"]
            return original(scope, **kwargs)

        with mock.patch.object(composition.OperationResourceScope, "issue", issue):
            result = self.run_once()
        return result, pins

    def stdlib_module(self, name: str) -> tuple[Path, str]:
        """(stdlib_dir, relative path) of one served stdlib module."""
        from literate_ai.contracts.roadmap_unit import SUPPORTED_RUNTIMES

        stdlib_dir = Path(SUPPORTED_RUNTIMES[0].stdlib_dir)
        base = "/".join(name.split("."))
        for relative in (f"{base}/__init__.py", f"{base}.py"):
            if (stdlib_dir / relative).is_file():
                return stdlib_dir, relative
        self.fail(f"stdlib module {name} not found")

    def stamp_flip(self, coordinate: str | None):
        """Bump the observed mtime of runtime-anchored ``.py`` stamps (one
        coordinate, or every one when None); the host is never written."""
        from literate_ai.adapters import documentation_stamps as stamps

        original = stamps._observe
        flipped: list[str] = []

        def observe(anchor, relative):
            value = original(anchor, relative)
            if (
                os.fspath(anchor) == "/"
                and relative.endswith(".py")
                and (coordinate is None or relative == coordinate)
            ):
                flipped.append(relative)
                return (*value[:5], value[5] + 1, value[6])
            return value

        return mock.patch.object(stamps, "_observe", observe), flipped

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

    def test_served_stdlib_metadata_touch_reruns_documentation_with_the_same_pin(
        self,
    ):
        """METADATA-ONLY touch of the served stdlib stamps (injected at the
        ``lstat`` observation boundary; the host runtime is never written).
        ``P_D`` must re-execute; the fresh unit reads UNCHANGED bytes, so its
        pin is unchanged, and ``C_C`` (whose inputs are participant pins and
        shared digests, not whether a participant executed) may reuse."""
        patch, flipped = self.stamp_flip(None)
        with patch:
            result, pins = self.run_recording_pins()
        self.assertTrue(flipped, "no served stdlib coordinate was stamped")
        self.assertTrue(result.accepted, result.reason)
        self.assertEqual(result.verdict, "pass")
        self.assertEqual(result.sources[D], "run", result.sources)
        self.assertEqual(pins[D], self.warm_pins[D])
        self.assertEqual(result.sources[COMPOSITION], "reuse", result.sources)

    def test_served_stdlib_byte_change_changes_the_pin_and_reruns_composition(
        self,
    ):
        """A served stdlib module's BYTES change. The change is made in a
        PRIVATE OWNED copy of that one module, read by the ORIGINAL read owner
        (``_serve_stdlib`` -> ``PinnedInputClosure.pin``) with the copy's
        directory as its boundary; a real write would also change the module's
        stamp, so that coordinate's stamp is flipped too. ``P_D`` must
        execute, bind a DIFFERENT pin, and ``C_C`` must not reuse."""
        from literate_ai.adapters import documentation_mediated_unit as unit

        name = "html"
        stdlib_dir, relative = self.stdlib_module(name)
        private = self.tmp / "private-stdlib"
        target = private / relative
        target.parent.mkdir(mode=0o700, parents=True)
        target.write_bytes(
            (stdlib_dir / relative).read_bytes() + b"\n# fixture byte change\n"
        )
        original = unit._serve_stdlib
        served: list[str] = []

        def serve(state, directory, module):
            if module == name:
                served.append(module)
                return original(state, private, module)
            return original(state, directory, module)

        coordinate = (stdlib_dir / relative).as_posix().lstrip("/")
        patch, flipped = self.stamp_flip(coordinate)
        with patch, mock.patch.object(unit, "_serve_stdlib", serve):
            result, pins = self.run_recording_pins()
        self.assertTrue(flipped, f"{coordinate} was not a catalogued stamp")
        self.assertTrue(served, f"{name} was never served")
        self.assertTrue(result.accepted, result.reason)
        self.assertEqual(result.verdict, "pass")
        self.assertEqual(result.sources[D], "run", result.sources)
        self.assertNotEqual(pins[D], self.warm_pins[D])
        self.assertEqual(result.sources[COMPOSITION], "run", result.sources)
        self.assertIn(COMPOSITION, result.published)

    def test_runtime_target_flip_never_reuses(self):
        from literate_ai.contracts.identity import canonical_identity

        original = run_module.documentation_target_identity

        def other_runtime(executable):
            return canonical_identity({"flipped-runtime": original(executable).uri})

        with mock.patch.object(
            run_module, "documentation_target_identity", other_runtime
        ):
            result = self.run_once()
        self.assertNotEqual(result.sources.get(D), "reuse", result.sources)
        self.assertNotEqual(result.sources.get(COMPOSITION), "reuse")

    def test_documentation_contract_byte_change_never_reuses(self):
        original = run_module.documentation_consumer_contract_document

        def changed():
            return {**original(), "review-bundle-counter": "C_D byte change"}

        with mock.patch.object(
            run_module, "documentation_consumer_contract_document", changed
        ):
            self.assertNotEqual(
                run_module.documentation_consumer_identity(),
                canonical_documentation_identity(original),
            )
            result = self.run_once()
        self.assertNotEqual(result.sources.get(D), "reuse", result.sources)
        self.assertNotEqual(result.sources.get(COMPOSITION), "reuse")

    def test_composition_contract_byte_change_never_reuses(self):
        original = run_module.composition_contract_document

        def changed():
            return {**original(), "review-bundle-counter": "C_C byte change"}

        with mock.patch.object(run_module, "composition_contract_document", changed):
            result = self.run_once()
        self.assertNotEqual(result.sources.get(COMPOSITION), "reuse", result.sources)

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

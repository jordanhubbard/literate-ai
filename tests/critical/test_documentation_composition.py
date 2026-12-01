"""ADR 0081 pieces 3-5 (INACTIVE): purpose guard, composition core, P_D stamps.

Every class here proves behaviour only. Nothing configures, signs, trusts or
activates reuse: the reviewed composition profile, participant contracts and
composition TCB sets stay EMPTY, and the tests that patch them say so.
"""

from __future__ import annotations

import builtins
import importlib.util
import io
import os
import re
import shutil
import subprocess
import tempfile
import time
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from literate_ai import operation_purpose as purpose_module
from literate_ai.adapters import documentation_composition as composition
from literate_ai.adapters import documentation_stamps as stamps
from literate_ai.contracts import documentation_composition as contract
from literate_ai.operation_purpose import (
    DEVELOPMENT,
    ENVIRONMENT_VARIABLE,
    RELEASE_FRESH,
    OperationPurpose,
    OperationPurposeError,
    propagate_operation_purpose,
    resolve_operation_purpose,
    reuse_route_permitted,
)
from tests.critical.test_documentation_unit import _fixture, _project
from tests.support.development_evidence_fixtures import bound_project_files

REPOSITORY = Path(__file__).resolve().parents[2]
SCRIPT = REPOSITORY / "scripts" / "check_roadmap_dependencies.py"
SHARED = {
    name: "sha256:" + "0" * 64 for name in contract.COMPOSITION_SHARED_COORDINATES
}
TEN_SECONDS = 10_000_000_000


class OperationPurposeTests(unittest.TestCase):
    def test_values_and_canonical_default(self):
        self.assertEqual(resolve_operation_purpose(environ={}).value, None)
        self.assertEqual(
            resolve_operation_purpose(environ={ENVIRONMENT_VARIABLE: ""}).value, None
        )
        for value in (RELEASE_FRESH, DEVELOPMENT):
            with self.subTest(value=value):
                self.assertEqual(
                    resolve_operation_purpose(
                        environ={ENVIRONMENT_VARIABLE: value}
                    ).value,
                    value,
                )
                self.assertEqual(
                    resolve_operation_purpose(value, environ={}).value, value
                )

    def test_invalid_values_refuse_even_beside_release_fresh(self):
        for environ, argument in (
            ({ENVIRONMENT_VARIABLE: "dev"}, None),
            ({ENVIRONMENT_VARIABLE: "Release-Fresh"}, None),
            ({}, "fresh"),
            ({ENVIRONMENT_VARIABLE: RELEASE_FRESH}, "bogus"),
            ({ENVIRONMENT_VARIABLE: "bogus"}, RELEASE_FRESH),
        ):
            with self.subTest(environ=environ, argument=argument):
                with self.assertRaises(OperationPurposeError) as caught:
                    resolve_operation_purpose(argument, environ=environ)
                self.assertEqual(caught.exception.code, "operation_purpose.invalid")

    def test_release_fresh_dominates_in_both_directions(self):
        cases = (
            # (environment, argument): the converse conflicts included.
            ({ENVIRONMENT_VARIABLE: RELEASE_FRESH}, DEVELOPMENT),
            ({ENVIRONMENT_VARIABLE: DEVELOPMENT}, RELEASE_FRESH),
            ({ENVIRONMENT_VARIABLE: RELEASE_FRESH}, None),
            ({}, RELEASE_FRESH),
            ({ENVIRONMENT_VARIABLE: DEVELOPMENT, "CI": "true"}, None),
            ({"GITHUB_ACTIONS": "true"}, DEVELOPMENT),
            ({"GITLAB_CI": "1"}, DEVELOPMENT),
        )
        for environ, argument in cases:
            with self.subTest(environ=environ, argument=argument):
                resolved = resolve_operation_purpose(argument, environ=environ)
                self.assertEqual(resolved.value, RELEASE_FRESH)
                self.assertFalse(reuse_route_permitted(resolved))

    def test_development_only_without_any_fresh_source(self):
        for environ, argument in (
            ({ENVIRONMENT_VARIABLE: DEVELOPMENT}, None),
            ({}, DEVELOPMENT),
            ({ENVIRONMENT_VARIABLE: DEVELOPMENT}, DEVELOPMENT),
            ({"CI": "false", ENVIRONMENT_VARIABLE: DEVELOPMENT}, None),
            ({"CI": "", "GITHUB_ACTIONS": "0"}, DEVELOPMENT),
        ):
            with self.subTest(environ=environ, argument=argument):
                resolved = resolve_operation_purpose(argument, environ=environ)
                self.assertEqual(resolved.value, DEVELOPMENT)
                self.assertTrue(reuse_route_permitted(resolved))
        self.assertFalse(reuse_route_permitted(OperationPurpose(None, "x")))
        self.assertFalse(
            reuse_route_permitted(SimpleNamespace(value=DEVELOPMENT))  # forged
        )

    def test_codex_counter_cached_development_never_downgrades_destination(self):
        """The exact counter: development resolved against an empty environment,
        then propagated into a destination that says release-fresh."""
        cached = resolve_operation_purpose(DEVELOPMENT, environ={})
        self.assertEqual(cached.value, DEVELOPMENT)
        destination = {ENVIRONMENT_VARIABLE: RELEASE_FRESH}
        reconciled = propagate_operation_purpose(cached, environ=destination)
        self.assertEqual(destination, {ENVIRONMENT_VARIABLE: RELEASE_FRESH})
        self.assertEqual(reconciled.value, RELEASE_FRESH)
        self.assertFalse(reuse_route_permitted(reconciled))

    def test_propagation_reconciles_with_the_current_destination(self):
        development = resolve_operation_purpose(DEVELOPMENT, environ={})
        fresh = resolve_operation_purpose(RELEASE_FRESH, environ={})
        canonical = resolve_operation_purpose(environ={})
        with self.subTest("CI destination forces release-fresh"):
            destination = {"CI": "true"}
            self.assertEqual(
                propagate_operation_purpose(development, environ=destination).value,
                RELEASE_FRESH,
            )
            self.assertEqual(destination[ENVIRONMENT_VARIABLE], RELEASE_FRESH)
        with self.subTest("invalid destination refuses without mutation"):
            destination = {ENVIRONMENT_VARIABLE: "bogus"}
            with self.assertRaises(OperationPurposeError):
                propagate_operation_purpose(fresh, environ=destination)
            self.assertEqual(destination, {ENVIRONMENT_VARIABLE: "bogus"})
        with self.subTest("release-fresh overwrites a development destination"):
            destination = {ENVIRONMENT_VARIABLE: DEVELOPMENT}
            propagate_operation_purpose(fresh, environ=destination)
            self.assertEqual(destination, {ENVIRONMENT_VARIABLE: RELEASE_FRESH})
        with self.subTest("development is written into an empty destination"):
            destination = {}
            propagate_operation_purpose(development, environ=destination)
            self.assertEqual(destination, {ENVIRONMENT_VARIABLE: DEVELOPMENT})
        with self.subTest("canonical leaves absent absent"):
            destination = {}
            self.assertIsNone(
                propagate_operation_purpose(canonical, environ=destination).value
            )
            self.assertEqual(destination, {})
        with self.assertRaises(TypeError):
            propagate_operation_purpose(SimpleNamespace(value=DEVELOPMENT), environ={})


def _script_main(root: Path) -> tuple[int, str, str, dict]:
    # A real module object, so the stub replaces the global ``main`` calls
    # (``runpy.run_path`` returns a copy of the globals).
    spec = importlib.util.spec_from_file_location("_roadmap_gate_under_test", SCRIPT)
    script = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(script)
    namespace = script.__dict__
    calls = {"qualified": 0, "hint": 0}

    def qualified(_root):
        calls["qualified"] += 1
        return 0

    def hint(*_args, **_kwargs):
        calls["hint"] += 1
        return SimpleNamespace(engaged=True)

    namespace["_qualified"] = qualified
    out, err = io.StringIO(), io.StringIO()
    with (
        mock.patch("literate_ai.row9_roadmap_subgate.routing_hint", hint),
        redirect_stdout(out),
        redirect_stderr(err),
    ):
        status = namespace["main"](["check_roadmap_dependencies.py", str(root)])
    return status, out.getvalue(), err.getvalue(), calls


class RoadmapRouteGuardTests(unittest.TestCase):
    """The existing row-9 route now requires the reconciled ``development``.

    The routing hint is patched ENGAGED in every case (a TEST stand-in for a
    reviewed profile); ``_qualified`` is a counting stub, so nothing runs the
    owner, reads configuration or publishes.
    """

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = bound_project_files(Path(temporary.name).resolve() / "p", None)
        patcher = mock.patch.dict(os.environ)
        patcher.start()
        self.addCleanup(patcher.stop)
        for name in (ENVIRONMENT_VARIABLE, *purpose_module.FRESH_FORCING_ENVIRONMENT):
            os.environ.pop(name, None)

    def test_development_with_engaged_hint_takes_the_route(self):
        os.environ[ENVIRONMENT_VARIABLE] = DEVELOPMENT
        status, _out, _err, calls = _script_main(self.root)
        self.assertEqual((status, calls), (0, {"qualified": 1, "hint": 1}))

    def test_absent_or_release_fresh_or_ci_is_canonical_without_reading_hint(self):
        for environ in (
            {},
            {ENVIRONMENT_VARIABLE: RELEASE_FRESH},
            {ENVIRONMENT_VARIABLE: DEVELOPMENT, "CI": "true"},
        ):
            with self.subTest(environ=environ):
                for name in (ENVIRONMENT_VARIABLE, "CI"):
                    os.environ.pop(name, None)
                os.environ.update(environ)
                status, out, _err, calls = _script_main(self.root)
                self.assertEqual(calls, {"qualified": 0, "hint": 0})
                self.assertEqual(status, 0)
                self.assertEqual(out, "Roadmap completion dependencies: acyclic\n")

    def test_cached_development_with_release_fresh_destination_denies_route(self):
        """Codex caller counter: the script must act on the RECONCILED value.

        The first resolution returns a cached ``development``; every later
        resolution (the reconciliation inside the real propagator) is the real
        resolver against the real, release-fresh destination.
        """
        os.environ[ENVIRONMENT_VARIABLE] = RELEASE_FRESH
        cached = OperationPurpose(DEVELOPMENT, "argument")
        calls = []

        def resolver(argument=None, *, environ=None):
            calls.append(argument)
            if len(calls) == 1:
                return cached
            return _UNPATCHED_RESOLVE(argument, environ=environ)

        with mock.patch.object(purpose_module, "resolve_operation_purpose", resolver):
            status, _out, _err, route = _script_main(self.root)
        self.assertEqual(calls, [None, DEVELOPMENT])
        self.assertEqual(route, {"qualified": 0, "hint": 0})
        self.assertEqual(status, 0)
        self.assertEqual(os.environ[ENVIRONMENT_VARIABLE], RELEASE_FRESH)

    def test_invalid_purpose_is_unknown_before_any_check(self):
        os.environ[ENVIRONMENT_VARIABLE] = "bogus"
        status, out, err, calls = _script_main(self.root)
        self.assertEqual((status, out), (2, ""))
        self.assertIn("operation_purpose.invalid", err)
        self.assertEqual(calls, {"qualified": 0, "hint": 0})


_UNPATCHED_RESOLVE = resolve_operation_purpose


class MakePurposeTests(unittest.TestCase):
    """The REAL Makefile purpose lines, evaluated by GNU Make with stub targets."""

    @classmethod
    def setUpClass(cls):
        if shutil.which("make") is None:
            raise unittest.SkipTest("Unsupported: GNU Make is not available")
        text = (REPOSITORY / "Makefile").read_text(encoding="utf-8")
        start = text.index("ifeq ($(origin LITAI_OPERATION_PURPOSE),command line)")
        end = text.index("endif\n", text.index("ifneq ($(filter release-check")) + 6
        cls.global_block = text[start:end]
        (cls.target_line,) = re.findall(
            r"^release-check: override export LITAI_OPERATION_PURPOSE := "
            r"release-fresh$",
            text,
            flags=re.MULTILINE,
        )
        (prerequisites,) = re.findall(
            r"^release-check: python-version(.*)##", text, re.M
        )
        cls.real_prerequisites = prerequisites.split()

    def make(self, *arguments, environ=None):
        directory = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, directory, True)
        (directory / "Makefile").write_text(
            self.global_block
            + "\n"
            + self.target_line
            + "\n"
            + "documentation-review:\n\t@echo pre=$$LITAI_OPERATION_PURPOSE\n"
            + "release-check: documentation-review\n"
            + "\t@echo recipe=$$LITAI_OPERATION_PURPOSE\n"
            + "\t@$(MAKE) -s --no-print-directory nested\n"
            + "nested:\n\t@echo nested=$$LITAI_OPERATION_PURPOSE\n"
            + "documentation-check:\n\t@echo check=$$LITAI_OPERATION_PURPOSE\n"
        )
        env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), **(environ or {})}
        return subprocess.run(
            ["make", "-s", "--no-print-directory", "-C", str(directory), *arguments],
            env=env,
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )

    def test_the_real_prerequisite_runs_before_the_recipe(self):
        self.assertIn("documentation-review", self.real_prerequisites)

    def test_release_check_tree_is_release_fresh_over_development(self):
        for goals in (("release-check",), ("documentation-review", "release-check")):
            for environ in ({ENVIRONMENT_VARIABLE: DEVELOPMENT}, {}):
                with self.subTest(goals=goals, environ=environ):
                    done = self.make(*goals, environ=environ)
                    self.assertEqual(done.returncode, 0, done.stderr)
                    lines = done.stdout.split()
                    self.assertEqual(
                        sorted(set(lines)),
                        [
                            "nested=release-fresh",
                            "pre=release-fresh",
                            "recipe=release-fresh",
                        ],
                    )

    def test_command_line_purpose_is_refused(self):
        for value in (DEVELOPMENT, RELEASE_FRESH):
            with self.subTest(value=value):
                done = self.make("release-check", f"{ENVIRONMENT_VARIABLE}={value}")
                self.assertNotEqual(done.returncode, 0)
                self.assertIn("set only by the environment", done.stderr)

    def test_other_targets_keep_the_environment_value(self):
        done = self.make(
            "documentation-check", environ={ENVIRONMENT_VARIABLE: DEVELOPMENT}
        )
        self.assertEqual(done.stdout.strip(), "check=development")
        done = self.make("documentation-check")
        self.assertEqual(done.stdout.strip(), "check=")


class DocumentationReviewRouteTests(unittest.TestCase):
    def setUp(self):
        patcher = mock.patch.dict(os.environ)
        patcher.start()
        self.addCleanup(patcher.stop)
        for name in (ENVIRONMENT_VARIABLE, *purpose_module.FRESH_FORCING_ENVIRONMENT):
            os.environ.pop(name, None)

    def test_every_route_is_canonical_while_no_profile_is_reviewed(self):
        self.assertEqual(contract.REVIEWED_COMPOSITION_PROFILES, frozenset())
        hint = mock.Mock(return_value=contract.COMPOSITION_PROFILE)
        for value in (None, DEVELOPMENT, RELEASE_FRESH):
            with self.subTest(value=value):
                decision = composition.documentation_review_route(
                    resolve_operation_purpose(value, environ={}), profile_hint=hint
                )
                self.assertFalse(decision.composed)
        hint.assert_not_called()

    def test_release_fresh_dominates_a_reviewed_profile_hint(self):
        """TEST-only patch: a reviewed profile set, to show dominance."""
        hint = mock.Mock(return_value=contract.COMPOSITION_PROFILE)
        reviewed = frozenset({contract.COMPOSITION_PROFILE})
        with mock.patch.object(composition, "REVIEWED_COMPOSITION_PROFILES", reviewed):
            development = resolve_operation_purpose(DEVELOPMENT, environ={})
            self.assertTrue(
                composition.documentation_review_route(
                    development, profile_hint=hint
                ).composed
            )
            self.assertEqual(hint.call_count, 1)
            for environ, argument in (
                ({ENVIRONMENT_VARIABLE: RELEASE_FRESH}, DEVELOPMENT),
                ({ENVIRONMENT_VARIABLE: DEVELOPMENT}, RELEASE_FRESH),
                ({"CI": "true"}, DEVELOPMENT),
            ):
                with self.subTest(environ=environ, argument=argument):
                    decision = composition.documentation_review_route(
                        resolve_operation_purpose(argument, environ=environ),
                        profile_hint=hint,
                    )
                    self.assertFalse(decision.composed)
                    self.assertEqual(decision.reason, "purpose:release-fresh")
            # Nested: a cached development resolution, reconciled into a
            # release-fresh destination, is denied too.
            destination = {ENVIRONMENT_VARIABLE: RELEASE_FRESH}
            nested = propagate_operation_purpose(development, environ=destination)
            self.assertFalse(
                composition.documentation_review_route(
                    nested, profile_hint=hint
                ).composed
            )
            self.assertEqual(hint.call_count, 1)

    def test_cli_reconciles_and_propagates_before_validation(self):
        from literate_ai.cli.errors import CliFailure
        from literate_ai.cli.project import documentation_review_from_args

        args = SimpleNamespace(
            path="/nonexistent-literate-ai-root", purpose=DEVELOPMENT
        )
        os.environ[ENVIRONMENT_VARIABLE] = RELEASE_FRESH
        seen = []

        def adapter():
            seen.append(os.environ.get(ENVIRONMENT_VARIABLE))
            raise RuntimeError("stop before validation")

        with mock.patch(
            "literate_ai.cli.project.FilesystemProjectValidationAdapter", adapter
        ):
            with self.assertRaises(RuntimeError):
                documentation_review_from_args(args)
        self.assertEqual(seen, [RELEASE_FRESH])
        os.environ[ENVIRONMENT_VARIABLE] = "bogus"
        with self.assertRaises(CliFailure) as caught:
            documentation_review_from_args(args)
        self.assertEqual(caught.exception.code, "project.operation_purpose_invalid")
        self.assertEqual(os.environ[ENVIRONMENT_VARIABLE], "bogus")


class ContractTests(unittest.TestCase):
    def test_identities_are_distinct_and_inactive(self):
        identities = {
            contract.documentation_consumer_contract_identity(),
            contract.composition_contract_identity(),
        }
        self.assertEqual(len(identities), 2)
        self.assertEqual(contract.REVIEWED_PARTICIPANT_CONTRACTS, frozenset())
        self.assertEqual(contract.APPROVED_COMPOSITION_TCB, ())
        document = contract.composition_contract_document()
        self.assertEqual(
            [item["coordinate"] for item in document["participants"]],
            [contract.ROADMAP_COORDINATE, contract.DOCUMENTATION_COORDINATE],
        )
        self.assertIn("a caller-supplied PASS or status", document["never_inputs"])

    def test_signer_scope_is_one_instance_per_contract_identity(self):
        scopes = [
            contract.participant_signer_scope_document(
                identity, repository="repo", target="t", store_id="s"
            )
            for identity in (
                contract.documentation_consumer_contract_identity(),
                contract.composition_contract_identity(),
            )
        ]
        self.assertNotEqual(scopes[0]["workflow"], scopes[1]["workflow"])
        self.assertTrue(all(scope["reviewed"] is False for scope in scopes))
        self.assertEqual(
            scopes[0]["refused_subjects"], ["PlatformRun", "EvidenceMatrix", "release"]
        )
        with self.assertRaises(ValueError):
            contract.participant_signer_scope_document(
                "", repository="repo", target="t", store_id="s"
            )

    def test_owner_refuses_unregistered_shapes_and_keeps_roadmap_shape(self):
        from literate_ai.adapters import development_evidence as owner

        self.assertEqual(owner.REGISTERED_PIN_SHAPES, (owner.ROADMAP_PIN_SHAPE,))
        self.assertEqual(
            (owner.ROADMAP_PIN_SHAPE.coordinate, owner.ROADMAP_PIN_SHAPE.pipeline),
            (owner.UNIT_COORDINATE, owner.UNIT_PIPELINE),
        )
        for shape in (owner.DOCUMENTATION_PIN_SHAPE, owner.COMPOSITION_PIN_SHAPE):
            with self.subTest(shape=shape.coordinate):
                with self.assertRaises(owner.DevelopmentEvidenceUnknown) as caught:
                    owner._require_documents(None, shape)
                self.assertIn("consumer_shape_unregistered", str(caught.exception))
        with self.assertRaises(owner.DevelopmentEvidenceUnknown) as caught:
            owner._require_documents(None)
        self.assertIn("unit_not_passed", str(caught.exception))


class _Capability:
    def __init__(self):
        self.changed = False
        self.released = 0
        self.rechecks = 0

    def require_unchanged(self):
        self.rechecks += 1
        if self.changed:
            raise RuntimeError("changed")

    def release(self):
        self.released += 1


def _issued(scope, participant, *, status="pass", shared=SHARED, pin=None):
    pin = pin or f"sha256:{participant}"
    scope.derive(participant, pin)
    contracts = _contracts()
    return scope.issue(
        participant=participant,
        consumer_contract=contracts[participant],
        pin=pin,
        status=status,
        shared=shared,
        source="run",
    )


def _contracts():
    return {
        contract.ROADMAP_COORDINATE: "C_R",
        contract.DOCUMENTATION_COORDINATE: "C_D",
    }


class ResourceScopeTests(unittest.TestCase):
    def held_scope(self):
        previous = getattr(self, "_scope", None)
        if previous is not None:
            previous.release()  # one operation at a time (non-reentrant)
        scope = self._scope = composition.OperationResourceScope()
        scope.__enter__()
        self.addCleanup(scope.release)
        roadmap, documentation, shared = _Capability(), _Capability(), _Capability()
        scope.adopt(contract.ROADMAP_COORDINATE, roadmap)
        scope.adopt(contract.DOCUMENTATION_COORDINATE, documentation)
        scope.adopt("shared", shared)
        return scope, roadmap, documentation, shared

    def compose(self, scope, **values):
        outcomes = {
            name: _issued(scope, name, **values.get(name, {}))
            for name in composition.PARTICIPANTS
        }
        return composition.compose_participant_outcomes(
            outcomes, consumer_contracts=_contracts()
        )

    def test_original_capabilities_are_held_and_released_once(self):
        with composition.OperationResourceScope() as scope:
            capability = _Capability()
            self.assertIs(
                scope.adopt(contract.ROADMAP_COORDINATE, capability), capability
            )
            scope.adopt(contract.ROADMAP_COORDINATE, capability)  # same object
            self.assertTrue(scope.holds(contract.ROADMAP_COORDINATE, capability))
            with self.assertRaises(composition.CompositionUnknown) as caught:
                scope.adopt(contract.ROADMAP_COORDINATE, _Capability())
            self.assertIn("capability_replacement_refused", caught.exception.code)
        self.assertEqual(capability.released, 1)
        with self.assertRaises(composition.CompositionUnknown):
            scope.recheck("final")

    def test_release_on_exception_and_no_reentry(self):
        capability = _Capability()
        with self.assertRaises(ValueError):
            with composition.OperationResourceScope() as scope:
                scope.adopt(contract.DOCUMENTATION_COORDINATE, capability)
                with self.assertRaises(composition.CompositionUnknown) as caught:
                    composition.OperationResourceScope().__enter__()
                self.assertIn("scope_reentered", caught.exception.code)
                raise ValueError("unwind")
        self.assertEqual(capability.released, 1)
        with composition.OperationResourceScope():
            pass  # the class guard was cleared on the unwind path

    def test_real_held_closure_is_rechecked_through_the_same_object(self):
        from literate_ai.projects import PinnedInputClosure, PinnedInputClosureError

        root = _fixture(self)
        closure = PinnedInputClosure()
        closure.pin(root / "SKILL.md", boundary=root, label="skill")
        closure.pin_listing(
            root / "docs", boundary=root, label="docs", maximum_entries=100
        )
        with composition.OperationResourceScope() as scope:
            scope.adopt(contract.DOCUMENTATION_COORDINATE, closure)
            scope.recheck("currentness")
            (root / "docs/added.md").write_text("# Added\n")
            with self.assertRaises(composition.CompositionUnknown) as caught:
                scope.recheck("final")
            self.assertIn("participant_not_current", caught.exception.code)
        with self.assertRaises(PinnedInputClosureError):
            closure.require_unchanged()  # released by the scope

    def test_outcomes_are_issued_only_by_the_scope_for_derived_pins(self):
        scope, *_ = self.held_scope()
        with self.assertRaises(TypeError):
            composition.ParticipantOutcome(
                object(),
                scope.operation,
                "roadmap-dependencies",
                "C_R",
                "p",
                "pass",
                (),
                "run",
            )
        with self.assertRaises(composition.CompositionUnknown) as caught:
            scope.issue(
                participant=contract.ROADMAP_COORDINATE,
                consumer_contract="C_R",
                pin="sha256:never-derived",
                status="pass",
                shared=SHARED,
                source="run",
            )
        self.assertIn("pin_not_derived", caught.exception.code)
        scope.derive(contract.ROADMAP_COORDINATE, "sha256:a")
        with self.assertRaises(composition.CompositionUnknown):
            scope.derive(contract.ROADMAP_COORDINATE, "sha256:b")
        with self.assertRaises(composition.CompositionUnknown):
            scope.issue(
                participant=contract.ROADMAP_COORDINATE,
                consumer_contract="C_R",
                pin="sha256:a",
                status="pass",
                shared={},
                source="run",
            )

    def test_composition_pass_fail_and_snapshot_mismatch(self):
        scope, *_ = self.held_scope()
        self.assertEqual(self.compose(scope).status, "pass")
        scope, *_ = self.held_scope()
        failed = self.compose(scope, **{"documentation-graph": {"status": "fail"}})
        self.assertEqual(
            (failed.status, failed.verdict_from), ("fail", "documentation-graph")
        )
        scope, *_ = self.held_scope()
        other = dict(SHARED, **{"goal-manifest": "sha256:" + "1" * 64})
        with self.assertRaises(composition.CompositionUnknown) as caught:
            self.compose(scope, **{"documentation-graph": {"shared": other}})
        self.assertIn("composition-snapshot-mismatch:shared", caught.exception.code)

    def test_outcome_from_another_operation_is_mixed(self):
        with composition.OperationResourceScope() as first:
            first.adopt(contract.ROADMAP_COORDINATE, _Capability())
            stale = _issued(first, contract.ROADMAP_COORDINATE)
        scope, *_ = self.held_scope()
        fresh = _issued(scope, contract.DOCUMENTATION_COORDINATE)
        with self.assertRaises(composition.CompositionUnknown) as caught:
            composition.compose_participant_outcomes(
                {"roadmap-dependencies": stale, "documentation-graph": fresh},
                consumer_contracts=_contracts(),
            )
        self.assertIn("composition-snapshot-mismatch:operation", caught.exception.code)

    def test_prepublication_refuses_mixed_or_changed_before_publication(self):
        scope, roadmap, *_ = self.held_scope()
        result = self.compose(scope)
        permit = composition.prepublication_boundary(scope, result)
        self.assertIs(permit.composition, result)
        forged = composition.CompositionOutcome(
            scope.operation,
            "pass",
            (
                ("roadmap-dependencies", "sha256:other"),
                ("documentation-graph", "sha256:documentation-graph"),
            ),
            result.shared,
        )
        with self.assertRaises(composition.CompositionUnknown) as caught:
            composition.prepublication_boundary(scope, forged)
        self.assertIn("composition-snapshot-mismatch:pins", caught.exception.code)
        roadmap.changed = True
        with self.assertRaises(composition.CompositionUnknown) as caught:
            composition.prepublication_boundary(scope, result)
        self.assertIn("participant_not_current", caught.exception.code)
        scope, *_ = self.held_scope()
        failed = self.compose(scope, **{"roadmap-dependencies": {"status": "fail"}})
        with self.assertRaises(composition.CompositionUnknown):
            composition.prepublication_boundary(scope, failed)

    def test_final_linearization_is_the_only_acceptance(self):
        scope, roadmap, documentation, shared = self.held_scope()
        result = self.compose(scope)
        with self.assertRaises(composition.CompositionUnknown) as caught:
            composition.final_linearization(scope, result, remaining=lambda: 10.0)
        self.assertIn("composition-contract-unreviewed", caught.exception.code)
        self.assertEqual(
            (roadmap.rechecks, documentation.rechecks, shared.rechecks), (1, 1, 1)
        )
        reviewed = (("TEST", "sha256:test"),)
        with mock.patch.object(composition, "APPROVED_COMPOSITION_TCB", reviewed):
            accepted = composition.final_linearization(
                scope, result, remaining=lambda: 10.0
            )
            self.assertIs(accepted.composition, result)
            with self.subTest("deadline is checked last"):
                order = []
                documentation.require_unchanged = lambda: order.append("recheck")
                with self.assertRaises(composition.CompositionUnknown) as caught:
                    composition.final_linearization(
                        scope, result, remaining=lambda: order.append("deadline") or 0
                    )
                self.assertIn("deadline_expired", caught.exception.code)
                self.assertEqual(order, ["recheck", "deadline"])
            with self.subTest("a change after publication, before reporting"):
                del documentation.require_unchanged
                permit = composition.prepublication_boundary(scope, result)
                self.assertIsNotNone(permit)
                shared.changed = True
                with self.assertRaises(composition.CompositionUnknown) as caught:
                    composition.final_linearization(
                        scope, result, remaining=lambda: 10.0
                    )
                self.assertIn("shared_not_current", caught.exception.code)

    def test_ledger_rejects_events_outside_its_contract(self):
        ledger = composition.IoLedger()
        for bad in (
            ("other", "selection", "stat", "x", 0),
            ("documentation-graph", "lunch", "stat", "x", 0),
            ("documentation-graph", "selection", "peek", "x", 0),
            ("documentation-graph", "selection", "read", "x", -1),
        ):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                ledger.record(*bad)


class _NoOpen:
    """Fail on ANY Python-level open, listing or directory scan."""

    def __enter__(self):
        def refuse(*_args, **_kwargs):
            raise AssertionError("an input was opened or listed")

        self._patches = [
            mock.patch.object(builtins, "open", refuse),
            mock.patch.object(io, "open", refuse),
            mock.patch.object(os, "open", refuse),
            mock.patch.object(os, "scandir", refuse),
            mock.patch.object(os, "listdir", refuse),
            mock.patch.object(os, "walk", refuse),
        ]
        for item in self._patches:
            item.start()
        return self

    def __exit__(self, *_exc):
        for item in reversed(self._patches):
            item.stop()


def _later():
    # TEST clock shift: the capture behaves as if the fixture were older than
    # the racy margin. The racy refusal itself is tested without it.
    return time.time_ns() + TEN_SECONDS


class StampCatalogTests(unittest.TestCase):
    def capture(self, root, clock=_later):
        builder = stamps.StampCatalogBuilder({"project": root}, clock_ns=clock)
        builder.add_all(
            "project", ("SKILL.md", "docs/README.md", "docs/sub/page.md"), "content"
        )
        builder.add_all("project", ("docs", "docs/sub"), "listing")
        builder.add("project", "docs/sub/pic.png", "target")
        builder.add("project", "docs/missing.md", "target")
        return builder.capture()

    def verify(self, catalog, root):
        with _NoOpen():
            return stamps.verify_stamp_catalog(catalog, {"project": root})

    def test_unchanged_is_current_with_stat_only(self):
        root = _fixture(self)
        catalog = self.capture(root)
        self.assertTrue(catalog.usable)
        verdict = self.verify(catalog, root)
        self.assertEqual((verdict.current, verdict.reason), (True, "stamps_equal"))
        self.assertEqual(verdict.observations, len(catalog.entries))
        missing = [e for e in catalog.entries if e.path == "docs/missing.md"]
        self.assertEqual(missing[0].kind, "absent")

    def test_fresh_fixture_is_racy_and_never_current(self):
        root = _fixture(self)
        catalog = self.capture(root, clock=time.time_ns)
        self.assertFalse(catalog.usable)
        self.assertEqual(self.verify(catalog, root).reason, "catalog_racy")

    def test_every_mutation_is_not_current(self):
        def rewrite(root):
            path = root / "docs/sub/page.md"
            path.write_bytes(path.read_bytes().replace(b"Page", b"Paje"))

        def link_component(root):
            (root / "docs/sub").rename(root / "docs/moved")
            (root / "docs/sub").symlink_to("moved")

        mutations = {
            "content rewritten in place, same size": rewrite,
            "file added to a held directory": lambda r: (
                r / "docs/sub/new.md"
            ).write_text("x"),
            "file removed": lambda r: (r / "docs/sub/page.md").unlink(),
            "absent target created": lambda r: (r / "docs/missing.md").write_text("x"),
            "target retyped": lambda r: (
                (r / "docs/sub/pic.png").unlink(),
                (r / "docs/sub/pic.png").mkdir(),
            ),
            "component replaced by a link": link_component,
            "chmod only": lambda r: os.chmod(r / "SKILL.md", 0o600),
        }
        for name, mutate in mutations.items():
            with self.subTest(mutation=name):
                root = _fixture(self)
                catalog = self.capture(root)
                time.sleep(0.05)  # past one coarse filesystem timestamp tick
                mutate(root)
                verdict = self.verify(catalog, root)
                self.assertFalse(verdict.current)
                self.assertEqual(verdict.reason, "stamp_changed")

    def test_anchor_and_coordinate_refusals(self):
        root = _fixture(self)
        catalog = self.capture(root)
        self.assertEqual(
            stamps.verify_stamp_catalog(catalog, {"unit": root}).reason,
            "anchors_mismatch",
        )
        self.assertEqual(
            stamps.verify_stamp_catalog(None, {}).reason, "catalog_invalid"
        )
        builder = stamps.StampCatalogBuilder({"project": root})
        for bad in ("../outside", "/abs", "docs/../../x", "docs/./a"):
            with self.subTest(bad=bad), self.assertRaises(stamps.StampUnavailable):
                builder.add("project", bad, "content")
        with self.assertRaises(stamps.StampUnavailable):
            stamps.StampCatalogBuilder({"elsewhere": root})


class DocumentationSelectionCounterTests(unittest.TestCase):
    """The REAL documentation observer captures the catalog; P_D selection then
    decides with stat only. Fresh-only observation; no evidence, key or trust."""

    def observe(self, root):
        from literate_ai.adapters.documentation_unit import (
            observe_project_documentation_unit,
        )

        with mock.patch.object(stamps, "_wall_clock_ns", _later):
            return observe_project_documentation_unit(
                _project(root), stamp_catalog=True
            )

    def anchors(self, root):
        from literate_ai.adapters.roadmap_unit import _package_root

        return {"project": root, "unit": _package_root(), "runtime": Path("/")}

    def candidate(self, observation):
        catalog = observation.stamp_catalog
        return composition.OwnedStampCandidate(
            "sha256:TEST-pin", catalog, catalog.identity
        )

    def test_unrelated_change_opens_no_documentation_input(self):
        root = _fixture(self)
        policy = root / "literate.release.json"
        policy.write_text('{"policy": 1}\n')
        observation = self.observe(root)
        self.assertFalse(observation.unknown, observation.reason)
        self.assertEqual(observation.outcome.status, "pass")
        catalog = observation.stamp_catalog
        self.assertTrue(catalog.usable)
        coordinates = set(catalog.coordinates())
        self.assertIn("project:docs/sub/page.md", coordinates)
        self.assertIn("project:docs/sub", coordinates)
        self.assertNotIn("project:literate.release.json", coordinates)
        self.assertEqual(observation.to_dict()["stamp_catalog"], catalog.identity)
        time.sleep(0.05)
        policy.write_text('{"policy": 2}\n')  # P_R's input, in place
        ledger = composition.IoLedger()
        with _NoOpen():
            selection = composition.select_documentation_participant(
                self.candidate(observation), self.anchors(root), ledger=ledger
            )
        self.assertEqual(
            (selection.action, selection.pin), ("reuse_candidate", "sha256:TEST-pin")
        )
        counts = ledger.counts("documentation-graph", "selection")
        self.assertEqual(
            (counts["open"], counts["read"], counts["list"], counts["catalog"]),
            (0, 0, 0, 1),
        )
        self.assertEqual(counts["stat"], len(catalog.entries))
        self.assertEqual(ledger.input_opens("documentation-graph", "selection"), ())

    def test_own_input_change_runs_and_absent_candidate_runs(self):
        root = _fixture(self)
        observation = self.observe(root)
        time.sleep(0.05)
        (root / "docs/sub/page.md").write_text(
            "# Page\n\n[Back](../README.md#guide)\n\n"
        )
        ledger = composition.IoLedger()
        with _NoOpen():
            selection = composition.select_documentation_participant(
                self.candidate(observation), self.anchors(root), ledger=ledger
            )
            missing = composition.select_documentation_participant(
                None, self.anchors(root), ledger=ledger
            )
        self.assertEqual((selection.action, selection.reason), ("run", "stamp_changed"))
        self.assertEqual((missing.action, missing.reason), ("run", "no_candidate"))
        forged = composition.OwnedStampCandidate(
            "sha256:x", observation.stamp_catalog, "sha256:not-the-catalog"
        )
        self.assertEqual(
            composition.select_documentation_participant(
                forged, self.anchors(root), ledger=ledger
            ).reason,
            "candidate_invalid",
        )

    def test_mutation_during_capture_is_unknown(self):
        root = _fixture(self)
        real = stamps.StampCatalogBuilder.capture

        def capture(builder, record=None):
            catalog = real(builder, record)
            (root / "docs/sub/page.md").write_text("# Changed during capture\n")
            return catalog

        with mock.patch.object(stamps.StampCatalogBuilder, "capture", capture):
            observation = self.observe(root)
        self.assertTrue(observation.unknown)
        self.assertTrue(
            observation.reason.startswith("data_changed:"), observation.reason
        )
        self.assertIsNone(observation.stamp_catalog)

    def test_default_observer_captures_nothing_and_fail_has_no_catalog(self):
        from literate_ai.adapters.documentation_unit import (
            observe_project_documentation_unit,
        )

        root = _fixture(self)
        plain = observe_project_documentation_unit(_project(root))
        self.assertIsNone(plain.stamp_catalog)
        self.assertFalse(any(item[2] == "stamp-capture" for item in plain.io))
        (root / "docs/sub/page.md").write_text("# Page\n\n[Gone](nowhere.md)\n")
        failed = self.observe(root)
        self.assertEqual(failed.outcome.status, "fail")
        self.assertIsNone(failed.stamp_catalog)


if __name__ == "__main__":
    unittest.main()

"""TEST-CACHE-001 row 3: ``litai project validate`` adopts the composed route.

The Standard lifecycle's validation command takes the SAME reviewed route as
``documentation-review`` (ADR 0081): canonical unless the reconciled purpose is
``development`` AND a reviewed composition profile is configured. In source
nothing is reviewed, so every route is canonical; the composed controls use
labelled TEST patches of the profile set and hint only.
"""

from __future__ import annotations

import os
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from literate_ai.adapters import development_evidence as owner
from literate_ai.adapters import documentation_authority_run as authority_run
from literate_ai.adapters import documentation_composition as composition
from literate_ai.adapters import project_validation
from literate_ai.cli import project as cli_project
from literate_ai.cli.errors import CliFailure
from literate_ai.contracts import documentation_composition as contract
from literate_ai.contracts import documentation_composition_approval as approval
from literate_ai.operation_purpose import (
    DEVELOPMENT,
    ENVIRONMENT_VARIABLE,
    FRESH_FORCING_ENVIRONMENT,
    RELEASE_FRESH,
)

_CLEAN = {name: "" for name in (ENVIRONMENT_VARIABLE, *FRESH_FORCING_ENVIRONMENT)}


class ValidateAdoptionTests(unittest.TestCase):
    def setUp(self) -> None:
        environment = mock.patch.dict(os.environ, _CLEAN)
        environment.start()
        self.addCleanup(environment.stop)
        for name in (ENVIRONMENT_VARIABLE, *FRESH_FORCING_ENVIRONMENT):
            os.environ.pop(name, None)
        self.calls: list[tuple[tuple, dict]] = []

        def recording(*args, **kwargs):
            self.calls.append((args, kwargs))
            return {"valid": True}

        patcher = mock.patch.object(cli_project, "validate_project", recording)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.runner = object()
        runner = mock.patch.object(
            authority_run, "production_composed_runner", return_value=self.runner
        )
        self.production_runner = runner.start()
        self.addCleanup(runner.stop)

    def run_validate(self, purpose=None):
        return cli_project.validate_project_from_args(
            SimpleNamespace(path="/project", purpose=purpose)
        )

    def assert_canonical(self) -> None:
        (call,) = self.calls
        self.assertEqual(
            call,
            (
                (Path("/project"),),
                {
                    "require_authority_review": True,
                    "synchronize_source_intelligence": False,
                },
            ),
        )
        self.production_runner.assert_not_called()

    def reviewed(self):
        """Labelled TEST patch: a reviewed profile and a configured hint."""

        hint = mock.Mock(return_value=contract.COMPOSITION_PROFILE)
        return (
            mock.patch.object(
                composition,
                "REVIEWED_COMPOSITION_PROFILES",
                frozenset({contract.COMPOSITION_PROFILE}),
            ),
            mock.patch.object(authority_run, "configured_composition_profile", hint),
            hint,
        )

    def test_default_is_canonical_with_unchanged_arguments(self) -> None:
        self.assertEqual(self.run_validate(), {"valid": True})
        self.assert_canonical()

    def test_development_without_a_reviewed_profile_is_canonical(self) -> None:
        hint = mock.Mock(return_value=contract.COMPOSITION_PROFILE)
        with mock.patch.object(authority_run, "configured_composition_profile", hint):
            self.run_validate(DEVELOPMENT)
        self.assert_canonical()
        hint.assert_not_called()

    def test_development_with_a_reviewed_configured_profile_is_composed(self) -> None:
        profiles, configured, hint = self.reviewed()
        with profiles, configured:
            self.run_validate(DEVELOPMENT)
        (call,) = self.calls
        self.assertIs(call[1]["composed"], self.runner)
        self.assertTrue(call[1]["require_authority_review"])
        self.assertEqual(hint.call_count, 1)
        self.production_runner.assert_called_once_with()
        # Propagated for nested calls before validation.
        self.assertEqual(os.environ[ENVIRONMENT_VARIABLE], DEVELOPMENT)

    def test_release_fresh_and_ci_dominate_a_reviewed_profile(self) -> None:
        for environ, argument in (
            ({ENVIRONMENT_VARIABLE: RELEASE_FRESH}, DEVELOPMENT),
            ({ENVIRONMENT_VARIABLE: DEVELOPMENT}, RELEASE_FRESH),
            ({"CI": "true"}, DEVELOPMENT),
            ({"GITHUB_ACTIONS": "true", ENVIRONMENT_VARIABLE: DEVELOPMENT}, None),
        ):
            with self.subTest(environ=environ, argument=argument):
                self.calls.clear()
                self.production_runner.reset_mock()
                profiles, configured, hint = self.reviewed()
                with profiles, configured, mock.patch.dict(os.environ, environ):
                    self.run_validate(argument)
                self.assert_canonical()
                hint.assert_not_called()

    def test_invalid_purpose_refuses_before_validation(self) -> None:
        for environ, argument in (({}, "bogus"), ({ENVIRONMENT_VARIABLE: "x"}, None)):
            with self.subTest(environ=environ, argument=argument):
                with (
                    mock.patch.dict(os.environ, environ),
                    self.assertRaises(CliFailure) as refused,
                ):
                    self.run_validate(argument)
                self.assertEqual(
                    refused.exception.code, "project.operation_purpose_invalid"
                )
        self.assertEqual(self.calls, [])

    def test_authority_sets_stay_empty_in_source(self) -> None:
        self.assertEqual(composition.REVIEWED_COMPOSITION_PROFILES, frozenset())
        self.assertEqual(approval.REVIEWED_TCB_APPROVALS, ())
        self.assertEqual(owner.REGISTERED_PIN_SHAPES, (owner.ROADMAP_PIN_SHAPE,))
        self.assertIsNone(authority_run.configured_composition_profile())


class ValidateProjectContextTests(unittest.TestCase):
    def test_composed_is_set_only_for_the_call(self) -> None:
        runner = object()
        seen = []

        def validate(adapter, selected, **kwargs):
            seen.append(project_validation._COMPOSED_DOCUMENTATION.get())
            return {"ok": True}

        with mock.patch.object(
            project_validation.FilesystemProjectValidationAdapter, "validate", validate
        ):
            project_validation.validate_project(
                Path("/p"), require_authority_review=True, composed=runner
            )
            project_validation.validate_project(
                Path("/p"), require_authority_review=True
            )
        self.assertEqual(seen, [runner, None])
        self.assertIsNone(project_validation._COMPOSED_DOCUMENTATION.get())

    def test_context_is_reset_when_validation_raises(self) -> None:
        def validate(adapter, selected, **kwargs):
            raise RuntimeError("stop")

        with mock.patch.object(
            project_validation.FilesystemProjectValidationAdapter, "validate", validate
        ):
            with self.assertRaises(RuntimeError):
                project_validation.validate_project(
                    Path("/p"), require_authority_review=True, composed=object()
                )
        self.assertIsNone(project_validation._COMPOSED_DOCUMENTATION.get())


class ParserTests(unittest.TestCase):
    def test_project_validate_accepts_purpose(self) -> None:
        from literate_ai.cli.dispatch import _parser

        parsed = _parser().parse_args(
            ["project", "validate", ".", "--purpose", DEVELOPMENT]
        )
        self.assertEqual(parsed.purpose, DEVELOPMENT)
        self.assertIsNone(_parser().parse_args(["project", "validate"]).purpose)


if __name__ == "__main__":
    unittest.main()

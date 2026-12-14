"""Installed monorepo checks never run after an owner's final package checks.

Every tool/provider callback must precede the final consumer source and package
observations. A project-frame close that re-runs the installed monorepo check
(and its git subprocesses) is such a callback. These tests insert a foreign file
into the real owned package from a monorepo check made with no project frame
active, then require the materialization owner to refuse, both when called
directly and through the nested execution-input guard.
"""

import unittest
from unittest import mock

from literate_ai import projects
from literate_ai.adapters import monorepo_components
from tests.critical import test_authored_retained_cargo_inputs as joins
from tests.support.fixtures_authored_monorepo_completion import (
    authored_monorepo_completion_fixture,
    cleanup_monorepo_completion_template,
    initialize_monorepo_completion_template,
)

_REFUSED = (
    "retained\\.package\\.unbound-file"
    "|retained\\.cargo\\.v2-wrapper-authority-changed"
    "|retained\\.cargo\\.authored-materialization"
)


class InstalledMonorepoCheckOrderingTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        joins.AuthoredRetainedCargoInputsTests.setUpClass()
        initialize_monorepo_completion_template()
        cls.addClassCleanup(cleanup_monorepo_completion_template)

    def assert_unframed_monorepo_callback_refused(self, call):
        with authored_monorepo_completion_fixture(self) as (
            inputs,
            environment,
            _close,
            _monorepo,
            _state,
        ):
            package = inputs.materialized.packages[0]
            marker = package.root / "foreign-unframed-monorepo-callback"
            original = monorepo_components.check_installed_monorepo_components
            unframed = []

            def checking(root):
                result = original(root)
                if projects._PROJECT_OBSERVATION_PASS.get() is None:
                    unframed.append(root)
                    if not marker.exists():
                        marker.write_bytes(b"created by an unframed monorepo check")
                return result

            try:
                with mock.patch.object(
                    monorepo_components,
                    "check_installed_monorepo_components",
                    side_effect=checking,
                ):
                    try:
                        call(inputs, environment)
                    except ValueError as exc:
                        self.assertRegex(str(exc), _REFUSED)
                    else:
                        # Accepted only when no unframed callback could have
                        # followed the final package checks.
                        self.assertFalse(marker.exists())
                        self.assertEqual(unframed, [])
            finally:
                marker.unlink(missing_ok=True)

    def test_direct_materialization_check_orders_callbacks_first(self):
        self.assert_unframed_monorepo_callback_refused(
            lambda inputs, _environment: inputs.materialized.require_unchanged()
        )

    def test_nested_execution_input_identity_orders_callbacks_first(self):
        self.assert_unframed_monorepo_callback_refused(
            lambda inputs, environment: inputs.current_identity(environment=environment)
        )


if __name__ == "__main__":
    unittest.main()

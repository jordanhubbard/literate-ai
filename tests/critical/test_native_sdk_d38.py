"""D38: independent controls for the S5 SDK findings (#3, #4, #5, #6).

Unit-level controls against the real owners with typed stand-ins. The real
repository-sourced SDK journeys (library root #1, shared consumers #2, the
required revocations #7) already live in
tests/e2e/test_admission_continuation_real_sdk.py.
"""

from __future__ import annotations

import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from literate_ai.adapters import native_sdk_acquisition as acquisition
from literate_ai.adapters.artifact_exports import (
    ArtifactEntrypointCommand,
    ArtifactExport,
    ArtifactExportError,
)
from literate_ai.adapters.native_sdk_consumer import NativeSdkConsumerInputs
from literate_ai.adapters.native_sdk_revocation_file import SdkRevocationError
from literate_ai.application.generation_preparation import GenerationPreparationError
from literate_ai.cli.native_sdk_products import (
    ReopenedNativeSdkProduct,
    completion_failure,
)
from literate_ai.contracts import ContentIdentity, ContentReference, canonical_identity


def _identity(label: str) -> ContentIdentity:
    return canonical_identity({"d38": label})


_SCOPED_RECORD = {
    "schema": "literate-ai/native-sdk-export@1",
    "completion": {"identity": _identity("completion").uri, "size": 10},
    "consumer_revision": _identity("consumer").uri,
    "target_identity": _identity("target").uri,
    "command_contract_identity": _identity("contract").uri,
    "argv": ["{tool}", "{native_sdk_inputs}"],
    "tool": {
        "executable": "/usr/bin/python3",
        "arguments": [],
        "environment": {},
        "identity": _identity("tool").uri,
    },
}


class TypedRevocationCodeTests(unittest.TestCase):
    """#4: the run code comes from the typed revocation outcome, not message text."""

    def test_revocations_are_classified_by_code(self):
        cases = (
            (
                SdkRevocationError("sdk.authorization_revoked", "reworded entirely"),
                "run.native_sdk_authorization_revoked",
            ),
            (
                SdkRevocationError("sdk.revocation_lost", "no keyword here"),
                "run.native_sdk_authorization_revoked",
            ),
            (
                SdkRevocationError("sdk.revocation_changed", "revoked entry changed"),
                "run.native_sdk_completion_invalid",
            ),
            # Text alone never makes a revocation (the old message-text rule did).
            (
                ValueError("SDK completion was revoked by a rename"),
                "run.native_sdk_completion_invalid",
            ),
            (
                OSError("lost an SDK revocation file"),
                "run.native_sdk_completion_invalid",
            ),
        )
        for exc, code in cases:
            with self.subTest(exc=repr(exc)):
                self.assertEqual(completion_failure(exc).code, code)

    def test_unknown_codes_are_refused(self):
        with self.assertRaises(ValueError):
            SdkRevocationError("sdk.something_else", "x")

    def test_the_owners_raise_typed_errors(self):
        from literate_ai.adapters import native_sdk_completion_packet as packet
        from literate_ai.adapters import native_sdk_completion_security as security
        from literate_ai.adapters import native_sdk_revocation_file as revocation

        for module, code in (
            (packet, "sdk.revocation_lost"),
            (security, "sdk.authorization_revoked"),
            (revocation, "sdk.revocation_changed"),
        ):
            with self.subTest(module=module.__name__):
                source = Path(module.__file__).read_text(encoding="utf-8")
                self.assertIn(f'"{code}"', source)
                self.assertIn("SdkRevocationError(", source)


class RecipeCurrentnessTests(unittest.TestCase):
    """#3: the SDK recipe comparison refuses on its own, under a CURRENT flavor.

    The public recipe-drift journeys report `locked_generation.flavor_stale`
    first; this reaches the acquisition owner's own recipe check directly.
    """

    def run_check(self, built_selection, expected_selection):
        node = SimpleNamespace(
            revision=SimpleNamespace(
                repository_sources=("source",), identity=_identity("rev")
            ),
            target_flavor_selection=SimpleNamespace(identity=_identity("target")),
        )
        snapshot = SimpleNamespace(
            authority=SimpleNamespace(lock=SimpleNamespace(nodes=(node,))),
            require_unchanged=lambda: None,
        )
        inputs = object.__new__(NativeSdkConsumerInputs)
        binding = SimpleNamespace(build=SimpleNamespace(selection=built_selection))
        with (
            mock.patch.object(
                NativeSdkConsumerInputs, "for_consumer", lambda *_a, **_k: (binding,)
            ),
            mock.patch.object(
                NativeSdkConsumerInputs,
                "build_tool_identities",
                lambda *_a, **_k: {},
            ),
            mock.patch.object(
                NativeSdkConsumerInputs, "require_unchanged", lambda *_a: None
            ),
            mock.patch(
                "literate_ai.adapters.native_sdk_generation."
                "native_sdk_generation_identities",
                lambda *_a: {},
            ),
            mock.patch.object(
                acquisition,
                "select_native_sdk_recipes",
                lambda *_a: (expected_selection,),
            ),
        ):
            return acquisition.require_original_native_sdk_inputs(
                inputs, snapshot, environment={"PATH": ""}
            )

    def test_a_changed_recipe_is_refused_by_the_recipe_check(self):
        current = SimpleNamespace(identity=_identity("selection"), recipe="current")
        built = SimpleNamespace(identity=_identity("selection"), recipe="built")
        with self.assertRaises(GenerationPreparationError) as refused:
            self.run_check(built, current)
        self.assertEqual(refused.exception.code, "native_sdk.original_inputs_changed")
        self.assertIn("current SDK recipes differ", str(refused.exception))

    def test_the_same_recipe_passes_that_check(self):
        recipe = SimpleNamespace(tools=())
        current = SimpleNamespace(identity=_identity("selection"), recipe=recipe)
        build = SimpleNamespace(
            selection=current,
            resolution=SimpleNamespace(build_plan=SimpleNamespace(toolchains=())),
        )
        built_binding = SimpleNamespace(build=build)
        node = SimpleNamespace(
            revision=SimpleNamespace(
                repository_sources=("source",), identity=_identity("rev")
            ),
            target_flavor_selection=SimpleNamespace(identity=_identity("target")),
        )
        snapshot = SimpleNamespace(
            authority=SimpleNamespace(lock=SimpleNamespace(nodes=(node,))),
            require_unchanged=lambda: None,
        )
        inputs = object.__new__(NativeSdkConsumerInputs)
        with (
            mock.patch.object(
                NativeSdkConsumerInputs,
                "for_consumer",
                lambda *_a, **_k: (built_binding,),
            ),
            mock.patch.object(
                NativeSdkConsumerInputs, "build_tool_identities", lambda *_a: {}
            ),
            mock.patch.object(
                NativeSdkConsumerInputs, "require_unchanged", lambda *_a: None
            ),
            mock.patch(
                "literate_ai.adapters.native_sdk_generation."
                "native_sdk_generation_identities",
                lambda *_a: {},
            ),
            mock.patch.object(
                acquisition, "select_native_sdk_recipes", lambda *_a: (current,)
            ),
        ):
            self.assertIs(
                acquisition.require_original_native_sdk_inputs(
                    inputs, snapshot, environment={"PATH": ""}
                ),
                inputs,
            )


class ReopenedOwnerTests(unittest.TestCase):
    """#5: a foreign (not live admitted) reopened owner is refused."""

    def test_a_foreign_owner_is_refused_as_changed_custody(self):
        snapshot = SimpleNamespace(require_unchanged=lambda: None)
        for owner in (object(), SimpleNamespace(snapshot=snapshot)):
            with self.subTest(owner=type(owner).__name__):
                reopened = ReopenedNativeSdkProduct(owner, snapshot, {})
                with self.assertRaises(GenerationPreparationError) as refused:
                    reopened.planning_builder()(snapshot)
                self.assertEqual(
                    refused.exception.code, "run.native_sdk_custody_changed"
                )

    def test_a_closed_owner_is_refused_as_changed_custody(self):
        inputs = object.__new__(NativeSdkConsumerInputs)
        snapshot = SimpleNamespace(require_unchanged=lambda: None)

        def closed(*_args):
            raise ValueError("SDK consumer inputs are closed")

        with mock.patch.object(NativeSdkConsumerInputs, "require_unchanged", closed):
            reopened = ReopenedNativeSdkProduct(inputs, snapshot, {})
            with self.assertRaises(GenerationPreparationError) as refused:
                reopened.planning_builder()(snapshot)
        self.assertEqual(refused.exception.code, "run.native_sdk_custody_changed")


class SdkExportScopeTests(unittest.TestCase):
    """#6: the documented SDK export scope (local, single command) is enforced."""

    def export(self, **changes):
        base = {
            "component": "litai/components/hello-component",
            "target_profile": "host",
            "worker_id": "local",
            "worker_identity": _identity("worker"),
            "locality": "local",
            "artifact": None,
            "artifact_reference": ContentReference(
                "artifact", "artifact://d38", _identity("artifact")
            ),
            "authority_identity": _identity("authority"),
            "argv": ("python", "main.py"),
            "environment": {},
            "native_sdk_completion": {
                "schema": "literate-ai/native-sdk-completion-reference@1",
                "identity": _identity("completion").uri,
                "size": 10,
            },
        }
        base.update(changes)
        return ArtifactExport(**base)

    def test_the_local_single_command_completion_export_is_accepted(self):
        self.assertEqual(self.export().locality, "local")
        scoped = self.export(
            native_sdk_completion=None, argv=(), native_sdk_execution=_SCOPED_RECORD
        )
        self.assertIsNotNone(scoped.native_sdk_execution)

    def test_remote_or_library_or_commandless_sdk_exports_are_refused(self):
        entry = ArtifactEntrypointCommand(
            "web", "service", "unit", ("python", "web.py"), {}
        )
        for name, changes in (
            ("remote worker", {"locality": "remote"}),
            ("no durable command", {"argv": ()}),
            (
                "multi-entrypoint scoped SDK",
                {
                    "native_sdk_completion": None,
                    "argv": (),
                    "entrypoints": (entry, entry),
                    "native_sdk_execution": _SCOPED_RECORD,
                },
            ),
        ):
            with self.subTest(case=name), self.assertRaises(ArtifactExportError) as no:
                self.export(**changes)
            self.assertEqual(no.exception.code, "artifact_export.invalid")


if __name__ == "__main__":
    unittest.main()

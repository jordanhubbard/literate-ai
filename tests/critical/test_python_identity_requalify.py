"""Schema-less consumers name the identity v1 requalify cause, and still refuse.

Records that carry a Python toolchain identity without a schema field (reviewed
retained plans, receiver contracts, build requests) can only refuse a v1 value by
digest mismatch. When the recorded value is the retired v1 digest of exactly the
live toolchain, they say so; every other value stays a plain mismatch. Nothing is
admitted either way.
"""

from __future__ import annotations

import sys
import unittest
from types import SimpleNamespace

from literate_ai.adapters import retained_python_interpreter as observer
from literate_ai.adapters import standard_receiver_runtime as receiver
from literate_ai.adapters.action_dispatch_wire import ActionWireError
from literate_ai.adapters.builders import python as builder
from literate_ai.contracts.identity import ContentIdentity


def _v1(toolchain) -> str:
    return builder._python_toolchain_identity_v1(
        command=toolchain.command,
        launcher_executable=toolchain.launcher_executable,
        launcher_digest=toolchain.launcher_digest,
        runtime_executable=toolchain.runtime_executable,
        runtime_digest=toolchain.runtime_digest,
        implementation=toolchain.implementation,
        version=toolchain.version,
        version_info=toolchain.version_info,
        cache_tag=toolchain.cache_tag,
    )


class RetiredIdentityDiagnosticTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.toolchain = builder.discover_python_toolchain(
            pinned_command=(sys.executable,)
        )

    def test_only_this_toolchains_v1_digest_is_recognized(self):
        legacy = _v1(self.toolchain)
        self.assertNotEqual(legacy, self.toolchain.identity)
        self.assertTrue(
            builder.python_toolchain_identity_is_retired_v1(self.toolchain, legacy)
        )
        for value in (
            self.toolchain.identity,
            "sha256:" + "0" * 64,
            None,
            ContentIdentity.parse_uri(legacy),
        ):
            with self.subTest(value=value):
                self.assertFalse(
                    builder.python_toolchain_identity_is_retired_v1(
                        self.toolchain, value
                    )
                )
        lookalike = SimpleNamespace(
            **{
                name: getattr(self.toolchain, name)
                for name in self.toolchain.__dataclass_fields__
            }
        )
        self.assertFalse(
            builder.python_toolchain_identity_is_retired_v1(lookalike, legacy)
        )

    def _observing(self, identity):
        return observer.observed_retained_python_interpreter(
            self.toolchain.command,
            expected_identity=ContentIdentity.parse_uri(identity),
            maximum_file_bytes=256 * 1024**2,
            maximum_metadata_bytes=1024**3,
        )

    def test_retained_interpreter_names_v1_requalify_and_still_refuses(self):
        with self.assertRaisesRegex(
            ValueError, "^retained.python.interpreter-identity-requalify$"
        ):
            with self._observing(_v1(self.toolchain)):
                self.fail("v1 reviewed interpreter identity admitted")
        with self.assertRaisesRegex(
            ValueError, "^retained.python.interpreter-identity-mismatch$"
        ):
            with self._observing("sha256:" + "0" * 64):
                self.fail("foreign interpreter identity admitted")
        with self._observing(self.toolchain.identity) as current:
            for recorded, message in (
                (_v1(self.toolchain), "requalify"),
                ("sha256:" + "0" * 64, "mismatch"),
            ):
                with self.subTest(message=message):
                    with self.assertRaisesRegex(ValueError, message):
                        observer.require_retained_python_interpreter(
                            current, ContentIdentity.parse_uri(recorded)
                        )
            observer.require_retained_python_interpreter(
                current, ContentIdentity.parse_uri(self.toolchain.identity)
            )

    def _receiver_build(self, python_identity):
        root = ContentIdentity.parse_uri("sha256:" + "1" * 64)
        python = ContentIdentity.parse_uri(python_identity)
        make = ContentIdentity.parse_uri("sha256:" + "2" * 64)
        contract = SimpleNamespace(
            entrypoint_contracts=None,
            library_import_surface=None,
            native_layout=None,
            build_system_toolchain_identity=make,
            language_compiler_identity=python,
            language_runtime_identity=python,
            tool_bindings=(SimpleNamespace(toolchain_identity=python),),
        )
        execution = SimpleNamespace(
            root_revision=root,
            generation_plans=(object(),),
            action_plans=(
                SimpleNamespace(component_revisions=(root,), dependency_edges=()),
            ),
        )
        build = SimpleNamespace(
            inputs=SimpleNamespace(contract=contract),
            execution_plan=execution,
            accepted_providers=(),
            provider_builds=(),
        )
        tools = SimpleNamespace(
            python=self.toolchain,
            python_binding=SimpleNamespace(
                toolchain_identity=ContentIdentity.parse_uri(self.toolchain.identity)
            ),
            make_binding=SimpleNamespace(toolchain_identity=make),
        )
        return build, tools

    def test_receiver_names_v1_requalify_and_still_refuses(self):
        for recorded, reason in (
            (_v1(self.toolchain), "retired Python toolchain identity v1"),
            ("sha256:" + "3" * 64, "differ from this worker's private tools"),
        ):
            with self.subTest(reason=reason):
                build, tools = self._receiver_build(recorded)
                with self.assertRaises(ActionWireError) as error:
                    receiver.require_portable_starter_build(build, tools)
                self.assertEqual(
                    error.exception.code, "standard_receiver.contract_refused"
                )
                self.assertIn(reason, str(error.exception))


if __name__ == "__main__":
    unittest.main()

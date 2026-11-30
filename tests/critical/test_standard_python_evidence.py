from __future__ import annotations

import hashlib
import json
import unittest
from dataclasses import fields, replace

from literate_ai.adapters.builders.python import (
    PYTHON_TOOLCHAIN_IDENTITY_V1,
    PYTHON_TOOLCHAIN_IDENTITY_V2,
)
from literate_ai.adapters.dependencies.python_installed import _snapshot
from literate_ai.adapters.dependencies.python_source import (
    prepare_python_source_authority,
)
from literate_ai.adapters.dependencies.python_target import observe_python_wheel_target
from literate_ai.adapters.dependencies.types import DependencyObservationError
from literate_ai.adapters.lifecycle.standard_python import (
    StalePythonToolchainIdentity,
    StandardPythonBuildBinding,
    StandardPythonDependencyObserver,
    reopen_standard_python_dependency_records,
    retain_standard_python_dependencies,
    verify_standard_python_dependencies,
)
from literate_ai.contracts import ContentIdentity, canonical_identity
from literate_ai.storage import canonical_json_bytes
from tests.support import fixtures_test_python_install as install_fixtures


class StandardPythonEvidenceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        install_fixtures.PythonInstallerIntegrationTests.setUpClass()

    def setUp(self):
        self.fixture = install_fixtures.PythonInstallerIntegrationTests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.root = self.fixture.fixture.root / "artifact"
        self.root.mkdir()
        self.binding = StandardPythonBuildBinding(
            **{
                field.name: canonical_identity({"field": field.name})
                for field in fields(StandardPythonBuildBinding)
                if field.name != "python_toolchain_identity_schema"
            }
        )
        self.binding = replace(
            self.binding,
            python_toolchain_identity=ContentIdentity.parse_uri(
                self.fixture.toolchain.identity
            ),
        )
        self.source = prepare_python_source_authority(
            {
                "requirements.txt": "example==1.0\n",
                "python-wheel-lock.json": json.dumps(self.fixture.fixture.value),
            },
            manifest_path="requirements.txt",
            lock_path="python-wheel-lock.json",
        )

    def retain(self):
        with self.fixture.install() as installed:
            evidence = retain_standard_python_dependencies(
                self.root, binding=self.binding, source=self.source, installed=installed
            )
            self.installation_path = installed.directory
        self.assertFalse(self.installation_path.exists())
        return evidence

    def verify(self, evidence, **overrides):
        arguments = {
            "expected_identity": evidence.identity,
            "binding": self.binding,
            "source": self.source,
            "target": observe_python_wheel_target(self.fixture.toolchain),
        }
        return verify_standard_python_dependencies(
            self.root, **{**arguments, **overrides}
        )

    def test_changed_cached_payload_rejected(self):
        evidence = self.retain()
        (evidence.payload_root / "site/example/__init__.py").write_bytes(b"changed\n")
        with self.assertRaises(DependencyObservationError):
            self.verify(evidence)

    def test_manifest_cannot_reauthorize_its_own_changed_payload(self):
        evidence = self.retain()
        path = evidence.payload_root / "site/example/__init__.py"
        content = b"changed and rehashed\n"
        path.write_bytes(content)
        manifest = self.root / "python-dependencies.json"
        document = json.loads(manifest.read_bytes())
        for record in document["files"]:
            if record[0] == "site/example/__init__.py":
                record[1:] = [len(content), hashlib.sha256(content).hexdigest()]
        manifest.write_text(json.dumps(document), encoding="utf-8")
        with self.assertRaisesRegex(
            DependencyObservationError, "sealed artifact identity"
        ):
            self.verify(evidence)

    # Python toolchain identity v2 (TEST-CACHE-001 correction E): v1 records stay
    # readable, but no v1 binding enters a reuse decision.

    def v1_binding(self):
        return replace(
            self.binding, python_toolchain_identity_schema=PYTHON_TOOLCHAIN_IDENTITY_V1
        )

    def test_v1_binding_keeps_its_original_shape_and_never_equals_v2(self):
        names = [
            field.name
            for field in fields(StandardPythonBuildBinding)
            if field.name != "python_toolchain_identity_schema"
        ]
        v1 = self.v1_binding()
        self.assertEqual(
            self.binding.python_toolchain_identity_schema, PYTHON_TOOLCHAIN_IDENTITY_V2
        )
        self.assertEqual(list(v1.to_dict()), names)
        self.assertEqual(
            self.binding.to_dict(),
            {
                **v1.to_dict(),
                "python_toolchain_identity_schema": PYTHON_TOOLCHAIN_IDENTITY_V2,
            },
        )
        self.assertNotEqual(v1.identity, self.binding.identity)
        with self.assertRaises(ValueError):
            replace(self.binding, python_toolchain_identity_schema="unknown")

    def test_v1_binding_is_refused_for_cache_revalidation_and_observation(self):
        evidence = self.retain()
        self.verify(evidence)
        with self.assertRaises(StalePythonToolchainIdentity) as error:
            self.verify(evidence, binding=self.v1_binding())
        self.assertIn("requalify", str(error.exception))
        observer = StandardPythonDependencyObserver(
            self.root,
            evidence.identity,
            self.v1_binding(),
            self.source,
            self.fixture.toolchain,
        )
        with self.assertRaises(StalePythonToolchainIdentity):
            observer()
        with (
            self.fixture.install() as installed,
            self.assertRaises(StalePythonToolchainIdentity),
        ):
            retain_standard_python_dependencies(
                self.fixture.fixture.root,
                binding=self.v1_binding(),
                source=self.source,
                installed=installed,
            )

    def test_v1_evidence_records_remain_readable_but_never_cross_schemas(self):
        evidence = self.retain()
        content = (self.root / "python-dependencies.json").read_bytes()
        document = json.loads(content)
        self.assertEqual(
            document["schema"], "literate-ai/standard-python-dependency-evidence@2"
        )
        v1_document = {
            **document,
            "schema": "literate-ai/standard-python-dependency-evidence@1",
            "binding": self.v1_binding().to_dict(),
        }
        v1_content = canonical_json_bytes(v1_document)
        files = _snapshot(evidence.payload_root)
        executable = tuple(document["executable_paths"])
        target = observe_python_wheel_target(self.fixture.toolchain)

        def reopen(raw, identity, binding):
            return reopen_standard_python_dependency_records(
                raw,
                expected_identity=identity,
                binding=binding,
                source=self.source,
                target=target,
                files=files,
                executable_paths=executable,
            )

        historical = reopen(
            v1_content, canonical_identity(v1_document), self.v1_binding()
        )
        self.assertEqual(historical.identity, canonical_identity(v1_document))
        self.assertEqual(historical.observation, evidence.observation)
        self.assertEqual(
            reopen(content, evidence.identity, self.binding).identity, evidence.identity
        )
        for raw, identity, binding in (
            (v1_content, canonical_identity(v1_document), self.binding),
            (content, evidence.identity, self.v1_binding()),
        ):
            with self.subTest(binding=binding.python_toolchain_identity_schema):
                with self.assertRaises(DependencyObservationError):
                    reopen(raw, identity, binding)


if __name__ == "__main__":
    unittest.main()

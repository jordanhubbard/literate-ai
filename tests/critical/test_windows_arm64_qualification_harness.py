"""Portable custody controls; actual Windows ARM64 acceptance runs separately."""

import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from literate_ai.adapters.builders import (
    BuildError,
    canonical_tree_digest,
    discover_cpp_toolchain,
)
from literate_ai.adapters.builders._process import run_bounded_process
from literate_ai.security.evidence.dsse import DsseEnvelope
from literate_ai.security.evidence.ed25519 import verify_ed25519_envelope
from tests.support import windows_arm64_qualification as qualification

REVISION = "a" * 40


class WindowsArm64QualificationHarnessTests(unittest.TestCase):
    def test_failed_qualification_links_diagnostic_and_preserves_failure(self):
        with tempfile.TemporaryDirectory() as directory:
            prefix = Path(directory).resolve()
            output = prefix / "qualification"
            with (
                mock.patch.object(
                    qualification, "require_native_windows_arm64", return_value={}
                ),
                mock.patch.object(sys, "prefix", str(prefix)),
                mock.patch.dict(os.environ, {}, clear=True),
            ):
                report = qualification.qualify(
                    output, prefix, REVISION, allow_host_execution=True
                )
            self.assertFalse(report["passed"])
            self.assertEqual(
                report["error"], "framework import escaped the installed prefix"
            )
            self.assertEqual(report["msvc_diagnostic"], "logs/msvc-diagnostic.json")
            self.assertTrue((output / report["msvc_diagnostic"]).is_file())

    def test_msvc_diagnostic_reports_layout_without_raw_host_data(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            (root / "logs").mkdir()
            base = root / "private-program-files"
            layout = "Microsoft Visual Studio/18/BuildTools/VC"
            vc = base / layout
            metadata = vc / "Auxiliary/Build/Microsoft.VCToolsVersion.default.txt"
            metadata.parent.mkdir(parents=True)
            metadata.write_text("14.50.12345\n", encoding="ascii")
            compiler = vc / "Tools/MSVC/14.50.12345/bin/Hostx64/arm64/cl.exe"
            compiler.parent.mkdir(parents=True)
            image = bytearray(88)
            image[:2] = b"MZ"
            image[60:64] = (64).to_bytes(4, "little")
            image[64:68] = b"PE\0\0"
            image[68:70] = (0x8664).to_bytes(2, "little")
            compiler.write_bytes(image)
            environment = {"PROGRAMFILES": str(base), "CXX": "private-command"}
            artifact = root / "logs" / "msvc-diagnostic.json"

            qualification._diagnose_msvc_layout(environment, root)
            raw = artifact.read_text(encoding="utf-8")
            diagnostic = json.loads(raw)
            self.assertNotIn(base.name, raw)
            self.assertNotIn("private-command", raw)
            self.assertTrue(diagnostic["cxx_configured"])
            self.assertEqual(diagnostic["discovery"], "missing")
            entry = diagnostic["roots"]["programfiles"]["layouts"][layout]
            self.assertEqual(entry["version"], "14.50.12345")
            self.assertEqual(entry["compilers"]["Hostx64/arm64"], "x86_64")
            self.assertEqual(entry["compilers"]["Hostarm64/arm64"], "missing")

            metadata.write_text("../../private-metadata", encoding="ascii")
            with mock.patch(
                "literate_ai.bootstrap.windows_images.observe_pe_architecture"
            ) as observe:
                qualification._diagnose_msvc_layout(environment, root)
            observe.assert_not_called()
            raw = artifact.read_text(encoding="utf-8")
            self.assertNotIn("private-metadata", raw)
            diagnostic = json.loads(raw)
            entry = diagnostic["roots"]["programfiles"]["layouts"][layout]
            self.assertEqual(entry["stage"], "metadata")
            self.assertEqual(entry["error"], "Visual Studio toolset version is invalid")
            self.assertEqual(diagnostic["discovery"], entry["error"])

    def test_missing_acknowledgement_never_creates_an_attempt(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve() / "uncreated"
            with self.assertRaises(PermissionError):
                qualification.qualify(root, root, REVISION, allow_host_execution=False)
            with self.assertRaises(PermissionError):
                qualification.build_signed_host_fixture(
                    root, None, REVISION, allow_host_execution=False
                )
            self.assertFalse(root.exists())

    def test_symbolic_or_malformed_revision_refuses_before_native_work(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve() / "uncreated"
            for revision in ("main", "HEAD", "A" * 40, "a" * 39, "a" * 41, None):
                with self.subTest(revision=revision):
                    with self.assertRaisesRegex(ValueError, "exact lower-case"):
                        qualification.qualify(
                            root, root, revision, allow_host_execution=True
                        )
                    self.assertFalse(root.exists())

    @unittest.skipIf(sys.platform == "win32", "actual non-Windows refusal control")
    def test_actual_nonwindows_host_cannot_create_native_acceptance(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve() / "uncreated"
            with self.assertRaisesRegex(RuntimeError, "native Windows ARM64"):
                qualification.qualify(root, root, REVISION, allow_host_execution=True)
            self.assertFalse(root.exists())

    def test_existing_source_is_preserved_before_any_compiler_use(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            source = root / "source"
            source.mkdir()
            existing = source / "main.cpp"
            existing.write_bytes(b"preserve prior source\n")
            before = existing.stat()
            with self.assertRaises(FileExistsError):
                qualification.build_signed_host_fixture(
                    root, None, REVISION, allow_host_execution=True
                )
            self.assertEqual(existing.read_bytes(), b"preserve prior source\n")
            self.assertEqual(existing.stat().st_ino, before.st_ino)
            self.assertFalse((root / "artifacts").exists())

    def test_real_fixture_signature_and_native_build_have_no_platform_verdict(self):
        try:
            toolchain = discover_cpp_toolchain()
        except BuildError as error:
            if error.code != "builder.cpp_toolchain_unavailable":
                raise
            self.skipTest(str(error))
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            product, signature = qualification.build_signed_host_fixture(
                root, toolchain, REVISION, allow_host_execution=True
            )
            envelope = DsseEnvelope.from_dict(signature["envelope"])
            verified = verify_ed25519_envelope(
                envelope,
                trusted_public_keys=(bytes.fromhex(signature["public_key"]),),
                expected_payload_type=envelope.payload_type,
            )
            self.assertEqual(
                verified.signer_key_identities, (signature["key_identity"],)
            )
            self.assertEqual(
                signature["source_digest"], canonical_tree_digest(root / "source")
            )
            self.assertNotIn("passed", signature)
            self.assertNotIn("native", signature)
            result = run_bounded_process(
                [str(product.artifact_path / product.executable_file)],
                cwd=root,
                environment=os.environ,
                timeout_seconds=15,
                stdout_limit_bytes=4096,
                stderr_limit_bytes=4096,
                terminate_descendants=True,
                error_prefix="qualification.portable_host_fixture",
                trace=False,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout.strip(), b"42")

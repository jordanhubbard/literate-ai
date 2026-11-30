"""Explicit development-evidence key creation command (k2 source; never run for real).

Every invocation here resolves the user configuration root to a temporary
directory; no real operator key or configuration is created.
"""

from __future__ import annotations

import io
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from literate_ai.adapters import user_paths
from literate_ai.adapters.development_evidence_key import (
    DEVELOPMENT_EVIDENCE_PURPOSE,
    parse_development_evidence_key,
)
from literate_ai.cli.dispatch import main


@unittest.skipUnless(os.name == "posix", "POSIX key custody")
class DevelopmentEvidenceKeyCommandTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.config_root = self.root / "config"
        self.destination = self.config_root / "development-evidence" / "ed25519.key"
        paths = user_paths.UserPaths(self.config_root, self.root / "state")
        patcher = mock.patch.object(
            user_paths, "resolve_user_paths", return_value=paths
        )
        patcher.start()
        self.addCleanup(patcher.stop)

    def run_command(self, *arguments):
        stdout, stderr = io.StringIO(), io.StringIO()
        with mock.patch.dict(os.environ, {"LITAI_NO_SELF_UPDATE": "1"}):
            code = main(["--json", *arguments], stdout=stdout, stderr=stderr)
        return code, stdout.getvalue(), stderr.getvalue()

    def test_creates_one_private_key_and_prints_only_the_public_key(self):
        code, out, err = self.run_command(
            "development-evidence", "key", "create", "--acknowledge-development-key"
        )
        self.assertEqual(code, 0, err)
        envelope = json.loads(out)
        result = envelope["result"]
        self.assertEqual(
            set(result), {"schema", "purpose", "public_key"}, "public output only"
        )
        self.assertEqual(result["purpose"], DEVELOPMENT_EVIDENCE_PURPOSE)
        key = parse_development_evidence_key(self.destination.read_bytes())
        self.assertEqual(result["public_key"], key.public_key.hex())
        private_hex = json.loads(self.destination.read_bytes())["private_key"]
        self.assertNotIn(private_hex, out + err)
        self.assertEqual(self.destination.stat().st_mode & 0o777, 0o600)
        self.assertEqual(self.destination.parent.stat().st_mode & 0o777, 0o700)
        # Nothing else: no configuration, trust policy or revocations.
        self.assertEqual(
            sorted(
                path.relative_to(self.root).as_posix() for path in self.root.rglob("*")
            ),
            [
                "config",
                "config/development-evidence",
                "config/development-evidence/ed25519.key",
            ],
        )

    def test_existing_key_is_refused_and_preserved(self):
        self.run_command(
            "development-evidence", "key", "create", "--acknowledge-development-key"
        )
        before = self.destination.read_bytes()
        code, out, err = self.run_command(
            "development-evidence", "key", "create", "--acknowledge-development-key"
        )
        self.assertNotEqual(code, 0)
        self.assertIn("development_evidence.key_destination_exists", out + err)
        self.assertEqual(self.destination.read_bytes(), before)
        self.assertNotIn(json.loads(before)["private_key"], out + err)

    def test_unconfirmed_creation_is_reported_truthfully_without_secrets(self):
        # Codex witness (codex-key-cli-unconfirmed-6248991cc.json): the final
        # directory fsync and the cleanup unlink fail after the link.
        from literate_ai.adapters import development_evidence_key as owner
        from literate_ai.cli.development_evidence import (
            KEY_CREATE_UNCONFIRMED_MESSAGE,
        )

        real_fsync, real_unlink = os.fsync, os.unlink
        calls = []

        def fsync(descriptor):
            calls.append(descriptor)
            if len(calls) >= 2:
                raise OSError(5, "injected EIO")
            return real_fsync(descriptor)

        def unlink(path, **kwargs):
            if path == "ed25519.key":
                raise OSError(5, "injected EIO")
            return real_unlink(path, **kwargs)

        with (
            mock.patch.object(owner.os, "fsync", fsync),
            mock.patch.object(owner.os, "unlink", unlink),
        ):
            code, out, err = self.run_command(
                "development-evidence",
                "key",
                "create",
                "--acknowledge-development-key",
            )
        self.assertEqual(code, 2)
        self.assertEqual(out, "")
        error = json.loads(err)["error"]
        self.assertEqual(error["code"], "development_evidence.key_create_unconfirmed")
        self.assertEqual(error["message"], KEY_CREATE_UNCONFIRMED_MESSAGE)
        self.assertTrue(self.destination.exists())
        document = json.loads(self.destination.read_bytes())
        for secret in (document["private_key"], document["public_key"]):
            self.assertNotIn(secret, out + err)
        self.assertNotIn(str(self.root), out + err)

    def test_other_refusals_keep_the_not_created_message(self):
        self.destination.parent.mkdir(parents=True, mode=0o700)
        self.destination.parent.parent.chmod(0o700)
        self.destination.write_bytes(b"winner")
        code, _out, err = self.run_command(
            "development-evidence", "key", "create", "--acknowledge-development-key"
        )
        self.assertEqual(code, 2)
        self.assertEqual(
            json.loads(err)["error"]["message"], "development key was not created"
        )

    def test_acknowledgement_is_required_and_no_other_arguments_exist(self):
        for arguments in (
            ("development-evidence", "key", "create"),
            (
                "development-evidence",
                "key",
                "create",
                "--acknowledge-development-key",
                "--force",
            ),
            (
                "development-evidence",
                "key",
                "create",
                "--acknowledge-development-key",
                "--seed",
                "00",
            ),
            (
                "development-evidence",
                "key",
                "create",
                "--acknowledge-development-key",
                "--path",
                str(self.root / "elsewhere.key"),
            ),
            ("development-evidence", "key", "import"),
        ):
            with self.subTest(arguments=arguments):
                code, _out, _err = self.run_command(*arguments)
                self.assertNotEqual(code, 0)
        self.assertFalse(self.config_root.exists())

    def test_non_posix_hosts_are_refused(self):
        import argparse
        import types

        from literate_ai.cli import development_evidence as command
        from literate_ai.cli.errors import CliFailure

        arguments = argparse.Namespace(
            development_evidence_command="key",
            key_command="create",
            acknowledge_development_key=True,
        )
        with mock.patch.object(command, "os", types.SimpleNamespace(name="nt")):
            with self.assertRaises(CliFailure) as raised:
                command.development_evidence_from_args(arguments)
        self.assertEqual(
            raised.exception.code, "development_evidence.platform_unsupported"
        )
        self.assertFalse(self.config_root.exists())


if __name__ == "__main__":
    unittest.main()

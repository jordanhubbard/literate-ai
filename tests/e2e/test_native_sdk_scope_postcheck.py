"""An SDK command scope's postcheck never masks the command's own failure.

Real owned scopes: a real CMake/C SDK is built through the source-build service,
materialized by `prepare_native_sdk_execution`, and a real process runs inside
`command_scope` under a five-minute grant. Only the scope's clock input moves.
"""

from __future__ import annotations

import shutil
import subprocess
import sys
import tempfile
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path

from literate_ai.adapters.lifecycle.standard_local import LocalComponentToolBinding
from literate_ai.adapters.native_sdk_consumer import NativeSdkConsumerInputs
from literate_ai.adapters.native_sdk_execution import prepare_native_sdk_execution
from literate_ai.contracts import canonical_identity
from literate_ai.security import (
    AuthorizationError,
    BuildAuthorization,
    SecurityProfile,
)
from tests.support import (
    fixtures_test_native_sdk_source_build as native_sdk_source_build,
)


class CommandFailed(RuntimeError):
    pass


@unittest.skipUnless(
    shutil.which("cmake") and shutil.which("git"),
    "the real SDK scope needs git and CMake",
)
class NativeSdkScopePostcheckTests(unittest.TestCase):
    def setUp(self) -> None:
        fixture = native_sdk_source_build.NativeSdkSourceBuildTests()
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        service = fixture.service()
        service.build()
        snapshot = fixture.snapshot
        self.inputs = NativeSdkConsumerInputs(snapshot=snapshot, services=(service,))
        [self.node] = [
            node
            for node in snapshot.authority.lock.nodes
            if node.revision.repository_sources
        ]
        self.now = datetime.now(UTC)
        parent = Path(tempfile.mkdtemp(prefix="sdk-scope-"))
        self.addCleanup(shutil.rmtree, parent)
        self.parent = parent
        self.tool = LocalComponentToolBinding(
            str(Path(sys.executable).resolve(strict=True))
        )

    def clock(self) -> datetime:
        return self.now

    def authorize(self, request, runtime_identity):
        return BuildAuthorization(
            authorization_id="scope-postcheck-control",
            classification_digest=runtime_identity.uri,
            request_digest=canonical_identity(request.to_dict()).uri,
            effective_revision_digest=self.node.revision.identity.uri,
            actor="scope-postcheck-control",
            reason="exercise the real SDK command scope",
            profile=SecurityProfile.CONSTRAINED,
            privileges=request.requested_privileges,
            issued_at=self.now,
            expires_at=self.now + timedelta(minutes=5),
        )

    def scope(self, execution):
        return execution.command_scope(
            (*self.tool.command, "-c", "pass"),
            tool=self.tool,
            cwd=self.parent,
            environment={},
            source_identity=canonical_identity({"control": "source"}),
            phase="execute",
            command_identity=canonical_identity({"control": "command"}),
            command_contract_identity=canonical_identity({"control": "contract"}),
            authorize=self.authorize,
            clock=self.clock,
            record=canonical_identity,
        )

    def run_scope(self, *, expire: bool, fail: bool):
        with prepare_native_sdk_execution(
            self.inputs,
            self.node.revision.identity,
            target=self.node.target_flavor_selection.identity,
            parent=self.parent,
        ) as execution:
            with self.scope(execution) as scope:
                completed = subprocess.run(
                    scope.argv, cwd=self.parent, capture_output=True, check=False
                )
                self.assertEqual(completed.returncode, 0, completed.stderr)
                if expire:
                    self.now += timedelta(minutes=6)
                if fail:
                    raise CommandFailed("the command itself failed")
            return scope

    def test_valid_scope_completes_with_evidence(self):
        scope = self.run_scope(expire=False, fail=False)
        self.assertIsNotNone(scope.evidence_identity)

    def test_postcheck_failure_alone_refuses_success(self):
        with self.assertRaises(AuthorizationError) as refused:
            self.run_scope(expire=True, fail=False)
        self.assertEqual(refused.exception.code, "security.authorization_expired")
        self.assertIn("scope-postcheck-control", refused.exception.detail)

    def test_command_failure_stays_primary_with_postcheck_evidence(self):
        with self.assertRaises(CommandFailed) as raised:
            self.run_scope(expire=True, fail=True)
        [secondary] = raised.exception.sdk_scope_postcheck_failures
        self.assertIsInstance(secondary, AuthorizationError)
        self.assertEqual(secondary.code, "security.authorization_expired")
        self.assertTrue(
            any(
                "security.authorization_expired" in note
                for note in raised.exception.__notes__
            )
        )

    def test_command_failure_without_postcheck_failure_is_unchanged(self):
        with self.assertRaises(CommandFailed) as raised:
            self.run_scope(expire=False, fail=True)
        self.assertFalse(hasattr(raised.exception, "sdk_scope_postcheck_failures"))


if __name__ == "__main__":
    unittest.main()

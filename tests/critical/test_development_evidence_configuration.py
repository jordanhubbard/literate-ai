"""Opt-in development-evidence configuration: absent is fresh, present is exact."""

from __future__ import annotations

import json
import os
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from unittest import mock

from literate_ai.adapters import development_evidence_configuration as configuration
from literate_ai.adapters.development_evidence_configuration import (
    DevelopmentEvidenceConfigurationError,
)
from literate_ai.adapters.development_evidence_key import (
    development_evidence_key_document,
)
from literate_ai.contracts.identity import ContentIdentity, canonical_identity
from literate_ai.contracts.worker_telemetry_authorization import WorkerTelemetryScope
from literate_ai.security.evidence import Ed25519EvidenceSigner, EvidenceRevocations
from tests.support.development_evidence_fixtures import (
    REPOSITORY_MANIFEST,
    DevelopmentEvidenceInputs,
    development_policy,
    write_private,
    write_release_policy,
)

_WORKFLOW = canonical_identity("consumer-contract")
_TARGET = canonical_identity("supported-runtime")


def _scope(worker_key: bytes, controller_key: bytes) -> WorkerTelemetryScope:
    identity = canonical_identity("telemetry")
    return WorkerTelemetryScope(
        "worker-a",
        identity,
        identity,
        identity,
        controller_key.hex(),
        worker_key.hex(),
        (identity,),
        False,
        0,
        1000,
        1000,
        1000,
        False,
        1000,
        1,
    )


@unittest.skipUnless(os.name == "posix", "POSIX key custody")
class DevelopmentEvidenceConfigurationTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.inputs = DevelopmentEvidenceInputs(
            self.root, workflow=_WORKFLOW, target=_TARGET
        )

    def assertRefused(self, code, role="producer", **changes):
        with self.assertRaises(DevelopmentEvidenceConfigurationError) as raised:
            self.inputs.load(role, **changes)
        self.assertEqual(raised.exception.code, "development_evidence." + code)

    def test_absent_or_disabled_or_unlisted_configuration_is_fresh(self):
        self.inputs.path.unlink()
        self.assertIsNone(self.inputs.load())
        self.inputs.write(enabled=False)
        self.assertIsNone(self.inputs.load())
        del self.inputs.document["enabled"]
        self.inputs.write()
        self.assertIsNone(self.inputs.load())
        self.inputs.write(enabled=True, projects=["another-project"])
        self.assertIsNone(self.inputs.load())

    def test_loading_creates_nothing(self):
        before = sorted(str(path) for path in self.root.rglob("*"))
        self.inputs.load()
        self.inputs.load("consumer")
        self.assertEqual(before, sorted(str(path) for path in self.root.rglob("*")))
        self.assertFalse(self.inputs.store_root.exists())
        self.assertFalse(self.inputs.index_root.exists())

    def test_default_location_is_the_user_configuration_root(self):
        with self.inputs.patched_user_paths():
            self.assertEqual(
                configuration.development_evidence_configuration_path(),
                self.inputs.path,
            )
            held = configuration.load_development_evidence_configuration(
                role="consumer",
                project_id=self.inputs.project_id,
                project_root=self.inputs.project_root,
                workflow=_WORKFLOW,
                target=_TARGET,
            )
        self.assertIsNotNone(held)

    def test_producer_holds_signer_and_consumer_only_validates_the_key(self):
        producer = self.inputs.load()
        self.assertEqual(producer.signer.public_key, self.inputs.signer.public_key)
        self.assertTrue(producer.key_purpose_validated)
        self.assertEqual(producer.policy, self.inputs.policy)
        self.assertEqual(producer.revocations, self.inputs.revocations)
        self.assertEqual(producer.store_root, self.inputs.store_root)
        consumer = self.inputs.load("consumer")
        self.assertIsNone(consumer.signer)
        self.assertTrue(consumer.key_purpose_validated)
        self.inputs.key_path.unlink()
        self.assertRefused("configuration_unavailable", role="consumer")
        self.assertRefused("configuration_unavailable")

    def test_purpose_scope_and_storage_location_are_exact(self):
        self.inputs.write(purpose="release")
        self.assertRefused("purpose_invalid")
        self.inputs.write(purpose=configuration.DEVELOPMENT_EVIDENCE_PURPOSE)
        self.inputs.write(issuer="someone-else")
        self.assertRefused("scope_invalid")
        self.inputs.write(issuer=configuration.DEVELOPMENT_EVIDENCE_ISSUER)
        self.inputs.write(store_root=str(self.root / "elsewhere"))
        self.assertRefused("storage_location_invalid")
        self.inputs.write(store_root=str(self.inputs.store_root))
        self.inputs.write(trust_policy="relative.json")
        self.assertRefused("configuration_invalid")

    def test_unknown_or_missing_fields_refuse(self):
        self.inputs.write(extra=True)
        self.assertRefused("configuration_unavailable")
        del self.inputs.document["extra"]
        del self.inputs.document["telemetry_scopes"]
        self.inputs.write()
        self.assertRefused("configuration_unavailable")

    def test_trust_policy_must_be_scoped_to_this_consumer_only(self):
        key = self.inputs.signer.public_key
        for policy in (
            development_policy(
                key, workflow=canonical_identity("other"), target=_TARGET
            ),
            development_policy(key, workflow=_WORKFLOW, target=canonical_identity("x")),
            development_policy(
                key, project_id="other", workflow=_WORKFLOW, target=_TARGET
            ),
        ):
            with self.subTest(policy=policy.identity):
                self.inputs.write_policy(policy)
                self.assertRefused("trust_policy_scope_invalid")
        policy = development_policy(key, workflow=_WORKFLOW, target=_TARGET)
        rule = replace(policy.signers[0], issuer="other")
        self.inputs.write_policy(replace(policy, signers=(rule,)))
        self.assertRefused("trust_policy_scope_invalid")

    def test_producer_key_must_be_the_trusted_key(self):
        stranger = Ed25519EvidenceSigner(bytes(range(1, 33)))
        self.inputs.write_policy(
            development_policy(stranger.public_key, workflow=_WORKFLOW, target=_TARGET)
        )
        self.assertRefused("private_key_untrusted")
        self.assertRefused("private_key_untrusted", role="consumer")
        write_private(self.inputs.key_path, b"short")
        self.assertRefused("key_document_invalid")

    def test_raw_seed_key_files_are_refused_for_both_roles(self):
        write_private(self.inputs.key_path, bytes(range(32)))
        self.assertRefused("key_raw_seed_refused")
        self.assertRefused("key_raw_seed_refused", role="consumer")

    def test_private_input_guard_applies_to_configuration_key_and_policy(self):
        for path in (self.inputs.path, self.inputs.key_path, self.inputs.policy_path):
            with self.subTest(path=path.name):
                path.chmod(0o640)
                self.assertRefused("private_input_unsafe")
                path.chmod(0o600)
        self.inputs.revocations_path.chmod(0o664)
        self.assertRefused("private_input_unsafe")

    def test_telemetry_keys_are_isolated(self):
        key = self.inputs.signer.public_key
        other = Ed25519EvidenceSigner(bytes(range(2, 34))).public_key
        scope_path = self.inputs.config_root / "telemetry" / "scope.json"
        for worker, controller in ((key, other), (other, key)):
            with self.subTest(worker=worker == key):
                write_private(
                    scope_path,
                    json.dumps(_scope(worker, controller).to_dict()).encode(),
                    mode=0o644,
                )
                self.inputs.write(telemetry_scopes=[str(scope_path)])
                self.assertRefused("telemetry_key_reused")
        third = Ed25519EvidenceSigner(bytes(range(4, 36))).public_key
        write_private(
            scope_path, json.dumps(_scope(other, third).to_dict()).encode(), mode=0o644
        )
        self.assertIsNotNone(self.inputs.load())

    def test_release_receipt_signer_keys_are_isolated(self):
        key = self.inputs.signer.public_key
        other = Ed25519EvidenceSigner(bytes(range(5, 37))).public_key
        root = self.inputs.project_root
        write_release_policy(root, (key,))
        self.assertRefused("release_key_reused")
        write_release_policy(root, (other,))
        self.assertIsNotNone(self.inputs.load())
        with mock.patch.object(
            configuration,
            "capture_release_signer_isolation",
            side_effect=ValueError("release policy unreadable"),
        ):
            self.assertRefused("configuration_unavailable")

    def held_then(self, mutate):
        held = self.inputs.load()
        held.require_unchanged()
        mutate()
        with self.assertRaises(DevelopmentEvidenceConfigurationError) as raised:
            held.require_unchanged()
        self.assertEqual(
            raised.exception.code, "development_evidence.configuration_changed"
        )

    def test_release_policy_appearing_after_load_fails_the_held_guard(self):
        # Codex witness (codex-config-isolation-2401325a9.json): load with no
        # release policy, then a real policy trusting the same key appears.
        root = self.inputs.project_root
        key = self.inputs.signer.public_key
        self.held_then(lambda: write_release_policy(root, (key,)))
        self.assertRefused("release_key_reused")
        for path in (root / "literate.release.json", root / "verification"):
            if path.is_dir():
                for child in path.iterdir():
                    child.unlink()
                path.rmdir()
            else:
                path.unlink()
        (root / "litai").mkdir()
        (root / "litai" / "literate.project.json").write_bytes(
            REPOSITORY_MANIFEST.read_bytes()
        )
        self.held_then(lambda: write_release_policy(root, (key,), contained=True))

    def test_release_policy_or_trust_changes_and_removal_fail_the_held_guard(self):
        root = self.inputs.project_root
        key = self.inputs.signer.public_key
        other = Ed25519EvidenceSigner(bytes(range(5, 37))).public_key
        third = Ed25519EvidenceSigner(bytes(range(6, 38))).public_key
        policy, trust = write_release_policy(root, (other,))
        self.held_then(lambda: write_release_policy(root, (other, key)))
        write_release_policy(root, (other,))
        self.held_then(lambda: trust.write_bytes(trust.read_bytes() + b" "))
        write_release_policy(root, (other,))
        self.held_then(lambda: write_release_policy(root, (third,)))
        write_release_policy(root, (other,))
        self.held_then(policy.unlink)
        write_release_policy(root, (other,))
        self.held_then(trust.unlink)

    def test_symlinked_release_placement_refuses_and_fails_the_held_guard(self):
        root = self.inputs.project_root
        elsewhere = self.root / "elsewhere"
        elsewhere.mkdir()
        (root / "litai").symlink_to(elsewhere, target_is_directory=True)
        self.assertRefused("configuration_unavailable")
        (root / "litai").unlink()
        self.held_then(
            lambda: (root / "litai").symlink_to(elsewhere, target_is_directory=True)
        )
        (root / "litai").unlink()
        policy, _trust = write_release_policy(
            elsewhere, (Ed25519EvidenceSigner(bytes(range(5, 37))).public_key,)
        )
        self.held_then(lambda: (root / "literate.release.json").symlink_to(policy))

    def test_telemetry_isolation_is_limited_to_declared_scopes(self):
        # No host inventory of telemetry configurations exists; an undeclared
        # scope reusing the key is the stated residual, not a silent claim.
        scope_path = self.inputs.config_root / "telemetry" / "scope.json"
        key = self.inputs.signer.public_key
        other = Ed25519EvidenceSigner(bytes(range(2, 34))).public_key
        write_private(
            scope_path, json.dumps(_scope(key, other).to_dict()).encode(), mode=0o644
        )
        self.assertIsNotNone(self.inputs.load())
        self.inputs.write(telemetry_scopes=[str(scope_path)])
        self.assertRefused("telemetry_key_reused")
        self.assertIn("residual", configuration.__doc__)
        self.assertIn("No host\ninventory", configuration.__doc__)
        third = Ed25519EvidenceSigner(bytes(range(4, 36))).public_key
        write_private(
            scope_path, json.dumps(_scope(other, third).to_dict()).encode(), mode=0o644
        )
        self.held_then(
            lambda: write_private(
                scope_path,
                json.dumps(_scope(key, third).to_dict()).encode(),
                mode=0o644,
            )
        )

    def test_require_unchanged_detects_each_held_input(self):
        for mutate in (
            lambda: self.inputs.write(projects=[self.inputs.project_id, "b"]),
            lambda: self.inputs.write_revocations(
                EvidenceRevocations(1, 10**10, (), (), ())
            ),
            lambda: self.inputs.write_policy(
                development_policy(
                    self.inputs.signer.public_key,
                    workflow=_WORKFLOW,
                    target=_TARGET,
                    maximum_run_age_seconds=5,
                )
            ),
            lambda: write_private(
                self.inputs.key_path,
                development_evidence_key_document(bytes(range(3, 35))),
            ),
            lambda: self.inputs.key_path.chmod(0o400),
        ):
            with self.subTest(mutate=mutate):
                inputs = DevelopmentEvidenceInputs(
                    self.root / str(id(mutate)), workflow=_WORKFLOW, target=_TARGET
                )
                self.inputs = inputs
                held = inputs.load()
                held.require_unchanged()
                mutate()
                with self.assertRaises(DevelopmentEvidenceConfigurationError) as raised:
                    held.require_unchanged()
                self.assertEqual(
                    raised.exception.code, "development_evidence.configuration_changed"
                )

    def test_held_configuration_is_not_copyable_or_restorable(self):
        import copy
        import pickle

        held = self.inputs.load()
        for operation in (copy.copy, copy.deepcopy, pickle.dumps):
            with self.assertRaises(DevelopmentEvidenceConfigurationError):
                operation(held)

    def test_invalid_role_or_identities_refuse(self):
        self.assertRefused("configuration_invalid", role="release")
        with self.assertRaises(DevelopmentEvidenceConfigurationError):
            self.inputs.load(workflow="sha256:" + "0" * 64)
        self.assertIsInstance(_WORKFLOW, ContentIdentity)


if __name__ == "__main__":
    unittest.main()

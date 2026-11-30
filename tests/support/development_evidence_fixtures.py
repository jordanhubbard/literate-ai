"""Test-only development-evidence operator inputs under a temporary user root.

Nothing here touches the real user configuration or creates a real key: every
file lives below a caller-owned temporary directory, and the key is a fixed test
seed. ``patched_user_paths`` points the reader at that directory only.
"""

from __future__ import annotations

import json
from contextlib import contextmanager
from pathlib import Path
from unittest import mock

from literate_ai.adapters import development_evidence_configuration as configuration
from literate_ai.adapters.user_paths import UserPaths
from literate_ai.security.evidence import (
    DerivationRun,
    Ed25519EvidenceSigner,
    EvidenceLocator,
    EvidenceRevocations,
    EvidenceSignerRule,
    EvidenceTrustPolicy,
)

TEST_PROJECT_ID = "example-project"
TEST_SEED = bytes(range(32))


def write_private(path: Path, content: bytes, *, mode: int = 0o600) -> Path:
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    path.parent.chmod(0o700)
    path.write_bytes(content)
    path.chmod(mode)
    return path


def development_policy(
    public_key: bytes,
    *,
    project_id=TEST_PROJECT_ID,
    workflow,
    target,
    valid_from=0,
    valid_until=10**10,
    maximum_run_age_seconds=1000,
    maximum_run_duration_seconds=100,
    maximum_clock_skew_seconds=5,
    minimum_retention_seconds=100,
) -> EvidenceTrustPolicy:
    return EvidenceTrustPolicy(
        (
            EvidenceSignerRule(
                public_key,
                configuration.DEVELOPMENT_EVIDENCE_ISSUER,
                (configuration.DEVELOPMENT_EVIDENCE_REPOSITORY_PREFIX + project_id,),
                (workflow,),
                (target,),
                tuple(sorted((DerivationRun.SCHEMA, EvidenceLocator.SCHEMA))),
                (configuration.DEVELOPMENT_EVIDENCE_STORE_ID,),
                valid_from,
                valid_until,
            ),
        ),
        1,
        maximum_run_age_seconds,
        maximum_run_duration_seconds,
        maximum_clock_skew_seconds,
        10**9,
        minimum_retention_seconds,
    )


class DevelopmentEvidenceInputs:
    """One complete opt-in configuration below ``root``; fields are editable."""

    def __init__(
        self,
        root: Path,
        *,
        workflow,
        target,
        seed: bytes = TEST_SEED,
        project_id: str = TEST_PROJECT_ID,
        policy: EvidenceTrustPolicy | None = None,
        revocations: EvidenceRevocations | None = None,
    ):
        self.root = Path(root)
        self.config_root = self.root / "config"
        self.state_root = self.root / "state"
        self.project_root = self.root / "project"
        self.project_root.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.project_id = project_id
        self.workflow = workflow
        self.target = target
        self.signer = Ed25519EvidenceSigner(seed)
        directory = self.config_root / "development-evidence"
        self.key_path = write_private(directory / "ed25519.key", seed)
        self.policy_path = directory / "trust-policy.json"
        self.revocations_path = directory / "revocations.json"
        self.path = self.config_root / "development-evidence.json"
        self.write_policy(
            policy
            or development_policy(
                self.signer.public_key,
                project_id=project_id,
                workflow=workflow,
                target=target,
            )
        )
        self.write_revocations(
            revocations or EvidenceRevocations(0, 10**10, (), (), ())
        )
        base = self.state_root / "development-evidence" / project_id
        self.store_root = base / "cas"
        self.index_root = base / "index"
        self.document = {
            "schema": configuration.DEVELOPMENT_EVIDENCE_CONFIGURATION_SCHEMA,
            "enabled": True,
            "purpose": configuration.DEVELOPMENT_EVIDENCE_PURPOSE,
            "projects": [project_id],
            "private_key": str(self.key_path),
            "trust_policy": str(self.policy_path),
            "revocations": str(self.revocations_path),
            "store_root": str(self.store_root),
            "index_root": str(self.index_root),
            "store_id": configuration.DEVELOPMENT_EVIDENCE_STORE_ID,
            "issuer": configuration.DEVELOPMENT_EVIDENCE_ISSUER,
            "repository": configuration.DEVELOPMENT_EVIDENCE_REPOSITORY_PREFIX
            + project_id,
            "telemetry_scopes": [],
        }
        self.write()

    def write(self, **changes):
        self.document.update(changes)
        write_private(self.path, json.dumps(self.document).encode())

    def write_policy(self, policy: EvidenceTrustPolicy):
        self.policy = policy
        write_private(self.policy_path, json.dumps(policy.to_dict()).encode())

    def write_revocations(self, revocations: EvidenceRevocations):
        self.revocations = revocations
        write_private(
            self.revocations_path,
            json.dumps(revocations.to_dict()).encode(),
            mode=0o644,
        )

    @contextmanager
    def patched_user_paths(self):
        paths = UserPaths(self.config_root, self.state_root)
        with mock.patch.object(configuration, "resolve_user_paths", return_value=paths):
            yield

    def load(self, role="producer", **changes):
        arguments = dict(
            role=role,
            project_id=self.project_id,
            project_root=self.project_root,
            workflow=self.workflow,
            target=self.target,
            path=self.path,
        )
        arguments.update(changes)
        with self.patched_user_paths():
            return configuration.load_development_evidence_configuration(**arguments)

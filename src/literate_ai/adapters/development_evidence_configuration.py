"""Opt-in, purpose-scoped same-operator development-evidence configuration.

This reader never creates, generates or activates anything. An absent file, or one
without ``"enabled": true``, or one that does not name the project, means fresh
execution: the reader returns ``None``. Every present input is read through the
shared private-input guard and held as exact bytes; ``require_unchanged`` later
re-observes those owned inputs locally and calls nothing else.

The trust this configures is same-operator development reuse for one consumer
contract only. It never satisfies release, package or ``CurrentEvidenceMap``
acceptance, and its key must differ from every declared worker-telemetry scope
key and every release receipt signer of the project. The roadmap-unit consumer
that would use it is inactive (see ADR 0078).
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from pathlib import Path

from literate_ai.contracts._validation import contract_fields, string_value
from literate_ai.contracts.identity import ContentIdentity, canonical_identity
from literate_ai.contracts.worker_telemetry_authorization import WorkerTelemetryScope
from literate_ai.projects import PinnedInputClosure
from literate_ai.security.evidence.ed25519 import Ed25519EvidenceSigner
from literate_ai.security.evidence.records import DerivationRun, EvidenceLocator
from literate_ai.security.evidence.trust import EvidenceRevocations, EvidenceTrustPolicy

from .private_inputs import PrivateInputUnsafeError, private_input_guard
from .release_evidence import release_evidence_signer_public_keys
from .user_paths import _project_directory, resolve_user_paths

DEVELOPMENT_EVIDENCE_CONFIGURATION_SCHEMA = (
    "literate-ai/development-evidence-configuration@1"
)
DEVELOPMENT_EVIDENCE_PURPOSE = "roadmap-unit-development-reuse"
DEVELOPMENT_EVIDENCE_ISSUER = "literate-ai-local-development"
DEVELOPMENT_EVIDENCE_STORE_ID = "literate-ai-local-dev"
DEVELOPMENT_EVIDENCE_REPOSITORY_PREFIX = "literate-ai-local-dev:"
DEVELOPMENT_EVIDENCE_ROLES = ("consumer", "producer")
_MAXIMUM_CONFIGURATION_BYTES = 64 * 1024
_MAXIMUM_DOCUMENT_BYTES = 1024 * 1024
_MAXIMUM_TELEMETRY_SCOPES = 64


class DevelopmentEvidenceConfigurationError(ValueError):
    """Present configuration that is unsafe, invalid, changed or not isolated."""

    def __init__(self, code: str):
        self.code = "development_evidence." + code
        super().__init__(self.code)


def _refuse(code: str = "configuration_invalid"):
    raise DevelopmentEvidenceConfigurationError(code)


def development_evidence_configuration_path() -> Path:
    return Path(resolve_user_paths().config_root) / "development-evidence.json"


def _pairs(items):
    result = {}
    for key, value in items:
        if key in result:
            _refuse()
        result[key] = value
    return result


def _decode(raw: bytes):
    try:
        return json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=_pairs,
            parse_constant=lambda _value: _refuse(),
        )
    except DevelopmentEvidenceConfigurationError:
        raise
    except (ValueError, UnicodeError, RecursionError):
        _refuse()


def _path(value: object) -> Path:
    text = string_value(value, "DevelopmentEvidenceConfiguration.path")
    path = Path(text)
    if not path.is_absolute() or "\0" in text or ".." in path.parts:
        _refuse()
    return path


@dataclass(frozen=True, slots=True, repr=False)
class HeldDevelopmentEvidenceConfiguration:
    """Exact configuration, trust and revocation inputs held for one operation.

    This in-memory value is not a grant. ``signer`` is present only for the
    producer role. ``require_unchanged`` re-observes only these owned inputs.
    """

    role: str
    project_id: str
    repository: str
    issuer: str
    store_id: str
    store_root: Path
    index_root: Path
    workflow: ContentIdentity
    target: ContentIdentity
    policy: EvidenceTrustPolicy
    revocations: EvidenceRevocations
    configuration_identity: ContentIdentity
    signer: Ed25519EvidenceSigner | None = field(repr=False)
    _inputs: PinnedInputClosure = field(repr=False)
    _guards: tuple = field(repr=False)

    def require_unchanged(self) -> None:
        try:
            for path, private, expected in self._guards:
                if private_input_guard(path, private=private) != expected:
                    _refuse("configuration_changed")
            self._inputs.require_unchanged()
            for path, private, expected in self._guards:
                if private_input_guard(path, private=private) != expected:
                    _refuse("configuration_changed")
        except DevelopmentEvidenceConfigurationError:
            raise
        except (OSError, ValueError, RuntimeError):
            _refuse("configuration_changed")

    def __copy__(self):
        _refuse("configuration_not_copyable")

    def __deepcopy__(self, memo):
        _refuse("configuration_not_copyable")

    def __reduce__(self):
        _refuse("configuration_not_restorable")


def _require_policy(policy, *, repository, workflow, target):
    if policy.minimum_signatures != 1 or len(policy.signers) != 1:
        _refuse("trust_policy_scope_invalid")
    (rule,) = policy.signers
    if (
        rule.issuer != DEVELOPMENT_EVIDENCE_ISSUER
        or rule.repositories != (repository,)
        or rule.workflows != (workflow,)
        or rule.targets != (target,)
        or rule.predicate_types
        != tuple(sorted((DerivationRun.SCHEMA, EvidenceLocator.SCHEMA)))
        or rule.store_ids != (DEVELOPMENT_EVIDENCE_STORE_ID,)
    ):
        _refuse("trust_policy_scope_invalid")
    return rule


def load_development_evidence_configuration(
    *,
    role: str,
    project_id: str,
    project_root: Path,
    workflow: ContentIdentity,
    target: ContentIdentity,
    path: Path | None = None,
) -> HeldDevelopmentEvidenceConfiguration | None:
    """Read the explicit operator configuration, or return ``None`` for fresh.

    ``workflow`` is the consumer contract identity and ``target`` the supported
    runtime entry; the trust policy must be scoped to exactly them. Nothing is
    created, and no default applies to a missing field.
    """
    if role not in DEVELOPMENT_EVIDENCE_ROLES:
        _refuse()
    if type(workflow) is not ContentIdentity or type(target) is not ContentIdentity:
        _refuse()
    if os.name != "posix":
        return None
    path = development_evidence_configuration_path() if path is None else path
    try:
        path = _path(str(path))
        if not os.path.lexists(path):
            return None
        guards = []
        inputs = PinnedInputClosure(
            maximum_files=4 + _MAXIMUM_TELEMETRY_SCOPES,
            maximum_file_bytes=_MAXIMUM_DOCUMENT_BYTES,
            maximum_total_bytes=8 * _MAXIMUM_DOCUMENT_BYTES,
        )

        def read(selected: Path, label: str, limit: int, *, private: bool) -> bytes:
            before = private_input_guard(selected, private=private)
            part = PinnedInputClosure(
                maximum_files=1, maximum_file_bytes=limit, maximum_total_bytes=limit
            )
            raw = part.pin(selected, boundary=selected.parent, label=label)
            if private_input_guard(selected, private=private) != before:
                _refuse("configuration_changed")
            inputs.include(part)
            guards.append((selected, private, before))
            return raw

        raw = read(path, "configuration", _MAXIMUM_CONFIGURATION_BYTES, private=True)
        decoded = _decode(raw)
        if type(decoded) is not dict or decoded.get("enabled") is not True:
            return None
        value = contract_fields(
            decoded,
            path="DevelopmentEvidenceConfiguration",
            schema_uri=DEVELOPMENT_EVIDENCE_CONFIGURATION_SCHEMA,
            required=frozenset(
                {
                    "enabled",
                    "purpose",
                    "projects",
                    "private_key",
                    "trust_policy",
                    "revocations",
                    "store_root",
                    "index_root",
                    "store_id",
                    "issuer",
                    "repository",
                    "telemetry_scopes",
                }
            ),
        )
        if value["purpose"] != DEVELOPMENT_EVIDENCE_PURPOSE:
            _refuse("purpose_invalid")
        projects = value["projects"]
        if (
            type(projects) is not list
            or not 1 <= len(projects) <= 64
            or any(type(item) is not str or not item for item in projects)
            or len(set(projects)) != len(projects)
        ):
            _refuse()
        if project_id not in projects:
            return None
        repository = DEVELOPMENT_EVIDENCE_REPOSITORY_PREFIX + project_id
        if (
            value["repository"] != repository
            or value["issuer"] != DEVELOPMENT_EVIDENCE_ISSUER
            or value["store_id"] != DEVELOPMENT_EVIDENCE_STORE_ID
        ):
            _refuse("scope_invalid")
        base = (
            Path(resolve_user_paths().state_root)
            / "development-evidence"
            / _project_directory(project_id)
        )
        store_root = _path(value["store_root"])
        index_root = _path(value["index_root"])
        if store_root != base / "cas" or index_root != base / "index":
            _refuse("storage_location_invalid")
        key_path = _path(value["private_key"])
        policy_path = _path(value["trust_policy"])
        revocations_path = _path(value["revocations"])
        scopes = value["telemetry_scopes"]
        if type(scopes) is not list or len(scopes) > _MAXIMUM_TELEMETRY_SCOPES:
            _refuse()
        scope_paths = tuple(_path(item) for item in scopes)
        selected = (path, key_path, policy_path, revocations_path, *scope_paths)
        if len(set(selected)) != len(selected):
            _refuse()
        policy = EvidenceTrustPolicy.from_dict(
            _decode(
                read(policy_path, "trust-policy", _MAXIMUM_DOCUMENT_BYTES, private=True)
            )
        )
        rule = _require_policy(
            policy, repository=repository, workflow=workflow, target=target
        )
        revocations = EvidenceRevocations.from_dict(
            _decode(
                read(
                    revocations_path,
                    "revocations",
                    _MAXIMUM_DOCUMENT_BYTES,
                    private=False,
                )
            )
        )
        isolated = set()
        for index, scope_path in enumerate(scope_paths):
            scope = WorkerTelemetryScope.from_dict(
                _decode(
                    read(
                        scope_path,
                        f"telemetry-scope-{index}",
                        32 * 1024,
                        private=False,
                    )
                )
            )
            isolated.add(bytes.fromhex(scope.worker_public_key))
            isolated.add(bytes.fromhex(scope.controller_public_key))
        if rule.public_key in isolated:
            _refuse("telemetry_key_reused")
        if rule.public_key in release_evidence_signer_public_keys(Path(project_root)):
            _refuse("release_key_reused")
        signer = None
        if role == "producer":
            key = read(key_path, "private-key", 32, private=True)
            if len(key) != 32:
                _refuse("private_key_invalid")
            signer = Ed25519EvidenceSigner(key)
            if signer.public_key != rule.public_key:
                _refuse("private_key_untrusted")
        held = HeldDevelopmentEvidenceConfiguration(
            role,
            project_id,
            repository,
            DEVELOPMENT_EVIDENCE_ISSUER,
            DEVELOPMENT_EVIDENCE_STORE_ID,
            store_root,
            index_root,
            workflow,
            target,
            policy,
            revocations,
            canonical_identity({"configuration": raw.hex()}),
            signer,
            inputs,
            tuple(guards),
        )
        held.require_unchanged()
        return held
    except DevelopmentEvidenceConfigurationError:
        raise
    except PrivateInputUnsafeError:
        _refuse("private_input_unsafe")
    except (OSError, ValueError, TypeError, KeyError, RuntimeError):
        _refuse("configuration_unavailable")


__all__ = [
    "DEVELOPMENT_EVIDENCE_CONFIGURATION_SCHEMA",
    "DEVELOPMENT_EVIDENCE_ISSUER",
    "DEVELOPMENT_EVIDENCE_PURPOSE",
    "DEVELOPMENT_EVIDENCE_REPOSITORY_PREFIX",
    "DEVELOPMENT_EVIDENCE_ROLES",
    "DEVELOPMENT_EVIDENCE_STORE_ID",
    "DevelopmentEvidenceConfigurationError",
    "HeldDevelopmentEvidenceConfiguration",
    "development_evidence_configuration_path",
    "load_development_evidence_configuration",
]

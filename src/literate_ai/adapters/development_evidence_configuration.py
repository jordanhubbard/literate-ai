"""Opt-in, purpose-scoped same-operator development-evidence configuration.

This reader never creates, generates or activates anything. An absent file, or one
without ``"enabled": true``, or one that does not name the project, means fresh
execution: the reader returns ``None``. Every present input is read through the
shared private-input guard and held as exact bytes; ``require_unchanged`` later
re-observes those owned inputs locally and calls nothing else.

The trust this configures is same-operator development reuse for one consumer
contract only. It never satisfies release, package or ``CurrentEvidenceMap``
acceptance. Its key must differ from every release receipt signer of the project;
the release placement, policy and trust bytes (or their absences) behind that
check are captured by the release-evidence owner and held here, so a release
policy that appears or changes afterwards fails ``require_unchanged``.

Telemetry isolation is deliberately narrower and stated as a residual. No host
inventory of worker-telemetry configurations exists: each controller and
receiver is started with an explicit configuration path and nothing records
those paths. This reader therefore cannot prove isolation from every telemetry
key on the host. It refuses only keys in the telemetry scopes the configuration
declares, and holds those scope bytes; an undeclared telemetry configuration
reusing the key is not detected. Closing that needs a telemetry registry, which
does not exist. The roadmap-unit consumer that would use this is inactive (see
ADR 0078).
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
from literate_ai.security.evidence.records import DerivationRun, EvidenceLocator
from literate_ai.security.evidence.trust import EvidenceRevocations, EvidenceTrustPolicy

from .development_evidence_key import (
    DEVELOPMENT_EVIDENCE_PURPOSE,
    DEVELOPMENT_KEY_REPOSITORY_PREFIX,
    DEVELOPMENT_KEY_STORE_ID,
    MAXIMUM_DEVELOPMENT_EVIDENCE_KEY_BYTES,
    DevelopmentEvidenceKeyError,
    PurposeBoundDevelopmentSigner,
    parse_development_evidence_key,
)
from .private_inputs import PrivateInputUnsafeError, private_input_guard
from .release_evidence import (
    DelegatedReleaseSignerIsolation,
    capture_release_signer_isolation,
)
from .user_paths import _project_directory, resolve_user_paths

DEVELOPMENT_EVIDENCE_CONFIGURATION_SCHEMA = (
    "literate-ai/development-evidence-configuration@1"
)
DEVELOPMENT_EVIDENCE_ISSUER = "literate-ai-local-development"
DEVELOPMENT_EVIDENCE_STORE_ID = "literate-ai-local-dev"
DEVELOPMENT_EVIDENCE_REPOSITORY_PREFIX = "literate-ai-local-dev:"
DEVELOPMENT_EVIDENCE_ROLES = ("consumer", "producer")
_MAXIMUM_CONFIGURATION_BYTES = 64 * 1024
_MAXIMUM_DOCUMENT_BYTES = 1024 * 1024
_MAXIMUM_TELEMETRY_SCOPES = 64
# The key owner binds its signer to the same literals (S4d item 4).
if (
    DEVELOPMENT_EVIDENCE_STORE_ID != DEVELOPMENT_KEY_STORE_ID
    or DEVELOPMENT_EVIDENCE_REPOSITORY_PREFIX != DEVELOPMENT_KEY_REPOSITORY_PREFIX
):  # pragma: no cover - a reviewed-constant mismatch is a programming error
    raise RuntimeError("development key scope constants disagree")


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
    # The producer's purpose-bound signer for exactly this scope (S4d item 4).
    signer: PurposeBoundDevelopmentSigner | None = field(repr=False)
    # True only when the held key file is a validated purpose document whose
    # public key is the trusted signer's (see development_evidence_key).
    key_purpose_validated: bool
    _inputs: PinnedInputClosure = field(repr=False)
    _guards: tuple = field(repr=False)
    # S4d-3 (inactive): the reviewed mediated consumer profile the operator
    # named, or None. Selecting it grants nothing; the consumer still checks
    # the reviewed profile table and every owner.
    mediated_profile: str | None = None
    # ADR 0081: the release-signer isolation was captured ONCE by the composed
    # operation, in the phase of the participant that owns those inputs, and
    # is held and re-observed by that operation (never by this value). None for
    # every standalone load, which captures and holds its own isolation.
    delegated_release_isolation: object = field(default=None, repr=False)
    # ADR 0081 (inactive): the composition profile the operator named, or
    # None. Only a DEFINED profile name is accepted; naming one grants
    # nothing: the route also requires it in REVIEWED_COMPOSITION_PROFILES.
    composition_profile: str | None = None

    def require_unchanged(self) -> None:
        if self.delegated_release_isolation is not None:
            # Every trust use re-admits the operation's delegated isolation
            # (in memory; no file). The operation itself re-observes its
            # bytes before every publication and at its final linearization.
            try:
                self.delegated_release_isolation.readmit()
            except ValueError:
                _refuse("release_isolation_invalid")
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


_MAXIMUM_PROFILE_NAME_BYTES = 128


def _mediated_profile(value) -> str | None:
    """The optional profile name: a short printable ASCII name, or None."""

    name = value.get("mediated_profile")
    if name is None:
        return None
    if (
        type(name) is not str
        or not name
        or len(name.encode("utf-8")) > _MAXIMUM_PROFILE_NAME_BYTES
        or not name.isascii()
        or not name.isprintable()
    ):
        _refuse("profile_invalid")
    return name


def _composition_profile(value) -> str | None:
    """The optional composition profile: absent or null is None (canonical).

    Any other value must be exactly one DEFINED composition profile name
    (``contracts.documentation_composition.DEFINED_COMPOSITION_PROFILES``);
    an unknown name, a non-string or an empty string refuses. Defined is not
    reviewed: the route separately requires ``REVIEWED_COMPOSITION_PROFILES``.
    """

    from literate_ai.contracts.documentation_composition import (
        DEFINED_COMPOSITION_PROFILES,
    )

    name = value.get("composition_profile")
    if name is None:
        return None
    if type(name) is not str or name not in DEFINED_COMPOSITION_PROFILES:
        _refuse("composition_profile_invalid")
    return name


def read_development_evidence_composition_profile(
    *, path: Path | None = None
) -> str | None:
    """Route hint ONLY: the operator-named composition profile, or None.

    The same bounded, private-guarded read as the mediated-profile bootstrap.
    It grants no trust and validates no key, policy or scope; every
    participant of a composed operation still loads and validates the full
    configuration under its own contract. ``None`` for no file, a disabled
    configuration, or no ``composition_profile``; an invalid value refuses.
    """

    if os.name != "posix":
        return None
    path = development_evidence_configuration_path() if path is None else path
    try:
        path = _path(str(path))
        if not os.path.lexists(path):
            return None
        before = private_input_guard(path, private=True)
        part = PinnedInputClosure(
            maximum_files=1,
            maximum_file_bytes=_MAXIMUM_CONFIGURATION_BYTES,
            maximum_total_bytes=_MAXIMUM_CONFIGURATION_BYTES,
        )
        raw = part.pin(path, boundary=path.parent, label="configuration")
        if private_input_guard(path, private=True) != before:
            _refuse("configuration_changed")
        decoded = _decode(raw)
        if type(decoded) is not dict or decoded.get("enabled") is not True:
            return None
        return _composition_profile(decoded)
    except DevelopmentEvidenceConfigurationError:
        raise
    except PrivateInputUnsafeError:
        _refuse("private_input_unsafe")
    except (OSError, ValueError, TypeError, KeyError, RuntimeError):
        _refuse("configuration_unavailable")


def read_development_evidence_profile(
    *, path: Path | None = None
) -> tuple[str, ContentIdentity] | None:
    """Bootstrap ONLY: the operator-named mediated profile and the raw identity.

    A bounded read of the same private configuration file, under the same
    private-input guard and byte limit as the full loader; it grants no trust
    and validates no key, policy or scope. ``None`` when there is no enabled
    configuration or no profile. The caller must later load the configuration
    in full (``load_development_evidence_configuration``) and require that its
    ``configuration_identity`` equals the identity returned here, so the name
    used to compute the expected workflow and target is the one the full load
    validated.
    """

    if os.name != "posix":
        return None
    path = development_evidence_configuration_path() if path is None else path
    try:
        path = _path(str(path))
        if not os.path.lexists(path):
            return None
        before = private_input_guard(path, private=True)
        part = PinnedInputClosure(
            maximum_files=1,
            maximum_file_bytes=_MAXIMUM_CONFIGURATION_BYTES,
            maximum_total_bytes=_MAXIMUM_CONFIGURATION_BYTES,
        )
        raw = part.pin(path, boundary=path.parent, label="configuration")
        if private_input_guard(path, private=True) != before:
            _refuse("configuration_changed")
        decoded = _decode(raw)
        if type(decoded) is not dict or decoded.get("enabled") is not True:
            return None
        name = _mediated_profile(decoded)
        if name is None:
            return None
        return name, canonical_identity({"configuration": raw.hex()})
    except DevelopmentEvidenceConfigurationError:
        raise
    except PrivateInputUnsafeError:
        _refuse("private_input_unsafe")
    except (OSError, ValueError, TypeError, KeyError, RuntimeError):
        _refuse("configuration_unavailable")


def load_development_evidence_configuration(
    *,
    role: str,
    project_id: str,
    project_root: Path,
    workflow: ContentIdentity,
    target: ContentIdentity,
    path: Path | None = None,
    release_isolation: DelegatedReleaseSignerIsolation | None = None,
) -> HeldDevelopmentEvidenceConfiguration | None:
    """Read the explicit operator configuration, or return ``None`` for fresh.

    ``workflow`` is the consumer contract identity and ``target`` the supported
    runtime entry; the trust policy must be scoped to exactly them. Nothing is
    created, and no default applies to a missing field.

    ``release_isolation`` (ADR 0081, composed operation only) is the ONE
    release-signer isolation the operation captured for exactly this project
    root, in the phase of the participant that owns the release inputs. The
    key is compared with it exactly as with a fresh capture, but this load
    neither re-captures nor holds it: the operation holds that capability and
    re-observes it before every publication and at its final linearization.
    Absent, the load captures and holds its own isolation (unchanged).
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
            maximum_files=4 + _MAXIMUM_TELEMETRY_SCOPES + 8,
            # Captured release inputs keep the release owner's own byte bounds.
            maximum_file_bytes=4 * _MAXIMUM_DOCUMENT_BYTES,
            maximum_total_bytes=32 * _MAXIMUM_DOCUMENT_BYTES,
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
            optional=frozenset({"mediated_profile", "composition_profile"}),
        )
        mediated_profile = _mediated_profile(value)
        composition_profile = _composition_profile(value)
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
        if release_isolation is None:
            release = capture_release_signer_isolation(Path(project_root))
            release_keys = release.public_keys
        else:
            # Original-owner admission of the operation's delegated capture:
            # the exact issued object, its snapshotted facts, this process and
            # thread, and its live operation. Never a caller-built isolation.
            if type(release_isolation) is not DelegatedReleaseSignerIsolation:
                _refuse("release_isolation_invalid")
            try:
                release_keys = release_isolation.admit(Path(project_root))
            except ValueError:
                _refuse("release_isolation_invalid")
        if rule.public_key in release_keys:
            _refuse("release_key_reused")
        if release_isolation is None:
            # Held with every other input: the final guard re-observes the
            # captured release placement, policy and trust bytes, never a live
            # policy read.
            inputs.include(release.closure)
        # Both roles validate and hold the complete purpose document; only the
        # producer keeps a signer. A raw seed file is refused.
        key = parse_development_evidence_key(
            read(
                key_path,
                "private-key",
                MAXIMUM_DEVELOPMENT_EVIDENCE_KEY_BYTES,
                private=True,
            )
        )
        if key.public_key != rule.public_key:
            _refuse("private_key_untrusted")
        signer = (
            key.signer(
                repository=repository,
                workflow=workflow,
                target=target,
                store_id=DEVELOPMENT_EVIDENCE_STORE_ID,
            )
            if role == "producer"
            else None
        )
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
            True,
            inputs,
            tuple(guards),
            mediated_profile,
            release_isolation,
            composition_profile,
        )
        held.require_unchanged()
        return held
    except DevelopmentEvidenceConfigurationError:
        raise
    except DevelopmentEvidenceKeyError as exc:
        _refuse(exc.code.removeprefix("development_evidence."))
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
    "read_development_evidence_composition_profile",
    "read_development_evidence_profile",
]

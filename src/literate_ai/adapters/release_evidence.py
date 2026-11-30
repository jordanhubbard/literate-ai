"""Fresh release receipt authentication from independently pinned policy inputs."""

from __future__ import annotations

import json
import os
import time
from pathlib import Path

from literate_ai.application.current_evidence import verify_current_evidence
from literate_ai.application.evidence_resolution import ConfiguredEvidenceResolver
from literate_ai.contracts import ContentIdentity
from literate_ai.contracts.paths import canonical_relative_posix_path
from literate_ai.projects import PROJECT_FILENAME, PinnedInputClosure, discover_project
from literate_ai.security.evidence.graph import EvidenceVerificationState
from literate_ai.security.evidence.plan import EvidenceVerificationPlan
from literate_ai.security.evidence.records import _name
from literate_ai.security.evidence.trust import EvidenceRevocations, EvidenceTrustPolicy
from literate_ai.test_receipts import _parse_current_map, _read_bounded, _target

from .evidence_storage import (
    FileSystemEvidenceStore,
    HttpsEvidenceStore,
    MonorepoEvidenceStore,
)
from .project_validation import validated_project_authority_identity


def validate_release_evidence_policy(value):
    required = {
        "plan_path",
        "plan_identity",
        "policy_path",
        "policy_identity",
        "revocations_path",
        "bundle_store",
        "stores",
    }
    if not isinstance(value, dict) or not required <= set(value) <= (
        required | {"conformance"}
    ):
        raise ValueError("release evidence policy fields invalid")
    if "conformance" in value:
        from .release_conformance import validate_conformance_owners

        validate_conformance_owners(value["conformance"])
    for key in ("plan_path", "policy_path", "revocations_path", "bundle_store"):
        canonical_relative_posix_path(value[key], label=key)
    for key in ("plan_identity", "policy_identity"):
        ContentIdentity.parse_uri(value[key])
    stores = value["stores"]
    if not isinstance(stores, list) or not 1 <= len(stores) <= 1024:
        raise ValueError("release evidence stores invalid")
    names = set()
    for store in stores:
        if not isinstance(store, dict) or set(store) != {"id", "kind", "location"}:
            raise ValueError("release evidence store fields invalid")
        _name(store["id"])
        if store["id"] in names:
            raise ValueError("release evidence duplicate store")
        names.add(store["id"])
        if store["kind"] == "https":
            HttpsEvidenceStore(store["location"])
        elif store["kind"] in {"filesystem", "monorepo"}:
            canonical_relative_posix_path(store["location"], label="store location")
        else:
            raise ValueError("release evidence store kind invalid")
    return json.loads(json.dumps(value))


def _path(root, relative):
    parts = canonical_relative_posix_path(relative, label="release evidence path").parts
    path = root
    for part in parts:
        path /= part
        if path.is_symlink() or (
            path.exists() and getattr(path.lstat(), "st_file_attributes", 0) & 0x400
        ):
            raise ValueError("release evidence path traverses a symbolic link")
    return path


def _pairs(items):
    result = {}
    for key, value in items:
        if key in result:
            raise ValueError("duplicate release evidence input field")
        result[key] = value
    return result


def _document(path):
    content = _read_bounded(
        path,
        code="release.evidence_input_invalid",
        label="release evidence input",
        maximum_bytes=4 * 1024 * 1024,
    )
    return json.loads(content, object_pairs_hook=_pairs)


def verify_release_current_evidence(root: Path, binding):
    """Reauthenticate the configured map; no stored success flag is consumed."""

    _, checked = _verify_release_current(root, binding)
    return checked.current.identity.uri


def _verify_release_current(root: Path, binding):
    binding = validate_release_evidence_policy(binding)
    project = discover_project(root)
    if project is None:
        raise ValueError("release evidence project missing")
    target = _target(project, create_parent=False)
    if target is None:
        raise ValueError("release evidence receipt unconfigured")
    current = _parse_current_map(
        _read_bounded(
            target,
            code="release.evidence_current_invalid",
            label="current release receipt",
        )
    )
    if current is None:
        raise ValueError("release evidence receipt is unauthenticated")

    def inputs():
        plan = EvidenceVerificationPlan.from_dict(
            _document(_path(root, binding["plan_path"]))
        )
        policy = EvidenceTrustPolicy.from_dict(
            _document(_path(root, binding["policy_path"]))
        )
        if (
            plan.identity.uri != binding["plan_identity"]
            or policy.identity.uri != binding["policy_identity"]
        ):
            raise ValueError("release evidence pinned input changed")
        return plan, policy

    plan, policy = inputs()

    def authority():
        inputs()
        return validated_project_authority_identity(
            root, synchronize_source_intelligence=False
        )

    def state():
        return EvidenceVerificationState(
            int(time.time()),
            EvidenceRevocations.from_dict(
                _document(_path(root, binding["revocations_path"]))
            ),
        )

    stores = {}
    for store in binding["stores"]:
        kind, location = store["kind"], store["location"]
        stores[store["id"]] = (
            HttpsEvidenceStore(location)
            if kind == "https"
            else (
                FileSystemEvidenceStore
                if kind == "filesystem"
                else MonorepoEvidenceStore
            )(_path(root, location))
        )
    checked = verify_current_evidence(
        project,
        current,
        plan=plan,
        policy=policy,
        resolver=ConfiguredEvidenceResolver(stores),
        bundle_store=FileSystemEvidenceStore(_path(root, binding["bundle_store"])),
        current_state=state,
        project_authority=authority,
    )
    fresh = discover_project(root)
    if (
        fresh is None
        or _target(fresh, create_parent=False) != target
        or authority() != plan.project_authority
    ):
        raise ValueError("release evidence project changed")
    if (
        _parse_current_map(
            _read_bounded(
                target,
                code="release.evidence_current_invalid",
                label="current release receipt",
            )
        )
        != current
    ):
        raise ValueError("release evidence current map changed")
    return project, checked


class ReleaseSignerIsolation:
    """Release receipt signer keys captured from held, exact release inputs.

    The closure holds the bytes or proven absence of both project manifest
    placements, both release policy placements, the selected policy and, when an
    authenticated receipt is configured, its pinned trust policy. Every path
    component must be a direct, unlinked directory or file. ``require_unchanged``
    re-observes only those captured inputs; it never reloads or reselects a policy.
    """

    __slots__ = ("public_keys", "_closure")

    def __init__(self, public_keys: frozenset[bytes], closure: PinnedInputClosure):
        self.public_keys = public_keys
        self._closure = closure

    @property
    def closure(self) -> PinnedInputClosure:
        return self._closure

    def require_unchanged(self) -> None:
        self._closure.require_unchanged()


def capture_release_signer_isolation(root: Path) -> ReleaseSignerIsolation:
    """Capture the project's release receipt signer keys and the inputs behind them.

    A project without a release policy, or whose policy names no authenticated
    receipt, trusts no release key; that absence is held too. Placement is
    selected by the release-policy owner and must be one of the held candidates.
    Any unreadable, linked, ambiguous or changed input raises so a caller refusing
    key reuse fails closed.
    """

    from literate_ai.project_releases import (
        RELEASE_POLICY_FILE,
        ReleasePolicy,
        _release_policy_path,
    )

    root = Path(os.path.abspath(root))
    closure = PinnedInputClosure(
        maximum_files=8,
        maximum_file_bytes=4 * 1024 * 1024,
        maximum_total_bytes=16 * 1024 * 1024,
    )
    candidates = {
        root / PROJECT_FILENAME: "project-manifest",
        root / "litai" / PROJECT_FILENAME: "contained-project-manifest",
        root / RELEASE_POLICY_FILE: "release-policy",
        root / "litai" / RELEASE_POLICY_FILE: "contained-release-policy",
    }
    selected = Path(os.path.abspath(_release_policy_path(root)))
    candidates.setdefault(selected, "selected-release-policy")
    contents = {}
    for path, label in candidates.items():
        if os.path.lexists(path):
            contents[path] = closure.pin(path, boundary=root, label=label)
        else:
            closure.pin_absent(path, boundary=root, label=label)
    keys = frozenset()
    raw = contents.get(selected)
    if raw is not None:
        policy = ReleasePolicy.from_dict(
            json.loads(raw.decode("utf-8"), object_pairs_hook=_pairs)
        )
        binding = policy.authenticated_receipt
        if binding is not None:
            binding = validate_release_evidence_policy(binding)
            trust_path = _path(root, binding["policy_path"])
            trust = EvidenceTrustPolicy.from_dict(
                json.loads(
                    closure.pin(
                        trust_path, boundary=root, label="release-trust-policy"
                    ).decode("utf-8"),
                    object_pairs_hook=_pairs,
                )
            )
            if trust.identity.uri != binding["policy_identity"]:
                raise ValueError("release evidence pinned input changed")
            keys = frozenset(rule.public_key for rule in trust.signers)
    closure.require_unchanged()
    if Path(os.path.abspath(_release_policy_path(root))) != selected:
        raise ValueError("release evidence policy placement changed")
    return ReleaseSignerIsolation(keys, closure)


_AUTHORITY_TOKEN = object()


class ReleaseSignedReceiptAuthority:
    """The configured release policy's signed receipt, authenticated on every use.

    It is obtained only from the release policy (``from_release_policy``); there is
    no public constructor taking a caller-supplied binding. ``require_current``
    re-reads the release policy, requires the same policy identity selected at
    construction, and runs the full original verification each time, so a policy,
    revocation, expiry or authority change between two uses refuses the later one.
    """

    __slots__ = ("_policy_identity", "_root")

    def __init_subclass__(cls, **kwargs):
        raise TypeError("ReleaseSignedReceiptAuthority cannot be subclassed")

    def __init__(self, root: Path, policy_identity: str, *, _token=None) -> None:
        if _token is not _AUTHORITY_TOKEN:
            raise TypeError(
                "ReleaseSignedReceiptAuthority comes only from the release policy"
            )
        self._root = root
        self._policy_identity = policy_identity

    @staticmethod
    def _configured(root: Path):
        from literate_ai.project_releases import load_release_policy

        _, policy = load_release_policy(root)
        if policy.authenticated_receipt is None:
            raise ValueError("release evidence receipt policy is not configured")
        return policy

    @classmethod
    def from_release_policy(cls, root: Path) -> ReleaseSignedReceiptAuthority:
        """Select the release policy's reviewed binding; unconfigured refuses."""

        if not isinstance(root, Path):
            raise TypeError("root must be a Path")
        policy = cls._configured(root)
        return cls(root, policy.identity, _token=_AUTHORITY_TOKEN)

    @property
    def policy_identity(self) -> str:
        return self._policy_identity

    def require_current(self):
        """Return ``(LoadedProject, PreparedCurrentEvidence)`` freshly verified now."""

        policy = self._configured(self._root)
        if policy.identity != self._policy_identity:
            raise ValueError("release policy changed since the authority was selected")
        project, checked = _verify_release_current(
            self._root, policy.authenticated_receipt
        )
        if self._configured(self._root).identity != self._policy_identity:
            raise ValueError("release policy changed during evidence verification")
        return project, checked

    def require_sample_conformance(
        self,
        *,
        plan_identity,
        samples,
        standard_variants,
        plan_root,
        issued_roots,
        root_configuration,
    ):
        """Admit the release receipt's sample-conformance binding, freshly.

        The receipt is re-authenticated now; the expectation is derived from the
        project's own configuration and the supplied owners (driver plan, sample
        catalogue, Standard planner, issued root receipts), never from the report.
        """

        from literate_ai.application.sample_conformance_roots import (
            require_sample_conformance_from_owners,
        )
        from literate_ai.contracts.projects import StandardProjectLifecycleDriver

        project, prepared = self.require_current()
        driver = project.definition.lifecycle_driver
        receipt_policy = project.definition.test_receipt_policy
        if receipt_policy is None:
            raise ValueError("the project configures no test receipt policy")
        return require_sample_conformance_from_owners(
            prepared,
            project_id=project.definition.project_id,
            project_authority_identity=prepared.current.project_authority,
            plan_identity=plan_identity,
            receipt_policy=receipt_policy,
            lifecycle_policy_identity=(
                driver.policy_identity
                if type(driver) is StandardProjectLifecycleDriver
                else None
            ),
            samples=samples,
            standard_variants=standard_variants,
            plan_root=plan_root,
            issued_roots=issued_roots,
            root_configuration=root_configuration,
        )

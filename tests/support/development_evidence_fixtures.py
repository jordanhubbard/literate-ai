"""Test-only development-evidence operator inputs under a temporary user root.

Nothing here touches the real user configuration or creates a real key: every
file lives below a caller-owned temporary directory, and the key is a fixed test
seed. ``patched_user_paths`` points the reader at that directory only.
"""

from __future__ import annotations

import json
import time
from contextlib import contextmanager
from pathlib import Path
from unittest import mock

from literate_ai.adapters import development_evidence_configuration as configuration
from literate_ai.adapters.development_evidence_key import (
    development_evidence_key_document,
)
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
        # A purpose-bound key document from a fixed public test seed only.
        self.key_path = write_private(
            directory / "ed25519.key", development_evidence_key_document(seed)
        )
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
            revocations
            or EvidenceRevocations(int(time.time()) - 60, 10**10, (), (), ())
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


# ---------------------------------------------------------------------------
# COMPONENT-ISOLATION DOUBLES (S4a replaced on purpose).
#
# The real path is the S4a/S4c bridge: ``RealBoundUnit`` below, used by
# tests/critical/test_development_evidence_bridge*.py. These doubles remain ONLY
# for tests that deliberately isolate the S4c owner from S4a: exact scripted
# wall-clock and monotonic sequences, publication ordering and interruption,
# storage, competing committers, marker semantics, exception translation, and
# the host stdlib / native-image / runtime-subject drift that cannot be made
# against the real host runtime. They produce documents with the real shapes
# and hold stand-in project, data and image inputs through the real owners.
# Each test module that uses them says so in its docstring.
# ---------------------------------------------------------------------------

import hashlib  # noqa: E402
import shutil  # noqa: E402

from literate_ai.adapters.development_evidence import (  # noqa: E402
    UNIT_COORDINATE,
    UNIT_PIPELINE,
    BoundUnitDocuments,
    DevelopmentEvidenceUnknown,
)
from literate_ai.application.pinned_test_dispatch import (  # noqa: E402
    Pin,
    PinKind,
    pin_closure_identity,
    pin_plan_identity,
)
from literate_ai.contracts import (  # noqa: E402
    ProjectTestEvidence,
    ProjectTestReceipt,
    ProjectTestSummary,
    TestedPinBinding,
    VersionedContentRef,
    canonical_identity,
)
from literate_ai.contracts.identity import canonical_json_bytes  # noqa: E402
from literate_ai.projects import (  # noqa: E402
    PinnedInputClosure,
    ProjectConfigurationStore,
)

REPOSITORY_MANIFEST = Path(__file__).resolve().parents[2] / "literate.project.json"
CONSUMER_CONTRACT = canonical_identity({"fixture": "s4-consumer-contract"})
RUNTIME_TARGET = canonical_identity({"fixture": "supported-runtime-entry"})


def bound_documents(
    *,
    project_revision,
    subject: bytes = b'{"runtime":"semantic-subject"}',
    manifests: bytes = b'{"closures":"semantic-manifests"}',
    journal: bytes | None = b'{"pid":1,"descriptor":3}',
    residuals: frozenset[str] = frozenset(),
    project_id: str = TEST_PROJECT_ID,
) -> BoundUnitDocuments:
    """Deterministic documents whose pin folds S and M, as S4a must."""

    def digest(content: bytes):
        return canonical_identity({"sha256": hashlib.sha256(content).hexdigest()})

    pin = Pin(
        pin_closure_identity(
            kind=PinKind.DOCUMENTATION_AUTHORITY,
            coordinate=UNIT_COORDINATE,
            own_identity=CONSUMER_CONTRACT,
            dependencies=(project_revision, digest(subject), digest(manifests)),
        ),
        PinKind.DOCUMENTATION_AUTHORITY,
        UNIT_COORDINATE,
        UNIT_PIPELINE,
        UNIT_PIPELINE,
        own_identity=CONSUMER_CONTRACT,
    )
    plan = pin_plan_identity(pin)
    binding = TestedPinBinding(
        CONSUMER_CONTRACT,
        "pin",
        pin.identity,
        pin.identity,
        "documentation-authority",
        UNIT_COORDINATE,
        plan,
        project_id,
        project_revision,
        (),
        None,
        None,
        CONSUMER_CONTRACT,
        None,
        None,
        (),
        (),
        "unknown",
    )
    receipt = ProjectTestReceipt(
        project_id,
        project_revision,
        pin.identity,
        VersionedContentRef(
            "test-suite",
            "roadmap-dependencies-unit",
            "1.0.0",
            canonical_identity({"fixture": "suite"}),
        ),
        "passed",
        ProjectTestSummary(total=1, passed=1, failed=0, skipped=0),
        canonical_identity(
            {"contract": CONSUMER_CONTRACT.uri, "pin": pin.identity.uri}
        ),
        tuple(
            sorted(
                (
                    ProjectTestEvidence("lifecycle-plan", plan),
                    ProjectTestEvidence("test-report", digest(subject)),
                    ProjectTestEvidence("test-runner", CONSUMER_CONTRACT),
                    ProjectTestEvidence("tested-pin-binding", binding.identity),
                ),
                key=lambda item: (item.kind, item.identity.uri),
            )
        ),
    )
    return BoundUnitDocuments(
        pin,
        receipt,
        binding,
        canonical_json_bytes(receipt.to_dict()),
        canonical_json_bytes(binding.to_dict()),
        manifests,
        subject,
        journal,
        CONSUMER_CONTRACT,
        RUNTIME_TARGET,
        residuals,
    )


class UnitProject:
    """A real project tree, data file and stand-in held images for the doubles."""

    def __init__(self, root: Path):
        self.root = Path(root)
        self.root.mkdir(mode=0o700, parents=True, exist_ok=True)
        shutil.copyfile(REPOSITORY_MANIFEST, self.root / "literate.project.json")
        self.data = self.root / "roadmap.md"
        self.data.write_bytes(b"# roadmap\n")
        self.runtime = self.root / "runtime"
        self.runtime.mkdir(mode=0o700, exist_ok=True)
        self.stdlib = self.runtime / "os.py"
        self.stdlib.write_bytes(b"# stdlib module bytes\n")
        self.image = self.runtime / "libpython.so"
        self.image.write_bytes(b"\x7fELF native image bytes")
        self.runtime_subject = b'{"runtime":"semantic-subject"}'

    def revision_identity(self):
        return canonical_identity(
            {
                "manifest": hashlib.sha256(
                    (self.root / "literate.project.json").read_bytes()
                ).hexdigest()
            }
        )


class FakeBoundObservation:
    """S4a observation double: holds inputs through the real owners.

    Inside the observation pass it records the project context and snapshot, so
    the real pass close recheck sees manifest drift; it pins data, a stdlib
    module and a native image through ``PinnedInputClosure`` so
    ``require_current`` sees their drift. ``recheck_subject`` compares the
    current runtime subject with the one the pin was derived from.
    """

    def __init__(self, project: UnitProject, documents, *, hooks=None):
        self.project = project
        self.documents = documents
        self.result = "pass"
        self.hooks = hooks or {}
        self.rechecks = 0
        self.current_checks = 0
        ProjectConfigurationStore.context(project.root)
        ProjectConfigurationStore(project.root).read()
        self.closure = PinnedInputClosure()
        for path, label in (
            (project.data, "data"),
            (project.stdlib, "stdlib"),
            (project.image, "native-image"),
        ):
            self.closure.pin(path, boundary=project.root, label=label)
        self.closure.pin_absent(
            project.root / "litai", boundary=project.root, label="layout-absence"
        )
        self.subject = project.runtime_subject

    def recheck_subject(self, *, deadline) -> None:
        self.rechecks += 1
        deadline.remaining()
        self.hooks.get("recheck_subject", lambda: None)()
        if self.project.runtime_subject != self.subject:
            raise DevelopmentEvidenceUnknown("subject_changed")

    def require_current(self) -> None:
        self.current_checks += 1
        self.closure.require_unchanged()


class UnitDoubles:
    """Observer and runner callables standing in for S4a entry points."""

    def __init__(
        self, project: UnitProject, *, journal=b'{"pid":1}', residuals=frozenset()
    ):
        self.project = project
        self.journal = journal
        self.residuals = residuals
        self.runs = 0
        self.observations = 0
        self.hooks = {}
        self.last = None

    def documents(self, journal):
        return bound_documents(
            project_revision=self.project.revision_identity(),
            subject=self.project.runtime_subject,
            journal=journal,
            residuals=self.residuals,
        )

    def run_unit(self, deadline, handoff=None):
        """Actual fresh execution of the unit (S4a run_bound_roadmap_unit)."""
        deadline.remaining()
        self.runs += 1
        self.hooks.get("run_unit", lambda: None)()
        self.last = FakeBoundObservation(
            self.project, self.documents(self.journal), hooks=self.hooks
        )
        return self.last

    def observe(self, deadline, handoff=None):
        """Consumer observation (S4a probe) collected before the pin is frozen."""
        deadline.remaining()
        self.observations += 1
        self.hooks.get("observe", lambda: None)()
        self.last = FakeBoundObservation(
            self.project, self.documents(None), hooks=self.hooks
        )
        return self.last


REPOSITORY_RELEASE_POLICY = REPOSITORY_MANIFEST.parent / "literate.release.json"


def write_release_policy(
    project_root: Path, public_keys: tuple[bytes, ...], *, contained: bool = False
) -> tuple[Path, Path]:
    """A real release policy whose authenticated receipt trusts ``public_keys``.

    Uses this repository's release policy plus an ``authenticated_receipt``
    binding to a pinned trust document under the project root; test seeds only.
    """
    from literate_ai.security.evidence import EvidenceSignerRule, EvidenceTrustPolicy

    base = Path(project_root) / ("litai" if contained else "")
    trust = EvidenceTrustPolicy(
        tuple(
            sorted(
                (
                    EvidenceSignerRule(
                        key,
                        "release:test",
                        ("release:repository",),
                        (canonical_identity({"fixture": "release-workflow"}),),
                        (canonical_identity({"fixture": "release-target"}),),
                        (DerivationRun.SCHEMA,),
                        (),
                        0,
                        10**10,
                    )
                    for key in public_keys
                ),
                key=lambda rule: rule.key_identity.uri,
            )
        ),
        1,
        1000,
        100,
        5,
        10**9,
        100,
    )
    trust_path = Path(project_root) / "verification" / "release-trust.json"
    trust_path.parent.mkdir(parents=True, exist_ok=True)
    trust_path.write_bytes(json.dumps(trust.to_dict()).encode())
    policy = json.loads(REPOSITORY_RELEASE_POLICY.read_bytes())
    policy["authenticated_receipt"] = {
        "plan_path": "verification/release-plan.json",
        "plan_identity": canonical_identity({"fixture": "plan"}).uri,
        "policy_path": "verification/release-trust.json",
        "policy_identity": trust.identity.uri,
        "revocations_path": "verification/release-revocations.json",
        "bundle_store": "verification/bundles",
        "stores": [{"id": "release", "kind": "filesystem", "location": "verification"}],
    }
    base.mkdir(parents=True, exist_ok=True)
    policy_path = base / "literate.release.json"
    policy_path.write_bytes(json.dumps(policy).encode())
    return policy_path, trust_path


# ---------------------------------------------------------------------------
# REAL BRIDGE. The S4a bound unit through the S4a/S4c bridge, inside the
# observation pass S4c owns. Only the callable boundary is observed (counts and
# optional hooks that run BEFORE the real call); nothing is replaced.
# ---------------------------------------------------------------------------

BOUND_QUEUE = "docs/roadmap/active-work.md"
BOUND_CLEAN_ROADMAP = (
    "### [ ] AAA-001 \u2014 Work\n\n- **Completion prerequisites:** none\n"
).encode()


def bound_project_files(root: Path, files=None, *, contained: bool = False) -> Path:
    """A real project the bound unit can run on (the repository manifest)."""

    root = Path(root)
    authority = root / "litai" if contained else root
    authority.mkdir(mode=0o700, parents=True, exist_ok=True)
    manifest = json.loads(REPOSITORY_MANIFEST.read_bytes())
    if contained:
        manifest["framework_directory"] = "litai"
    (authority / "literate.project.json").write_text(
        json.dumps(manifest) + "\n", encoding="utf-8"
    )
    for relative, content in (files or {BOUND_QUEUE: BOUND_CLEAN_ROADMAP}).items():
        path = authority / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content)
    return root


def bound_project_id() -> str:
    return json.loads(REPOSITORY_MANIFEST.read_bytes())["project_id"]


class RealBoundUnit:
    """The real ``BoundUnitBridge`` observers with counts and boundary hooks."""

    def __init__(self, root: Path, toolchain):
        from literate_ai.adapters.roadmap_unit_bridge import BoundUnitBridge

        self.bridge = BoundUnitBridge(Path(root), toolchain=toolchain)
        self.runs = 0
        self.observations = 0
        self.hooks = {}
        self.last = None
        self.deadlines = []

    def run_unit(self, deadline, handoff):
        self.runs += 1
        self.deadlines.append(deadline)
        self.hooks.get("run_unit", lambda: None)()
        self.last = self.bridge.run_unit(deadline, handoff)
        return self.last

    def observe(self, deadline, handoff):
        self.observations += 1
        self.deadlines.append(deadline)
        self.hooks.get("observe", lambda: None)()
        self.last = self.bridge.observe(deadline, handoff)
        return self.last

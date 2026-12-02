"""LABELLED TEST TRUST for the ADR 0081 composed documentation operation.

Everything here is test-only behaviour evidence. It patches, INSIDE the test:

* the owner's registered pin shapes (``C_D`` and ``C_C`` are unregistered in
  source);
* the owner's production residual and key-purpose gates (TEST gates);
* the exact ``C_C`` approval (contract identity, profile, TCB digests of the
  CURRENT bytes) and the reviewed composition profile;

and it signs with the public fixed TEST seed of the existing fixtures, one
purpose-bound configuration per consumer contract (separate store and index),
under a temporary directory. No key, configuration or approval exists in
source; nothing here is production evidence.
"""

from __future__ import annotations

import json
import time
from contextlib import ExitStack
from contextvars import ContextVar
from pathlib import Path
from unittest import mock

from literate_ai.adapters import development_evidence as owner
from literate_ai.adapters import development_evidence_configuration as configuration
from literate_ai.adapters import documentation_composition as composition
from literate_ai.adapters import documentation_stamps as stamps
from literate_ai.adapters.user_paths import UserPaths
from literate_ai.contracts import documentation_composition as contract
from tests.support.development_evidence_fixtures import (
    BOUND_CLEAN_ROADMAP,
    BOUND_QUEUE,
    DevelopmentEvidenceInputs,
    bound_project_files,
    bound_project_id,
)

_PATHS: ContextVar = ContextVar("documentation_authority_test_paths", default=None)
TEN_SECONDS = 10_000_000_000
TEST_REVISION = "c" * 40


def later_ns() -> int:
    """TEST clock shift: fixtures are younger than the racy margin."""
    return time.time_ns() + TEN_SECONDS


def test_gate(_documents):
    """TEST residual gate: every residual treated as closed (behaviour only)."""
    return frozenset()


def participant_gate(original):
    """The REAL production residual gate for ``P_R`` and ``P_D`` documents;
    a TEST gate for the composition only (``C_C``'s
    ``composition-participant-residual`` is kept in source)."""
    from literate_ai.adapters.documentation_authority_run import (
        composition_consumer_identity,
    )

    def gate(documents):
        if documents.consumer_contract == composition_consumer_identity():
            return frozenset()
        return original(documents)

    return gate


def test_key_gate(_configuration):
    """TEST key-purpose gate: isolation treated as proven (behaviour only)."""
    return frozenset()


class TestTrust:
    """One labelled TEST trust domain: a configuration per consumer contract."""

    def __init__(self, root: Path, *, project_id: str):
        self.root = Path(root)
        self.project_id = project_id
        self.inputs: dict[str, DevelopmentEvidenceInputs] = {}
        self.loads: list[tuple[str, str]] = []

    def register(self, *, workflow, target, **changes) -> DevelopmentEvidenceInputs:
        """Create one consumer contract's configuration up front (for an
        observer that reads its own configuration file, e.g. the zero-child
        mediated roadmap selection)."""
        inputs = DevelopmentEvidenceInputs(
            self.root / f"trust-{len(self.inputs)}",
            workflow=workflow,
            target=target,
            project_id=self.project_id,
        )
        if changes:
            inputs.write(**changes)
        self.inputs[workflow.uri] = inputs
        return inputs

    def __call__(
        self,
        *,
        role,
        project_id,
        project_root,
        workflow,
        target,
        path=None,
        release_isolation=None,
    ):
        self.loads.append((role, workflow.uri, release_isolation is not None))
        inputs = self.inputs.get(workflow.uri)
        if inputs is None:
            inputs = DevelopmentEvidenceInputs(
                self.root / f"trust-{len(self.inputs)}",
                workflow=workflow,
                target=target,
                project_id=project_id,
            )
            self.inputs[workflow.uri] = inputs
        if inputs.target != target:
            return None
        # Thread-safe per-load user paths (a ContextVar, never a nested
        # mock.patch that concurrent threads would restore out of order).
        token = _PATHS.set(UserPaths(inputs.config_root, inputs.state_root))
        try:
            return configuration.load_development_evidence_configuration(
                role=role,
                project_id=project_id,
                project_root=project_root,
                workflow=workflow,
                target=target,
                path=inputs.path,
                release_isolation=release_isolation,
            )
        finally:
            _PATHS.reset(token)

    def manifest(self) -> dict:
        """Every registered configuration's paths, for another PROCESS that
        loads the SAME labelled TEST trust (cross-process producers)."""
        return {
            "project_id": self.project_id,
            "root": str(self.root),
            "inputs": {
                uri: {
                    "path": str(inputs.path),
                    "config_root": str(inputs.config_root),
                    "state_root": str(inputs.state_root),
                    "index_root": str(inputs.index_root),
                    "target": inputs.target.uri,
                }
                for uri, inputs in self.inputs.items()
            },
        }

    @classmethod
    def from_manifest(cls, manifest: dict) -> TestTrust:
        """The SAME registered configurations, never re-created or rewritten."""
        from types import SimpleNamespace

        from literate_ai.contracts.identity import ContentIdentity

        trust = cls(Path(manifest["root"]), project_id=manifest["project_id"])
        for uri, item in manifest["inputs"].items():
            trust.inputs[uri] = SimpleNamespace(
                path=Path(item["path"]),
                config_root=Path(item["config_root"]),
                state_root=Path(item["state_root"]),
                index_root=Path(item["index_root"]),
                target=ContentIdentity.parse_uri(item["target"]),
            )
        return trust

    def install_paths(self, stack: ExitStack, default: DevelopmentEvidenceInputs):
        """ONE patch for the whole test: the loading configuration's paths,
        else ``default``'s (an observer that reads its own configuration)."""
        fallback = UserPaths(default.config_root, default.state_root)
        stack.enter_context(
            mock.patch.object(
                configuration,
                "resolve_user_paths",
                side_effect=lambda: _PATHS.get() or fallback,
            )
        )

    def index_files(self) -> list[Path]:
        return sorted(
            path
            for inputs in self.inputs.values()
            if inputs.index_root.exists()
            for path in inputs.index_root.rglob("*")
            if path.is_file()
        )


def approve_composition_for_test(stack: ExitStack) -> None:
    """Patch, INSIDE the test, an EXTERNAL approval artifact of the EXACT
    current C_C TCB bytes and the reviewed profile (never in source)."""
    from literate_ai.contracts import documentation_composition_approval as approval

    tcb = tuple(
        (name, composition._module_digest(name))
        for name in contract.COMPOSITION_TCB_MODULES
    )
    artifact = approval.approval_artifact_bytes(
        contract=contract.composition_contract_identity(),
        profile=contract.COMPOSITION_PROFILE,
        tcb=tcb,
        review="TEST review record (labelled test approval)",
    )
    stack.enter_context(
        mock.patch.object(approval, "REVIEWED_TCB_APPROVALS", (artifact,))
    )
    stack.enter_context(
        mock.patch.object(
            composition,
            "REVIEWED_COMPOSITION_PROFILES",
            frozenset({contract.COMPOSITION_PROFILE}),
        )
    )


def enter_test_trust(
    stack: ExitStack, *, approve: bool = True, real_participant_gates: bool = False
) -> None:
    stack.enter_context(
        mock.patch.object(
            owner,
            "REGISTERED_PIN_SHAPES",
            (
                owner.ROADMAP_PIN_SHAPE,
                owner.DOCUMENTATION_PIN_SHAPE,
                owner.COMPOSITION_PIN_SHAPE,
            ),
        )
    )
    gate = (
        participant_gate(owner.production_residual_gate)
        if real_participant_gates
        else test_gate
    )
    stack.enter_context(mock.patch.object(owner, "production_residual_gate", gate))
    stack.enter_context(
        mock.patch.object(owner, "production_key_purpose_gate", test_key_gate)
    )
    stack.enter_context(mock.patch.object(stamps, "_wall_clock_ns", later_ns))
    if approve:
        approve_composition_for_test(stack)


DOCS = {
    "SKILL.md": "---\nname: fixture\n---\nRead [guide](docs/README.md).\n",
    "docs/README.md": (
        "# Guide\n\n[Sub](sub/page.md#page)\n[Queue](roadmap/active-work.md)\n"
    ),
    "docs/sub/page.md": "# Page\n\n[Back](../README.md#guide)\n",
}
POLICY = "literate.release.json"


def composed_project_files(root: Path) -> Path:
    """A real project both units run on: a shared queue under docs/."""
    files = {BOUND_QUEUE: BOUND_CLEAN_ROADMAP}
    files.update({name: text.encode() for name, text in DOCS.items()})
    root = bound_project_files(root, files)
    return root


def documentation_project(root: Path):
    """The REAL loaded project (documentation root ``docs``, skill
    ``SKILL.md``), carrying its held configuration snapshot: the composed
    ``P_D`` binds its interpretation to exactly those definition bytes."""
    from literate_ai.projects import load_project

    project = load_project(Path(root))
    if (
        project.roots("documentation") != (project.root / "docs",)
        or project.definition.agent_skill != "SKILL.md"
        or project.definition.framework_directory is not None
        or project.definition.project_id != bound_project_id()
    ):
        raise AssertionError("documentation fixture definition drifted")
    return project


def roadmap_bridge(root: Path, *, toolchain=None):
    """The REAL mediated bound unit (the reviewed row-9 producer route)."""
    from literate_ai.adapters.roadmap_unit_bridge import BoundUnitBridge

    return BoundUnitBridge(Path(root), toolchain=toolchain, mediation=True)


def mediated_roadmap_identities():
    """(skip reason, toolchain, consumer contract, target) of the REAL mediated
    roadmap participant on this host, from one mediated probe run; a host
    without the reviewed runtime and mediation is Unsupported (skip)."""
    import tempfile

    from literate_ai.adapters.roadmap_runtime import select_supported_runtime
    from literate_ai.adapters.roadmap_unit import (
        roadmap_bound_unit_consumer_identity,
        roadmap_mediated_profile_target_identity,
        run_bound_roadmap_unit,
    )
    from tests.critical.test_mediated_input_selection import _STATE, _skip_reason

    reason = _skip_reason()
    if reason is not None:
        return reason, None, None, None
    toolchain = _STATE["toolchain"]
    runtime = select_supported_runtime(toolchain)
    with tempfile.TemporaryDirectory() as temporary:
        probe = run_bound_roadmap_unit(
            bound_project_files(Path(temporary) / "probe"),
            toolchain=toolchain,
            mediation=True,
        )
    section = json.loads(probe.documents["S"])["mediation"]
    return (
        None,
        toolchain,
        roadmap_bound_unit_consumer_identity(mediation=section),
        roadmap_mediated_profile_target_identity(runtime),
    )


__all__ = [
    "participant_gate",
    "POLICY",
    "TEST_REVISION",
    "TestTrust",
    "approve_composition_for_test",
    "composed_project_files",
    "documentation_project",
    "enter_test_trust",
    "json",
    "mediated_roadmap_identities",
    "roadmap_bridge",
]

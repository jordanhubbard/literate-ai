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
from pathlib import Path
from unittest import mock

from literate_ai.adapters import development_evidence as owner
from literate_ai.adapters import documentation_composition as composition
from literate_ai.adapters import documentation_stamps as stamps
from literate_ai.contracts import documentation_composition as contract
from tests.support.development_evidence_fixtures import (
    BOUND_CLEAN_ROADMAP,
    BOUND_QUEUE,
    DevelopmentEvidenceInputs,
    bound_project_files,
    bound_project_id,
)

TEN_SECONDS = 10_000_000_000
TEST_REVISION = "c" * 40


def later_ns() -> int:
    """TEST clock shift: fixtures are younger than the racy margin."""
    return time.time_ns() + TEN_SECONDS


def test_gate(_documents):
    """TEST residual gate: every residual treated as closed (behaviour only)."""
    return frozenset()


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

    def __call__(self, *, role, project_id, project_root, workflow, target, path=None):
        self.loads.append((role, workflow.uri))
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
        return inputs.load(
            role=role,
            project_id=project_id,
            project_root=project_root,
            workflow=workflow,
            target=target,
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
    """Patch the EXACT C_C approval inside the test (never in source)."""
    identity = contract.composition_contract_identity()
    tcb = tuple(
        (name, composition._module_digest(name))
        for name in contract.COMPOSITION_TCB_MODULES
    )
    for name, value in (
        ("APPROVED_COMPOSITION_CONTRACTS", frozenset({identity})),
        ("REVIEWED_COMPOSITION_PROFILES", frozenset({contract.COMPOSITION_PROFILE})),
        ("APPROVED_COMPOSITION_TCB", tcb),
    ):
        stack.enter_context(mock.patch.object(composition, name, value))


def enter_test_trust(stack: ExitStack, *, approve: bool = True) -> None:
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
    stack.enter_context(mock.patch.object(owner, "production_residual_gate", test_gate))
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
    from types import SimpleNamespace

    return SimpleNamespace(
        root=root,
        roots=lambda _kind: (root / "docs",),
        agent_skill=root / "SKILL.md",
        definition=SimpleNamespace(
            agent_skill="SKILL.md",
            framework_directory=None,
            project_id=bound_project_id(),
        ),
    )


def roadmap_bridge(root: Path):
    from literate_ai.adapters.roadmap_unit_bridge import BoundUnitBridge

    return BoundUnitBridge(Path(root))


__all__ = [
    "POLICY",
    "TEST_REVISION",
    "TestTrust",
    "approve_composition_for_test",
    "composed_project_files",
    "documentation_project",
    "enter_test_trust",
    "json",
    "roadmap_bridge",
]

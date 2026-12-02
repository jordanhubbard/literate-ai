"""Read-only roadmap graph gate, including the policy-selected release ledger.

Row 9 front door (opt-in): only when the operation purpose is explicitly
``development`` (``LITAI_OPERATION_PURPOSE``; ADR 0081) AND the operator-private
development-evidence configuration names a reviewed mediated profile
(``routing_hint``), the gate is served by the consumer's run-or-reuse operation
and reports only a verdict (``literate_ai.row9_roadmap_subgate``); the owner's
full loader stays the only authority. ``release-fresh`` from any source (the
environment ``release-check`` exports, or a CI environment) dominates the
development hint, and the check runs exactly as before. An invalid purpose
refuses with the Unknown status before any check.
"""

from __future__ import annotations

import sys
from pathlib import Path

from literate_ai.adapters.roadmap_dependencies import require_project_roadmap_acyclic
from literate_ai.application.roadmap_dependencies import RoadmapDependencyError


def _canonical(root: Path) -> int:
    try:
        require_project_roadmap_acyclic(root)
    except RoadmapDependencyError as exc:
        print(f"{exc.code}: {exc.message}", file=sys.stderr)
        return 1
    print("Roadmap completion dependencies: acyclic")
    return 0


def _qualified(root: Path) -> int:
    """The one reviewed opt-in call site of the consumer owner."""
    from literate_ai import row9_roadmap_subgate as subgate
    from literate_ai.adapters.development_evidence import (
        DevelopmentEvidenceDeadline,
        run_or_reuse_roadmap_unit,
    )
    from literate_ai.adapters.mediated_input_selection import MediatedInputObserver
    from literate_ai.adapters.roadmap_unit import DEFAULT_UNIT_TIMEOUT_SECONDS
    from literate_ai.adapters.roadmap_unit_bridge import BoundUnitBridge
    from literate_ai.projects import ProjectConfigurationStore

    root = root.resolve()
    # The operation's ONE deadline: decision, run and any fallback share it.
    deadline = DevelopmentEvidenceDeadline(DEFAULT_UNIT_TIMEOUT_SECONDS)
    gate = subgate.RunUnitGate(
        unit_for=lambda toolchain: (
            BoundUnitBridge(root, toolchain=toolchain, mediation=True).run_unit
        )
    )
    run = run_or_reuse_roadmap_unit(
        project_id=ProjectConfigurationStore(root).read().definition.project_id,
        project_root=root,
        observe=MediatedInputObserver(root),
        run_unit=gate,
        deadline=deadline,
    )
    resolution = subgate.resolve(run, gate, deadline)
    if isinstance(resolution, subgate.CanonicalFallback):
        resolution = subgate.run_canonical_fallback(
            resolution,
            lambda: require_project_roadmap_acyclic(root),
            deadline,
            failure=RoadmapDependencyError,
        )
    status, out, err = subgate.render(resolution)
    sys.stdout.write(out)
    sys.stderr.write(err)
    return status


def main(argv: list[str]) -> int:
    from literate_ai.operation_purpose import (
        OperationPurposeError,
        propagate_operation_purpose,
        resolve_operation_purpose,
        reuse_route_permitted,
    )
    from literate_ai.row9_roadmap_subgate import EXIT_UNKNOWN, routing_hint

    root = Path(argv[1] if len(argv) > 1 else ".")
    try:
        purpose = resolve_operation_purpose()
        # Act on the RECONCILED purpose actually in force for nested calls.
        purpose = propagate_operation_purpose(purpose)
    except OperationPurposeError as exc:
        print(f"roadmap subgate: unknown ({exc.code}: {exc})", file=sys.stderr)
        return EXIT_UNKNOWN
    # The purpose is decided first: a release-fresh operation never reads the
    # development hint at all.
    if not reuse_route_permitted(purpose) or not routing_hint().engaged:
        return _canonical(root)
    return _qualified(root)


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))

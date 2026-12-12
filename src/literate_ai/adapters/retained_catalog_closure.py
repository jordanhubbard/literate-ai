"""Selective dependency-closure planner and native executor for retained catalogs.

Reuses canonical ComponentAuthoring, RetainedProjectManifest, and
RetainedComponentOwner authorities. Catalog membership stays distinct from
selection, build execution, and independent acceptance.
"""

from __future__ import annotations

import hashlib
import subprocess
from collections.abc import Callable
from pathlib import Path
from typing import Any

from literate_ai._filesystem import UnsafeFilesystemPathError, require_safe_directory
from literate_ai.contracts.component_locking import ComponentAuthoring
from literate_ai.contracts.identity import (
    ComponentCoordinate,
    ContentIdentity,
    canonical_identity,
)
from literate_ai.contracts.retained_catalog_closure import (
    RetainedCatalogClosurePlan,
    RetainedCatalogClosureReport,
    RetainedCatalogUnit,
    RetainedCatalogUnitExecution,
    RetainedCatalogUnitPlan,
    RetainedUnitLifecycleState,
    RetainedVariantProfile,
)
from literate_ai.contracts.retained_component_ownership import (
    require_registered_retained_owners,
    retained_owner,
)
from literate_ai.contracts.retained_project import RetainedProjectManifest


class RetainedCatalogClosureError(RuntimeError):
    """Fail-closed error for retained catalog closure planning or execution."""

    def __init__(self, code: str, message: str) -> None:
        self.code = code
        self.message = message
        super().__init__(f"{code}: {message}")


def _owned_input_digests_by_component(
    manifest: RetainedProjectManifest,
) -> dict[str, ContentIdentity]:
    """Compute per-Component owned input digests in O(members * path_depth)."""
    by_prefix = {owner.prefix: owner for owner in manifest.component_ownership}
    buckets: dict[str, list[dict[str, object]]] = {
        owner.component.uri: [] for owner in manifest.component_ownership
    }
    for member in manifest.members:
        owner = retained_owner(member.path, by_prefix)
        if owner is None:
            raise RetainedCatalogClosureError(
                "retained_catalog.input_unowned",
                f"Retained member {member.path!r} has no canonical Component owner",
            )
        buckets[owner.component.uri].append(member.to_dict())
    dir_buckets: dict[str, list[str]] = {
        owner.component.uri: [] for owner in manifest.component_ownership
    }
    for directory in manifest.directories:
        owner = retained_owner(directory, by_prefix)
        if owner is None:
            raise RetainedCatalogClosureError(
                "retained_catalog.input_unowned",
                f"Retained directory {directory!r} has no canonical Component owner",
            )
        dir_buckets[owner.component.uri].append(directory)
    return {
        uri: canonical_identity(
            {
                "schema": "literate-ai/retained-component-owned-inputs@1",
                "component": uri,
                "directories": dir_buckets[uri],
                "members": members,
            }
        )
        for uri, members in buckets.items()
    }


def plan_retained_catalog_closure(
    manifest: RetainedProjectManifest,
    *,
    authorings: tuple[ComponentAuthoring, ...],
    units: tuple[RetainedCatalogUnit, ...],
    requested_roots: tuple[ComponentCoordinate, ...],
    variant: RetainedVariantProfile,
) -> RetainedCatalogClosurePlan:
    """Plan a selected dependency closure over a complete retained catalog."""
    if not isinstance(manifest, RetainedProjectManifest):
        raise TypeError("Typed RetainedProjectManifest required")
    if not isinstance(variant, RetainedVariantProfile):
        raise TypeError("Typed RetainedVariantProfile required")
    if not manifest.component_ownership:
        raise RetainedCatalogClosureError(
            "retained_catalog.ownership_required",
            "Retained manifest must declare complete component_ownership",
        )
    if type(units) is not tuple or any(
        not isinstance(unit, RetainedCatalogUnit) for unit in units
    ):
        raise TypeError("Typed RetainedCatalogUnit tuple required")
    if (
        type(requested_roots) is not tuple
        or not requested_roots
        or any(not isinstance(root, ComponentCoordinate) for root in requested_roots)
    ):
        raise RetainedCatalogClosureError(
            "retained_catalog.roots_required",
            "At least one canonical ComponentCoordinate root must be requested",
        )

    try:
        require_registered_retained_owners(manifest.component_ownership, authorings)
    except (TypeError, ValueError) as exc:
        raise RetainedCatalogClosureError(
            "retained_catalog.owner_missing_or_stale", str(exc)
        ) from exc

    prefixes_by_component: dict[str, list[str]] = {}
    authoring_by_component: dict[str, ContentIdentity] = {}
    for owner in manifest.component_ownership:
        prefixes_by_component.setdefault(owner.component.uri, []).append(owner.prefix)
        authoring_by_component[owner.component.uri] = owner.authoring_identity

    units_by_uri: dict[str, RetainedCatalogUnit] = {}
    for unit in units:
        uri = unit.component.uri
        if uri in units_by_uri:
            raise RetainedCatalogClosureError(
                "retained_catalog.unit_duplicate",
                f"Duplicate RetainedCatalogUnit for {uri}",
            )
        if uri not in authoring_by_component:
            raise RetainedCatalogClosureError(
                "retained_catalog.unit_unregistered",
                f"Unit {uri} does not own any inputs in the retained manifest",
            )
        if unit.authoring_identity != authoring_by_component[uri]:
            raise RetainedCatalogClosureError(
                "retained_catalog.unit_authoring_stale",
                f"Unit {uri} authoring identity does not match manifest ownership",
            )
        expected_prefixes = tuple(sorted(prefixes_by_component[uri]))
        if unit.owned_prefixes != expected_prefixes:
            raise RetainedCatalogClosureError(
                "retained_catalog.unit_prefixes_mismatch",
                f"Unit {uri} owned_prefixes do not match manifest ownership",
            )
        units_by_uri[uri] = unit

    missing_units = sorted(set(authoring_by_component) - set(units_by_uri))
    if missing_units:
        raise RetainedCatalogClosureError(
            "retained_catalog.unit_missing",
            "Manifest owners missing RetainedCatalogUnit declarations: "
            + ", ".join(missing_units[:5]),
        )

    ordered_roots = tuple(
        sorted(
            {root.uri: root for root in requested_roots}.values(),
            key=lambda item: item.uri,
        )
    )
    for root in ordered_roots:
        if root.uri not in units_by_uri:
            raise RetainedCatalogClosureError(
                "retained_catalog.root_unknown",
                f"Requested root {root.uri} is not in the retained Component catalog",
            )

    # Resolve selective dependency closure via deterministic iterative DFS.
    # 0 = unvisited, 1 = visiting (active stack), 2 = visited.
    visit_state: dict[str, int] = {}
    selected_order: list[ComponentCoordinate] = []
    active_deps_by_uri: dict[str, tuple[str, ...]] = {}

    for root in ordered_roots:
        if visit_state.get(root.uri, 0) == 2:
            continue
        stack: list[tuple[str, bool]] = [(root.uri, False)]
        while stack:
            uri, expanded = stack.pop()
            if expanded:
                if visit_state.get(uri) != 2:
                    visit_state[uri] = 2
                    selected_order.append(units_by_uri[uri].component)
                continue
            state = visit_state.get(uri, 0)
            if state == 2:
                continue
            if state == 1:
                raise RetainedCatalogClosureError(
                    "retained_catalog.dependency_cycle",
                    f"Cyclic dependency detected involving {uri}",
                )
            unit = units_by_uri[uri]
            if not unit.is_supported_for(variant):
                raise RetainedCatalogClosureError(
                    "retained_catalog.selected_unit_unsupported",
                    f"Selected unit {uri} is unsupported for target "
                    f"{variant.target}/{variant.architecture}",
                )
            visit_state[uri] = 1
            active_providers: list[str] = []
            for dep in unit.dependencies:
                if not dep.active_for(variant):
                    continue
                provider_uri = dep.provider.uri
                if provider_uri not in units_by_uri:
                    if dep.optional:
                        continue
                    raise RetainedCatalogClosureError(
                        "retained_catalog.dependency_missing",
                        f"Unit {uri} requires missing provider {provider_uri} "
                        f"({dep.dependency_id})",
                    )
                provider_unit = units_by_uri[provider_uri]
                if not provider_unit.is_supported_for(variant):
                    if dep.optional:
                        continue
                    raise RetainedCatalogClosureError(
                        "retained_catalog.dependency_unsupported",
                        f"Unit {uri} depends on unsupported provider {provider_uri} "
                        f"for {variant.target}/{variant.architecture}",
                    )
                if visit_state.get(provider_uri) == 1:
                    raise RetainedCatalogClosureError(
                        "retained_catalog.dependency_cycle",
                        f"Cyclic dependency detected: {uri} -> {provider_uri}",
                    )
                active_providers.append(provider_uri)
            deduped_providers = tuple(sorted(set(active_providers)))
            active_deps_by_uri[uri] = deduped_providers
            stack.append((uri, True))
            for provider_uri in reversed(deduped_providers):
                if visit_state.get(provider_uri, 0) != 2:
                    stack.append((provider_uri, False))

    selected_uris = {coord.uri for coord in selected_order}
    owned_digests = _owned_input_digests_by_component(manifest)
    effective_identities: dict[str, ContentIdentity] = {}

    # Compute transitive effective input identities in topological order for selected.
    for coord in selected_order:
        uri = coord.uri
        unit = units_by_uri[uri]
        deps = active_deps_by_uri[uri]
        effective_identities[uri] = canonical_identity(
            {
                "schema": "literate-ai/retained-unit-effective-input@1",
                "component": uri,
                "authoring_identity": unit.authoring_identity.uri,
                "owned_inputs_identity": owned_digests[uri].uri,
                "variant_identity": variant.identity.uri,
                "active_dependencies": [
                    {
                        "provider": provider_uri,
                        "effective_input_identity": effective_identities[
                            provider_uri
                        ].uri,
                    }
                    for provider_uri in deps
                ],
                "build_command": list(unit.build_command),
                "acceptance_command": list(unit.acceptance_command),
            }
        )

    unit_plans: list[RetainedCatalogUnitPlan] = []
    for uri in sorted(units_by_uri):
        unit = units_by_uri[uri]
        if uri in selected_uris:
            unit_plans.append(
                RetainedCatalogUnitPlan(
                    component=unit.component,
                    authoring_identity=unit.authoring_identity,
                    state=RetainedUnitLifecycleState.SELECTED,
                    active_dependencies=active_deps_by_uri[uri],
                    effective_input_identity=effective_identities[uri],
                )
            )
        else:
            supported = unit.is_supported_for(variant)
            state = (
                RetainedUnitLifecycleState.UNSELECTED
                if supported
                else RetainedUnitLifecycleState.UNSUPPORTED
            )
            unselected_identity = canonical_identity(
                {
                    "schema": "literate-ai/retained-unit-unselected-input@1",
                    "component": uri,
                    "authoring_identity": unit.authoring_identity.uri,
                    "owned_inputs_identity": owned_digests[uri].uri,
                    "variant_identity": variant.identity.uri,
                    "supported": supported,
                }
            )
            unit_plans.append(
                RetainedCatalogUnitPlan(
                    component=unit.component,
                    authoring_identity=unit.authoring_identity,
                    state=state,
                    active_dependencies=(),
                    effective_input_identity=unselected_identity,
                )
            )

    return RetainedCatalogClosurePlan(
        manifest_identity=manifest.identity,
        variant=variant,
        requested_roots=ordered_roots,
        selected_order=tuple(selected_order),
        units=tuple(unit_plans),
    )


def _hash_artifacts(
    workspace_root: Path, relative_paths: tuple[str, ...]
) -> tuple[tuple[str, str], ...]:
    digests: list[tuple[str, str]] = []
    for rel in sorted(relative_paths):
        target = (workspace_root / rel).resolve(strict=True)
        target.relative_to(workspace_root)
        hasher = hashlib.sha256()
        with target.open("rb") as handle:
            for chunk in iter(lambda: handle.read(65536), b""):
                hasher.update(chunk)
        digests.append((rel, hasher.hexdigest()))
    return tuple(digests)


def execute_retained_catalog_closure(
    plan: RetainedCatalogClosurePlan,
    *,
    units: tuple[RetainedCatalogUnit, ...],
    workspace_root: Path,
    run_acceptance: bool = True,
    declared_artifacts: dict[str, tuple[str, ...]] | None = None,
    runner: Callable[..., Any] = subprocess.run,
) -> RetainedCatalogClosureReport:
    """Execute ONLY the planned closure; unselected/unsupported units stay untouched."""
    if not isinstance(plan, RetainedCatalogClosurePlan):
        raise TypeError("Typed RetainedCatalogClosurePlan required")
    try:
        safe_root = require_safe_directory(Path(workspace_root))
    except UnsafeFilesystemPathError as exc:
        raise RetainedCatalogClosureError(
            "retained_catalog.workspace_unsafe", str(exc)
        ) from exc

    units_by_uri = {unit.component.uri: unit for unit in units}
    plan_by_uri = {item.component.uri: item for item in plan.units}
    for coord in plan.selected_order:
        if coord.uri not in units_by_uri:
            raise RetainedCatalogClosureError(
                "retained_catalog.unit_missing",
                f"Selected unit {coord.uri} missing from execution inventory",
            )
        if (
            units_by_uri[coord.uri].authoring_identity
            != plan_by_uri[coord.uri].authoring_identity
        ):
            raise RetainedCatalogClosureError(
                "retained_catalog.unit_authoring_stale",
                f"Selected unit {coord.uri} authoring changed after planning",
            )

    artifact_map = declared_artifacts or {}
    executions: dict[str, RetainedCatalogUnitExecution] = {}
    halted = False

    for coord in plan.selected_order:
        uri = coord.uri
        unit = units_by_uri[uri]
        planned = plan_by_uri[uri]
        if halted:
            executions[uri] = RetainedCatalogUnitExecution(
                component=unit.component,
                authoring_identity=unit.authoring_identity,
                state=RetainedUnitLifecycleState.SELECTED,
                effective_input_identity=planned.effective_input_identity,
            )
            continue

        build_exit = 0
        if unit.build_command:
            completed = runner(
                unit.build_command,
                cwd=safe_root,
                capture_output=True,
                text=True,
                check=False,
            )
            build_exit = int(completed.returncode)
            if build_exit != 0:
                halted = True
                executions[uri] = RetainedCatalogUnitExecution(
                    component=unit.component,
                    authoring_identity=unit.authoring_identity,
                    state=RetainedUnitLifecycleState.FAILED,
                    effective_input_identity=planned.effective_input_identity,
                    build_exit_code=build_exit,
                )
                continue

        digests = (
            _hash_artifacts(safe_root, artifact_map[uri]) if uri in artifact_map else ()
        )
        if not run_acceptance or not unit.acceptance_command:
            executions[uri] = RetainedCatalogUnitExecution(
                component=unit.component,
                authoring_identity=unit.authoring_identity,
                state=RetainedUnitLifecycleState.BUILT_UNTESTED,
                effective_input_identity=planned.effective_input_identity,
                build_exit_code=build_exit,
                artifact_digests=digests,
            )
            continue

        acceptance = runner(
            unit.acceptance_command,
            cwd=safe_root,
            capture_output=True,
            text=True,
            check=False,
        )
        acceptance_exit = int(acceptance.returncode)
        if acceptance_exit != 0:
            halted = True
            executions[uri] = RetainedCatalogUnitExecution(
                component=unit.component,
                authoring_identity=unit.authoring_identity,
                state=RetainedUnitLifecycleState.FAILED,
                effective_input_identity=planned.effective_input_identity,
                build_exit_code=build_exit,
                acceptance_exit_code=acceptance_exit,
                artifact_digests=digests,
            )
            continue

        executions[uri] = RetainedCatalogUnitExecution(
            component=unit.component,
            authoring_identity=unit.authoring_identity,
            state=RetainedUnitLifecycleState.ACCEPTED,
            effective_input_identity=planned.effective_input_identity,
            build_exit_code=build_exit,
            acceptance_exit_code=acceptance_exit,
            artifact_digests=digests,
        )

    final_units: list[RetainedCatalogUnitExecution] = []
    for planned in plan.units:
        uri = planned.component.uri
        if uri in executions:
            final_units.append(executions[uri])
        else:
            final_units.append(
                RetainedCatalogUnitExecution(
                    component=planned.component,
                    authoring_identity=planned.authoring_identity,
                    state=planned.state,
                    effective_input_identity=planned.effective_input_identity,
                )
            )

    return RetainedCatalogClosureReport(
        plan_identity=plan.identity,
        manifest_identity=plan.manifest_identity,
        variant=plan.variant,
        units=tuple(final_units),
    )

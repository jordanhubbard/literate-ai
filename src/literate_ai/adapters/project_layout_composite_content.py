"""The composite (repository-parent) content plan of the layout content owner
(PROJECT-LAYOUT-001 S6/S9, G7).

For a project WITH repository parents, the content owner is the composition
the public composite update (``cli/project.py:_update_project``) performs:

1. the parent-selector change the public ``--follow-ref`` / ``--unpin`` /
   ``--allow-major`` flags request (``requested_follow_revision``), planned by
   the reparent owner (``FilesystemRepositoryReparentAdapter.plan``) and
   MODELED by the repository owner (``plan(reparent_plan=...)``), never staged
   on disk ahead of the rest;
2. the inherited-catalog plan of ``FilesystemRepositoryUpdateAdapter``;
3. the ONE take-upstream / keep-local / overlap validation and protected-path
   derivation (``composite_protected_paths``) and the reviewed resolutions,
   parsed by the owner's loader against both plans;
4. the complete framework template plan over the prospective catalog
   (``prospective_catalog_update_contents`` as ``catalog_overrides``).

All of them plan in predecessor-bound mode through the same
``PredecessorUpdateObservation`` (every result is marked prospective and
refused by every mutating entry), or natively after the predecessors
published.

The result is ONE write list for ``ContentJournal.apply``: the selected
catalog files with the repository owner's modes, ``imports.json``, the lineage
pair (the prospective selection and lineage, i.e. the staged reparent and the
lineage advance as one journaled replacement), the selected framework files
and the ONE merged update-base checkpoint (catalog provenance, catalog
advances, catalog sources, then framework advances over the same original
bytes). The journal's recovery is the composite's rollback.

Side writes of the unjournaled composite are never left unaccounted:

- validation never invokes the source-intelligence provider (strict
  read-only authority: ``sync`` writes the index, ``check`` stages shadow
  files and a cache lock under the project); a required policy is refused at
  plan time, a preferred one is reported pending renewal by its owner;
- ``migrate_retained_evidence`` would rewrite retained evidence outside the
  list; when the planned evidence could be migrated, the plan is refused
  (``project.layout.retained_evidence_unbound``) before any write;
- ``--record-work-items`` (queue append) is refused, typed.
"""

from __future__ import annotations

import hashlib
import json
import os
from dataclasses import dataclass
from pathlib import Path

from literate_ai.adapters.project_layout_planning import ProjectLayoutPlanError

COMPOSITE_SCHEMA = "literate-ai/layout-composite-content@1"


@dataclass(frozen=True)
class CompositeContent:
    """One composite content plan: the owners' typed plans and the ONE
    closed write list the journal applies."""

    framework: object
    lineage: object
    follow: object | None
    follow_revision: str | None
    resolutions: dict
    writes: tuple
    write_content: dict

    def record(self) -> dict:
        return {
            "schema": COMPOSITE_SCHEMA,
            "framework": self.framework.to_dict(),
            "repository_lineage": self.lineage.contract.to_dict(),
            "follow": None
            if self.follow is None
            else {
                "schema": "literate-ai/repository-parent-follow@1",
                "to": self.follow_revision,
                "plan": self.follow.to_dict(),
            },
        }


def _evidence_unbound(root: Path, observation) -> None:
    """Refuse when ``migrate_retained_evidence`` could write: its decisions
    over the planned evidence bytes (the parity schema rewrite; a missing
    inventory source scope backfilled from lift-shift evidence)."""
    from .harness_tree import SOURCE_SCOPE_SCHEMA
    from .project_updates import _framework_coordinate, _local_bytes
    from .retained_evidence_migration import (
        _INVENTORY_PATH,
        _LIFT_SHIFT_PATH,
        _PARITY_PATH,
        migrate_legacy_wrapper_parity_document,
    )

    def document(relative):
        content = _local_bytes(
            root, _framework_coordinate(root, relative, observation), observation
        )
        try:
            value = None if content is None else json.loads(content)
        except ValueError:
            return None
        return value if isinstance(value, dict) else None

    parity = document(_PARITY_PATH)
    inventory = document(_INVENTORY_PATH)
    scope = None if inventory is None else inventory.get("source_scope")
    if (parity is not None and migrate_legacy_wrapper_parity_document(parity)[1]) or (
        inventory is not None
        and document(_LIFT_SHIFT_PATH) is not None
        and not (isinstance(scope, dict) and scope.get("schema") == SOURCE_SCOPE_SCHEMA)
    ):
        raise ProjectLayoutPlanError(
            "retained_evidence_unbound",
            "the composite update would migrate retained-harness evidence; that "
            "write is not bound into the containment plan",
        )


def _catalog_replacements(root, observation, candidates):
    """S1a: the content owner's OWN admission of the catalog-bound reviewed
    replacements (``candidates``: the (kind, name) pairs the catalog owner
    bound). Every candidate must be admitted again here, on this owner's
    observation; the composer then requires the rows to be equal."""
    if not candidates:
        return ()
    from . import project_layout_catalog_replacement as authority
    from .project_updates import _framework_coordinate, _local_bytes
    from .repository_lineage import FilesystemRepositoryLineageStore
    from .repository_updates import _required_imports, planned_lineage_authority

    def read(relative):
        # Recorded paths are already root-relative in a contained project
        # (``litai/...``); producer records are framework-relative.
        if relative.startswith(authority.FRAMEWORK_PREFIX):
            return _local_bytes(root, relative, observation)
        return _local_bytes(
            root, _framework_coordinate(root, relative, observation), observation
        )

    _selection, lineage = (
        FilesystemRepositoryLineageStore(root).load()
        if observation is None
        else planned_lineage_authority(root, observation)
    )
    replacements, refusals = authority.reviewed_catalog_replacements(
        read,
        _required_imports(root, observation),
        lineage,
        authority.read_origin(read),
        candidates=tuple(candidates),
    )
    if refusals or {(value.kind, value.name) for value in replacements} != set(
        candidates
    ):
        raise ProjectLayoutPlanError(
            "closure_changed",
            "the content owner does not admit exactly the catalog-bound "
            "reviewed replacement: "
            + "; ".join(f"{kind}:{name}: {reason}" for kind, name, reason in refusals),
        )
    return replacements


def _catalog_stage(
    root,
    planned,
    choices,
    resolutions,
    bases,
    observation,
    materialized_at,
    replacements=(),
):
    """``FilesystemRepositoryUpdateAdapter.apply``'s selection, checks, post
    bytes, modes, provenance and checkpoint advance, as writes."""
    from literate_ai.contracts import (
        CatalogImportsFile,
        ContentIdentity,
        HashAlgorithm,
        ProjectUpdateClassification,
    )

    from .project_updates import _framework_coordinate, _local_bytes
    from .repository_catalogs import catalog_imports_for_plan
    from .repository_updates import (
        RepositoryUpdateError,
        _prospective_content,
        _required_imports,
        _source_belongs_to_lineage,
        _updated_imports,
        selected_catalog_update_files,
    )
    from .update_merge import resolution_content

    take_upstream = frozenset(choices["take_upstream"])
    keep_local = frozenset(choices["keep_local"])
    adopt_added = choices["adopt_added"]
    contract = planned.contract
    if set(resolutions) - {item.path for item in contract.files}:
        raise RepositoryUpdateError(
            "project.update_resolution_invalid", "unknown resolution path"
        )
    bases.remember_catalog(
        tuple(
            imported
            for imported in _required_imports(root, observation).imports
            if _source_belongs_to_lineage(imported.source, contract.previous_lineage)
        )
    )
    content = _prospective_content(planned.catalogs)
    selected = selected_catalog_update_files(
        contract.files,
        adopt_added=adopt_added,
        take_upstream=take_upstream,
        keep_local=keep_local,
        resolutions=resolutions,
    )
    writes, write_content = [], {}
    for item in selected:
        inherited = content.get(item.path)
        if item.upstream_identity is None:
            if (
                inherited is not None
                or item.baseline_identity is None
                or item.local_identity != item.baseline_identity
            ):
                raise RepositoryUpdateError(
                    "repository_update.removal_unsafe",
                    "prospective inherited removal is not provenance-safe for "
                    f"{item.path}",
                )
        elif inherited is None or inherited.identity != item.upstream_identity:
            raise RepositoryUpdateError(
                "repository_update.upstream_changed",
                f"prospective inherited content changed for {item.path}",
            )
        observed = _local_bytes(root, item.path, observation)
        if (
            None
            if observed is None
            else ContentIdentity(
                HashAlgorithm.SHA256, hashlib.sha256(observed).hexdigest()
            )
        ) != item.local_identity:
            raise RepositoryUpdateError(
                "repository_update.local_changed",
                f"local inherited path changed after planning: {item.path}",
            )
        after = resolution_content(
            item,
            observed,
            None if inherited is None else inherited.content,
            resolutions,
        )
        write_content[item.path] = after
        row = {
            "path": item.path,
            "before": observed,
            "after": after,
            "proof": "catalog",
        }
        preserve = (
            item.classification is ProjectUpdateClassification.MERGEABLE
            or item.path in resolutions
        )
        if (
            after is not None
            and inherited is not None
            and os.name != "nt"
            and not (preserve and observed is not None)
        ):
            row["mode"] = 0o755 if inherited.executable else 0o644
        writes.append(row)
    # S1a: the reviewed replacement bytes, in THIS one ContentJournal write
    # list, each over the exact recorded original.
    replaced = {}
    for value in replacements:
        for file in value.files:
            if file.after_identity == file.before:
                continue
            coordinate = (
                file.path
                if file.path.startswith("litai/")
                else _framework_coordinate(root, file.path, observation)
            )
            observed = _local_bytes(root, coordinate, observation)
            if (
                coordinate in replaced
                or any(row["path"] in {coordinate, file.path} for row in writes)
                or observed is None
                or "sha256:" + hashlib.sha256(observed).hexdigest() != file.before
            ):
                raise ProjectLayoutPlanError(
                    "closure_changed",
                    f"catalog replacement original changed: {file.path}",
                )
            replaced[coordinate] = file
            row = {
                "path": coordinate,
                "before": observed,
                "after": file.after,
                "proof": "catalog-replacement",
            }
            if os.name != "nt":
                row["mode"] = 0o755 if file.executable else 0o644
            writes.append(row)
            write_content[coordinate] = file.after
    replaced_paths = {file.path for file in replaced.values()}

    imports_relative = _framework_coordinate(root, CatalogImportsFile.PATH, observation)
    previous_imports = _local_bytes(root, imports_relative, observation)
    if previous_imports is None:
        raise RepositoryUpdateError(
            "repository_update.provenance_missing",
            "inherited catalog provenance is missing; update cannot classify local "
            "authority safely",
        )
    try:
        imports = _updated_imports(
            root,
            planned,
            excluded_paths=frozenset(
                item.path
                for item in contract.files
                if (
                    item.classification is ProjectUpdateClassification.MERGEABLE
                    or item.path in resolutions
                    and resolutions[item.path]["decision"] != "take-upstream"
                )
                or item not in selected
                and item.classification
                not in (
                    ProjectUpdateClassification.UNCHANGED,
                    ProjectUpdateClassification.ALREADY_CURRENT,
                )
            ),
            observation=observation,
            materialized_at=materialized_at,
        )
        if replacements:
            from .project_layout_catalog_replacement import replaced_imports

            imports = replaced_imports(imports, replacements)
        imports_bytes = (
            json.dumps(imports.to_dict(), indent=2, ensure_ascii=False) + "\n"
        ).encode("utf-8")
    except (OSError, TypeError, ValueError) as exc:
        raise RepositoryUpdateError(
            "repository_update.provenance_invalid",
            "repository update provenance could not be prepared",
        ) from exc
    if imports_bytes != previous_imports:
        writes.append(
            {
                "path": imports_relative,
                "before": previous_imports,
                "after": imports_bytes,
                "proof": "provenance",
                "bound": {"materialized_at": materialized_at},
            }
        )
    for item in contract.files:
        if item.path in replaced_paths:
            continue
        if item in selected or item.classification in (
            ProjectUpdateClassification.UNCHANGED,
            ProjectUpdateClassification.ALREADY_CURRENT,
        ):
            inherited = content.get(item.path)
            bases.advance(
                "catalog", item.path, None if inherited is None else inherited.content
            )
    for imported in catalog_imports_for_plan(planned.catalogs).imports:
        for file in imported.files:
            if file.path not in replaced_paths and any(
                item.path == file.path and item in selected for item in contract.files
            ):
                bases.sources[file.path] = imported.source.ref
    for value in replacements:
        for file in value.files:
            bases.advance("catalog", file.path, file.after)
            bases.sources[file.path] = value.source.ref
    return writes, write_content


def _lineage_stage(root, planned, follow, observation):
    """The lineage store's replacement (``store.replace``) as writes: the
    prospective selection and lineage documents, guarded by the exact current
    authority the plans were made against."""
    from .project_updates import _framework_coordinate, _local_bytes
    from .repository_lineage import (
        REPOSITORY_LINEAGE_FILE,
        REPOSITORY_PARENT_FILE,
        FilesystemRepositoryLineageStore,
        _document_bytes,
    )
    from .repository_updates import RepositoryUpdateError, planned_lineage_authority

    current = (
        FilesystemRepositoryLineageStore(root).load()
        if observation is None
        else planned_lineage_authority(root, observation)
    )
    expected = (
        (follow.previous_selection, follow.previous_lineage)
        if follow is not None
        else (
            planned.contract.previous_lineage.selection,
            planned.contract.previous_lineage,
        )
    )
    if current != expected:
        raise RepositoryUpdateError(
            "repository_update.changed_after_plan",
            "project or parent authority changed after follow planning",
        )
    prospective = planned.contract.prospective_lineage
    writes = []
    for relative, value in (
        (REPOSITORY_PARENT_FILE, prospective.selection.to_dict()),
        (REPOSITORY_LINEAGE_FILE, prospective.to_dict()),
    ):
        coordinate = _framework_coordinate(root, relative, observation)
        before = _local_bytes(root, coordinate, observation)
        after = _document_bytes(value)
        if before != after:
            writes.append(
                {
                    "path": coordinate,
                    "before": before,
                    "after": after,
                    "proof": "lineage",
                }
            )
    return writes


def plan_composite_content(
    root: Path,
    choices: dict,
    raw_resolutions: bytes | None,
    *,
    provider,
    origin_provider,
    observation=None,
    materialized_at: str | None = None,
    replacement_candidates=(),
    producer_renewals=None,
) -> CompositeContent:
    """Plan the composite content (see the module docstring). Raises the
    owners' typed errors; writes nothing.

    ``materialized_at``: the import provenance timestamp. The prospective plan
    fixes it once (now) and binds it in the provenance effect row; the native
    re-plan reuses exactly the bound value, so the post-image is a function of
    the reviewed plan.

    ``producer_renewals``: the Component producer pairs the renewal owner of
    the same update binds (``renewed_producer_records``); the framework
    classification keeps them producer-owned exactly as the contained
    content owner does (never a catalog retirement)."""
    from datetime import UTC, datetime

    from literate_ai.application.project_updates import ProjectUpdateService
    from literate_ai.application.repository_lineage import resolve_repository_lineage
    from literate_ai.contracts import (
        RepositoryParentReference,
        RepositoryParentSelection,
    )

    from .project_reparenting import FilesystemRepositoryReparentAdapter
    from .project_update_apply import planned_content_writes
    from .project_updates import FilesystemProjectUpdateAdapter, ProjectUpdateError
    from .repository_catalogs import plan_inherited_catalogs
    from .repository_lineage import FilesystemRepositoryLineageStore
    from .repository_updates import (
        FilesystemRepositoryUpdateAdapter,
        RepositoryUpdateError,
        composite_protected_paths,
        planned_lineage_authority,
        prospective_catalog_update_contents,
        requested_follow_revision,
    )
    from .update_merge import UpdateBases, parse_resolutions

    root = Path(root)
    if materialized_at is None:
        # Only a caller with no reviewed instant (a direct owner call) gets
        # "now"; the layout front door fixes ONE instant per invocation and
        # the operator passes the reviewed plan's instant back for apply.
        materialized_at = datetime.now(UTC).isoformat()
    if choices["record_work_items"]:
        raise ProjectLayoutPlanError(
            "update_option_unsupported",
            "a project that still needs containment does not accept "
            "--record-work-items: the combined containment update does not bind "
            "its queue write",
        )
    take_upstream = frozenset(choices["take_upstream"])
    keep_local = frozenset(choices["keep_local"])
    adopt_added = choices["adopt_added"]

    def resolver(item):
        return resolve_repository_lineage(item, provider)

    selection, _lineage = (
        FilesystemRepositoryLineageStore(root).load()
        if observation is None
        else planned_lineage_authority(root, observation)
    )
    revision = requested_follow_revision(
        selection.parents[0],
        provider,
        follow_ref=choices["follow_ref"],
        unpin=choices["unpin"],
        allow_major=choices["allow_major"],
    )
    follow = None
    if revision != selection.parents[0].requested_revision:
        if len(selection.parents) != 1:
            raise RepositoryUpdateError(
                "repository_update.follow_requires_single_parent",
                "parent follow flags require exactly one direct parent",
            )
        follow = FilesystemRepositoryReparentAdapter(
            resolver=resolver, _observation=observation
        ).plan(
            root,
            RepositoryParentSelection.inherit(
                (
                    RepositoryParentReference(
                        selection.parents[0].repository_url, revision
                    ),
                )
            ),
        )
    lineage_update = FilesystemRepositoryUpdateAdapter(
        lineage_resolver=resolver,
        catalog_planner=lambda prospective: plan_inherited_catalogs(
            prospective, provider
        ),
        base_reader=provider.update_blobs,
        _observation=observation,
    ).plan(root, reparent_plan=follow)
    protected = composite_protected_paths(
        lineage_update.contract.files,
        take_upstream=take_upstream,
        keep_local=keep_local,
        adopt_added=adopt_added,
    )

    def framework_adapter(**options):
        if observation is not None:
            options["_observation"] = observation
        if producer_renewals:
            options["_producer_renewals"] = dict(producer_renewals)
        return FilesystemProjectUpdateAdapter(
            origin_provider=origin_provider,
            protected_paths=protected,
            base_reader=provider.update_blobs,
            **options,
        )

    classified = framework_adapter().plan(root, check_compatibility=False)
    resolutions = (
        {}
        if raw_resolutions is None
        else parse_resolutions(
            raw_resolutions, (*classified.files, *lineage_update.contract.files)
        )
    )
    if set(resolutions) & (take_upstream | keep_local):
        raise ProjectUpdateError(
            "project.update_resolution_invalid",
            "a path has multiple resolution choices",
        )
    framework_paths = {item.path for item in classified.files}
    overrides = prospective_catalog_update_contents(
        root,
        lineage_update,
        adopt_added=adopt_added,
        take_upstream=take_upstream,
        keep_local=keep_local,
        resolutions={
            path: review
            for path, review in resolutions.items()
            if path not in framework_paths
        },
        observation=observation,
    )
    framework = ProjectUpdateService(
        framework_adapter(
            catalog_overrides=overrides,
            adopt_added=adopt_added,
            resolutions={
                path: review
                for path, review in resolutions.items()
                if path in framework_paths
            },
        )
    ).plan(root)
    if lineage_update.contract.project_identity != framework.project_identity:
        raise RepositoryUpdateError(
            "repository_update.project_changed",
            "project authority changed after repository update planning",
        )
    _evidence_unbound(root, observation)

    bases = UpdateBases(root) if observation is None else observation.bases()
    catalog_writes, write_content = _catalog_stage(
        root,
        lineage_update,
        choices,
        {
            item.path: resolutions[item.path]
            for item in lineage_update.contract.files
            if item.path in resolutions
        },
        bases,
        observation,
        materialized_at,
        _catalog_replacements(root, observation, replacement_candidates),
    )
    lineage_writes = _lineage_stage(root, lineage_update, follow, observation)
    framework_resolutions = {
        item.path: resolutions[item.path]
        for item in framework.files
        if item.path in resolutions
    }
    framework_writes = planned_content_writes(
        framework,
        root,
        adopt_added=adopt_added,
        resolutions=framework_resolutions,
        observation=observation,
        _bases=bases,
    )
    for write in framework_writes:
        if write["path"] != bases.checkpoint:
            write_content[write["path"]] = write["after"]
    writes = (*catalog_writes, *lineage_writes, *framework_writes)
    if len({write["path"] for write in writes}) != len(writes):
        raise ProjectLayoutPlanError(
            "content_overlap",
            "the composite content writes name one path more than once",
        )
    if observation is not None:
        from .project_layout_predecessor import mark_prospective

        for plan in (classified, framework):
            mark_prospective(plan, observation._predecessor)
    return CompositeContent(
        framework,
        lineage_update,
        follow,
        None if follow is None else revision,
        resolutions,
        writes,
        write_content,
    )


def composite_validator(root: Path):
    """The composite update's real validator. The source-intelligence
    provider is NOT invoked: it runs under the validation owner's strict
    read-only authority (``sync`` writes the index; ``check`` stages shadow
    files and a cache lock under the project). A required policy is refused
    at plan time (``source_intelligence_gate``); a preferred one is reported
    as pending renewal by its owner."""
    from .project_validation import validate_project
    from .readonly_authority import strict_readonly_authority

    # include_test_receipt=True is the ORIGINAL composite validator's setting
    # (``cli/project.py:_update_project`` finalizer, v1.3.1 ``:892``: the
    # default). The no-parent content validator keeps False, as its original
    # (``_update_contained_root_project``) does. A receipt refusal here is
    # therefore parity, and it is typed (``project.test_receipt_invalid``).
    with strict_readonly_authority():
        return validate_project(
            root,
            require_authority_review=False,
            include_test_receipt=True,
            synchronize_source_intelligence=False,
        )


__all__ = [
    "COMPOSITE_SCHEMA",
    "CompositeContent",
    "composite_validator",
    "plan_composite_content",
]

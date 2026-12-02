"""Filesystem-backed, read-only update planning for initialized projects."""

from __future__ import annotations

import hashlib
import html
import json
import posixpath
from dataclasses import replace
from pathlib import Path
from urllib.parse import unquote, urlsplit

from literate_ai.adapters.component_markdown import (
    ComponentMarkdownError,
    parse_component_markdown,
)
from literate_ai.adapters.initialized_records import (
    _MAXIMUM_UPDATE_INPUT_BYTES,
    _read_contract_at,
)
from literate_ai.adapters.initialized_records import (
    ProjectUpdateError as ProjectUpdateError,
)
from literate_ai.adapters.initialized_records import (
    _parse_contract_bytes as _parse_contract_bytes,
)
from literate_ai.adapters.initialized_records import _project_path as _project_path
from literate_ai.adapters.project_initialization import (
    _STARTER_DOCS,
    _STARTER_TEMPLATE_FILES,
    _TEMPLATE_FILES,
    DEFAULT_AUTHORITY_REVIEW_DOCUMENT,
    INITIALIZATION_BASELINE_FILE,
    INITIALIZATION_ORIGIN_FILE,
    LEGACY_LIFT_SHIFT_ADR,
    ProjectInitializationError,
    _template_text,
    discover_installed_initialization_origin,
    render_starter_document,
)
from literate_ai.adapters.project_layout_planning import _SHARED
from literate_ai.adapters.retained_layout import (
    LEGACY_WRAPPER_COMPONENT,
    RetainedLayoutError,
    read_retained_layout_declaration,
    resolve_structural_layout,
)
from literate_ai.application.roadmap_paths import RoadmapPaths
from literate_ai.contracts import (
    CatalogImportsFile,
    ContentIdentity,
    HashAlgorithm,
    ProjectInitializationBaseline,
    ProjectInitializationOrigin,
    ProjectUpdateClassification,
    ProjectUpdateFile,
    ProjectUpdatePlan,
)
from literate_ai.documentation import (
    DocumentationError,
    _roadmap_area,
    _roadmap_header_fields,
    _roadmap_owner_fragment,
    extract_markdown_links,
    markdown_anchors,
)
from literate_ai.projects import (
    PROJECT_FILENAME,
    LoadedProject,
    ProjectConfigurationStore,
    ProjectError,
    configured_catalog_path,
    contained_catalog_coordinates,
    discover_project,
)
from literate_ai.repository_urls import repository_origin_continues


def _identity(content: bytes) -> ContentIdentity:
    return ContentIdentity(HashAlgorithm.SHA256, hashlib.sha256(content).hexdigest())


def _planned_context(observation):
    """The planned project context of a predecessor-bound observation, else None.

    Only ``PredecessorUpdateObservation`` plans against a context that is not
    the live one; every other reader keeps the live discovery it always used.
    """
    planned = getattr(observation, "planned_context", None)
    return None if planned is None else planned()


def _context(root: Path, observation=None):
    planned = _planned_context(observation)
    return ProjectConfigurationStore.context(root) if planned is None else planned


def _framework_coordinate(root: Path, relative: str, observation=None) -> str:
    """A framework-relative record as the observation's root-relative key."""
    base = _context(root, observation).framework_root.relative_to(root).as_posix()
    return relative if base == "." else f"{base}/{relative}"


def _read_contract(root: Path, relative: str, contract_type, observation=None):
    return _read_contract_at(
        _context(root, observation).framework_root,
        relative,
        contract_type,
        observation,
    )


def _local_bytes(root: Path, relative: str, observation=None) -> bytes | None:
    if observation is not None:
        return observation.read(relative, optional=True)
    path = _project_path(root, relative)
    if not path.exists():
        return None
    if not path.is_file():
        raise ProjectUpdateError(
            "project.update_path_unsafe",
            f"initialized framework path is not a regular file: {relative}",
        )
    try:
        content = path.read_bytes()
    except OSError as exc:
        raise ProjectUpdateError(
            "project.update_file_unreadable",
            f"initialized framework file is unreadable: {relative}",
        ) from exc
    if len(content) > _MAXIMUM_UPDATE_INPUT_BYTES:
        raise ProjectUpdateError(
            "project.update_file_oversized",
            f"initialized framework file exceeds the size limit: {relative}",
        )
    return content


def _local_identity(
    root: Path, relative: str, observation=None
) -> ContentIdentity | None:
    content = _local_bytes(root, relative, observation)
    return None if content is None else _identity(content)


def _catalog_import_paths(root: Path, observation=None) -> frozenset[str]:
    """Return destinations recorded as catalog-inherited, not template-scaffolded."""

    if observation is not None:
        raw = observation.read(
            _framework_coordinate(root, CatalogImportsFile.PATH, observation),
            optional=True,
        )
        if raw is None:
            return frozenset()
        imports = CatalogImportsFile.from_dict(
            observation.json_value(raw, CatalogImportsFile.PATH)
        )
        return frozenset(
            file.path for imported in imports.imports for file in imported.files
        )

    root = ProjectConfigurationStore.context(root).framework_root
    imports_path = root / CatalogImportsFile.PATH
    if not imports_path.is_file():
        return frozenset()
    try:
        imports = CatalogImportsFile.load(root)
    except (OSError, TypeError, ValueError):
        return frozenset()
    return frozenset(
        file.path for imported in imports.imports for file in imported.files
    )


_PROJECT_GLOBAL_INPUT_KINDS = frozenset(
    {
        "model-selection",
        "routing-policy",
        "specification-to-source-skill",
        "toolchain-constraint",
        "workflow",
    }
)


def _project_owned_generation_input_paths(
    project: LoadedProject, imported_paths: frozenset[str], observation=None
) -> frozenset[str]:
    """Keep local Component closure out of framework-template retirement.

    Older initialization baselines cannot distinguish a copied framework catalog
    member from one retained as project authority. Current catalog-import provenance
    identifies inherited Components; every other Component is project-owned, so its
    project-global workflow, routing, and skill references must survive an update.
    """

    root = project.root
    catalog_roots = tuple(
        {
            *project.definition.skill_roots,
            *project.definition.workflow_roots,
            *project.definition.routing_roots,
        }
    )
    protected: set[str] = set()
    for component_root in project.roots("component"):
        manifests = (
            sorted(component_root.rglob("component.md"))
            if observation is None
            else observation.component_paths(component_root)
        )
        for manifest in manifests:
            relative = manifest.relative_to(root).as_posix()
            if relative in imported_paths:
                continue
            if _planned_context(observation) is None and (
                manifest.is_symlink() or not manifest.is_file()
            ):
                # A planned observation's reader refuses non-regular nodes itself.
                raise ProjectUpdateError(
                    "project.update_local_component_invalid",
                    f"project-owned Component is not a regular file: {relative}",
                )
            try:
                content = _local_bytes(root, relative, observation)
                assert content is not None
                authoring = parse_component_markdown(
                    manifest,
                    content.decode("utf-8"),
                    project_root=root,
                )
            except (ComponentMarkdownError, UnicodeError) as exc:
                raise ProjectUpdateError(
                    "project.update_local_component_invalid",
                    f"project-owned Component is invalid: {relative}",
                ) from exc
            selectors = (
                authoring.workflow_definition,
                authoring.routing_policy,
                *(
                    item
                    for item in authoring.authoring_inputs
                    if item.kind in _PROJECT_GLOBAL_INPUT_KINDS
                ),
            )
            for selector in selectors:
                candidate = (
                    (
                        configured_catalog_path(
                            root, root, selector.uri, kind=selector.kind
                        )
                        if _planned_context(observation) is None
                        else observation.catalog_path(selector.uri, selector.kind)
                    )
                    .relative_to(root)
                    .as_posix()
                )
                if candidate in imported_paths:
                    continue
                if any(
                    candidate == catalog_root
                    or candidate.startswith(f"{catalog_root}/")
                    for catalog_root in catalog_roots
                ):
                    protected.add(candidate)
    return frozenset(protected)


_LEGACY_SHIM_FLAVOR_PATHS = frozenset(
    {
        "flavors/legacy-project-shim/flavor.md",
        "flavors/legacy-project-shim/openspec/spec.md",
    }
)
_LEGACY_SHIM_DEPENDENT_PATHS = (
    "workflows/legacy-adoption/workflow.md",
    "routing/legacy-adoption.json",
    "skills/specification-to-source/legacy-project-shim/SKILL.md",
)
_LEGACY_HARNESS_INVENTORY_PATH = ".literate/harness-inventory.json"


def _retained_legacy_shim_authority_paths(
    root: Path, observation=None, *, preserve_evidence: bool = False, project=None
) -> frozenset[str]:
    """Keep conversion-shim authority while retained legacy state still cites it.

    `litai init --convert` (`legacy_shim_authority()` in ``harness_inventory.py``)
    generates the wrapper Component, its Flavor, and that Flavor's specification
    from harness evidence rather than from a static packaged template, so no
    ``_TEMPLATE_FILES``/``_STARTER_TEMPLATE_FILES`` entry ever reproduces them for a
    later framework-template comparison (#340). `_project_owned_generation_input_paths`
    above already protects the workflow, routing, and skill paths a project-owned
    Component's own selectors point *at*; it cannot see the reverse relationship,
    where those retained files -- along with the retained implementation and
    harness evidence -- still cite the wrapper Component's and Flavor's own
    authority by path. Keep those three files out of mechanical template
    retirement for as long as every dependent that still needs them is present.
    A Phase 2 native rewrite that removes the dependents is the only thing that
    legitimately retires them.
    """

    if _planned_context(observation) is not None:
        # Predecessor-bound planning: the SAME decisions over the planned
        # namespace (never a live probe answering for legacy coordinates).
        return _planned_retained_shim_authority_paths(
            root, observation, preserve_evidence=preserve_evidence, project=project
        )
    context = ProjectConfigurationStore.context(root)
    inventory_path = context.framework_path(_LEGACY_HARNESS_INVENTORY_PATH)
    if inventory_path.is_symlink() or not inventory_path.is_file():
        return frozenset()
    lift_shift_path = _project_path(
        root,
        context.framework_path(".literate/legacy-lift-shift.json")
        .relative_to(root)
        .as_posix(),
    )
    explicit_wrapper = False
    wrapper_component = LEGACY_WRAPPER_COMPONENT
    implementation = f"{LEGACY_WRAPPER_COMPONENT}/implementation"
    if lift_shift_path.is_file():
        try:
            content = (
                lift_shift_path.read_bytes()
                if observation is None
                else observation.read(".literate/legacy-lift-shift.json")
            )
            if len(content) > _MAXIMUM_UPDATE_INPUT_BYTES:
                raise ValueError("lift-and-shift evidence exceeds update input limit")
            lift_shift = (
                json.loads(content)
                if observation is None
                else observation.json_value(content, ".literate/legacy-lift-shift.json")
            )
            if not isinstance(lift_shift, dict):
                raise ValueError("lift-and-shift evidence must be an object")
            explicit_wrapper = "wrapper_component" in lift_shift
            layout = resolve_structural_layout(
                root, lift_shift, _observation=observation
            )
            wrapper_component = layout.wrapper_component
            implementation = layout.implementation_directory
        except (OSError, UnicodeError, ValueError) as exc:
            raise ProjectUpdateError(
                "project.update_retained_layout_invalid",
                "retained lift-and-shift layout is invalid or redirected",
            ) from exc
    else:
        try:
            if (
                read_retained_layout_declaration(root, _observation=observation)
                is not None
            ):
                raise RetainedLayoutError(
                    "declared layout lacks lift-and-shift evidence"
                )
        except RetainedLayoutError as exc:
            raise ProjectUpdateError(
                "project.update_retained_layout_invalid",
                "retained layout declaration is invalid or lacks "
                "lift-and-shift evidence",
            ) from exc
    if project is None and context.framework_root != root:
        project = (
            discover_project(root) if observation is None else observation.project(root)
        )

    def catalog_coordinate(relative):
        if context.framework_root == root:
            return relative
        kind, suffix = relative.split("/", 1)
        roots = getattr(
            project.definition,
            {
                "components": "component_roots",
                "flavors": "flavor_roots",
                "workflows": "workflow_roots",
                "routing": "routing_roots",
                "skills": "skill_roots",
            }[kind],
        )
        candidates = [
            f"{catalog}/{suffix}"
            for catalog in roots
            if _project_path(root, f"{catalog}/{suffix}").is_file()
        ]
        if len(candidates) > 1:
            raise ProjectUpdateError(
                "project.update_retained_layout_invalid",
                "retained shim authority is ambiguous in declared catalogs",
            )
        return candidates[0] if candidates else None

    dependents = tuple(
        catalog_coordinate(path) for path in _LEGACY_SHIM_DEPENDENT_PATHS
    )
    for relative in (implementation, *dependents):
        if relative is None:
            return frozenset()
        candidate = _project_path(root, relative)
        if candidate.is_symlink() or not candidate.exists():
            return frozenset()
    if context.framework_root != root and not explicit_wrapper:
        # Mixed catalogs may retain application source beneath components/ while
        # the producer has placed only the wrapper authority beneath litai/.
        # Select its unique current declared manifest; never rebase source.
        manifest = catalog_coordinate(f"{LEGACY_WRAPPER_COMPONENT}/component.md")
        if manifest is None:
            return frozenset()
        wrapper_component = manifest.rsplit("/", 1)[0]
    authority_paths = {
        f"{wrapper_component}/component.md",
        *(catalog_coordinate(path) for path in _LEGACY_SHIM_FLAVOR_PATHS),
    } - {None}
    if preserve_evidence:
        wrapper = root / wrapper_component
        authority_paths.update(
            path.relative_to(root).as_posix()
            for pattern in (
                "component.lock.json",
                "component.resolution-audit.json",
                "component.resolution-audit.*.json",
            )
            for path in wrapper.glob(pattern)
        )
    return frozenset(
        path
        for path in authority_paths
        if (candidate := root.joinpath(*Path(path).parts)).is_file()
        and not candidate.is_symlink()
    )


def _planned_structural_layout(root: Path, observation, lift_shift: dict):
    """``resolve_structural_layout`` answered by the PLANNED namespace.

    Every guard of ``_layout_coordinates``/``resolve_legacy_layout``/
    ``_require_declared_root_ownership`` is kept: the declaration is read and
    parsed by its owner's reader through the planned view; the legacy
    implementation keeps its historical coordinate; the wrapper coordinate is
    the retained-scaffold owner's own projection over the predecessor's
    snapshot/context pair; wrapper and implementation must be direct planned
    directories (no link or non-directory ancestor); a declared wrapper must
    carry the retained-harness role; declared root ownership must cover the
    initialized framework files and every current planned metadata file, and
    every owned path must be a direct planned file. Returns
    ``(wrapper_component, implementation_directory)``."""
    from literate_ai.adapters.retained_layout import (
        read_retained_layout_declaration,
    )
    from literate_ai.adapters.retained_scaffold_coordinates import (
        retained_scaffold_coordinate,
    )
    from literate_ai.contracts import ProjectInitializationBaseline
    from literate_ai.contracts.paths import canonical_relative_posix_path

    view = observation.retained_view()
    declaration = read_retained_layout_declaration(root, _observation=view)

    def directory(relative, message):
        if relative != "." and not observation.is_planned_directory(relative):
            raise RetainedLayoutError(message)

    if declaration is None:
        raw = lift_shift.get("implementation_directory")
        try:
            canonical_relative_posix_path(raw, label="retained implementation")
        except (TypeError, ValueError) as exc:
            raise RetainedLayoutError("retained implementation path is unsafe") from exc
        if raw != f"{LEGACY_WRAPPER_COMPONENT}/implementation":
            raise RetainedLayoutError(
                "legacy implementation requires its historical coordinate"
            )
        directory(raw, "retained implementation is unavailable or redirected")
        wrapper = retained_scaffold_coordinate(
            root, LEGACY_WRAPPER_COMPONENT, _observation=view
        )
        directory(wrapper, "retained wrapper is unavailable or redirected")
        return wrapper, raw
    if (
        lift_shift.get("implementation_directory")
        != declaration.implementation_directory
        or lift_shift.get("wrapper_component") != declaration.wrapper_component
        or lift_shift.get("layout_identity") != declaration.identity
        or lift_shift.get("previous_layout_identity")
        != declaration.previous_layout_identity
    ):
        raise RetainedLayoutError(
            "lift-and-shift evidence disagrees with the declared layout"
        )
    message = "declared retained layout is unavailable or redirected"
    directory(declaration.wrapper_component, message)
    directory(declaration.implementation_directory, message)
    manifest = f"{declaration.wrapper_component}/component.md"
    if not observation.is_planned_file(manifest):
        raise RetainedLayoutError("selected wrapper Component is unavailable")
    try:
        authoring = parse_component_markdown(
            root / manifest,
            observation.read(manifest).decode("utf-8"),
            project_root=root,
        )
    except (ComponentMarkdownError, UnicodeError, ValueError) as exc:
        raise RetainedLayoutError(message) from exc
    if "adoption-shim" not in authoring.profiles or not any(
        item.name == "legacy.pipeline" for item in authoring.provides
    ):
        raise RetainedLayoutError("selected Component lacks the retained-harness role")
    if declaration.implementation_directory == ".":
        name = ".literate/initialization-baseline.json"
        coordinate = retained_scaffold_coordinate(root, name, _observation=view)
        if not observation.is_planned_file(coordinate):
            raise RetainedLayoutError("root ownership lacks initialization baseline")
        try:
            baseline = ProjectInitializationBaseline.from_dict(
                view.json_value(view.read(name), name)
            )
        except (TypeError, ValueError, UnicodeError) as exc:
            raise RetainedLayoutError(message) from exc
        owned = set(declaration.framework_owned_paths)
        if not {item.path for item in baseline.files}.issubset(owned):
            raise RetainedLayoutError(
                "root ownership omits initialized framework files"
            )
        metadata = retained_scaffold_coordinate(root, ".literate", _observation=view)
        for path in observation.paths_beneath(root / metadata):
            if path.relative_to(root).as_posix() not in owned:
                raise RetainedLayoutError("root ownership omits current metadata")
        for relative in declaration.framework_owned_paths:
            parent = relative.rsplit("/", 1)[0] if "/" in relative else "."
            directory(parent, message)
            if not observation.is_planned_file(relative):
                raise RetainedLayoutError(
                    "root ownership names a missing or redirected file"
                )
    return declaration.wrapper_component, declaration.implementation_directory


def _planned_retained_shim_authority_paths(
    root: Path, observation, *, preserve_evidence: bool, project=None
) -> frozenset[str]:
    """``_retained_legacy_shim_authority_paths`` over the PLANNED namespace:
    the same inventory/lift-and-shift/declaration selection, catalog
    coordinates, dependent and implementation presence, wrapper selection and
    evidence globs, each answered by the predecessor-bound reader (whose live
    answers are charged, bound and re-proved at close)."""
    import fnmatch

    from literate_ai.adapters.retained_layout import (
        read_retained_layout_declaration,
    )

    context = _context(root, observation)
    inventory = _framework_coordinate(root, _LEGACY_HARNESS_INVENTORY_PATH, observation)
    if not observation.is_planned_file(inventory):
        return frozenset()
    lift_shift_name = ".literate/legacy-lift-shift.json"
    lift_shift_path = _framework_coordinate(root, lift_shift_name, observation)
    explicit_wrapper = False
    wrapper_component = LEGACY_WRAPPER_COMPONENT
    implementation = f"{LEGACY_WRAPPER_COMPONENT}/implementation"
    if observation.is_planned_file(lift_shift_path):
        try:
            content = observation.read(lift_shift_path)
            if len(content) > _MAXIMUM_UPDATE_INPUT_BYTES:
                raise ValueError("lift-and-shift evidence exceeds update input limit")
            lift_shift = observation.json_value(content, lift_shift_name)
            if not isinstance(lift_shift, dict):
                raise ValueError("lift-and-shift evidence must be an object")
            explicit_wrapper = "wrapper_component" in lift_shift
            wrapper_component, implementation = _planned_structural_layout(
                root, observation, lift_shift
            )
        except (OSError, UnicodeError, ValueError) as exc:
            raise ProjectUpdateError(
                "project.update_retained_layout_invalid",
                "retained lift-and-shift layout is invalid or redirected",
            ) from exc
    else:
        try:
            if (
                read_retained_layout_declaration(
                    root, _observation=observation.retained_view()
                )
                is not None
            ):
                raise RetainedLayoutError(
                    "declared layout lacks lift-and-shift evidence"
                )
        except RetainedLayoutError as exc:
            raise ProjectUpdateError(
                "project.update_retained_layout_invalid",
                "retained layout declaration is invalid or lacks "
                "lift-and-shift evidence",
            ) from exc
    if project is None:
        project = observation.project(root)

    def catalog_coordinate(relative):
        if context.framework_root == root:
            return relative
        kind, suffix = relative.split("/", 1)
        roots = getattr(
            project.definition,
            {
                "components": "component_roots",
                "flavors": "flavor_roots",
                "workflows": "workflow_roots",
                "routing": "routing_roots",
                "skills": "skill_roots",
            }[kind],
        )
        candidates = [
            f"{catalog}/{suffix}"
            for catalog in roots
            if observation.is_planned_file(f"{catalog}/{suffix}")
        ]
        if len(candidates) > 1:
            raise ProjectUpdateError(
                "project.update_retained_layout_invalid",
                "retained shim authority is ambiguous in declared catalogs",
            )
        return candidates[0] if candidates else None

    dependents = tuple(
        catalog_coordinate(path) for path in _LEGACY_SHIM_DEPENDENT_PATHS
    )
    for relative in (implementation, *dependents):
        if relative is None:
            return frozenset()
        if observation.node_kind(relative) in {None, "link"}:
            return frozenset()
    if context.framework_root != root and not explicit_wrapper:
        manifest = catalog_coordinate(f"{LEGACY_WRAPPER_COMPONENT}/component.md")
        if manifest is None:
            return frozenset()
        wrapper_component = manifest.rsplit("/", 1)[0]
    authority_paths = {
        f"{wrapper_component}/component.md",
        *(catalog_coordinate(path) for path in _LEGACY_SHIM_FLAVOR_PATHS),
    } - {None}
    if preserve_evidence:
        patterns = (
            "component.lock.json",
            "component.resolution-audit.json",
            "component.resolution-audit.*.json",
        )
        # ``Path.glob`` of a direct pattern: direct children only.
        for path in observation.direct_files(root / wrapper_component):
            relative = path.relative_to(root).as_posix()
            if any(fnmatch.fnmatchcase(path.name, item) for item in patterns):
                authority_paths.add(relative)
    return frozenset(
        path for path in authority_paths if observation.is_planned_file(path)
    )


def _template_placement(project, *, profile):
    """Use the same current scaffold projection for planning and application."""
    if (
        profile != "native"
        and project.definition.framework_directory == "litai"
        and project.agent_skill == project.framework_root / "SKILL.md"
    ):
        from .project_scaffold_placement import project_scaffold_placement

        return project_scaffold_placement(
            project.root, (*_TEMPLATE_FILES, *_STARTER_TEMPLATE_FILES, *_STARTER_DOCS)
        )
    return None


def _upstream_template(
    baseline_paths: set[str],
    *,
    profile: str = "generated",
    observation=None,
    placement=None,
) -> dict[str, bytes]:
    if profile == "native":
        from .native_project_bootstrap import native_template_files

        return native_template_files()
    recorded_paths = baseline_paths
    if placement is not None:
        baseline_paths = {path.removeprefix("litai/") for path in baseline_paths}
    converted = LEGACY_LIFT_SHIFT_ADR in baseline_paths
    reader = _template_text if observation is None else observation.template_text
    content = {
        destination: reader(resource).encode("utf-8")
        for destination, resource in _TEMPLATE_FILES.items()
    }
    if set(_STARTER_TEMPLATE_FILES) & baseline_paths:
        content.update(
            {
                destination: reader(resource).encode("utf-8")
                for destination, resource in _STARTER_TEMPLATE_FILES.items()
            }
        )
    content.update(
        {
            destination: render_starter_document(
                destination, converted=converted
            ).encode("utf-8")
            for destination in _STARTER_DOCS
            if destination != DEFAULT_AUTHORITY_REVIEW_DOCUMENT
        }
    )
    if placement is not None:
        # Static templates have current canonical destinations. Other recorded
        # scaffold resources are reference targets, not permission to move them:
        # a partially migrated project may still own its dynamic decision at root.
        # Metadata coordinates instead follow the declared current project context;
        # historical metadata rows must not redirect those current producers.
        reference_names = {
            row.logical
            for row in placement.files
            if row.logical not in content
            and row.logical not in {PROJECT_FILENAME, "verification/current.json"}
            and not row.logical.startswith(".literate/")
        }
        recorded = {}
        for path in recorded_paths:
            logical = path.removeprefix("litai/")
            if logical in reference_names:
                recorded.setdefault(logical, set()).add(path)
        if any(len(paths) != 1 for paths in recorded.values()):
            raise ProjectUpdateError(
                "project.update_reference_ambiguous",
                "recorded scaffold resource has ambiguous current coordinates",
            )
        placement = replace(
            placement,
            files=tuple(
                replace(row, coordinate=next(iter(recorded[row.logical])))
                if row.logical in recorded
                else row
                for row in placement.files
            ),
        )
        return {
            row.coordinate: value for row, value in placement.project_templates(content)
        }
    return content


def _classification(
    baseline: ContentIdentity | None,
    local: ContentIdentity | None,
    upstream: ContentIdentity | None,
) -> ProjectUpdateClassification:
    if upstream is None:
        return ProjectUpdateClassification.PRESERVED_DYNAMIC
    if baseline is None:
        return (
            ProjectUpdateClassification.ALREADY_CURRENT
            if local == upstream
            else ProjectUpdateClassification.UPSTREAM_ADDED
            if local is None
            else ProjectUpdateClassification.CONFLICT
        )
    if local == baseline:
        return (
            ProjectUpdateClassification.UNCHANGED
            if upstream == baseline
            else ProjectUpdateClassification.UPSTREAM_ONLY
        )
    if local == upstream:
        return ProjectUpdateClassification.ALREADY_CURRENT
    if upstream == baseline:
        return ProjectUpdateClassification.LOCAL_ONLY
    return ProjectUpdateClassification.CONFLICT


def _framework_classification(
    path: str,
    baseline: ContentIdentity | None,
    local: ContentIdentity | None,
    upstream: ContentIdentity | None,
    *,
    catalog_roots: tuple[str, ...],
    renewed: bool = False,
) -> ProjectUpdateClassification:
    """Retire untouched framework catalog authority without guessing dynamic files.

    The initialization baseline records identities but not whether a file was copied
    from a static template or rendered from project-specific input.  A path beneath a
    declared catalog root supplies the missing fact: it is authority that the framework
    can retire when the current template no longer contains it.  Files outside those
    taxonomic roots retain the conservative identity-only behavior.

    ``renewed``: the composer's renewal owner binds this exact record to the original
    Component producer in the SAME update (its bound ``renew`` row, or its ``current``
    row: the producer's own check proved the pair is its current output).  That record
    is not untouched authority even when it equals the baseline bytes: it is the
    producer's project-specific output, so it is kept as ``preserved-dynamic`` (never
    selected, never retired, never a local divergence that would change the
    upstream-added adoption rule), exactly as a rendered dynamic file.
    """

    in_catalog = any(
        path == root or path.startswith(f"{root}/") for root in catalog_roots
    )
    if baseline is not None and upstream is None and in_catalog:
        if local is None:
            return ProjectUpdateClassification.ALREADY_CURRENT
        if renewed:
            return ProjectUpdateClassification.PRESERVED_DYNAMIC
        if local == baseline:
            return ProjectUpdateClassification.UPSTREAM_ONLY
        return ProjectUpdateClassification.LOCAL_ONLY
    return _classification(baseline, local, upstream)


def _durable_producer_record(path: Path) -> bool:
    """Whether ``path`` is an ESTABLISHED endpoint of the original Component
    producer's persisted lock/audit pair, which an ordinary update never
    retires.

    Two questions are kept apart (Codex H9):

    (a) PLACEMENT: is ``path`` a producer endpoint at all?  Only the
        producer's own store coordinates answer it, never a baseline or an
        import rewrite: ``path`` is a regular file beside a Component's
        regular ``component.md`` AND it is exactly that Component's
        ``ComponentLockStore`` endpoint, or exactly the
        ``ComponentResolutionAuditStore`` endpoint for the portable target its
        name carries.  Anything else is not producer authority: False, and
        the ordinary catalog retirement rule applies unchanged.
    (b) PROOF: is the established endpoint the producer's verified CURRENT
        pair (``current_component_lock_binding``; the audit bound to that
        lock's own target and identity)?  A failed or unavailable proof
        (changed authorings or pinned inputs, a stale or foreign audit, an
        unreadable store, a store that cannot be bound) proves nothing about
        retirement: permission to delete is never inferred from a failed
        verification.  The record is kept exactly as when the proof holds.

    An ordinary content update has no positive retirement authority from the
    original producer for its own records, so an established endpoint is
    always kept (preserved-dynamic: never selected, never written); renewal
    or removal remains the producer's own step.  When placement itself cannot
    be decided (an I/O failure other than absence), the plan refuses typed
    before any write."""
    return _producer_record_authority(path) is not None


def _producer_record_authority(path: Path) -> str | None:
    """``None`` (not a producer endpoint), ``"current"`` (established and
    proved current by the producer's own records) or ``"unproven"``
    (established; the proof failed or was unavailable).  Refuses typed when
    the placement facts cannot be read."""
    import stat as stat_module

    from .component_lock_application import (
        ProjectComponentLockSetError,
        current_component_lock_binding,
    )
    from .component_locks import (
        LOCK_FILENAME,
        ComponentLockStore,
        ComponentLockStoreError,
    )
    from .component_resolution_audits import (
        _AUDIT_PREFIX,
        _AUDIT_SUFFIX,
        _PORTABLE_TARGET,
        ComponentResolutionAuditStore,
        ComponentResolutionAuditStoreError,
    )

    def regular(candidate: Path) -> bool:
        try:
            metadata = candidate.lstat()
        except FileNotFoundError:
            return False
        except OSError as exc:
            raise ProjectUpdateError(
                "project.update_producer_authority_unavailable",
                f"{candidate.name}: producer record placement could not be read",
            ) from exc
        return stat_module.S_ISREG(metadata.st_mode)

    path = Path(path)
    component = path.parent
    name = path.name
    target_name = None
    if name == LOCK_FILENAME:
        kind = "lock"
    elif (
        name.startswith(_AUDIT_PREFIX)
        and name.endswith(_AUDIT_SUFFIX)
        and _PORTABLE_TARGET.fullmatch(
            target_name := name[len(_AUDIT_PREFIX) : -len(_AUDIT_SUFFIX)]
        )
        is not None
    ):
        kind = "audit"
    else:
        return None
    if not regular(path) or not regular(component / "component.md"):
        return None
    try:
        store = (
            ComponentLockStore(component)
            if kind == "lock"
            else ComponentResolutionAuditStore(component, target_name)
        )
        endpoint = store.path
        resolved = path.resolve(strict=True)
    except (
        ComponentLockStoreError,
        ComponentResolutionAuditStoreError,
        OSError,
        ValueError,
    ):
        # The name and the Component establish the endpoint; only binding
        # the store failed. That is an unavailable proof, never retirement.
        return "unproven"
    if resolved != endpoint:
        return None
    try:
        lock, _catalog = current_component_lock_binding(component)
        if kind == "lock":
            return "current"
        if lock.target_name != target_name:
            return "unproven"
        if store.read().component_lock_identity != lock.identity:
            return "unproven"
        return "current"
    except (
        ProjectComponentLockSetError,
        ComponentLockStoreError,
        ComponentResolutionAuditStoreError,
        OSError,
        ValueError,
    ):
        return "unproven"


def _protect_dangling_roadmap_queue_owners(
    root: Path,
    files: tuple[ProjectUpdateFile, ...],
    upstream_content: dict[str, bytes],
    observation=None,
) -> tuple[ProjectUpdateFile, ...]:
    """Refuse a blind queue replacement that would strand a preserved roadmap owner.

    ``docs/roadmap/active-work.md`` is the sole resumable queue; detailed roadmap
    documents record an ``Owning queue item`` link into one of its headings. A
    mechanical upstream-only replacement of the queue file is only safe when no
    preserved dynamic roadmap document still depends on a heading the upstream
    queue does not carry. When one does, classify the queue as a conflict instead
    of applying it, so the operator resolves the collision explicitly.
    """

    context = _context(root, observation)
    relative = context.framework_root.relative_to(context.root).as_posix()
    namespace = RoadmapPaths.for_framework(None if relative == "." else relative)
    active_work_index = next(
        (index for index, item in enumerate(files) if item.path == namespace.queue),
        None,
    )
    if active_work_index is None:
        return files
    active_work_item = files[active_work_index]
    if active_work_item.classification not in (
        ProjectUpdateClassification.UPSTREAM_ONLY,
        ProjectUpdateClassification.MERGEABLE,
    ):
        return files
    upstream_active_work = (
        active_work_item.merged_text.encode("utf-8")
        if active_work_item.merged_text is not None
        else upstream_content.get(namespace.queue)
    )
    if upstream_active_work is None:
        return files
    try:
        upstream_anchors = markdown_anchors(upstream_active_work.decode("utf-8"))
    except UnicodeError:
        return files

    for item in files:
        if item.path == namespace.queue:
            continue
        if item.classification is not ProjectUpdateClassification.PRESERVED_DYNAMIC:
            continue
        if _roadmap_area(item.path, namespace) is None:
            continue
        content = _local_bytes(root, item.path, observation)
        if content is None:
            continue
        try:
            text = content.decode("utf-8")
            fields = _roadmap_header_fields(item.path, text)
            _roadmap_owner_fragment(
                path=item.path,
                value=fields["Owning queue item"],
                active_work_anchors=upstream_anchors,
                active_work_path=namespace.queue,
            )
        except (UnicodeError, DocumentationError):
            # Either the owner link is already invalid (a pre-existing defect the
            # documentation validator will surface) or it dangles specifically
            # against the upstream replacement -- both mean a mechanical
            # upstream-only apply of the queue is unsafe here.
            replaced = replace(
                active_work_item,
                classification=ProjectUpdateClassification.CONFLICT,
                merged_text=None,
            )
            return (
                files[:active_work_index] + (replaced,) + files[active_work_index + 1 :]
            )
    return files


def _hold_unplaced_template_additions(project, files, upstream):
    """Existing root authority cannot introduce a new uncontained dependency."""
    pending = {
        item.path
        for item in files
        if item.classification is ProjectUpdateClassification.UPSTREAM_ADDED
        and not item.path.startswith(project.definition.framework_directory + "/")
    }
    result = []
    for item in files:
        reason = None
        if item.path in pending:
            reason = "new framework template needs an owned contained destination"
        elif (
            item.classification
            in {
                ProjectUpdateClassification.UPSTREAM_ONLY,
                ProjectUpdateClassification.MERGEABLE,
            }
            and item.path.casefold().endswith(".md")
            and (content := upstream.get(item.path)) is not None
        ):
            text = (
                item.merged_text
                if item.merged_text is not None
                else content.decode("utf-8")
            )
            for link in extract_markdown_links(text):
                split = urlsplit(html.unescape(link.destination.strip()))
                if split.scheme or split.netloc or not split.path:
                    continue
                target = posixpath.normpath(
                    posixpath.join(posixpath.dirname(item.path), unquote(split.path))
                )
                if target in pending:
                    reason = (
                        f"template references a pending contained destination: {target}"
                    )
                    break
        if reason is not None:
            item = replace(
                item, compatibility=("project.update_layout_pending", reason)
            )
        result.append(item)
    return tuple(result)


class FilesystemProjectUpdateAdapter:
    """Classify baseline/local/current-template state without mutating the project."""

    def __init__(
        self,
        *,
        origin_provider=discover_installed_initialization_origin,
        protected_paths: frozenset[str] = frozenset(),
        base_reader=None,
        catalog_overrides=None,
        adopt_added=False,
        resolutions=None,
        _observation=None,
        _producer_renewals=None,
    ):
        self._observation = _observation
        # {coordinate: (before, after)} bytes identities of the Component
        # producer records the composer's renewal owner renews in the SAME
        # update (``project_layout_content_step.renewed_producer_records``).
        self._producer_renewals = dict(_producer_renewals or {})
        self._base_reader = base_reader
        self._origin_provider = origin_provider
        self._protected_paths = frozenset(protected_paths)
        self._catalog_overrides = dict(catalog_overrides or {})
        self._adopt_added = adopt_added
        self._resolutions = dict(resolutions or {})

    def plan(self, selected: Path, *, check_compatibility=True) -> ProjectUpdatePlan:
        observation = self._observation
        try:
            project = (
                discover_project(Path(selected))
                if observation is None
                else observation.project(Path(selected))
            )
        except ProjectError as exc:
            raise ProjectUpdateError(exc.code, exc.message) from exc
        if project is None:
            raise ProjectUpdateError(
                "project.not_found", f"no {PROJECT_FILENAME} found from {selected}"
            )
        root = project.root
        previous = _read_contract(
            root, INITIALIZATION_ORIGIN_FILE, ProjectInitializationOrigin, observation
        )
        baseline = _read_contract(
            root,
            INITIALIZATION_BASELINE_FILE,
            ProjectInitializationBaseline,
            observation,
        )
        if baseline.origin_identity != previous.identity:
            raise ProjectUpdateError(
                "project.update_origin_mismatch",
                "initialization baseline does not bind the recorded origin",
            )
        try:
            upstream = self._origin_provider()
        except ProjectInitializationError as exc:
            raise ProjectUpdateError(exc.code, exc.message) from exc
        if not isinstance(upstream, ProjectInitializationOrigin):
            raise ProjectUpdateError(
                "project.update_origin_invalid",
                "installed update origin provider returned an invalid contract",
            )
        if (
            not repository_origin_continues(
                previous.repository_url, upstream.repository_url
            )
            or upstream.distribution_name != previous.distribution_name
        ):
            raise ProjectUpdateError(
                "project.update_origin_changed",
                "installed framework origin differs from the initializing origin",
            )
        from .update_merge import UpdateBases, enrich_merge, recover_bases

        bases = UpdateBases(root) if observation is None else observation.bases()
        baseline_by_path = {item.path: item.identity for item in baseline.files}
        baseline_by_path.update(bases.identities("framework"))
        placement = _template_placement(project, profile=baseline.profile)
        upstream_content = _upstream_template(
            set(baseline_by_path),
            profile=baseline.profile,
            observation=observation,
            **({"placement": placement} if placement is not None else {}),
        )
        if baseline.profile == "native" and _planned_context(observation) is not None:
            raise ProjectUpdateError(
                "project.update_predecessor_unsupported",
                "a native profile is never planned against a layout predecessor",
            )
        if baseline.profile == "native":
            imports_path = project.framework_root / CatalogImportsFile.PATH
            if (
                project.definition.framework_directory != "litai"
                or any(not path.startswith("litai/") for path in baseline_by_path)
                or imports_path.exists()
                or imports_path.is_symlink()
                or bases.scopes["catalog"]
                or self._catalog_overrides
            ):
                raise ProjectUpdateError(
                    "project.native_update_catalog_unsupported",
                    "Minimal native updates require contained template ownership "
                    "without catalog imports",
                )
            # Application-root legacy-looking metadata is application content.
            # It grants no exclusions from the contained template policy.
            inherited = self._protected_paths
        else:
            imported = _catalog_import_paths(root, observation)
            logical_skills = (
                contained_catalog_coordinates(root)
                if _planned_context(observation) is None
                else observation.catalog_coordinates()
            )
            inherited = (
                imported
                | frozenset(logical_skills)
                | frozenset(bases.scopes["catalog"])
                | _project_owned_generation_input_paths(project, imported, observation)
                | _retained_legacy_shim_authority_paths(
                    root,
                    observation,
                    preserve_evidence=project.framework_root != root,
                    project=project,
                )
                | self._protected_paths
                | frozenset(self._catalog_overrides)
            )
        # Catalog-imported paths are classified against the resolved parent catalog
        # by the lineage adapter. Comparing them here against the installed
        # init-template snapshot reports false conflicts (or would mechanically
        # overwrite current catalog bytes with a stale template).
        if baseline.profile != "native" and project.framework_root != root:
            # A migrated generated/retained project still needs its root
            # integration ownership review. Templates cannot take over those
            # coordinates or advance a retained root agent skill independently
            # of its placement and bootstrap references.
            retained_root = (
                {project.definition.agent_skill}
                if project.agent_skill.parent == root
                else set()
            )
            inherited |= _SHARED | retained_root
        if project.framework_root != root and (
            (project.framework_root / "literate.release.json").is_file()
            if _planned_context(observation) is None
            else observation.read(
                _framework_coordinate(root, "literate.release.json", observation),
                optional=True,
            )
            is not None
        ):
            inherited |= {"literate.release.json", "litai/literate.release.json"}
        paths = sorted((set(baseline_by_path) | set(upstream_content)) - inherited)
        renewals = self._producer_renewals

        def local_identity(relative: str) -> ContentIdentity | None:
            """The record's identity as the content owner applies over it.

            A record the same update's renewal owner renews is classified at
            its RECORDED post-renewal identity: natively the live bytes must
            already be that identity; against a layout predecessor (which
            never carries renewal bytes) the predecessor shows the recorded
            pre-renewal identity and the renewal row supplies the after
            identity. Any other state refuses typed."""
            local = _local_identity(root, relative, observation)
            renewal = renewals.get(relative)
            if renewal is None:
                return local
            before, after = renewal
            if local is not None and local.uri == after:
                return local
            if observation is not None and local is not None and local.uri == before:
                return ContentIdentity.parse_uri(after)
            raise ProjectUpdateError(
                "project.update_producer_renewal_changed",
                f"{relative} is not the renewal owner's recorded producer record",
            )

        catalog_roots = tuple(
            {
                *project.definition.component_roots,
                *project.definition.flavor_roots,
                *project.definition.skill_roots,
                *project.definition.workflow_roots,
                *project.definition.routing_roots,
                *project.definition.mcp_roots,
            }
        )

        def classify(relative, baseline, local, current):
            classification = _framework_classification(
                relative,
                baseline,
                local,
                current,
                catalog_roots=catalog_roots,
                renewed=relative in renewals,
            )
            # DURABLE producer authority (every native plan, ordinary or
            # layout): a would-be catalog retirement that IS the original
            # Component producer's persisted lock/audit pair is kept. Only
            # the candidate retirement is examined, so every other file
            # (and every root without such a pair) is classified unchanged.
            # An ESTABLISHED endpoint is kept whether or not its freshness
            # proof holds: a failed or unavailable proof never grants retirement.
            if (
                classification is ProjectUpdateClassification.UPSTREAM_ONLY
                and current is None
                and observation is None
                and _durable_producer_record(_project_path(root, relative))
            ):
                return ProjectUpdateClassification.PRESERVED_DYNAMIC
            return classification

        files = tuple(
            ProjectUpdateFile(
                relative,
                classify(
                    relative,
                    baseline_by_path.get(relative),
                    local := local_identity(relative),
                    current := (
                        _identity(upstream_content[relative])
                        if relative in upstream_content
                        else None
                    ),
                ),
                baseline_by_path.get(relative),
                local,
                current,
            )
            for relative in paths
        )
        recover_bases(root, files, bases, self._base_reader, previous)
        files = tuple(
            enrich_merge(
                item,
                bases.get(item.baseline_identity),
                _local_bytes(root, item.path, observation),
                upstream_content.get(item.path),
                _observation=observation,
            )
            for item in files
        )
        files = _protect_dangling_roadmap_queue_owners(
            root, files, upstream_content, observation
        )
        from .project_update_compatibility import classify_skill_compatibility

        if check_compatibility:
            files = classify_skill_compatibility(
                project,
                files,
                upstream_content,
                catalog_overrides=self._catalog_overrides,
                adopt_added=self._adopt_added,
                resolutions=self._resolutions,
                _observation=observation,
            )
        if baseline.profile != "native" and project.framework_root != root:
            files = _hold_unplaced_template_additions(project, files, upstream_content)
        return ProjectUpdatePlan(
            project.definition.identity,
            baseline.identity,
            previous,
            upstream,
            files,
            _identity(bases.original or b""),
        )


__all__ = ["FilesystemProjectUpdateAdapter", "ProjectUpdateError"]

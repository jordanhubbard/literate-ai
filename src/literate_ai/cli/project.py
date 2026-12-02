"""Canonical project initialization and validation commands."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

from literate_ai.adapters.component_lock_application import (
    ProjectComponentLockSetError,
    current_rebuild_project_authority_identity,
)
from literate_ai.adapters.documentation_update import (
    DocumentationUpdateError,
    apply_documentation_update,
    plan_documentation_update,
)
from literate_ai.adapters.execution_dispatch import (
    ExecutionDispatchAdapterError,
    load_execution_worker_catalog,
)
from literate_ai.adapters.harness_inventory import (
    HARNESS_COMMAND_TIMEOUT_SECONDS,
    HARNESS_DIAGNOSTIC_CHARS,
    HARNESS_DIAGNOSTIC_ENVIRONMENT,
)
from literate_ai.adapters.harness_workspace import (
    HarnessWorkspaceError,
    harness_workspace_link_evidence,
    resolve_harness_workspace_links,
)
from literate_ai.adapters.project_initialization import (
    KNOWN_FLAVOR_SELECTORS,
    FilesystemProjectInitializationAdapter,
    ProjectInitializationError,
    apply_init_flavor_defaults,
    detect_repo_flavors,
    plan_convert,
    record_project_authority_review,
)
from literate_ai.adapters.project_reparenting import (
    FilesystemRepositoryReparentAdapter,
    RepositoryReparentError,
)
from literate_ai.adapters.project_update_apply import apply_project_update
from literate_ai.adapters.project_update_conflicts import (
    enrich_conflict_files,
    framework_conflict_diffs,
    lineage_conflict_diffs,
)
from literate_ai.adapters.project_update_reviews import (
    ConflictReviewError,
    review_update_conflicts,
)
from literate_ai.adapters.project_update_work_items import (
    DEFAULT_QUEUE_PATH,
    ProjectUpdateWorkItemError,
    record_work_items,
)
from literate_ai.adapters.project_updates import (
    FilesystemProjectUpdateAdapter,
    ProjectUpdateError,
)
from literate_ai.adapters.project_validation import (
    PROJECT_VALIDATION_SCHEMA,
    FilesystemProjectValidationAdapter,
    ProjectValidationError,
    validate_project,
)
from literate_ai.adapters.project_validation import (
    validated_project_authority_identity as adapter_project_authority_identity,
)
from literate_ai.adapters.repository_catalogs import plan_inherited_catalogs
from literate_ai.adapters.repository_lineage import (
    FilesystemRepositoryLineageStore,
    GitRepositoryLineageError,
    GitRepositorySnapshotProvider,
    RepositoryLineageStoreError,
    repository_parent_reference,
)
from literate_ai.adapters.repository_updates import (
    FilesystemRepositoryUpdateAdapter,
    RepositoryUpdateError,
    prospective_catalog_update_contents,
)
from literate_ai.adapters.retained_evidence_migration import (
    migrate_retained_evidence,
)
from literate_ai.adapters.retained_harness_receipts import (
    RetainedHarnessReceiptError,
    load_known_failure_report,
    run_retained_harness_receipt,
)
from literate_ai.adapters.standard_lifecycle_binding import (
    observe_installed_framework_distribution,
    observe_installed_framework_origin,
)
from literate_ai.adapters.user_assets import (
    UserAssetPathError,
    resolve_worker_config_path,
)
from literate_ai.application.project_update_work_items import (
    project_update_work_items,
)
from literate_ai.application.project_updates import ProjectUpdateService
from literate_ai.application.repository_lineage import resolve_repository_lineage
from literate_ai.application.repository_parent_follow import (
    parent_selector_kind,
)
from literate_ai.contracts import (
    ContentIdentity,
    ContractValidationError,
    ExecutionWorker,
    ProjectUpdateClassification,
    RepositoryParentReference,
    RepositoryParentSelection,
    SourceIntelligenceStage,
    SourceIntelligenceStageStatus,
)
from literate_ai.diagnostics import report_progress
from literate_ai.project_source_index import (
    CodeGraphProjectSourceIntelligence,
    ProjectSourceIntelligenceError,
)
from literate_ai.projects import (
    PROJECT_FILENAME,
    ProjectError,
    discover_project,
    validate_project_structure,
)
from literate_ai.test_receipts import (
    check_project_test_receipt,
    require_current_project_test_receipt,
    update_project_test_receipt,
)

from .errors import CLI_ERROR_MESSAGE_CHARS, CliFailure
from .repository_fetch_deadlines import repository_fetch_deadlines_from_args

PROJECT_INITIALIZATION_SCHEMA = "literate-ai/project-initialization@6"


def project_lifecycle_from_args(args) -> dict[str, Any]:
    """Plan or apply a reviewed Standard first binding or distribution rebind."""

    from literate_ai.adapters.native_project_updates import (
        apply_registered_standard_rebind,
        plan_registered_standard_rebind,
        registered_parent_for_child,
    )
    from literate_ai.application.standard_lifecycle_rebind import (
        StandardLifecycleRebindError,
        apply_standard_lifecycle_rebind,
        plan_standard_lifecycle_rebind,
    )

    try:
        parent = getattr(args, "registered_parent", None)
        if parent is None and registered_parent_for_child(Path(args.project)):
            raise CliFailure(
                "standard_rebind.registered_parent_required",
                "registered native child updates require --registered-parent PROJECT",
            )
        if args.apply:
            if args.output is not None:
                raise CliFailure(
                    "standard_rebind.output_unexpected",
                    "--output is accepted only while planning",
                )
            if args.plan is None:
                raise CliFailure(
                    "standard_rebind.plan_required",
                    "--apply requires the reviewed rebind plan path",
                )
            plan_path = Path(args.plan)
            if plan_path.is_symlink() or not plan_path.is_file():
                raise CliFailure(
                    "standard_rebind.plan_unavailable",
                    "reviewed rebind plan is unavailable or unsafe",
                )
            try:
                raw = plan_path.read_bytes()
                if not raw or len(raw) > 1024 * 1024:
                    raise ValueError
                plan = json.loads(raw)
            except (OSError, UnicodeError, json.JSONDecodeError, ValueError) as exc:
                raise CliFailure(
                    "standard_rebind.plan_invalid",
                    "reviewed rebind plan is invalid",
                ) from exc
            if not isinstance(plan, dict):
                raise CliFailure(
                    "standard_rebind.plan_invalid",
                    "reviewed rebind plan must be a JSON object",
                )
            apply = apply_standard_lifecycle_rebind
            positional = (Path(args.project), plan)
            if parent is not None:
                apply = apply_registered_standard_rebind
                positional = (Path(parent), Path(args.project), plan)
            return apply(
                *positional,
                authorize_rebind=args.authorize_rebind,
                distribution_observer=observe_installed_framework_distribution,
                origin_observer=observe_installed_framework_origin,
            )
        if args.plan is not None:
            raise CliFailure(
                "standard_rebind.plan_unexpected",
                "a plan path is accepted only with --apply",
            )
        if args.authorize_rebind:
            raise CliFailure(
                "standard_rebind.authorization_unexpected",
                "--authorize-rebind is accepted only with --apply",
            )
        planner = plan_standard_lifecycle_rebind
        positional = (Path(args.project),)
        if parent is not None:
            planner = plan_registered_standard_rebind
            positional = (Path(parent), Path(args.project))
        result = planner(
            *positional,
            distribution_observer=observe_installed_framework_distribution,
            origin_observer=observe_installed_framework_origin,
        )
        if args.output is not None:
            output = Path(args.output)
            try:
                parent = output.parent.resolve(strict=True)
                if output.exists() or output.is_symlink() or not parent.is_dir():
                    raise OSError
                descriptor = os.open(
                    parent / output.name,
                    os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0),
                    0o600,
                )
                with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
                    json.dump(result, stream, indent=2)
                    stream.write("\n")
            except OSError as exc:
                raise CliFailure(
                    "standard_rebind.output_unavailable",
                    "rebind plan output must be a new file in an existing directory",
                ) from exc
            result["output"] = str(parent / output.name)
        return result
    except StandardLifecycleRebindError as exc:
        raise CliFailure(exc.code, exc.message) from exc


def _repository_fetch_provider(args) -> GitRepositorySnapshotProvider:
    configured = os.environ.get("OBJ_DIR")
    object_root = (
        Path(configured).expanduser() if configured else Path.cwd() / "_build"
    ).resolve()
    deadlines = repository_fetch_deadlines_from_args(args)
    return GitRepositorySnapshotProvider(
        object_root / "repository-lineage",
        deadline_policy=deadlines.policy,
        deadline_provenance=deadlines.provenance,
        deadline_field_provenance=deadlines.field_provenance,
    )


def _flavor_diagnostic() -> str:
    lines = [
        "  +" + name + " (" + axis + ")"
        for name, axis in sorted(KNOWN_FLAVOR_SELECTORS.items())
    ]
    return "known selectors:\n" + "\n".join(lines)


def init_project_from_args(args) -> dict[str, Any]:
    convert = getattr(args, "convert", False)
    convert_plan = getattr(args, "convert_plan", False)
    run_baseline = getattr(args, "run_baseline", False)
    configured_baseline_timeout = getattr(args, "baseline_timeout_seconds", None)
    if configured_baseline_timeout is not None and not convert:
        raise CliFailure(
            "project.convert_timeout_requires_convert",
            "--baseline-timeout-seconds requires --convert",
        )
    baseline_timeout_seconds = (
        HARNESS_COMMAND_TIMEOUT_SECONDS
        if configured_baseline_timeout is None
        else configured_baseline_timeout
    )
    configured_diagnostic_chars = getattr(args, "baseline_diagnostic_chars", None)
    if configured_diagnostic_chars is not None and not convert:
        raise CliFailure(
            "project.convert_diagnostic_limit_requires_convert",
            "--baseline-diagnostic-chars requires --convert",
        )
    environment_diagnostic_chars = (
        os.environ.get(HARNESS_DIAGNOSTIC_ENVIRONMENT, "").strip()
        if convert and configured_diagnostic_chars is None
        else ""
    )
    if environment_diagnostic_chars:
        try:
            baseline_diagnostic_chars = int(environment_diagnostic_chars)
        except ValueError as exc:
            raise CliFailure(
                "project.convert_diagnostic_limit_invalid",
                f"{HARNESS_DIAGNOSTIC_ENVIRONMENT} must be an integer",
            ) from exc
    else:
        baseline_diagnostic_chars = (
            HARNESS_DIAGNOSTIC_CHARS
            if configured_diagnostic_chars is None
            else configured_diagnostic_chars
        )
    raw_workspace_links = tuple(getattr(args, "harness_workspace_link", ()))
    if raw_workspace_links and not convert:
        raise CliFailure(
            "harness.workspace_links_require_convert",
            "--harness-workspace-link requires --convert",
        )
    try:
        harness_workspace_links = (
            resolve_harness_workspace_links(
                raw_workspace_links,
                base=Path.cwd(),
                project_root=Path(args.path),
            )
            if raw_workspace_links
            else ()
        )
    except HarnessWorkspaceError as exc:
        raise CliFailure(exc.code, exc.message) from exc
    allow_unready = getattr(args, "allow_unready", False)
    source_intelligence_provider = getattr(args, "source_intelligence_provider", "none")
    from literate_ai.diagnostics import debug_stage

    stage_name = "convert" if convert else "init"
    if source_intelligence_provider not in {"none", "codegraph-cli"}:
        raise CliFailure(
            "project.init_source_intelligence_unsupported",
            "source-intelligence provider must be none or codegraph-cli",
        )
    if convert_plan:
        if not convert:
            raise CliFailure(
                "project.convert_plan_requires_convert",
                "litai init --plan requires --convert",
            )
        try:
            with debug_stage(stage_name, path=str(args.path)):
                report = plan_convert(
                    Path(args.path),
                    default_branch=getattr(args, "default_branch", None),
                )
                if harness_workspace_links:
                    report["workspace_links"] = harness_workspace_link_evidence(
                        harness_workspace_links
                    )
                return report
        except ProjectInitializationError as exc:
            raise CliFailure(exc.code, exc.message) from exc
    flavor_selectors: tuple[str, ...] | None = None
    if hasattr(args, "flavors"):
        # Called from the `litai init` command context (not the promote flow).
        raw = args.flavors or []
        if convert and not raw:
            # Auto-detect from the repo when --convert is given without --flavor.
            raw = detect_repo_flavors(Path(args.path))
        unknown = [f for f in raw if f.lstrip("+") not in KNOWN_FLAVOR_SELECTORS]
        if unknown:
            raise CliFailure(
                "project.init_flavor_unknown",
                "unknown flavor selector(s): "
                + ", ".join(repr(f) for f in unknown)
                + "; "
                + _flavor_diagnostic(),
            )
        flavor_selectors = apply_init_flavor_defaults(raw)
    repository_from = getattr(args, "repository_from", None)
    parent_selection = getattr(args, "parent_selection", None)
    if parent_selection is not None and not isinstance(
        parent_selection, RepositoryParentSelection
    ):
        raise CliFailure(
            "project.init_parent_selection_invalid",
            "internal parent selection must be a RepositoryParentSelection",
        )
    if repository_from is not None:
        if parent_selection is not None:
            raise CliFailure(
                "project.init_parent_selection_conflict",
                "an internal parent selection cannot be combined with --from",
            )
        try:
            parent_selection = RepositoryParentSelection.inherit(
                (repository_parent_reference(repository_from, base=Path.cwd()),)
            )
        except GitRepositoryLineageError as exc:
            raise CliFailure(exc.code, exc.message) from exc
    provider = _repository_fetch_provider(args)
    try:
        with debug_stage(stage_name, path=str(args.path)):
            initialized = FilesystemProjectInitializationAdapter(
                repository_lineage_resolver=lambda selection: (
                    resolve_repository_lineage(selection, provider)
                ),
                repository_catalog_planner=lambda lineage: plan_inherited_catalogs(
                    lineage, provider
                ),
            ).initialize(
                Path(args.path),
                project_id=args.project_id,
                profile=args.profile,
                source_intelligence_provider=source_intelligence_provider,
                empty=getattr(args, "empty", False),
                project_type=getattr(args, "project_type", None),
                bootstrap_tools=not getattr(args, "no_tool_bootstrap", False),
                flavor_selectors=flavor_selectors,
                convert=convert,
                run_baseline=run_baseline,
                baseline_timeout_seconds=baseline_timeout_seconds,
                baseline_diagnostic_chars=baseline_diagnostic_chars,
                harness_workspace_links=harness_workspace_links,
                allow_unready=allow_unready,
                parent_selection=parent_selection,
                default_branch=getattr(args, "default_branch", None),
                root_plan=(
                    Path(args.root_plan).expanduser()
                    if getattr(args, "root_plan", None) is not None
                    else None
                ),
            )
    except ProjectInitializationError as exc:
        if convert and exc.code in {
            "project.convert_ci_failed",
            "project.convert_legacy_gate_failed",
            "project.convert_wrapper_parity_failed",
            "project.convert_lift_shift_failed",
            "project.convert_lift_shift_recovery_failed",
            "project.convert_rollback_failed",
        }:
            raise CliFailure(
                exc.code,
                exc.message,
                message_limit=baseline_diagnostic_chars + CLI_ERROR_MESSAGE_CHARS,
            ) from exc
        raise CliFailure(exc.code, exc.message) from exc
    return {
        "schema": PROJECT_INITIALIZATION_SCHEMA,
        "project_id": initialized["project_id"],
        "project_identity": initialized["project_identity"],
        "project_authority_identity": initialized["project_authority_identity"],
        "profile": initialized["profile"],
        "project_type": initialized.get("project_type"),
        "source_intelligence": initialized["source_intelligence"],
        "tool_bootstrap": initialized["tool_bootstrap"],
        "prerequisites": initialized.get("prerequisites"),
        "created": initialized["created"],
        "preserved": initialized.get("preserved", []),
        "detected_languages": initialized.get("detected_languages", []),
        "initialization_origin": initialized["initialization_origin"],
        "initialization_baseline": initialized["initialization_baseline"],
        "repository_parent": initialized["repository_parent"],
        "repository_lineage": initialized["repository_lineage"],
        "repository_fetch_deadline": provider.deadline_evidence,
        "inherited_catalogs": initialized["inherited_catalogs"],
        "catalogs": initialized["catalogs"],
        "initial_lock": initialized["initial_lock"],
        "standard_binding": initialized["standard_binding"],
        "test_matrix": initialized["test_matrix"],
        "monorepo_components": initialized.get("monorepo_components"),
        "conversion_authority": initialized.get("conversion_authority"),
    }


def composed_documentation_runner(purpose_argument: str | None):
    """The ADR 0081 composed runner for this operation, or ``None`` (canonical).

    The operation purpose is resolved, reconciled with the environment nested
    calls inherit, and propagated BEFORE any validation; only the reconciled
    value decides. ``release-fresh`` from any source (argument, environment,
    CI) is canonical, and so is every purpose while no composition profile is
    reviewed (``REVIEWED_COMPOSITION_PROFILES`` is empty). The runner is
    created at route entry, so its ONE deadline covers every composed phase.
    """

    from literate_ai.adapters.documentation_authority_run import (
        configured_composition_profile,
        production_composed_runner,
    )
    from literate_ai.adapters.documentation_composition import (
        documentation_review_route,
    )
    from literate_ai.operation_purpose import (
        OperationPurposeError,
        propagate_operation_purpose,
        resolve_operation_purpose,
    )

    try:
        purpose = resolve_operation_purpose(purpose_argument)
        purpose = propagate_operation_purpose(purpose)
    except OperationPurposeError as exc:
        raise CliFailure("project.operation_purpose_invalid", str(exc)) from exc
    route = documentation_review_route(
        purpose, profile_hint=configured_composition_profile
    )
    return production_composed_runner() if route.composed else None


def validate_project_from_args(args) -> dict[str, Any]:
    """``litai project validate``: the Standard lifecycle's validation command.

    TEST-CACHE-001 row 3 adoption: its documentation semantic checks (roadmap
    and documentation graph, about 2 s of every validation) take the same
    reviewed composed route as ``documentation-review`` (ADR 0081), under the
    same purpose and profile rules, and are canonical otherwise. A composed
    FAIL is the verdict; a composed Unknown refuses; nothing else changes.
    """

    composed = composed_documentation_runner(getattr(args, "purpose", None))
    try:
        if composed is None:
            return validate_project(
                Path(args.path),
                require_authority_review=True,
                synchronize_source_intelligence=False,
            )
        return validate_project(
            Path(args.path),
            require_authority_review=True,
            synchronize_source_intelligence=False,
            composed=composed,
        )
    except ProjectValidationError as exc:
        raise CliFailure(exc.code, exc.message) from exc


def mac_project_contract_from_args(args) -> dict[str, Any]:
    """Project MAC runner authority without resolving dependencies a second time."""

    from literate_ai.adapters.mac_project_contract import (
        MacProjectContractError,
        write_mac_repository_contract,
    )

    loaded = discover_project(Path(args.project))
    if loaded is None:
        raise CliFailure(
            "project.not_found", f"no {PROJECT_FILENAME} found from {args.project}"
        )
    try:
        result = write_mac_repository_contract(
            Path(args.resolved_bom),
            project_root=loaded.root,
            project=loaded.definition.project_id,
            platforms=tuple(args.platform),
            bootstrap_command=args.bootstrap_command,
            test_command=args.test_command,
            bootstrap_creates=tuple(args.bootstrap_creates),
        )
    except MacProjectContractError as exc:
        raise CliFailure(exc.code, str(exc)) from exc
    return {
        **result,
        "project": loaded.definition.project_id,
        "written": [".mac/project.yaml", ".mac/project.contract.json"],
    }


def _parent_selector_reports(lineage) -> list[dict[str, object]]:
    selected = {item.repository_url for item in lineage.selection.parents}
    reports = []
    for node in lineage.nodes:
        if node.repository_url not in selected:
            continue
        kind = parent_selector_kind(node.requested_revision)
        reports.append(
            {
                "repository_url": node.repository_url,
                "requested_revision": node.requested_revision,
                "resolved_revision": node.resolved_revision,
                "kind": kind,
                "pinned": kind == "exact-commit",
            }
        )
    return reports


def _requested_follow_revision(
    args, parent, provider: GitRepositorySnapshotProvider
) -> str:
    from literate_ai.adapters.repository_updates import requested_follow_revision

    try:
        return requested_follow_revision(
            parent,
            provider,
            follow_ref=getattr(args, "follow_ref", None),
            unpin=bool(getattr(args, "unpin", False)),
            allow_major=bool(getattr(args, "allow_major", False)),
        )
    except RepositoryUpdateError as exc:
        raise CliFailure(exc.code, exc.message) from exc


def _attach_update_conflict_evidence(
    args,
    root: Path,
    value: dict[str, Any],
    framework_plan,
    lineage_update,
) -> None:
    """Add display-only ours/theirs diffs, and optional plan-only reviews."""

    framework_diffs = framework_conflict_diffs(root, framework_plan)
    lineage_diffs = lineage_conflict_diffs(root, lineage_update)
    value["framework"]["conflict_diffs"] = framework_diffs
    value["repository_lineage"]["conflict_diffs"] = lineage_diffs
    value["framework"]["files"] = enrich_conflict_files(
        list(value["framework"].get("files") or []), framework_diffs
    )
    value["repository_lineage"]["files"] = enrich_conflict_files(
        list(value["repository_lineage"].get("files") or []), lineage_diffs
    )
    if not getattr(args, "review_conflicts", False):
        return
    try:
        value["conflict_reviews"] = review_update_conflicts(
            [*framework_diffs, *lineage_diffs]
        )
    except ConflictReviewError as exc:
        raise CliFailure(exc.code, exc.message) from exc


def _update_contained_root_project(args, project) -> dict[str, Any]:
    """Update contained root templates through the ordinary three-way owner."""
    from literate_ai.adapters.lifecycle_lock import (
        borrow_project_lifecycle_lock,
        current_lifecycle_owner,
        project_lifecycle_lock,
        project_lifecycle_lock_path,
    )
    from literate_ai.adapters.project_initialization import INITIALIZATION_BASELINE_FILE
    from literate_ai.adapters.project_update_apply import (
        _require_native_update_git_boundary,
        _selected_update_paths,
        apply_project_update,
    )
    from literate_ai.adapters.project_updates import _read_contract
    from literate_ai.adapters.update_merge import CHECKPOINT, load_resolutions
    from literate_ai.contracts import ProjectInitializationBaseline, canonical_identity
    from literate_ai.projects import ProjectConfigurationStore

    unsupported = (
        "take_upstream",
        "keep_local",
        "record_work_items",
        "review_conflicts",
        "follow",
        "follow_ref",
        "unpin",
        "allow_minor",
        "allow_major",
    )
    if any(getattr(args, name, None) for name in unsupported):
        raise CliFailure(
            "project.native_update_options",
            "Contained template updates do not change parent selectors "
            "or create generation work",
        )
    try:
        baseline = _read_contract(
            project.root, INITIALIZATION_BASELINE_FILE, ProjectInitializationBaseline
        )
        adapter = FilesystemProjectUpdateAdapter()
        plan = adapter.plan(project.root)
        apply = bool(getattr(args, "apply", False))
        adopt_added = bool(getattr(args, "adopt_added", False))
        resolutions = (
            load_resolutions(getattr(args, "resolutions", None), plan.files)
            if apply
            else {}
        )
        lifecycle_path = project_lifecycle_lock_path(project.root)
        paths = (
            *_selected_update_paths(
                plan, adopt_added=adopt_added, resolutions=resolutions
            ),
            project.framework_root / CHECKPOINT,
            lifecycle_path,
        )
        _require_native_update_git_boundary(project.root, paths)
        identity = canonical_identity(plan.to_dict()).uri
        value: dict[str, Any] = {
            "schema": (
                "literate-ai/native-project-update@1"
                if baseline.profile == "native"
                else "literate-ai/initialized-project-update@1"
            ),
            "mode": "read-only-plan",
            "framework": plan.to_dict(),
            "plan_identity": identity,
            "apply_supported": True,
            "source_moved": False,
            "authority_review_required": False,
        }
        if not apply:
            return value

        def require_lock_path(path):
            _require_native_update_git_boundary(project.root, (path,))

        with ProjectConfigurationStore.layout_lock(project.root):
            _require_native_update_git_boundary(project.root, paths)
            operation = (
                "native-update" if baseline.profile == "native" else "framework-update"
            )
            # S7: inside an UPDATE envelope the composer already holds L2;
            # nested owners borrow it instead of a second OS acquisition.
            lifecycle = (
                borrow_project_lifecycle_lock(project.root, operation=operation)
                if current_lifecycle_owner(project.root) is not None
                else project_lifecycle_lock(
                    project.root,
                    operation=operation,
                    require_path=require_lock_path,
                    layout_locked=True,
                )
            )
            with lifecycle:
                current = adapter.plan(project.root)
                if canonical_identity(current.to_dict()).uri != identity:
                    raise ProjectUpdateError(
                        "project.update_plan_changed",
                        "Contained update inputs changed before apply",
                    )
                applied = apply_project_update(
                    plan,
                    project.root,
                    adopt_added=adopt_added,
                    resolutions=resolutions,
                    native_lock=lifecycle_path,
                    validator=lambda root: (
                        FilesystemProjectValidationAdapter().validate(
                            root,
                            require_authority_review=False,
                            include_test_receipt=False,
                        )
                    ),
                )
        value.update(
            mode="applied",
            application=applied.to_dict(),
            authority_review_required=bool(applied.applied or applied.adopted),
        )
        return value
    except ProjectUpdateError as exc:
        raise CliFailure(exc.code, exc.message) from exc


_LAYOUT_FLAGS = (
    "acknowledge",
    "expect_plan",
    "recover",
    "declare_application",
    "rewrite_reference",
    "provenance_time",
)


# Content flags the combined layout plan does NOT bind (refused, typed).
_LAYOUT_UNBOUND_CONTENT_FLAGS = (
    ("follow", "--follow"),
    ("allow_minor", "--allow-minor"),
    ("review_conflicts", "--review-conflicts"),
)


def _layout_apply_command(args, root, identity: str, stamp: str | None) -> str:
    """The exact acknowledged apply invocation for a reviewed layout plan:
    every bound decision and content choice repeated, the identity and, when
    the plan binds one, the reviewed provenance instant."""
    import shlex

    # The DISCOVERED project root, so the command is the same from any
    # directory the plan was requested from.
    words = ["litai", "update", str(root)]
    for flag, name in (
        ("--rewrite-reference", "rewrite_reference"),
        ("--declare-application", "declare_application"),
        ("--take-upstream", "take_upstream"),
        ("--keep-local", "keep_local"),
    ):
        for value in getattr(args, name, None) or ():
            words += [flag, str(value)]
    # The reviewed resolutions coordinate is resolved against THIS
    # invocation's working directory, so the command reads the same file
    # from the root, a subdirectory or another shell.
    if getattr(args, "resolutions", None):
        words += ["--resolutions", os.path.abspath(str(args.resolutions))]
    if getattr(args, "follow_ref", None):
        words += ["--follow-ref", str(args.follow_ref)]
    for flag, name in (
        ("--adopt-added", "adopt_added"),
        ("--unpin", "unpin"),
        ("--allow-major", "allow_major"),
        ("--record-work-items", "record_work_items"),
    ):
        if getattr(args, name, False):
            words.append(flag)
    # The queue is bound only with --record-work-items (project-relative).
    if getattr(args, "record_work_items", False) and getattr(args, "queue", None):
        words += ["--queue", str(args.queue)]
    # Explicit fetch deadlines: leaving one out would select the framework
    # default on the separate apply invocation.
    for flag, name in (
        ("--repository-fetch-total-seconds", "repository_fetch_total_seconds"),
        (
            "--repository-fetch-no-progress-seconds",
            "repository_fetch_no_progress_seconds",
        ),
        ("--repository-fetch-connect-seconds", "repository_fetch_connect_seconds"),
    ):
        if getattr(args, name, None) is not None:
            words += [flag, str(getattr(args, name))]
    words += ["--apply", "--acknowledge", "--expect-plan", identity]
    if stamp is not None:
        words += ["--provenance-time", stamp]
    return shlex.join(words)


# int19 (F-1): operator guidance for an envelope-less owner chain whose
# journals carry no owner-issued custody witness. It states the found state,
# that it is not recoverable automatically and that the refusal came before
# any recovery/compensation payload write (the public recover still takes the
# standard layout/lifecycle coordination). It is NOT a supported resolution
# and does not narrow, defer or amend any recovery contract.
_LEGACY_LADDER_LIMIT = 4096


def _legacy_ladder_guidance(legacy) -> str:
    if not legacy:
        return ""
    found = "; ".join(
        f"{row.get('owner')} {row.get('kind')} journal {row.get('journal')} "
        f"(schema {row.get(str(row.get('kind')) + '_schema')})"
        for row in legacy
    )
    return (
        ". Found owner journals left without an update envelope by an "
        "unreleased Literate AI 1.4 development build, without owner-issued "
        f"custody witnesses: {found}. litai update cannot prove custody of "
        "these journals, so this state is not recoverable automatically in "
        "this release. Nothing was recovered or compensated: the refusal "
        "came before any owner journal, placed file or source was written, "
        "moved or removed. Keep litai/.literate/ unchanged as evidence and "
        "report this state to the Literate AI maintainers"
    )


def _layout_failure(exc) -> CliFailure:
    """A layout refusal as a CLI failure; an envelope-less refusal that
    classified unwitnessed journals gains the operator guidance (int19)."""
    legacy = getattr(exc, "legacy", None)
    if not legacy:
        return CliFailure(exc.code, exc.message)
    return CliFailure(
        exc.code,
        exc.message + _legacy_ladder_guidance(legacy),
        message_limit=_LEGACY_LADDER_LIMIT,
    )


def _update_layout_stage(args) -> dict[str, Any] | None:
    """Run the layout stage first (PROJECT-LAYOUT-001 §5.1, §6).

    Not-derived, native and contained projects return None and keep today's
    update behaviour. Legacy and partial projects get the combined
    owner-planned layout plan, applied only as one acknowledged envelope;
    recovery-required projects resume through ``--recover``.
    """
    from literate_ai.adapters import project_layout_update as composer
    from literate_ai.adapters.project_layout_planning import ProjectLayoutPlanError

    decisions = {
        key: tuple(getattr(args, key, None) or ())
        for key in ("rewrite_reference", "declare_application")
    }
    decisions = {key: value for key, value in decisions.items() if value}
    expected = getattr(args, "expect_plan", None)

    def content():
        # Only a legacy/partial combined plan binds the content choices; other
        # states keep today's content-update contract (read lazily).
        try:
            return composer.content_decisions(
                take_upstream=tuple(getattr(args, "take_upstream", None) or ()),
                keep_local=tuple(getattr(args, "keep_local", None) or ()),
                resolutions=getattr(args, "resolutions", None),
                adopt_added=getattr(args, "adopt_added", False),
                unpin=getattr(args, "unpin", False),
                follow_ref=getattr(args, "follow_ref", None),
                allow_major=getattr(args, "allow_major", False),
                record_work_items=getattr(args, "record_work_items", False),
                queue=getattr(args, "queue", None),
            )
        except OSError as exc:
            raise CliFailure(
                "repository_update.resolutions_unreadable", str(exc)
            ) from exc

    try:
        state = composer.detect_layout_state(
            Path(args.path), declared=decisions.get("declare_application", ())
        )
    except ProjectLayoutPlanError as exc:
        if exc.code == "project.layout.project_missing":
            return None
        raise CliFailure(exc.code, exc.message) from exc
    except ProjectError as exc:
        raise CliFailure(exc.code, exc.message) from exc
    try:
        if getattr(args, "recover", False):
            if not getattr(args, "acknowledge", False) or not expected:
                raise CliFailure(
                    "project.layout.acknowledgement_required",
                    "--recover requires --acknowledge and --expect-plan",
                )
            return composer.recover_update_layout(state.root, expected)
        if state.state in {composer.NOT_DERIVED, composer.NATIVE, composer.CONTAINED}:
            declared = set(decisions.get("declare_application", ()))
            if declared and state.state != composer.NOT_DERIVED:
                # Declaring an UNDECIDED root member application-owned is the
                # only layout decision a contained project accepts (§5.5).
                if declared - set(composer.undecided_root_members(state.root)):
                    raise CliFailure(
                        "project.layout.decision_not_applicable",
                        "a decision names a path that is not a listed blocker",
                    )
            elif declared:
                raise CliFailure(
                    "project.layout.decision_not_applicable",
                    "layout decisions apply only to a derived project",
                )
            if any(
                getattr(args, name, None)
                for name in _LAYOUT_FLAGS
                if name != "declare_application"
            ):
                raise CliFailure(
                    "project.layout.decision_not_applicable",
                    "layout decisions and acknowledgement apply only to a project "
                    "that still needs containment",
                )
            return None
        if state.state == composer.BLOCKED:
            detail = (
                " (undecided: " + ", ".join(state.unknown) + "; review and use "
                "--declare-application PATH for application-owned members)"
                if state.unknown
                else ""
            )
            if state.legacy:
                raise CliFailure(
                    state.reasons[0],
                    "the project layout is blocked"
                    + _legacy_ladder_guidance(state.legacy),
                    message_limit=_LEGACY_LADDER_LIMIT,
                )
            raise CliFailure(
                state.reasons[0] if state.reasons else "project.layout.blocked",
                "the project layout is blocked; resolve the reported state first"
                + detail,
            )
        if state.state == composer.RECOVERY_REQUIRED:
            value = {
                "schema": composer.UPDATE_SCHEMA,
                "mode": "recovery-required",
                "layout": state.to_dict(),
                "writes": False,
                "exit_status": 1,
            }
            if state.update_plan_identity is not None:
                # The retained envelope's, or the canonical owner-recovery
                # plan's (§7.3), identity: never a placeholder.
                value["recover"] = (
                    "litai update --recover --acknowledge --expect-plan "
                    + state.update_plan_identity
                )
            else:
                value["recover_unavailable"] = {
                    "code": "project.layout.recovery_unavailable",
                    "reason": (
                        "no retained update envelope or canonical owner-recovery "
                        "plan binds this state; resolve the reported state first"
                    ),
                }
            return value
        from literate_ai.adapters.project_layout_content_step import content_inputs

        # Every content flag is either bound into the ONE plan identity
        # (``content_decisions``) or refused here, typed, before planning:
        # never silently ignored. TEMPORARY: --review-conflicts (advisory,
        # non-deterministic proposals that must never gain write authority;
        # only the reviewed mechanical resolution bytes are bound) is not yet
        # attached to the combined plan's conflict evidence. ``follow`` and
        # ``allow_minor`` are legacy attributes, not registered public flags.
        unbound = [
            flag
            for name, flag in _LAYOUT_UNBOUND_CONTENT_FLAGS
            if getattr(args, name, None)
        ]
        if unbound:
            raise CliFailure(
                "project.layout.update_option_unsupported",
                "a project that still needs containment does not accept "
                + ", ".join(unbound)
                + ": the combined containment update does not bind it yet",
            )
        choices = content()
        resolutions = getattr(args, "resolutions", None)
        try:
            # The content owner joins the bound choices with the exact reviewed
            # resolution bytes (its digest must equal the bound choice).
            raw = None if resolutions is None else Path(resolutions).read_bytes()
        except OSError as exc:
            raise CliFailure(
                "repository_update.resolutions_unreadable", str(exc)
            ) from exc
        # The repository fetch provider (its deadline policy) for the
        # composite content of a project with parents; it fetches only parent
        # snapshots whose identities the plans bind.
        provider = _repository_fetch_provider(args)
        # ONE import provenance instant per invocation (bound in the plan
        # identity through the content owner's provenance row): the reviewed
        # plan's instant when the operator repeats it, else now.
        stamp = getattr(args, "provenance_time", None)
        if stamp is None:
            from datetime import UTC, datetime

            stamp = datetime.now(UTC).isoformat()
        with content_inputs(choices, raw, provider=provider, provenance_time=stamp):
            plan = composer.plan_update_layout(
                state.root, decisions, state=state, content=choices
            )
        for key, paths in decisions.items():
            # A decision flag must name a listed blocker (cli precedent).
            listed = {row.get("path") for row in plan["blockers"]}
            if key == "rewrite_reference":
                # Reference edits are the METADATA owner's rows (kind "edit",
                # proof D); every owner's rows keep their own schema (content
                # rows carry no kind), so only that owner's are read here.
                listed |= {
                    effect["path"]
                    for row in plan["steps"]
                    if row["owner"] == "metadata"
                    for effect in row["effects"]
                    if effect["kind"] == "edit"
                }
            if set(paths) - listed:
                raise CliFailure(
                    "project.layout.decision_not_applicable",
                    "a decision names a path that is not a listed blocker",
                )
        value = {
            "schema": composer.UPDATE_SCHEMA,
            "mode": "read-only-plan",
            "layout": plan,
            "update_plan_identity": plan["update_plan_identity"],
            "applicable": plan["applicable"],
            "writes": False,
            "exit_status": 0 if plan["applicable"] else 1,
        }
        binds_instant = any(
            effect.get("proof") == "provenance"
            for row in plan["steps"]
            if row["owner"] == "content"
            for effect in row["effects"]
        )
        if binds_instant:
            # The plan binds this instant; apply must repeat it exactly.
            value["provenance_time"] = stamp
        value["apply_command"] = _layout_apply_command(
            args,
            state.root,
            plan["update_plan_identity"],
            stamp if binds_instant else None,
        )
        if not getattr(args, "apply", False):
            return value
        if not getattr(args, "acknowledge", False) or not expected:
            raise CliFailure(
                "project.layout.acknowledgement_required",
                "containing the project requires --acknowledge and --expect-plan",
            )
        if binds_instant and getattr(args, "provenance_time", None) is None:
            # Never a silent stale loop: a plan that binds a provenance
            # instant cannot be reproduced without the reviewed one.
            raise CliFailure(
                "project.layout.provenance_time_required",
                "this plan binds an import provenance instant; repeat the reviewed "
                "plan's provenance_time with --provenance-time (the reviewed plan "
                "output shows it and its apply_command)",
            )
        if binds_instant and plan["update_plan_identity"] != expected:
            raise CliFailure(
                "project.layout.plan_stale",
                f"with --provenance-time {stamp} the plan identity is "
                f"{plan['update_plan_identity']}, not the reviewed {expected}: the "
                "instant differs from the reviewed plan's provenance_time, or the "
                "inputs changed after review; plan again",
            )
        with content_inputs(choices, raw, provider=provider, provenance_time=stamp):
            return composer.apply_update_layout(
                state.root, expected, decisions, content=choices
            )
    except ProjectLayoutPlanError as exc:
        raise _layout_failure(exc) from exc
    except ProjectError as exc:
        raise CliFailure(exc.code, exc.message) from exc


def update_project_from_args(args) -> dict[str, Any]:
    """Plan a three-way initialized-project update; optionally record advisory items.

    The plan stays read-only. ``--record-work-items`` also appends queue entries for
    upstream deltas, which is a separate explicit act: it records decisions to make,
    never framework file changes to apply.
    """

    take_upstream = frozenset(getattr(args, "take_upstream", ()) or ())
    keep_local = frozenset(getattr(args, "keep_local", ()) or ())
    # Legacy/partial projects get ONE combined plan that binds these content
    # choices into its update_plan_identity (reviewed before apply), so the
    # layout stage runs first; every other state keeps today's contract.
    layout = _update_layout_stage(args)
    if layout is not None:
        return layout
    if (
        take_upstream or keep_local or getattr(args, "resolutions", None)
    ) and not getattr(args, "apply", False):
        raise CliFailure(
            "repository_update.resolution_requires_apply",
            "--take-upstream, --keep-local and --resolutions are explicit "
            "transaction decisions "
            "and require --apply",
        )
    return _update_project(args, take_upstream, keep_local)


def _update_project(args, take_upstream, keep_local) -> dict[str, Any]:
    from literate_ai.adapters.repository_updates import composite_protected_paths

    try:
        project = discover_project(Path(args.path))
        if project is None:
            raise CliFailure(
                "project.not_found", f"no {PROJECT_FILENAME} found from {args.path}"
            )
        report_progress("Loading recorded parent lineage")
        selection, lineage = FilesystemRepositoryLineageStore(project.root).load()
    except ProjectError as exc:
        raise CliFailure(exc.code, exc.message) from exc
    except RepositoryLineageStoreError as exc:
        raise CliFailure(exc.code, exc.message) from exc
    if project.definition.framework_directory == "litai" and not selection.parents:
        return _update_contained_root_project(args, project)
    if not selection.parents:
        provider = _repository_fetch_provider(args)
        return {
            "schema": "literate-ai/project-update-noop@1",
            "mode": "no-op",
            "reason": "explicit-root-repository-has-no-parent-chain",
            "repository_parent_identity": selection.identity.uri,
            "repository_lineage_identity": lineage.identity.uri,
            "changed": False,
            "authority_review_required": False,
            "repository_fetch_deadline": provider.deadline_evidence,
        }
    provider = _repository_fetch_provider(args)
    follow_revision = _requested_follow_revision(args, selection.parents[0], provider)
    follow_selection = None
    if follow_revision != selection.parents[0].requested_revision:
        if len(selection.parents) != 1:
            raise CliFailure(
                "repository_update.follow_requires_single_parent",
                "parent follow flags require exactly one direct parent",
            )
        follow_selection = RepositoryParentSelection.inherit(
            (
                RepositoryParentReference(
                    selection.parents[0].repository_url, follow_revision
                ),
            )
        )
    follow_applied: dict[str, object] | None = None
    reparent = None
    reparent_staged = False

    def rollback_staged_reparent() -> None:
        if not reparent_staged:
            return
        assert reparent is not None and follow_plan is not None
        try:
            reparent.rollback_staged_update(Path(args.path), follow_plan)
        except RepositoryReparentError as rollback_error:
            raise CliFailure(
                "repository_update.rollback_failed",
                "composite project update failed and its staged parent selector "
                "could not be rolled back",
            ) from rollback_error

    try:
        follow_plan = None
        if follow_selection is not None:
            report_progress(f"Planning parent-selector change to {follow_revision}")
            reparent = FilesystemRepositoryReparentAdapter(
                resolver=lambda item: resolve_repository_lineage(item, provider)
            )
            follow_plan = reparent.plan(Path(args.path), follow_selection)
            if getattr(args, "apply", False):
                report_progress("Staging parent-selector change")
                follow_applied = reparent.apply(
                    Path(args.path), follow_plan, validate_authority=False
                )
                reparent_staged = True
            else:
                follow_applied = None
        report_progress("Planning inherited catalog and framework updates")
        repository_updates = FilesystemRepositoryUpdateAdapter(
            lineage_resolver=lambda item: resolve_repository_lineage(item, provider),
            catalog_planner=lambda prospective: plan_inherited_catalogs(
                prospective, provider
            ),
            base_reader=provider.update_blobs,
        )
        if follow_plan is not None and not getattr(args, "apply", False):
            lineage_update = repository_updates.plan(
                Path(args.path), reparent_plan=follow_plan
            )
        else:
            lineage_update = repository_updates.plan(Path(args.path))
        # The ONE take-upstream / keep-local validation and protected-path
        # derivation, shared with the layout content owner (predecessor mode).
        protected_paths = composite_protected_paths(
            lineage_update.contract.files,
            take_upstream=take_upstream,
            keep_local=keep_local,
            adopt_added=getattr(args, "adopt_added", False),
        )
        report_progress("Classifying framework templates")
        # Resolve reviewed text choices before projecting the one complete
        # prospective catalog. The final returned plan always checks its closure.
        framework_plan = FilesystemProjectUpdateAdapter(
            protected_paths=protected_paths, base_reader=provider.update_blobs
        ).plan(Path(args.path), check_compatibility=False)
        from literate_ai.adapters.update_merge import load_resolutions

        resolutions = load_resolutions(
            getattr(args, "resolutions", None),
            (*framework_plan.files, *lineage_update.contract.files),
        )
        if set(resolutions) & (take_upstream | keep_local):
            raise ProjectUpdateError(
                "project.update_resolution_invalid",
                "a path has multiple resolution choices",
            )
        framework_paths = {item.path for item in framework_plan.files}
        framework_resolutions = {
            path: review
            for path, review in resolutions.items()
            if path in framework_paths
        }

        def complete_framework_plan(root: Path):
            catalog_overrides = prospective_catalog_update_contents(
                root,
                lineage_update,
                adopt_added=getattr(args, "adopt_added", False),
                take_upstream=take_upstream,
                keep_local=keep_local,
                resolutions={
                    path: review
                    for path, review in resolutions.items()
                    if path not in framework_paths
                },
            )
            return ProjectUpdateService(
                FilesystemProjectUpdateAdapter(
                    protected_paths=protected_paths,
                    base_reader=provider.update_blobs,
                    catalog_overrides=catalog_overrides,
                    adopt_added=getattr(args, "adopt_added", False),
                    resolutions=framework_resolutions,
                )
            ).plan(root)

        framework_plan = complete_framework_plan(project.root)
    except (ProjectUpdateError, RepositoryUpdateError, RepositoryReparentError) as exc:
        rollback_staged_reparent()
        raise CliFailure(exc.code, exc.message) from exc
    except BaseException:
        rollback_staged_reparent()
        raise
    reported_lineage = lineage
    if follow_plan is not None:
        reported_lineage = follow_plan.prospective_lineage
    value = {
        "schema": "literate-ai/composite-project-update@1",
        "mode": "read-only-plan",
        "framework": framework_plan.to_dict(),
        "repository_lineage": lineage_update.contract.to_dict(),
        "parent_selectors": _parent_selector_reports(reported_lineage),
        "changed": framework_plan.previous_origin != framework_plan.upstream_origin
        or lineage_update.contract.changed
        or follow_plan is not None,
        "apply_supported": True,
        "repository_fetch_deadline": provider.deadline_evidence,
    }
    if follow_plan is not None:
        value["follow"] = {
            "schema": "literate-ai/repository-parent-follow@1",
            "from": selection.parents[0].requested_revision,
            "to": follow_revision,
            "plan": follow_plan.to_dict(),
        }
        if getattr(args, "apply", False):
            value["follow"]["applied"] = follow_applied

    try:
        _attach_update_conflict_evidence(
            args, Path(args.path).resolve(), value, framework_plan, lineage_update
        )
    except BaseException:
        rollback_staged_reparent()
        raise

    if getattr(args, "apply", False):
        try:
            report_progress("Applying inherited catalog updates")

            def preflight_complete_project(root: Path) -> None:
                current = complete_framework_plan(root)
                if current.identity == framework_plan.identity:
                    return
                previous = {
                    item.path: item.compatibility for item in framework_plan.files
                }
                for item in current.files:
                    if (
                        item.compatibility is not None
                        and item.compatibility != previous.get(item.path)
                    ):
                        raise ProjectUpdateError(*item.compatibility)
                raise ProjectUpdateError(
                    "project.update_local_changed",
                    "framework or skill catalog inputs changed; re-plan",
                )

            def finalize_complete_project(root: Path) -> None:
                nonlocal framework_plan, applied, evidence_migration
                # Parent authority has precedence over distribution templates. Re-plan
                # after inherited catalogs settle, while retaining refused parent paths
                # as local authority, then validate the one complete prospective tree.
                framework_plan = ProjectUpdateService(
                    FilesystemProjectUpdateAdapter(
                        protected_paths=protected_paths,
                        base_reader=provider.update_blobs,
                        adopt_added=getattr(args, "adopt_added", False),
                        resolutions=framework_resolutions,
                    )
                ).plan(root)
                applied = apply_project_update(
                    framework_plan,
                    root,
                    adopt_added=getattr(args, "adopt_added", False),
                    resolutions={
                        item.path: resolutions[item.path]
                        for item in framework_plan.files
                        if item.path in resolutions
                    },
                    validator=lambda candidate: validate_project(
                        candidate,
                        require_authority_review=False,
                        synchronize_source_intelligence=True,
                    ),
                )
                # Retained-harness evidence recorded under an older release's
                # schema is not a template file the classifier above knows
                # about; migrate it narrowly so the 0.11.0 receipt front door
                # can read qualified 0.9.0 parity and source-scope evidence.
                evidence_migration = migrate_retained_evidence(root)

            applied = None
            evidence_migration = None
            repository_applied = repository_updates.apply(
                Path(args.path),
                lineage_update,
                adopt_added=getattr(args, "adopt_added", False),
                take_upstream=take_upstream,
                keep_local=keep_local,
                finalizer=finalize_complete_project,
                preflight=preflight_complete_project,
                resolutions={
                    item.path: resolutions[item.path]
                    for item in lineage_update.contract.files
                    if item.path in resolutions
                },
            )
            assert applied is not None
        except (ProjectUpdateError, RepositoryUpdateError) as exc:
            rollback_staged_reparent()
            raise CliFailure(exc.code, exc.message) from exc
        framework_diffs = value["framework"].get("conflict_diffs", [])
        value["framework"] = framework_plan.to_dict()
        value["framework"]["conflict_diffs"] = framework_diffs
        value["framework"]["files"] = enrich_conflict_files(
            value["framework"]["files"], framework_diffs
        )
        value["repository_lineage"]["applied"] = repository_applied.to_dict()
        value["repository_lineage"]["applied"]["merged"] = [
            item.path
            for item in lineage_update.contract.files
            if item.classification is ProjectUpdateClassification.MERGEABLE
            or resolutions.get(item.path, {}).get("decision") == "merge"
        ]
        value["repository_lineage"]["applied"]["resolutions"] = [
            {**resolutions[item.path], "applied": True}
            for item in lineage_update.contract.files
            if item.path in resolutions
        ]
        value["framework"]["applied"] = applied.to_dict()
        if evidence_migration is not None and evidence_migration.migrated:
            value["retained_evidence_migration"] = evidence_migration.to_dict()
        value["mode"] = "applied"

    if not getattr(args, "record_work_items", False):
        return value

    items = project_update_work_items(framework_plan)
    value["work_items"] = [item.to_dict() for item in items]
    try:
        recorded = record_work_items(
            Path(args.path).resolve(),
            items,
            queue_path=getattr(args, "queue", DEFAULT_QUEUE_PATH),
        )
    except ProjectUpdateWorkItemError as exc:
        raise CliFailure(exc.code, exc.message) from exc
    value["work_items_recorded"] = recorded.to_dict()
    if recorded.recorded:
        # The queue is a declared document, so appending to it invalidates the review
        # marker by design. Say so here rather than let the next gate surprise anyone.
        value["work_items_recorded"]["authority_review_required"] = True
    return value


def reparent_project_from_args(args) -> dict[str, Any]:
    """Plan, and only with ``--apply`` change, complete repository ancestry."""

    raw = args.parent.strip() if isinstance(args.parent, str) else ""
    if raw.casefold() == "none":
        prospective = RepositoryParentSelection.root()
    else:
        try:
            prospective = RepositoryParentSelection.inherit(
                (repository_parent_reference(raw, base=Path.cwd()),)
            )
        except GitRepositoryLineageError as exc:
            raise CliFailure(exc.code, exc.message) from exc
    from literate_ai.adapters import project_layout_update as composer
    from literate_ai.adapters.project_layout_planning import ProjectLayoutPlanError

    try:
        layout = composer.detect_layout_state(Path(args.project))
    except ProjectLayoutPlanError as exc:
        # Only "no project here" falls through to the adapter's own typed
        # not-found refusal; every other layout failure is preserved.
        if exc.code != "project.layout.project_missing":
            raise CliFailure(exc.code, exc.message) from exc
        layout = None
    except ProjectError as exc:
        raise CliFailure(exc.code, exc.message) from exc
    if layout is not None and layout.state == composer.BLOCKED:
        raise CliFailure(
            layout.reasons[0] if layout.reasons else "project.layout.blocked",
            "the project layout is blocked; resolve it before reparenting",
        )
    if layout is not None and layout.state in {
        composer.LEGACY,
        composer.PARTIAL,
        composer.RECOVERY_REQUIRED,
    }:
        raise CliFailure(
            "project.layout.update_required",
            "contain this project with litai update before reparenting it",
        )
    provider = _repository_fetch_provider(args)
    adapter = FilesystemRepositoryReparentAdapter(
        resolver=lambda selection: resolve_repository_lineage(selection, provider)
    )
    try:
        plan = adapter.plan(Path(args.project), prospective)
        value = plan.to_dict()
        value["repository_fetch_deadline"] = provider.deadline_evidence
        if getattr(args, "apply", False):
            value["applied"] = adapter.apply(Path(args.project), plan)
            value["mode"] = "applied"
        return value
    except RepositoryReparentError as exc:
        raise CliFailure(exc.code, exc.message) from exc


def project_source_intelligence_from_args(args) -> dict[str, Any]:
    """Synchronize or check explicitly configured project source intelligence."""

    try:
        project = discover_project(Path(args.path))
    except ProjectError as exc:
        raise CliFailure(exc.code, exc.message) from exc
    if project is None:
        raise CliFailure(
            "project.not_found", f"no {PROJECT_FILENAME} found from {args.path}"
        )
    try:
        validate_project_structure(project)
        policy = project.definition.source_intelligence
        if policy.provider_id == "none":
            raise CliFailure(
                "project.source_intelligence_disabled",
                "project source intelligence explicitly selects provider 'none'",
            )
        provider = CodeGraphProjectSourceIntelligence(
            policy,
            binary=getattr(args, "binary", None),
        )
        mode = policy.mode_for(SourceIntelligenceStage.PROJECT_MAINTENANCE)
        if args.source_intelligence_command == "sync":
            observation = provider.sync(project.root)
        elif args.source_intelligence_command == "check":
            observation = provider.check(project.root)
        else:
            raise CliFailure(
                "cli.usage", "a project source-intelligence command is required"
            )
        return {
            "schema": "literate-ai/source-intelligence-command-result@1",
            "status": SourceIntelligenceStageStatus(
                SourceIntelligenceStage.PROJECT_MAINTENANCE,
                mode,
                "current",
                policy.provider_id,
            ).to_dict(),
            "observation": observation,
        }
    except (ProjectError, ProjectSourceIntelligenceError) as exc:
        raise CliFailure(exc.code, exc.message) from exc


def project_layout_from_args(args) -> dict[str, Any]:
    """Dispatch read-only inspection and explicitly acknowledged placement."""
    from literate_ai.adapters.project_layout_migration import (
        apply_legacy_layout_migration,
        plan_legacy_layout_migration,
        recover_legacy_layout_migration,
    )
    from literate_ai.adapters.project_layout_planning import (
        ProjectLayoutPlanError,
        plan_project_layout,
    )

    try:
        project = Path(args.project)
        if args.layout_command in {"renew", "finalize"}:
            framework_scope = bool(getattr(args, "place_framework_authority", False))
            catalog_scope = bool(getattr(args, "place_imported_catalogs", False))
            if framework_scope == catalog_scope or any(
                getattr(args, name, False)
                for name in (
                    "rewrite_reference",
                    "place_forward_skills",
                    "place_release_policy",
                )
            ):
                raise ProjectLayoutPlanError(
                    "framework_scope_conflict",
                    "select exactly one original Component placement scope",
                )
            if (
                framework_scope
                and getattr(args, "successor_plan_identity", None) is not None
            ):
                raise ProjectLayoutPlanError(
                    "framework_scope_conflict",
                    "successor identity belongs to the catalog Component scope",
                )
            if args.layout_command == "finalize":
                from .layout_component_commands import finalize_layout_from_args

                return finalize_layout_from_args(args)
            if catalog_scope:
                from .layout_component_commands import renew_catalog_from_args

                return renew_catalog_from_args(args)
        if getattr(args, "place_framework_authority", False):
            if getattr(args, "successor_plan_identity", None) is not None:
                raise ProjectLayoutPlanError(
                    "framework_scope_conflict",
                    "successor identity belongs to catalog recovery",
                )
            approved_references = tuple(getattr(args, "rewrite_reference", ()))
            if (
                approved_references
                and (
                    approved_references != ("litai/literate.release.json",)
                    or args.layout_command not in {"plan", "apply"}
                )
            ) or any(
                getattr(args, field, False)
                for field in (
                    "place_forward_skills",
                    "place_imported_catalogs",
                    "place_release_policy",
                )
            ):
                raise ProjectLayoutPlanError(
                    "framework_scope_conflict",
                    "framework authority scope cannot mix other placements",
                )
            from literate_ai._filesystem import require_safe_directory
            from literate_ai.adapters.project_layout_framework_ingress import (
                close_observed_framework_selection,
                read_existing_framework_authority,
            )
            from literate_ai.adapters.project_layout_framework_transaction import (
                apply_framework_authority,
                journal_path,
                recover_framework_authority,
            )
            from literate_ai.projects import ProjectConfigurationStore

            if args.layout_command == "plan":
                if not args.migration:
                    raise ProjectLayoutPlanError(
                        "framework_scope_conflict",
                        "framework authority placement requires --migration",
                    )
                plan, selected = read_existing_framework_authority(
                    project,
                    **(
                        {"approved_references": approved_references}
                        if approved_references
                        else {}
                    ),
                )
                try:
                    return plan
                finally:
                    close_observed_framework_selection(selected)
            if not args.acknowledge:
                raise ProjectLayoutPlanError(
                    "acknowledgement_required",
                    "acknowledge the exact framework authority migration plan",
                )
            if args.layout_command == "renew":
                from .layout_framework_renewal import renew_framework_from_args

                return renew_framework_from_args(args)
            if args.layout_command == "recover":
                # Recovery owns exact original native facts, even while the
                # manifest is backed up. Do not reconstruct a live source owner.
                root = project.absolute()
                require_safe_directory(journal_path(root, args.plan_identity))
                with ProjectConfigurationStore.layout_lock(root):
                    return recover_framework_authority(root, args.plan_identity)
            snapshot = ProjectConfigurationStore.discover(project)
            if (
                snapshot is None
                or ProjectConfigurationStore.context(snapshot.root).framework_root
                != snapshot.root / "litai"
            ):
                raise ProjectLayoutPlanError(
                    "framework_migration_profile",
                    "framework authority requires existing contained project metadata",
                )
            with ProjectConfigurationStore.layout_lock(snapshot.root):
                plan, selected = read_existing_framework_authority(
                    snapshot.root,
                    **(
                        {"approved_references": approved_references}
                        if approved_references
                        else {}
                    ),
                )
                try:
                    return apply_framework_authority(selected, args.plan_identity)
                finally:
                    close_observed_framework_selection(selected)
        if args.layout_command == "apply":
            return apply_legacy_layout_migration(
                project,
                args.plan_identity,
                acknowledge=args.acknowledge,
                references=tuple(args.rewrite_reference),
                place_forward_skills=args.place_forward_skills,
                place_imported_catalogs=args.place_imported_catalogs,
                place_release_policy=args.place_release_policy,
            )
        if args.layout_command == "recover":
            return recover_legacy_layout_migration(
                project,
                args.plan_identity,
                acknowledge=args.acknowledge,
                **(
                    {"successor_plan_identity": args.successor_plan_identity}
                    if getattr(args, "successor_plan_identity", None) is not None
                    else {}
                ),
            )
        if args.migration:
            return plan_legacy_layout_migration(
                project,
                tuple(args.rewrite_reference),
                place_forward_skills=args.place_forward_skills,
                place_imported_catalogs=args.place_imported_catalogs,
                place_release_policy=args.place_release_policy,
            )
        if (
            args.rewrite_reference
            or args.place_forward_skills
            or args.place_imported_catalogs
            or args.place_release_policy
        ):
            raise ProjectLayoutPlanError(
                "reference_authority",
                "reference and Skill placement require --migration",
            )
        return plan_project_layout(project)
    except (ProjectLayoutPlanError, ProjectError, ProjectUpdateError) as exc:
        raise CliFailure(exc.code, str(exc)) from exc
    except (OSError, ValueError, RuntimeError) as exc:
        raise CliFailure(
            "project.layout.invalid",
            "project containment inputs could not be inspected safely",
        ) from exc


def agent_entrypoints_from_args(args) -> dict[str, Any]:
    """Audit owned delegates without changing source or adoption authority."""
    from literate_ai.adapters.agent_entrypoints import audit_agent_entrypoints

    try:
        project = discover_project(Path(args.path))
        if project is None:
            raise CliFailure("project.not_found", "no canonical project found")
        return audit_agent_entrypoints(project)
    except CliFailure:
        raise
    except ProjectError as exc:
        raise CliFailure(exc.code, exc.message) from exc
    except (OSError, ValueError, RuntimeError) as exc:
        raise CliFailure(
            "project.agent_entrypoints_invalid",
            "agent entry points could not be inspected",
        ) from exc


def parent_readme_from_args(args) -> dict[str, Any]:
    """Use the installed runtime to reconcile the selected project's README."""
    from literate_ai.adapters.parent_readme import (
        ParentReadmeError,
        parse_browser_urls,
        reconcile_parent_readme,
    )
    from literate_ai.adapters.repository_lineage import RepositoryLineageStoreError

    try:
        project = discover_project(Path(args.path))
        if project is None:
            raise CliFailure(
                "project.not_found", "no canonical project found from the selected path"
            )
        return reconcile_parent_readme(
            project.root,
            apply=args.apply,
            browser_urls=parse_browser_urls(args.browser_url),
        )
    except CliFailure:
        raise
    except ParentReadmeError as exc:
        raise CliFailure("project.parent_readme_invalid", str(exc)) from exc
    except (ProjectError, RepositoryLineageStoreError) as exc:
        raise CliFailure(exc.code, exc.message) from exc
    except (OSError, ValueError, RuntimeError) as exc:
        raise CliFailure(
            "project.parent_readme_invalid",
            "parent authority or README is unavailable or invalid",
        ) from exc


def documentation_review_from_args(args) -> dict[str, Any]:
    """Calculate or atomically record the validated current review marker.

    The operation purpose (ADR 0081) is resolved, reconciled with the
    environment nested calls inherit, and propagated before any validation
    runs. The reconciled value decides the route; every route is canonical
    while no composition profile is reviewed.
    """

    from literate_ai.adapters.documentation_authority_run import (
        configured_composition_profile,
        production_composed_runner,
    )
    from literate_ai.adapters.documentation_composition import (
        documentation_review_route,
    )
    from literate_ai.operation_purpose import (
        OperationPurposeError,
        propagate_operation_purpose,
        resolve_operation_purpose,
    )

    try:
        purpose = resolve_operation_purpose(getattr(args, "purpose", None))
        purpose = propagate_operation_purpose(purpose)
    except OperationPurposeError as exc:
        raise CliFailure("project.operation_purpose_invalid", str(exc)) from exc
    route = documentation_review_route(
        purpose, profile_hint=configured_composition_profile
    )
    # ONE operation deadline, created at route entry, for every composed phase.
    composed = production_composed_runner() if route.composed else None
    if composed is not None and getattr(args, "record", False):
        raise CliFailure(
            "project.documentation_composition_unavailable",
            "recording authority stays canonical; refusing the composed route",
        )
    try:
        selected = Path(args.path)
        if not getattr(args, "record", False):
            adapter = FilesystemProjectValidationAdapter()
            review = (
                adapter.documentation_review(selected)
                if composed is None
                else adapter.documentation_review(selected, composed=composed)
            )
            if (
                getattr(args, "require_current", False)
                and review.get("state") != "current"
            ):
                raise CliFailure(
                    "project.documentation_authority_review_stale",
                    "Documentation authority is not current; review the changes and "
                    "record them with project documentation-review --record.",
                )
            return review
        return record_project_authority_review(selected)
    except ProjectInitializationError as exc:
        raise CliFailure(exc.code, exc.message) from exc
    except ProjectValidationError as exc:
        raise CliFailure(exc.code, exc.message) from exc


def documentation_update_from_args(args) -> dict[str, Any]:
    """Plan or explicitly apply bounded documentation reconciliation."""

    apply = bool(getattr(args, "apply", False))
    allow_model_egress = bool(getattr(args, "allow_model_egress", False))
    model = getattr(args, "model", None)
    if apply != allow_model_egress:
        raise CliFailure(
            "project.documentation_update_authorization_required",
            "documentation update application requires both --apply and "
            "--allow-model-egress",
        )
    if model is not None and not apply:
        raise CliFailure(
            "project.documentation_update_model_not_allowed",
            "--model is valid only with --apply and --allow-model-egress",
        )
    try:
        selected = Path(args.path)
        project = discover_project(selected)
        if project is None:
            raise CliFailure(
                "project.not_found", f"no {PROJECT_FILENAME} found from {selected}"
            )
        validator = FilesystemProjectValidationAdapter()
        validation = validator.validate(
            selected,
            require_authority_review=False,
            include_test_receipt=True,
            synchronize_source_intelligence=False,
        )
        review_value = validation.get("authority_review")
        if not isinstance(review_value, dict):
            raise DocumentationUpdateError(
                "project.documentation_update_failed",
                "project validation did not return documentation review evidence",
            )
        review = review_value
        receipt = validation.get("test_receipt", {})
        receipt_state = (
            str(receipt.get("state", "unknown"))
            if isinstance(receipt, dict)
            else "unknown"
        )
        if apply:
            from literate_ai.adapters.models import CodingCliTaskRunner

            post_review: dict[str, object] = {}

            def validate_documentation_result() -> dict[str, object]:
                post_review.update(validator.documentation_review(project.root))
                return post_review

            result = apply_documentation_update(
                project,
                review=review,
                receipt_state=receipt_state,
                authority=validation,
                task_runner=CodingCliTaskRunner(),
                model=model,
                validate_result=validate_documentation_result,
            )
            if not post_review:
                post_review.update(review)
            marker = result.get("marker")
            inventory = result.get("inventory")
            if not isinstance(marker, dict) or not isinstance(inventory, dict):
                raise DocumentationUpdateError(
                    "project.documentation_update_failed",
                    "documentation update did not return marker evidence",
                )
            marker.update(
                {
                    "after": post_review.get("state"),
                    "authority_identity": post_review.get("authority_identity"),
                    "expected_marker": post_review.get("expected_marker"),
                }
            )
            inventory.update(
                {
                    "authority_identity": post_review.get("authority_identity"),
                    "marker_state": post_review.get("state"),
                }
            )
            return result
        return plan_documentation_update(
            project, review=review, receipt_state=receipt_state
        )
    except (
        DocumentationUpdateError,
        ProjectError,
        ProjectValidationError,
        ValueError,
    ) as exc:
        if isinstance(exc, CliFailure):
            raise
        raise CliFailure(
            getattr(exc, "code", "project.documentation_update_failed"),
            getattr(exc, "message", str(exc)),
        ) from exc


def project_test_receipt_from_args(args) -> dict[str, Any]:
    """Update or verify the one configured, replaceable project test receipt."""

    if args.test_receipt_command == "verify-evidence":
        from .evidence_verification import verify_evidence_from_args

        return verify_evidence_from_args(args)
    if args.test_receipt_command == "require-current-evidence":
        from .evidence_verification import require_current_evidence_from_args

        return require_current_evidence_from_args(args)
    if args.test_receipt_command == "publish-evidence":
        from .evidence_publication import publish_evidence_from_args

        return publish_evidence_from_args(args)

    if args.test_receipt_command == "promote-retained":
        from literate_ai.adapters.readonly_authority import strict_readonly_authority

        with strict_readonly_authority():
            return _project_test_receipt_from_args(args)

    if args.test_receipt_command in {"run-retained", "update"}:
        from literate_ai.adapters.lifecycle_lock import (
            ProjectLifecycleLockError,
            project_lifecycle_lock,
        )

        try:
            project = discover_project(Path(args.project))
            if project is not None:
                with project_lifecycle_lock(
                    project.root, operation=f"test-receipt.{args.test_receipt_command}"
                ):
                    return _project_test_receipt_from_args(args)
        except (ProjectError, ProjectLifecycleLockError) as exc:
            raise CliFailure(exc.code, exc.message) from exc
    return _project_test_receipt_from_args(args)


def _project_test_receipt_from_args(args) -> dict[str, Any]:
    selected = Path(args.project)
    try:
        project_revision_identity = (
            adapter_project_authority_identity(
                selected,
                synchronize_source_intelligence=False,
            )
            if args.test_receipt_command == "promote-retained"
            else adapter_project_authority_identity(selected)
        )
    except ProjectValidationError as exc:
        raise CliFailure(exc.code, exc.message) from exc
    try:
        project = discover_project(selected)
    except ProjectError as exc:
        raise CliFailure(exc.code, exc.message) from exc
    if project is None:
        raise CliFailure(
            "project.not_found", f"no {PROJECT_FILENAME} found from {selected}"
        )
    try:
        if args.test_receipt_command == "run-retained":
            candidate = Path(args.candidate)
            evidence = (
                Path(args.evidence)
                if args.evidence is not None
                else candidate.with_name(f"{candidate.stem}.evidence.json")
            )
            report = (
                None
                if args.known_failure_report is None
                else load_known_failure_report(Path(args.known_failure_report))
            )
            try:
                harness_workspace_links = resolve_harness_workspace_links(
                    tuple(args.harness_workspace_link),
                    base=Path.cwd(),
                    project_root=project.root,
                )
            except HarnessWorkspaceError as exc:
                raise CliFailure(exc.code, exc.message) from exc
            execution_worker, worker_catalog_identity = (
                _select_retained_execution_worker(args, project.root)
            )
            return run_retained_harness_receipt(
                project,
                candidate_path=candidate,
                evidence_path=evidence,
                worker_id=args.worker_id,
                timeout_seconds=args.timeout_seconds,
                known_failure_report=report,
                harness_workspace_links=harness_workspace_links,
                execution_worker=execution_worker,
                worker_catalog_identity=worker_catalog_identity,
            )
        if args.test_receipt_command == "promote-retained":
            from literate_ai.contracts.projects import StandardProjectLifecycleDriver

            from .rebuild import _resolve_standard_binding
            from .retained_project import promote_retained_receipt_from_args

            driver = project.definition.lifecycle_driver
            if not isinstance(driver, StandardProjectLifecycleDriver):
                raise CliFailure(
                    "retained_project.standard_required",
                    "Retained-project promotion requires the Standard lifecycle",
                )
            return promote_retained_receipt_from_args(
                project, _resolve_standard_binding(driver), args
            )
        if args.test_receipt_command == "update":
            return update_project_test_receipt(
                project,
                Path(args.candidate),
                project_revision_identity=project_revision_identity,
            )
        if args.test_receipt_command == "check":
            return check_project_test_receipt(
                project,
                Path(args.candidate),
                project_revision_identity=project_revision_identity,
            )
        if args.test_receipt_command == "require-current":
            try:
                return require_current_project_test_receipt(
                    project, project_revision_identity=project_revision_identity
                )
            except ProjectError as exc:
                if exc.code != "project.test_receipt_stale":
                    raise
                base_stale = exc
            try:
                locked_revision = current_rebuild_project_authority_identity(
                    project, project_revision_identity
                )
            except ProjectComponentLockSetError:
                assert base_stale is not None
                raise base_stale from None
            return require_current_project_test_receipt(
                project, project_revision_identity=locked_revision
            )
    except (
        ProjectError,
        ProjectComponentLockSetError,
        RetainedHarnessReceiptError,
    ) as exc:
        raise CliFailure(
            exc.code,
            exc.message,
            message_limit=(
                HARNESS_DIAGNOSTIC_CHARS + CLI_ERROR_MESSAGE_CHARS
                if args.test_receipt_command == "run-retained"
                and exc.code
                in {
                    "project.convert_ci_failed",
                    "project.convert_legacy_gate_failed",
                }
                else CLI_ERROR_MESSAGE_CHARS * 64
            ),
        ) from exc
    raise CliFailure("cli.usage", "a project test-receipt command is required")


def _select_retained_execution_worker(
    args: Any, project_root: Path
) -> tuple[ExecutionWorker | None, ContentIdentity | None]:
    """Resolve a non-local retained label to one exact supported SSH worker."""

    if args.worker_id == "local":
        return None, None
    try:
        configuration = resolve_worker_config_path(
            explicit=args.worker_config,
            project_root=project_root,
        )
        catalog = load_execution_worker_catalog(configuration)
        worker = catalog.worker(args.worker_id)
    except (ExecutionDispatchAdapterError, UserAssetPathError) as exc:
        raise CliFailure(exc.code, exc.message) from exc
    except ContractValidationError as exc:
        raise CliFailure(
            "retained_receipt.worker_unknown",
            f"no exact configured worker matches {args.worker_id!r}",
        ) from exc
    if not worker.is_remote:
        raise CliFailure(
            "retained_receipt.worker_kind_unsupported",
            "run-retained supports only local execution or a configured SSH worker",
        )
    if worker.requirements.os_family == "windows":
        raise CliFailure(
            "retained_receipt.worker_os_unsupported",
            "run-retained remote execution does not yet support Windows workers",
        )
    if worker.requirements.os_family not in {"linux", "macos"}:
        raise CliFailure(
            "retained_receipt.worker_os_unsupported",
            "run-retained requires an SSH worker with an explicit POSIX OS",
        )
    return worker, catalog.identity


def project_peer_work_from_args(args) -> dict[str, Any]:
    """Survey, mark, or safely collect peer branches and worktrees."""

    from literate_ai.adapters.peer_work import (
        PeerWorkError,
        garbage_collect_peer_work,
        mark_branch_lifecycle,
        survey_peer_work,
    )

    try:
        action = getattr(args, "peer_work_action", None)
        path = args.path
        if action not in {None, "status", "survey", "mark", "gc"}:
            if path != ".":
                raise CliFailure("cli.usage", "peer-work accepts only one path")
            path, action = action, None
        if action == "mark":
            if not args.state or not args.branch or not args.actor:
                raise CliFailure(
                    "cli.usage",
                    "peer-work mark requires --state, --branch, and --actor",
                )
            return mark_branch_lifecycle(
                Path(path),
                state=args.state,
                branch=args.branch,
                actor=args.actor,
                reason=args.reason,
                push=args.push,
            )
        if action == "gc":
            return garbage_collect_peer_work(
                Path(path),
                apply=args.apply,
                authorize_delete=args.authorize_delete,
            )
        when = getattr(args, "when", None)
        if action in {"status", "survey"}:
            when = when or "start"
        if when is None:
            raise CliFailure("cli.usage", "a peer-work action or --when is required")
        return survey_peer_work(Path(path), when=when)
    except PeerWorkError as exc:
        raise CliFailure(exc.code, exc.message) from None


def project_worktree_from_args(args) -> dict[str, Any]:
    """Report the one Git-custodied worktree placement for a checkout."""

    from literate_ai.adapters.project_worktrees import (
        ProjectWorktreeError,
        resolve_project_worktree_location,
    )

    action = getattr(args, "worktree_action", None)
    if action == "discover":
        from literate_ai.adapters.project_worktree_discovery import (
            discover_project_worktrees,
        )

        try:
            discovered = discover_project_worktrees(
                Path(args.path), maximum_peer_entries=args.maximum_peer_entries
            )
        except ProjectWorktreeError as exc:
            raise CliFailure("project.worktree_discovery_invalid", str(exc)) from None
        return {
            **discovered.to_dict(),
            "discovery_identity": discovered.identity.uri,
        }
    if action != "location":
        raise CliFailure("cli.usage", "a project worktree action is required")
    try:
        location = resolve_project_worktree_location(Path(args.path))
    except ProjectWorktreeError as exc:
        raise CliFailure("project.worktree_location_invalid", str(exc)) from None
    return {
        **location.to_dict(),
        "location_identity": location.identity.uri,
        "placement_enforced": True,
    }


def project_tracker_from_args(args) -> dict[str, Any]:
    """Classify the issue tracker from Git remotes and name gh or glab."""

    from literate_ai.adapters.project_tracker import (
        ProjectTrackerError,
        inspect_project_tracker,
    )

    if getattr(args, "tracker_command", None) != "inspect":
        raise CliFailure("cli.usage", "a tracker command is required")
    try:
        return inspect_project_tracker(Path(args.path))
    except ProjectTrackerError as exc:
        raise CliFailure(exc.code, exc.message) from None


def project_guidance_from_args(args) -> dict[str, Any]:
    """Project configured policy into guidance for one operation."""

    from literate_ai.application.project_guidance import (
        ProjectGuidanceError,
        project_guidance,
    )

    try:
        return project_guidance(Path(args.path), operation=args.operation)
    except ProjectGuidanceError as exc:
        raise CliFailure(exc.code, exc.message) from None


def project_ci_plan_from_args(args) -> dict[str, Any]:
    """Detect test frameworks and emit a fail-closed shard/impact plan."""

    from literate_ai.ci_test_plan import CiTestPlanError, plan_ci_tests

    try:
        return plan_ci_tests(Path(args.path), mode=getattr(args, "mode", "compose"))
    except CiTestPlanError as exc:
        raise CliFailure(exc.code, exc.message) from None


def parent_checkout_from_args(args) -> dict[str, Any]:
    """Clone or update a parent repository under parents/<id>."""

    from literate_ai.adapters.parent_checkout import (
        ParentCheckoutError,
        checkout_parent,
    )

    if getattr(args, "parent_command", None) != "checkout":
        raise CliFailure("cli.usage", "a parent command is required")
    provider = _repository_fetch_provider(args)
    try:
        return checkout_parent(
            Path(args.project),
            args.source,
            deadline_policy=provider.deadline_policy,
            deadline_provenance=provider.deadline_provenance,
            deadline_field_provenance=provider.deadline_field_provenance,
        )
    except ParentCheckoutError as exc:
        raise CliFailure(exc.code, exc.message) from None


def project_ci_verify_from_args(args) -> dict[str, Any]:
    """Observe the base policy's native CI contract without executing jobs."""
    from literate_ai.adapters.native_ci import NativeCIError, verify_project_ci
    from literate_ai.adapters.original_project_adoption import (
        OriginalProjectAdoptionError,
    )

    try:
        return verify_project_ci(Path(args.path), pull_request=args.pr)
    except (NativeCIError, ProjectError, OriginalProjectAdoptionError) as exc:
        raise CliFailure(exc.code, exc.message) from exc


__all__ = [
    "agent_entrypoints_from_args",
    "PROJECT_INITIALIZATION_SCHEMA",
    "PROJECT_VALIDATION_SCHEMA",
    "documentation_review_from_args",
    "documentation_update_from_args",
    "init_project_from_args",
    "parent_checkout_from_args",
    "parent_readme_from_args",
    "project_ci_plan_from_args",
    "project_ci_verify_from_args",
    "project_guidance_from_args",
    "project_layout_from_args",
    "project_peer_work_from_args",
    "project_source_intelligence_from_args",
    "project_test_receipt_from_args",
    "project_tracker_from_args",
    "project_worktree_from_args",
    "validate_project_from_args",
    "update_project_from_args",
]

"""Build and run executable products that consume locked native SDKs.

``litai build`` acquires the locked SDKs once, records the existing authored SDK
completion packet from those live inputs, plans and rebuilds with the same live
inputs. A root whose EXECUTE binds scoped SDK inputs exports the completion
reference, consumer, target, command contract, EXECUTE template and the bound
tool (its stable executable locator, arguments, environment and content
identity); a root with an ordinary durable command keeps it plus the completion
reference; a library root keeps its library export. ``litai run`` reopens the
completion against current authority, tools and operator revocations; a scoped
product is then re-derived from current locked authority, materialized into a
fresh owned scope and run under a new short-lived grant. No SDK, cache, manifest
or temporary path, live owner or grant is persisted.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
import time
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from literate_ai.adapters.standard_lifecycle_binding import (
    StandardLifecycleBindingError,
    resolve_standard_project_lifecycle_driver,
)

from .errors import CliFailure

SDK_RUN_REVOCATIONS_REQUIRED = "run.sdk_revocations_required"


def repository_sourced_root(project_root: Path, component: str) -> bool:
    """Whether the Component's current lock names any repository source.

    A read of the exact lock file only; the locked authority reader still owns
    every later check. An absent or unreadable lock is not SDK-sourced here and
    is refused by the ordinary build path.
    """

    path = (project_root / component).resolve() / "component.lock.json"
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
        nodes = value["nodes"]
        return any(bool(node["revision"].get("repository_sources")) for node in nodes)
    except (OSError, UnicodeError, ValueError, KeyError, TypeError, AttributeError):
        return False


def _selection(project, component: str, target_profile: str, flavors):
    from literate_ai.application import GenerationPreparationRequest
    from literate_ai.contracts import flavor_selector

    component_root = (project.root / component).resolve()
    explicit = tuple(
        flavor_selector(value, f"build Flavor selector[{index}]")
        for index, value in enumerate(flavors)
    )
    return GenerationPreparationRequest(
        component_root=component_root,
        target_name=target_profile,
        flavor_selectors=project.flavor_selectors_for(component_root, explicit),
        flavor_roots=project.roots("flavor"),
    )


@dataclass(frozen=True, slots=True)
class NativeSdkBuildScope:
    """One build operation's original live SDK inputs and their completion."""

    inputs: Any
    completion: Any

    def planning_builder(self, project_root: Path):
        from literate_ai.adapters.lifecycle_lock import (
            ProjectLifecycleLockError,
            borrow_project_lifecycle_lock,
        )
        from literate_ai.adapters.native_sdk_acquisition import (
            require_original_native_sdk_inputs,
        )
        from literate_ai.application.generation_preparation import (
            GenerationPreparationError,
        )

        def reuse(snapshot):
            try:
                with borrow_project_lifecycle_lock(project_root, operation="sdk-reuse"):
                    return require_original_native_sdk_inputs(
                        self.inputs, snapshot, environment=os.environ
                    )
            except ProjectLifecycleLockError as exc:
                raise GenerationPreparationError(exc.code, exc.message) from exc

        return reuse

    def completion_reference(self) -> dict[str, Any]:
        from literate_ai.adapters.artifact_exports import (
            NATIVE_SDK_COMPLETION_SCHEMA,
        )

        return {
            "schema": NATIVE_SDK_COMPLETION_SCHEMA,
            "identity": self.completion.identity,
            "size": self.completion.size,
        }

    def export_fields(self, result: dict[str, Any]) -> dict[str, Any]:
        """Choose the export form the root's own result already established.

        A root whose EXECUTE binds scoped SDK inputs gets the scoped record. A
        root with an ordinary durable command (its SDKs serve only other nodes
        or its build) keeps that command plus the completion reference a later
        run needs to replan. A library root keeps the existing library export.
        """
        template = result.get("native_sdk_execution")
        if template is not None:
            if "execution_command" in result or "library_artifact" in result:
                raise CliFailure(
                    "build.native_sdk_execution_ambiguous",
                    "an SDK root reported both a scoped and a durable product",
                )
            return {"native_sdk_execution": self.export_record(result)}
        if "library_artifact" in result:
            return {}
        if "execution_command" in result:
            return {"native_sdk_completion": self.completion_reference()}
        raise CliFailure(
            "build.native_sdk_execution_missing",
            "the SDK product's rebuild reported no command for its root",
        )

    def export_record(self, result: dict[str, Any]) -> dict[str, Any]:
        from literate_ai.adapters.artifact_exports import NATIVE_SDK_EXPORT_SCHEMA

        template = result.get("native_sdk_execution")
        if not isinstance(template, dict) or "execution_command" in result:
            raise CliFailure(
                "build.native_sdk_execution_missing",
                "the SDK product's rebuild reported no scoped SDK command",
            )
        return {
            "schema": NATIVE_SDK_EXPORT_SCHEMA,
            "completion": {
                "identity": self.completion.identity,
                "size": self.completion.size,
            },
            **{
                key: template[key]
                for key in (
                    "consumer_revision",
                    "target_identity",
                    "command_contract_identity",
                    "argv",
                    "tool",
                )
            },
        }


@contextmanager
def native_sdk_build_scope(
    args: Any, project, component: str, target_profile: str
) -> Iterator[NativeSdkBuildScope]:
    """Acquire once under one build lock and record the durable completion."""

    from literate_ai.adapters.authored_qualification_authority import (
        AuthoredQualificationAuthorityError,
        read_current_authored_qualification_authority,
    )
    from literate_ai.adapters.lifecycle_lock import (
        ProjectLifecycleLockError,
        borrow_project_lifecycle_lock,
        project_lifecycle_lock,
    )
    from literate_ai.adapters.native_sdk_completion_producer import (
        record_authored_sdk_completion,
    )
    from literate_ai.application.generation_preparation import (
        GenerationPreparationError,
    )
    from literate_ai.cache_directories import resolve_cache_directories
    from literate_ai.contracts import StandardProjectLifecycleDriver

    from .rebuild import standard_native_sdk_acquisition

    if getattr(args, "allow_host_execution", False) is not True:
        raise CliFailure(
            "native_sdk.host_build_not_acknowledged",
            "building a product with locked SDK dependencies builds them on this "
            "host; rerun with --allow-host-execution after reviewing the selected "
            "specification, Flavors, SDK recipes and lifecycle driver",
        )
    driver = project.definition.lifecycle_driver
    if not isinstance(driver, StandardProjectLifecycleDriver):
        raise CliFailure(
            "native_sdk.standard_driver_required",
            "locked SDK products require the project-pinned Standard lifecycle",
        )
    selection = _selection(
        project, component, target_profile, getattr(args, "flavor", ()) or ()
    )
    try:
        with project_lifecycle_lock(project.root, operation="build"):
            authority = read_current_authored_qualification_authority(
                project.root, selection
            )
            binding = resolve_standard_project_lifecycle_driver(driver)
            binding.require_unchanged()
            acquisition = standard_native_sdk_acquisition(
                project,
                binding,
                cache_root=resolve_cache_directories(project.root).build_dir
                / "native-sdk-cache",
                acknowledged=True,
                actor="standard-build",
                reason="Build the locked SDK dependencies of the acknowledged product",
            )
            with borrow_project_lifecycle_lock(
                project.root, operation="sdk-acquisition"
            ):
                inputs = acquisition(authority.locked)
            if inputs is None:
                raise CliFailure(
                    "native_sdk.selected_inputs_missing",
                    "the locked SDK dependencies produced no inputs",
                )
            completion = record_authored_sdk_completion(authority, inputs)
            yield NativeSdkBuildScope(inputs, completion)
    except (
        AuthoredQualificationAuthorityError,
        GenerationPreparationError,
        ProjectLifecycleLockError,
        StandardLifecycleBindingError,
    ) as exc:
        raise CliFailure(exc.code, exc.message) from exc


# Disposable roots that must never appear in a durable SDK export record.
_DISPOSABLE_MARKERS = (
    ".native-sdk-execution-",
    ".packaged-sdk-",
    ".litai-run-sdk-",
    "litai-standard-rebuild-",
    "litai-source-",
)


def require_durable_export_values(record: dict[str, Any], *disposable_roots) -> None:
    """Refuse a record whose values name a temporary scope, owner or grant.

    The closed schema already admits only strings and one integer. This also
    refuses any string naming a known disposable scope marker or lying under a
    disposable root of the producing operation (for example its runtime root).
    """

    roots = tuple(str(Path(item)) for item in disposable_roots if item)

    def values(value):
        if isinstance(value, dict):
            for key, item in value.items():
                yield key
                yield from values(item)
        elif isinstance(value, list):
            for item in value:
                yield from values(item)
        else:
            yield value

    for value in values(record):
        if isinstance(value, bool) or not isinstance(value, (str, int)):
            raise CliFailure(
                "artifact_export.native_sdk_value_invalid",
                "the SDK export record holds a non-portable value",
            )
        if isinstance(value, str) and (
            any(marker in value for marker in _DISPOSABLE_MARKERS)
            or any(value == root or value.startswith(root + os.sep) for root in roots)
        ):
            raise CliFailure(
                "artifact_export.native_sdk_value_invalid",
                "the SDK export record names a disposable scope path",
            )


@dataclass(frozen=True, slots=True)
class ReopenedNativeSdkProduct:
    """A run's freshly reopened SDK custody; never persisted or reused."""

    owner: Any
    snapshot: Any
    record: dict[str, Any]

    def planning_builder(self):
        from literate_ai.adapters.native_sdk_generation import (
            native_sdk_generation_identities,
        )
        from literate_ai.application.generation_preparation import (
            GenerationPreparationError,
        )

        def reopened(snapshot):
            try:
                native_sdk_generation_identities(self.owner, snapshot)
            except (TypeError, ValueError) as exc:
                raise GenerationPreparationError(
                    "run.native_sdk_custody_changed",
                    "reopened SDK custody differs from the current lock: " + str(exc),
                ) from exc
            return self.owner

        return reopened


def _revocation_file(args: Any):
    from literate_ai.adapters.native_sdk_revocation_file import SdkRevocationFile

    path = getattr(args, "sdk_revocations", None)
    if not path:
        raise CliFailure(
            SDK_RUN_REVOCATIONS_REQUIRED,
            "this product executes locked native SDKs; provide the operator's "
            "current revocations with --sdk-revocations PATH",
        )
    try:
        revocations = SdkRevocationFile(path)
        revocations()
    except (ValueError, OSError, TypeError) as exc:
        raise CliFailure(
            "run.sdk_revocations_invalid",
            "the --sdk-revocations file is not a readable current revocation set",
        ) from exc
    return revocations


def completion_failure(exc: BaseException) -> CliFailure:
    """D38-4: classify a failed SDK completion reopen by TYPED code, never text.

    Only an ``SdkRevocationError`` with ``sdk.authorization_revoked`` or
    ``sdk.revocation_lost`` is a revocation; every other failure (including a
    message that merely mentions "revoked") is an invalid completion.
    """

    from literate_ai.adapters.native_sdk_revocation_file import SdkRevocationError

    revoked = isinstance(exc, SdkRevocationError) and exc.code in {
        "sdk.authorization_revoked",
        "sdk.revocation_lost",
    }
    return CliFailure(
        "run.native_sdk_authorization_revoked"
        if revoked
        else "run.native_sdk_completion_invalid",
        "the product's locked SDK custody is missing, changed or no longer "
        f"authorized: {exc}",
    )


def reopen_native_sdk_export(project, export, args: Any) -> ReopenedNativeSdkProduct:
    """Reopen the export's SDK completion against current authority; no fetch/build.

    The current authored authority reader replays the locked repository sources
    from their recorded custody instead of fetching them. The completion reader
    re-verifies every recorded blob, the header (authority, catalog, inputs,
    Standard trust, policies) and that the operator's current revocations still
    contain every recorded revocation and revoke none of the SDK builds.
    """

    from literate_ai.adapters.artifact_exports import (
        native_sdk_completion_reference,
        native_sdk_export_record,
    )
    from literate_ai.adapters.authored_qualification_authority import (
        AuthoredQualificationAuthorityError,
        read_current_authored_qualification_authority,
    )
    from literate_ai.adapters.lifecycle.standard_local import (
        LocalComponentToolBinding,
    )
    from literate_ai.adapters.native_sdk_consumer import NativeSdkConsumerInputs
    from literate_ai.adapters.native_sdk_recipes import select_native_sdk_recipes
    from literate_ai.application.generation_preparation import (
        GenerationPreparationError,
    )
    from literate_ai.cache_directories import resolve_cache_directories
    from literate_ai.contracts import BlobRef, ContentIdentity
    from literate_ai.contracts.retained_project import RetainedProjectLimits
    from literate_ai.projects import ProjectConfigurationStore
    from literate_ai.storage.cas import StorageError

    if export.native_sdk_execution is not None:
        record = native_sdk_export_record(export.native_sdk_execution)
        require_durable_export_values(record)
        completion = record["completion"]
    else:
        # A durable product whose SDKs served only its build or other nodes:
        # reopened custody is used for current planning, never for execution.
        record = None
        completion = native_sdk_completion_reference(export.native_sdk_completion)
        require_durable_export_values(completion)
    revocations = _revocation_file(args)
    try:
        selection = _selection(
            project,
            export.component,
            export.target_profile,
            getattr(args, "flavor", ()) or (),
        )
        authority = read_current_authored_qualification_authority(
            project.root, selection
        )
        binding = resolve_standard_project_lifecycle_driver(
            project.definition.lifecycle_driver
        )
        configuration = ProjectConfigurationStore(project.root).read()
    except (
        AuthoredQualificationAuthorityError,
        GenerationPreparationError,
        StandardLifecycleBindingError,
    ) as exc:
        raise CliFailure(exc.code, exc.message) from exc

    def current_revocations():
        binding.require_unchanged()
        authority.require_unchanged()
        if ProjectConfigurationStore(project.root).read().content != (
            configuration.content
        ):
            raise ValueError("native_sdk.project_authority_changed")
        return revocations()

    snapshot = authority.locked
    selections = tuple(
        selected
        for node in snapshot.authority.lock.nodes
        if node.revision.repository_sources
        for selected in select_native_sdk_recipes(snapshot, node.revision.identity)
    )
    tools = {}
    for name in sorted({name for item in selections for name in item.recipe.tools}):
        executable = shutil.which(name, path=os.environ.get("PATH", ""))
        if executable is None:
            raise CliFailure(
                "native_sdk.tool_unavailable", f"Unavailable SDK tool: {name}"
            )
        tools[name] = LocalComponentToolBinding(
            str(Path(executable).resolve(strict=True))
        )
    deadline = time.monotonic() + 3600

    def step():
        if time.monotonic() >= deadline:
            raise ValueError("SDK completion verification deadline exceeded")

    try:
        owner = NativeSdkConsumerInputs._open_authored_completion(
            authority,
            cache_root=resolve_cache_directories(project.root).build_dir
            / "native-sdk-cache",
            expected_completion=BlobRef(
                ContentIdentity.parse_uri(completion["identity"]).digest,
                completion["size"],
                media_type="application/vnd.literate-ai.manifest+json",
            ),
            tools=tools,
            limits=RetainedProjectLimits(1000000, 1024**3, 16 * 1024**3),
            read_limits=RetainedProjectLimits(2000000, 1024**3, 32 * 1024**3),
            max_manifest_bytes=16 * 1024**2,
            step=step,
            revocations=current_revocations,
            revocation_file=revocations,
        )
    except (ValueError, OSError, KeyError, TypeError, StorageError) as exc:
        raise completion_failure(exc) from exc
    return ReopenedNativeSdkProduct(owner, snapshot, record)


@dataclass(frozen=True, slots=True)
class NativeSdkRunResult:
    argv: tuple[str, ...]
    completed: subprocess.CompletedProcess[str]


def _current_execute_command(reopened: ReopenedNativeSdkProduct):
    """Re-derive the root's EXECUTE command and tool from current locked authority."""

    from literate_ai.adapters.lifecycle.standard_local import (
        LocalComponentToolBinding,
    )
    from literate_ai.adapters.native_sdk_generation import (
        native_sdk_generation_identities,
    )
    from literate_ai.adapters.standard_project import (
        project_locked_standard_toolchain_closure,
    )
    from literate_ai.application.component_execution_planning import (
        plan_component_execution,
    )
    from literate_ai.contracts import ComponentCommandPhase, canonical_identity

    snapshot = reopened.snapshot
    lock = snapshot.authority.lock
    execution = plan_component_execution(
        lock,
        model_identities={
            node.revision.identity.uri: canonical_identity(
                {"schema": "literate-ai/run-planning-model@1"}
            )
            for node in lock.nodes
        },
        native_sdk_input_identities=native_sdk_generation_identities(
            reopened.owner, snapshot
        ),
    )
    closure = project_locked_standard_toolchain_closure(
        snapshot,
        execution,
        native_sdk_inputs=reopened.owner,
        command_phases=(ComponentCommandPhase.EXECUTE,),
    )
    [contract] = [
        item
        for item in closure.contracts
        if item.component_revision == lock.root_revision
    ]
    command = contract.command(ComponentCommandPhase.EXECUTE)
    phase_binding = contract.tool_binding(ComponentCommandPhase.EXECUTE)
    [tool] = [
        item
        for item in closure.tool_bindings
        if item.toolchain_identity == phase_binding.toolchain_identity
    ]
    record = reopened.record
    content = LocalComponentToolBinding(
        tool.executable, tool.arguments, environment=tool.environment
    )
    if (
        record["consumer_revision"] != lock.root_revision.uri
        or record["target_identity"] != contract.artifact_export.target_identity.uri
        or record["argv"] != list(command.argv)
        or record["command_contract_identity"] != contract.identity.uri
        or contract.is_multi_entrypoint
    ):
        raise CliFailure(
            "run.native_sdk_command_changed",
            "the product's SDK command differs from current locked authority; "
            "rebuild it",
        )
    if record["tool"] != {
        "executable": content.executable,
        "arguments": list(content.arguments),
        "environment": {name: value for name, value in content.environment},
        "identity": content.toolchain_identity.uri,
    }:
        raise CliFailure(
            "run.native_sdk_tool_changed",
            "the product's bound tool differs from the current locked tool binding",
        )
    return contract, command, tool


def run_native_sdk_export(
    project, reopened: ReopenedNativeSdkProduct, export, supplied: list[str]
) -> NativeSdkRunResult:
    """Run the export once in a fresh owned SDK scope under a new short grant."""

    from literate_ai.adapters.native_sdk_execution import (
        isolated_sdk_environment,
        prepare_native_sdk_execution,
    )
    from literate_ai.cache_directories import resolve_cache_directories
    from literate_ai.contracts import (
        LITAI_SMOKE_MODE_FLAG,
        ComponentCommandPhase,
        ComponentCommandRole,
        ContentIdentity,
        canonical_identity,
    )
    from literate_ai.diagnostics import inherited_verbose_environment
    from literate_ai.security import (
        AuthorizationError,
        BuildAuthorization,
        SecurityProfile,
    )

    contract, command, tool = _current_execute_command(reopened)
    if not command.roles <= {
        ComponentCommandRole.TOOL,
        ComponentCommandRole.NATIVE_SDK_INPUTS,
        ComponentCommandRole.ARTIFACT_ROOT,
        ComponentCommandRole.EXPORT_PATH,
    }:
        raise CliFailure(
            "run.native_sdk_command_invalid",
            "the SDK command binds roles a run cannot supply",
        )
    if export.artifact is None:
        raise CliFailure(
            "artifact_export.invalid",
            "local execution requires a locally retained artifact",
        )
    revision = ContentIdentity.parse_uri(reopened.record["consumer_revision"])
    target = ContentIdentity.parse_uri(reopened.record["target_identity"])
    artifact_root = export.artifact.parent
    environment = inherited_verbose_environment(
        {**isolated_sdk_environment(dict(os.environ)), **dict(tool.environment)}
    )

    def clock() -> datetime:
        return datetime.now(UTC)

    def authorize(request, runtime_identity):
        now = clock()
        return BuildAuthorization(
            authorization_id=(
                f"local-run-sdk:{canonical_identity(request.to_dict()).digest}"
            ),
            classification_digest=runtime_identity.uri,
            request_digest=canonical_identity(request.to_dict()).uri,
            effective_revision_digest=revision.uri,
            actor="litai-run",
            reason="run the exported product with freshly materialized SDK inputs",
            profile=SecurityProfile.CONSTRAINED,
            privileges=request.requested_privileges,
            issued_at=now,
            expires_at=now + timedelta(minutes=5),
        )

    parent = resolve_cache_directories(project.root).build_dir
    try:
        parent.mkdir(parents=True, exist_ok=True)
        with (
            tempfile.TemporaryDirectory(prefix=".litai-run-sdk-", dir=parent) as scope,
            prepare_native_sdk_execution(
                reopened.owner, revision, target=target, parent=Path(scope)
            ) as inputs,
        ):
            argv = command.substitute(
                {
                    role: value
                    for role, value in {
                        ComponentCommandRole.TOOL: tool.command,
                        ComponentCommandRole.NATIVE_SDK_INPUTS: (str(inputs.manifest),),
                        ComponentCommandRole.ARTIFACT_ROOT: (str(artifact_root),),
                        ComponentCommandRole.EXPORT_PATH: (str(export.artifact),),
                    }.items()
                    if role in command.roles
                }
            )
            if argv and argv[-1] == LITAI_SMOKE_MODE_FLAG:
                argv = argv[:-1]
            argv = (*argv, *supplied)
            completed, _evidence = inputs.run(
                argv,
                tool=tool,
                cwd=artifact_root,
                environment=environment,
                source_identity=export.artifact_reference.identity,
                phase=ComponentCommandPhase.EXECUTE.value,
                command_identity=command.identity,
                command_contract_identity=contract.identity,
                authorize=authorize,
                clock=clock,
                execute=lambda selected, selected_environment: subprocess.run(
                    selected,
                    cwd=str(artifact_root),
                    env=selected_environment,
                    text=True,
                    capture_output=True,
                    check=False,
                ),
                record=canonical_identity,
            )
    except AuthorizationError as exc:
        raise CliFailure(exc.code, str(exc)) from exc
    except (ValueError, OSError) as exc:
        raise CliFailure(
            "run.native_sdk_scope_failed",
            f"the fresh SDK execution scope could not be prepared or run: {exc}",
        ) from exc
    return NativeSdkRunResult(tuple(argv), completed)

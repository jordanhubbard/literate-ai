"""Fresh-only execution of the documentation-graph unit (ADR 0081, slice 2).

The parent pins every documentation-root file, holds every documentation
directory through ``PinnedInputClosure.pin_listing`` (an open no-follow
descriptor per directory, rechecked through the same descriptor), and answers
link resolutions with the canonical ``resolve_link_target``. The approved unit
modules run in fresh children through the one fresh-unit owner
(``roadmap_unit.run_fresh_unit``), with every extension module refused.

The result is an OBSERVATION compared with the canonical gate. It is never
coverage, a marker, a record, trust or a reason to skip anything. Every actual
input observation is recorded in ``io`` by phase so that a later counter can
count all of them; nothing is excluded from that record.
"""

from __future__ import annotations

import hashlib
import os
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

from literate_ai.adapters.roadmap_unit import (
    DEFAULT_UNIT_TIMEOUT_SECONDS,
    FreshUnitSpec,
    run_fresh_unit,
)
from literate_ai.contracts.documentation_unit import (
    APPROVED_DOCUMENTATION_BOOTSTRAP_DIGEST,
    APPROVED_DOCUMENTATION_UNIT_MODULES,
    MAXIMUM_DOCUMENTATION_CHILD_RUNS,
    documentation_unit_contract_identity,
)

_RESULT_PREFIX = "literate-ai-documentation-unit-v1:"

# The child bootstrap. Its exact UTF-8 bytes are approved by digest in the unit
# contract; any edit is Unknown until the contract is re-reviewed.
DOCUMENTATION_UNIT_BOOTSTRAP = r"""
import sys


def _main():
    external = sys.modules["_frozen_importlib_external"]
    path_finder = external.PathFinder
    extension_loader = external.ExtensionFileLoader

    class RefuseExtensions:
        @classmethod
        def find_spec(cls, name, path=None, target=None):
            spec = path_finder.find_spec(name, path, target)
            if spec is not None and isinstance(spec.loader, extension_loader):
                raise ModuleNotFoundError("unit refuses extension " + name, name=name)
            return None

        @classmethod
        def invalidate_caches(cls):
            return None

    sys.meta_path.insert(0, RefuseExtensions)
    import json

    data = sys.stdin.buffer.read()
    newline = data.index(b"\n")
    header = json.loads(data[:newline])
    offset = newline + 1
    modules = []
    for name, filename, length in header["modules"]:
        modules.append((name, filename, data[offset : offset + length]))
        offset += length
    answers = {}
    for coordinate, length in header["answers"]:
        if length < 0:
            answers[coordinate] = None
        else:
            answers[coordinate] = data[offset : offset + length]
            offset += length
    if offset != len(data):
        raise SystemExit(3)
    served = set()
    result = {}
    try:
        for name, filename, source in modules:
            module = type(sys)(name)
            module.__package__ = name.rpartition(".")[0]
            sys.modules[name] = module
            served.add(name)
            exec(compile(source, filename, "exec", dont_inherit=True), module.__dict__)
        from literate_ai.application.documentation_graph import (
            DocumentationError,
            DocumentationUnitUnsupported,
            LinkTarget,
            link_requests,
            restricted_split,
            validate_documentation_bytes,
        )
    except BaseException as exc:
        result = {"status": "unit_import_failed", "type": type(exc).__name__}
    resolutions = header["resolutions"]

    class NeedResolve(BaseException):
        pass

    if not result:
        documents = {}
        for path in header["documents"]:
            documents[path] = answers["doc:" + path]
        skill = answers["skill"]
        missing = []
        if not header["requested"]:
            try:
                contents = {}
                for path, value in documents.items():
                    contents[path] = value.decode("utf-8")
                skill_text = skill.decode("utf-8")
            except UnicodeError:
                contents = None
            if contents is not None:
                try:
                    pending = link_requests(
                        contents, header["skill"], skill_text, restricted_split
                    )
                except BaseException as exc:
                    result = {"status": "error", "type": type(exc).__name__}
                    pending = []
                for source, destination in pending:
                    key = source + "\u0000" + destination
                    if key not in resolutions and [source, destination] not in missing:
                        missing.append([source, destination])
        if missing:
            result = {"status": "need", "requests": missing}

    def resolve(source, destination):
        answer = resolutions.get(source + "\u0000" + destination)
        if answer is None:
            raise NeedResolve(source, destination)
        kind, target, is_file, is_markdown, bytecode_cache = answer
        return LinkTarget(kind, target, is_file, is_markdown, bytecode_cache)

    if not result:
        try:
            graph = validate_documentation_bytes(
                documents=documents,
                asset_paths=frozenset(header["assets"]),
                skill_relative=header["skill"],
                skill_bytes=skill,
                framework_directory=header["framework_directory"],
                split=restricted_split,
                resolve=resolve,
            )
            result = {"status": "pass", "graph": graph}
        except NeedResolve as need:
            result = {"status": "need", "requests": [list(need.args)]}
        except DocumentationError as exc:
            result = {"status": "fail", "code": exc.code, "message": exc.message}
        except DocumentationUnitUnsupported as exc:
            result = {"status": "unsupported", "reason": exc.reason}
        except BaseException as exc:
            result = {"status": "error", "type": type(exc).__name__}
    inventory = []
    for name, module in sorted(sys.modules.items()):
        spec = module.__dict__.get("__spec__")
        if name in served:
            kind, origin = "served", None
        elif spec is None:
            kind, origin = "none", None
        elif spec.origin in ("built-in", "frozen"):
            kind, origin = spec.origin, None
        elif isinstance(spec.loader, extension_loader):
            kind, origin = "extension", spec.origin
        else:
            kind, origin = type(spec.loader).__name__, spec.origin
        inventory.append([name, kind, origin])
    flags = sys.flags
    import posix

    result["environment"] = sorted(
        [key.decode("latin-1"), value.decode("latin-1")]
        for key, value in posix.environ.items()
    )
    result["modules"] = inventory
    result["runtime"] = {
        "version": sys.version,
        "cache_tag": sys.implementation.cache_tag,
        "flags": {
            "dont_write_bytecode": flags.dont_write_bytecode,
            "hash_randomization": flags.hash_randomization,
            "ignore_environment": flags.ignore_environment,
            "isolated": flags.isolated,
            "no_site": flags.no_site,
            "no_user_site": flags.no_user_site,
            "safe_path": flags.safe_path,
            "utf8_mode": flags.utf8_mode,
        },
    }
    sys.stdout.write(
        "literate-ai-documentation-unit-v1:"
        + json.dumps(result, sort_keys=True, ensure_ascii=True)
        + "\n"
    )


_main()
"""


def documentation_unit_bootstrap_digest() -> str:
    encoded = DOCUMENTATION_UNIT_BOOTSTRAP.encode("utf-8")
    return f"sha256:{hashlib.sha256(encoded).hexdigest()}"


@dataclass(frozen=True, slots=True)
class DocumentationOutcome:
    """A PASS with its graph, or a DocumentationError code and message."""

    status: str
    code: str | None = None
    message: str | None = None
    graph: dict | None = None

    def to_dict(self) -> dict[str, object]:
        return {
            "status": self.status,
            "code": self.code,
            "message": self.message,
            "graph": self.graph,
        }


@dataclass(frozen=True, slots=True)
class DocumentationUnitObservation:
    """One fresh unit execution; ``outcome`` is None exactly when Unknown."""

    outcome: DocumentationOutcome | None
    reason: str | None
    contract_identity: str
    data_closure_identity: str | None = None
    io: tuple[tuple[str, str, str, int], ...] = ()
    child_runs: int = 0
    loaded_modules: tuple = ()
    runtime: dict = field(default_factory=dict)
    # Present only when requested and the outcome is a PASS (ADR 0081): the
    # no-open currentness witness of exactly this observation's inputs.
    stamp_catalog: object = None
    # The held closure's (labels, content identity) inputs, read from the
    # ORIGINAL closure before its hand-off: the participant's shared-input
    # snapshot for the composition (ADR 0081). Empty when Unknown.
    inputs: tuple[tuple[tuple[str, ...], str], ...] = ()
    # Natively mediated observations only (ADR 0081): the S document built
    # from the LIVE witness, the mediated closures for M, and whether every
    # link resolution was answered from held directory capabilities.
    mediated_subject: dict | None = None
    mediated_manifests: dict | None = None
    link_targets_held: bool | None = None

    @property
    def unknown(self) -> bool:
        return self.outcome is None

    def to_dict(self) -> dict[str, object]:
        return {
            "schema": "literate-ai/documentation-unit-observation@1",
            "state": "unknown" if self.unknown else "observed",
            "outcome": None if self.outcome is None else self.outcome.to_dict(),
            "reason": self.reason,
            "contract_identity": self.contract_identity,
            "data_closure_identity": self.data_closure_identity,
            "io": [list(item) for item in self.io],
            "child_runs": self.child_runs,
            "runtime": dict(self.runtime),
            "stamp_catalog": (
                None if self.stamp_catalog is None else self.stamp_catalog.identity
            ),
        }


def canonical_documentation_outcome(run: Callable[[], dict]) -> DocumentationOutcome:
    """Run the canonical in-package graph gate; other exceptions propagate."""

    from literate_ai.documentation import DocumentationError

    try:
        graph = run()
    except DocumentationError as exc:
        return DocumentationOutcome("fail", exc.code, exc.message)
    return DocumentationOutcome("pass", graph=graph)


def _documentation_spec() -> FreshUnitSpec:
    # Read at call time so the served bootstrap is the module's current value.
    return FreshUnitSpec(
        DOCUMENTATION_UNIT_BOOTSTRAP,
        APPROVED_DOCUMENTATION_BOOTSTRAP_DIGEST,
        APPROVED_DOCUMENTATION_UNIT_MODULES,
        _RESULT_PREFIX,
        MAXIMUM_DOCUMENTATION_CHILD_RUNS,
    )


class _Unknown(Exception):
    def __init__(self, reason: str) -> None:
        self.reason = reason
        super().__init__(reason)


def _hold_documentation(project, closure, io: list) -> list[Path]:
    """Pin the canonical inventory and hold every documentation directory.

    The canonical ``documentation_files`` walk is a pathname enumeration; each
    directory it covers is then held by ``pin_listing`` and the inventory the
    held listings imply must equal it exactly, so an entry added, removed,
    retyped or aliased before close is detected through the held descriptors.
    """

    from literate_ai.documentation import is_python_bytecode_cache_path
    from literate_ai.projects import (
        DEFAULT_MAXIMUM_DOCUMENTATION_ENTRIES,
        PinnedInputClosureError,
        ProjectError,
        documentation_files,
    )

    root = Path(project.root)
    try:
        paths = list(documentation_files(project))
    except ProjectError as exc:
        raise _Unknown(f"inventory:{exc.code}") from exc
    io.append(("enumerate", "documentation_files", "pathname-walk", len(paths)))
    implied: set[str] = set()
    remaining = DEFAULT_MAXIMUM_DOCUMENTATION_ENTRIES
    try:
        for configured_root in project.roots("documentation"):
            pending = [Path(configured_root)]
            while pending:
                directory = pending.pop()
                relative = directory.relative_to(root).as_posix()
                entries = closure.pin_listing(
                    directory,
                    boundary=root,
                    label="documentation-listing:" + relative,
                    maximum_entries=max(1, remaining),
                )
                remaining -= len(entries)
                io.append(("list", relative, "held-descriptor", len(entries)))
                for name, kind in entries:
                    child = directory / name
                    child_relative = f"{relative}/{name}"
                    if kind == "directory":
                        pending.append(child)
                    elif kind == "file":
                        if not is_python_bytecode_cache_path(child_relative):
                            implied.add(child_relative)
                    else:
                        raise _Unknown(f"listing_entry_kind:{kind}")
    except PinnedInputClosureError as exc:
        raise _Unknown(f"listing:{exc.code}") from exc
    canonical = {path.relative_to(root).as_posix() for path in paths}
    if implied != canonical:
        raise _Unknown("listing_inventory_mismatch")
    return paths


def observe_project_documentation_unit(
    project,
    *,
    toolchain=None,
    timeout_seconds: float = DEFAULT_UNIT_TIMEOUT_SECONDS,
    clock: Callable[[], float] = time.monotonic,
    deadline_monotonic: float | None = None,
    stamp_catalog: bool = False,
    adopt: Callable[[object], None] | None = None,
    mediation: bool = False,
    adopt_mediation: Callable[[object], None] | None = None,
    bind_definition: bool = False,
) -> DocumentationUnitObservation:
    """Run the documentation unit fresh over a loaded project, or Unknown.

    ``stamp_catalog=True`` (ADR 0081, inactive: no production caller) also
    captures the stamp catalog of a PASS inside this same lifetime, between
    two successful rechecks of the held closure and two re-observations of
    every served resolution.

    ``adopt`` (ADR 0081 composed operation, inactive) receives the ORIGINAL
    held closure of an observed result before the final expiry check; the
    operation's resource scope then holds and releases it, and this function
    does not. Without ``adopt``, or for any Unknown, the closure is released
    here on every unwind path.

    One capability lifetime: the closure (files, absences and held directory
    descriptors) is created here, stays open through the unit runs and the
    final recheck, and is released on every unwind path by this function.

    ``mediation=True`` (ADR 0081, inactive) runs the NATIVELY MEDIATED bound
    form (``documentation_mediated_unit``): one authority, the reviewed runtime
    namespace, the zero-child projection and the live witness, with every
    resolution answered from held directory listings of this same closure.
    ``adopt_mediation`` receives the live mediated state of an observed result
    (the scope then rechecks and releases it); otherwise it is released here.

    ``bind_definition=True`` (ADR 0081 composed ``P_D``, inactive) binds the
    INTERPRETATION to the definition bytes: the roots, agent skill and
    framework directory come from the passed project, so its held
    configuration snapshot's exact manifest bytes are pinned into this same
    closure (``definition:<relative>``) and must equal the bytes read now. A
    project without a snapshot, or a definition edited after the caller
    loaded it, is Unknown: new-definition stamps are never attached to an
    old interpretation, and the pinned bytes are rechecked with every other
    input through capture and the final linearization.
    """

    from literate_ai.documentation import resolve_link_target
    from literate_ai.projects import (
        DEFAULT_MAXIMUM_DOCUMENTATION_FILE_BYTES,
        DEFAULT_MAXIMUM_DOCUMENTATION_FILES,
        PinnedInputClosure,
        PinnedInputClosureError,
        documentation_total_byte_limit,
    )

    if not timeout_seconds > 0:
        raise ValueError("documentation unit timeout must be positive")
    # ONE absolute expiry, fixed at entry: capture, every child, every
    # recheck and the returned result all live inside it. Never reset.
    deadline = clock() + timeout_seconds
    if deadline_monotonic is not None:
        if type(deadline_monotonic) not in (int, float):
            raise ValueError("documentation unit deadline must be a number")
        deadline = min(deadline, deadline_monotonic)
    contract = documentation_unit_contract_identity()
    io: list[tuple[str, str, str, int]] = []

    def unknown(reason: str, **values) -> DocumentationUnitObservation:
        return DocumentationUnitObservation(
            None, reason, contract, io=tuple(io), **values
        )

    root = Path(os.path.abspath(project.root))
    adopted = False
    state = None
    state_adopted = False
    snapshot = getattr(project, "_snapshot", None) if bind_definition else None
    if bind_definition and snapshot is None:
        return unknown("definition_unbound")
    # The skill (and, when bound, the definition) beyond the documentation set.
    extra = 2 if bind_definition else 1
    closure = PinnedInputClosure(
        maximum_files=DEFAULT_MAXIMUM_DOCUMENTATION_FILES + extra,
        maximum_file_bytes=DEFAULT_MAXIMUM_DOCUMENTATION_FILE_BYTES,
        maximum_total_bytes=(
            documentation_total_byte_limit(project)
            + extra * DEFAULT_MAXIMUM_DOCUMENTATION_FILE_BYTES
        ),
    )
    try:
        try:
            if snapshot is not None:
                definition = Path(os.path.abspath(snapshot.manifest_path))
                definition_relative = definition.relative_to(root).as_posix()
                closure.pin(
                    definition,
                    boundary=root,
                    label="definition:" + definition_relative,
                    expected_content=snapshot.content,
                )
                io.append(("read", definition_relative, "pin", len(snapshot.content)))
            paths = _hold_documentation(project, closure, io)
            skill_bytes = closure.pin(
                project.agent_skill,
                boundary=root,
                label="documentation:" + project.definition.agent_skill,
            )
            io.append(("read", project.definition.agent_skill, "pin", len(skill_bytes)))
            captured: dict[str, bytes] = {}
            for path in paths:
                relative = path.relative_to(root).as_posix()
                captured[relative] = closure.pin(
                    path, boundary=root, label="documentation:" + relative
                )
                io.append(("read", relative, "pin", len(captured[relative])))
            resolved_root = root.resolve(strict=True)
            skill_relative = (
                Path(project.agent_skill)
                .resolve(strict=True)
                .relative_to(resolved_root)
                .as_posix()
            )
        except _Unknown as exc:
            return unknown(exc.reason)
        except (PinnedInputClosureError, OSError, ValueError) as exc:
            return unknown(f"capture:{getattr(exc, 'code', type(exc).__name__)}")
        if deadline - clock() <= 0:
            return unknown("deadline_expired")
        documents = {
            path: content
            for path, content in captured.items()
            if Path(path).suffix.casefold() == ".md"
        }
        assets = {
            path: content for path, content in captured.items() if path not in documents
        }
        answers: dict[str, bytes | None] = {"skill": skill_bytes}
        for path, content in documents.items():
            answers["doc:" + path] = content
        resolutions: dict[str, list] = {}
        extras: dict[str, object] = {
            "documents": list(documents),
            "assets": sorted(assets),
            "skill": skill_relative,
            "framework_directory": project.definition.framework_directory,
            "resolutions": resolutions,
            "requested": False,
        }

        def canonical_answer(source: str, destination: str) -> list:
            target = resolve_link_target(resolved_root, source, destination)
            io.append(("resolve", f"{source} -> {destination}", "pathname-stat", 0))
            return [
                target.kind,
                target.target,
                target.is_file,
                target.is_markdown,
                target.bytecode_cache,
            ]

        held_targets = None
        if mediation:
            from literate_ai.projects import DEFAULT_MAXIMUM_DOCUMENTATION_ENTRIES

            from .documentation_mediated_unit import HeldLinkTargets

            held_targets = HeldLinkTargets(
                closure,
                resolved_root,
                maximum_entries=DEFAULT_MAXIMUM_DOCUMENTATION_ENTRIES,
                io=io,
            )

        def answer(source: str, destination: str) -> list:
            served = canonical_answer(source, destination)
            if held_targets is not None:
                held = held_targets.answer(source, destination)
                if held is not None and held != served:
                    raise _Unknown("link_target_held_mismatch")
            return served

        def on_need(result: dict, _answers: dict, values: dict) -> str | None:
            requests = result.get("requests")
            if not isinstance(requests, list) or not requests:
                return "child_protocol"
            for item in requests:
                if (
                    not isinstance(item, list)
                    or len(item) != 2
                    or any(type(part) is not str for part in item)
                    or item[0] not in values["documents"] + [skill_relative]
                ):
                    return "child_protocol"
                key = item[0] + "\0" + item[1]
                if key in resolutions:
                    return "child_protocol"
                try:
                    resolutions[key] = answer(item[0], item[1])
                except _Unknown as exc:
                    return exc.reason
                except Exception as exc:  # noqa: BLE001 - any port failure
                    return f"resolve_failed:{type(exc).__name__}"
            values["requested"] = True
            return None

        if (stamp_catalog or mediation) and toolchain is None:
            from .builders.python import BuildError
            from .roadmap_unit import _default_toolchain

            try:
                toolchain = _default_toolchain(max(deadline - clock(), 1e-9))
            except BuildError as exc:
                return unknown(f"runtime_unavailable:{exc.code}")
        if mediation:
            from .documentation_mediated_unit import (
                MediatedDocumentationState,
                MediatedDocumentationUnknown,
                run_mediated_documentation_unit,
            )
            from .roadmap_unit import _package_root

            if deadline - clock() <= 0:
                return unknown("deadline_expired")
            state = MediatedDocumentationState(deadline=deadline, clock=clock)
            state.toolchain = toolchain
            try:
                result = run_mediated_documentation_unit(
                    state,
                    package_root=_package_root(),
                    skill_relative=skill_relative,
                    framework_directory=project.definition.framework_directory,
                    documents=documents,
                    assets=sorted(assets),
                    skill=skill_bytes,
                    resolutions=resolutions,
                    on_need=lambda found: on_need(found, answers, extras),
                )
            except MediatedDocumentationUnknown as exc:
                return unknown(exc.reason, child_runs=state.runs)
            except (PinnedInputClosureError, OSError) as exc:
                return unknown(
                    f"mediation:{getattr(exc, 'code', type(exc).__name__)}",
                    child_runs=state.runs,
                )
            values = {"child_runs": state.runs, "loaded_modules": state.inventory}
            run = None
        else:
            run = run_fresh_unit(
                _documentation_spec(),
                extras=extras,
                on_need=on_need,
                answers=answers,
                toolchain=toolchain,
                timeout_seconds=max(deadline - clock(), 1e-9),
                clock=clock,
                deadline_monotonic=deadline,
            )
            values = {
                "child_runs": run.child_runs,
                "loaded_modules": run.loaded_modules,
            }
            if run.result is None:
                return unknown(run.reason or "child_protocol", **values)
            result = run.result
        status = result["status"]
        if status == "pass" and isinstance(result.get("graph"), dict):
            graph = dict(result["graph"])
            graph["assets"] = [
                {
                    "path": path,
                    "identity": "sha256:" + hashlib.sha256(assets[path]).hexdigest(),
                }
                for path in sorted(assets)
            ]
            outcome = DocumentationOutcome("pass", graph=graph)
        elif status == "fail" and all(
            type(result.get(key)) is str for key in ("code", "message")
        ):
            outcome = DocumentationOutcome("fail", result["code"], result["message"])
        elif status in {"unsupported", "unit_import_failed", "error"}:
            detail = result.get("reason") or result.get("type")
            return unknown(f"unit_{status}:{detail}", **values)
        else:
            return unknown("child_protocol", **values)
        if state is not None:
            from .documentation_mediated_unit import (
                MediatedDocumentationUnknown,
                final_mediation_checks,
            )

            try:
                final_mediation_checks(state)
            except MediatedDocumentationUnknown as exc:
                return unknown(exc.reason, **values)
        else:
            try:
                run.closure.require_unchanged()
            except PinnedInputClosureError as exc:
                return unknown(f"unit_module_changed:{exc.code}", **values)
        # Final recheck through the ORIGINAL held capabilities, then the
        # pathname re-observation of every resolution served.
        try:
            closure.require_unchanged()
        except PinnedInputClosureError as exc:
            return unknown(f"data_changed:{exc.code}", **values)
        io.append(("recheck", "closure", "held-descriptor+pin", closure.listing_count))
        for key, served in tuple(resolutions.items()):
            source, destination = key.split("\0", 1)
            if answer(source, destination) != served:
                return unknown("resolution_changed", **values)
        catalog = None
        if stamp_catalog and outcome.status == "pass":
            from .documentation_stamps import StampUnavailable

            try:
                catalog = _capture_stamp_catalog(
                    project,
                    resolved_root,
                    paths,
                    skill_relative,
                    resolutions,
                    toolchain,
                    io,
                    runtime_files=(
                        ()
                        if state is None
                        else tuple(dict.fromkeys(state.stdlib_coordinates))
                    ),
                )
                # The stamps lie between two successful rechecks of the exact
                # pinned bytes and two re-observations of every resolution.
                closure.require_unchanged()
            except StampUnavailable as exc:
                return unknown(f"stamp:{exc.reason}", **values)
            except PinnedInputClosureError as exc:
                return unknown(f"data_changed:{exc.code}", **values)
            io.append(
                ("recheck", "closure", "held-descriptor+pin", closure.listing_count)
            )
            for key, served in tuple(resolutions.items()):
                source, destination = key.split("\0", 1)
                if answer(source, destination) != served:
                    return unknown("resolution_changed", **values)
        # Build the COMPLETE result (identity and runtime projection included)
        # first; the original expiry is checked LAST, immediately before the
        # return, so no late work can follow the check.
        mediated_values: dict[str, object] = {}
        if state is not None:
            from literate_ai.contracts.documentation_unit import (
                documentation_mediated_unit_contract_identity,
            )

            from .documentation_mediated_unit import (
                MediatedDocumentationUnknown,
                mediated_manifests_section,
                mediated_subject_document,
            )

            held = held_targets.unheld == 0
            try:
                state.require_current()
                mediated_values = {
                    "mediated_subject": mediated_subject_document(
                        state,
                        unit_contract=documentation_mediated_unit_contract_identity(),
                        outcome=outcome.to_dict(),
                        runtime_report=dict(result.get("runtime") or {}),
                        link_targets_held=held,
                    ),
                    "mediated_manifests": mediated_manifests_section(state),
                    "link_targets_held": held,
                }
            except MediatedDocumentationUnknown as exc:
                return unknown(exc.reason, **values)
        observed = DocumentationUnitObservation(
            outcome,
            None,
            contract,
            data_closure_identity=closure.identity,
            io=tuple(io),
            runtime=dict(result.get("runtime") or {}),
            stamp_catalog=catalog,
            inputs=tuple(
                (tuple(item["labels"]), item["content_identity"])
                for item in closure.to_dict()["inputs"]
            ),
            **mediated_values,
            **values,
        )
        if adopt is not None:
            # The same object, never a copy: the scope's final linearization
            # rechecks exactly this capability, then releases it.
            adopt(closure)
            adopted = True
        if state is not None and adopt_mediation is not None:
            # The SAME live mediated state: the scope rechecks its witness,
            # closures and namespace at the final linearization, then
            # releases it.
            adopt_mediation(state)
            state_adopted = True
        if deadline - clock() <= 0:
            return unknown("deadline_expired", **values)
        return observed
    finally:
        try:
            if state is not None and not state_adopted:
                state.close()
        finally:
            if not adopted:
                closure.release()


def _capture_stamp_catalog(
    project,
    root: Path,
    paths,
    skill_relative: str,
    resolutions,
    toolchain,
    io,
    *,
    runtime_files=(),
):
    """Stamp every coordinate this observation consumed (ADR 0081 P_D)."""

    from .documentation_stamps import (
        StampCatalogBuilder,
        StampUnavailable,
        documentation_link_coordinates,
    )
    from .roadmap_unit import _package_root

    executable = getattr(toolchain, "runtime_executable", None)
    if type(executable) is not str or not os.path.isabs(executable):
        raise StampUnavailable("runtime_executable_unknown")
    builder = StampCatalogBuilder(
        {
            "project": root,
            "unit": _package_root(),
            "runtime": Path(Path(executable).anchor),
        }
    )
    builder.add_all(
        "project", (path.relative_to(root).as_posix() for path in paths), "content"
    )
    builder.add("project", skill_relative, "content")
    builder.add_all(
        "project",
        (
            item[1]
            for item in io
            # Every HELD listing the observation consumed, from the SAME
            # closure: the documentation directories and every directory a
            # held link-target derivation walked (ADR 0081; Codex counter).
            if item[0] == "list" and item[2] in ("held-descriptor", "held-link-target")
        ),
        "listing",
    )
    from literate_ai.projects import PROJECT_FILENAME

    builder.add("project", PROJECT_FILENAME, "definition")
    builder.add("project", "litai/" + PROJECT_FILENAME, "definition")
    for key, served in resolutions.items():
        source, destination = key.split("\0", 1)
        builder.add(
            "project", documentation_link_coordinates(source, destination), "target"
        )
        if served[0] == "ok" and type(served[1]) is str:
            builder.add("project", served[1], "target")
    builder.add_all(
        "unit",
        (item.relative_path for item in APPROVED_DOCUMENTATION_UNIT_MODULES),
        "unit",
    )
    for candidate in {executable, os.path.realpath(executable)}:
        builder.add("runtime", candidate.lstrip("/"), "runtime")
    # A mediated observation's served and absent stdlib coordinates (full
    # stamps; an absence upgrades its nearest existing ancestor to a listing).
    for coordinate in runtime_files:
        builder.add("runtime", coordinate.lstrip("/"), "unit")

    def record(kind: str, coordinate: str, amount: int) -> None:
        io.append((kind, coordinate, "stamp-capture", amount))

    return builder.capture(record)


def project_documentation_unit_parity(project, *, toolchain=None) -> dict[str, object]:
    """Diagnostic: the canonical graph gate beside one fresh unit observation.

    ``parity`` is None when the unit is Unknown. Nothing here feeds a gate.
    """

    from literate_ai.documentation import validate_documentation_graph
    from literate_ai.projects import documentation_files

    root = Path(project.root)

    def canonical() -> dict:
        captured = {
            path.relative_to(root).as_posix(): path.read_bytes()
            for path in documentation_files(project)
        }
        documents = {
            path: value
            for path, value in captured.items()
            if Path(path).suffix.casefold() == ".md"
        }
        assets = {p: v for p, v in captured.items() if p not in documents}
        return validate_documentation_graph(
            project_root=root,
            agent_skill=project.agent_skill,
            agent_skill_content=Path(project.agent_skill).read_bytes(),
            documents=documents,
            assets=assets,
            framework_directory=project.definition.framework_directory,
        )

    expected = canonical_documentation_outcome(canonical)
    observation = observe_project_documentation_unit(project, toolchain=toolchain)
    return {
        "schema": "literate-ai/documentation-unit-parity@1",
        "canonical": expected.to_dict(),
        "unit": observation.to_dict(),
        "parity": None if observation.unknown else observation.outcome == expected,
    }


__all__ = [
    "DOCUMENTATION_UNIT_BOOTSTRAP",
    "DocumentationOutcome",
    "DocumentationUnitObservation",
    "canonical_documentation_outcome",
    "documentation_unit_bootstrap_digest",
    "observe_project_documentation_unit",
    "project_documentation_unit_parity",
]

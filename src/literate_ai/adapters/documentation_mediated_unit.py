"""Natively mediated execution of the documentation-graph unit (ADR 0081).

The documentation unit's NATIVE form follows the roadmap unit's canonical
mediation pattern (ADR 0079, S4d) with the SAME owners:

* **bound state.** One :class:`MediatedDocumentationState` per observation
  holds the approved unit-module closure, the startup sources at their
  approved digests and their sealed archive, the served-stdlib closure, the
  owned working directory and the authority. It is released by its creating
  process and the authority's original owner only, on every unwind path.
* **MediationAuthority and namespace binding.** The reviewed runtime
  namespace of the selected S4b runtime (``runtime_namespace_specs``) is bound
  ONCE, with the owned working directory and the sealed archive, and owned by
  one ``MediationAuthority``; ``require_runtime_namespace`` checks every
  approved digest of the bound sealed copies.
* **input projection.** The zero-child ``mediated_input_projection`` is
  computed once, before any child, with exactly the launch inputs every child
  uses (:func:`documentation_mediated_launch_inputs`). Every child must agree
  with it; a zero-child consumer recomputes it from its own process.
* **live witness.** Each child runs through the toolchain's
  ``observed_execution`` under the authority; only the final child's LIVE
  witness, verified by the authority for exactly that child's subject, closes
  the native residuals (``issue_witnessed_subject_closure``) and, through
  ``closed_residuals``, ``kernel-provided-inputs``.

The child reads nothing: every document, the agent skill, the asset names,
every link resolution and every stdlib module are served by the parent from
pinned custody. Link-target metadata is answered from HELD directory
capabilities (:class:`HeldLinkTargets`), never from a pathname observation;
a resolution that leaves held custody keeps
``documentation-link-target-metadata-unheld`` open for that observation.

The result is an observation. It grants no coverage, marker, trust, signing,
skip or reuse authority by itself; publication and SKIP stay with the
evidence owner and its production gates.
"""

from __future__ import annotations

import hashlib
import os
import shutil
import tempfile
from collections.abc import Callable, Mapping
from pathlib import Path, PurePosixPath

from literate_ai.contracts.documentation_unit import (
    APPROVED_DOCUMENTATION_BOUND_BOOTSTRAP_DIGEST,
    APPROVED_DOCUMENTATION_UNIT_MODULES,
    DOCUMENTATION_LINK_TARGET_RESIDUAL,
    MAXIMUM_DOCUMENTATION_BOUND_CHILD_RUNS,
)
from literate_ai.contracts.roadmap_unit import (
    CONSTRUCTED_ENVIRONMENT,
    INTERPRETER_FLAGS,
    SUPPORTED_PLATFORM,
)

_PAYLOAD_TAG = b"literate-ai-documentation-bound-unit-v1"
_RESULT_PREFIX = b"literate-ai-documentation-bound-unit-v1:"
_RESULT_LIMIT_BYTES = 32 * 1024 * 1024
_MAXIMUM_INPUT_BYTES = 64 * 1024 * 1024
_MAXIMUM_STDLIB_FILE_BYTES = 16 * 1024 * 1024
_MAXIMUM_STDLIB_TOTAL_BYTES = 48 * 1024 * 1024
MEDIATED_SUBJECT_SCHEMA = "literate-ai/documentation-mediated-unit-subject@1"
MEDIATED_MANIFESTS_SCHEMA = "literate-ai/documentation-mediated-unit-closures@1"

# The bound child. Its exact UTF-8 bytes are approved by digest in the unit
# contract (APPROVED_DOCUMENTATION_BOUND_BOOTSTRAP_DIGEST). It imports nothing
# from the filesystem: the parent serves the unit modules and every stdlib
# module it names as missed, and it waits for one release line after its
# result so the parent can recheck the live child before it exits.
DOCUMENTATION_BOUND_UNIT_BOOTSTRAP = r"""
def _bound_main():
    import posix
    import sys

    bootstrap = sys.modules["_frozen_importlib"]
    stdin = sys.stdin.buffer

    def take():
        line = stdin.readline(24)
        if not line.endswith(b"\n"):
            raise SystemExit(3)
        size = int(line)
        data = stdin.read(size)
        if size < 0 or len(data) != size:
            raise SystemExit(3)
        return data

    def text():
        return take().decode("utf-8")

    def optional():
        value = take()
        return None if value == b"" else value[1:].decode("utf-8")

    def flag():
        return take() == b"1"

    def count():
        return int(take())

    if take() != b"literate-ai-documentation-bound-unit-v1":
        raise SystemExit(3)
    skill_relative = text()
    framework_directory = optional()
    requested = flag()
    units = []
    for _ in range(count()):
        name = text()
        filename = text()
        units.append((name, filename, take()))
    stdlib = {}
    for _ in range(count()):
        name = text()
        relative = text()
        package = flag()
        stdlib[name] = (relative, package, take())
    absent = set()
    for _ in range(count()):
        absent.add(text())
    documents = {}
    for _ in range(count()):
        path = text()
        documents[path] = take()
    assets = []
    for _ in range(count()):
        assets.append(text())
    skill = take()
    resolutions = {}
    for _ in range(count()):
        source = text()
        destination = text()
        kind = text()
        target = optional()
        is_file = flag()
        is_markdown = flag()
        bytecode_cache = flag()
        resolutions[source + "\u0000" + destination] = (
            kind,
            target,
            is_file,
            is_markdown,
            bytecode_cache,
        )
    if take() != b"end":
        raise SystemExit(3)
    archive = posix.environ.get(b"PYTHONPATH", b"").decode("ascii")
    missed = []

    class ServedLoader:
        @staticmethod
        def create_module(spec):
            return None

        @staticmethod
        def exec_module(module):
            spec = module.__spec__
            source = stdlib[spec.name][2]
            code = compile(source, spec.origin, "exec", dont_inherit=True)
            exec(code, module.__dict__)

    class ServedFinder:
        @staticmethod
        def find_spec(name, path=None, target=None):
            entry = stdlib.get(name)
            if entry is None:
                if name not in absent:
                    missed.append(name)
                return None
            return bootstrap.ModuleSpec(
                name,
                ServedLoader,
                origin="<served-stdlib>/" + entry[0],
                is_package=entry[1],
            )

        @staticmethod
        def invalidate_caches():
            return None

    sys.meta_path[:] = [
        bootstrap.BuiltinImporter,
        bootstrap.FrozenImporter,
        ServedFinder,
    ]
    sys.path_hooks[:] = []
    sys.path_importer_cache.clear()
    sys.path[:] = []
    served = set()
    result = {}
    try:
        for name, filename, source in units:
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

    class NeedResolve(BaseException):
        pass

    if not result:
        missing = []
        if not requested:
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
                        contents, skill_relative, skill_text, restricted_split
                    )
                except BaseException as exc:
                    result = {"status": "error", "type": type(exc).__name__}
                    pending = []
                for source, destination in pending:
                    key = source + "\u0000" + destination
                    if key not in resolutions and [source, destination] not in missing:
                        missing.append([source, destination])
        if missing and not result:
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
                asset_paths=frozenset(assets),
                skill_relative=skill_relative,
                skill_bytes=skill,
                framework_directory=framework_directory,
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
        elif spec.loader is ServedLoader:
            kind, origin = "served-stdlib", stdlib[name][0]
        elif spec.origin in ("built-in", "frozen"):
            kind, origin = spec.origin, None
        elif (
            archive
            and isinstance(spec.origin, str)
            and spec.origin.startswith(archive + "/")
        ):
            kind, origin = "startup-archive", spec.origin[len(archive) + 1 :]
        else:
            kind, origin = type(spec.loader).__name__, spec.origin
        inventory.append([name, kind, origin])
    environment = []
    for key, value in posix.environ.items():
        key, value = key.decode("latin-1"), value.decode("latin-1")
        if key == "PYTHONPATH" and value == archive:
            value = "<startup-archive>"
        environment.append([key, value])
    flags = sys.flags
    result["environment"] = sorted(environment)
    result["missed"] = missed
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
    sys.stdout.write("literate-ai-documentation-bound-unit-v1:" + ascii(result) + "\n")
    sys.stdout.flush()
    stdin.readline()


_bound_main()
"""


class MediatedDocumentationUnknown(Exception):
    """A mediated documentation observation is Unknown for ``reason``."""

    def __init__(self, reason: str, *, child_runs: int = 0) -> None:
        self.reason = reason
        self.child_runs = child_runs
        super().__init__(reason)


def documentation_bound_unit_bootstrap_digest() -> str:
    encoded = DOCUMENTATION_BOUND_UNIT_BOOTSTRAP.encode("utf-8")
    return f"sha256:{hashlib.sha256(encoded).hexdigest()}"


def documentation_mediated_launch_inputs() -> tuple[list[str], dict[str, str]]:
    """(arguments, environment) of every mediated documentation child: ONE
    construction, used by the producer's projection and every zero-child
    consumer's projection alike."""

    from literate_ai.adapters.builders.python import (
        _EXECUTION_SUBJECT_REPORT,
        mediated_launch_inputs,
    )

    return mediated_launch_inputs(
        INTERPRETER_FLAGS,
        dict(CONSTRUCTED_ENVIRONMENT),
        _EXECUTION_SUBJECT_REPORT + DOCUMENTATION_BOUND_UNIT_BOOTSTRAP,
    )


def mediated_open_residuals(
    subject_residuals, *, kernel_closed: bool, link_targets_held: bool
) -> tuple[str, ...]:
    """The ONE residual derivation of a mediated documentation subject.

    The subject's own residuals plus mediation's open residuals; the reviewed
    kernel-inputs closure removes ``kernel-provided-inputs`` only when the
    caller established it (the producer from the LIVE witness, a consumer
    from the attestation checked against its OWN projection); an unheld
    resolution keeps the link-target residual. ``CLOSED_BY_CONTRACT`` is
    applied last, as for the roadmap unit.
    """

    from literate_ai.contracts import native_mediation as mediation_policy
    from literate_ai.contracts.roadmap_unit import CLOSED_BY_CONTRACT

    residuals = set(subject_residuals) | set(mediation_policy.OPEN_RESIDUALS)
    if kernel_closed:
        residuals.discard(mediation_policy.KERNEL_INPUTS_RESIDUAL)
    if not link_targets_held:
        residuals.add(DOCUMENTATION_LINK_TARGET_RESIDUAL)
    return tuple(sorted(residuals - set(CLOSED_BY_CONTRACT)))


# --- Held link-target metadata -----------------------------------------------


class HeldLinkTargets:
    """Link-target metadata answered from HELD directory capabilities.

    Each directory a resolution walks is held through the observation's ONE
    original ``PinnedInputClosure.pin_listing`` (an open no-follow descriptor
    whose names and kinds the closure's ``require_unchanged`` relists through
    the SAME descriptor). The answer is derived from those held listings
    only: a ``link`` entry on the walk is ``symlink``, an absent entry or a
    non-directory followed by more names is ``missing``. A walk that leaves
    held custody (``..`` above the project root, or ``..`` after an absent or
    non-directory component) is ``None``: unheld, and the caller keeps the
    link-target residual open. The caller cross-checks every held answer with
    the canonical ``resolve_link_target``; a disagreement is Unknown.
    """

    def __init__(self, closure, root: Path, *, maximum_entries: int, io: list):
        self._closure = closure
        self._root = Path(root)
        self._maximum = maximum_entries
        self._io = io
        self._listings: dict[tuple[str, ...], dict[str, str]] = {}
        self.unheld = 0

    @property
    def listing_count(self) -> int:
        return len(self._listings)

    def _entries(self, parts: tuple[str, ...]) -> dict[str, str]:
        listed = self._listings.get(parts)
        if listed is None:
            relative = "/".join(parts) or "."
            entries = self._closure.pin_listing(
                self._root.joinpath(*parts),
                boundary=self._root,
                label="link-target-listing:" + relative,
                maximum_entries=self._maximum,
            )
            self._io.append(("list", relative, "held-link-target", len(entries)))
            listed = dict(entries)
            self._listings[parts] = listed
        return listed

    def answer(self, source: str, destination: str) -> list | None:
        from literate_ai.documentation import is_python_bytecode_cache_path

        source_path = self._root.joinpath(*PurePosixPath(source).parts)
        configured = (
            source_path if not destination else source_path.parent / destination
        )
        try:
            relative = configured.relative_to(self._root)
        except ValueError:
            # Lexical only (no observation): the canonical port answers
            # ``symlink`` for a configured path outside the root.
            return ["symlink", None, False, False, False]
        parts = relative.parts
        stack: list[str] = []
        final_kind = "directory"
        for index, part in enumerate(parts):
            rest = parts[index + 1 :]
            if part == "..":
                if not stack:
                    self.unheld += 1
                    return None
                stack.pop()
                final_kind = "directory"
                continue
            kind = self._entries(tuple(stack)).get(part)
            if kind == "link":
                return ["symlink", None, False, False, False]
            if kind is None or (kind != "directory" and rest):
                if ".." in rest:
                    self.unheld += 1
                    return None
                return ["missing", None, False, False, False]
            stack.append(part)
            final_kind = kind
        target = Path(self._root.joinpath(*stack)).relative_to(self._root).as_posix()
        return [
            "ok",
            target,
            final_kind == "file",
            PurePosixPath(target).suffix.casefold() == ".md",
            is_python_bytecode_cache_path(target),
        ]


# --- Bound state -------------------------------------------------------------


class MediatedDocumentationState:
    """Everything ONE mediated documentation observation holds.

    It is never copied or serialized. ``close`` releases the authority (every
    witness, then the namespace), the sealed archive and the owned directory,
    only in the creating process and only by the authority's original owner;
    a repeated owner close is idempotent.
    """

    def __init__(self, *, deadline: float, clock: Callable[[], float]) -> None:
        self.owner_pid = os.getpid()
        self.deadline = deadline
        self.clock = clock
        self.owned: Path | None = None
        self.archive = None
        self.authority = None
        self.mediation_deadline = None
        self.projection = None
        self.runtime = None
        self.toolchain = None
        self.units = None
        self.modules: tuple = ()
        self.startup = None
        self.stdlib_closure = None
        self.stdlib: dict[str, tuple[str, bool, bytes]] = {}
        self.absent: set[str] = set()
        self.stdlib_coordinates: list[str] = []
        self.runs = 0
        self.first_subject = None
        self.final = None
        self.inventory: tuple = ()
        self.closed_kernel: tuple[str, ...] = ()
        self._closed = False

    def __copy__(self):
        raise TypeError("a mediated documentation state is a live owner")

    def __deepcopy__(self, memo):
        raise TypeError("a mediated documentation state is a live owner")

    def __reduce__(self):
        raise TypeError("a mediated documentation state is a live owner")

    def remaining(self) -> float:
        remaining = self.deadline - self.clock()
        if remaining <= 0:
            raise MediatedDocumentationUnknown("deadline_expired", child_runs=self.runs)
        return remaining

    @property
    def witness(self):
        return getattr(self.final, "mediation_witness", None)

    @property
    def subject(self):
        return getattr(self.final, "subject", None)

    def require_current(self) -> None:
        """The held closures, the sealed archive, the LIVE witness and the
        intact namespace; no callback and no process."""

        from literate_ai.adapters.builders.python import _require_startup_archive
        from literate_ai.adapters.native_mediation import MediationUnknown

        if self._closed:
            raise MediatedDocumentationUnknown("mediation_released")
        for name in ("units", "startup", "stdlib_closure"):
            try:
                getattr(self, name).require_unchanged()
            except Exception as exc:  # noqa: BLE001 - every change is Unknown
                raise MediatedDocumentationUnknown(
                    f"{name}_changed", child_runs=self.runs
                ) from exc
        _require_startup_archive(self.archive)
        subject = self.subject
        if subject is None or not self.authority.verify(
            self.witness, subject.observation_identity
        ):
            raise MediatedDocumentationUnknown(
                "mediation_witness_not_live", child_runs=self.runs
            )
        try:
            self.authority.namespace.require_intact(self.mediation_deadline)
        except MediationUnknown as exc:
            raise MediatedDocumentationUnknown(
                f"mediation:{exc.reason}", child_runs=self.runs
            ) from exc

    def close(self) -> None:
        if os.getpid() != self.owner_pid:
            return
        authority = self.authority
        if authority is not None:
            if not authority._owner_call():
                return
            try:
                authority.close()
            finally:
                self._release()
            return
        self._release()

    def _release(self) -> None:
        self._closed = True
        archive, self.archive = self.archive, None
        owned, self.owned = self.owned, None
        try:
            if archive is not None:
                archive.close()
        finally:
            if owned is not None:
                shutil.rmtree(owned, ignore_errors=True)


def _bind(state: MediatedDocumentationState, package_root: Path) -> Path:
    """Unit modules, approved startup sources, sealed archive, ONE authority,
    the reviewed runtime namespace and the zero-child projection P."""

    from literate_ai.adapters import native_mediation as mediation
    from literate_ai.adapters.builders.python import sealed_startup_archive
    from literate_ai.adapters.roadmap_runtime import (
        RuntimeInputsUnknown,
        mediated_namespace_identity,
        require_runtime_namespace,
        runtime_namespace_specs,
        select_supported_runtime,
    )
    from literate_ai.adapters.roadmap_unit import _served_modules
    from literate_ai.contracts import native_mediation as mediation_policy
    from literate_ai.contracts.mediated_consumer_closure import (
        documentation_consumer_input_closure_for,
    )
    from literate_ai.contracts.roadmap_unit import (
        STARTUP_ARCHIVE_MODULES,
        mediated_consumer_profile_for_runtime,
    )
    from literate_ai.projects import PinnedInputClosure

    runtime = select_supported_runtime(state.toolchain)
    if runtime is None:
        raise MediatedDocumentationUnknown("mediation:runtime_unlisted")
    profile = mediated_consumer_profile_for_runtime(runtime)
    if (
        profile is None
        or documentation_consumer_input_closure_for(profile.name) is None
    ):
        raise MediatedDocumentationUnknown("mediation:profile_unlisted")
    state.runtime = runtime
    closure, modules, reason = _served_modules(
        package_root, APPROVED_DOCUMENTATION_UNIT_MODULES
    )
    if reason is not None:
        raise MediatedDocumentationUnknown(reason)
    state.units = closure
    approved = {
        (item.module, item.relative_path): item.digest
        for item in runtime.startup_modules
    }
    if set(approved) != set(STARTUP_ARCHIVE_MODULES):
        raise MediatedDocumentationUnknown("mediation:startup_modules_unlisted")
    stdlib_path = Path(runtime.stdlib_dir)
    state.startup = PinnedInputClosure()
    sources = {}
    for name, member in STARTUP_ARCHIVE_MODULES:
        state.remaining()
        sources[member] = state.startup.pin(
            stdlib_path / member,
            boundary=stdlib_path,
            label=f"startup:{member}",
            expected_identity=approved[(name, member)],
        )
    archive = sealed_startup_archive(sources)
    if not hasattr(archive, "descriptor"):
        raise MediatedDocumentationUnknown(f"subject_unsupported:{archive.reason}")
    state.archive = archive
    state.stdlib_closure = PinnedInputClosure(
        maximum_file_bytes=_MAXIMUM_STDLIB_FILE_BYTES,
        maximum_total_bytes=_MAXIMUM_STDLIB_TOTAL_BYTES,
    )
    state.owned = Path(tempfile.mkdtemp(prefix="litai-documentation-mediated-"))
    state.mediation_deadline = mediation.MediationDeadline(
        state.deadline, clock=state.clock
    )
    try:
        namespace = mediation.bind_namespace(
            runtime_namespace_specs(runtime),
            cwd=mediation_policy.OWNED_CWD_KEY,
            owned_cwd=str(state.owned),
            startup_archive=archive,
            deadline=state.mediation_deadline,
        )
    except (RuntimeInputsUnknown, mediation.MediationUnknown) as exc:
        raise MediatedDocumentationUnknown(f"mediation:{exc.reason}") from exc
    try:
        state.authority = mediation.MediationAuthority(namespace)
    except BaseException:
        namespace.close()
        raise
    try:
        require_runtime_namespace(runtime, namespace)
    except RuntimeInputsUnknown as exc:
        raise MediatedDocumentationUnknown(f"mediation:{exc.reason}") from exc
    state.remaining()
    arguments, environment = documentation_mediated_launch_inputs()
    try:
        state.projection = mediation.mediated_input_projection(
            namespace,
            executable=runtime.runtime_executable,
            arguments=arguments,
            environment=environment,
            runtime_namespace=mediated_namespace_identity(runtime),
        )
    except mediation.MediationUnknown as exc:
        raise MediatedDocumentationUnknown(
            f"mediation:projection:{exc.reason}"
        ) from exc
    state.remaining()
    state.modules = modules
    return stdlib_path


def _record(value: bytes) -> bytes:
    return b"%d\n" % len(value) + value


def _payload(
    state: MediatedDocumentationState,
    *,
    skill_relative: str,
    framework_directory: str | None,
    requested: bool,
    documents: Mapping[str, bytes],
    assets,
    skill: bytes,
    resolutions: Mapping[str, list],
) -> bytes:
    def text(value: str) -> bytes:
        return _record(value.encode("utf-8"))

    def optional(value: str | None) -> bytes:
        return _record(b"" if value is None else b"=" + value.encode("utf-8"))

    def flag(value: bool) -> bytes:
        return _record(b"1" if value else b"0")

    def count(value) -> bytes:
        return _record(b"%d" % len(value))

    parts = [_record(_PAYLOAD_TAG), text(skill_relative)]
    parts += [optional(framework_directory), flag(requested)]
    parts.append(count(state.modules))
    for name, filename, source in state.modules:
        parts += [text(name), text(filename), _record(source)]
    parts.append(count(state.stdlib))
    for name, (relative, package, source) in sorted(state.stdlib.items()):
        parts += [text(name), text(relative), flag(package), _record(source)]
    parts.append(count(state.absent))
    parts += [text(name) for name in sorted(state.absent)]
    parts.append(count(documents))
    for path, content in documents.items():
        parts += [text(path), _record(content)]
    parts.append(count(assets))
    parts += [text(name) for name in assets]
    parts.append(_record(skill))
    parts.append(count(resolutions))
    for key, answer in resolutions.items():
        source, destination = key.split("\0", 1)
        kind, target, is_file, is_markdown, bytecode_cache = answer
        parts += [text(source), text(destination), text(kind), optional(target)]
        parts += [flag(is_file), flag(is_markdown), flag(bytecode_cache)]
    parts.append(_record(b"end"))
    return b"".join(parts)


def _inventory(state: MediatedDocumentationState, result: dict, *, complete: bool):
    """Every loaded module is bound; a complete run serves every unit module."""

    from literate_ai.adapters.roadmap_unit import _inventory_reason
    from literate_ai.contracts.roadmap_unit import (
        BOUND_MODULE_KINDS,
        STARTUP_ARCHIVE_MODULES,
    )

    inventory, reason = _inventory_reason(result, APPROVED_DOCUMENTATION_UNIT_MODULES)
    if reason == "served_modules_mismatch" and not complete:
        reason = None
    if reason is not None:
        raise MediatedDocumentationUnknown(reason, child_runs=state.runs)
    archived = []
    for name, kind, origin in inventory:
        if kind == "none" and name == "__main__":
            continue
        if kind not in BOUND_MODULE_KINDS:
            raise MediatedDocumentationUnknown(
                f"module_unbound:{name}:{kind}", child_runs=state.runs
            )
        if kind == "served-stdlib" and (
            name not in state.stdlib or state.stdlib[name][0] != origin
        ):
            raise MediatedDocumentationUnknown(
                f"module_unbound:{name}:{kind}", child_runs=state.runs
            )
        if kind == "startup-archive":
            archived.append((name, origin))
    if tuple(archived) != STARTUP_ARCHIVE_MODULES:
        raise MediatedDocumentationUnknown(
            "startup_archive_modules_mismatch", child_runs=state.runs
        )
    return inventory


def _serve_stdlib(state: MediatedDocumentationState, stdlib_dir: Path, name: str):
    import re

    from literate_ai.adapters.roadmap_unit import _MODULE_NAME_PATTERN

    if not re.fullmatch(_MODULE_NAME_PATTERN, name):
        raise MediatedDocumentationUnknown("child_protocol", child_runs=state.runs)
    base = "/".join(name.split("."))
    for relative, package in ((f"{base}/__init__.py", True), (f"{base}.py", False)):
        path = stdlib_dir / relative
        label = f"stdlib:{relative}"
        state.stdlib_coordinates.append(str(path))
        try:
            os.lstat(path)
        except (FileNotFoundError, NotADirectoryError):
            state.stdlib_closure.pin_absent(path, boundary=stdlib_dir, label=label)
            continue
        return (
            relative,
            package,
            state.stdlib_closure.pin(path, boundary=stdlib_dir, label=label),
        )
    return None


def run_mediated_documentation_unit(
    state: MediatedDocumentationState,
    *,
    package_root: Path,
    skill_relative: str,
    framework_directory: str | None,
    documents: Mapping[str, bytes],
    assets,
    skill: bytes,
    resolutions: dict[str, list],
    on_need: Callable[[dict], str | None],
) -> dict:
    """Bind once, then observed MEDIATED children until a terminal result.

    Returns the terminal child result. Raises
    :class:`MediatedDocumentationUnknown`; the caller owns ``state`` and
    closes it on every unwind path.
    """

    import ast

    from literate_ai.adapters.builders.python import (
        BuildError,
        PythonExecutionSubject,
    )
    from literate_ai.adapters.roadmap_unit import _bound_runtime_reason
    from literate_ai.projects import PinnedInputClosureError

    if documentation_bound_unit_bootstrap_digest() != (
        APPROVED_DOCUMENTATION_BOUND_BOOTSTRAP_DIGEST
    ):
        raise MediatedDocumentationUnknown("bootstrap_unapproved")
    import sys

    if sys.platform != SUPPORTED_PLATFORM:
        raise MediatedDocumentationUnknown("unsupported_platform")
    stdlib_dir = _bind(state, package_root)
    requested = False
    while True:
        if state.runs >= MAXIMUM_DOCUMENTATION_BOUND_CHILD_RUNS:
            raise MediatedDocumentationUnknown("child_run_limit", child_runs=state.runs)
        payload = _payload(
            state,
            skill_relative=skill_relative,
            framework_directory=framework_directory,
            requested=requested,
            documents=documents,
            assets=assets,
            skill=skill,
            resolutions=resolutions,
        )
        if len(payload) > _MAXIMUM_INPUT_BYTES:
            raise MediatedDocumentationUnknown("input_limit", child_runs=state.runs)
        remaining = state.remaining()
        state.runs += 1
        try:
            execution = state.toolchain.observed_execution(
                INTERPRETER_FLAGS,
                dict(CONSTRUCTED_ENVIRONMENT),
                DOCUMENTATION_BOUND_UNIT_BOOTSTRAP,
                payload,
                cwd=state.owned,
                deadline_seconds=remaining,
                result_prefix=_RESULT_PREFIX,
                startup_archive=state.archive,
                direct_runtime=True,
                result_limit_bytes=_RESULT_LIMIT_BYTES,
                mediation=state.authority,
                mediation_deadline=state.mediation_deadline,
                mediation_projection=state.projection,
            )
        except BuildError as exc:
            raise MediatedDocumentationUnknown(
                f"child_observation:{exc.code}", child_runs=state.runs
            ) from exc
        subject = getattr(execution, "subject", None)
        if not isinstance(subject, PythonExecutionSubject):
            raise MediatedDocumentationUnknown(
                f"subject_unsupported:{getattr(execution, 'reason', '')}",
                child_runs=state.runs,
            )
        if state.first_subject is None:
            state.first_subject = subject
        else:
            try:
                subject.require_matches(state.first_subject)
            except BuildError as exc:
                raise MediatedDocumentationUnknown(
                    "subject_changed", child_runs=state.runs
                ) from exc
        if subject.data_mappings:
            raise MediatedDocumentationUnknown(
                "data_mappings_present", child_runs=state.runs
            )
        try:
            reported = ast.literal_eval(
                dict(subject.runtime_facts).get("stdlib_dir", "")
            )
        except (ValueError, SyntaxError):
            reported = None
        if reported != str(stdlib_dir):
            raise MediatedDocumentationUnknown("stdlib_moved", child_runs=state.runs)
        if os.listdir(state.owned):
            raise MediatedDocumentationUnknown(
                "working_directory_written", child_runs=state.runs
            )
        try:
            result = ast.literal_eval(execution.result.decode("ascii"))
        except (ValueError, SyntaxError, UnicodeError, MemoryError, RecursionError):
            raise MediatedDocumentationUnknown(
                "child_protocol", child_runs=state.runs
            ) from None
        if (
            not isinstance(result, dict)
            or not isinstance(result.get("status"), str)
            or not isinstance(result.get("missed"), list)
            or any(type(item) is not str for item in result["missed"])
        ):
            raise MediatedDocumentationUnknown("child_protocol", child_runs=state.runs)
        reason = _bound_runtime_reason(result, state.toolchain)
        if reason is not None:
            raise MediatedDocumentationUnknown(reason, child_runs=state.runs)
        missed = result["missed"]
        inventory = _inventory(state, result, complete=not missed)
        if missed:
            for name in dict.fromkeys(missed):
                if name in state.stdlib or name in state.absent:
                    raise MediatedDocumentationUnknown(
                        "child_protocol", child_runs=state.runs
                    )
                try:
                    served = _serve_stdlib(state, stdlib_dir, name)
                except PinnedInputClosureError as exc:
                    raise MediatedDocumentationUnknown(
                        f"stdlib_unavailable:{exc.code}", child_runs=state.runs
                    ) from exc
                if served is None:
                    state.absent.add(name)
                else:
                    state.stdlib[name] = served
            continue
        if result["status"] == "need":
            reason = on_need(result)
            if reason is not None:
                raise MediatedDocumentationUnknown(reason, child_runs=state.runs)
            requested = True
            continue
        state.final, state.inventory = execution, inventory
        return result


def final_mediation_checks(state: MediatedDocumentationState) -> None:
    """The final child's witness is LIVE for its subject, every closure and
    the archive are unchanged and the namespace intact; then the projection
    of the final subject is the bound P and the kernel closure is taken from
    the LIVE witness only."""

    state.require_current()
    subject = state.subject
    if (
        subject.mediation.projection is None
        or subject.mediation.projection != state.projection.identity
    ):
        raise MediatedDocumentationUnknown(
            "mediation:projection_missing", child_runs=state.runs
        )
    state.closed_kernel = tuple(
        state.authority.closed_residuals(state.witness, subject.observation_identity)
    )
    state.remaining()


def mediated_subject_document(
    state: MediatedDocumentationState,
    *,
    unit_contract: str,
    outcome: Mapping[str, object],
    runtime_report: Mapping[str, object],
    link_targets_held: bool,
) -> dict[str, object]:
    """S of a mediated documentation observation (canonical JSON document).

    The exact hashed subject sections are published so a zero-child consumer
    can recompute ``subject_observation``; it fails closed unless they hash
    to the subject's own identity.
    """

    from literate_ai.adapters.builders.python import (
        subject_observation_identity,
        subject_observation_payload,
    )
    from literate_ai.adapters.roadmap_runtime import mediated_namespace_identity
    from literate_ai.contracts import native_mediation as mediation_policy

    subject = state.subject
    closed = state.closed_kernel
    section = {
        "policy": subject.mediation.policy,
        "namespace": subject.mediation.namespace,
        "launch": subject.mediation.launch,
        "kernel_inputs": subject.mediation.kernel_inputs,
        "runtime_namespace": mediated_namespace_identity(state.runtime),
        "projection": subject.mediation.projection,
    }
    sections = subject_observation_payload(subject._sections())
    if subject_observation_identity(sections) != subject.observation_identity:
        raise MediatedDocumentationUnknown(
            "mediation:subject_sections", child_runs=state.runs
        )
    document: dict[str, object] = {
        "schema": MEDIATED_SUBJECT_SCHEMA,
        "unit_contract": unit_contract,
        "outcome": dict(outcome),
        "runtime": dict(runtime_report),
        "subject_observation": subject.observation_identity,
        "complete": subject.complete,
        "residuals": list(subject.residuals),
        "open_residuals": list(
            mediated_open_residuals(
                subject.residuals,
                kernel_closed=bool(closed),
                link_targets_held=link_targets_held,
            )
        ),
        "link_targets": "held" if link_targets_held else "unheld",
        "startup_archive": {
            "digest": state.archive.digest,
            "modules": [list(item) for item in subject.startup_archive.modules],
        },
        "modules": [list(item) for item in state.inventory],
        "mediation": section,
        "subject_sections": sections,
    }
    if closed:
        identities = state.witness.identities
        document["kernel_inputs_closure"] = {
            "schema": mediation_policy.KERNEL_INPUTS_CLOSURE_SCHEMA,
            "closed": sorted(closed),
            "policy": identities["policy"],
            "kernel_inputs": identities["kernel_inputs"],
            "projection": state.projection.identity,
            "enforced_profile": identities["enforced_profile"],
        }
    return document


def mediated_manifests_section(state: MediatedDocumentationState) -> dict:
    """The mediated closures M carries (units, startup, stdlib, archive)."""

    from literate_ai.adapters.roadmap_runtime import mediated_namespace_identity

    return {
        "schema": MEDIATED_MANIFESTS_SCHEMA,
        "units": state.units.to_dict(),
        "startup": state.startup.to_dict(),
        "stdlib": state.stdlib_closure.to_dict(),
        "startup_archive": {
            "digest": state.archive.digest,
            "size": state.archive.size,
            "members": [list(item) for item in state.archive.members],
        },
        "mediated_namespace": mediated_namespace_identity(state.runtime),
    }


def consumer_kernel_closed(subject: Mapping[str, object], projection) -> bool:
    """A zero-child consumer's check of the producer's kernel attestation.

    True only when the signed S carries the reviewed closure naming exactly
    ``kernel-provided-inputs``, and its policy, kernel-inputs and projection
    identities equal the consumer's OWN projection; the enforced profile is
    trusted only as the signed record (D70).
    """

    from literate_ai.contracts import native_mediation as mediation_policy

    closure = subject.get("kernel_inputs_closure")
    return bool(
        type(closure) is dict
        and closure.get("schema") == mediation_policy.KERNEL_INPUTS_CLOSURE_SCHEMA
        and closure.get("closed") == [mediation_policy.KERNEL_INPUTS_RESIDUAL]
        and closure.get("policy") == projection.policy
        and closure.get("kernel_inputs") == projection.kernel_inputs
        and closure.get("projection") == projection.identity
        and type(closure.get("enforced_profile")) is str
    )


class ConsumerProjection:
    """The zero-child consumer's ORIGINAL projection custody (ADR 0081).

    Holds, from one bind to the operation's release, everything P was
    computed from: the runtime executable and libraries by descriptor at their
    approved digests, the startup sources at their approved digests and their
    sealed archive, the bound runtime namespace and the owned directory. It
    is never re-taken: ``require_current`` rechecks exactly these held
    objects (no new bind, no new projection), and a released capability
    refuses. Only the creating process and thread release it.
    """

    def __init__(self, runtime, deadline) -> None:
        import threading

        self.runtime = runtime
        self.deadline = deadline
        self.owner = (os.getpid(), threading.current_thread())
        self.projection = None
        self.namespace = None
        self.archive = None
        self.startup = None
        self.owned: str | None = None
        self.mediation_deadline = None
        self.runtime_files: list = []
        self.closed = False

    def __copy__(self):
        raise TypeError("a consumer projection is a live owner")

    def __deepcopy__(self, memo):
        raise TypeError("a consumer projection is a live owner")

    def __reduce__(self):
        raise TypeError("a consumer projection is a live owner")

    def require_current(self) -> None:
        from literate_ai.adapters.builders.python import (
            _require_startup_archive,
            held_descriptor_digest,
        )
        from literate_ai.adapters.development_evidence import (
            DevelopmentEvidenceUnknown,
        )
        from literate_ai.adapters.native_mediation import MediationUnknown

        if self.closed or self.projection is None:
            raise DevelopmentEvidenceUnknown("documentation_projection:released")
        try:
            self.startup.require_unchanged()
            for descriptor, identity in self.runtime_files:
                held_descriptor_digest(descriptor, identity, deadline=None)
            _require_startup_archive(self.archive)
            self.namespace.require_intact(self.mediation_deadline)
        except MediationUnknown as exc:
            raise DevelopmentEvidenceUnknown(
                f"documentation_projection:namespace:{exc.reason}"
            ) from exc
        except Exception as exc:  # noqa: BLE001 - every change is Unknown
            raise DevelopmentEvidenceUnknown(
                "documentation_projection:changed"
            ) from exc

    def close(self) -> None:
        import threading

        if self.owner != (os.getpid(), threading.current_thread()):
            return
        if self.closed:
            return
        self.closed = True
        failures = []
        for step in (
            lambda: self.namespace is not None and self.namespace.close(),
            lambda: self.archive is not None and self.archive.close(),
            lambda: [os.close(fd) for fd, _identity in self.runtime_files],
            lambda: (
                self.owned is not None and shutil.rmtree(self.owned, ignore_errors=True)
            ),
        ):
            try:
                step()
            except Exception as exc:  # noqa: BLE001 - every step runs
                failures.append(exc)
        self.runtime_files = []
        if failures:
            raise failures[0]


def hold_consumer_projection(runtime, deadline, parent: Path) -> ConsumerProjection:
    """Bind and HOLD the consumer's own projection of a documentation child.

    No process starts. On any failure everything bound so far is released and
    ``DevelopmentEvidenceUnknown`` is raised (a miss: RUN).
    """

    from literate_ai.adapters import native_mediation as mediation
    from literate_ai.adapters.builders.python import (
        held_descriptor_digest,
        open_held_file,
    )
    from literate_ai.adapters.development_evidence import DevelopmentEvidenceUnknown
    from literate_ai.adapters.mediated_input_selection import (
        _OuterMediationDeadline,
        _seal_startup,
    )
    from literate_ai.adapters.roadmap_runtime import (
        RuntimeInputsUnknown,
        mediated_namespace_identity,
        require_runtime_namespace,
        runtime_namespace_specs,
    )
    from literate_ai.contracts import native_mediation as mediation_policy

    held = ConsumerProjection(runtime, deadline)
    try:
        approved = ((runtime.runtime_executable, runtime.runtime_digest),) + tuple(
            runtime.shared_runtime_libraries
        )
        for path, digest in approved:
            deadline.remaining()
            descriptor = open_held_file(path)
            try:
                identity = held_descriptor_digest(descriptor)
            except BaseException:
                os.close(descriptor)
                raise
            held.runtime_files.append((descriptor, identity))
            if identity.digest != digest:
                raise DevelopmentEvidenceUnknown("documentation_projection:runtime")
        held.startup, held.archive = _seal_startup(runtime)
        held.owned = tempfile.mkdtemp(
            prefix="litai-documentation-consumer-", dir=parent
        )
        held.mediation_deadline = _OuterMediationDeadline(deadline)
        held.namespace = mediation.bind_namespace(
            runtime_namespace_specs(runtime),
            cwd=mediation_policy.OWNED_CWD_KEY,
            owned_cwd=held.owned,
            startup_archive=held.archive,
            deadline=held.mediation_deadline,
        )
        require_runtime_namespace(runtime, held.namespace)
        arguments, environment = documentation_mediated_launch_inputs()
        held.projection = mediation.mediated_input_projection(
            held.namespace,
            executable=runtime.runtime_executable,
            arguments=arguments,
            environment=environment,
            runtime_namespace=mediated_namespace_identity(runtime),
        )
    except (RuntimeInputsUnknown, mediation.MediationUnknown) as exc:
        held.close()
        raise DevelopmentEvidenceUnknown(
            f"documentation_projection:{exc.reason}"
        ) from exc
    except BaseException:
        held.close()
        raise
    return held


def stdlib_stamp_coordinates(state: MediatedDocumentationState) -> tuple[str, ...]:
    """Every served or absent stdlib coordinate, for the stamp catalog."""

    return tuple(dict.fromkeys(state.stdlib_coordinates))


__all__ = [
    "DOCUMENTATION_BOUND_UNIT_BOOTSTRAP",
    "HeldLinkTargets",
    "MEDIATED_SUBJECT_SCHEMA",
    "MediatedDocumentationState",
    "MediatedDocumentationUnknown",
    "consumer_kernel_closed",
    "ConsumerProjection",
    "hold_consumer_projection",
    "documentation_bound_unit_bootstrap_digest",
    "documentation_mediated_launch_inputs",
    "final_mediation_checks",
    "mediated_manifests_section",
    "mediated_open_residuals",
    "mediated_subject_document",
    "run_mediated_documentation_unit",
    "stdlib_stamp_coordinates",
]

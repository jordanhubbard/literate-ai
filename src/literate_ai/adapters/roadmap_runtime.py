"""Bind the reviewed supported-runtime inputs of the roadmap unit (S4b).

A ``SupportedRuntime`` entry in ``contracts/roadmap_unit.py`` names one exact
runtime and every loader and interpreter input traced for the unit. This module
binds those inputs through the EXISTING owners only:

- ``PinnedInputClosure.pin`` for approved bytes (stdlib sources, their bytecode
  and the ``os.py`` landmark), each checked against its approved digest;
- ``PinnedInputClosure.pin_absent`` for every absent candidate, below the
  explicit out-of-root boundary the contract names;
- S1 held descriptors (``open_held_file``/``held_descriptor_digest``) for the
  executable, the sonames, the interpreter and ``ld.so.cache``; approved digests
  must match, host digests are observed and folded into the binding identity;
- ``capture_directory_ancestries`` for a held directory landmark.

``require_unchanged`` rechecks all of them, each held path's current inode and
every boundary's resolution. Any unlisted runtime, module, native image, data
mapping or interpreter configuration is Unknown.

The result is ALWAYS Unknown. ``open_residuals`` keeps the subject residuals
the contract does not close; the reviewed contract closes none, so
transient-loader-activity and unmapped-native-file-reads stay open. Binding is
temporal, not a lock, and this module grants no coverage, marker, record,
trust, signing, skip or reuse.
"""

from __future__ import annotations

import os
import platform
import sys
import time
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass
from pathlib import Path

from literate_ai.contracts.identity import canonical_identity
from literate_ai.contracts.roadmap_unit import (
    LOADER_INPUT_PIN,
    LOADER_INPUT_PIN_ABSENT,
    RUNTIME_SUBJECT_RESIDUALS,
    SUPPORTED_RUNTIMES,
    RuntimeLoaderInput,
    SupportedRuntime,
    open_residuals,
    runtime_loader_inputs,
    supported_runtime_identity,
)

RUNTIME_INPUTS_SCHEMA = "literate-ai/roadmap-unit-runtime-inputs@1"
_BINDING_SCHEMA = "literate-ai/roadmap-unit-runtime-input-binding@1"
_NATIVE_FOLD_SCHEMA = "literate-ai/roadmap-unit-native-image-fold@1"
# Inventory kinds the unit runner reports that are not runtime files.
_NON_FILE_KINDS = frozenset({"built-in", "frozen", "served", "none"})
_FILE_LOADER = "SourceFileLoader"
_MAXIMUM_RUNTIME_FILES = 1024
_MAXIMUM_RUNTIME_FILE_BYTES = 2 * 1024 * 1024
_MAXIMUM_RUNTIME_TOTAL_BYTES = 64 * 1024 * 1024
_MAXIMUM_HELD_BYTES = 512 * 1024 * 1024


class RuntimeInputsUnknown(Exception):
    """A runtime input is unlisted, unprovable or changed; the result is Unknown."""

    def __init__(self, reason: str) -> None:
        self.reason = reason
        super().__init__(reason)


@dataclass(frozen=True, slots=True)
class RuntimeInputsObservation:
    """The runtime-input binding outcome. It is Unknown by construction."""

    reason: str
    runtime_identity: str | None = None
    binding_identity: str | None = None
    native_fold_identity: str | None = None
    open_residuals: tuple[str, ...] = tuple(sorted(RUNTIME_SUBJECT_RESIDUALS))

    @property
    def unknown(self) -> bool:
        return True

    def to_dict(self) -> dict[str, object]:
        return {
            "schema": RUNTIME_INPUTS_SCHEMA,
            "state": "unknown",
            "reason": self.reason,
            "runtime_identity": self.runtime_identity,
            "binding_identity": self.binding_identity,
            "native_fold_identity": self.native_fold_identity,
            "open_residuals": list(self.open_residuals),
        }


def select_supported_runtime(
    toolchain,
    runtimes: Sequence[SupportedRuntime] = SUPPORTED_RUNTIMES,
    *,
    system: str | None = None,
    machine: str | None = None,
) -> SupportedRuntime | None:
    """The one listed entry this exact toolchain matches, or None (Unknown)."""

    system = sys.platform if system is None else system
    machine = platform.machine() if machine is None else machine
    matches = [
        runtime
        for runtime in runtimes
        if runtime.platform == system
        and runtime.machine == machine
        and runtime.runtime_executable == toolchain.runtime_executable
        and runtime.runtime_digest == toolchain.runtime_digest
        and runtime.shared_runtime_libraries == toolchain.shared_runtime_libraries
        and runtime.version == toolchain.version
        and runtime.cache_tag == toolchain.cache_tag
    ]
    return matches[0] if len(matches) == 1 else None


def loaded_modules_reason(
    runtime: SupportedRuntime, loaded_modules: Iterable[Sequence[object]]
) -> str | None:
    """None when the file-loaded modules are exactly the approved closure."""

    approved = {
        item.module: f"{runtime.stdlib_dir}/{item.relative_path}"
        for item in runtime.startup_modules + runtime.stdlib_closure
    }
    observed: dict[str, object] = {}
    for row in loaded_modules:
        if len(row) != 3:
            return "module_inventory_invalid"
        name, kind, origin = row
        if type(name) is not str or name in observed:
            return "module_inventory_invalid"
        if kind in _NON_FILE_KINDS:
            continue
        if kind != _FILE_LOADER:
            return f"module_loader_unlisted:{name}"
        observed[name] = origin
    for name in sorted(observed.keys() - approved.keys()):
        return f"stdlib_module_unlisted:{name}"
    for name in sorted(approved.keys() - observed.keys()):
        return f"stdlib_module_missing:{name}"
    for name in sorted(approved):
        if observed[name] != approved[name]:
            return f"stdlib_origin_mismatch:{name}"
    return None


def native_image_fold(
    runtime: SupportedRuntime, images: Iterable[tuple[str, str]]
) -> tuple[str | None, str | None]:
    """Fold observed native images by soname; (identity, None) or (None, reason).

    The executable and libpython must carry their approved digests at their
    approved paths. Host library digests are folded, not approved, so a host
    library update is a different fold and never matches an older one.
    """

    rows = sorted((Path(path).name, path, digest) for path, digest in images)
    if [name for name, _path, _digest in rows] != sorted(runtime.native_images):
        return None, "native_image_shape_unlisted"
    approved = dict(runtime.shared_runtime_libraries)
    approved[runtime.runtime_executable] = runtime.runtime_digest
    seen = set()
    for _name, path, digest in rows:
        if path in approved:
            if digest != approved[path]:
                return None, "native_image_unapproved"
            seen.add(path)
    if seen != set(approved):
        return None, "native_image_unapproved"
    document = {
        "schema": _NATIVE_FOLD_SCHEMA,
        "images": [[name, digest] for name, _path, digest in rows],
    }
    return canonical_identity(document).uri, None


def subject_shape_reason(runtime: SupportedRuntime, subject) -> str | None:
    """Data mappings and interpreter configuration the contract does not list."""

    if subject.data_mappings:
        return "data_mapping_unlisted"
    pyvenv = {
        item.path
        for item in runtime.loader_inputs
        if item.role == "pyvenv" and item.binding == LOADER_INPUT_PIN_ABSENT
    }
    for configuration in subject.interpreter_configuration:
        if configuration.path not in pyvenv or configuration.content is not None:
            return "interpreter_configuration_unlisted"
    return None


def _mapped(path: str, path_root: Path | None) -> Path:
    """The contract path itself, or the same absolute path below ``path_root``."""

    if path_root is None:
        return Path(path)
    return Path(path_root, path.lstrip("/"))


class RuntimeInputBinding:
    """The owners holding one runtime's listed inputs; recheck, then close."""

    def __init__(
        self,
        runtime: SupportedRuntime,
        *,
        path_root: Path | None = None,
        deadline: float | None = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        from literate_ai.projects import PinnedInputClosure

        self.runtime = runtime
        self._path_root = path_root
        self._deadline = deadline
        self._clock = clock
        self.closure = PinnedInputClosure(
            maximum_files=_MAXIMUM_RUNTIME_FILES,
            maximum_file_bytes=_MAXIMUM_RUNTIME_FILE_BYTES,
            maximum_total_bytes=_MAXIMUM_RUNTIME_TOTAL_BYTES,
        )
        self._held: list[tuple[str, Path, int, object]] = []
        self._directories: list[tuple[str, Callable[[], None]]] = []
        self._resolutions: dict[str, str] = {}
        self._closed = False

    # -- binding ---------------------------------------------------------------

    def bind(self) -> None:
        for item in runtime_loader_inputs(self.runtime):
            self._require_live()
            self._bind_input(item)
        stdlib = self.runtime.stdlib_dir
        for group, items in (
            ("startup", self.runtime.startup_modules),
            ("stdlib", self.runtime.stdlib_closure),
            ("bytecode", self.runtime.bytecode),
        ):
            for item in items:
                self._require_live()
                self._pin(
                    f"runtime-{group}:{item.relative_path}",
                    f"{stdlib}/{item.relative_path}",
                    stdlib,
                    item.digest,
                    f"{group}_unapproved:{item.module}",
                )
        # The budget must still hold once every input is bound.
        self._require_live()

    def _bind_input(self, item: RuntimeLoaderInput) -> None:
        label = f"runtime-{item.role}:{item.path}"
        if item.binding == LOADER_INPUT_PIN:
            self._pin(
                label,
                item.path,
                item.boundary,
                item.digest,
                f"loader_input_unapproved:{item.path}",
            )
        elif item.binding == LOADER_INPUT_PIN_ABSENT:
            self._pin_absent(label, item.path, item.boundary)
        elif item.directory:
            self._hold_directory(label, item.path, item.boundary)
        else:
            self._hold(label, item.path, item.boundary, item.digest)

    def _record_resolution(self, boundary: str) -> Path:
        mapped = _mapped(boundary, self._path_root)
        resolved = os.path.realpath(mapped)
        if self._resolutions.setdefault(boundary, resolved) != resolved:
            raise RuntimeInputsUnknown(f"loader_boundary_changed:{boundary}")
        return mapped

    def _pin(
        self, label: str, path: str, boundary: str, digest: str | None, reason: str
    ) -> None:
        from literate_ai.projects import PinnedInputClosureError

        mapped_boundary = self._record_resolution(boundary)
        try:
            self.closure.pin(
                _mapped(path, self._path_root),
                boundary=mapped_boundary,
                label=label,
                expected_identity=digest,
            )
        except PinnedInputClosureError as exc:
            if exc.code == "inputs.closure_identity_changed":
                raise RuntimeInputsUnknown(reason) from exc
            raise RuntimeInputsUnknown(
                f"loader_input_unavailable:{path}:{exc.code}"
            ) from exc

    def _pin_absent(self, label: str, path: str, boundary: str) -> None:
        from literate_ai.projects import PinnedInputClosureError

        mapped_boundary = self._record_resolution(boundary)
        try:
            self.closure.pin_absent(
                _mapped(path, self._path_root), boundary=mapped_boundary, label=label
            )
        except PinnedInputClosureError as exc:
            raise RuntimeInputsUnknown(
                f"loader_input_present:{path}:{exc.code}"
            ) from exc

    def _hold(self, label: str, path: str, boundary: str, digest: str | None) -> None:
        from literate_ai.adapters.builders.python import (
            BuildError,
            held_descriptor_digest,
            open_held_file,
        )

        self._record_resolution(boundary)
        mapped = _mapped(path, self._path_root)
        self._resolutions.setdefault(path, os.path.realpath(mapped))
        try:
            descriptor = open_held_file(mapped)
        except BuildError as exc:
            raise RuntimeInputsUnknown(
                f"loader_input_unavailable:{path}:{exc.code}"
            ) from exc
        try:
            identity = held_descriptor_digest(
                descriptor, maximum_bytes=_MAXIMUM_HELD_BYTES, deadline=self._deadline
            )
        except BuildError as exc:
            os.close(descriptor)
            raise RuntimeInputsUnknown(
                f"loader_input_unavailable:{path}:{exc.code}"
            ) from exc
        self._held.append((label, mapped, descriptor, identity))
        if digest is not None and identity.digest != digest:
            raise RuntimeInputsUnknown(f"loader_input_unapproved:{path}")

    def _hold_directory(self, label: str, path: str, boundary: str) -> None:
        from literate_ai._filesystem import (
            UnsafeFilesystemPathError,
            capture_directory_ancestries,
        )

        self._record_resolution(boundary)
        try:
            close = capture_directory_ancestries((_mapped(path, self._path_root),))
        except (OSError, UnsafeFilesystemPathError) as exc:
            raise RuntimeInputsUnknown(f"loader_input_unavailable:{path}") from exc
        self._directories.append((label, close))

    def _require_live(self) -> None:
        if self._closed:
            raise RuntimeInputsUnknown("runtime_binding_closed")
        if self._deadline is not None and self._clock() >= self._deadline:
            raise RuntimeInputsUnknown("deadline_expired")

    # -- recheck ---------------------------------------------------------------

    def require_unchanged(self) -> None:
        """Recheck every owner; any drift raises ``RuntimeInputsUnknown``."""

        from literate_ai._filesystem import UnsafeFilesystemPathError
        from literate_ai.adapters.builders.python import (
            BuildError,
            held_descriptor_digest,
        )
        from literate_ai.projects import PinnedInputClosureError

        self._require_live()
        try:
            self.closure.require_unchanged()
        except PinnedInputClosureError as exc:
            raise RuntimeInputsUnknown(f"runtime_input_changed:{exc.code}") from exc
        for label, mapped, descriptor, identity in self._held:
            try:
                held_descriptor_digest(
                    descriptor,
                    identity,
                    maximum_bytes=_MAXIMUM_HELD_BYTES,
                    deadline=self._deadline,
                )
                current = os.stat(mapped)
            except (BuildError, OSError) as exc:
                raise RuntimeInputsUnknown(f"runtime_input_changed:{label}") from exc
            if (current.st_dev, current.st_ino) != (identity.device, identity.inode):
                raise RuntimeInputsUnknown(f"runtime_input_changed:{label}")
        for label, close in self._directories:
            try:
                close()
            except (OSError, UnsafeFilesystemPathError) as exc:
                raise RuntimeInputsUnknown(f"runtime_input_changed:{label}") from exc
        for path, resolved in self._resolutions.items():
            if os.path.realpath(_mapped(path, self._path_root)) != resolved:
                raise RuntimeInputsUnknown(f"loader_boundary_changed:{path}")
        # Owned checks consume budget: success needs a live deadline after ALL.
        self._require_live()

    @property
    def identity(self) -> str:
        """Runtime entry, closure, held digests and resolutions; no inodes or fds."""

        document = {
            "schema": _BINDING_SCHEMA,
            "runtime": supported_runtime_identity(self.runtime),
            "closure": self.closure.identity,
            "held": sorted(
                [label, identity.digest]
                for label, _mapped, _descriptor, identity in self._held
            ),
            "directories": sorted(label for label, _close in self._directories),
            "resolutions": sorted(
                [key, value] for key, value in self._resolutions.items()
            ),
        }
        return canonical_identity(document).uri

    def close(self) -> None:
        self._closed = True
        while self._held:
            _label, _mapped, descriptor, _identity = self._held.pop()
            os.close(descriptor)
        self._directories.clear()


def bind_runtime_inputs(
    runtime: SupportedRuntime,
    *,
    path_root: Path | None = None,
    deadline: float | None = None,
    clock: Callable[[], float] = time.monotonic,
) -> RuntimeInputBinding:
    """Bind every listed input of ``runtime``; raises ``RuntimeInputsUnknown``.

    ``path_root`` places every contract path below another root, for controls
    that must never touch the host's real ``/etc`` or runtime. The caller owns
    the returned binding and must ``close`` it. ``deadline`` is a value of
    ``clock`` (monotonic); it is checked before each input, after all of them,
    at this return boundary and after every ``require_unchanged`` recheck.
    """

    binding = RuntimeInputBinding(
        runtime, path_root=path_root, deadline=deadline, clock=clock
    )
    try:
        binding.bind()
        binding._require_live()
    except BaseException:
        binding.close()
        raise
    return binding


def observe_runtime_inputs(
    toolchain,
    loaded_modules: Iterable[Sequence[object]],
    *,
    subject=None,
    runtimes: Sequence[SupportedRuntime] = SUPPORTED_RUNTIMES,
    path_root: Path | None = None,
    deadline: float | None = None,
    clock: Callable[[], float] = time.monotonic,
    system: str | None = None,
    machine: str | None = None,
) -> RuntimeInputsObservation:
    """Select, check and bind the unit's runtime inputs; always Unknown.

    ``loaded_modules`` is the unit observation's inventory. ``subject`` is an S1
    ``PythonExecutionSubject`` for the native-image shape and the residual gate;
    without one every subject residual stays open. The reason is the first
    failure, else ``subject_unavailable``, else ``residuals_open``. With no open
    residual the reason would be ``bound_not_in_scope``: Bound is not part of
    this slice.
    """

    residuals = (
        open_residuals(RUNTIME_SUBJECT_RESIDUALS)
        if subject is None
        else open_residuals(subject.residuals)
    )
    runtime = select_supported_runtime(
        toolchain, runtimes, system=system, machine=machine
    )
    if runtime is None:
        return RuntimeInputsObservation("runtime_unlisted", open_residuals=residuals)
    runtime_identity = supported_runtime_identity(runtime)

    def unknown(reason: str, **values: object) -> RuntimeInputsObservation:
        return RuntimeInputsObservation(
            reason,
            runtime_identity=runtime_identity,
            open_residuals=residuals,
            **values,
        )

    reason = loaded_modules_reason(runtime, loaded_modules)
    if reason is not None:
        return unknown(reason)
    fold = None
    if subject is not None:
        fold, reason = native_image_fold(
            runtime,
            ((image.path, image.file.digest) for image in subject.native_images),
        )
        reason = reason or subject_shape_reason(runtime, subject)
        if reason is not None:
            return unknown(reason)
    try:
        binding = bind_runtime_inputs(
            runtime, path_root=path_root, deadline=deadline, clock=clock
        )
    except RuntimeInputsUnknown as exc:
        return unknown(exc.reason, native_fold_identity=fold)
    try:
        binding.require_unchanged()
        identity = binding.identity
    except RuntimeInputsUnknown as exc:
        return unknown(exc.reason, native_fold_identity=fold)
    finally:
        binding.close()
    if subject is None:
        reason = "subject_unavailable"
    elif residuals:
        reason = "residuals_open"
    else:
        reason = "bound_not_in_scope"
    return unknown(reason, binding_identity=identity, native_fold_identity=fold)


# --- Mediated namespace of the bound unit (TEST-CACHE-001 S4d-2b) -------------


def runtime_namespace_specs(runtime: SupportedRuntime):
    """The reviewed mediation namespace specs of ``runtime``'s bound child.

    Every S4b loader input keeps its binding (``pin`` -> sealed file,
    ``pin_absent`` and shadows -> bound absence, ``held`` -> the reviewed kind),
    ``unbound_reads`` become the policy's reviewed synthetic absences, and the
    reviewed mediated additions are appended. A runtime without a reviewed
    mediated shape, a held input without a reviewed kind, an unreviewed
    synthetic answer or a duplicate key raises ``RuntimeInputsUnknown``.
    """

    from literate_ai.adapters.native_mediation import NamespaceSpec
    from literate_ai.contracts import native_mediation as mediation_policy
    from literate_ai.contracts.roadmap_unit import mediated_runtime_namespace

    shape = mediated_runtime_namespace(runtime)
    if shape is None:
        raise RuntimeInputsUnknown("mediated_namespace_unlisted")
    held = dict(shape.held_kinds)
    if len(held) != len(shape.held_kinds):
        raise RuntimeInputsUnknown("mediated_namespace_duplicate")
    specs: dict[str, NamespaceSpec] = {}

    def add(path: str, kind: str) -> None:
        if path in specs:
            raise RuntimeInputsUnknown(f"mediated_namespace_duplicate:{path}")
        specs[path] = NamespaceSpec(path, kind)

    for item in runtime_loader_inputs(runtime):
        if item.binding == LOADER_INPUT_PIN:
            add(item.path, "file")
        elif item.binding == LOADER_INPUT_PIN_ABSENT:
            add(item.path, "absent")
        elif item.path in held:
            kind = held.pop(item.path)
            if (kind == "directory") != item.directory:
                raise RuntimeInputsUnknown(f"mediated_held_kind:{item.path}")
            add(item.path, kind)
        else:
            raise RuntimeInputsUnknown(f"mediated_held_kind:{item.path}")
    if held:
        raise RuntimeInputsUnknown(f"mediated_held_kind:{sorted(held)[0]}")
    synthetic = {path for path, kind, _target in mediation_policy.SYNTHETIC_ANSWERS}
    for path in runtime.unbound_reads:
        if path not in synthetic:
            raise RuntimeInputsUnknown(f"mediated_unbound_read:{path}")
        add(path, "synthetic-absent")
    for path, kind in shape.additions:
        add(path, kind)
    return tuple(specs[path] for path in sorted(specs))


def mediated_namespace_identity(runtime: SupportedRuntime) -> str:
    """The reviewed mediated shape of ``runtime`` (S4b entry plus additions)."""

    from literate_ai.contracts.roadmap_unit import (
        mediated_runtime_namespace,
        mediated_runtime_namespace_document,
    )

    shape = mediated_runtime_namespace(runtime)
    if shape is None:
        raise RuntimeInputsUnknown("mediated_namespace_unlisted")
    return canonical_identity(mediated_runtime_namespace_document(runtime, shape)).uri


def require_runtime_namespace(runtime: SupportedRuntime, namespace) -> None:
    """Post-bind: every approved digest holds for the bound sealed copies.

    The runtime executable, each shared runtime library and every ``pin`` input
    must be bound as a sealed copy whose digest is the approved one, and every
    reviewed link must resolve within the namespace to a bound image or file.
    """

    approved = {runtime.runtime_executable: ("image", runtime.runtime_digest)}
    for path, digest in runtime.shared_runtime_libraries:
        approved[path] = ("image", digest)
    for item in runtime_loader_inputs(runtime):
        if item.binding == LOADER_INPUT_PIN:
            approved[item.path] = ("file", item.digest)
    for path, (kind, digest) in sorted(approved.items()):
        entry = namespace.entries.get(path)
        if entry is None or entry.kind != kind or entry.digest != digest:
            raise RuntimeInputsUnknown(f"mediated_input_unapproved:{path}")
    for key, entry in sorted(namespace.entries.items()):
        if not entry.is_link:
            continue
        current = entry
        for _depth in range(8):
            target = current.target or ""
            if not target.startswith("/"):
                target = current.path.rsplit("/", 1)[0] + "/" + target
            current = namespace.entries.get(os.path.normpath(target))
            if current is None or not current.is_link:
                break
        if current is None or current.kind not in {"image", "file"}:
            raise RuntimeInputsUnknown(f"mediated_link_unbound:{key}")

"""Fresh-only standalone execution of the roadmap semantic unit (ADR 0077).

The parent serves the approved unit module bytes through ``PinnedInputClosure``
custody and runs them in a child process of the toolchain's runtime executable,
with a constructed environment and an empty owned working directory. The child
registers each module under its canonical dotted name, creates no parent package
object, runs no package ``__init__`` and refuses every extension module.

Roadmap data reaches the unit only through its read port. Each child run answers
from the coordinates the parent has already served; an unanswered request ends
that run, the parent serves the coordinate, and a new fresh child runs with the
larger answer set. Only the final, complete run is observed.

The result is an OBSERVATION. It is never coverage, a marker, a record, trust or
a reason to skip or reuse anything, and no gate decision consumes it. Anything
the contract cannot establish is Unknown; the canonical in-package gate stays
authoritative.
"""

from __future__ import annotations

import errno
import hashlib
import json
import os
import shutil
import sys
import tempfile
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from pathlib import Path

from literate_ai.contracts.roadmap_unit import (
    APPROVED_BOOTSTRAP_DIGEST,
    APPROVED_UNIT_MODULES,
    CONSTRUCTED_ENVIRONMENT,
    EXPECTED_RUNTIME_FLAGS,
    FORBIDDEN_PARENT_PACKAGES,
    INTERPRETER_FLAGS,
    MAXIMUM_CHILD_RUNS,
    SUPPORTED_PLATFORM,
    roadmap_unit_contract_identity,
)

_RESULT_PREFIX = "literate-ai-roadmap-unit-v1:"
_MAXIMUM_INPUT_BYTES = 64 * 1024 * 1024
_STDOUT_LIMIT_BYTES = 4 * 1024 * 1024
# Roadmap queues are larger than the generation-authority default per-file limit;
# the total stays within one child's bounded input.
_MAXIMUM_DATA_FILE_BYTES = 16 * 1024 * 1024
_MAXIMUM_DATA_TOTAL_BYTES = 48 * 1024 * 1024
_STDERR_LIMIT_BYTES = 64 * 1024
# ONE monotonic deadline bounds a whole ``run_roadmap_unit`` call: runtime
# discovery and every fresh child run share it, and each child is granted only
# the budget that remains. Restarts never reset it.
DEFAULT_UNIT_TIMEOUT_SECONDS = 120.0

# The child bootstrap. Its exact UTF-8 bytes are approved by digest in the unit
# contract; any edit is Unknown until the contract is re-reviewed.
ROADMAP_UNIT_BOOTSTRAP = r"""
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
        from literate_ai.application.roadmap_dependencies import (
            RoadmapDependencyError,
        )
        from literate_ai.application.roadmap_unit import (
            RoadmapUnitUnsupported,
            validate_posix_project_roadmap,
        )
    except BaseException as exc:
        result = {"status": "unit_import_failed", "type": type(exc).__name__}
    requested = []

    class NeedRead(BaseException):
        pass

    def read(coordinate):
        requested.append(coordinate)
        if coordinate not in answers:
            raise NeedRead(coordinate)
        return answers[coordinate]

    if not result:
        try:
            validate_posix_project_roadmap(
                read,
                framework_directory=header["framework_directory"],
                additional_queue=header["additional_queue"],
            )
            result = {"status": "pass"}
        except NeedRead as need:
            result = {"status": "need", "path": need.args[0]}
        except RoadmapDependencyError as exc:
            result = {"status": "fail", "code": exc.code, "message": exc.message}
        except RoadmapUnitUnsupported as exc:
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
    result["requested"] = requested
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
        "literate-ai-roadmap-unit-v1:"
        + json.dumps(result, sort_keys=True, ensure_ascii=True)
        + "\n"
    )


_main()
"""


def roadmap_unit_bootstrap_digest() -> str:
    encoded = ROADMAP_UNIT_BOOTSTRAP.encode("utf-8")
    return f"sha256:{hashlib.sha256(encoded).hexdigest()}"


class RoadmapUnitReadRefused(Exception):
    """A read port cannot answer a coordinate with provable bytes or absence."""

    def __init__(self, reason: str) -> None:
        self.reason = reason
        super().__init__(reason)


@dataclass(frozen=True, slots=True)
class RoadmapOutcome:
    """A PASS, or a RoadmapDependencyError code and message."""

    status: str
    code: str | None = None
    message: str | None = None

    def to_dict(self) -> dict[str, object]:
        return {"status": self.status, "code": self.code, "message": self.message}


@dataclass(frozen=True, slots=True)
class RoadmapUnitObservation:
    """One fresh unit execution; ``outcome`` is None exactly when Unknown."""

    outcome: RoadmapOutcome | None
    reason: str | None
    contract_identity: str
    module_closure_identity: str | None = None
    reads: tuple[tuple[str, bool], ...] = ()
    runtime: Mapping[str, object] = field(default_factory=dict)
    loaded_modules: tuple[tuple[str, str, str | None], ...] = ()
    child_runs: int = 0

    @property
    def unknown(self) -> bool:
        return self.outcome is None

    def to_dict(self) -> dict[str, object]:
        return {
            "schema": "literate-ai/roadmap-unit-observation@1",
            "state": "unknown" if self.unknown else "observed",
            "outcome": None if self.outcome is None else self.outcome.to_dict(),
            "reason": self.reason,
            "contract_identity": self.contract_identity,
            "module_closure_identity": self.module_closure_identity,
            "reads": [[path, present] for path, present in self.reads],
            "runtime": dict(self.runtime),
            "loaded_modules": [list(item) for item in self.loaded_modules],
            "child_runs": self.child_runs,
        }


def canonical_roadmap_outcome(run: Callable[[], None]) -> RoadmapOutcome:
    """Run the canonical in-package gate; other exceptions propagate unchanged."""

    from literate_ai.application.roadmap_dependencies import RoadmapDependencyError

    try:
        run()
    except RoadmapDependencyError as exc:
        return RoadmapOutcome("fail", exc.code, exc.message)
    return RoadmapOutcome("pass")


def _package_root() -> Path:
    import literate_ai

    return Path(literate_ai.__file__).resolve().parent


def _unknown(reason: str, **values: object) -> RoadmapUnitObservation:
    return RoadmapUnitObservation(
        outcome=None,
        reason=reason,
        contract_identity=roadmap_unit_contract_identity(),
        **values,
    )


def _served_modules(package_root: Path):
    """Pin the approved unit modules; None and a reason when not provable."""

    from literate_ai.projects import PinnedInputClosure, PinnedInputClosureError

    closure = PinnedInputClosure()
    modules = []
    for approved in APPROVED_UNIT_MODULES:
        try:
            content = closure.pin(
                package_root / approved.relative_path,
                boundary=package_root,
                label=f"unit-module:{approved.name}",
            )
        except PinnedInputClosureError as exc:
            return None, None, f"unit_module_unavailable:{exc.code}"
        if f"sha256:{hashlib.sha256(content).hexdigest()}" != approved.digest:
            return None, None, f"unit_module_unapproved:{approved.name}"
        modules.append(
            (approved.name, approved.name.replace(".", "/") + ".py", content)
        )
    return closure, tuple(modules), None


def _default_toolchain(timeout_seconds: float):
    from literate_ai.adapters.builders.python import (
        DEFAULT_PYTHON_VERSION_TIMEOUT_SECONDS,
        discover_python_toolchain,
    )

    return discover_python_toolchain(
        {},
        pinned_command=(sys.executable,),
        timeout_seconds=min(DEFAULT_PYTHON_VERSION_TIMEOUT_SECONDS, timeout_seconds),
    )


def _child_input(
    modules,
    answers: Mapping[str, bytes | None],
    framework_directory: str | None,
    additional_queue: str | None,
) -> bytes:
    header = {
        "modules": [
            [name, filename, len(source)] for name, filename, source in modules
        ],
        "answers": [
            [coordinate, -1 if content is None else len(content)]
            for coordinate, content in answers.items()
        ],
        "framework_directory": framework_directory,
        "additional_queue": additional_queue,
    }
    payload = [json.dumps(header, ensure_ascii=True).encode("ascii"), b"\n"]
    payload.extend(source for _, _, source in modules)
    payload.extend(content for content in answers.values() if content is not None)
    return b"".join(payload)


def _parse_child(completed) -> tuple[dict | None, str | None]:
    if completed.stderr:
        return None, "child_stderr"
    if completed.returncode != 0:
        return None, f"child_exit:{completed.returncode}"
    try:
        lines = completed.stdout.decode("ascii").splitlines()
    except UnicodeError:
        return None, "child_protocol"
    if len(lines) != 1 or not lines[0].startswith(_RESULT_PREFIX):
        return None, "child_protocol"
    try:
        result = json.loads(lines[0].removeprefix(_RESULT_PREFIX))
    except ValueError:
        return None, "child_protocol"
    if not isinstance(result, dict) or not isinstance(result.get("status"), str):
        return None, "child_protocol"
    return result, None


def _runtime_reason(result: dict, toolchain) -> str | None:
    runtime = result.get("runtime")
    if not isinstance(runtime, dict) or runtime.get("version") != toolchain.version:
        return "runtime_mismatch"
    if runtime.get("cache_tag") != toolchain.cache_tag:
        return "runtime_mismatch"
    if runtime.get("flags") != dict(EXPECTED_RUNTIME_FLAGS):
        return "runtime_flags_mismatch"
    expected = sorted([key, value] for key, value in CONSTRUCTED_ENVIRONMENT)
    if result.get("environment") != expected:
        return "environment_mismatch"
    return None


def _inventory_reason(result: dict) -> tuple[tuple, str | None]:
    raw = result.get("modules")
    if not isinstance(raw, list) or any(
        not isinstance(item, list) or len(item) != 3 for item in raw
    ):
        return (), "child_protocol"
    inventory = tuple((name, kind, origin) for name, kind, origin in raw)
    names = {name for name, _, _ in inventory}
    if names & set(FORBIDDEN_PARENT_PACKAGES):
        return inventory, "parent_package_present"
    served = {name for name, kind, _ in inventory if kind == "served"}
    if served != {approved.name for approved in APPROVED_UNIT_MODULES}:
        return inventory, "served_modules_mismatch"
    if any(kind == "extension" for _, kind, _ in inventory):
        return inventory, "extension_module_loaded"
    return inventory, None


def run_roadmap_unit(
    read: Callable[[str], bytes | None],
    *,
    framework_directory: str | None,
    additional_queue: str | None = None,
    toolchain=None,
    prefetch: Mapping[str, bytes | None] | None = None,
    package_root: Path | None = None,
    timeout_seconds: float = DEFAULT_UNIT_TIMEOUT_SECONDS,
    clock: Callable[[], float] = time.monotonic,
) -> RoadmapUnitObservation:
    """Execute the unit fresh in a child and observe its outcome, or Unknown.

    ``read`` is the parent-side port; it returns bytes, None for absence, or
    raises ``RoadmapUnitReadRefused``. ``prefetch`` supplies answers before the
    first child run. Every child run is a new process; none is reused.

    ``timeout_seconds`` is the TOTAL budget of this call, measured from entry on
    ``clock`` (monotonic). Each child receives only the remaining budget and the
    same absolute deadline, so restarts cannot extend the call; an exhausted
    budget is Unknown (``deadline_expired``). Time spent inside ``read`` counts.
    """

    from literate_ai.adapters.builders._process import run_bounded_process
    from literate_ai.adapters.builders.python import BuildError
    from literate_ai.projects import PinnedInputClosureError

    if not timeout_seconds > 0:
        raise ValueError("roadmap unit timeout must be positive")
    deadline = clock() + timeout_seconds
    if sys.platform != SUPPORTED_PLATFORM:
        return _unknown("unsupported_platform")
    if roadmap_unit_bootstrap_digest() != APPROVED_BOOTSTRAP_DIGEST:
        return _unknown("bootstrap_unapproved")
    if (framework_directory is not None and type(framework_directory) is not str) or (
        additional_queue is not None and type(additional_queue) is not str
    ):
        return _unknown("unsupported_argument")
    closure, modules, reason = _served_modules(package_root or _package_root())
    if reason is not None:
        return _unknown(reason)
    # No discovery and no child may start once the call budget is spent.
    remaining = deadline - clock()
    if remaining <= 0:
        return _unknown("deadline_expired")
    try:
        toolchain = toolchain or _default_toolchain(remaining)
    except BuildError as exc:
        return _unknown(f"runtime_unavailable:{exc.code}")
    answers: dict[str, bytes | None] = {}
    for coordinate, content in (prefetch or {}).items():
        if type(coordinate) is not str or (
            content is not None and type(content) is not bytes
        ):
            return _unknown("unsupported_argument")
        answers[coordinate] = content
    command = [toolchain.runtime_executable, *INTERPRETER_FLAGS, "-c"]
    command.append(ROADMAP_UNIT_BOOTSTRAP)
    environment = dict(CONSTRUCTED_ENVIRONMENT)
    owned = Path(tempfile.mkdtemp(prefix="litai-unit-"))
    runs = 0
    try:
        while True:
            if runs >= MAXIMUM_CHILD_RUNS:
                return _unknown("child_run_limit", child_runs=runs)
            payload = _child_input(
                modules, answers, framework_directory, additional_queue
            )
            if len(payload) > _MAXIMUM_INPUT_BYTES:
                return _unknown("input_limit", child_runs=runs)
            remaining = deadline - clock()
            if remaining <= 0:
                return _unknown("deadline_expired", child_runs=runs)
            runs += 1
            try:
                completed = run_bounded_process(
                    command,
                    cwd=owned,
                    environment=environment,
                    timeout_seconds=remaining,
                    deadline_monotonic=deadline,
                    clock=clock,
                    stdout_limit_bytes=_STDOUT_LIMIT_BYTES,
                    stderr_limit_bytes=_STDERR_LIMIT_BYTES,
                    error_prefix="roadmap_unit.child",
                    input_bytes=payload,
                    input_limit_bytes=_MAXIMUM_INPUT_BYTES,
                    trace=False,
                )
            except BuildError as exc:
                return _unknown(f"child_process:{exc.code}", child_runs=runs)
            if os.listdir(owned):
                return _unknown("working_directory_written", child_runs=runs)
            result, reason = _parse_child(completed)
            if reason is not None:
                return _unknown(reason, child_runs=runs)
            reason = _runtime_reason(result, toolchain)
            if reason is not None:
                return _unknown(reason, child_runs=runs)
            inventory, reason = _inventory_reason(result)
            if reason is not None:
                return _unknown(reason, child_runs=runs, loaded_modules=inventory)
            status = result["status"]
            if status == "need":
                coordinate = result.get("path")
                if type(coordinate) is not str or coordinate in answers:
                    return _unknown("child_protocol", child_runs=runs)
                try:
                    content = read(coordinate)
                except RoadmapUnitReadRefused as exc:
                    return _unknown(f"read_refused:{exc.reason}", child_runs=runs)
                except Exception as exc:  # noqa: BLE001 - any port failure is Unknown
                    return _unknown(
                        f"read_failed:{type(exc).__name__}", child_runs=runs
                    )
                if content is not None and type(content) is not bytes:
                    return _unknown("read_failed:not_bytes", child_runs=runs)
                answers[coordinate] = content
                continue
            requested = result.get("requested")
            if (
                not isinstance(requested, list)
                or any(type(item) is not str for item in requested)
                or any(item not in answers for item in requested)
            ):
                return _unknown("child_protocol", child_runs=runs)
            if status == "pass":
                outcome = RoadmapOutcome("pass")
            elif status == "fail" and all(
                type(result.get(key)) is str for key in ("code", "message")
            ):
                outcome = RoadmapOutcome("fail", result["code"], result["message"])
            elif status in {"unsupported", "unit_import_failed", "error"}:
                detail = result.get("reason") or result.get("type")
                return _unknown(
                    f"unit_{status}:{detail}",
                    child_runs=runs,
                    loaded_modules=inventory,
                )
            else:
                return _unknown("child_protocol", child_runs=runs)
            try:
                closure.require_unchanged()
            except PinnedInputClosureError as exc:
                return _unknown(f"unit_module_changed:{exc.code}", child_runs=runs)
            return RoadmapUnitObservation(
                outcome=outcome,
                reason=None,
                contract_identity=roadmap_unit_contract_identity(),
                module_closure_identity=closure.identity,
                reads=tuple((item, answers[item] is not None) for item in requested),
                runtime=dict(result["runtime"]),
                loaded_modules=inventory,
                child_runs=runs,
            )
    finally:
        shutil.rmtree(owned, ignore_errors=True)


def _framework_directory(root: Path) -> str | None:
    from literate_ai.projects import ProjectConfigurationStore

    context = ProjectConfigurationStore.context(root)
    relative = context.framework_root.relative_to(context.root).as_posix()
    return None if relative == "." else relative


def observe_project_roadmap_unit(
    root: Path,
    *,
    additional_queue: str | None = None,
    toolchain=None,
    timeout_seconds: float = DEFAULT_UNIT_TIMEOUT_SECONDS,
) -> tuple[RoadmapUnitObservation, str | None]:
    """Run the unit fresh over a project's files under ``PinnedInputClosure``.

    Present coordinates are pinned regular files; absent ones are pinned ENOENT
    absences. A symlink, permission error, non-directory ancestor, non-regular
    file or change before the observation closes is Unknown. Returns the
    observation and, when observed, the data closure identity.

    Residual until S4: the framework directory comes from one unheld
    ``ProjectConfigurationStore.context`` call. The project context, the manifest
    bytes and the layout shape are NOT pinned, snapshotted or rechecked; only the
    roadmap coordinates the unit read are held. Project authority as a whole is
    not held by this observation.
    """

    from literate_ai.projects import PinnedInputClosure, PinnedInputClosureError

    root = Path(os.path.abspath(root))
    try:
        framework_directory = _framework_directory(root)
    except Exception as exc:  # noqa: BLE001 - observation only
        return _unknown(f"context_unavailable:{type(exc).__name__}"), None
    closure = PinnedInputClosure(
        maximum_file_bytes=_MAXIMUM_DATA_FILE_BYTES,
        maximum_total_bytes=_MAXIMUM_DATA_TOTAL_BYTES,
    )

    def read(coordinate: str) -> bytes | None:
        target = root / coordinate
        label = f"roadmap:{coordinate}"
        try:
            try:
                os.lstat(target)
            except FileNotFoundError:
                closure.pin_absent(target, boundary=root, label=label)
                return None
            except OSError as exc:
                raise RoadmapUnitReadRefused(
                    f"lstat:{errno.errorcode.get(exc.errno, exc.errno)}"
                ) from exc
            return closure.pin(target, boundary=root, label=label)
        except PinnedInputClosureError as exc:
            raise RoadmapUnitReadRefused(exc.code) from exc

    observation = run_roadmap_unit(
        read,
        framework_directory=framework_directory,
        additional_queue=additional_queue,
        toolchain=toolchain,
        timeout_seconds=timeout_seconds,
    )
    if observation.unknown:
        return observation, None
    try:
        closure.require_unchanged()
    except PinnedInputClosureError as exc:
        return _unknown(f"data_changed:{exc.code}"), None
    return observation, closure.identity


def project_roadmap_unit_parity(
    root: Path, *, additional_queue: str | None = None, toolchain=None
) -> dict[str, object]:
    """Diagnostic: canonical in-package gate beside one fresh unit observation.

    ``parity`` is None when the unit is Unknown. Nothing here feeds a gate.
    """

    from literate_ai.adapters.roadmap_dependencies import (
        require_project_roadmap_acyclic,
    )

    canonical = canonical_roadmap_outcome(
        lambda: require_project_roadmap_acyclic(root, additional_queue=additional_queue)
    )
    observation, data_identity = observe_project_roadmap_unit(
        root, additional_queue=additional_queue, toolchain=toolchain
    )
    return {
        "schema": "literate-ai/roadmap-unit-parity@1",
        "canonical": canonical.to_dict(),
        "unit": observation.to_dict(),
        "data_closure_identity": data_identity,
        # Residual until S4: context and manifest are read once and not held.
        "project_context_held": False,
        "parity": None if observation.unknown else observation.outcome == canonical,
    }

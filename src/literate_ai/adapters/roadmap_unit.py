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
import itertools
import json
import os
import shutil
import sys
import tempfile
import time
import weakref
from collections.abc import Callable, Iterator, Mapping
from contextlib import contextmanager
from contextvars import ContextVar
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


def _served_modules(package_root: Path, approved_modules=APPROVED_UNIT_MODULES):
    """Pin the approved unit modules; None and a reason when not provable."""

    from literate_ai.projects import PinnedInputClosure, PinnedInputClosureError

    closure = PinnedInputClosure()
    modules = []
    for approved in approved_modules:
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
    framework_directory: str | None = None,
    additional_queue: str | None = None,
    *,
    extras: Mapping[str, object] | None = None,
) -> bytes:
    header = {
        "modules": [
            [name, filename, len(source)] for name, filename, source in modules
        ],
        "answers": [
            [coordinate, -1 if content is None else len(content)]
            for coordinate, content in answers.items()
        ],
    }
    if extras is None:
        header["framework_directory"] = framework_directory
        header["additional_queue"] = additional_queue
    else:
        header.update(extras)
    payload = [json.dumps(header, ensure_ascii=True).encode("ascii"), b"\n"]
    payload.extend(source for _, _, source in modules)
    payload.extend(content for content in answers.values() if content is not None)
    return b"".join(payload)


def _parse_child(
    completed, prefix: str = _RESULT_PREFIX
) -> tuple[dict | None, str | None]:
    if completed.stderr:
        return None, "child_stderr"
    if completed.returncode != 0:
        return None, f"child_exit:{completed.returncode}"
    try:
        lines = completed.stdout.decode("ascii").splitlines()
    except UnicodeError:
        return None, "child_protocol"
    if len(lines) != 1 or not lines[0].startswith(prefix):
        return None, "child_protocol"
    try:
        result = json.loads(lines[0].removeprefix(prefix))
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


def _inventory_reason(
    result: dict, approved_modules=APPROVED_UNIT_MODULES
) -> tuple[tuple, str | None]:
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
    if served != {approved.name for approved in approved_modules}:
        return inventory, "served_modules_mismatch"
    if any(kind == "extension" for _, kind, _ in inventory):
        return inventory, "extension_module_loaded"
    return inventory, None


@dataclass(frozen=True, slots=True)
class FreshUnitSpec:
    """One reviewed fresh-only unit: its bootstrap, modules and child shape.

    Each unit's own contract supplies these values; the runner below is the one
    owner of the fresh child loop for every unit (ADR 0077, ADR 0081).
    """

    bootstrap: str
    approved_bootstrap_digest: str
    modules: tuple
    result_prefix: str
    maximum_child_runs: int


@dataclass(frozen=True, slots=True)
class FreshUnitRun:
    """The terminal child result of a fresh unit call, or why it is Unknown."""

    result: dict | None
    reason: str | None
    child_runs: int = 0
    loaded_modules: tuple = ()
    closure: object = None
    answers: Mapping[str, bytes | None] = field(default_factory=dict)


def run_fresh_unit(
    spec: FreshUnitSpec,
    *,
    extras: dict[str, object],
    on_need: Callable[[dict, dict, dict], str | None],
    precheck: Callable[[], str | None] | None = None,
    answers: dict[str, bytes | None] | None = None,
    toolchain=None,
    package_root: Path | None = None,
    timeout_seconds: float = DEFAULT_UNIT_TIMEOUT_SECONDS,
    clock: Callable[[], float] = time.monotonic,
    deadline_monotonic: float | None = None,
) -> FreshUnitRun:
    """Run a unit fresh in new children until it reports a terminal result.

    ``timeout_seconds`` is the TOTAL budget of the call on monotonic ``clock``;
    ``deadline_monotonic`` is an enclosing absolute expiry that is never
    extended. Each child gets only the remaining budget. A ``need`` result calls
    ``on_need(result, answers, extras)``, which serves more answers or returns
    an Unknown reason; the next child is a new process.
    """

    from literate_ai.adapters.builders._process import run_bounded_process
    from literate_ai.adapters.builders.python import BuildError

    if not timeout_seconds > 0:
        raise ValueError("roadmap unit timeout must be positive")
    deadline = clock() + timeout_seconds
    if deadline_monotonic is not None:
        if type(deadline_monotonic) not in (int, float):
            raise ValueError("roadmap unit deadline must be a number")
        deadline = min(deadline, deadline_monotonic)
        if deadline - clock() <= 0:
            return FreshUnitRun(None, "deadline_expired")
    if sys.platform != SUPPORTED_PLATFORM:
        return FreshUnitRun(None, "unsupported_platform")
    encoded = spec.bootstrap.encode("utf-8")
    if (
        f"sha256:{hashlib.sha256(encoded).hexdigest()}"
        != spec.approved_bootstrap_digest
    ):
        return FreshUnitRun(None, "bootstrap_unapproved")
    reason = None if precheck is None else precheck()
    if reason is not None:
        return FreshUnitRun(None, reason)
    closure, modules, reason = _served_modules(
        package_root or _package_root(), spec.modules
    )
    if reason is not None:
        return FreshUnitRun(None, reason)
    # No discovery and no child may start once the call budget is spent.
    remaining = deadline - clock()
    if remaining <= 0:
        return FreshUnitRun(None, "deadline_expired")
    try:
        toolchain = toolchain or _default_toolchain(remaining)
    except BuildError as exc:
        return FreshUnitRun(None, f"runtime_unavailable:{exc.code}")
    answers = {} if answers is None else answers
    command = [toolchain.runtime_executable, *INTERPRETER_FLAGS, "-c"]
    command.append(spec.bootstrap)
    environment = dict(CONSTRUCTED_ENVIRONMENT)
    owned = Path(tempfile.mkdtemp(prefix="litai-unit-"))
    runs = 0
    try:
        while True:
            if runs >= spec.maximum_child_runs:
                return FreshUnitRun(None, "child_run_limit", runs)
            payload = _child_input(modules, answers, extras=extras)
            if len(payload) > _MAXIMUM_INPUT_BYTES:
                return FreshUnitRun(None, "input_limit", runs)
            remaining = deadline - clock()
            if remaining <= 0:
                return FreshUnitRun(None, "deadline_expired", runs)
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
                return FreshUnitRun(None, f"child_process:{exc.code}", runs)
            if os.listdir(owned):
                return FreshUnitRun(None, "working_directory_written", runs)
            result, reason = _parse_child(completed, spec.result_prefix)
            if reason is not None:
                return FreshUnitRun(None, reason, runs)
            reason = _runtime_reason(result, toolchain)
            if reason is not None:
                return FreshUnitRun(None, reason, runs)
            inventory, reason = _inventory_reason(result, spec.modules)
            if reason is not None:
                return FreshUnitRun(None, reason, runs, inventory)
            if result["status"] == "need":
                reason = on_need(result, answers, extras)
                if reason is not None:
                    return FreshUnitRun(None, reason, runs)
                continue
            # The terminal result counts only inside the original deadline.
            if deadline - clock() <= 0:
                return FreshUnitRun(None, "deadline_expired", runs, inventory)
            return FreshUnitRun(result, None, runs, inventory, closure, answers)
    finally:
        shutil.rmtree(owned, ignore_errors=True)


def _roadmap_fresh_unit() -> FreshUnitSpec:
    # Read at call time so the served bootstrap is the module's current value.
    return FreshUnitSpec(
        ROADMAP_UNIT_BOOTSTRAP,
        APPROVED_BOOTSTRAP_DIGEST,
        APPROVED_UNIT_MODULES,
        _RESULT_PREFIX,
        MAXIMUM_CHILD_RUNS,
    )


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
    deadline_monotonic: float | None = None,
) -> RoadmapUnitObservation:
    """Execute the unit fresh in a child and observe its outcome, or Unknown.

    ``read`` is the parent-side port; it returns bytes, None for absence, or
    raises ``RoadmapUnitReadRefused``. ``prefetch`` supplies answers before the
    first child run. Every child run is a new process; none is reused.

    ``timeout_seconds`` is the TOTAL budget of this call, measured from entry on
    ``clock`` (monotonic). Each child receives only the remaining budget and the
    same absolute deadline, so restarts cannot extend the call; an exhausted
    budget is Unknown (``deadline_expired``). Time spent inside ``read`` counts.

    ``deadline_monotonic`` is an enclosing operation's absolute expiry on
    ``clock``; the call never runs past it, so a fallback cannot restart the
    enclosing budget.
    """

    from literate_ai.projects import PinnedInputClosureError

    if not timeout_seconds > 0:
        raise ValueError("roadmap unit timeout must be positive")
    # ONE absolute expiry fixed at entry and propagated; never reset.
    deadline = clock() + timeout_seconds
    if deadline_monotonic is not None:
        if type(deadline_monotonic) not in (int, float):
            raise ValueError("roadmap unit deadline must be a number")
        deadline = min(deadline, deadline_monotonic)
    answers: dict[str, bytes | None] = {}
    for coordinate, content in (prefetch or {}).items():
        if type(coordinate) is not str or (
            content is not None and type(content) is not bytes
        ):
            return _unknown("unsupported_argument")
        answers[coordinate] = content

    def on_need(result: dict, served: dict, _extras: dict) -> str | None:
        coordinate = result.get("path")
        if type(coordinate) is not str or coordinate in served:
            return "child_protocol"
        try:
            content = read(coordinate)
        except RoadmapUnitReadRefused as exc:
            return f"read_refused:{exc.reason}"
        except Exception as exc:  # noqa: BLE001 - any port failure is Unknown
            return f"read_failed:{type(exc).__name__}"
        if content is not None and type(content) is not bytes:
            return "read_failed:not_bytes"
        served[coordinate] = content
        return None

    def precheck() -> str | None:
        if (
            framework_directory is not None and type(framework_directory) is not str
        ) or (additional_queue is not None and type(additional_queue) is not str):
            return "unsupported_argument"
        return None

    run = run_fresh_unit(
        _roadmap_fresh_unit(),
        precheck=precheck,
        extras={
            "framework_directory": framework_directory,
            "additional_queue": additional_queue,
        },
        on_need=on_need,
        answers=answers,
        toolchain=toolchain,
        package_root=package_root,
        timeout_seconds=max(deadline - clock(), 1e-9),
        clock=clock,
        deadline_monotonic=deadline,
    )
    runs = run.child_runs
    if run.result is None:
        values: dict[str, object] = {"child_runs": runs} if runs else {}
        if run.loaded_modules:
            values["loaded_modules"] = run.loaded_modules
        return _unknown(run.reason or "child_protocol", **values)
    result = run.result
    inventory = run.loaded_modules
    status = result["status"]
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
        run.closure.require_unchanged()
    except PinnedInputClosureError as exc:
        return _unknown(f"unit_module_changed:{exc.code}", child_runs=runs)
    observed = RoadmapUnitObservation(
        outcome=outcome,
        reason=None,
        contract_identity=roadmap_unit_contract_identity(),
        module_closure_identity=run.closure.identity,
        reads=tuple((item, answers[item] is not None) for item in requested),
        runtime=dict(result["runtime"]),
        loaded_modules=inventory,
        child_runs=runs,
    )
    # The complete result exists; the original expiry is checked LAST.
    if deadline - clock() <= 0:
        return _unknown("deadline_expired", child_runs=runs)
    return observed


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
    clock: Callable[[], float] = time.monotonic,
    deadline_monotonic: float | None = None,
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

    if not timeout_seconds > 0:
        raise ValueError("roadmap unit timeout must be positive")
    # ONE absolute expiry fixed at entry: context capture, the unit call,
    # the data recheck and the identity all live inside it.
    deadline = clock() + timeout_seconds
    if deadline_monotonic is not None:
        if type(deadline_monotonic) not in (int, float):
            raise ValueError("roadmap unit deadline must be a number")
        deadline = min(deadline, deadline_monotonic)
    root = Path(os.path.abspath(root))
    try:
        framework_directory = _framework_directory(root)
    except Exception as exc:  # noqa: BLE001 - observation only
        return _unknown(f"context_unavailable:{type(exc).__name__}"), None
    if deadline - clock() <= 0:
        return _unknown("deadline_expired"), None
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
        timeout_seconds=max(deadline - clock(), 1e-9),
        clock=clock,
        deadline_monotonic=deadline,
    )
    if observation.unknown:
        return observation, None
    try:
        closure.require_unchanged()
    except PinnedInputClosureError as exc:
        return _unknown(f"data_changed:{exc.code}"), None
    identity = closure.identity
    # Every projection is prepared; the original expiry is checked LAST.
    if deadline - clock() <= 0:
        return _unknown("deadline_expired", child_runs=observation.child_runs), None
    return observation, identity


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


# --- Bound observation (TEST-CACHE-001 S4a) ------------------------------------
#
# The same approved unit modules, executed in ONE observed child per run: the
# parent observes the child at ready (before any payload) and again at result,
# serves the standard library from pinned bytes, loads the startup sources from
# a sealed memfd archive and binds the project context through the existing
# project owners. It builds the deterministic R/B/M/S/J documents and the pin.
# The result is ALWAYS Unknown and nothing is published: there are no keys,
# signatures, trust, store or index writes, Bound coverage or SKIP. The fresh
# ``run_roadmap_unit`` above stays the parity oracle and the ordinary fallback.

_BOUND_RESULT_PREFIX = b"literate-ai-roadmap-bound-unit-v1:"
_BOUND_PAYLOAD_TAG = b"literate-ai-roadmap-bound-unit-v1"
_BOUND_RESULT_LIMIT_BYTES = 8 * 1024 * 1024
_BOUND_COORDINATE = "roadmap-dependencies"
_BOUND_SUITE = "roadmap-dependencies-unit"
_BOUND_CONSUMER_SCHEMA = "literate-ai/roadmap-bound-unit-consumer@1"
_BOUND_TARGET_SCHEMA = "literate-ai/roadmap-bound-unit-target@1"
_MODULE_NAME_PATTERN = r"[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*"

# The bound child bootstrap. It runs after the execution-subject report in the
# same child, so the parent has observed the child before it reads anything. It
# uses only builtin and frozen modules until the parent's payload arrives, then
# replaces the path-based import system with the parent's served modules.
ROADMAP_BOUND_UNIT_BOOTSTRAP = r"""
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

    def count():
        return int(take())

    if take() != b"literate-ai-roadmap-bound-unit-v1":
        raise SystemExit(3)
    framework_directory = optional()
    additional_queue = optional()
    units = []
    for _ in range(count()):
        name = text()
        filename = text()
        units.append((name, filename, take()))
    stdlib = {}
    for _ in range(count()):
        name = text()
        relative = text()
        package = take() == b"1"
        stdlib[name] = (relative, package, take())
    absent = set()
    for _ in range(count()):
        absent.add(text())
    answers = {}
    for _ in range(count()):
        coordinate = text()
        present = take() == b"1"
        content = take()
        answers[coordinate] = content if present else None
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
                framework_directory=framework_directory,
                additional_queue=additional_queue,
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
    result["requested"] = requested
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
    sys.stdout.write("literate-ai-roadmap-bound-unit-v1:" + ascii(result) + "\n")
    sys.stdout.flush()
    stdin.readline()


_bound_main()
"""

_BOUND_ACTIVE: ContextVar[bool] = ContextVar(
    "literate_ai_roadmap_bound_unit_active", default=False
)


def roadmap_bound_unit_bootstrap_digest() -> str:
    encoded = ROADMAP_BOUND_UNIT_BOOTSTRAP.encode("utf-8")
    return f"sha256:{hashlib.sha256(encoded).hexdigest()}"


def roadmap_subject_report_digest() -> str:
    from literate_ai.adapters.builders.python import _EXECUTION_SUBJECT_REPORT

    encoded = _EXECUTION_SUBJECT_REPORT.encode("utf-8")
    return f"sha256:{hashlib.sha256(encoded).hexdigest()}"


@dataclass(frozen=True, slots=True)
class BoundRoadmapUnitObservation:
    """One bound observation. It is ALWAYS Unknown and never published.

    ``reason`` says why: ``residuals_open`` when every check passed (the
    residual gate is open), otherwise the first failed check. ``observed`` is
    the bound child's outcome as a diagnostic for parity, never a result.
    ``documents`` holds the canonical R/B/M/S/J bytes for an observed PASS.
    """

    reason: str
    contract_identity: str
    observed: RoadmapOutcome | None = None
    child_runs: int = 0
    open_residuals: tuple[str, ...] = ()
    pin_identity: str | None = None
    project_observation_identity: str | None = None
    served_stdlib: tuple[str, ...] = ()
    documents: Mapping[str, bytes] = field(default_factory=dict)

    @property
    def unknown(self) -> bool:
        return True

    @property
    def publication(self) -> str:
        return "disabled"

    def to_dict(self) -> dict[str, object]:
        return {
            "schema": "literate-ai/roadmap-bound-unit-observation@1",
            "state": "unknown",
            "publication": self.publication,
            "reason": self.reason,
            "contract_identity": self.contract_identity,
            "observed": None if self.observed is None else self.observed.to_dict(),
            "child_runs": self.child_runs,
            "open_residuals": list(self.open_residuals),
            "pin": self.pin_identity,
            "project_observation": self.project_observation_identity,
            "served_stdlib": list(self.served_stdlib),
            "documents": {
                name: f"sha256:{hashlib.sha256(content).hexdigest()}"
                for name, content in sorted(self.documents.items())
            },
        }


class _BoundUnknown(Exception):
    """Internal: stop the bound observation with an Unknown reason."""

    def __init__(self, reason: str, **values: object) -> None:
        self.reason = reason
        self.values = values
        super().__init__(reason)


def _bound_unknown(reason: str, **values: object) -> BoundRoadmapUnitObservation:
    from literate_ai.contracts.roadmap_unit import (
        roadmap_bound_unit_contract_identity,
    )

    return BoundRoadmapUnitObservation(
        reason=reason,
        contract_identity=roadmap_bound_unit_contract_identity(),
        **values,
    )


def _observation_scope_reason(outer: object = None) -> str | None:
    """Name an enclosing observation or writer scope, or None when there is none.

    With ``outer`` (an ``OuterObservationPass``) the ONE project observation
    pass that may be active is exactly that token's open frame; any other pass,
    and every other scope, is still named. Without it any pass is named.
    """

    from literate_ai._atomic_publication import _scoped_atomic_writer
    from literate_ai.adapters.bounded_role_observation import (
        current_role_observation,
    )
    from literate_ai.projects import (
        _MANIFEST_DECLARATION_METADATA,
        _PROJECT_OBSERVATION_PASS,
    )

    if outer is not None:
        reason = _outer_pass_reason(outer)
        if reason is not None:
            return reason
    elif _PROJECT_OBSERVATION_PASS.get() is not None:
        return "scope_active:project_observation_pass"
    if _MANIFEST_DECLARATION_METADATA.get() is not None:
        return "scope_active:manifest_declaration_metadata"
    try:
        if _scoped_atomic_writer() is not None:
            return "scope_active:atomic_writer"
        if current_role_observation() is not None:
            return "scope_active:role_observation"
    except Exception as exc:  # noqa: BLE001 - any scope doubt is Unknown
        return f"scope_unverifiable:{type(exc).__name__}"
    return None


def _record(value: bytes) -> bytes:
    return b"%d\n" % len(value) + value


def _bound_payload(
    units,
    stdlib: Mapping[str, tuple[str, bool, bytes]],
    absent,
    answers: Mapping[str, bytes | None],
    framework_directory: str | None,
    additional_queue: str | None,
) -> bytes:
    def text(value: str) -> bytes:
        return _record(value.encode("utf-8"))

    def optional(value: str | None) -> bytes:
        return _record(b"" if value is None else b"=" + value.encode("utf-8"))

    def count(value) -> bytes:
        return _record(b"%d" % len(value))

    parts = [_record(_BOUND_PAYLOAD_TAG)]
    parts += [optional(framework_directory), optional(additional_queue)]
    parts.append(count(units))
    for name, filename, source in units:
        parts += [text(name), text(filename), _record(source)]
    parts.append(count(stdlib))
    for name, (relative, package, source) in sorted(stdlib.items()):
        parts += [text(name), text(relative), _record(b"1" if package else b"0")]
        parts.append(_record(source))
    parts.append(count(absent))
    parts += [text(name) for name in sorted(absent)]
    parts.append(count(answers))
    for coordinate, content in answers.items():
        parts += [text(coordinate), _record(b"0" if content is None else b"1")]
        parts.append(_record(b"" if content is None else content))
    parts.append(_record(b"end"))
    return b"".join(parts)


def _parse_bound_result(value: bytes) -> dict:
    import ast

    try:
        result = ast.literal_eval(value.decode("ascii"))
    except (ValueError, SyntaxError, UnicodeError, MemoryError, RecursionError):
        raise _BoundUnknown("child_protocol") from None
    if (
        not isinstance(result, dict)
        or not isinstance(result.get("status"), str)
        or not isinstance(result.get("missed"), list)
        or any(type(item) is not str for item in result["missed"])
    ):
        raise _BoundUnknown("child_protocol")
    return result


def _bound_inventory(
    result: dict,
    stdlib: Mapping[str, tuple[str, bool, bytes]],
    *,
    complete: bool,
) -> tuple[tuple[str, str, str | None], ...]:
    """Every loaded module must be bound; a complete run serves every unit."""

    from literate_ai.contracts.roadmap_unit import (
        BOUND_MODULE_KINDS,
        STARTUP_ARCHIVE_MODULES,
    )

    inventory, reason = _inventory_reason(result)
    if reason == "served_modules_mismatch" and not complete:
        # A run that missed a stdlib module stopped before registering every unit.
        reason = None
    if reason is not None:
        raise _BoundUnknown(reason)
    archived = []
    for name, kind, origin in inventory:
        if kind == "none" and name == "__main__":
            continue
        if kind not in BOUND_MODULE_KINDS:
            raise _BoundUnknown(f"module_unbound:{name}:{kind}")
        if kind == "served-stdlib" and (
            name not in stdlib or stdlib[name][0] != origin
        ):
            raise _BoundUnknown(f"module_unbound:{name}:{kind}")
        if kind == "startup-archive":
            archived.append((name, origin))
    if tuple(archived) != STARTUP_ARCHIVE_MODULES:
        raise _BoundUnknown("startup_archive_modules_mismatch")
    return inventory


def _bound_runtime_reason(result: dict, toolchain) -> str | None:
    from literate_ai.contracts.roadmap_unit import BOUND_ENVIRONMENT

    runtime = result.get("runtime")
    if not isinstance(runtime, dict) or runtime.get("version") != toolchain.version:
        return "runtime_mismatch"
    if runtime.get("cache_tag") != toolchain.cache_tag:
        return "runtime_mismatch"
    if runtime.get("flags") != dict(EXPECTED_RUNTIME_FLAGS):
        return "runtime_flags_mismatch"
    if result.get("environment") != [list(item) for item in BOUND_ENVIRONMENT]:
        return "environment_mismatch"
    return None


def _serve_stdlib_module(closure, stdlib_dir: Path, name: str):
    """Pin one missing stdlib module from ``stdlib_dir``, or its absence.

    A package directory wins over a module file, as for the path finder; every
    candidate ahead of the one served (or all, when none exists) is pinned as an
    absence. Returns ``(relative, package, bytes)`` or None.
    """

    import re

    if not re.fullmatch(_MODULE_NAME_PATTERN, name):
        raise _BoundUnknown("child_protocol")
    base = "/".join(name.split("."))
    candidates = ((f"{base}/__init__.py", True), (f"{base}.py", False))
    for relative, package in candidates:
        path = stdlib_dir / relative
        label = f"stdlib:{relative}"
        try:
            os.lstat(path)
        except (FileNotFoundError, NotADirectoryError):
            closure.pin_absent(path, boundary=stdlib_dir, label=label)
            continue
        return relative, package, closure.pin(path, boundary=stdlib_dir, label=label)
    return None


def _identity(document: object):
    from literate_ai.contracts import canonical_identity

    return canonical_identity(document)


def _role_identity(role: str, value: str):
    """A dependency identity that names its role, so two roles never collide."""

    return _identity({"role": role, "identity": value})


def run_bound_roadmap_unit(
    root: Path,
    *,
    additional_queue: str | None = None,
    toolchain=None,
    package_root: Path | None = None,
    timeout_seconds: float = DEFAULT_UNIT_TIMEOUT_SECONDS,
    clock: Callable[[], float] = time.monotonic,
    mediation: bool = False,
) -> BoundRoadmapUnitObservation:
    """Observe the unit bound to its exact inputs; the result is ALWAYS Unknown.

    One monotonic deadline (``timeout_seconds`` from entry on ``clock``) covers
    project observation, runtime discovery, the archive-free location probe,
    every observed child and the final checks; no process starts after it
    expires. Nested entry, or entry inside a project observation pass, a
    manifest declaration scope, an atomic writer or a role observation, is
    Unknown. Nothing is written outside an owned, emptied working directory.

    With ``mediation`` (S4d-2b, inactive) every child runs under native-input
    mediation: the supported runtime is selected from the S4b contract (no
    archive-free probe child), its reviewed mediated namespace, the owned
    working directory and the sealed archive are bound inside one
    ``MediationAuthority`` held by this call until its outermost ``finally``
    (``_BoundState.close`` retires it before anything it holds is released),
    and every child shares the call's one deadline and clock. Only the final
    child's live witness is checked. The mediated subject closes only the S1
    residuals of ``MEDIATED_SUBJECT_CLOSURES``; ``kernel-provided-inputs`` is
    added and removed only by ``KERNEL_INPUTS_CLOSURE`` through that witness.
    The result stays Unknown: publication is disabled.
    The unmediated runner stays the parity oracle.
    """

    if not timeout_seconds > 0:
        raise ValueError("roadmap unit timeout must be positive")
    if type(mediation) is not bool:
        raise ValueError("roadmap unit mediation must be a bool")
    deadline = clock() + timeout_seconds
    if _BOUND_ACTIVE.get():
        return _bound_unknown("reentrant")
    token = _BOUND_ACTIVE.set(True)
    try:
        return _run_bound(
            Path(os.path.abspath(root)),
            additional_queue=additional_queue,
            toolchain=toolchain,
            package_root=package_root or _package_root(),
            deadline=deadline,
            clock=clock,
            mediation=mediation,
        )
    finally:
        _BOUND_ACTIVE.reset(token)


_OUTER_PASS: ContextVar[OuterObservationPass | None] = ContextVar(
    "literate_ai_roadmap_bound_outer_pass", default=None
)
_OUTER_PASS_KEY = object()
# Original issuance: serial -> the one token issued under it. A copy, a
# deserialized or a forged holder is never the registered object.
_ISSUED_OUTER_PASSES: weakref.WeakValueDictionary[int, OuterObservationPass] = (
    weakref.WeakValueDictionary()
)
_ISSUE_SERIALS = itertools.count(1)


class OuterPassRefused(RuntimeError):
    """A token used outside the process or thread that was issued it."""


def _run_cleanups(cleanups: list[Callable[[], None]]) -> None:
    """Run every cleanup, newest first; re-raise the FIRST failure after all ran."""

    failure: BaseException | None = None
    while cleanups:
        cleanup = cleanups.pop()
        try:
            cleanup()
        except BaseException as exc:  # noqa: BLE001 - every cleanup still runs
            if failure is None:
                failure = exc
    if failure is not None:
        raise failure


class OuterObservationPass:
    """One project observation pass an outer owner opened and still owns.

    Created only by ``outer_observation_pass``. It names, by object identity,
    the exact ``project_observation_pass`` frame that context manager opened,
    and the PROCESS and thread that opened it; it is registered under its
    original issuance serial. States: ``open`` while the pass is open;
    ``closing`` once the body has left it (and forever, if the frame's close
    recheck or the body failed); ``closed`` only after that frame's own close
    recheck passed; ``retired`` after ``retire``. A copied, deserialized,
    forged, foreign-process (forked without exec) or foreign-thread holder is
    refused. A token grants nothing by itself: the bound entry still makes
    every one of its own checks.
    """

    __slots__ = (
        "__weakref__",
        "_cleanups",
        "_frame",
        "_pid",
        "_serial",
        "_state",
        "_thread",
    )

    def __init__(self, key: object) -> None:
        if key is not _OUTER_PASS_KEY:
            raise TypeError("an outer observation pass comes from its owner")
        self._frame: object = None
        self._pid = os.getpid()
        self._thread: int | None = None
        self._state = "new"
        self._cleanups: list[Callable[[], None]] = []
        self._serial = next(_ISSUE_SERIALS)
        _ISSUED_OUTER_PASSES[self._serial] = self

    def __repr__(self) -> str:
        return f"OuterObservationPass(state={self._state!r})"

    def __copy__(self):
        raise TypeError("an outer observation pass cannot be copied")

    def __deepcopy__(self, memo):
        raise TypeError("an outer observation pass cannot be copied")

    def __reduce__(self):
        raise TypeError("an outer observation pass cannot be serialized")

    @property
    def state(self) -> str:
        return self._state

    def _custody_reason(self) -> str | None:
        """None only for the original issued token in its own process/thread."""

        import threading

        if _ISSUED_OUTER_PASSES.get(self._serial) is not self:
            return "outer_pass_forged"
        if self._pid != os.getpid():
            return "outer_pass_foreign_process"
        if self._thread is not None and self._thread != threading.get_ident():
            return "outer_pass_foreign_thread"
        return None

    def _on_retire(self, cleanup: Callable[[], None]) -> None:
        reason = self._custody_reason()
        if reason is not None:
            # A foreign process or thread (a fork without exec, for example)
            # neither adopts nor releases: the resources are the original
            # owner's, and its own unwinding releases them.
            raise _BoundUnknown(reason)
        if self._state != "open":
            # Never adopt state into a token that cannot release it later.
            cleanup()
            raise _BoundUnknown(f"outer_pass_{self._state}")
        self._cleanups.append(cleanup)

    def retire(self) -> None:
        """Release every held resource exactly once; idempotent.

        Every cleanup runs even if an earlier one raises; the first failure is
        re-raised afterwards. In a forked child (or another thread) it refuses
        and touches nothing, so it can never remove the parent's state.
        """

        reason = self._custody_reason()
        if reason is not None:
            raise OuterPassRefused(reason)
        self._state = "retired"
        _run_cleanups(self._cleanups)


@contextmanager
def outer_observation_pass() -> Iterator[OuterObservationPass]:
    """Open ONE new project observation pass and yield its ownership token.

    The caller (S4c) owns the pass for its operation and hands the token to
    the bound entry, which accepts that exact frame instead of refusing every
    pass. Entry requires no active pass or other observation or writer scope;
    a joined guard frame is refused. ``closed`` is reached only after the
    frame's own close recheck passed. The caller must ``retire`` the token
    when its operation ends.
    """

    import threading

    from literate_ai.projects import (
        _PROJECT_OBSERVATION_PASS,
        ProjectError,
        project_observation_pass,
    )

    scope = _observation_scope_reason()
    if scope is not None or _OUTER_PASS.get() is not None:
        raise ProjectError(
            "project.observation_pass_unavailable",
            "an outer observation pass needs a quiescent context",
        )
    handoff = OuterObservationPass(_OUTER_PASS_KEY)
    with project_observation_pass():
        frame = _PROJECT_OBSERVATION_PASS.get()
        if frame is None or getattr(frame, "guard", True):
            raise ProjectError(
                "project.observation_pass_unavailable",
                "the outer observation pass did not open its own frame",
            )
        handoff._frame = frame
        handoff._thread = threading.get_ident()
        handoff._state = "open"
        token = _OUTER_PASS.set(handoff)
        try:
            yield handoff
        finally:
            _OUTER_PASS.reset(token)
            if handoff._state == "open":
                handoff._state = "closing"
    if handoff._state == "closing":
        handoff._state = "closed"


def _outer_pass_reason(handoff: object) -> str | None:
    """None only when ``handoff`` is the open token of the active owned pass."""

    import threading

    from literate_ai.projects import _PROJECT_OBSERVATION_PASS

    if type(handoff) is not OuterObservationPass:
        return "outer_pass_forged"
    custody = handoff._custody_reason()
    if custody is not None:
        return custody
    if _OUTER_PASS.get() is not handoff:
        return "outer_pass_unowned"
    if handoff._state != "open":
        return f"outer_pass_{handoff._state}"
    if (
        _PROJECT_OBSERVATION_PASS.get() is not handoff._frame
        or handoff._thread != threading.get_ident()
    ):
        return "outer_pass_unowned"
    return None


def _outer_current_reason(handoff: object) -> str | None:
    """Scope rule for later currentness checks of an outer-pass observation.

    Either the token is still open with exactly its frame active, or it is
    ``closed`` (its frame's close recheck passed) and no pass at all is active.
    Every other observation or writer scope is still refused.
    """

    from literate_ai.projects import _PROJECT_OBSERVATION_PASS

    if type(handoff) is not OuterObservationPass:
        return "outer_pass_forged"
    custody = handoff._custody_reason()
    if custody is not None:
        return custody
    if handoff._state == "open":
        return _observation_scope_reason(handoff)
    if handoff._state != "closed":
        return f"outer_pass_{handoff._state}"
    if _PROJECT_OBSERVATION_PASS.get() is not None or _OUTER_PASS.get() is not None:
        return "scope_active:project_observation_pass"
    return _observation_scope_reason()


@dataclass(frozen=True, slots=True)
class _OuterBoundResult:
    """What the internal outer-pass entry returns to its one caller (the bridge).

    ``state`` stays live (held archive, closures, owned directory) until the
    handoff is retired. ``built`` is None when the result is Unknown.
    """

    reason: str
    state: _BoundState | None
    built: _BoundDocumentSet | None
    handoff: OuterObservationPass | None


def _run_bound_in_outer_pass(
    root: Path,
    *,
    handoff: OuterObservationPass,
    deadline,
    additional_queue: str | None = None,
    toolchain=None,
    package_root: Path | None = None,
    mediation: bool = False,
) -> _OuterBoundResult:
    """INTERNAL bound entry for the S4a/S4c bridge only.

    The same bound execution and the same entry checks as
    ``run_bound_roadmap_unit``, with exactly one difference: the refusal of any
    enclosing project observation pass is replaced by the requirement that the
    active pass is precisely the one ``handoff`` names (identity of token,
    frame and thread). It opens no pass of its own; its context and snapshot
    are recorded in the outer frame, whose close recheck covers them.

    ``deadline`` is the outer operation's deadline object (``monotonic`` and
    ``clock``); no new budget is created and its current expiry is read at
    every check. The live state is released when ``handoff`` is retired.
    """

    from literate_ai.contracts.roadmap_unit import (
        APPROVED_BOUND_BOOTSTRAP_DIGEST,
        APPROVED_SUBJECT_REPORT_DIGEST,
    )
    from literate_ai.projects import ProjectError

    def unknown(reason: str) -> _OuterBoundResult:
        return _OuterBoundResult(reason, None, None, None)

    clock = getattr(deadline, "clock", None)
    expiry = getattr(deadline, "monotonic", None)
    if not callable(clock) or type(expiry) not in (int, float):
        raise TypeError("the outer deadline needs monotonic and clock")
    if _BOUND_ACTIVE.get():
        return unknown("reentrant")
    token = _BOUND_ACTIVE.set(True)
    try:
        scope = _observation_scope_reason(handoff)
        if scope is not None:
            return unknown(scope)
        if sys.platform != SUPPORTED_PLATFORM:
            return unknown("unsupported_platform")
        if (
            roadmap_bound_unit_bootstrap_digest() != APPROVED_BOUND_BOOTSTRAP_DIGEST
            or roadmap_subject_report_digest() != APPROVED_SUBJECT_REPORT_DIGEST
        ):
            return unknown("bootstrap_unapproved")
        if additional_queue is not None and type(additional_queue) is not str:
            return unknown("unsupported_argument")
        if type(mediation) is not bool:
            return unknown("unsupported_argument")
        state = _BoundState(
            root=Path(os.path.abspath(root)),
            deadline=expiry,
            clock=clock,
            outer_deadline=deadline,
        )
        state.toolchain = toolchain
        state.mediation = mediation
        kept = False
        try:
            state.remaining()
            try:
                _bound_inside_pass(
                    state, package_root or _package_root(), additional_queue
                )
            except ProjectError as exc:
                raise _BoundUnknown(
                    f"project:{exc.code}", child_runs=state.runs
                ) from exc
            # In-pass rechecks: the outer frame's close recheck covers the
            # context and snapshot; the owner's final checks follow later.
            for name in ("data", "units", "startup", "stdlib_closure"):
                try:
                    getattr(state, name).require_unchanged()
                except Exception as exc:  # noqa: BLE001 - every change is Unknown
                    raise _BoundUnknown(
                        f"{name}_changed", child_runs=state.runs
                    ) from exc
            from literate_ai.adapters.builders.python import _require_startup_archive

            _require_startup_archive(state.archive)
            scope = _observation_scope_reason(handoff)
            if scope is not None:
                raise _BoundUnknown(scope, child_runs=state.runs)
            built = _bound_document_set(state)
            handoff._on_retire(state.close)
            kept = True
            return _OuterBoundResult("residuals_open", state, built, handoff)
        except _BoundUnknown as exc:
            return unknown(exc.reason)
        except Exception as exc:  # noqa: BLE001 - observation only: Unknown
            code = getattr(exc, "code", None)
            return unknown(
                f"failed:{type(exc).__name__}" + (f":{code}" if code else "")
            )
        finally:
            if not kept:
                state.close()
    finally:
        _BOUND_ACTIVE.reset(token)


@dataclass(slots=True)
class _BoundState:
    """Everything one bound observation holds; closed in ``finally``."""

    root: Path
    deadline: float
    clock: Callable[[], float]
    # An outer operation's deadline object (S4c): its CURRENT ``monotonic``
    # expiry is read at every check, so the outer owner's tightening applies.
    outer_deadline: object = None
    # The process that created this state; only it may release the state.
    owner_pid: int = field(default_factory=os.getpid)
    owned: Path | None = None
    archive: object = None
    toolchain: object = None
    context: object = None
    snapshot: object = None
    shape: str | None = None
    data: object = None
    units: object = None
    stdlib_closure: object = None
    startup: object = None
    stdlib: dict = field(default_factory=dict)
    absent: set = field(default_factory=set)
    answers: dict = field(default_factory=dict)
    runs: int = 0
    first_subject: object = None
    final: object = None
    result: dict = field(default_factory=dict)
    inventory: tuple = ()
    outcome: RoadmapOutcome | None = None
    mediation: bool = False
    runtime: object = None
    authority: object = None
    mediation_deadline: object = None
    projection: object = None

    def remaining(self) -> float:
        limit = self.deadline
        if self.outer_deadline is not None:
            limit = min(limit, self.outer_deadline.monotonic)
        remaining = limit - self.clock()
        if remaining <= 0:
            raise _BoundUnknown("deadline_expired", child_runs=self.runs)
        return remaining

    def close(self) -> None:
        """Release the archive and owned directory, only in the owning process.

        The final custody guard for every unwind path: in a child forked
        without exec this does nothing at all, so a child can never remove the
        parent's working directory or retire the parent's state.

        A mediated state (S4d-2b) is released only by the authority's original
        owner (process, thread object and fork token), checked BEFORE anything
        is touched and independently of whether the authority is already
        closed: another thread releases nothing, even after the owner closed
        the authority. The owner retires the authority (every witness, then
        the namespace) before the archive and the owned directory it holds
        are released; a repeated owner close stays idempotent.
        """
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
        archive, self.archive = self.archive, None
        owned, self.owned = self.owned, None
        try:
            if archive is not None:
                archive.close()
        finally:
            if owned is not None:
                shutil.rmtree(owned, ignore_errors=True)


def _run_bound(
    root: Path,
    *,
    additional_queue,
    toolchain,
    package_root: Path,
    deadline: float,
    clock,
    mediation: bool = False,
) -> BoundRoadmapUnitObservation:
    from literate_ai.contracts.roadmap_unit import (
        APPROVED_BOUND_BOOTSTRAP_DIGEST,
        APPROVED_SUBJECT_REPORT_DIGEST,
    )
    from literate_ai.projects import ProjectError, project_observation_pass

    scope = _observation_scope_reason()
    if scope is not None:
        return _bound_unknown(scope)
    if sys.platform != SUPPORTED_PLATFORM:
        return _bound_unknown("unsupported_platform")
    if (
        roadmap_bound_unit_bootstrap_digest() != APPROVED_BOUND_BOOTSTRAP_DIGEST
        or roadmap_subject_report_digest() != APPROVED_SUBJECT_REPORT_DIGEST
    ):
        return _bound_unknown("bootstrap_unapproved")
    if additional_queue is not None and type(additional_queue) is not str:
        return _bound_unknown("unsupported_argument")
    state = _BoundState(root=root, deadline=deadline, clock=clock)
    state.toolchain = toolchain
    state.mediation = mediation
    try:
        try:
            with project_observation_pass():
                _bound_inside_pass(state, package_root, additional_queue)
        except _BoundUnknown:
            raise
        except ProjectError as exc:
            raise _BoundUnknown(f"project:{exc.code}", child_runs=state.runs) from exc
        _bound_final_checks(state)
        return _bound_documents(state)
    except _BoundUnknown as exc:
        return _bound_unknown(exc.reason, **_bound_values(exc.values))
    except Exception as exc:  # noqa: BLE001 - observation only: Unknown
        code = getattr(exc, "code", None)
        return _bound_unknown(
            f"failed:{type(exc).__name__}" + (f":{code}" if code else ""),
            child_runs=state.runs,
        )
    finally:
        state.close()


def _bound_values(values: Mapping[str, object]) -> dict[str, object]:
    return {key: value for key, value in values.items() if key == "child_runs"}


def _bound_inside_pass(state: _BoundState, package_root: Path, additional_queue):
    """Every effectful phase, inside one project observation pass."""

    from literate_ai.projects import PinnedInputClosure, ProjectConfigurationStore

    root = state.root
    context = ProjectConfigurationStore.context(root)
    snapshot = ProjectConfigurationStore(root).read()
    if (
        snapshot.manifest_path != context.manifest_path
        or context.root != root
        or snapshot.root != root
    ):
        raise _BoundUnknown("project_context_mismatch")
    state.context, state.snapshot = context, snapshot
    state.data = PinnedInputClosure(
        maximum_file_bytes=_MAXIMUM_DATA_FILE_BYTES,
        maximum_total_bytes=_MAXIMUM_DATA_TOTAL_BYTES,
    )
    # The shape gate: exactly one direct authority location, the other absent.
    if context.framework_root == root and root.name != "litai":
        state.data.pin_absent(root / "litai", boundary=root, label="layout:litai")
        state.shape, framework_directory = "root", None
    elif context.framework_root == root / "litai":
        state.data.pin_absent(
            root / "literate.project.json",
            boundary=root,
            label="layout:literate.project.json",
        )
        state.shape, framework_directory = "contained", "litai"
    else:
        raise _BoundUnknown("project_shape_unsupported")
    closure, modules, reason = _served_modules(package_root)
    if reason is not None:
        raise _BoundUnknown(reason)
    state.units = closure
    if state.toolchain is None:
        state.toolchain = _default_toolchain(state.remaining())
    state.owned = Path(tempfile.mkdtemp(prefix="litai-bound-unit-"))
    if state.mediation:
        stdlib_dir = _bound_mediated_namespace(state)
    else:
        stdlib_dir = _bound_startup_archive(state)
    _bound_runs(state, modules, stdlib_dir, framework_directory, additional_queue)
    # Effectful rechecks while the pass is still open: the runtime itself.
    remaining = state.remaining()
    from literate_ai.adapters.builders.python import (
        DEFAULT_PYTHON_VERSION_TIMEOUT_SECONDS,
    )

    state.toolchain.require_unchanged(
        {}, timeout_seconds=min(remaining, DEFAULT_PYTHON_VERSION_TIMEOUT_SECONDS)
    )


def _bound_startup_archive(state: _BoundState) -> Path:
    """Locate, pin and seal the startup sources; return the stdlib directory."""

    import ast

    from literate_ai.adapters.builders.python import (
        PythonExecutionSubject,
        sealed_startup_archive,
    )
    from literate_ai.contracts.roadmap_unit import STARTUP_ARCHIVE_MODULES
    from literate_ai.projects import PinnedInputClosure

    probe = state.toolchain.execution_subject(
        INTERPRETER_FLAGS,
        dict(CONSTRUCTED_ENVIRONMENT),
        cwd=state.owned,
        timeout_seconds=state.remaining(),
        direct_runtime=True,
    )
    if not isinstance(probe, PythonExecutionSubject):
        raise _BoundUnknown(f"subject_unsupported:{probe.reason}")
    try:
        stdlib_dir = ast.literal_eval(dict(probe.runtime_facts)["stdlib_dir"])
    except (KeyError, ValueError, SyntaxError) as exc:
        raise _BoundUnknown("stdlib_unlocated") from exc
    if type(stdlib_dir) is not str or not os.path.isabs(stdlib_dir):
        raise _BoundUnknown("stdlib_unlocated")
    stdlib_path = Path(stdlib_dir)
    observed = tuple(
        (module.name, module.origin, module.file.digest)
        for module in probe.startup_modules
    )
    if tuple(
        (name, str(stdlib_path / member)) for name, member in STARTUP_ARCHIVE_MODULES
    ) != tuple(item[:2] for item in observed):
        raise _BoundUnknown("startup_modules_unsupported")
    state.startup = PinnedInputClosure()
    sources = {}
    for (_name, member), (_n, _origin, digest) in zip(
        STARTUP_ARCHIVE_MODULES, observed, strict=True
    ):
        content = state.startup.pin(
            stdlib_path / member, boundary=stdlib_path, label=f"startup:{member}"
        )
        if f"sha256:{hashlib.sha256(content).hexdigest()}" != digest:
            raise _BoundUnknown("startup_source_changed")
        sources[member] = content
    archive = sealed_startup_archive(sources)
    if not hasattr(archive, "descriptor"):
        raise _BoundUnknown(f"subject_unsupported:{archive.reason}")
    state.archive = archive
    state.stdlib_closure = PinnedInputClosure(
        maximum_file_bytes=_MAXIMUM_DATA_FILE_BYTES,
        maximum_total_bytes=_MAXIMUM_DATA_TOTAL_BYTES,
    )
    return stdlib_path


def _bound_mediated_namespace(state: _BoundState) -> Path:
    """Mediated form: S4b runtime, approved startup sources, one authority.

    No archive-free probe child runs: the stdlib directory and the startup
    sources come from the selected S4b entry, pinned at their approved
    digests. The reviewed mediated namespace, the owned working directory and
    the sealed archive are bound once, under the call's one deadline and
    clock, and owned by a ``MediationAuthority`` that ``_BoundState.close``
    retires, on every unwind path, before the archive and owned directory.
    """

    from literate_ai.adapters import native_mediation as mediation
    from literate_ai.adapters.builders.python import sealed_startup_archive
    from literate_ai.adapters.roadmap_runtime import (
        RuntimeInputsUnknown,
        require_runtime_namespace,
        runtime_namespace_specs,
        select_supported_runtime,
    )
    from literate_ai.contracts import native_mediation as mediation_policy
    from literate_ai.contracts.roadmap_unit import STARTUP_ARCHIVE_MODULES
    from literate_ai.projects import PinnedInputClosure

    runtime = select_supported_runtime(state.toolchain)
    if runtime is None:
        raise _BoundUnknown("mediation:runtime_unlisted")
    state.runtime = runtime
    approved = {
        (item.module, item.relative_path): item.digest
        for item in runtime.startup_modules
    }
    if set(approved) != set(STARTUP_ARCHIVE_MODULES):
        raise _BoundUnknown("mediation:startup_modules_unlisted")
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
        raise _BoundUnknown(f"subject_unsupported:{archive.reason}")
    state.archive = archive
    state.stdlib_closure = PinnedInputClosure(
        maximum_file_bytes=_MAXIMUM_DATA_FILE_BYTES,
        maximum_total_bytes=_MAXIMUM_DATA_TOTAL_BYTES,
    )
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
        raise _BoundUnknown(f"mediation:{exc.reason}", child_runs=state.runs) from exc
    try:
        state.authority = mediation.MediationAuthority(namespace)
    except BaseException:
        namespace.close()
        raise
    try:
        require_runtime_namespace(runtime, namespace)
    except RuntimeInputsUnknown as exc:
        raise _BoundUnknown(f"mediation:{exc.reason}", child_runs=state.runs) from exc
    state.remaining()
    state.projection = _bound_projection(state, runtime, namespace)
    state.remaining()
    return stdlib_path


def roadmap_mediated_profile_target_identity(runtime):
    """The runtime target (``T``) a reviewed profile names: contract fields only.

    The same document as ``roadmap_bound_unit_target_identity`` with every
    value taken from the S4b entry and this host's platform and machine, so a
    zero-child consumer can derive it without a probe.
    """

    import platform

    return _identity(
        {
            "schema": _BOUND_TARGET_SCHEMA,
            "platform": sys.platform,
            "machine": platform.machine(),
            "runtime_executable": runtime.runtime_executable,
            "runtime_digest": runtime.runtime_digest,
            "shared_runtime_libraries": [
                list(item) for item in runtime.shared_runtime_libraries
            ],
            "version": runtime.version,
            "cache_tag": runtime.cache_tag,
        }
    )


def _bound_project_observation(context, snapshot, shape):
    """The project-observation identity: the ONE construction (producer, consumer)."""

    binding = context.directory_binding
    return _identity(
        {
            "schema": "literate-ai/roadmap-bound-project-observation@1",
            "context": [
                str(context.root),
                str(context.framework_root),
                None if binding is None else [list(item) for item in binding],
            ],
            "manifest": snapshot.content_identity.uri,
            "shape": shape,
        }
    )


def roadmap_mediated_launch_inputs() -> tuple[list[str], dict[str, str]]:
    """(arguments, environment) of every mediated bound child: one construction."""

    from literate_ai.adapters.builders.python import (
        _EXECUTION_SUBJECT_REPORT,
        mediated_launch_inputs,
    )

    return mediated_launch_inputs(
        INTERPRETER_FLAGS,
        dict(CONSTRUCTED_ENVIRONMENT),
        _EXECUTION_SUBJECT_REPORT + ROADMAP_BOUND_UNIT_BOOTSTRAP,
    )


def _bound_projection(state: _BoundState, runtime, namespace):
    """S4d-3a: the zero-child input projection, computed once before any child.

    The producer's toolchain target must equal the reviewed profile's target,
    then the projection is computed from the bound namespace and this process,
    under the call's one deadline, with exactly the launch inputs every child
    will use. Every child must agree with it (``observed_execution``).
    """

    from literate_ai.adapters import native_mediation as mediation
    from literate_ai.adapters.roadmap_runtime import mediated_namespace_identity
    from literate_ai.contracts.roadmap_unit import (
        mediated_consumer_profile_for_runtime,
    )

    profile = mediated_consumer_profile_for_runtime(runtime)
    if profile is None:
        raise _BoundUnknown("mediation:profile_unlisted", child_runs=state.runs)
    if roadmap_bound_unit_target_identity(
        state.toolchain
    ) != roadmap_mediated_profile_target_identity(runtime):
        raise _BoundUnknown("mediation:target_profile_mismatch", child_runs=state.runs)
    arguments, environment = roadmap_mediated_launch_inputs()
    try:
        return mediation.mediated_input_projection(
            namespace,
            executable=runtime.runtime_executable,
            arguments=arguments,
            environment=environment,
            runtime_namespace=mediated_namespace_identity(runtime),
        )
    except mediation.MediationUnknown as exc:
        raise _BoundUnknown(
            f"mediation:projection:{exc.reason}", child_runs=state.runs
        ) from exc


def _bound_mediation_final_checks(state: _BoundState) -> None:
    """The final child's witness is live for its subject; the namespace intact."""

    from literate_ai.adapters.native_mediation import MediationUnknown

    witness = getattr(state.final, "mediation_witness", None)
    if not state.authority.verify(witness, state.final.subject.observation_identity):
        raise _BoundUnknown("mediation_witness_not_live", child_runs=state.runs)
    try:
        state.authority.namespace.require_intact(state.mediation_deadline)
    except MediationUnknown as exc:
        raise _BoundUnknown(f"mediation:{exc.reason}", child_runs=state.runs) from exc


def _bound_runs(state, modules, stdlib_dir, framework_directory, additional_queue):
    """Observed child runs until one completes with every input served."""

    import ast

    from literate_ai.adapters.builders.python import (
        BuildError,
        PythonExecutionSubject,
    )
    from literate_ai.contracts.roadmap_unit import MAXIMUM_BOUND_CHILD_RUNS
    from literate_ai.projects import PinnedInputClosureError

    root = state.root

    def read(coordinate: str) -> bytes | None:
        target = root / coordinate
        label = f"roadmap:{coordinate}"
        try:
            os.lstat(target)
        except FileNotFoundError:
            state.data.pin_absent(target, boundary=root, label=label)
            return None
        except OSError as exc:
            raise _BoundUnknown(
                f"read_refused:lstat:{errno.errorcode.get(exc.errno, exc.errno)}"
            ) from exc
        return state.data.pin(target, boundary=root, label=label)

    while True:
        if state.runs >= MAXIMUM_BOUND_CHILD_RUNS:
            raise _BoundUnknown("child_run_limit", child_runs=state.runs)
        payload = _bound_payload(
            modules,
            state.stdlib,
            state.absent,
            state.answers,
            framework_directory,
            additional_queue,
        )
        if len(payload) > _MAXIMUM_INPUT_BYTES:
            raise _BoundUnknown("input_limit", child_runs=state.runs)
        remaining = state.remaining()
        state.runs += 1
        mediated = (
            {
                "mediation": state.authority,
                "mediation_deadline": state.mediation_deadline,
                "mediation_projection": state.projection,
            }
            if state.mediation
            else {}
        )
        try:
            execution = state.toolchain.observed_execution(
                INTERPRETER_FLAGS,
                dict(CONSTRUCTED_ENVIRONMENT),
                ROADMAP_BOUND_UNIT_BOOTSTRAP,
                payload,
                cwd=state.owned,
                deadline_seconds=remaining,
                result_prefix=_BOUND_RESULT_PREFIX,
                startup_archive=state.archive,
                direct_runtime=True,
                result_limit_bytes=_BOUND_RESULT_LIMIT_BYTES,
                **mediated,
            )
        except BuildError as exc:
            raise _BoundUnknown(
                f"child_observation:{exc.code}", child_runs=state.runs
            ) from exc
        subject = getattr(execution, "subject", None)
        if not isinstance(subject, PythonExecutionSubject):
            raise _BoundUnknown(
                f"subject_unsupported:{getattr(execution, 'reason', '')}",
                child_runs=state.runs,
            )
        if state.first_subject is None:
            state.first_subject = subject
        else:
            try:
                subject.require_matches(state.first_subject)
            except BuildError as exc:
                raise _BoundUnknown("subject_changed", child_runs=state.runs) from exc
        if subject.data_mappings:
            raise _BoundUnknown("data_mappings_present", child_runs=state.runs)
        facts = dict(subject.runtime_facts)
        try:
            reported = ast.literal_eval(facts.get("stdlib_dir", ""))
        except (ValueError, SyntaxError):
            reported = None
        if reported != str(stdlib_dir):
            raise _BoundUnknown("stdlib_moved", child_runs=state.runs)
        if os.listdir(state.owned):
            raise _BoundUnknown("working_directory_written", child_runs=state.runs)
        result = _parse_bound_result(execution.result)
        reason = _bound_runtime_reason(result, state.toolchain)
        if reason is not None:
            raise _BoundUnknown(reason, child_runs=state.runs)
        missed = result["missed"]
        inventory = _bound_inventory(result, state.stdlib, complete=not missed)
        if missed:
            for name in dict.fromkeys(missed):
                if name in state.stdlib or name in state.absent:
                    raise _BoundUnknown("child_protocol", child_runs=state.runs)
                try:
                    served = _serve_stdlib_module(
                        state.stdlib_closure, stdlib_dir, name
                    )
                except PinnedInputClosureError as exc:
                    raise _BoundUnknown(
                        f"stdlib_unavailable:{exc.code}", child_runs=state.runs
                    ) from exc
                if served is None:
                    state.absent.add(name)
                else:
                    state.stdlib[name] = served
            continue
        status = result["status"]
        if status == "need":
            coordinate = result.get("path")
            if type(coordinate) is not str or coordinate in state.answers:
                raise _BoundUnknown("child_protocol", child_runs=state.runs)
            try:
                state.answers[coordinate] = read(coordinate)
            except PinnedInputClosureError as exc:
                raise _BoundUnknown(
                    f"read_refused:{exc.code}", child_runs=state.runs
                ) from exc
            continue
        requested = result.get("requested")
        if (
            not isinstance(requested, list)
            or any(type(item) is not str for item in requested)
            or any(item not in state.answers for item in requested)
        ):
            raise _BoundUnknown("child_protocol", child_runs=state.runs)
        if status == "pass":
            state.outcome = RoadmapOutcome("pass")
        elif status == "fail" and all(
            type(result.get(key)) is str for key in ("code", "message")
        ):
            state.outcome = RoadmapOutcome("fail", result["code"], result["message"])
        elif status in {"unsupported", "unit_import_failed", "error"}:
            detail = result.get("reason") or result.get("type")
            raise _BoundUnknown(f"unit_{status}:{detail}", child_runs=state.runs)
        else:
            raise _BoundUnknown("child_protocol", child_runs=state.runs)
        state.final, state.result, state.inventory = execution, result, inventory
        return


def _bound_final_checks(state: _BoundState, *, outer: object = None) -> None:
    """Final LOCAL checks after the pass closed; no callback and no process.

    With ``outer`` the scope rule is the owned outer pass's (see
    ``_outer_current_reason``) rather than "no pass at all".
    """

    from literate_ai.projects import ProjectConfigurationStore

    if ProjectConfigurationStore.context(state.root) != state.context:
        raise _BoundUnknown("project_context_changed", child_runs=state.runs)
    again = ProjectConfigurationStore(state.root).read()
    if (
        again.root != state.snapshot.root
        or again.content != state.snapshot.content
        or again.manifest_path != state.snapshot.manifest_path
        or again.directory_binding != state.snapshot.directory_binding
    ):
        raise _BoundUnknown("project_manifest_changed", child_runs=state.runs)
    scope = (
        _observation_scope_reason() if outer is None else _outer_current_reason(outer)
    )
    if scope is not None:
        raise _BoundUnknown(scope, child_runs=state.runs)
    for name in ("data", "units", "startup", "stdlib_closure"):
        try:
            getattr(state, name).require_unchanged()
        except Exception as exc:  # noqa: BLE001 - every change is Unknown
            raise _BoundUnknown(f"{name}_changed", child_runs=state.runs) from exc
    from literate_ai.adapters.builders.python import _require_startup_archive

    _require_startup_archive(state.archive)
    if state.mediation:
        _bound_mediation_final_checks(state)
    # The deadline is checked after the final local checks.
    state.remaining()


@dataclass(frozen=True, slots=True)
class _BoundDocumentSet:
    """The live document objects and canonical bytes of one bound observation.

    ``receipt``, ``binding`` and ``pin`` are the objects the bytes were
    serialized FROM; nothing here is ever parsed back from bytes. They are None,
    with no documents, unless the observed outcome is a PASS.
    """

    values: Mapping[str, object]
    outcome: RoadmapOutcome | None
    open_residuals: tuple[str, ...]
    consumer: object = None
    target: object = None
    pin: object = None
    plan: object = None
    receipt: object = None
    binding: object = None
    documents: Mapping[str, bytes] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class _BoundPinDocuments:
    """Pin, plan, R/B objects and the canonical R/B/M/S bytes of one bound PASS."""

    pin: object
    plan: object
    receipt: object
    binding: object
    documents: Mapping[str, bytes]


def _bound_manifests_document(
    *, data, units, stdlib, startup, archive, mediation_section
) -> dict[str, object]:
    """The M document: the ONE construction a producer and a consumer use."""

    manifests = {
        "schema": "literate-ai/roadmap-bound-unit-closures@1",
        "data": data.to_dict(),
        "units": units.to_dict(),
        "stdlib": stdlib.to_dict(),
        "startup": startup.to_dict(),
        "startup_archive": {
            "digest": archive.digest,
            "size": archive.size,
            "members": [list(item) for item in archive.members],
        },
        # The loader inputs of design section 2.3 are bound in S4b.
        "loader_inputs": None,
    }
    if mediation_section is not None:
        manifests["mediated_namespace"] = mediation_section["runtime_namespace"]
    return manifests


def _bound_pin_documents(
    *,
    project_id,
    project_observation,
    closure_identities: tuple[str, str, str, str],
    archive_digest: str,
    subject_observation: str,
    observation_document: Mapping[str, object],
    manifests: Mapping[str, object],
    consumer,
    target,
    environment,
    mediation_section: Mapping[str, object] | None,
    remaining: Callable[[], float],
) -> _BoundPinDocuments:
    """The pin (every role), plan, R and B, and the R/B/M/S bytes.

    The ONE construction a producer (from its observed subject) and a
    zero-child consumer (from its own facts plus an untrusted S) use, so the
    two can never drift. Nothing here observes or runs anything.
    """

    from literate_ai.application.pinned_test_dispatch import (
        Pin,
        PinKind,
        pin_closure_identity,
        pin_plan_identity,
    )
    from literate_ai.contracts import canonical_json_bytes
    from literate_ai.contracts.identity import VersionedContentRef
    from literate_ai.contracts.roadmap_unit import (
        ROADMAP_BOUND_UNIT_CONTRACT_VERSION,
        native_residual_policy_identity,
    )
    from literate_ai.contracts.testing import (
        PROJECT_TEST_SUITE_KIND,
        TESTED_PIN_BINDING_COVERAGE_UNKNOWN,
        TESTED_PIN_BINDING_SUBJECT_PIN,
        ProjectTestEvidence,
        ProjectTestReceipt,
        ProjectTestSummary,
        TestedPinBinding,
        require_tested_pin_binding,
    )

    data_identity, units_identity, stdlib_identity, startup_identity = (
        closure_identities
    )
    s_identity = _identity(observation_document)
    m_identity = _identity(manifests)
    remaining()
    pin = Pin(
        identity=pin_closure_identity(
            kind=PinKind.DOCUMENTATION_AUTHORITY,
            coordinate=_BOUND_COORDINATE,
            own_identity=consumer,
            dependencies=(
                _role_identity("project-observation", project_observation.uri),
                _role_identity("data-closure", data_identity),
                _role_identity("unit-module-closure", units_identity),
                _role_identity("served-stdlib-closure", stdlib_identity),
                _role_identity("startup-source-closure", startup_identity),
                _role_identity("startup-archive", archive_digest),
                _role_identity("execution-subject", subject_observation),
                _role_identity("constructed-environment", environment.uri),
                _role_identity("semantic-subject", s_identity.uri),
                _role_identity("closure-manifests", m_identity.uri),
                _role_identity("runtime-target", target.uri),
                _role_identity(
                    "native-residual-policy", native_residual_policy_identity()
                ),
                # Present only when mediated, so unmediated pins are unchanged.
                *(
                    ()
                    if mediation_section is None
                    else (
                        _role_identity(
                            "mediated-input-projection",
                            mediation_section["projection"],
                        ),
                    )
                ),
            ),
        ),
        kind=PinKind.DOCUMENTATION_AUTHORITY,
        coordinate=_BOUND_COORDINATE,
        pipeline=(_BOUND_COORDINATE,),
        declared_inputs=(_BOUND_COORDINATE,),
        own_identity=consumer,
    )
    remaining()
    plan = pin_plan_identity(pin)
    binding_document = TestedPinBinding(
        consumer_contract_identity=consumer,
        subject_correspondence=TESTED_PIN_BINDING_SUBJECT_PIN,
        tested_subject_identity=pin.identity,
        pin_identity=pin.identity,
        pin_kind=PinKind.DOCUMENTATION_AUTHORITY.value,
        pin_coordinate=_BOUND_COORDINATE,
        plan_identity=plan,
        project_id=project_id,
        project_revision_identity=project_observation,
        participants=(),
        lifecycle_policy_identity=None,
        receipt_policy_identity=None,
        runner_identity=consumer,
        lifecycle_request_identity=None,
        lifecycle_command_identity=None,
        artifact_identities=(),
        resolved_sbom_identities=(),
        native_step_coverage=TESTED_PIN_BINDING_COVERAGE_UNKNOWN,
    )
    receipt = ProjectTestReceipt(
        project_id=project_id,
        project_revision_identity=project_observation,
        subject_identity=pin.identity,
        suite=VersionedContentRef(
            PROJECT_TEST_SUITE_KIND,
            _BOUND_SUITE,
            ROADMAP_BOUND_UNIT_CONTRACT_VERSION,
            consumer,
        ),
        outcome="passed",
        summary=ProjectTestSummary(1, 1, 0, 0),
        result_identity=_identity(
            {
                "contract": consumer.uri,
                "pin": pin.identity.uri,
                "plan": plan.uri,
                "outcome": "pass",
            }
        ),
        evidence=tuple(
            ProjectTestEvidence(kind, identity)
            for kind, identity in sorted(
                (
                    ("lifecycle-plan", plan),
                    ("test-report", s_identity),
                    ("test-runner", consumer),
                    ("tested-pin-binding", binding_document.identity),
                ),
                key=lambda item: (item[0], item[1].uri),
            )
        ),
    )
    require_tested_pin_binding(
        receipt, binding_document, subject_correspondence=TESTED_PIN_BINDING_SUBJECT_PIN
    )
    remaining()
    documents = {}
    for name, document in (
        ("R", receipt.to_dict),
        ("B", binding_document.to_dict),
        ("M", lambda: manifests),
        ("S", lambda: observation_document),
    ):
        remaining()
        documents[name] = canonical_json_bytes(document())
    remaining()
    return _BoundPinDocuments(pin, plan, receipt, binding_document, documents)


def roadmap_bound_unit_consumer_identity(
    *, mediation: Mapping[str, object] | None = None
):
    """The consumer contract identity (``C``) of the bound roadmap unit.

    ``mediation`` is the mediated observation's section (S4d-2b, inactive). It
    is present in the document only when mediated, so the unmediated identity
    is unchanged.
    """

    from literate_ai.contracts.roadmap_unit import (
        roadmap_bound_unit_contract_identity,
    )

    document: dict[str, object] = {
        "schema": _BOUND_CONSUMER_SCHEMA,
        "contract": roadmap_bound_unit_contract_identity(),
        # The supported-runtime entry is S4b; the observed images are folded
        # into the pin through the subject observation identity.
        "supported_runtime": None,
    }
    if mediation is not None:
        from literate_ai.contracts.mediated_consumer_closure import (
            mediated_consumer_policy_identity,
        )

        document["mediation"] = mediation
        # D71: the reviewed consumer-input closures and runtime records; a
        # change to either invalidates every mediated pin (not unmediated).
        document["consumer_policy"] = mediated_consumer_policy_identity()
    return _identity(document)


def roadmap_bound_unit_target_identity(toolchain):
    """The runtime target (``T``) a bound observation ran on.

    It names the exact runtime the toolchain selected. It is not the S4b
    supported-runtime entry, which is not yet reconciled with the bound shape.
    """

    import platform

    return _identity(
        {
            "schema": _BOUND_TARGET_SCHEMA,
            "platform": sys.platform,
            "machine": platform.machine(),
            "runtime_executable": toolchain.runtime_executable,
            "runtime_digest": toolchain.runtime_digest,
            "shared_runtime_libraries": [
                list(item) for item in toolchain.shared_runtime_libraries
            ],
            "version": toolchain.version,
            "cache_tag": toolchain.cache_tag,
        }
    )


def _bound_documents(state: _BoundState) -> BoundRoadmapUnitObservation:
    """The public, ALWAYS-Unknown form of ``_bound_document_set``."""

    built = _bound_document_set(state)
    if built.pin is None:
        return _bound_unknown("residuals_open", observed=built.outcome, **built.values)
    return _bound_unknown(
        "residuals_open",
        observed=built.outcome,
        pin_identity=built.pin.identity.uri,
        documents=dict(built.documents),
        **built.values,
    )


def _bound_document_set(state: _BoundState) -> _BoundDocumentSet:
    """The deterministic R/B/M/S/J documents and the pin; nothing is published.

    The call's one deadline is checked before and after every identity and
    serialization phase and again before returning. Once it has expired the
    observation is ``deadline_expired`` with no pin and no documents. A phase
    already running is not interrupted; no further phase starts.

    The pin folds every semantic dependency: the project observation, every
    closure, the startup archive, the execution subject, the constructed
    environment, the S and M document identities, the runtime target and the
    native residual policy. J is diagnostic and is never folded.
    """

    from literate_ai.contracts import canonical_json_bytes
    from literate_ai.contracts.roadmap_unit import (
        BOUND_ENVIRONMENT,
        CLOSED_BY_CONTRACT,
    )

    state.remaining()
    subject = state.final.subject
    residuals = set(subject.residuals)
    mediation_section = None
    kernel_closure = None
    if state.mediation:
        from literate_ai.adapters.roadmap_runtime import mediated_namespace_identity
        from literate_ai.contracts import native_mediation as mediation_policy

        # Mediation adds its own open residual; the mediated subject's own
        # residual list already omits MEDIATED_SUBJECT_CLOSURES. The reviewed
        # mediated-only kernel-inputs closure removes it only through the final
        # child's live witness (KERNEL_INPUTS_CLOSURE), never from a type.
        residuals |= set(mediation_policy.OPEN_RESIDUALS)
        witness = getattr(state.final, "mediation_witness", None)
        closed = state.authority.closed_residuals(witness, subject.observation_identity)
        residuals -= set(closed)
        if closed:
            # The producer attestation a zero-child consumer checks
            # (KERNEL_INPUTS_CLOSURE): present only when the live witness
            # closed the residual; every identity in it is one the consumer
            # recomputes, except the enforced-profile record it trusts
            # through the pinned S.
            identities = witness.identities
            kernel_closure = {
                "schema": mediation_policy.KERNEL_INPUTS_CLOSURE_SCHEMA,
                "closed": sorted(closed),
                "policy": identities["policy"],
                "kernel_inputs": identities["kernel_inputs"],
                "projection": state.projection.identity,
                "enforced_profile": identities["enforced_profile"],
            }
        else:
            kernel_closure = None
        mediation_section = {
            "policy": subject.mediation.policy,
            "namespace": subject.mediation.namespace,
            "launch": subject.mediation.launch,
            "kernel_inputs": subject.mediation.kernel_inputs,
            "runtime_namespace": mediated_namespace_identity(state.runtime),
            "projection": subject.mediation.projection,
        }
        if (
            subject.mediation.projection is None
            or subject.mediation.projection != state.projection.identity
        ):
            raise _BoundUnknown("mediation:projection_missing", child_runs=state.runs)
    open_residuals = tuple(sorted(residuals - set(CLOSED_BY_CONTRACT)))
    context, snapshot = state.context, state.snapshot
    project_observation = _bound_project_observation(context, snapshot, state.shape)
    state.remaining()
    served = tuple(
        sorted(name for name, kind, _ in state.inventory if kind == "served-stdlib")
    )
    values = {
        "child_runs": state.runs,
        "open_residuals": open_residuals,
        "project_observation_identity": project_observation.uri,
        "served_stdlib": served,
    }
    if state.outcome != RoadmapOutcome("pass"):
        # A failed observation is never a receipt; only its outcome is reported.
        state.remaining()
        return _BoundDocumentSet(values, state.outcome, open_residuals)
    consumer = roadmap_bound_unit_consumer_identity(mediation=mediation_section)
    target = roadmap_bound_unit_target_identity(state.toolchain)
    environment = _identity({"environment": [list(item) for item in BOUND_ENVIRONMENT]})
    observation_document = {
        "schema": "literate-ai/roadmap-bound-unit-subject@1",
        "subject_observation": subject.observation_identity,
        "complete": subject.complete,
        "residuals": list(subject.residuals),
        "open_residuals": list(open_residuals),
        "startup_archive": {
            "digest": state.archive.digest,
            "modules": [list(item) for item in subject.startup_archive.modules],
        },
        "runtime": state.result["runtime"],
        "modules": [list(item) for item in state.inventory],
        "outcome": state.outcome.to_dict(),
    }
    if mediation_section is not None:
        observation_document["mediation"] = mediation_section
        if kernel_closure is not None:
            observation_document["kernel_inputs_closure"] = kernel_closure
        # S4d item 3: the final witnessed child's exact hashed sections, so a
        # zero-child consumer can recompute and check subject_observation.
        # Mediated only: the unmediated S stays byte-identical. Fail closed
        # unless the published sections hash to the subject's own identity.
        from literate_ai.adapters.builders.python import (
            subject_observation_identity,
            subject_observation_payload,
        )

        sections = subject_observation_payload(subject._sections())
        if subject_observation_identity(sections) != subject.observation_identity:
            raise _BoundUnknown("mediation:subject_sections", child_runs=state.runs)
        observation_document["subject_sections"] = sections
    manifests = _bound_manifests_document(
        data=state.data,
        units=state.units,
        stdlib=state.stdlib_closure,
        startup=state.startup,
        archive=state.archive,
        mediation_section=mediation_section,
    )
    shared = _bound_pin_documents(
        project_id=snapshot.definition.project_id,
        project_observation=project_observation,
        closure_identities=(
            state.data.identity,
            state.units.identity,
            state.stdlib_closure.identity,
            state.startup.identity,
        ),
        archive_digest=state.archive.digest,
        subject_observation=subject.observation_identity,
        observation_document=observation_document,
        manifests=manifests,
        consumer=consumer,
        target=target,
        environment=environment,
        mediation_section=mediation_section,
        remaining=state.remaining,
    )
    pin, plan = shared.pin, shared.plan
    receipt, binding_document = shared.receipt, shared.binding
    state.remaining()
    ready, result = state.final.journal
    try:
        journal = {
            "schema": "literate-ai/roadmap-bound-unit-journal@1",
            "ready": ready.decode("utf-8"),
            "result": result.decode("ascii"),
        }
    except UnicodeError as exc:
        raise _BoundUnknown("child_protocol", child_runs=state.runs) from exc
    documents = dict(shared.documents)
    state.remaining()
    documents["J"] = canonical_json_bytes(journal)
    state.remaining()
    return _BoundDocumentSet(
        values,
        state.outcome,
        open_residuals,
        consumer=consumer,
        target=target,
        pin=pin,
        plan=plan,
        receipt=receipt,
        binding=binding_document,
        documents=documents,
    )

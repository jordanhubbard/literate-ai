"""Complete execution-input identity for checkpoint and tested-pin reuse.

A framework pin (lifecycle-driver TCB or documentation authority) covers only the
files that authority names. A checkpointed gate or Python suite also reads other
repository files at run time (test helpers, scripts, Make recipes, packaging
metadata), runs under one interpreter and dependency set, and is steered by
environment policy. Reusing an earlier result is safe only when all of those are
unchanged, so this module folds them into one identity:

* the repository tree: Git's index entry for every tracked file below the project
  root, plus the current bytes of every modified, deleted or untracked
  (non-ignored) path;
* the toolchain: interpreter build, platform, installed Python distributions and
  the resolved identity of the native tools a gate may invoke;
* the policy environment: the lifecycle driver's declared environment keys and
  every ``LITAI_*``/``PYTHON*`` variable, excluding only evidence-run custody
  coordinates that never change what a check observes.

Any part that cannot be observed exactly makes the whole identity unknown
(``None``). Callers must then rerun rather than reuse.
"""

from __future__ import annotations

import hashlib
import os
import platform
import shutil
import stat
import subprocess
import sys
from collections.abc import Iterable, Mapping
from importlib import metadata
from pathlib import Path

from literate_ai.contracts.identity import ContentIdentity, canonical_identity

CHECKPOINT_INPUTS_SCHEMA = "literate-ai/checkpoint-execution-inputs@1"
POLICY_ENVIRONMENT_PREFIXES = ("LITAI_", "PYTHON")
# Evidence custody coordinates name the current ledger node. They differ on
# every invocation and never change what a gate or test observes.
VOLATILE_ENVIRONMENT = frozenset(
    {"LITAI_EVIDENCE_RUN", "LITAI_EVIDENCE_PARENT", "LITAI_INFRASTRUCTURE_RECORD"}
)
NATIVE_TOOLS = (
    "make",
    "git",
    "cc",
    "c++",
    "gcc",
    "clang",
    "cmake",
    "ninja",
    "bazel",
    "cargo",
    "rustc",
    "go",
    "node",
    "npm",
    "java",
    "dotnet",
    "swift",
    "mix",
    "elixir",
)
MAXIMUM_CHANGED_PATHS = 20_000
MAXIMUM_CHANGED_BYTES = 256 * 1024 * 1024
_GIT_TIMEOUT_SECONDS = 120


class ExecutionInputUnknown(Exception):
    """An input could not be observed exactly; the identity is unknown."""


def _git(root: Path, *arguments: str) -> bytes:
    executable = shutil.which("git")
    if executable is None:
        raise ExecutionInputUnknown("git unavailable")
    try:
        completed = subprocess.run(
            (executable, "--no-optional-locks", "-C", str(root), *arguments),
            capture_output=True,
            check=False,
            timeout=_GIT_TIMEOUT_SECONDS,
            env={**os.environ, "GIT_OPTIONAL_LOCKS": "0", "LC_ALL": "C"},
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise ExecutionInputUnknown("git failed") from exc
    if completed.returncode != 0:
        raise ExecutionInputUnknown("git refused")
    return completed.stdout


def _hash_path(path: Path, budget: list[int]) -> str:
    """Return the identity of the current filesystem entry at ``path``."""

    try:
        observed = path.lstat()
    except FileNotFoundError:
        return "absent"
    except OSError as exc:
        raise ExecutionInputUnknown("unreadable path") from exc
    if stat.S_ISLNK(observed.st_mode):
        try:
            return "link:" + hashlib.sha256(os.fsencode(os.readlink(path))).hexdigest()
        except OSError as exc:
            raise ExecutionInputUnknown("unreadable link") from exc
    if not stat.S_ISREG(observed.st_mode):
        # A directory here is an untracked nested repository or a dirty
        # submodule whose content Git does not enumerate.
        raise ExecutionInputUnknown("non-file change")
    budget[0] -= observed.st_size
    if budget[0] < 0:
        raise ExecutionInputUnknown("changed bytes exceed the observation limit")
    digest = hashlib.sha256()
    try:
        with path.open("rb") as stream:
            for chunk in iter(lambda: stream.read(1 << 20), b""):
                digest.update(chunk)
            after = os.fstat(stream.fileno())
    except OSError as exc:
        raise ExecutionInputUnknown("unreadable file") from exc
    if (after.st_size, after.st_mtime_ns) != (observed.st_size, observed.st_mtime_ns):
        raise ExecutionInputUnknown("file changed while hashing")
    executable = "x" if observed.st_mode & stat.S_IXUSR else "-"
    return f"file:{executable}:{digest.hexdigest()}"


def repository_tree_identity(
    root: Path, *, exclude: Iterable[Path] = ()
) -> ContentIdentity:
    """Identity of every tracked and untracked non-ignored path below ``root``.

    ``exclude`` names the caller's own checkpoint files or directories; they are
    runner custody, not inputs, and would otherwise change on every save.

    Raises :class:`ExecutionInputUnknown` when Git cannot describe the tree exactly.
    """

    root = Path(root).resolve()
    top_level = Path(
        os.fsdecode(_git(root, "rev-parse", "--show-toplevel").strip())
    ).resolve()
    excluded = set()
    for item in exclude:
        try:
            excluded.add(Path(item).resolve().relative_to(top_level).as_posix())
        except ValueError:
            continue
    # Paths are relative to the current directory; with -C that is ``root``.
    index = _git(root, "ls-files", "-z", "--stage", "--full-name", "--", ".")
    status = _git(
        root,
        "status",
        "--porcelain=v1",
        "-z",
        "--untracked-files=all",
        "--no-renames",
        "--ignore-submodules=none",
        "--",
        ".",
    )
    tracked = sorted(entry for entry in index.split(b"\0") if entry and b"\t" in entry)
    changed: dict[str, str] = {}
    budget = [MAXIMUM_CHANGED_BYTES]
    for entry in status.split(b"\0"):
        if not entry:
            continue
        if len(entry) < 4 or entry[2:3] != b" ":
            raise ExecutionInputUnknown("unexpected status entry")
        relative = os.fsdecode(entry[3:])
        if any(
            relative == item or relative.startswith(item + "/") for item in excluded
        ):
            continue
        if len(changed) >= MAXIMUM_CHANGED_PATHS:
            raise ExecutionInputUnknown("changed paths exceed the observation limit")
        changed[relative] = (
            entry[:2].decode("ascii", "replace")
            + ":"
            + _hash_path(top_level.joinpath(*relative.split("/")), budget)
        )
    return canonical_identity(
        {
            "schema": CHECKPOINT_INPUTS_SCHEMA + "#tree",
            "root": root.relative_to(top_level).as_posix(),
            "index": hashlib.sha256(b"\0".join(tracked)).hexdigest(),
            "changed": [[path, changed[path]] for path in sorted(changed)],
        }
    )


def _tool_identity(name: str, search_path: str | None) -> list[object]:
    resolved = shutil.which(name, path=search_path)
    if resolved is None:
        return [name, None]
    try:
        real = Path(resolved).resolve(strict=True)
        observed = real.stat()
    except OSError as exc:
        raise ExecutionInputUnknown("tool changed during observation") from exc
    return [
        name,
        str(real),
        observed.st_size,
        observed.st_mtime_ns,
        observed.st_ino,
    ]


def execution_environment_identity(
    *,
    environment: Mapping[str, str],
    declared_keys: Iterable[str] = (),
) -> ContentIdentity:
    """Identity of the interpreter, dependency set, tools and policy variables."""

    distributions: set[tuple[str, str]] = set()
    try:
        for distribution in metadata.distributions():
            name = distribution.metadata.get("Name")
            if not name:
                raise ExecutionInputUnknown("distribution without a name")
            distributions.add((name.lower().replace("_", "-"), distribution.version))
    except (OSError, ValueError, TypeError) as exc:
        raise ExecutionInputUnknown("distributions unreadable") from exc
    declared = set(declared_keys)
    policy = sorted(
        (key, hashlib.sha256(value.encode("utf-8", "surrogateescape")).hexdigest())
        for key, value in environment.items()
        if key not in VOLATILE_ENVIRONMENT
        and (key in declared or key.startswith(POLICY_ENVIRONMENT_PREFIXES))
    )
    absent = sorted(key for key in declared if key not in environment)
    search_path = environment.get("PATH")
    return canonical_identity(
        {
            "schema": CHECKPOINT_INPUTS_SCHEMA + "#environment",
            "interpreter": {
                "implementation": sys.implementation.name,
                "version": sys.version,
                "hexversion": sys.hexversion,
                "abiflags": getattr(sys, "abiflags", ""),
                "platform": sys.platform,
                "machine": platform.machine(),
            },
            "distributions": sorted(distributions),
            "tools": [_tool_identity(name, search_path) for name in NATIVE_TOOLS],
            "policy_environment": policy,
            "absent_declared_environment": absent,
        }
    )


def execution_input_identity(
    root: Path,
    *,
    environment: Mapping[str, str] | None = None,
    declared_environment_keys: Iterable[str] = (),
    exclude: Iterable[Path] = (),
) -> ContentIdentity | None:
    """Fold the repository tree and execution environment; ``None`` if unknown."""

    try:
        tree = repository_tree_identity(root, exclude=exclude)
        environment_identity = execution_environment_identity(
            environment=os.environ if environment is None else environment,
            declared_keys=declared_environment_keys,
        )
    except ExecutionInputUnknown:
        return None
    return canonical_identity(
        {
            "schema": CHECKPOINT_INPUTS_SCHEMA,
            "tree": tree.uri,
            "environment": environment_identity.uri,
        }
    )


__all__ = [
    "CHECKPOINT_INPUTS_SCHEMA",
    "ExecutionInputUnknown",
    "NATIVE_TOOLS",
    "POLICY_ENVIRONMENT_PREFIXES",
    "VOLATILE_ENVIRONMENT",
    "execution_environment_identity",
    "execution_input_identity",
    "repository_tree_identity",
]

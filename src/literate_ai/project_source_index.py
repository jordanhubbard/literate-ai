"""Bounded opt-in project source-intelligence observation."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import sqlite3
import subprocess
import tempfile
import threading
from collections.abc import Mapping
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Protocol

from literate_ai._cache_lock import CacheLockError
from literate_ai._filesystem import UnsafeFilesystemPathError
from literate_ai.adapters._processes import (
    ProcessTreeOwnership,
    create_process_tree_ownership,
    terminate_process_tree,
)
from literate_ai.adapters.evidence_files import _access
from literate_ai.adapters.evidence_staging import EvidenceStagingError
from literate_ai.adapters.project_runtime import (
    ProjectRuntimeError,
    project_inspection_staging,
)
from literate_ai.application.native_root_run import current_native_root_run
from literate_ai.cache_directories import CacheDirectoryError
from literate_ai.contracts import (
    ProjectSourceIntelligencePolicy,
    SemanticVersion,
    SourceIntelligenceMode,
    SourceIntelligenceStage,
)
from literate_ai.contracts.identity import canonical_identity
from literate_ai.projects import load_project

_MAXIMUM_COMMAND_OUTPUT_BYTES = 1024 * 1024
_MAXIMUM_SNAPSHOT_FILES = 100_000
_MAXIMUM_SNAPSHOT_BYTES = 1024 * 1024 * 1024
_ENVIRONMENT_KEYS = (
    "COMSPEC",
    "PATH",
    "PATHEXT",
    "SYSTEMROOT",
    "TEMP",
    "TMP",
    "TMPDIR",
    "WINDIR",
)
_IGNORED_DIRECTORIES = frozenset(
    {
        ".git",
        ".codegraph",
        "node_modules",
        "bower_components",
        "jspm_packages",
        "web_modules",
        ".yarn",
        ".pnpm-store",
        ".next",
        ".nuxt",
        ".svelte-kit",
        ".turbo",
        ".vite",
        ".parcel-cache",
        "__pycache__",
        "__pypackages__",
        ".venv",
        ".litai-venv",
        "venv",
        ".pytest_cache",
        ".ruff_cache",
        ".gradle",
        "vendor",
        "Pods",
        "Carthage",
        "DerivedData",
        ".cache",
    }
)


class ProjectSourceIntelligenceError(RuntimeError):
    """A configured project source index is unavailable or unhealthy."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


@dataclass(frozen=True, slots=True)
class _ProjectIndexSnapshot:
    runtime_version: str
    executable_identity: str
    file_count: int
    node_count: int
    edge_count: int
    built_with_version: str | None
    extraction_version: int | None
    database_identity: str


# The CodeGraph state this owner selects in its metadata directory
# (``.codegraph`` legacy, ``litai`` contained; ``CODEGRAPH_DIR``). The layout
# source-intelligence owner (design §3.2 row 25) moves exactly these names; the
# SQLite sidecars and the tool's lock exist only while a writer may be live.
CODEGRAPH_STATE_NAMES = (
    "codegraph.db",
    "codegraph.db-wal",
    "codegraph.db-shm",
    "codegraph.lock",
    "errors.log",
)
CODEGRAPH_LIVE_NAMES = ("codegraph.db-wal", "codegraph.db-shm", "codegraph.lock")


CODEGRAPH_WRITER_LOCK = "codegraph.lock"


@contextmanager
def hold_codegraph_writer_gate(
    metadata_directory: Path, *, staging: Path, retire_to, locate=None, issue=None
):
    """Hold CodeGraph's OWN writer gate in one metadata directory.

    CodeGraph (``FileLock`` in its ``utils.js``) acquires ``<dir>/codegraph.lock``
    by exclusive create holding its pid, treats an existing file whose pid is
    alive as held, and treats an empty, malformed or dead-pid file as stale.
    This gate therefore never exposes a partial file: the COMPLETE pid bytes
    are written to a private staged file in ``staging`` (a directory the
    caller owns on the same volume), then published by the existing exclusive
    no-replace mover. If the name exists (a live or stale CodeGraph lock), or
    publication loses the race, ownership is NOT yielded and the staged file
    is retained in ``staging``. Release never unlinks: the owner-issued node is
    moved by its recorded native identity into ``retire_to()`` (a caller-owned
    history directory) and must still hold this pid afterwards; a substituted
    node is refused and preserved. Yields the gate's (dev, ino, mode).
    ``issue(event, path, **witness)`` lets the calling owner journal custody:
    ``"stage-intent"`` BEFORE the staged file is created; ``"stage"`` while
    the CREATING descriptor is still open (``node`` from its fstat, the exact
    ``content`` written, the ``descriptor``); ``"gate"`` right after the
    no-replace publication of that same node.
    ``locate()`` names the directory that holds the gate at release time, for
    an owner that moves the whole metadata directory WITH the gate inside it
    (so writer exclusion survives the cutover); default: the original one.
    """
    import secrets

    from literate_ai._filesystem import require_safe_directory
    from literate_ai.adapters.exclusive_directory import (
        directory_node,
        move_file_between_owned_parents_exclusive,
    )

    directory, staging = Path(metadata_directory), Path(staging)
    require_safe_directory(directory)
    require_safe_directory(staging)
    path = directory / CODEGRAPH_WRITER_LOCK
    content = str(os.getpid()).encode("ascii")
    if os.path.lexists(path):
        # A live or stale CodeGraph lock: never cleared here; nothing staged.
        raise ProjectSourceIntelligenceError(
            "project.source_intelligence_writer_live",
            f"a CodeGraph writer holds {path}",
        )
    staged = staging / f".codegraph-gate-{os.getpid()}-{secrets.token_hex(8)}"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    if issue is not None:
        issue("stage-intent", staged, node=None, content=content, descriptor=None)
    descriptor = os.open(staged, flags | getattr(os, "O_BINARY", 0), 0o600)
    try:
        os.write(descriptor, content)
        os.fsync(descriptor)
        created = os.fstat(descriptor)
        node = (created.st_dev, created.st_ino, created.st_mode)
        if issue is not None:
            # The ORIGINAL creation witness (the creating descriptor), never a
            # later pathname classification.
            issue("stage", staged, node=node, content=content, descriptor=descriptor)
    finally:
        os.close(descriptor)

    def live(exc=None):
        error = ProjectSourceIntelligenceError(
            "project.source_intelligence_writer_live",
            f"a CodeGraph writer holds {path}",
        )
        if exc is not None:
            error.__cause__ = exc
        return error

    if os.path.lexists(path):
        raise live()
    try:
        move_file_between_owned_parents_exclusive(
            staged,
            path,
            expected_source=node,
            expected_source_parent=directory_node(staging),
            expected_destination_parent=directory_node(directory),
        )
    except FileExistsError as exc:
        raise live(exc) from exc
    except ValueError as exc:
        raise ProjectSourceIntelligenceError(
            "project.source_intelligence_writer_live",
            f"the CodeGraph writer gate could not be published: {path}",
        ) from exc
    if issue is not None:
        issue("gate", path, node=node, content=content, descriptor=None)
    try:
        yield node
    finally:
        archive = Path(retire_to())
        target = archive / f"codegraph-gate-{node[1]}.lock"
        holder = directory if locate is None else Path(locate())
        try:
            move_file_between_owned_parents_exclusive(
                holder / CODEGRAPH_WRITER_LOCK,
                target,
                expected_source=node,
                expected_source_parent=directory_node(holder),
                expected_destination_parent=directory_node(archive),
            )
        except (OSError, ValueError) as exc:
            raise ProjectSourceIntelligenceError(
                "project.source_intelligence_writer_live",
                f"the CodeGraph writer gate was replaced; preserved: {path}",
            ) from exc
        if target.read_bytes() != content:
            raise ProjectSourceIntelligenceError(
                "project.source_intelligence_writer_live",
                f"the retired CodeGraph gate is not this owner's: {target}",
            )


class _ProjectIndexEngine(Protocol):
    def preflight(self, working_directory: Path) -> tuple[str, str]: ...

    def capture(
        self, project_root: Path, *, synchronize: bool
    ) -> _ProjectIndexSnapshot: ...


class _CodeGraphCommandEngine:
    """Run one external CodeGraph command against race-checked snapshots."""

    def __init__(
        self,
        binary: str,
        *,
        timeout_seconds: int,
        maximum_snapshot_files: int = _MAXIMUM_SNAPSHOT_FILES,
        maximum_snapshot_bytes: int = _MAXIMUM_SNAPSHOT_BYTES,
        metadata_directory: str = ".codegraph",
    ) -> None:
        if not binary or timeout_seconds <= 0:
            raise ValueError("source-index command and timeout must be positive")
        if maximum_snapshot_files <= 0 or maximum_snapshot_bytes <= 0:
            raise ValueError("source-index snapshot limits must be positive")
        self.binary = binary
        self.timeout_seconds = timeout_seconds
        self.maximum_snapshot_files = maximum_snapshot_files
        self.maximum_snapshot_bytes = maximum_snapshot_bytes
        if type(metadata_directory) is not str or metadata_directory not in {
            ".codegraph",
            "litai",
        }:
            raise ValueError("unsupported explicit CodeGraph metadata directory")
        self.metadata_directory = metadata_directory
        self._executable: Path | None = None
        self._executable_identity: str | None = None

    def _selected_context_guard(self, project_root: Path):
        if self.metadata_directory == ".codegraph":
            return lambda: None
        from literate_ai.projects import ProjectConfigurationStore

        store = ProjectConfigurationStore(project_root)
        snapshot = store.read()
        context = store.context(project_root)
        selected_directory = self.metadata_directory
        policy = snapshot.definition.source_intelligence
        if (
            selected_directory != "litai"
            or context.framework_root != context.root / "litai"
            or policy.provider_id != "codegraph-cli"
            or policy.artifact_path != "litai/codegraph.db"
            or SemanticVersion.parse(policy.minimum_version)
            < SemanticVersion.parse("1.6.0")
        ):
            self._fail(
                "project.source_intelligence_path_unsupported",
                "explicit current contained CodeGraph policy required",
            )

        def require_current():
            current = store.read()
            if (
                self.metadata_directory != selected_directory
                or current.content != snapshot.content
                or current.directory_binding != snapshot.directory_binding
                or store.context(project_root) != context
            ):
                self._fail(
                    "project.source_intelligence_context_changed",
                    "original application/framework CodeGraph context changed",
                )

        return require_current

    def preflight(self, working_directory: Path) -> tuple[str, str]:
        require_current = self._selected_context_guard(working_directory)
        version = self._run(working_directory, "--version").strip()
        require_current()
        if not version or "\n" in version or "\r" in version:
            self._fail(
                "project.source_intelligence_version_invalid",
                "the CodeGraph command did not report one semantic version",
            )
        if self.metadata_directory == "litai" and SemanticVersion.parse(
            version
        ) < SemanticVersion.parse("1.6.0"):
            self._fail(
                "project.source_intelligence_version_unsupported",
                "contained CodeGraph requires verified CODEGRAPH_DIR "
                "support from 1.6.0",
            )
        return version, self._require_executable_identity()

    def capture(
        self, project_root: Path, *, synchronize: bool
    ) -> _ProjectIndexSnapshot:
        require_current = self._selected_context_guard(project_root)
        root = self._safe_root(project_root)
        index = root / self.metadata_directory
        database = index / "codegraph.db"
        runtime_version, executable_identity = self.preflight(root)
        require_current()
        self._require_safe_database(root, database, allow_missing=synchronize)
        original_source_paths = None
        if self.metadata_directory == "litai":
            original_source_paths = self._source_paths(root)
            if any(
                "litai" in PurePosixPath(path).parts[:-1]
                for path in original_source_paths
            ):
                self._fail(
                    "project.source_intelligence_snapshot_unsupported",
                    "CodeGraph's data-directory exclusion aliases "
                    "nested application source",
                )
            require_current()
        if synchronize:
            if database.is_file():
                self._run(root, "sync", str(root), "--quiet")
            else:
                self._run(root, "init", str(root))
            require_current()
        self._require_safe_database(root, database, allow_missing=False)
        source_paths = self._source_paths(root)
        if original_source_paths is not None and source_paths != original_source_paths:
            self._fail(
                "project.source_intelligence_snapshot_changed",
                "application source membership changed during "
                "CodeGraph synchronization",
            )
        with self._status_workspace(root, require_current) as (shadow, stage):
            inventory = self._copy_source_snapshot(
                root, shadow, source_paths, _stage=stage
            )
            shadow_index = shadow / self.metadata_directory
            database_identity, live_database_identity = self._copy_database_snapshot(
                root, database, shadow_index / "codegraph.db", _stage=stage
            )
            status = self._status(shadow)
            require_current()
            self._require_source_unchanged(root, inventory)
            self._require_safe_database(root, database, allow_missing=False)
            final_database_identity, _final_live_identity = (
                self._copy_database_snapshot(
                    root, database, shadow_index / "codegraph-final.db", _stage=stage
                )
            )
            if final_database_identity != database_identity:
                self._fail(
                    "project.source_intelligence_database_changed",
                    "the CodeGraph database changed while status was observed",
                )
        result = self._validated_snapshot(
            status,
            project_path=shadow,
            runtime_version=runtime_version,
            executable_identity=executable_identity,
            database_identity=database_identity,
        )
        require_current()
        return result

    @contextmanager
    def _status_workspace(self, root, require_current):
        if self.metadata_directory == ".codegraph":
            with tempfile.TemporaryDirectory(
                prefix="literate-codegraph-project-status-"
            ) as temporary:
                shadow = (Path(temporary) / "project").resolve()
                shadow.mkdir()
                (shadow / self.metadata_directory).mkdir()
                yield shadow, None
            return
        require_current()
        try:
            with project_inspection_staging(load_project(root), prefix=".cg-") as stage:
                require_current()
                stage.prepare("project/litai/codegraph.db")
                yield stage.path / "project", stage
                require_current()
        except UnsafeFilesystemPathError as error:
            raise ProjectSourceIntelligenceError(
                "project.source_intelligence_path_unsafe",
                "source-index scratch ancestry must be a direct directory",
            ) from error
        except (
            CacheLockError,
            CacheDirectoryError,
            ProjectRuntimeError,
            EvidenceStagingError,
        ) as error:
            raise ProjectSourceIntelligenceError(
                "project.source_intelligence_snapshot_unsafe",
                "original source-index scratch custody changed; "
                "conflicting state retained",
            ) from error

    @staticmethod
    def _safe_root(project_root: Path) -> Path:
        if project_root.is_symlink():
            _CodeGraphCommandEngine._fail(
                "project.source_intelligence_root_unsafe",
                "the project root must be a regular directory",
            )
        try:
            root = project_root.resolve(strict=True)
        except OSError as exc:
            raise ProjectSourceIntelligenceError(
                "project.source_intelligence_root_unavailable",
                "the project root is unavailable",
            ) from exc
        if not root.is_dir() or root.is_symlink():
            _CodeGraphCommandEngine._fail(
                "project.source_intelligence_root_unsafe",
                "the project root must be a regular directory",
            )
        return root

    @staticmethod
    def _require_safe_database(
        root: Path, database: Path, *, allow_missing: bool
    ) -> None:
        index = database.parent
        if index.is_symlink() or (index.exists() and not index.is_dir()):
            _CodeGraphCommandEngine._fail(
                "project.source_intelligence_path_unsafe",
                "the CodeGraph index directory is unsafe",
            )
        for name in ("codegraph.db-wal", "codegraph.db-shm"):
            sidecar = index / name
            if sidecar.exists() or sidecar.is_symlink():
                if sidecar.is_symlink() or not sidecar.is_file():
                    _CodeGraphCommandEngine._fail(
                        "project.source_intelligence_path_unsafe",
                        "the CodeGraph database has an unsafe SQLite sidecar",
                    )
        for name in ("daemon.pid", "daemon.sock"):
            sidecar = index / name
            if sidecar.exists() or sidecar.is_symlink():
                _CodeGraphCommandEngine._fail(
                    "project.source_intelligence_unhealthy",
                    "the CodeGraph database has active daemon sidecars",
                )
        if database.exists() or database.is_symlink():
            if database.is_symlink() or not database.is_file():
                _CodeGraphCommandEngine._fail(
                    "project.source_intelligence_path_unsafe",
                    "the CodeGraph database must be a regular non-symlink file",
                )
            try:
                resolved = database.resolve(strict=True)
            except OSError as exc:
                raise ProjectSourceIntelligenceError(
                    "project.source_intelligence_path_unsafe",
                    "the CodeGraph database is unavailable",
                ) from exc
            if resolved != database or not resolved.is_relative_to(root):
                _CodeGraphCommandEngine._fail(
                    "project.source_intelligence_path_unsafe",
                    "the CodeGraph database escapes the project root",
                )
        elif not allow_missing:
            _CodeGraphCommandEngine._fail(
                "project.source_intelligence_missing",
                "the CodeGraph database is missing; run source-intelligence sync",
            )

    def _source_paths(self, root: Path) -> tuple[str, ...]:
        paths = self._git_visible_paths(root)
        if paths is not None:
            return paths
        result: list[str] = []
        try:
            for directory, names, filenames in os.walk(root, followlinks=False):
                current = Path(directory)
                for name in tuple(names):
                    candidate = current / name
                    if (
                        name in _IGNORED_DIRECTORIES
                        or (current == root and name == self.metadata_directory)
                        or name.startswith(".venv-")
                        or name.startswith("venv-")
                        or name.startswith(".codegraph-")
                    ):
                        names.remove(name)
                    elif candidate.is_symlink():
                        self._fail(
                            "project.source_intelligence_snapshot_unsafe",
                            "the source snapshot contains a directory symlink",
                        )
                for name in filenames:
                    relative = PurePosixPath(*(current / name).relative_to(root).parts)
                    result.append(relative.as_posix())
                    if len(result) > self.maximum_snapshot_files:
                        self._snapshot_limit()
        except OSError as exc:
            raise ProjectSourceIntelligenceError(
                "project.source_intelligence_snapshot_unavailable",
                "the source snapshot inventory is unavailable",
            ) from exc
        return tuple(sorted(result))

    def _git_visible_paths(self, root: Path) -> tuple[str, ...] | None:
        git = shutil.which("git")
        if git is None:
            return None
        tracked = self._run_git(
            root, git, "ls-files", "-z", "--cached", "--recurse-submodules"
        )
        untracked = self._run_git(
            root, git, "ls-files", "-z", "-o", "--exclude-standard"
        )
        deleted = self._run_git(root, git, "ls-files", "-z", "--deleted")
        if tracked is None or untracked is None or deleted is None:
            return None
        deleted_paths = {item for item in deleted.split(b"\0") if item}
        paths: set[str] = set()
        for raw in (tracked + untracked).split(b"\0"):
            if not raw or raw in deleted_paths:
                continue
            try:
                relative = PurePosixPath(os.fsdecode(raw))
            except UnicodeError:
                self._fail(
                    "project.source_intelligence_snapshot_unsafe",
                    "the source snapshot contains a non-portable path",
                )
            if relative.is_absolute() or any(
                part in {"", ".", ".."} for part in relative.parts
            ):
                self._fail(
                    "project.source_intelligence_snapshot_unsafe",
                    "the source snapshot contains an unsafe path",
                )
            if relative.parts[0] in {
                ".codegraph",
                self.metadata_directory,
            } or relative.parts[0].startswith(".codegraph-"):
                continue
            paths.add(relative.as_posix())
            if len(paths) > self.maximum_snapshot_files:
                self._snapshot_limit()
        return tuple(sorted(paths))

    def _run_git(self, root: Path, git: str, *arguments: str) -> bytes | None:
        environment = self._environment()
        environment["GIT_OPTIONAL_LOCKS"] = "0"
        owner = current_native_root_run()
        if owner is not None:
            from literate_ai.adapters.builders._process import run_bounded_process
            from literate_ai.adapters.builders.python import BuildError

            try:
                result = run_bounded_process(
                    (git, "-c", "core.fsmonitor=false", *arguments),
                    cwd=root,
                    environment=environment,
                    timeout_seconds=min(self.timeout_seconds, 30),
                    stdout_limit_bytes=50 * 1024 * 1024,
                    stderr_limit_bytes=_MAXIMUM_COMMAND_OUTPUT_BYTES,
                    error_prefix="project.source_intelligence_git",
                    trace=False,
                    terminate_descendants=True,
                )
            except BuildError:
                # A normal Git refusal can select the bounded filesystem
                # snapshot fallback. Original-run expiry cannot select one.
                owner.require_current()
                return None
            owner.require_current()
            return result.stdout if result.returncode == 0 else None
        try:
            result = subprocess.run(
                (git, "-c", "core.fsmonitor=false", *arguments),
                cwd=root,
                env=environment,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                timeout=min(self.timeout_seconds, 30),
                check=False,
            )
        except (OSError, subprocess.SubprocessError):
            return None
        if result.returncode != 0:
            return None
        if len(result.stdout) > 50 * 1024 * 1024:
            self._snapshot_limit()
        return result.stdout

    def _copy_source_snapshot(
        self, root: Path, shadow: Path, paths: tuple[str, ...], *, _stage=None
    ) -> tuple[tuple[str, tuple[int, int, int, int], str], ...]:
        inventory: list[tuple[str, tuple[int, int, int, int], str]] = []
        total_bytes = 0
        for relative in paths:
            source = root.joinpath(*PurePosixPath(relative).parts)
            try:
                before = source.stat(follow_symlinks=False)
                resolved = source.resolve(strict=True)
            except OSError as exc:
                raise ProjectSourceIntelligenceError(
                    "project.source_intelligence_snapshot_changed",
                    "the source snapshot changed while it was captured",
                ) from exc
            if (
                root not in resolved.parents
                or source.is_symlink()
                or not resolved.is_file()
            ):
                self._fail(
                    "project.source_intelligence_snapshot_unsafe",
                    "the source snapshot contains an unsafe file",
                )
            total_bytes += before.st_size
            if total_bytes > self.maximum_snapshot_bytes:
                self._snapshot_limit()
            destination = shadow.joinpath(*PurePosixPath(relative).parts)
            if _stage is None:
                destination.parent.mkdir(parents=True, exist_ok=True)
            try:
                content = resolved.read_bytes()
                if _stage is None:
                    destination.write_bytes(content)
                else:
                    _stage.write(
                        destination.relative_to(_stage.path).as_posix(), content
                    )
                after = source.stat(follow_symlinks=False)
            except OSError as exc:
                raise ProjectSourceIntelligenceError(
                    "project.source_intelligence_snapshot_changed",
                    "the source snapshot changed while it was captured",
                ) from exc
            identity = "sha256:" + hashlib.sha256(content).hexdigest()
            stable = (before.st_mode, before.st_size, before.st_mtime_ns, before.st_ino)
            if stable != (
                after.st_mode,
                after.st_size,
                after.st_mtime_ns,
                after.st_ino,
            ):
                self._fail(
                    "project.source_intelligence_snapshot_changed",
                    "the source snapshot changed while it was captured",
                )
            inventory.append((relative, stable, identity))
        return tuple(inventory)

    def _require_source_unchanged(
        self,
        root: Path,
        inventory: tuple[tuple[str, tuple[int, int, int, int], str], ...],
    ) -> None:
        if tuple(path for path, _stable, _identity in inventory) != self._source_paths(
            root
        ):
            self._fail(
                "project.source_intelligence_snapshot_changed",
                "the source inventory changed while status was observed",
            )
        for relative, expected_stable, expected_identity in inventory:
            source = root.joinpath(*PurePosixPath(relative).parts)
            try:
                stat = source.stat(follow_symlinks=False)
                content = source.read_bytes()
            except OSError as exc:
                raise ProjectSourceIntelligenceError(
                    "project.source_intelligence_snapshot_changed",
                    "the source snapshot changed while status was observed",
                ) from exc
            stable = (stat.st_mode, stat.st_size, stat.st_mtime_ns, stat.st_ino)
            identity = "sha256:" + hashlib.sha256(content).hexdigest()
            if (
                source.is_symlink()
                or stable != expected_stable
                or identity != expected_identity
            ):
                self._fail(
                    "project.source_intelligence_snapshot_changed",
                    "the source snapshot changed while status was observed",
                )

    @staticmethod
    def _copy_database_snapshot(
        root: Path, source: Path, target: Path, *, _stage=None
    ) -> tuple[str, str]:
        del root
        try:
            source_connection = sqlite3.connect(source.as_uri() + "?mode=ro", uri=True)
            try:
                before_version = source_connection.execute(
                    "PRAGMA data_version"
                ).fetchone()
                with ExitStack() as writers:
                    if _stage is not None:
                        relative = target.relative_to(_stage.path).as_posix()
                        parts = _stage.prepare(relative)
                        access = writers.enter_context(_access(_stage.path))
                        descriptor = access.open(
                            parts,
                            os.O_WRONLY
                            | os.O_CREAT
                            | os.O_EXCL
                            | getattr(os, "O_BINARY", 0),
                        )
                        writers.enter_context(
                            _stage.created(relative, descriptor, access)
                        )
                    target_connection = sqlite3.connect(target)
                    try:
                        source_connection.backup(target_connection)
                    finally:
                        target_connection.close()
                after_version = source_connection.execute(
                    "PRAGMA data_version"
                ).fetchone()
            finally:
                source_connection.close()
            live_identity = _CodeGraphCommandEngine._database_identity(source)
            snapshot = "sha256:" + hashlib.sha256(target.read_bytes()).hexdigest()
        except (OSError, sqlite3.Error) as exc:
            raise ProjectSourceIntelligenceError(
                "project.source_intelligence_unhealthy",
                "the CodeGraph database could not be snapshotted safely",
            ) from exc
        if before_version != after_version:
            _CodeGraphCommandEngine._fail(
                "project.source_intelligence_database_changed",
                "the CodeGraph database changed while it was snapshotted",
            )
        return snapshot, live_identity

    @staticmethod
    def _require_database_unchanged(database: Path, expected_identity: str) -> None:
        try:
            current = _CodeGraphCommandEngine._database_identity(database)
        except OSError as exc:
            raise ProjectSourceIntelligenceError(
                "project.source_intelligence_database_changed",
                "the CodeGraph database changed while status was observed",
            ) from exc
        if current != expected_identity:
            _CodeGraphCommandEngine._fail(
                "project.source_intelligence_database_changed",
                "the CodeGraph database changed while status was observed",
            )

    @staticmethod
    def _database_identity(database: Path) -> str:
        digest = hashlib.sha256()
        for candidate in (
            database,
            database.with_name(database.name + "-wal"),
            database.with_name(database.name + "-shm"),
        ):
            digest.update(candidate.name.encode("utf-8"))
            if not candidate.exists():
                digest.update(b"\0missing")
                continue
            if candidate.is_symlink() or not candidate.is_file():
                _CodeGraphCommandEngine._fail(
                    "project.source_intelligence_path_unsafe",
                    "the CodeGraph database has an unsafe SQLite sidecar",
                )
            digest.update(b"\0present\0")
            if not candidate.name.endswith("-shm"):
                digest.update(candidate.read_bytes())
        return "sha256:" + digest.hexdigest()

    def _status(self, root: Path) -> Mapping[str, object]:
        raw = self._run(root, "status", "--json", str(root))
        try:
            value = json.loads(raw)
        except (UnicodeError, json.JSONDecodeError) as exc:
            raise ProjectSourceIntelligenceError(
                "project.source_intelligence_status_invalid",
                "the CodeGraph status command did not return JSON",
            ) from exc
        if not isinstance(value, dict):
            self._fail(
                "project.source_intelligence_status_invalid",
                "the CodeGraph status command did not return an object",
            )
        return value

    def _validated_snapshot(
        self,
        status: Mapping[str, object],
        *,
        project_path: Path,
        runtime_version: str,
        executable_identity: str,
        database_identity: str,
    ) -> _ProjectIndexSnapshot:
        if status.get("initialized") is not True:
            self._invalid_status("the CodeGraph index is not initialized")
        if status.get("projectPath") != str(project_path):
            self._invalid_status("CodeGraph status names another project root")
        if status.get("indexPath") != str(project_path / self.metadata_directory):
            self._invalid_status("CodeGraph status names another index path")
        if status.get("version") != runtime_version:
            self._fail(
                "project.source_intelligence_version_mismatch",
                "CodeGraph status was produced by another runtime version",
            )
        pending = status.get("pendingChanges")
        if (
            not isinstance(pending, Mapping)
            or set(pending) != {"added", "modified", "removed"}
            or any(type(pending.get(name)) is not int for name in pending)
        ):
            self._invalid_status("CodeGraph pending-change status is invalid")
        if any(pending.get(name) != 0 for name in pending):
            self._fail(
                "project.source_intelligence_stale",
                "the CodeGraph index has pending source changes",
            )
        if status.get("worktreeMismatch") is not None:
            self._fail(
                "project.source_intelligence_stale",
                "the CodeGraph index reports worktree drift",
            )
        counts: list[int] = []
        for field in ("fileCount", "nodeCount", "edgeCount"):
            value = status.get(field)
            if type(value) is not int or value < 0:
                self._invalid_status(f"CodeGraph {field} is invalid")
            counts.append(value)
        metadata = status.get("index")
        if not isinstance(metadata, Mapping):
            self._invalid_status("CodeGraph status has no index metadata")
        extraction = metadata.get("builtWithExtractionVersion")
        current_extraction = metadata.get("currentExtractionVersion")
        built_with = metadata.get("builtWithVersion")
        if counts[0] == 0:
            valid = (
                counts[1] == 0
                and counts[2] == 0
                and built_with is None
                and extraction is None
            )
        else:
            valid = (
                built_with == runtime_version
                and type(extraction) is int
                and extraction >= 0
                and extraction == current_extraction
            )
        if not valid or metadata.get("reindexRecommended") is not False:
            self._fail(
                "project.source_intelligence_unhealthy",
                "the CodeGraph index requires a compatible full rebuild",
            )
        return _ProjectIndexSnapshot(
            runtime_version,
            executable_identity,
            counts[0],
            counts[1],
            counts[2],
            built_with if isinstance(built_with, str) else None,
            extraction if type(extraction) is int else None,
            database_identity,
        )

    def _run(self, cwd: Path, *arguments: str) -> str:
        executable = self._require_executable()
        expected_identity = self._require_executable_identity()
        owner = current_native_root_run()
        if owner is not None:
            return self._run_in_native_root_run(
                owner, executable, expected_identity, cwd, *arguments
            )
        stdout = bytearray()
        stderr = bytearray()
        exceeded = threading.Event()
        ownership = create_process_tree_ownership()
        try:
            process = subprocess.Popen(
                (str(executable), *arguments),
                cwd=cwd,
                env=self._environment(),
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                **ownership.popen_options,
            )
        except OSError as exc:
            ownership.release()
            raise ProjectSourceIntelligenceError(
                "project.source_intelligence_command_unavailable",
                "the configured CodeGraph command is unavailable or unusable",
            ) from exc
        ownership.bind(process.pid)

        def drain(stream, target: bytearray) -> None:
            try:
                while chunk := stream.read(64 * 1024):
                    if len(target) + len(chunk) > _MAXIMUM_COMMAND_OUTPUT_BYTES:
                        if not exceeded.is_set():
                            exceeded.set()
                            self._terminate_process_tree(process, ownership)
                        return
                    target.extend(chunk)
            finally:
                stream.close()

        assert process.stdout is not None
        assert process.stderr is not None
        threads = (
            threading.Thread(target=drain, args=(process.stdout, stdout), daemon=True),
            threading.Thread(target=drain, args=(process.stderr, stderr), daemon=True),
        )
        for thread in threads:
            thread.start()
        try:
            returncode = process.wait(timeout=self.timeout_seconds)
        except subprocess.TimeoutExpired as exc:
            self._terminate_process_tree(process, ownership)
            process.wait(timeout=5)
            for thread in threads:
                thread.join(timeout=5)
            ownership.release()
            raise ProjectSourceIntelligenceError(
                "project.source_intelligence_command_timeout",
                f"the CodeGraph {arguments[0]} command exceeded its timeout",
            ) from exc
        for thread in threads:
            thread.join(timeout=5)
        if any(thread.is_alive() for thread in threads):
            self._terminate_process_tree(process, ownership)
            ownership.release()
            self._fail(
                "project.source_intelligence_command_termination_failed",
                "the CodeGraph command retained output streams after termination",
            )
        if exceeded.is_set():
            ownership.release()
            self._fail(
                "project.source_intelligence_command_output_limit",
                "the CodeGraph command exceeded its output limit",
            )
        try:
            output = stdout.decode("utf-8", errors="strict")
            stderr.decode("utf-8", errors="strict")
        except UnicodeError as exc:
            ownership.release()
            raise ProjectSourceIntelligenceError(
                "project.source_intelligence_command_output_invalid",
                "the CodeGraph command returned non-UTF-8 output",
            ) from exc
        if returncode != 0:
            ownership.release()
            self._fail(
                "project.source_intelligence_unhealthy",
                f"the CodeGraph {arguments[0]} command failed",
            )
        if self._require_executable_identity() != expected_identity:
            ownership.release()
            self._fail(
                "project.source_intelligence_command_changed",
                "the CodeGraph executable changed during use",
            )
        ownership.release()
        return output

    def _run_in_native_root_run(
        self, owner, executable, expected_identity, cwd: Path, *arguments: str
    ) -> str:
        """Use the original run's bounded process owner for indexed commands."""
        from literate_ai.adapters.builders._process import run_bounded_process
        from literate_ai.adapters.builders.python import BuildError

        try:
            result = run_bounded_process(
                (str(executable), *arguments),
                cwd=cwd,
                environment=self._environment(),
                timeout_seconds=self.timeout_seconds,
                stdout_limit_bytes=_MAXIMUM_COMMAND_OUTPUT_BYTES,
                stderr_limit_bytes=_MAXIMUM_COMMAND_OUTPUT_BYTES,
                error_prefix="project.source_intelligence_command",
                trace=False,
                terminate_descendants=True,
            )
        except BuildError as exc:
            owner.require_current()
            if exc.code.endswith("_timeout"):
                code = "project.source_intelligence_command_timeout"
            elif exc.code.endswith("_output_limit"):
                code = "project.source_intelligence_command_output_limit"
            else:
                code = "project.source_intelligence_command_unavailable"
            raise ProjectSourceIntelligenceError(
                code, "The bounded CodeGraph command could not complete"
            ) from exc
        owner.require_current()
        try:
            output = result.stdout.decode("utf-8", errors="strict")
            result.stderr.decode("utf-8", errors="strict")
        except UnicodeError as exc:
            raise ProjectSourceIntelligenceError(
                "project.source_intelligence_command_output_invalid",
                "the CodeGraph command returned non-UTF-8 output",
            ) from exc
        if result.returncode != 0:
            self._fail(
                "project.source_intelligence_unhealthy",
                f"the CodeGraph {arguments[0]} command failed",
            )
        if self._require_executable_identity() != expected_identity:
            self._fail(
                "project.source_intelligence_command_changed",
                "the CodeGraph executable changed during use",
            )
        owner.require_current()
        return output

    @staticmethod
    def _terminate_process_tree(
        process: subprocess.Popen[bytes], ownership: ProcessTreeOwnership | None = None
    ) -> None:
        terminate_process_tree(process, ownership=ownership)

    def _require_executable(self) -> Path:
        if self._executable is None:
            candidate = shutil.which(self.binary)
            if candidate is None:
                self._fail(
                    "project.source_intelligence_command_unavailable",
                    "the configured CodeGraph command is unavailable or unusable",
                )
            try:
                executable = Path(candidate).resolve(strict=True)
            except OSError as exc:
                raise ProjectSourceIntelligenceError(
                    "project.source_intelligence_command_unavailable",
                    "the configured CodeGraph command is unavailable or unusable",
                ) from exc
            if not executable.is_file() or not os.access(executable, os.X_OK):
                self._fail(
                    "project.source_intelligence_command_unavailable",
                    "the configured CodeGraph command is not a regular executable",
                )
            self._executable = executable
            try:
                self._executable_identity = (
                    "sha256:" + hashlib.sha256(executable.read_bytes()).hexdigest()
                )
            except OSError as exc:
                raise ProjectSourceIntelligenceError(
                    "project.source_intelligence_command_unavailable",
                    "the configured CodeGraph command is unavailable or unusable",
                ) from exc
        return self._executable

    def _require_executable_identity(self) -> str:
        executable = self._require_executable()
        assert self._executable_identity is not None
        try:
            current = "sha256:" + hashlib.sha256(executable.read_bytes()).hexdigest()
        except OSError as exc:
            raise ProjectSourceIntelligenceError(
                "project.source_intelligence_command_unavailable",
                "the configured CodeGraph command became unavailable",
            ) from exc
        if current != self._executable_identity:
            self._fail(
                "project.source_intelligence_command_changed",
                "the CodeGraph executable changed during use",
            )
        return current

    def _environment(self) -> dict[str, str]:
        environment = {
            key: os.environ[key] for key in _ENVIRONMENT_KEYS if key in os.environ
        }
        environment.update(
            {
                "CODEGRAPH_NO_DAEMON": "1",
                "LC_ALL": "C.UTF-8",
                "NO_COLOR": "1",
            }
        )
        if self.metadata_directory == "litai":
            environment.update(
                {
                    "CODEGRAPH_DIR": "litai",
                    "DO_NOT_TRACK": "1",
                    "CODEGRAPH_TELEMETRY": "0",
                }
            )
        return environment

    @staticmethod
    def _snapshot_limit() -> None:
        _CodeGraphCommandEngine._fail(
            "project.source_intelligence_snapshot_limit",
            "the project source snapshot exceeded its configured limit",
        )

    @staticmethod
    def _invalid_status(message: str) -> None:
        _CodeGraphCommandEngine._fail(
            "project.source_intelligence_status_invalid", message
        )

    @staticmethod
    def _fail(code: str, message: str) -> None:
        raise ProjectSourceIntelligenceError(code, message)


class CodeGraphProjectSourceIntelligence:
    """Apply project policy around one explicitly selected external provider."""

    def __init__(
        self,
        policy: ProjectSourceIntelligencePolicy,
        *,
        binary: str | None = None,
        engine: _ProjectIndexEngine | None = None,
        timeout_seconds: int = 600,
    ) -> None:
        if policy.provider_id != "codegraph-cli":
            raise ProjectSourceIntelligenceError(
                "project.source_intelligence_provider_unsupported",
                "the configured project source-intelligence provider is unsupported",
            )
        if policy.artifact_path not in {
            ".codegraph/codegraph.db",
            "litai/codegraph.db",
        }:
            raise ProjectSourceIntelligenceError(
                "project.source_intelligence_path_unsupported",
                "CodeGraph project intelligence must use .codegraph/codegraph.db",
            )
        contained = policy.artifact_path == "litai/codegraph.db"
        if contained and SemanticVersion.parse(
            policy.minimum_version
        ) < SemanticVersion.parse("1.6.0"):
            raise ProjectSourceIntelligenceError(
                "project.source_intelligence_version_unsupported",
                "contained CodeGraph requires minimum_version at least 1.6.0",
            )
        if engine is not None and binary is not None:
            raise ValueError("inject either a source-index engine or binary, not both")
        command = binary or policy.command
        if not command:
            raise ValueError("source-index command must not be empty")
        self.policy = policy
        self.engine = engine or _CodeGraphCommandEngine(
            command,
            timeout_seconds=timeout_seconds,
            **({"metadata_directory": "litai"} if contained else {}),
        )

    def probe(self, working_directory: Path) -> str:
        runtime_version, _identity = self.engine.preflight(working_directory)
        return self._validated_version(runtime_version)

    def check(self, project_root: Path) -> dict[str, object]:
        return self._inspect(project_root, synchronize=False)

    def sync(self, project_root: Path) -> dict[str, object]:
        return self._inspect(project_root, synchronize=True)

    def _inspect(self, project_root: Path, *, synchronize: bool) -> dict[str, object]:
        if self.policy.artifact_path == "litai/codegraph.db":
            from literate_ai.projects import ProjectConfigurationStore

            store = ProjectConfigurationStore(project_root)
            original = store.read()
            context = store.context(project_root)
            policy, engine = self.policy, self.engine
            if (
                original.definition.source_intelligence != policy
                or context.framework_root != context.root / "litai"
            ):
                raise ProjectSourceIntelligenceError(
                    "project.source_intelligence_context_changed",
                    "current declared application/framework CodeGraph policy required",
                )
            preflight, capture = engine.preflight, engine.capture

            def require_current():
                current = store.read()
                if (
                    self.engine is not engine
                    or self.policy is not policy
                    or (
                        type(engine) is _CodeGraphCommandEngine
                        and engine.metadata_directory != "litai"
                    )
                    or current.content != original.content
                    or current.directory_binding != original.directory_binding
                    or store.context(project_root) != context
                ):
                    raise ProjectSourceIntelligenceError(
                        "project.source_intelligence_context_changed",
                        "original selected CodeGraph context changed",
                    )

            require_current()
            preflight_version, _identity = preflight(project_root)
            require_current()
            self._validated_version(preflight_version)
            snapshot = capture(project_root, synchronize=synchronize)
            require_current()
        else:
            preflight_version, _identity = self.engine.preflight(project_root)
            self._validated_version(preflight_version)
            snapshot = self.engine.capture(project_root, synchronize=synchronize)
        runtime_version = self._validated_version(snapshot.runtime_version)
        return {
            "schema": "literate-ai/project-source-intelligence-status@1",
            "state": "current",
            "provider_id": self.policy.provider_id,
            "runtime_version": runtime_version,
            "minimum_version": self.policy.minimum_version,
            "artifact_path": self.policy.artifact_path,
            "file_count": snapshot.file_count,
            "node_count": snapshot.node_count,
            "edge_count": snapshot.edge_count,
            "built_with_version": snapshot.built_with_version,
            "extraction_version": snapshot.extraction_version,
            "database_identity": snapshot.database_identity,
            "executable_identity": snapshot.executable_identity,
        }

    def _validated_version(self, value: str) -> str:
        try:
            runtime = SemanticVersion.parse(value)
            assert self.policy.minimum_version is not None
            minimum = SemanticVersion.parse(self.policy.minimum_version)
        except ValueError as exc:
            raise ProjectSourceIntelligenceError(
                "project.source_intelligence_version_invalid",
                "the CodeGraph command did not report canonical semantic versioning",
            ) from exc
        if str(runtime) != value or runtime < minimum:
            raise ProjectSourceIntelligenceError(
                "project.source_intelligence_version_unsupported",
                "the CodeGraph command is older than the configured minimum version",
            )
        return value


def require_lifecycle_project_index(
    project_root: Path,
    policy: ProjectSourceIntelligencePolicy,
    *,
    stage: SourceIntelligenceStage = SourceIntelligenceStage.PROJECT_MAINTENANCE,
    synchronize: bool = True,
) -> dict[str, object]:
    """Bind project source-intelligence evidence before an effectful lifecycle phase."""

    mode = policy.mode_for(stage)
    if policy.provider_id == "none" or mode is SourceIntelligenceMode.OFF:
        return _disabled_lifecycle_index(policy)
    if policy.provider_id != "codegraph-cli":
        if mode is SourceIntelligenceMode.REQUIRED:
            raise ProjectSourceIntelligenceError(
                "project.source_intelligence_lifecycle_required",
                "required project source intelligence selected an unsupported provider",
            )
        return _unavailable_lifecycle_index(
            policy, stage, "project.source_intelligence_provider_unsupported"
        )
    provider = CodeGraphProjectSourceIntelligence(policy)
    try:
        return (
            provider.sync(project_root) if synchronize else provider.check(project_root)
        )
    except ProjectSourceIntelligenceError as exc:
        if mode is SourceIntelligenceMode.REQUIRED:
            raise
        return _unavailable_lifecycle_index(policy, stage, exc.code)


def _unavailable_lifecycle_index(
    policy: ProjectSourceIntelligencePolicy,
    stage: SourceIntelligenceStage,
    reason_code: str,
) -> dict[str, object]:
    identity = canonical_identity(
        {
            "schema": "literate-ai/project-source-intelligence-status@1",
            "state": "unavailable",
            "provider_id": policy.provider_id,
            "stage": stage.value,
            "reason_code": reason_code,
        }
    )
    return {
        "schema": "literate-ai/project-source-intelligence-status@1",
        "state": "unavailable",
        "provider_id": policy.provider_id,
        "runtime_version": None,
        "minimum_version": policy.minimum_version,
        "artifact_path": policy.artifact_path,
        "file_count": 0,
        "node_count": 0,
        "edge_count": 0,
        "built_with_version": None,
        "extraction_version": None,
        "database_identity": identity.uri,
        "executable_identity": identity.uri,
        "reason_code": reason_code,
        "stage": stage.value,
    }


def _disabled_lifecycle_index(
    policy: ProjectSourceIntelligencePolicy,
) -> dict[str, object]:
    identity = canonical_identity(
        {
            "schema": "literate-ai/project-source-intelligence-status@1",
            "state": "off",
            "provider_id": policy.provider_id,
        }
    )
    return {
        "schema": "literate-ai/project-source-intelligence-status@1",
        "state": "off",
        "provider_id": policy.provider_id,
        "runtime_version": None,
        "minimum_version": policy.minimum_version,
        "artifact_path": policy.artifact_path,
        "file_count": 0,
        "node_count": 0,
        "edge_count": 0,
        "built_with_version": None,
        "extraction_version": None,
        "database_identity": identity.uri,
        "executable_identity": identity.uri,
    }


__all__ = [
    "CodeGraphProjectSourceIntelligence",
    "ProjectSourceIntelligenceError",
    "hold_codegraph_writer_gate",
    "require_lifecycle_project_index",
]

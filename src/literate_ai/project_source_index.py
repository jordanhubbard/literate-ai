"""Bounded opt-in project source-intelligence observation."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import sqlite3
import stat
import subprocess
import tempfile
import threading
import weakref
from collections.abc import Mapping
from contextlib import ExitStack, contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import NoReturn, Protocol

from literate_ai._cache_lock import CacheLockError
from literate_ai._filesystem import UnsafeFilesystemPathError
from literate_ai.adapters._processes import (
    ProcessTreeOwnership,
    create_process_tree_ownership,
    terminate_process_tree,
)
from literate_ai.adapters.evidence_files import _access
from literate_ai.adapters.evidence_staging import (
    EvidenceStageRewriteRefused,
    EvidenceStagingError,
)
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


# --------------------------------------------------------------------------
# PROJECT-LAYOUT-001 C2: REQUIRED project-maintenance source intelligence
# inside one reviewed ``litai update`` envelope.
#
# Delegation: the containment update's validators run under strict read-only
# authority and never invoke the provider. A REQUIRED policy is then
# DELEGATED to the registered source-intelligence owner step, never silently
# downgraded. A delegation is an ISSUED object (registry-backed; constructing,
# copying or re-binding one refuses typed), with a MANDATORY project root:
#
# - planning OFFER (``binding is None``): issued by the composer for the
#   registered owner step; each validator/gate that reads a required policy
#   CLAIMS it with the policy identity; the composer then requires the owner
#   step's reviewed ``source-index`` row to bind exactly those claims;
# - apply BINDING: issued only from the re-planned, identity-checked update
#   plan's ONE ``source-index`` row (owner, owner plan identity, effect,
#   policy identity) of the registered owner step.
#
# A claim under an unissued, foreign-root or mismatched delegation refuses
# typed (``project.source_intelligence_delegation_invalid``); with no active
# delegation the owner's ordinary refusal stands.

_DELEGATION: ContextVar[object | None] = ContextVar(
    "litai_source_intelligence_delegation", default=None
)
_ISSUED_DELEGATIONS: weakref.WeakKeyDictionary = weakref.WeakKeyDictionary()


def source_intelligence_policy_identity(policy: ProjectSourceIntelligencePolicy) -> str:
    """The delegated decision's policy identity: provider, command, version
    floor and the PROJECT-MAINTENANCE mode. ``artifact_path`` is excluded on
    purpose: the metadata owner rewrites the legacy coordinate to the
    contained ``litai/codegraph.db``; the owner step binds that target in its
    own effect row and the contained provider refuses any other one."""
    return canonical_identity(
        {
            "provider_id": policy.provider_id,
            "command": policy.command,
            "minimum_version": policy.minimum_version,
            "mode": policy.mode_for(SourceIntelligenceStage.PROJECT_MAINTENANCE).value,
        }
    ).uri


def _delegation_invalid(message: str) -> NoReturn:
    raise ProjectSourceIntelligenceError(
        "project.source_intelligence_delegation_invalid", message
    )


class SourceIntelligenceDelegation:
    """One update's ISSUED delegation of REQUIRED source intelligence to its
    registered owner step (see the section comment). Never constructed."""

    __slots__ = ("root", "binding", "owner_plan_identity", "claims", "__weakref__")

    def __init__(self, *_args, **_kwargs):
        raise TypeError("a source-intelligence delegation is issued, not constructed")

    def _require_issued(self) -> None:
        issued = _ISSUED_DELEGATIONS.get(self)
        if issued is None or issued != (
            self.root,
            self.binding,
            self.owner_plan_identity,
        ):
            _delegation_invalid("the active delegation was not issued for this update")

    def claim(self, policy: ProjectSourceIntelligencePolicy) -> bool:
        self._require_issued()
        identity = source_intelligence_policy_identity(policy)
        if self.binding is not None and identity != self.binding:
            _delegation_invalid(
                "the required policy differs from the reviewed owner step's binding"
            )
        self.claims.append(identity)
        return True


@contextmanager
def issue_source_intelligence_delegation(*custody, **unexpected):
    """Issue and activate one delegation from ORIGINAL composer custody only
    (positional; any keyword or caller-supplied root/policy/owner refuses
    typed): ``(planning,)`` - the composer's LIVE ``PlanningCustody`` whose
    last selected step is a registered source-intelligence owner (planning
    offer); or ``(issued, bound_plan)`` - the composer's ``IssuedUpdatePlan``
    and the very ``StepPlan`` object of its registered owner carrying the ONE
    ``source-index`` effect (apply binding). The root, policy identity and
    owner plan identity are DERIVED from that custody by the owner step
    module's verifier, never accepted from the caller."""
    if unexpected or len(custody) not in (1, 2):
        _delegation_invalid("a delegation is issued only from composer custody")
    from literate_ai.adapters.project_layout_planning import ProjectLayoutPlanError
    from literate_ai.adapters.project_layout_source_intelligence_step import (
        verify_delegation_custody,
    )

    try:
        resolved, binding, owner_plan_identity = verify_delegation_custody(*custody)
    except ProjectLayoutPlanError as exc:
        _delegation_invalid(exc.message)
    delegation = object.__new__(SourceIntelligenceDelegation)
    delegation.root = resolved
    delegation.binding = binding
    delegation.owner_plan_identity = owner_plan_identity
    delegation.claims = []
    _ISSUED_DELEGATIONS[delegation] = (resolved, binding, owner_plan_identity)
    token = _DELEGATION.set(delegation)
    try:
        yield delegation
    finally:
        _DELEGATION.reset(token)
        _ISSUED_DELEGATIONS.pop(delegation, None)


def claim_source_intelligence_delegation(
    policy: ProjectSourceIntelligencePolicy, root: Path
) -> bool:
    """Whether REQUIRED ``policy`` of the project at ``root`` (mandatory) is
    delegated to the update's owner step. No active delegation: False (the
    caller's ordinary refusal). An active delegation that is unissued, names
    another root or binds another policy: typed refusal."""
    delegation = _DELEGATION.get()
    if delegation is None:
        return False
    if root is None:
        _delegation_invalid("a delegation claim names its project root")
    if policy.mode_for(SourceIntelligenceStage.PROJECT_MAINTENANCE) is not (
        SourceIntelligenceMode.REQUIRED
    ):
        return False
    if type(delegation) is not SourceIntelligenceDelegation:
        _delegation_invalid("the active delegation is not an issued delegation")
    delegation._require_issued()
    if Path(root).resolve(strict=True) != delegation.root:
        _delegation_invalid("the active delegation belongs to another project")
    return delegation.claim(policy)


@dataclass(frozen=True, slots=True)
class StagedSourceIndex:
    """A database built in owned staging, never at the live root."""

    path: Path
    identity: str
    runtime_version: str
    executable_identity: str
    operation: str
    file_count: int
    node_count: int
    edge_count: int
    inventory_identity: str
    shadow_node: tuple | None
    sealed_node: tuple | None = None
    held_fd: int | None = None
    run: dict | None = None


# Owned staging, DESCRIPTOR-BOUND (Codex counters c2-owned-cleanup-counter.py
# and c2-cleanup-final-rmdir-counter.py): every write of this owner inside its
# stage happens relative to a held directory descriptor whose node was
# verified BEFORE the operation; no path is re-resolved above a held
# descriptor. The stage itself is an area of core-15's held witnessed
# journal (``hold_witnessed_staging``). Under the closed provider broker
# (ADR 0082) there is NO shadow project and NO host scratch: the provider's
# inputs are sealed memfds and its outputs broker-held memfds; the
# user/mount-namespace isolation (refuted by Codex's namespace counters) is
# RETIRED.

_DIRECTORY_FLAGS = (
    os.O_RDONLY
    | getattr(os, "O_DIRECTORY", 0)
    | getattr(os, "O_NOFOLLOW", 0)
    | getattr(os, "O_CLOEXEC", 0)
)
_CREATE_FLAGS = (
    os.O_WRONLY
    | os.O_CREAT
    | os.O_EXCL
    | getattr(os, "O_NOFOLLOW", 0)
    | getattr(os, "O_CLOEXEC", 0)
    | getattr(os, "O_BINARY", 0)
)


def _staging_refused(message: str) -> NoReturn:
    raise ProjectSourceIntelligenceError(
        "project.source_intelligence_snapshot_unsafe", message
    )


def _open_bound_directory(parent_fd: int | None, name, node) -> int:
    """Open ``name`` (relative to ``parent_fd``, or an absolute path) as a
    directory without following links and require its node BEFORE use."""
    try:
        descriptor = os.open(name, _DIRECTORY_FLAGS, dir_fd=parent_fd)
    except OSError as exc:
        raise ProjectSourceIntelligenceError(
            "project.source_intelligence_snapshot_unsafe",
            "an owned source-index staging directory is unavailable",
        ) from exc
    opened = os.fstat(descriptor)
    if not stat.S_ISDIR(opened.st_mode) or (opened.st_dev, opened.st_ino) != tuple(
        node[:2]
    ):
        os.close(descriptor)
        _staging_refused("an owned source-index staging directory was replaced")
    return descriptor


def _require_named(parent_fd: int, name: str, descriptor: int) -> None:
    try:
        named = os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
    except FileNotFoundError:
        _staging_refused("an owned staging node left its held parent")
    opened = os.fstat(descriptor)
    if (named.st_dev, named.st_ino) != (opened.st_dev, opened.st_ino):
        _staging_refused("an owned staging name no longer names the held node")


def _write_held_file(
    parent_fd: int, name: str, content: bytes, mode: int = 0o600
) -> tuple[int, int]:
    descriptor = os.open(name, _CREATE_FLAGS, 0o600, dir_fd=parent_fd)
    try:
        if mode != 0o600:
            os.fchmod(descriptor, mode)  # through the creating descriptor
        view = memoryview(content)
        while view:
            view = view[os.write(descriptor, view) :]
        os.fsync(descriptor)
        _require_named(parent_fd, name, descriptor)
        opened = os.fstat(descriptor)
        return opened.st_dev, opened.st_ino
    finally:
        os.close(descriptor)


def _write_held_exact(
    parent_fd: int, name: str, content: bytes, mode: int
) -> tuple[tuple[int, int], int]:
    """Create ``name`` exclusively relative to the held parent, write EXACTLY
    (short writes looped), fsync, READ BACK the whole file through the
    creating descriptor and require it equal ``content``; return the node and
    a HELD read-only descriptor of that node (bound by node)."""
    flags = os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
    descriptor = os.open(name, flags, 0o600, dir_fd=parent_fd)
    try:
        if mode != 0o600:
            os.fchmod(descriptor, mode)
        view = memoryview(content)
        while view:
            written = os.write(descriptor, view)
            if written <= 0:
                _staging_refused("the sealed output could not be written exactly")
            view = view[written:]
        os.fsync(descriptor)
        chunks, offset = [], 0
        while True:
            chunk = os.pread(descriptor, 1 << 20, offset)
            if not chunk:
                break
            chunks.append(chunk)
            offset += len(chunk)
        if b"".join(chunks) != content:
            _staging_refused("the sealed output reads back differently")
        _require_named(parent_fd, name, descriptor)
        opened = os.fstat(descriptor)
        held = os.open(
            name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent_fd
        )
        status = os.fstat(held)
        if (status.st_dev, status.st_ino) != (opened.st_dev, opened.st_ino):
            os.close(held)
            _staging_refused("the sealed output name no longer names the written node")
        return (opened.st_dev, opened.st_ino), held
    finally:
        os.close(descriptor)


# The exact sibling entries SQLite itself creates and removes while the
# unmodified provider's ``status`` holds the staged database open.
_SQLITE_STATUS_TRANSIENTS = (
    "codegraph.db-journal",
    "codegraph.db-wal",
    "codegraph.db-shm",
)
# Header fields a journal-mode transition commit writes: the read/write
# format versions (18, 19), the file change counter (24..27), the
# version-valid-for number (92..95) and SQLITE_VERSION_NUMBER (96..99).
_SQLITE_TRANSITION_OFFSETS = frozenset((18, 19, *range(24, 28), *range(92, 100)))


def _sqlite_journal_mode_transition(before: bytes, after: bytes) -> bool:
    """True only for SQLite's own rollback-to-WAL journal-mode transition of
    the same database: equal size, identical bytes outside the header fields
    that commit writes, the WAL format versions (2, 2), and the
    version-valid-for number equal to the new change counter. Every page,
    including the rest of page 1, is unchanged."""
    if len(before) != len(after) or len(after) < 100:
        return False
    if before[:16] != b"SQLite format 3\x00" or after[:16] != before[:16]:
        return False
    if before[18:20] not in (b"\x01\x01", b"\x02\x02") or after[18:20] != b"\x02\x02":
        return False
    if after[24:28] != after[92:96]:
        return False
    changed = (index for index in range(100) if before[index] != after[index])
    if any(index not in _SQLITE_TRANSITION_OFFSETS for index in changed):
        return False
    return before[100:] == after[100:]


_BROKER_PROJECT = "/proj"
_BROKER_DATA = "/proj/litai"
_BROKER_OUTPUTS = (
    "codegraph.db",
    "codegraph.db-wal",
    "codegraph.db-shm",
    "codegraph.db-journal",
    "codegraph.lock",
    ".gitignore",
)


def read_finite(
    path,
    *,
    limit: int,
    code: str,
    deadline=None,
    expected: tuple | None = None,
    chunk: int = 1 << 20,
) -> bytes:
    """The finite held-descriptor reader (core-15 discipline; Codex counter
    codex-c2-source-snapshot-fifo-deadline-counter): open NON-BLOCKING and
    NO-FOLLOW (a FIFO or device swapped in can never block), require a
    regular file and, when given, the ORIGINAL observation
    ``(dev, ino, size)``; read EXACTLY the observed size in bounded chunks,
    each charged to ``deadline``; a 1-byte growth probe must see EOF; a
    closing fstat must equal the opening one. Anything else refuses ``code``.

    WINDOWS SEAM (unqualified; no native Windows run): there is no O_NOFOLLOW
    or O_NONBLOCK, and no filesystem FIFO is reachable by a regular path. The
    final component is observed first with ``stat_is_link_or_reparse`` (a
    symlink, junction or any reparse point refuses) and the opened file's
    identity must equal that observation."""
    windows = os.name == "nt"
    if windows:  # pragma: no cover - exercised on Windows only
        flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOINHERIT", 0)
    else:
        flags = (
            os.O_RDONLY
            | os.O_NOFOLLOW
            | os.O_NONBLOCK
            | os.O_CLOEXEC
            | getattr(os, "O_BINARY", 0)
        )
    if deadline is not None:
        # BEFORE the open (Codex counter codex-c2-empty-input-expiry-counter):
        # an expired budget never opens, and a zero-size input cannot succeed.
        deadline.require("bounded input open")
    observed = None
    if windows:  # pragma: no cover - exercised on Windows only
        from literate_ai._filesystem import stat_is_link_or_reparse

        try:
            observed = os.lstat(path)
        except OSError as exc:
            raise ProjectSourceIntelligenceError(
                code, f"a bounded input is unavailable: {path}"
            ) from exc
        if stat_is_link_or_reparse(observed) or not stat.S_ISREG(observed.st_mode):
            raise ProjectSourceIntelligenceError(
                code, f"a bounded input is a link or reparse point: {path}"
            )
    try:
        descriptor = os.open(path, flags)
    except OSError as exc:
        raise ProjectSourceIntelligenceError(
            code, f"a bounded input is unavailable: {path}"
        ) from exc
    try:
        opened = os.fstat(descriptor)
        if not stat.S_ISREG(opened.st_mode):
            raise ProjectSourceIntelligenceError(
                code, f"a bounded input is not a regular file: {path}"
            )
        if observed is not None and (opened.st_dev, opened.st_ino) != (
            observed.st_dev,
            observed.st_ino,
        ):  # pragma: no cover - Windows only
            raise ProjectSourceIntelligenceError(
                code, f"a bounded input was substituted: {path}"
            )
        if expected is not None and (
            opened.st_dev,
            opened.st_ino,
            opened.st_size,
        ) != tuple(expected):
            raise ProjectSourceIntelligenceError(
                code, f"a bounded input was substituted: {path}"
            )
        size = opened.st_size
        if size > limit:
            raise ProjectSourceIntelligenceError(
                "project.source_intelligence_snapshot_limit",
                "a bounded input exceeded its configured limit",
            )
        chunks, read = [], 0
        while read < size:
            if deadline is not None:
                deadline.require("bounded input read")
            try:
                data = os.read(descriptor, min(chunk, size - read))
            except BlockingIOError as exc:
                raise ProjectSourceIntelligenceError(
                    code, f"a bounded input would block: {path}"
                ) from exc
            if not data:
                raise ProjectSourceIntelligenceError(
                    code, f"a bounded input shrank while read: {path}"
                )
            chunks.append(data)
            read += len(data)
        if deadline is not None:
            deadline.require("bounded input growth probe")
        try:
            grown = os.read(descriptor, 1)
        except BlockingIOError:
            grown = b"?"
        closing = os.fstat(descriptor)
        if grown or (closing.st_size, closing.st_mtime_ns, closing.st_ino) != (
            opened.st_size,
            opened.st_mtime_ns,
            opened.st_ino,
        ):
            raise ProjectSourceIntelligenceError(
                code, f"a bounded input changed while read: {path}"
            )
        if deadline is not None:
            deadline.require("bounded input return")
        return b"".join(chunks)
    finally:
        os.close(descriptor)


def _read_regular_file(
    path: Path, *, deadline=None, limit: int = _MAXIMUM_SNAPSHOT_BYTES
) -> bytes:
    """Bytes of a direct regular file (the live database pre-image) through
    the finite non-blocking reader."""
    return read_finite(
        path,
        limit=limit,
        code="project.source_intelligence_database_changed",
        deadline=deadline,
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
        self._binding = None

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
            status = self._status_in_custody(shadow, shadow_index, stage)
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

    def identify(self, working_directory: Path) -> tuple[str, str]:
        """``--version`` and the executable's identity WITHOUT the contained
        context guard: the update plans before the project is contained. It
        runs no index command and writes nothing."""
        version = self._run(working_directory, "--version").strip()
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

    def provider_binding(self, deadline):
        """The case C binding derived from the configured command (case A,
        identity only; ``source_intelligence_binding``), freshly, under the
        caller's ONE original ``deadline`` (required; never cached)."""
        from literate_ai.source_intelligence_binding import derive_case_c

        if deadline is None:
            raise ValueError("the binding requires the operation's original deadline")
        return derive_case_c(self.binary, deadline=deadline)

    @staticmethod
    def _case_c_environment() -> dict[str, str]:
        """C2's environment WITHOUT PATH (no executable search path, no git)
        plus the reviewed knobs; HOME/TMPDIR are virtual keys."""
        return {
            "CODEGRAPH_NO_DAEMON": "1",
            "LC_ALL": "C.UTF-8",
            "NO_COLOR": "1",
            "CODEGRAPH_DIR": "litai",
            "DO_NOT_TRACK": "1",
            "CODEGRAPH_TELEMETRY": "0",
            "CODEGRAPH_NO_WATCHDOG": "1",
            "NODE_DISABLE_COMPILE_CACHE": "1",
            "CODEGRAPH_NO_DOWNLOAD": "1",
            "HOME": "/home",
            "TMPDIR": "/tmp",
            "CODEGRAPH_HOST_PPID": str(os.getpid()),
        }

    def check_published(
        self,
        project_root: Path,
        stage: Path,
        *,
        stage_node,
        expected: str,
        deadline,
        expected_binding: str,
        require_live=lambda: None,
    ) -> StagedSourceIndex:
        """The REQUIRED maintenance check of the PUBLISHED database under the
        closed broker: the live source and the published bytes (``expected``)
        are sealed, the provider's ``status`` must report them current, the
        database must be unchanged and the live source unchanged."""
        return self.build_staged(
            project_root,
            stage,
            stage_node=stage_node,
            expected_before=expected,
            deadline=deadline,
            expected_binding=expected_binding,
            require_live=require_live,
            _check_only=True,
        )

    def build_staged(
        self,
        project_root: Path,
        stage: Path,
        *,
        stage_node,
        expected_before: str | None,
        deadline,
        expected_binding: str,
        require_live=lambda: None,
        sealed_mode: int = 0o644,
        _check_only: bool = False,
    ) -> StagedSourceIndex:
        """Run ``init``/``sync`` then ``status`` under the CLOSED PROVIDER
        BROKER (ADR 0082; ``source_intelligence_broker``): no shadow project
        and no host scratch exist. The bound case C bundle and the source
        inventory are SEALED memfds written exactly and read back (the
        identity is the digest of the actual sealed bytes); the pre-image (if
        any) seeds an output memfd the same way; every provider command,
        transfer and the shutdown witness are charged to ``deadline`` (the
        step's ONE original deadline). Only after the witnessed shutdown are
        the output bytes read; they are sealed in memory and written
        EXCLUSIVELY relative to the held, node-bound ``stage`` (exact write,
        read back) with a HELD read descriptor returned for the owner's
        linearization re-read. Source and bundle currentness are re-proved
        from the actual sealed bytes and the host before acceptance."""
        from literate_ai import source_intelligence_broker as broker
        from literate_ai.source_intelligence_binding import (
            BUNDLE,
            derive_case_c,
            seal_binding,
        )

        if self.metadata_directory != "litai":
            self._fail(
                "project.source_intelligence_path_unsupported",
                "staged builds publish only the contained CodeGraph database",
            )
        require_current = self._selected_context_guard(project_root)
        root = self._safe_root(project_root)
        stage = Path(stage).absolute()
        if stage == root or not stage.is_relative_to(root / self.metadata_directory):
            self._fail(
                "project.source_intelligence_path_unsafe",
                "the source-index stage must be owned framework staging",
            )
        database = root / self.metadata_directory / "codegraph.db"
        deadline.require("source-index preflight")
        # Case A is identity-only and NEVER executed (no ``--version``): the
        # runtime version is the reviewed bundle's bound version.
        binding = self.provider_binding(deadline)
        runtime_version = binding.version
        if SemanticVersion.parse(runtime_version) < SemanticVersion.parse("1.6.0"):
            self._fail(
                "project.source_intelligence_version_unsupported",
                "contained CodeGraph requires verified CODEGRAPH_DIR suppor"
                "t from 1.6.0",
            )
        if binding.identity != expected_binding:
            self._fail(
                "project.source_intelligence_command_changed",
                "the case C provider binding differs from the reviewed plan",
            )
        require_current()
        require_live()
        self._require_safe_database(root, database, allow_missing=True)
        source_paths = self._source_paths(root)
        if any(
            self.metadata_directory in PurePosixPath(path).parts[:-1]
            for path in source_paths
        ):
            self._fail(
                "project.source_intelligence_snapshot_unsupported",
                "CodeGraph's data-directory exclusion aliases nested applic"
                "ation source",
            )
        stage_fd = _open_bound_directory(None, stage, stage_node)
        sealed: list = []
        namespace = outputs = None
        held_fd = None
        try:
            deadline.require("sealing the provider inputs")
            loader, bundle = seal_binding(binding, deadline)
            sealed += [loader, *bundle.values()]
            inputs, inventory = self._seal_source_snapshot(root, source_paths, deadline)
            sealed += list(inputs.values())
            outputs = broker.OutputStore((_BROKER_DATA,), _BROKER_OUTPUTS)
            if expected_before is not None:
                content = _read_regular_file(
                    database, deadline=deadline, limit=self.maximum_snapshot_bytes
                )
                if "sha256:" + hashlib.sha256(content).hexdigest() != expected_before:
                    self._fail(
                        "project.source_intelligence_database_changed",
                        "the live CodeGraph database is not the bound pre-image",
                    )
                if (
                    outputs.seed(_BROKER_DATA + "/codegraph.db", content)
                    != expected_before
                ):
                    self._fail(
                        "project.source_intelligence_database_changed",
                        "the bound pre-image did not read back exactly",
                    )
            namespace = broker.ProviderNamespace(
                {**bundle, **inputs},
                roots=(_BROKER_PROJECT, "/home", "/tmp", *binding.key_roots()),
                output_directories=(_BROKER_DATA,),
                links={"/proc/self/exe": BUNDLE + "/node"},
                cwd=_BROKER_PROJECT,
            )
            require_current()
            require_live()
            operation = "sync" if expected_before is not None else "init"
            if _check_only:
                operation = "check"
            commands = {
                "sync": [("sync", _BROKER_PROJECT, "--quiet")],
                "init": [("init", _BROKER_PROJECT)],
                "check": [],
            }[operation] + [("status", "--json", _BROKER_PROJECT)]
            run = None
            for command in commands:
                run = broker.run_provider(
                    namespace,
                    outputs,
                    loader=loader,
                    argv=[*binding.argv_prefix, *command],
                    environment=self._case_c_environment(),
                    deadline=deadline,
                )
                if run.exit_status != 0:
                    detail = run.stderr.decode("utf-8", "replace").strip().splitlines()[
                        -1:
                    ] or [""]
                    self._fail(
                        "project.source_intelligence_unhealthy",
                        f"the brokered CodeGraph {command[0]} failed "
                        f"(exit {run.exit_status}): {detail[0][:200]}",
                    )
            try:
                status = json.loads(run.stdout)
            except ValueError as exc:
                raise ProjectSourceIntelligenceError(
                    "project.source_intelligence_status_invalid",
                    "the brokered CodeGraph status is not JSON",
                ) from exc
            if not isinstance(status, dict):
                self._invalid_status(
                    "the CodeGraph status command did not return an object"
                )
            snapshot = self._validated_snapshot(
                status,
                project_path=Path(_BROKER_PROJECT),
                runtime_version=runtime_version,
                executable_identity=binding.identity,
                database_identity="staged",
            )
            deadline.require("source and bundle currentness")
            require_current()
            require_live()
            self._require_source_unchanged(root, inventory)
            for item in binding.files:
                if broker.sealed_digest(bundle[item.key]) != item.digest:
                    self._fail(
                        "project.source_intelligence_command_changed",
                        "a sealed bundle input changed",
                    )
            if broker.sealed_digest(loader) != binding.loader.digest:
                self._fail(
                    "project.source_intelligence_command_changed",
                    "the sealed loader changed",
                )
            if (
                derive_case_c(self.binary, deadline=deadline).identity
                != binding.identity
            ):
                self._fail(
                    "project.source_intelligence_command_changed",
                    "the configured CodeGraph chain changed during use",
                )
            if outputs.size(_BROKER_DATA + "/codegraph.db-wal"):
                self._fail(
                    "project.source_intelligence_unhealthy",
                    "the provider left a non-empty SQLite write-ahead log",
                )
            produced = outputs.read(
                _BROKER_DATA + "/codegraph.db", self.maximum_snapshot_bytes
            )
            if produced is None:
                self._fail(
                    "project.source_intelligence_unhealthy",
                    "the provider produced no database",
                )
            deadline.require("sealing the output")
            sealed_node = None
            if _check_only:
                # The provider's own status may rewrite ITS seeded copy (the
                # real 1.6.x CLI switches the journal header back to WAL); that
                # copy is a discarded broker memfd. The PUBLISHED database is
                # re-proved by the owner by node and digest (require_live).
                identity = expected_before
            else:
                identity, sealed_node, held_fd = self._seal_bytes(
                    stage_fd, produced, sealed_mode
                )
            # The stage PATH the owner later publishes from must still name the
            # HELD stage (an output-point swap of the stage refuses; the sealed
            # node stays preserved in the held original, nothing is removed).
            try:
                named = os.stat(stage, follow_symlinks=False)
            except OSError:
                named = None
            held = os.fstat(stage_fd)
            if named is None or (named.st_dev, named.st_ino) != (
                held.st_dev,
                held.st_ino,
            ):
                _staging_refused(
                    "the source-index stage path no longer names the held stage"
                )
            for name in (
                "codegraph.db-wal",
                "codegraph.db-shm",
                "codegraph.db-journal",
            ):
                try:
                    os.stat(name, dir_fd=stage_fd, follow_symlinks=False)
                except FileNotFoundError:
                    continue
                self._fail(
                    "project.source_intelligence_unhealthy",
                    "the sealed CodeGraph database kept a SQLite sidecar",
                )
        except BaseException:
            if held_fd is not None:
                os.close(held_fd)
            raise
        finally:
            if namespace is not None:
                namespace.close()
            if outputs is not None:
                outputs.close()
            for item in sealed:
                try:
                    os.close(item.fd)
                except OSError:
                    pass
            os.close(stage_fd)
        return StagedSourceIndex(
            stage / "codegraph.db",
            identity,
            runtime_version,
            binding.identity,
            operation,
            snapshot.file_count,
            snapshot.node_count,
            snapshot.edge_count,
            canonical_identity([list(row) for row in inventory]).uri,
            None,
            sealed_node,
            held_fd,
            {
                "counters": run.counters,
                "witness": run.witness,
                "identity": run.identity,
            },
        )

    def _seal_source_snapshot(self, root: Path, paths: tuple[str, ...], deadline):
        """Each inventory file, opened without following links, sealed EXACTLY
        into a memfd and read back; stable before/after or refused."""
        from literate_ai.source_intelligence_broker import (
            reserve_descriptors,
            seal_exact,
        )

        reservation = reserve_descriptors(len(paths))
        sealed: dict = {}
        inventory: list[tuple[str, tuple[int, int, int, int], str]] = []
        total = 0
        try:
            for relative in paths:
                deadline.require("sealing the source snapshot")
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
                    or not stat.S_ISREG(before.st_mode)
                ):
                    self._fail(
                        "project.source_intelligence_snapshot_unsafe",
                        "the source snapshot contains an unsafe file",
                    )
                total += before.st_size
                if (
                    total > self.maximum_snapshot_bytes
                    or len(inventory) >= self.maximum_snapshot_files
                ):
                    self._snapshot_limit()
                content = read_finite(
                    source,
                    limit=self.maximum_snapshot_bytes - total + before.st_size,
                    code="project.source_intelligence_snapshot_changed",
                    deadline=deadline,
                    expected=(before.st_dev, before.st_ino, before.st_size),
                )
                after = source.stat(follow_symlinks=False)
                stable = (
                    before.st_mode,
                    before.st_size,
                    before.st_mtime_ns,
                    before.st_ino,
                )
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
                item = seal_exact(_BROKER_PROJECT + "/" + relative, content, 0o444)
                sealed[_BROKER_PROJECT + "/" + relative] = item
                inventory.append((relative, stable, item.digest))
        except BaseException:
            for item in sealed.values():
                os.close(item.fd)
            raise
        finally:
            reservation.release()  # the sealed descriptors are now counted as in use
        return sealed, tuple(inventory)

    def _seal_bytes(
        self, stage_fd: int, produced: bytes, mode: int
    ) -> tuple[str, tuple[int, int], int]:
        """The self-contained output WITHOUT any SQLite path (Codex counter
        c2-sqlite-stage-swap-counter.py): normalised to the rollback-journal
        header, rebuilt IN MEMORY (``deserialize`` -> ``backup`` ->
        ``integrity_check`` -> ``serialize``), written EXCLUSIVELY relative to
        the held stage and READ BACK through the creating descriptor (the
        bytes on disk must equal the sealed bytes). Returns the acceptance
        digest, the node and a HELD read descriptor of that node."""
        raw = bytearray(produced)
        if len(raw) < 100 or raw[:16] != b"SQLite format 3\x00":
            self._fail(
                "project.source_intelligence_unhealthy",
                "the provider's database is not an SQLite database",
            )
        raw[18] = raw[19] = 1  # WAL -> rollback journal (no -wal: complete)
        try:
            source = sqlite3.connect(":memory:")
            target = sqlite3.connect(":memory:")
            try:
                source.deserialize(bytes(raw))
                source.backup(target)
                if target.execute("PRAGMA integrity_check").fetchone() != ("ok",):
                    self._fail(
                        "project.source_intelligence_unhealthy",
                        "the staged CodeGraph database failed its integrity check",
                    )
                sealed = bytes(target.serialize())
            finally:
                source.close()
                target.close()
        except sqlite3.Error as exc:
            raise ProjectSourceIntelligenceError(
                "project.source_intelligence_unhealthy",
                "the staged CodeGraph database could not be sealed",
            ) from exc
        node, held = _write_held_exact(stage_fd, "codegraph.db", sealed, mode)
        return "sha256:" + hashlib.sha256(sealed).hexdigest(), node, held

    def _status_in_custody(self, shadow, shadow_index, stage):
        """The UNMODIFIED provider ``status`` under explicit stage/writer
        custody of the staged database (the supported contained route).

        CodeGraph 1.6.2 ``status`` opens the database read-write with
        ``journal_mode=WAL`` (no read-only CLI option exists). On the sealed
        rollback-journal copy, SQLite therefore commits a journal-mode
        transition: it creates and removes ``-journal``, ``-wal`` and
        ``-shm`` and rewrites only header fields. Those three exact siblings
        are this writer's transients, and ``_sqlite_journal_mode_transition``
        is its exact admitted byte change. Any other entry, a replaced node,
        a remaining transient or any other byte change is refused, and
        disposal stays exact."""
        if stage is None:
            return self._status(shadow)
        relative = (shadow_index / "codegraph.db").relative_to(stage.path).as_posix()
        try:
            with stage.rewritten(
                relative,
                transients=_SQLITE_STATUS_TRANSIENTS,
                admit=_sqlite_journal_mode_transition,
                limit=self.maximum_snapshot_bytes,
            ):
                return self._status(shadow)
        except EvidenceStageRewriteRefused as error:
            raise ProjectSourceIntelligenceError(
                "project.source_intelligence_database_changed",
                "the staged CodeGraph database changed beyond SQLite's "
                "journal-mode transition while status ran; stage retained",
            ) from error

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
                # CodeGraph 1.6.2 ``status`` CREATES ``<data dir>/.gitignore``
                # when absent and leaves an existing one untouched (observed
                # natively: x86_64 Q3b cause chain "unknown or missing stage
                # entry"). Issue it as a stage-owned entry first, so the
                # provider never creates an unissued node and the exact-entry
                # custody check at disposal is kept unchanged.
                stage.write("project/litai/.gitignore", b"*\n")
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
    "SourceIntelligenceDelegation",
    "StagedSourceIndex",
    "claim_source_intelligence_delegation",
    "issue_source_intelligence_delegation",
    "hold_codegraph_writer_gate",
    "require_lifecycle_project_index",
    "source_intelligence_policy_identity",
]

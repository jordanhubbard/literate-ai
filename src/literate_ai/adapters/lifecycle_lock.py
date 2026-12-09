"""Project-scoped lifecycle mutation lock.

Two concurrent Standard rebuilds (or a rebuild racing ``--update-receipt``) can
each pass planning and then race the same project's shared checkpoint and
finalized-receipt publication state, so one later fails an internal
predecessor-contract check after already paying for expensive model-backed
generation. This module gives every project-scoped mutating lifecycle
operation one advisory, cross-platform lock so a second concurrent mutation is
rejected -- with a typed diagnostic naming the current holder -- before either
side starts an expensive model stage. Independent read-only commands (for
example ``status`` or a version check) never take this lock and stay
available while a mutation holds it.

The lock reuses the exact portable primitive already relied on for immutable
local-cache publication (:mod:`literate_ai._cache_lock`): an ``O_CREAT``
lock file guarded by ``fcntl.flock``/``msvcrt.locking`` plus the same
symlink/reparse-point and TOCTOU-safe identity checks. That primitive is
failure-safe by construction -- the OS releases the advisory lock the moment
the holder's process exits or crashes, so a crashed holder can never leave a
permanent stale lock, and no separate PID-file staleness recovery is needed.
"""

from __future__ import annotations

import hashlib
import json
import os
import platform
import secrets
import socket
import threading
import time
from collections.abc import Callable, Iterator
from contextlib import ExitStack, contextmanager, nullcontext, suppress
from contextvars import ContextVar
from dataclasses import dataclass, field
from pathlib import Path

from literate_ai._cache_lock import (
    CacheLockError,
    _identity_matches,
    _lock_cleanup_allowed,
    exclusive_cache_lock,
    fork_private_close,
    fork_private_dup,
)
from literate_ai.projects import ProjectConfigurationStore, ProjectError

# Reject a contended mutation quickly rather than blocking the caller for the
# duration of a peer's rebuild: the point of this lock is to fail *before*
# either side pays for an expensive model stage, not to queue work silently.
_LIFECYCLE_LOCK_TIMEOUT_SECONDS = 0.0


class ProjectLifecycleLockError(RuntimeError):
    """A project-scoped lifecycle mutation lock could not be acquired safely."""

    def __init__(self, code: str, message: str) -> None:
        self.code = code
        self.message = message
        super().__init__(message)


@dataclass(frozen=True, slots=True)
class LifecycleLockHolder:
    """Best-effort diagnostics describing who currently holds the lock."""

    operation: str
    pid: int
    hostname: str
    started_at: float

    def to_dict(self) -> dict[str, object]:
        return {
            "operation": self.operation,
            "pid": self.pid,
            "hostname": self.hostname,
            "started_at": self.started_at,
        }


@dataclass(frozen=True, slots=True, eq=False)
class LifecycleLockOwner:
    """Immutable public record of one live original acquisition.

    It exposes no descriptor and grants nothing by itself. Only
    :func:`project_lifecycle_lock` creates one, and it is valid only while the
    private custody of its original open file description is intact.
    """

    lock_path: Path
    operation: str
    pid: int
    thread: int
    _token: str = field(repr=False)


@dataclass(frozen=True, slots=True, eq=False)
class _Custody:
    """Private continuity witness for the original open file description.

    ``descriptor`` is a fork-private duplicate of the acquiring descriptor, so
    the original description (and its advisory lock) stays referenced even if
    another reference is closed or recycled. ``marker`` is a random file offset
    written through it. An offset belongs to one open file description, so a
    descriptor reopened onto the same number or inode cannot present it.
    """

    owner: LifecycleLockOwner
    descriptor: int
    marker: int
    identity: tuple[int, int]


_ACTIVE_CUSTODY: dict[str, _Custody] = {}
_ACTIVE_CUSTODY_GUARD = threading.Lock()
_CONTEXT_OWNERS: ContextVar[tuple[LifecycleLockOwner, ...]] = ContextVar(
    "project_lifecycle_lock_owners", default=()
)


def _forget_owners_in_child() -> None:
    """A forked child inherits no owner record.

    The cache-lock primitive already replaced the child's copy of every
    fork-private descriptor, including each custody duplicate.
    """
    global _ACTIVE_CUSTODY_GUARD
    _ACTIVE_CUSTODY_GUARD = threading.Lock()
    _ACTIVE_CUSTODY.clear()


if hasattr(os, "register_at_fork"):
    os.register_at_fork(after_in_child=_forget_owners_in_child)


def current_lifecycle_owner(project_root: Path) -> LifecycleLockOwner | None:
    """Return this context's live original owner for the project, or None."""

    try:
        lock_path = project_lifecycle_lock_path(project_root)
    except (OSError, ProjectError):
        return None
    for owner in reversed(_CONTEXT_OWNERS.get()):
        if owner.lock_path == lock_path and _owner_live(owner):
            return owner
    return None


def require_lifecycle_owner(project_root: Path) -> LifecycleLockOwner:
    """Refuse unless this exact context holds the project's lifecycle lock."""

    owner = current_lifecycle_owner(project_root)
    if owner is None:
        raise ProjectLifecycleLockError(
            "lifecycle.owner_required",
            "this mutation requires the project lifecycle lock held by the "
            "current operation",
        )
    return owner


def held_lifecycle_descriptor(owner: LifecycleLockOwner) -> int:
    """The live owner's private custody descriptor, for READ-ONLY metadata
    (fstat, security) of the held lock file. The caller must not read, seek,
    write, lock or close it: its offset is the custody marker."""

    if not _owner_live(owner):
        raise ProjectLifecycleLockError(
            "lifecycle.owner_required", "the lifecycle owner is not live"
        )
    with _ACTIVE_CUSTODY_GUARD:
        custody = _ACTIVE_CUSTODY.get(owner._token)
    if custody is None or custody.owner is not owner:
        raise ProjectLifecycleLockError(
            "lifecycle.owner_required", "the lifecycle owner is not live"
        )
    return custody.descriptor


def require_lifecycle_owner_of_generations(project_root: Path) -> LifecycleLockOwner:
    """Refuse unless this context holds the project's lifecycle coordinate of
    EITHER layout generation (legacy at the root, or contained in ``litai``).

    A layout update holds the legacy coordinate before the metadata step and
    the contained one after it; owner steps and their recoveries run in both.
    """

    root = Path(project_root).resolve(strict=True)
    coordinates = {_lock_coordinate(root, root), _lock_coordinate(root, root / "litai")}
    for owner in reversed(_CONTEXT_OWNERS.get()):
        if owner.lock_path in coordinates and _owner_live(owner):
            return owner
    raise ProjectLifecycleLockError(
        "lifecycle.owner_required",
        "this mutation requires the project lifecycle lock held by the "
        "current operation",
    )


@contextmanager
def borrow_project_lifecycle_lock(
    project_root: Path, *, operation: str
) -> Iterator[LifecycleLockOwner]:
    """Use the lifecycle lock this context already holds, without acquiring it.

    Entry requires the live original owner of ``project_root``'s lock in this
    process, thread and context, with its original open file description intact.
    The borrow never acquires, waits for, or releases the lock; release stays
    with the original holder. Exit requires the same owner to remain live.
    """

    if type(operation) is not str or not operation:
        raise TypeError("a borrowed lifecycle operation must be named")
    owner = require_lifecycle_owner(project_root)
    yield owner
    if not _owner_live(owner):
        raise ProjectLifecycleLockError(
            "lifecycle.owner_lost",
            f"the borrowed lifecycle lock was lost during {operation!r}",
        )


@contextmanager
def hold_project_lifecycle_lock(
    project_root: Path, *, operation: str
) -> Iterator[LifecycleLockOwner]:
    """Borrow this context's live original owner, or acquire without waiting.

    A writer owner that may run either inside an operation that already holds
    the project's lifecycle lock or on its own uses this. Borrowing validates
    the original owner on entry and exit. Otherwise the lock is acquired, and
    contention refuses immediately.
    """

    if current_lifecycle_owner(project_root) is not None:
        with borrow_project_lifecycle_lock(project_root, operation=operation) as lent:
            from literate_ai._lock_order import borrowing

            borrowing("L2", lent.lock_path)
            yield lent
        return
    with project_lifecycle_lock(project_root, operation=operation):
        yield require_lifecycle_owner(project_root)


@contextmanager
def hold_lifecycle_lock_coordinate(
    lock_path: Path, *, operation: str
) -> Iterator[LifecycleLockOwner]:
    """Hold one exact lifecycle-lock coordinate as a live original owner.

    For an owner that must reserve a coordinate it computes itself, such as a
    layout migration's current and future framework coordinates. When this
    context's live original owner already holds exactly that coordinate, it is
    borrowed (validated on entry and exit). Otherwise it is acquired without
    waiting, fork-private, with the same owner record, so nested writers can
    borrow it. It takes no layout reservation.
    """

    from literate_ai._lock_order import acquiring, borrowing

    coordinate = Path(lock_path)
    for owner in reversed(_CONTEXT_OWNERS.get()):
        if owner.lock_path == coordinate and _owner_live(owner):
            # This context already holds the exact coordinate: borrow it.
            borrowing("L2", coordinate)
            yield owner
            if not _owner_live(owner):
                raise ProjectLifecycleLockError(
                    "lifecycle.owner_lost",
                    f"the borrowed lifecycle lock was lost during {operation!r}",
                )
            return
    acquired: list[int] = []
    with (
        acquiring("L2", coordinate),
        exclusive_cache_lock(
            coordinate,
            timeout_seconds=0,
            on_locked=acquired.append,
            fork_private=True,
        ),
    ):
        with _installed_owner(coordinate, operation, acquired):
            yield _CONTEXT_OWNERS.get()[-1]


def _owner_live(owner: LifecycleLockOwner) -> bool:
    if type(owner) is not LifecycleLockOwner:
        return False
    with _ACTIVE_CUSTODY_GUARD:
        custody = _ACTIVE_CUSTODY.get(owner._token)
    if custody is None or custody.owner is not owner:
        return False
    if owner.pid != os.getpid() or owner.thread != threading.get_ident():
        return False
    try:
        if os.lseek(custody.descriptor, 0, os.SEEK_CUR) != custody.marker:
            return False
        descriptor_metadata = os.fstat(custody.descriptor)
        path_metadata = owner.lock_path.lstat()
    except OSError:
        return False
    return (
        descriptor_metadata.st_dev,
        descriptor_metadata.st_ino,
    ) == custody.identity and _identity_matches(
        owner.lock_path, path_metadata, custody.descriptor, descriptor_metadata
    )


def _lock_coordinate(root: Path, framework: Path) -> Path:
    identity = hashlib.sha256(str(root).encode("utf-8")).hexdigest()
    return framework / ".litai-locks" / identity / "lifecycle.lock"


def project_lifecycle_lock_path(project_root: Path) -> Path:
    """Return the stable lifecycle-lock path for one project checkout."""

    context = ProjectConfigurationStore.context(Path(project_root).resolve(strict=True))
    return _lock_coordinate(context.root, context.framework_root)


def _owner_path(lock_path: Path) -> Path:
    return lock_path.with_name(lock_path.name + ".owner.json")


def _read_holder(lock_path: Path) -> LifecycleLockHolder | None:
    """Best-effort read of the current holder's diagnostics.

    This is advisory: the owner file is written by the holder after it
    acquires the lock and removed before it releases, so a concurrent reader
    can observe it missing, mid-write, or stale by a moment. Any of those
    just means the diagnostic falls back to "another lifecycle operation" --
    never a correctness dependency.
    """

    try:
        raw = _owner_path(lock_path).read_text(encoding="utf-8")
        data = json.loads(raw)
        return LifecycleLockHolder(
            operation=str(data["operation"]),
            pid=int(data["pid"]),
            hostname=str(data["hostname"]),
            started_at=float(data["started_at"]),
        )
    except (OSError, ValueError, KeyError, TypeError):
        return None


def _describe_holder(lock_path: Path) -> str:
    holder = _read_holder(lock_path)
    if holder is None:
        return "another lifecycle operation currently holds the project lock"
    age = max(0.0, time.time() - holder.started_at)
    return (
        f"lifecycle {holder.operation!r} (pid {holder.pid} on {holder.hostname}) "
        f"has held the project lock for {age:.1f}s"
    )


@contextmanager
def project_lifecycle_lock(
    project_root: Path,
    *,
    operation: str,
    timeout_seconds: float = _LIFECYCLE_LOCK_TIMEOUT_SECONDS,
    on_locked: Callable[[], None] | None = None,
    require_path: Callable[[Path], None] | None = None,
    layout_locked: bool = False,
) -> Iterator[None]:
    """Hold the one project-scoped mutating-lifecycle lock for ``operation``.

    Raises :class:`ProjectLifecycleLockError` immediately (no busy-waiting
    beyond ``timeout_seconds``) naming the current holder when another
    mutating lifecycle -- ``rebuild``, ``--update-receipt``, or shared
    checkpoint/cache-index publication -- already holds it. Read-only
    commands never call this and stay available while it is held.

    A caller-supplied path guard is checked before lock and owner-file writes
    and before removing the owner file. The OS handle always closes on exit.
    """

    root = Path(project_root).resolve(strict=True)
    context = ProjectConfigurationStore.context(root)
    contained_git = context.framework_root != context.root and os.path.lexists(
        context.root / ".git"
    )
    if contained_git and any(
        name in os.environ
        for name in ("GIT_DIR", "GIT_WORK_TREE", "GIT_COMMON_DIR", "GIT_INDEX_FILE")
    ):
        raise ProjectLifecycleLockError(
            "lifecycle.layout_unsafe",
            "Contained lifecycle coordination requires the actual Git worktree",
        )
    reservation = (
        ProjectConfigurationStore.layout_lock(context.root)
        if contained_git and not layout_locked
        else nullcontext()
    )
    lock_path = _lock_coordinate(context.root, context.framework_root)
    owner_path = _owner_path(lock_path)
    if require_path is not None:
        require_path(lock_path)

    acquired: list[int] = []

    def _publish_owner(descriptor: int) -> None:
        acquired.append(descriptor)
        if require_path is not None:
            require_path(owner_path)
        owner_path.write_text(
            json.dumps(
                LifecycleLockHolder(
                    operation=operation,
                    pid=os.getpid(),
                    hostname=socket.gethostname() or platform.node(),
                    started_at=time.time(),
                ).to_dict()
            ),
            encoding="utf-8",
        )
        if on_locked is not None:
            on_locked()

    try:
        with ExitStack() as held:
            with reservation:
                # Select and acquire the old namespace while native publication
                # and removal are excluded. Keep only the lifecycle lock during
                # actual work, so competing operations still refuse promptly.
                if contained_git and ProjectConfigurationStore.context(root) != context:
                    raise ProjectLifecycleLockError(
                        "lifecycle.project_changed",
                        "Native project layout changed before lifecycle acquisition",
                    )
                from literate_ai._lock_order import acquiring

                held.enter_context(acquiring("L2", lock_path))
                held.enter_context(
                    exclusive_cache_lock(
                        lock_path,
                        timeout_seconds=timeout_seconds,
                        on_locked=_publish_owner,
                        fork_private=True,
                    )
                )
            try:
                with _installed_owner(lock_path, operation, acquired):
                    yield
            finally:
                if _lock_cleanup_allowed(owner_path, require_path):
                    with suppress(OSError):
                        owner_path.unlink()
    except CacheLockError as exc:
        raise ProjectLifecycleLockError(
            "lifecycle.project_locked",
            "another mutating lifecycle operation is already running against "
            f"this project: {_describe_holder(lock_path)}",
        ) from exc


@contextmanager
def _installed_owner(
    lock_path: Path, operation: str, acquired: list[int]
) -> Iterator[None]:
    """Record the live acquisition after the OS lock and on_locked succeeded.

    The record is retired, and its custody duplicate closed, before the
    primitive releases and closes the original descriptor.
    """
    if len(acquired) != 1:
        raise ProjectLifecycleLockError(
            "lifecycle.project_changed",
            "the lifecycle lock descriptor was not observed exactly once",
        )
    original = acquired[0]
    if os.get_inheritable(original):
        raise ProjectLifecycleLockError(
            "lifecycle.lock_inheritable",
            "the lifecycle lock descriptor must not be inheritable",
        )
    duplicate = fork_private_dup(original)
    try:
        marker = secrets.randbelow(1 << 40) + (1 << 20)
        if os.lseek(duplicate, marker, os.SEEK_SET) != marker:
            raise ProjectLifecycleLockError(
                "lifecycle.project_changed",
                "the lifecycle lock custody marker could not be recorded",
            )
        metadata = os.fstat(duplicate)
        owner = LifecycleLockOwner(
            lock_path,
            operation,
            os.getpid(),
            threading.get_ident(),
            secrets.token_hex(16),
        )
        custody = _Custody(owner, duplicate, marker, (metadata.st_dev, metadata.st_ino))
        with _ACTIVE_CUSTODY_GUARD:
            _ACTIVE_CUSTODY[owner._token] = custody
        token = _CONTEXT_OWNERS.set((*_CONTEXT_OWNERS.get(), owner))
        try:
            yield
        finally:
            with _ACTIVE_CUSTODY_GUARD:
                _ACTIVE_CUSTODY.pop(owner._token, None)
            _CONTEXT_OWNERS.reset(token)
    finally:
        fork_private_close(duplicate)


__all__ = [
    "LifecycleLockHolder",
    "LifecycleLockOwner",
    "borrow_project_lifecycle_lock",
    "hold_lifecycle_lock_coordinate",
    "hold_project_lifecycle_lock",
    "current_lifecycle_owner",
    "require_lifecycle_owner",
    "require_lifecycle_owner_of_generations",
    "ProjectLifecycleLockError",
    "project_lifecycle_lock",
    "project_lifecycle_lock_path",
]

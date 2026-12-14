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

import errno
import hashlib
import json
import os
import platform
import socket
import stat
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager, suppress
from dataclasses import dataclass
from pathlib import Path

from literate_ai._cache_lock import (
    CacheLockError,
    _acquire,
    _identity_matches,
    _release,
    exclusive_cache_lock,
)
from literate_ai._filesystem import (
    UnsafeFilesystemPathError,
    require_safe_directory,
    stat_is_link_or_reparse,
)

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


def project_lifecycle_lock_path(project_root: Path) -> Path:
    """Return the stable lifecycle-lock path for one project checkout."""

    root = Path(project_root).resolve(strict=True)
    identity = hashlib.sha256(str(root).encode("utf-8")).hexdigest()
    return root / ".litai-locks" / identity / "lifecycle.lock"


def _owner_path(lock_path: Path) -> Path:
    return lock_path.with_name(lock_path.name + ".owner.json")


_OWNER_PROTOCOL = "literate-ai/lifecycle-owner@1"
_MAX_OWNER_BYTES = 16 * 1024


def _stamp(node):
    return (
        node.st_dev,
        node.st_ino,
        node.st_mode,
        node.st_size,
        node.st_mtime_ns,
        node.st_ctime_ns,
        node.st_nlink,
    )


def _directory_node(node):
    return node.st_dev, node.st_ino, node.st_mode, node.st_uid, node.st_gid


def _read_prefix(descriptor, count):
    os.lseek(descriptor, 0, os.SEEK_SET)
    chunks = []
    remaining = count
    while remaining:
        chunk = os.read(descriptor, min(4096, remaining))
        if not chunk:
            break
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


class _WindowsDiagnosticFile:
    """Canonical native identity wrapper with deletion through the held HANDLE."""

    def __init__(self):
        from .retained_receipt_candidate_output import _WindowsOutput

        self.native = _WindowsOutput()

    def open(self, path, *, create):
        import msvcrt

        native = self.native
        # Share all access so another process can probe the diagnostic lease.
        # CREATE_NEW never replaces a foreign file. Only our creator requests
        # DELETE; a reader/prober never acquires deletion rights.
        handle = native.kernel._create_file(
            str(path),
            0xC0010000 if create else 0xC0000000,
            7,
            None,
            1 if create else 3,
            0x00200080,
            None,
        )
        if not handle or handle == native.kernel._invalid_handle:
            raise OSError(
                native.ctypes.get_last_error(), "owner diagnostic open refused"
            )
        try:
            return msvcrt.open_osfhandle(handle, os.O_RDWR | os.O_BINARY)
        except BaseException:
            native.kernel.close(handle)
            raise

    def delete(self, descriptor):
        import msvcrt

        # FILE_DISPOSITION_INFO is one BOOLEAN; FileDispositionInfo is class 4.
        # Deletion targets this original HANDLE, never a newly resolved name.
        native = self.native
        disposition = native.ctypes.c_ubyte(1)
        if not native.rename(
            msvcrt.get_osfhandle(descriptor),
            4,
            native.ctypes.byref(disposition),
            native.ctypes.sizeof(disposition),
        ):
            raise OSError(
                native.ctypes.get_last_error(), "owner diagnostic delete refused"
            )


class _OwnedDiagnostic:
    """Best-effort diagnostics with live file custody, never execution authority."""

    def __init__(self, path):
        self.path = path
        self.descriptor = -1
        self.parent = None
        self.parent_context = None
        self.parent_node = None
        self.content = b""
        self.named_stamp = None
        self.opened_stamp = None
        self.leased = False
        self.windows = _WindowsDiagnosticFile() if os.name == "nt" else None

    def _parent_current(self):
        require_safe_directory(self.path.parent)
        current = _directory_node(self.path.parent.lstat())
        if current != self.parent_node or (
            self.parent is not None
            and _directory_node(os.fstat(self.parent)) != self.parent_node
        ):
            raise ValueError("owner diagnostic parent changed")

    def _metadata(self):
        return (
            self.path.lstat()
            if self.parent is None
            else os.stat(self.path.name, dir_fd=self.parent, follow_symlinks=False)
        )

    def publish(self, content):
        if len(content) > _MAX_OWNER_BYTES:
            return
        require_safe_directory(self.path.parent)
        self.parent_node = _directory_node(self.path.parent.lstat())
        if self.windows is not None:
            self.descriptor = self.windows.open(self.path, create=True)
        else:
            from .retained_project_inputs import _parent_descriptor

            self.parent_context = _parent_descriptor(self.path)
            self.parent = self.parent_context.__enter__()
            self._parent_current()
            flags = os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
            flags |= getattr(os, "O_CLOEXEC", 0)
            self.descriptor = os.open(self.path.name, flags, 0o600, dir_fd=self.parent)
        os.set_inheritable(self.descriptor, False)
        self._parent_current()
        named, opened = self._metadata(), os.fstat(self.descriptor)
        if (
            stat_is_link_or_reparse(named)
            or not stat.S_ISREG(opened.st_mode)
            or named.st_nlink != 1
            or opened.st_nlink != 1
            or not _identity_matches(self.path, named, self.descriptor, opened)
        ):
            raise ValueError("owner diagnostic changed during creation")
        # Keep the lease byte outside the JSON payload. Windows byte-range locks
        # deny readers that byte, so contenders read only the preceding JSON.
        self.content = content + b" "
        written = 0
        while written < len(self.content):
            count = os.write(self.descriptor, self.content[written:])
            if count <= 0:
                raise OSError("owner diagnostic write made no progress")
            written += count
        os.fsync(self.descriptor)
        os.lseek(self.descriptor, len(self.content) - 1, os.SEEK_SET)
        _acquire(
            self.descriptor,
            self.path,
            timeout_seconds=0.0,
            offset=len(self.content) - 1,
        )
        self.leased = True
        self.named_stamp = _stamp(self._metadata())
        self.opened_stamp = _stamp(os.fstat(self.descriptor))

    def _current(self):
        if self.descriptor < 0 or not self.leased:
            return False
        self._parent_current()
        named, opened = self._metadata(), os.fstat(self.descriptor)
        if (
            stat_is_link_or_reparse(named)
            or not stat.S_ISREG(named.st_mode)
            or _stamp(named) != self.named_stamp
            or _stamp(opened) != self.opened_stamp
            or named.st_nlink != 1
            or opened.st_nlink != 1
            or not _identity_matches(self.path, named, self.descriptor, opened)
        ):
            return False
        matches = (
            _read_prefix(self.descriptor, len(self.content) - 1) == self.content[:-1]
        )
        self._parent_current()
        return (
            matches
            and _stamp(self._metadata()) == self.named_stamp
            and _stamp(os.fstat(self.descriptor)) == self.opened_stamp
            and _identity_matches(
                self.path, self._metadata(), self.descriptor, os.fstat(self.descriptor)
            )
        )

    def close(self):
        try:
            if self._current():
                if self.windows is not None:
                    self.windows.delete(self.descriptor)
                else:
                    os.unlink(self.path.name, dir_fd=self.parent)
        except (OSError, ValueError, UnsafeFilesystemPathError):
            pass  # Preserve changed or foreign nodes; diagnostics are advisory.
        finally:
            if self.descriptor >= 0:
                if self.leased:
                    with suppress(OSError):
                        os.lseek(self.descriptor, len(self.content) - 1, os.SEEK_SET)
                        _release(self.descriptor, offset=len(self.content) - 1)
                os.close(self.descriptor)
                self.descriptor = -1
                self.leased = False
            if self.parent_context is not None:
                self.parent_context.__exit__(None, None, None)
                self.parent_context = None
                self.parent = None


def _read_holder(lock_path: Path) -> LifecycleLockHolder | None:
    """Read bounded, direct diagnostics only while their separate lease is live.

    An old diagnostic left by a crash, or any pre-existing foreign file, cannot
    identify the current holder merely by remaining at the expected pathname.
    Neither this advisory report nor its lease grants execution authority.
    """

    path = _owner_path(lock_path)
    descriptor = -1
    try:
        require_safe_directory(path.parent)
        before = path.lstat()
        if (
            stat_is_link_or_reparse(before)
            or not stat.S_ISREG(before.st_mode)
            or before.st_nlink != 1
            or not 2 < before.st_size <= _MAX_OWNER_BYTES + 1
        ):
            return None
        if os.name == "nt":
            descriptor = _WindowsDiagnosticFile().open(path, create=False)
        else:
            descriptor = os.open(
                path,
                os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK | getattr(os, "O_CLOEXEC", 0),
            )
        os.set_inheritable(descriptor, False)
        opened = os.fstat(descriptor)
        if not stat.S_ISREG(opened.st_mode) or not _identity_matches(
            path, before, descriptor, opened
        ):
            return None
        raw = _read_prefix(descriptor, before.st_size - 1)
        data = json.loads(raw)
        if not isinstance(data, dict) or data.get("protocol") != _OWNER_PROTOCOL:
            return None
        require_safe_directory(path.parent)
        if (
            _stamp(path.lstat()) != _stamp(before)
            or _stamp(os.fstat(descriptor)) != _stamp(opened)
            or not _identity_matches(
                path, path.lstat(), descriptor, os.fstat(descriptor)
            )
        ):
            return None
        os.lseek(descriptor, before.st_size - 1, os.SEEK_SET)
        try:
            _acquire(descriptor, path, timeout_seconds=0.0, offset=before.st_size - 1)
        except CacheLockError as error:
            if not isinstance(
                error.__cause__, OSError
            ) or error.__cause__.errno not in {
                errno.EACCES,
                errno.EAGAIN,
            }:
                return None
            # Another live descriptor still owns this diagnostic.
        else:
            _release(descriptor, offset=before.st_size - 1)
            return None
        return LifecycleLockHolder(
            operation=str(data["operation"]),
            pid=int(data["pid"]),
            hostname=str(data["hostname"]),
            started_at=float(data["started_at"]),
        )
    except (OSError, ValueError, KeyError, TypeError, UnsafeFilesystemPathError):
        return None
    finally:
        if descriptor >= 0:
            os.close(descriptor)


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
) -> Iterator[None]:
    """Hold the one project-scoped mutating-lifecycle lock for ``operation``.

    Raises :class:`ProjectLifecycleLockError` immediately (no busy-waiting
    beyond ``timeout_seconds``) naming the current holder when another
    mutating lifecycle -- ``rebuild``, ``--update-receipt``, or shared
    checkpoint/cache-index publication -- already holds it. Read-only
    commands never call this and stay available while it is held.
    """

    lock_path = project_lifecycle_lock_path(project_root)
    owner_path = _owner_path(lock_path)

    owner = _OwnedDiagnostic(owner_path)

    def _publish_owner(_descriptor: int) -> None:
        content = json.dumps(
            {
                **LifecycleLockHolder(
                    operation=operation,
                    pid=os.getpid(),
                    hostname=socket.gethostname() or platform.node(),
                    started_at=time.time(),
                ).to_dict(),
                "protocol": _OWNER_PROTOCOL,
            }
        ).encode("utf-8")
        try:
            owner.publish(content)
        except (OSError, ValueError, UnsafeFilesystemPathError, CacheLockError):
            owner.close()
        try:
            if on_locked is not None:
                on_locked()
        except BaseException:
            owner.close()
            raise

    try:
        with exclusive_cache_lock(
            lock_path, timeout_seconds=timeout_seconds, on_locked=_publish_owner
        ):
            try:
                yield
            finally:
                owner.close()
    except CacheLockError as exc:
        raise ProjectLifecycleLockError(
            "lifecycle.project_locked",
            "another mutating lifecycle operation is already running against "
            f"this project: {_describe_holder(lock_path)}",
        ) from exc
    finally:
        owner.close()


__all__ = [
    "LifecycleLockHolder",
    "ProjectLifecycleLockError",
    "project_lifecycle_lock",
    "project_lifecycle_lock_path",
]

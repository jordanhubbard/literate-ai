"""Cross-process locks for immutable local-cache publication."""

from __future__ import annotations

import errno
import hashlib
import os
import stat
import sys
import threading
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager, nullcontext
from pathlib import Path

from literate_ai._filesystem import (
    UnsafeFilesystemPathError,
    ensure_safe_directory,
    require_safe_directory,
    stat_is_link_or_reparse,
)

_LOCK_TIMEOUT_SECONDS = 30.0
_LOCK_RETRY_SECONDS = 0.01


class CacheLockError(RuntimeError):
    """A cache publication lock could not be acquired safely."""


# Descriptors whose open file description must never survive into a forked
# child: a child copy would keep the advisory lock alive after the owner exits,
# and an unlock through it would release the owner's lock. Membership spans the
# descriptor's whole life, from open to close. The guard is also taken by the
# pre-fork hook, so a fork can never split an open from its registration or a
# close from its retirement.
_FORK_PRIVATE: set[int] = set()
_FORK_PRIVATE_GUARD = threading.Lock()


def _fork_private_child() -> None:
    global _FORK_PRIVATE_GUARD
    descriptors = tuple(_FORK_PRIVATE)
    _FORK_PRIVATE.clear()
    _FORK_PRIVATE_GUARD = threading.Lock()
    if not descriptors:
        return
    null = os.open(os.devnull, os.O_RDWR)
    try:
        for descriptor in descriptors:
            try:
                # Replace only the child's reference; never unlock through it.
                os.dup2(null, descriptor, inheritable=False)
            except OSError:
                pass
    finally:
        os.close(null)


def _fork_private_before() -> None:
    _FORK_PRIVATE_GUARD.acquire()


def _fork_private_parent() -> None:
    _FORK_PRIVATE_GUARD.release()


if hasattr(os, "register_at_fork"):
    os.register_at_fork(
        before=_fork_private_before,
        after_in_parent=_fork_private_parent,
        after_in_child=_fork_private_child,
    )


def fork_private_dup(descriptor: int) -> int:
    """Duplicate a fork-private descriptor; the duplicate is fork-private too."""
    with _FORK_PRIVATE_GUARD:
        duplicate = os.dup(descriptor)
        _FORK_PRIVATE.add(duplicate)
    return duplicate


def fork_private_close(descriptor: int) -> None:
    """Close and retire one fork-private descriptor in a single fork-free step."""
    with _FORK_PRIVATE_GUARD:
        try:
            os.close(descriptor)
        finally:
            _FORK_PRIVATE.discard(descriptor)


def _lock_cleanup_allowed(
    path: Path, require_path: Callable[[Path], None] | None
) -> bool:
    """Recheck mutable path custody while retaining any existing operation error."""
    if require_path is None:
        return True
    active_error = sys.exception()
    try:
        require_path(path)
    except Exception as refusal:
        if active_error is None:
            raise
        active_error.add_note(str(refusal))
        return False
    return True


def cache_lock_path(
    project_root: Path,
    cache_root: Path,
    *parts: str,
) -> Path:
    """Return a stable lock path outside every removable cache root."""

    project = Path(project_root).resolve(strict=True)
    cache = Path(cache_root).resolve(strict=False)
    if not parts or any(
        not part or part in {".", ".."} or "/" in part or "\\" in part for part in parts
    ):
        raise CacheLockError("cache lock path components are invalid")
    identity = hashlib.sha256(str(cache).encode("utf-8")).hexdigest()
    from literate_ai.projects import ProjectConfigurationStore

    framework = ProjectConfigurationStore.context(project).framework_root
    return framework / ".litai-cache-locks" / identity / Path(*parts)


def _open_lock_with_retry(
    lock_path: Path, flags: int, *, deadline_monotonic: float | None = None
) -> int:
    """Open the lock file, retrying a transient Windows delete-pending race.

    On Windows, when one thread's ``_remove_idle_lock`` has unlinked the lock
    file but a handle is still closing, the inode enters a delete-pending state
    and a concurrent ``os.open(O_CREAT)`` on the same path fails with
    ``PermissionError`` (EACCES) until the pending delete completes. That is
    transient contention, not a real permission error, so retry within a bounded
    deadline. POSIX has no delete-pending state; an EACCES there is a genuine
    permission failure and is raised immediately.
    """

    if deadline_monotonic is not None and time.monotonic() >= deadline_monotonic:
        raise CacheLockError(f"cache lock acquisition timed out: {lock_path}")
    if not _is_windows():
        return os.open(lock_path, flags, 0o600)
    deadline = (
        time.monotonic() + _LOCK_TIMEOUT_SECONDS
        if deadline_monotonic is None
        else deadline_monotonic
    )
    while True:
        if deadline_monotonic is not None and time.monotonic() >= deadline:
            raise CacheLockError(f"cache lock acquisition timed out: {lock_path}")
        try:
            return os.open(lock_path, flags, 0o600)
        except PermissionError:
            if time.monotonic() >= deadline:
                raise
            time.sleep(
                _LOCK_RETRY_SECONDS
                if deadline_monotonic is None
                else min(_LOCK_RETRY_SECONDS, max(0.0, deadline - time.monotonic()))
            )


@contextmanager
def exclusive_cache_lock(
    path: Path,
    *,
    timeout_seconds: float = _LOCK_TIMEOUT_SECONDS,
    on_locked: Callable[[int], None] | None = None,
    deadline_monotonic: float | None = None,
    existing_only: bool = False,
    fork_private: bool = False,
) -> Iterator[None]:
    """Hold one same-host advisory lock until the publication decision is complete.

    ``timeout_seconds`` bounds how long a contended acquisition retries before
    raising :class:`CacheLockError`; the default preserves the original 30s
    publication-lock behavior. ``on_locked``, if given, runs once the OS-level
    lock is held (passed the open descriptor) and before the safety re-check
    and ``yield`` -- callers use it to publish owner diagnostics or to signal a
    deterministic test synchronization point while still holding the lock.
    An optional absolute deadline covers opening, acquisition and callbacks in
    one window, capped by the normal acquisition timeout. Omission preserves the
    existing platform-specific retry behavior.
    """

    lock_path = Path(path).absolute()
    deadline = (
        None
        if deadline_monotonic is None
        else min(deadline_monotonic, time.monotonic() + timeout_seconds)
    )
    if deadline is not None and time.monotonic() >= deadline:
        raise CacheLockError(f"cache lock acquisition timed out: {lock_path}")
    try:
        if existing_only:
            require_safe_directory(lock_path.parent)
        else:
            ensure_safe_directory(lock_path.parent)
    except UnsafeFilesystemPathError as exc:
        raise CacheLockError(f"cache lock ancestor is unsafe: {lock_path}") from exc
    try:
        existing = lock_path.lstat()
    except FileNotFoundError:
        existing = None
    except OSError as exc:
        raise CacheLockError(f"cache lock is unavailable: {lock_path}") from exc
    if existing is not None and (
        stat_is_link_or_reparse(existing) or not stat.S_ISREG(existing.st_mode)
    ):
        raise CacheLockError(f"cache lock is unsafe: {lock_path}")
    flags = os.O_RDWR | getattr(os, "O_BINARY", 0)
    if not existing_only:
        flags |= os.O_CREAT
    flags |= getattr(os, "O_NOFOLLOW", 0)
    try:
        with _FORK_PRIVATE_GUARD if fork_private else nullcontext():
            descriptor = _open_lock_with_retry(
                lock_path,
                flags,
                **({} if deadline is None else {"deadline_monotonic": deadline}),
            )
            if fork_private:
                _FORK_PRIVATE.add(descriptor)
    except OSError as exc:
        raise CacheLockError(f"cache lock is unsafe: {lock_path}") from exc
    locked = False
    try:
        path_metadata = lock_path.lstat()
        descriptor_metadata = os.fstat(descriptor)
        if (
            stat_is_link_or_reparse(path_metadata)
            or not stat.S_ISREG(path_metadata.st_mode)
            or not stat.S_ISREG(descriptor_metadata.st_mode)
            or not _identity_matches(
                lock_path, path_metadata, descriptor, descriptor_metadata
            )
        ):
            raise CacheLockError(f"cache lock is unsafe: {lock_path}")
        # Windows ``msvcrt.locking`` locks a byte range that must lie within the
        # file: locking byte [0, 1) of a 0-byte lock file returns EACCES
        # permanently. Multiple openers can all observe the new file at size
        # zero, however. One may publish and lock the placeholder byte before a
        # peer writes it; that peer's write then receives EACCES. Accept that
        # exact race only after the descriptor proves the byte now exists, then
        # let ``_acquire`` wait for the peer's byte-range lock normally.
        # POSIX ``flock`` needs no byte: a pre-existing (or new) empty lock
        # file keeps its exact bytes there (never rewritten by acquisition).
        if descriptor_metadata.st_size == 0 and _is_windows():
            if existing_only:
                raise CacheLockError(f"existing cache lock is empty: {lock_path}")
            try:
                os.write(descriptor, b"\0")
            except PermissionError:
                if not _is_windows() or os.fstat(descriptor).st_size == 0:
                    raise
        os.lseek(descriptor, 0, os.SEEK_SET)
        _acquire(
            descriptor,
            lock_path,
            timeout_seconds=timeout_seconds,
            **({} if deadline is None else {"deadline_monotonic": deadline}),
        )
        locked = True
        if deadline is not None and time.monotonic() >= deadline:
            raise CacheLockError(f"cache lock acquisition timed out: {lock_path}")

        def require_current() -> None:
            _require_safe_ancestors(lock_path.parent)
            try:
                observed = lock_path.lstat()
            except FileNotFoundError as exc:
                raise CacheLockError(f"cache lock was retired: {lock_path}") from exc
            if stat_is_link_or_reparse(observed) or not _identity_matches(
                lock_path, observed, descriptor, descriptor_metadata
            ):
                raise CacheLockError(
                    f"cache lock changed while acquiring it: {lock_path}"
                )

        require_current()
        if on_locked is not None:
            on_locked(descriptor)
            require_current()
        if deadline is not None and time.monotonic() >= deadline:
            raise CacheLockError(f"cache lock acquisition timed out: {lock_path}")
        yield
    finally:
        # Close (and fork-private retirement) always follows release, even when
        # release fails; the release error stays the primary error.
        release_error: BaseException | None = None
        if locked:
            try:
                _release(descriptor)
            except BaseException as error:
                release_error = error
        try:
            if fork_private:
                fork_private_close(descriptor)
            else:
                os.close(descriptor)
        except OSError:
            if release_error is None:
                raise
        if release_error is not None:
            raise release_error


_GENERIC_READ = 0x80000000
_FILE_SHARE_READ = 0x00000001
_FILE_SHARE_WRITE = 0x00000002
_FILE_SHARE_DELETE = 0x00000004
_OPEN_EXISTING = 3
_FILE_FLAG_BACKUP_SEMANTICS = 0x02000000
_FILE_FLAG_OPEN_REPARSE_POINT = 0x00200000


class _Kernel32Windows:
    """Thin wrapper over the Win32 APIs used for reliable Windows file identity.

    ``GetFileInformationByHandle``'s ``nFileIndexHigh``/``nFileIndexLow`` plus the
    volume serial number are Microsoft's documented reliable per-volume file
    identity. Python's ``st_ino``/``st_dev`` are not a stable unique file identity
    across every Windows volume and Python version (issue #76), so this wrapper --
    not a bare ``stat()`` comparison -- backs the Windows TOCTOU swap check.

    Wrapped in a class, and invoked through it rather than inline, so tests on
    non-Windows hosts can substitute a fake without touching ``ctypes.WinDLL``,
    which does not exist off Windows.
    """

    def __init__(self) -> None:
        import ctypes
        from ctypes import wintypes

        self._ctypes = ctypes

        class _FileTime(ctypes.Structure):
            _fields_ = [("low", wintypes.DWORD), ("high", wintypes.DWORD)]

        class _ByHandleFileInformation(ctypes.Structure):
            _fields_ = [
                ("attributes", wintypes.DWORD),
                ("creation_time", _FileTime),
                ("last_access_time", _FileTime),
                ("last_write_time", _FileTime),
                ("volume_serial_number", wintypes.DWORD),
                ("file_size_high", wintypes.DWORD),
                ("file_size_low", wintypes.DWORD),
                ("number_of_links", wintypes.DWORD),
                ("file_index_high", wintypes.DWORD),
                ("file_index_low", wintypes.DWORD),
            ]

        self._file_information_struct = _ByHandleFileInformation
        dll = ctypes.WinDLL("kernel32", use_last_error=True)
        self._create_file = dll.CreateFileW
        self._create_file.argtypes = [
            wintypes.LPCWSTR,
            wintypes.DWORD,
            wintypes.DWORD,
            ctypes.c_void_p,
            wintypes.DWORD,
            wintypes.DWORD,
            wintypes.HANDLE,
        ]
        self._create_file.restype = wintypes.HANDLE
        self._close_handle = dll.CloseHandle
        self._close_handle.argtypes = [wintypes.HANDLE]
        self._close_handle.restype = wintypes.BOOL
        self._get_file_information = dll.GetFileInformationByHandle
        self._get_file_information.argtypes = [
            wintypes.HANDLE,
            ctypes.POINTER(_ByHandleFileInformation),
        ]
        self._get_file_information.restype = wintypes.BOOL
        self._invalid_handle = wintypes.HANDLE(-1).value

    def open_reparse_aware(
        self, path: str, *, share_delete: bool = True, share_write: bool = True
    ) -> int:
        """Open ``path`` without following a trailing symlink or reparse point."""

        if type(share_delete) is not bool or type(share_write) is not bool:
            raise TypeError("native sharing selections must be boolean")
        handle = self._create_file(
            path,
            _GENERIC_READ,
            _FILE_SHARE_READ
            | (_FILE_SHARE_WRITE if share_write else 0)
            | (_FILE_SHARE_DELETE if share_delete else 0),
            None,
            _OPEN_EXISTING,
            _FILE_FLAG_BACKUP_SEMANTICS | _FILE_FLAG_OPEN_REPARSE_POINT,
            None,
        )
        if not handle or handle == self._invalid_handle:
            raise OSError(
                self._ctypes.get_last_error(), "cache lock path could not be opened"
            )
        return handle

    def close(self, handle: int) -> None:
        self._close_handle(handle)

    def file_identity(self, handle: int) -> tuple[int, int, int]:
        info = self._file_information_struct()
        if not self._get_file_information(handle, self._ctypes.byref(info)):
            raise OSError(
                self._ctypes.get_last_error(),
                "cache lock file identity inspection failed",
            )
        return (
            int(info.volume_serial_number),
            int(info.file_index_high),
            int(info.file_index_low),
        )


def _default_windows_kernel32() -> _Kernel32Windows:
    return _Kernel32Windows()


def _default_get_osfhandle(descriptor: int) -> int:
    import msvcrt

    return msvcrt.get_osfhandle(descriptor)


def _windows_identity_matches(
    lock_path: Path,
    descriptor: int,
    *,
    kernel32: object | None = None,
    get_osfhandle: Callable[[int], int] | None = None,
) -> bool:
    """Compare path vs. descriptor identity via ``GetFileInformationByHandle``.

    A replaced or reparse-point lock file can make bare ``st_ino`` comparison
    either a no-op (falsely equal) or a flake (spuriously unequal) on Windows.
    Reopening the path without following reparse points and comparing Win32
    file-index/volume identity against the held descriptor's own identity is
    the reliable mechanism for this comparison.
    """

    kernel = kernel32 if kernel32 is not None else _default_windows_kernel32()
    resolve_handle = (
        get_osfhandle if get_osfhandle is not None else _default_get_osfhandle
    )
    try:
        path_handle = kernel.open_reparse_aware(str(lock_path))
        try:
            path_identity = kernel.file_identity(path_handle)
        finally:
            kernel.close(path_handle)
        descriptor_identity = kernel.file_identity(resolve_handle(descriptor))
    except OSError:
        # Fail closed: if identity cannot be verified, treat it as unsafe rather
        # than assuming the path and descriptor still name the same file.
        return False
    return path_identity == descriptor_identity


def _is_windows() -> bool:
    """Indirection over ``os.name`` so tests can select the Windows identity path
    without patching the real ``os.name`` (which pathlib also consults, and which
    breaks ``Path`` construction when patched to ``"nt"`` on a non-Windows host)."""

    return os.name == "nt"


def _identity_matches(
    lock_path: Path,
    path_metadata: os.stat_result,
    descriptor: int,
    descriptor_metadata: os.stat_result,
) -> bool:
    """Return whether ``lock_path`` and the held descriptor name the same file."""

    if _is_windows():
        return _windows_identity_matches(lock_path, descriptor)
    return (path_metadata.st_dev, path_metadata.st_ino) == (
        descriptor_metadata.st_dev,
        descriptor_metadata.st_ino,
    )


def _acquire(
    descriptor: int,
    path: Path,
    *,
    timeout_seconds: float = _LOCK_TIMEOUT_SECONDS,
    deadline_monotonic: float | None = None,
) -> None:
    deadline = (
        time.monotonic() + timeout_seconds
        if deadline_monotonic is None
        else deadline_monotonic
    )
    while True:
        if deadline_monotonic is not None and time.monotonic() >= deadline:
            raise CacheLockError(f"cache lock acquisition timed out: {path}")
        try:
            if os.name == "nt":
                import msvcrt

                os.lseek(descriptor, 0, os.SEEK_SET)
                msvcrt.locking(descriptor, msvcrt.LK_NBLCK, 1)
            else:
                import fcntl

                fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return
        except OSError as exc:
            if exc.errno not in {errno.EACCES, errno.EAGAIN}:
                raise CacheLockError(
                    f"cache lock could not be acquired: {path}"
                ) from exc
            if time.monotonic() >= deadline:
                raise CacheLockError(
                    f"cache lock acquisition timed out: {path}"
                ) from exc
            time.sleep(
                _LOCK_RETRY_SECONDS
                if deadline_monotonic is None
                else min(_LOCK_RETRY_SECONDS, max(0.0, deadline - time.monotonic()))
            )


def _release(descriptor: int) -> None:
    if os.name == "nt":
        import msvcrt

        os.lseek(descriptor, 0, os.SEEK_SET)
        msvcrt.locking(descriptor, msvcrt.LK_UNLCK, 1)
    else:
        import fcntl

        fcntl.flock(descriptor, fcntl.LOCK_UN)


def _require_safe_ancestors(path: Path) -> None:
    try:
        require_safe_directory(Path(path).absolute())
    except UnsafeFilesystemPathError as exc:
        raise CacheLockError(f"cache lock ancestor is unsafe: {path}") from exc


class IdleLockRetirementError(CacheLockError):
    """An idle-lock retirement refused; ``state`` is ``live`` or ``foreign``."""

    def __init__(self, state: str, message: str) -> None:
        super().__init__(message)
        self.state = state


# A lock file written by this owner holds nothing, or the one placeholder byte
# ``exclusive_cache_lock`` writes so Windows can lock byte 0.
_IDLE_LOCK_CONTENT = (b"", b"\0")


def _idle_lock_view(descriptor: int) -> tuple[os.stat_result, bytes]:
    """Type, link count, size and bytes read THROUGH the descriptor that holds
    the lock (Windows locks are mandatory; nothing else may read the byte)."""
    opened = os.fstat(descriptor)
    if not stat.S_ISREG(opened.st_mode) or opened.st_nlink != 1 or opened.st_size > 1:
        raise IdleLockRetirementError(
            "foreign", "lock coordinate is not this owner's direct lock file"
        )
    position = os.lseek(descriptor, 0, os.SEEK_CUR)
    try:
        os.lseek(descriptor, 0, os.SEEK_SET)
        content = os.read(descriptor, 2)
    finally:
        os.lseek(descriptor, position, os.SEEK_SET)
    if content not in _IDLE_LOCK_CONTENT:
        raise IdleLockRetirementError(
            "foreign", "lock coordinate holds data this owner never writes"
        )
    return opened, content


def _security_of(path: Path | None = None, *, handle: int | None = None) -> dict:
    from literate_ai.adapters.project_layout_native_security import (
        native_security_identity,
        native_security_identity_of_handle,
    )

    if handle is not None:
        return native_security_identity_of_handle(handle)
    return native_security_identity(path)


@contextmanager
def hold_idle_lock(path: Path) -> Iterator[int]:
    """Win ONE existing lock of this owner without waiting, and keep it.

    Preflight custody for retirement: refuses ``live`` when another holder
    has it, ``foreign`` when the node is not this owner's direct lock file
    (type, link count, bytes read THROUGH the held descriptor, path identity).
    Nothing is created. Yields the held descriptor; release and close follow.
    """
    path = Path(path).absolute()
    _require_safe_ancestors(path.parent)
    before = path.lstat()
    if stat_is_link_or_reparse(before) or not stat.S_ISREG(before.st_mode):
        raise IdleLockRetirementError("foreign", f"lock coordinate is unsafe: {path}")
    flags = os.O_RDWR | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(path, flags)
    except PermissionError as exc:
        raise IdleLockRetirementError("live", f"lock is held: {path}") from exc
    try:
        try:
            _acquire(descriptor, path, timeout_seconds=0)
        except CacheLockError as exc:
            raise IdleLockRetirementError("live", f"lock is held: {path}") from exc
        try:
            opened, _content = _idle_lock_view(descriptor)
            if not _identity_matches(path, path.lstat(), descriptor, opened):
                raise IdleLockRetirementError(
                    "foreign", f"lock coordinate changed while held: {path}"
                )
            yield descriptor
        finally:
            _release(descriptor)
    finally:
        os.close(descriptor)


def _retire_held(path: Path, destination: Path, descriptor: int) -> str:
    """POSIX: move the node this descriptor holds locked; nothing is unlinked."""
    from literate_ai.adapters.exclusive_directory import (
        directory_node,
        move_file_between_owned_parents_exclusive,
    )

    opened, content = _idle_lock_view(descriptor)
    if not _identity_matches(path, path.lstat(), descriptor, opened):
        raise IdleLockRetirementError(
            "foreign", f"lock coordinate changed before retirement: {path}"
        )
    security = _security_of(path)
    try:
        move_file_between_owned_parents_exclusive(
            path,
            destination,
            expected_source=(opened.st_dev, opened.st_ino, opened.st_mode),
            expected_source_parent=directory_node(path.parent),
            expected_destination_parent=directory_node(destination.parent),
        )
    except ValueError as exc:
        raise IdleLockRetirementError(
            "foreign", f"lock coordinate changed during retirement: {path}"
        ) from exc
    moved = destination.lstat()
    if (
        not _identity_matches(destination, moved, descriptor, os.fstat(descriptor))
        or _idle_lock_view(descriptor)[1] != content
        or _security_of(destination) != security
    ):
        raise IdleLockRetirementError(
            "foreign", f"retired lock is not the proven node; preserved: {path}"
        )
    return "retired"


def retire_idle_lock(path: Path, destination: Path, *, held: int | None = None) -> str:
    """Retire ONE idle lock file of this owner into owned history (row 26).

    Never an unlink and never a pathname decision. This process wins the
    owner's own exclusive lock WITHOUT waiting through its own descriptor (a
    held lock refuses ``live``), or BORROWS ``held``: a descriptor this
    process already holds locked for ``path`` (``hold_idle_lock`` or a gate
    acquired with ``exclusive_cache_lock``; POSIX only, so the lock is never
    released between preflight and retirement). It inspects type, link
    count, bytes and access-control identity THROUGH that descriptor and
    moves exactly that native node with the existing exclusive no-replace
    mover into ``destination`` (a fresh name inside a directory the caller
    owns, such as its journal). After the move the destination must still be
    the locked node; a substitute is refused ``foreign`` and preserved where
    it landed. Windows wins the lock, releases it, reopens with NO sharing and
    DELETE access (any concurrent opener refuses ``live``), revalidates bytes,
    type, links and security on that final exclusive handle, and renames THAT
    handle with replace disabled; a caller holding the lock must release it
    first. Returns ``"retired"`` or ``"absent"``.
    """
    path, destination = Path(path).absolute(), Path(destination).absolute()
    _require_safe_ancestors(path.parent)
    _require_safe_ancestors(destination.parent)
    if held is not None:
        if _is_windows():
            raise IdleLockRetirementError(
                "live", "Windows retirement cannot borrow a held lock handle"
            )
        return _retire_held(path, destination, held)
    try:
        before = path.lstat()
    except FileNotFoundError:
        return "absent"
    if stat_is_link_or_reparse(before) or not stat.S_ISREG(before.st_mode):
        raise IdleLockRetirementError("foreign", f"lock coordinate is unsafe: {path}")
    flags = os.O_RDWR | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(path, flags)
    except FileNotFoundError:
        return "absent"
    except PermissionError as exc:
        raise IdleLockRetirementError("live", f"lock is held: {path}") from exc
    if _is_windows():
        return _retire_idle_lock_windows(path, destination, descriptor)
    try:
        try:
            _acquire(descriptor, path, timeout_seconds=0)
        except CacheLockError as exc:
            raise IdleLockRetirementError("live", f"lock is held: {path}") from exc
        try:
            return _retire_held(path, destination, descriptor)
        finally:
            _release(descriptor)
    finally:
        os.close(descriptor)


def _retire_idle_lock_windows(
    path: Path, destination: Path, descriptor: int
) -> str:  # pragma: no cover - native Windows only
    import msvcrt

    kernel = _Kernel32Windows()
    try:
        # Win the mandatory byte lock FIRST; only then read through it.
        try:
            _acquire(descriptor, path, timeout_seconds=0)
        except CacheLockError as exc:
            raise IdleLockRetirementError("live", f"lock is held: {path}") from exc
        try:
            opened, content = _idle_lock_view(descriptor)
            handle = msvcrt.get_osfhandle(descriptor)
            proven = kernel.file_identity(handle)
            security = _security_of(handle=handle)
            if not _identity_matches(path, path.lstat(), descriptor, opened):
                raise IdleLockRetirementError(
                    "foreign", f"lock coordinate changed before retirement: {path}"
                )
        finally:
            _release(descriptor)
    finally:
        os.close(descriptor)
    # GENERIC_READ | DELETE, NO sharing: any other open handle (a peer about to
    # lock) makes this open fail, so only an unopened node is moved.
    exclusive = kernel._create_file(
        str(path),
        _GENERIC_READ | 0x00010000,
        0,
        None,
        _OPEN_EXISTING,
        _FILE_FLAG_BACKUP_SEMANTICS | _FILE_FLAG_OPEN_REPARSE_POINT,
        None,
    )
    if not exclusive or exclusive == kernel._invalid_handle:
        raise IdleLockRetirementError(
            "live", f"lock was opened by another holder during retirement: {path}"
        )
    try:
        final = msvcrt.open_osfhandle(exclusive, os.O_RDONLY | os.O_BINARY)
    except BaseException:
        kernel.close(exclusive)
        raise
    try:
        # Same-inode data can change during the handoff: revalidate THIS
        # owner's bytes, type, links and security on the final exclusive node.
        if (
            kernel.file_identity(exclusive) != proven
            or _idle_lock_view(final)[1] != content
            or _security_of(handle=exclusive) != security
            or stat_is_link_or_reparse(path.lstat())
        ):
            raise IdleLockRetirementError(
                "foreign", f"lock coordinate changed during retirement: {path}"
            )
        from literate_ai.adapters.retained_receipt_candidate_output import (
            _WindowsOutput,
        )

        # Rename the exclusively held handle; ReplaceIfExists is FALSE.
        _WindowsOutput().move(final, destination)
        del opened
    finally:
        os.close(final)
    return "retired"


__all__ = [
    "CacheLockError",
    "IdleLockRetirementError",
    "cache_lock_path",
    "exclusive_cache_lock",
    "hold_idle_lock",
    "retire_idle_lock",
]

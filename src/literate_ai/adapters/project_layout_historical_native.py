"""Native Windows custody for the §7.3 historical anchors (PROJECT-LAYOUT-001).

The POSIX anchors hold a directory DESCRIPTOR per component and open every
child ``O_NOFOLLOW`` relative to it, prove privacy by effective uid, mode
0700/0600 and the absence of POSIX ACL entries, and create children with
``mkdirat``/``openat(O_EXCL)`` relative to the held parent
(``project_layout_historical_recovery``). This module is the Windows
equivalent the same callers dispatch to:

* CUSTODY: every component of a held chain is opened by ``CreateFileW`` with
  ``FILE_FLAG_OPEN_REPARSE_POINT`` (a reparse point is opened as itself, never
  followed, and refused) and WITHOUT ``FILE_SHARE_DELETE``. Windows refuses to
  rename or delete a file or directory while a handle without delete sharing
  is open on it, so for as long as the chain is held no component can be
  renamed, deleted or substituted by a junction/symlink: a child named below a
  held chain is the child of the held node (the custody the POSIX ``dirfd``
  gives). Each held node's identity is its handle's volume serial and file
  index (``GetFileInformationByHandle``), re-bound to the named path.
* PRIVACY (the POSIX ``st_uid == geteuid()`` + 0700/0600 + no ACL entries):
  the owner SID read from the node's OWN handle (``GetSecurityInfo`` through
  ``project_layout_native_security``) must be this process token's user SID,
  and the DACL read from the same handle must be present and grant nothing
  (any non-zero allow mask) to any principal other than this user, SYSTEM or
  Administrators (``project_layout_migration.nt_private_violations``, the
  layout's existing NT privacy decision). A NULL DACL refuses.
* BIRTH (the POSIX ``mkdirat(0700)``/``openat(O_EXCL, 0600)``): a child is
  created exclusively (``CreateDirectoryW`` / ``CreateFileW(CREATE_NEW)``)
  below a parent whose privacy was proven through its held handle, so its
  DACL is inherited from that private parent; the child's privacy is then
  proven through ITS OWN handle before any byte is written or any record
  relies on it. Nothing is ever repaired: a child that is not private refuses
  typed (an anchor directory is left for review, an unwritten record is
  never linked).
* DURABILITY: file bytes are flushed (``FlushFileBuffers``). A directory
  entry flush has no Win32 equivalent without write access to the directory;
  as in ``project_layout_filesystem`` the Windows directory checks certify
  namespace identity, not power-loss durability of the directory entry.

``modelled(kernel)`` is the test seam (as ``_cache_lock._Kernel32Windows`` is
substituted elsewhere): Linux unit controls run THESE code paths against a
modelled kernel; the native ctypes kernel below is exercised only on Windows.
"""

from __future__ import annotations

import contextvars
import errno
import os
import struct
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

_PLATFORM = contextvars.ContextVar("historical_native_platform", default=None)
_KERNEL = contextvars.ContextVar("historical_native_kernel", default=None)

FILE_ATTRIBUTE_DIRECTORY = 0x10
FILE_ATTRIBUTE_REPARSE_POINT = 0x400
_SE_SELF_RELATIVE = 0x8000


def windows() -> bool:
    forced = _PLATFORM.get()
    return os.name == "nt" if forced is None else forced == "nt"


@contextmanager
def modelled(kernel):
    """Run the Windows code paths against ``kernel`` (unit-test seam)."""
    platform, chosen = _PLATFORM.set("nt"), _KERNEL.set(kernel)
    try:
        yield kernel
    finally:
        _KERNEL.reset(chosen)
        _PLATFORM.reset(platform)


def kernel():
    chosen = _KERNEL.get()
    return chosen if chosen is not None else _native_kernel()


@dataclass(frozen=True, eq=False)
class Held:
    """One held Windows node: its path (unchangeable while held), its open
    handle (no delete sharing) and its native identity (volume, file index)."""

    path: Path
    handle: object
    identity: tuple


def _fail(code: str, message: str) -> None:
    from literate_ai.adapters.project_layout_historical_recovery import _fail as fail

    fail(code, message)


def _identity(info: dict) -> tuple:
    return (int(info["volume"]), int(info["index"]))


def stat_identity(value) -> tuple:
    """The (volume, file index) Python reports in ``os.lstat`` on Windows."""
    return (int(value.st_dev), int(value.st_ino))


def open_node(path: Path, *, directory: bool, code: str) -> Held:
    """Open ``path`` as itself (never through a reparse point), held without
    delete sharing; a reparse point or the wrong kind refuses typed."""
    k = kernel()
    handle = k.open(str(path), directory=directory)
    try:
        info = k.information(handle)
        attributes = int(info["attributes"])
        if attributes & FILE_ATTRIBUTE_REPARSE_POINT:
            _fail(code, f"link or reparse point at {path}")
        if bool(attributes & FILE_ATTRIBUTE_DIRECTORY) != directory:
            _fail(code, f"{'non-directory' if directory else 'directory'} at {path}")
        return Held(Path(path), handle, _identity(info))
    except BaseException:
        k.close(handle)
        raise


def close(held: Held) -> None:
    kernel().close(held.handle)


def stat_of(held: Held, *, code: str):
    """``os.lstat`` of the held path, bound to the held handle's identity
    (the path cannot change while held; a mismatch refuses)."""
    live = os.lstat(held.path)
    if (
        stat_identity(live) != held.identity
        or _identity(kernel().information(held.handle)) != held.identity
    ):
        _fail(code, f"held node is no longer named by its path: {held.path}")
    return live


def security(held: Held) -> dict:
    return kernel().security(held.handle)


def children(held: Held, *, code: str):
    """The names below the HELD directory, STREAMED one entry at a time
    (``FindFirstFileW``/``FindNextFileW`` on the held path, which cannot be
    renamed or replaced while held): no list is materialized and nothing is
    read ahead, so the caller's entry budget stops the enumeration at the
    first entry past it (``observe_held_directory``) and the search handle
    is closed. The held identity is re-bound before and after a complete
    enumeration."""
    before = stat_of(held, code=code)
    k = kernel()
    search, name = k.find_first(str(held.path))
    try:
        while name is not None:
            if name not in (".", ".."):
                yield name
            name = k.find_next(search)
    finally:
        k.find_close(search)
    after = stat_of(held, code=code)
    if stat_identity(before) != stat_identity(after):
        _fail(code, "directory changed during observation")


def entry(held: Held, name: str):
    try:
        return os.lstat(held.path / name)
    except FileNotFoundError:
        return None


def read_file(directory: Held, name: str, *, maximum: int, code: str):
    """(stat, content, security) of ONE regular single-link leaf below the
    held ``directory``, read through ONE handle opened without following a
    reparse point and shared for READ only (no writer, no rename while
    read); information before and after; the name re-bound to the handle."""
    k = kernel()
    leaf = open_node(directory.path / name, directory=False, code=code)
    try:
        before = k.information(leaf.handle)
        if int(before["links"]) != 1 or int(before["size"]) > maximum:
            _fail(code, f"not a bounded regular single-link file: {name}")
        chunks, seen = [], 0
        while seen < int(before["size"]):
            chunk = k.read(leaf.handle, min(1024 * 1024, int(before["size"]) - seen))
            if not chunk:
                break
            chunks.append(chunk)
            seen += len(chunk)
        if seen != int(before["size"]) or k.read(leaf.handle, 1):
            _fail(code, f"file changed size during observation: {name}")
        observed = k.security(leaf.handle)
        after = k.information(leaf.handle)
        named = os.lstat(directory.path / name)
    finally:
        close(leaf)
    if before != after or stat_identity(named) != leaf.identity:
        _fail(code, f"file changed during observation: {name}")
    return named, b"".join(chunks), observed


def make_directory(parent: Held, name: str) -> None:
    """Exclusive creation below the HELD, privacy-proven parent (the DACL is
    inherited from it); ``FileExistsError`` propagates. The caller proves the
    child's privacy through its own handle before relying on it."""
    kernel().create_directory(str(parent.path / name))


def create_file(
    parent: Held,
    name: str,
    data: bytes,
    *,
    code: str,
    private: bool = True,
    on_created=None,
) -> None:
    """Exclusive ``CREATE_NEW`` leaf below the held parent: its privacy is
    proven through ITS OWN handle BEFORE any byte is written; then every byte
    (short writes continue, EINTR retries, 0 refuses), the size re-read from
    the handle, and ``FlushFileBuffers``. ``FileExistsError`` propagates.

    ``on_created((volume, index))``: the creator's ownership witness, read
    from the ORIGINAL new handle immediately after the exclusive create,
    before the privacy proof, any byte, the flush or the close (never by a
    later name observation), so a failure at any later boundary still
    leaves the creator the proof of what it created."""
    k = kernel()
    handle = k.create_new(str(parent.path / name))
    try:
        info = k.information(handle)
        if on_created is not None:
            on_created(_identity(info))
        if (
            int(info["attributes"])
            & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY)
            or int(info["links"]) != 1
        ):
            _fail(code, f"created leaf is not a regular file: {name}")
        if private:
            require_private(k.security(handle), code=code, label=name)
        view, written = memoryview(data), 0
        while written < len(data):
            try:
                count = k.write(handle, bytes(view[written:]))
            except InterruptedError:
                continue
            if type(count) is not int or count <= 0 or count > len(data) - written:
                _fail(code, f"short write of {name}")
            written += count
        if int(k.information(handle)["size"]) != len(data):
            _fail(code, f"incomplete write of {name}")
        k.flush(handle)
        if stat_identity(os.lstat(parent.path / name)) != _identity(info):
            _fail(code, f"created leaf is not named by its path: {name}")
    finally:
        k.close(handle)


def sid_string(raw: bytes) -> str | None:
    """A binary SID as its string form (S-R-A-S1-...); None when malformed."""
    if len(raw) < 8:
        return None
    revision, count = raw[0], raw[1]
    if revision != 1 or len(raw) < 8 + 4 * count:
        return None
    authority = int.from_bytes(raw[2:8], "big")
    subs = struct.unpack_from(f"<{count}I", raw, 8) if count else ()
    return "S-1-" + "-".join(str(part) for part in (authority, *subs))


# ACE types whose SID follows the mask directly, and the object ACE types
# (flags, optional object and inherited-object GUIDs, then the SID).
_PLAIN_ACES = frozenset({0, 1, 2, 3, 9, 10, 13})
_OBJECT_ACES = frozenset({5, 6, 7, 8, 11, 12, 15, 16})


def ace_triples(dacl_hex: str | None):
    """(type, mask, SID string or None) for every ACE of a raw DACL."""
    from literate_ai.adapters.project_layout_native_security import decode_acl

    if dacl_hex is None:
        return None
    triples = []
    for ace in decode_acl(bytes.fromhex(dacl_hex)):
        body = bytes.fromhex(ace["body"])
        sid = None
        if ace["type"] in _PLAIN_ACES:
            sid = sid_string(body)
        elif ace["type"] in _OBJECT_ACES and len(body) >= 4:
            (flags,) = struct.unpack_from("<I", body, 0)
            offset = 4 + (16 if flags & 1 else 0) + (16 if flags & 2 else 0)
            sid = sid_string(body[offset:])
        triples.append((ace["type"], ace["mask"], sid))
    return triples


def require_private(observed: dict, *, code: str, label) -> None:
    """The Windows equivalent of uid == euid, mode 0700/0600 and no ACL
    entries: an NT identity owned by THIS user whose DACL grants nothing to
    any other principal than this user, SYSTEM or Administrators; an allow
    ACE whose SID cannot be decoded is foreign. Never repaired."""
    from literate_ai.adapters.project_layout_migration import nt_private_violations

    if observed.get("kind") != "nt":
        _fail(code, f"no native NT security identity for {label}")
    user = kernel().user_sid()
    triples = ace_triples(observed.get("dacl"))
    if triples is not None:
        triples = [
            (kind, mask, sid or "<undecodable SID>") for kind, mask, sid in triples
        ]
    violations = nt_private_violations(observed.get("owner"), triples, user_sid=user)
    if observed.get("owner") != user:
        violations = sorted(
            {*violations, f"owner {observed.get('owner')} is not this user"}
        )
    if violations:
        _fail(code, f"not private to this user ({', '.join(violations)}): {label}")


# ---------------------------------------------------------------------------
# The native kernel (Windows only; substituted by ``modelled`` in unit tests)
# ---------------------------------------------------------------------------

_NATIVE = None


def _native_kernel():  # pragma: no cover - native Windows only
    global _NATIVE
    if _NATIVE is None:
        _NATIVE = _WindowsAnchorKernel()
    return _NATIVE


_GENERIC_READ, _GENERIC_WRITE = 0x80000000, 0x40000000
_SHARE_READ, _SHARE_WRITE = 0x1, 0x2
_CREATE_NEW, _OPEN_EXISTING = 1, 3
_FLAG_BACKUP_SEMANTICS, _FLAG_OPEN_REPARSE_POINT = 0x02000000, 0x00200000
_ATTRIBUTE_NORMAL = 0x80
_NOT_FOUND = {2, 3}  # ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND
_EXISTS = {80, 183}  # ERROR_FILE_EXISTS, ERROR_ALREADY_EXISTS


class _WindowsAnchorKernel:  # pragma: no cover - native Windows only
    """Explicit Win32 prototypes (the ``_cache_lock._Kernel32Windows`` style)."""

    def __init__(self) -> None:
        import ctypes
        from ctypes import wintypes

        self._ctypes = ctypes

        class _FileTime(ctypes.Structure):
            _fields_ = [("low", wintypes.DWORD), ("high", wintypes.DWORD)]

        class _Information(ctypes.Structure):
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

        self._information_struct = _Information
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
        self._create_directory = dll.CreateDirectoryW
        self._create_directory.argtypes = [wintypes.LPCWSTR, ctypes.c_void_p]
        self._create_directory.restype = wintypes.BOOL
        self._read_file = dll.ReadFile
        self._read_file.argtypes = [
            wintypes.HANDLE,
            ctypes.c_void_p,
            wintypes.DWORD,
            ctypes.POINTER(wintypes.DWORD),
            ctypes.c_void_p,
        ]
        self._read_file.restype = wintypes.BOOL
        self._write_file = dll.WriteFile
        self._write_file.argtypes = [
            wintypes.HANDLE,
            ctypes.c_void_p,
            wintypes.DWORD,
            ctypes.POINTER(wintypes.DWORD),
            ctypes.c_void_p,
        ]
        self._write_file.restype = wintypes.BOOL
        self._flush = dll.FlushFileBuffers
        self._flush.argtypes = [wintypes.HANDLE]
        self._flush.restype = wintypes.BOOL
        self._close = dll.CloseHandle
        self._close.argtypes = [wintypes.HANDLE]
        self._close.restype = wintypes.BOOL
        self._information = dll.GetFileInformationByHandle
        self._information.argtypes = [wintypes.HANDLE, ctypes.POINTER(_Information)]
        self._information.restype = wintypes.BOOL
        self._invalid = wintypes.HANDLE(-1).value

        class _FindData(ctypes.Structure):
            _fields_ = [
                ("attributes", wintypes.DWORD),
                ("creation_time", _FileTime),
                ("last_access_time", _FileTime),
                ("last_write_time", _FileTime),
                ("file_size_high", wintypes.DWORD),
                ("file_size_low", wintypes.DWORD),
                ("reserved0", wintypes.DWORD),
                ("reserved1", wintypes.DWORD),
                ("file_name", wintypes.WCHAR * 260),
                ("alternate_file_name", wintypes.WCHAR * 14),
            ]

        self._find_data = _FindData
        self._find_first = dll.FindFirstFileW
        self._find_first.argtypes = [wintypes.LPCWSTR, ctypes.POINTER(_FindData)]
        self._find_first.restype = wintypes.HANDLE
        self._find_next = dll.FindNextFileW
        self._find_next.argtypes = [wintypes.HANDLE, ctypes.POINTER(_FindData)]
        self._find_next.restype = wintypes.BOOL
        self._find_close_function = dll.FindClose
        self._find_close_function.argtypes = [wintypes.HANDLE]
        self._find_close_function.restype = wintypes.BOOL

    def _error(self, message: str):
        code = self._ctypes.get_last_error()
        if code in _NOT_FOUND:
            return FileNotFoundError(errno.ENOENT, message)
        if code in _EXISTS:
            return FileExistsError(errno.EEXIST, message)
        return OSError(code, message)

    def _handle(self, handle, message: str):
        if not handle or handle == self._invalid:
            raise self._error(message)
        return handle

    def open(self, path: str, *, directory: bool):
        # No FILE_SHARE_DELETE: the node cannot be renamed or deleted while
        # held. A read leaf is shared for READ only (no concurrent writer).
        share = _SHARE_READ | (_SHARE_WRITE if directory else 0)
        return self._handle(
            self._create_file(
                path,
                _GENERIC_READ,
                share,
                None,
                _OPEN_EXISTING,
                _FLAG_BACKUP_SEMANTICS | _FLAG_OPEN_REPARSE_POINT,
                None,
            ),
            f"open {path}",
        )

    def create_new(self, path: str):
        return self._handle(
            self._create_file(
                path,
                _GENERIC_READ | _GENERIC_WRITE,
                _SHARE_READ,
                None,
                _CREATE_NEW,
                _ATTRIBUTE_NORMAL | _FLAG_OPEN_REPARSE_POINT,
                None,
            ),
            f"create {path}",
        )

    def create_directory(self, path: str) -> None:
        if not self._create_directory(path, None):
            raise self._error(f"create directory {path}")

    def information(self, handle) -> dict:
        info = self._information_struct()
        if not self._information(handle, self._ctypes.byref(info)):
            raise self._error("GetFileInformationByHandle failed")
        return {
            "attributes": int(info.attributes),
            "volume": int(info.volume_serial_number),
            "index": (int(info.file_index_high) << 32) | int(info.file_index_low),
            "links": int(info.number_of_links),
            "size": (int(info.file_size_high) << 32) | int(info.file_size_low),
            "written": (int(info.last_write_time.high) << 32)
            | int(info.last_write_time.low),
        }

    def read(self, handle, size: int) -> bytes:
        from ctypes import wintypes

        buffer = self._ctypes.create_string_buffer(size)
        count = wintypes.DWORD()
        if not self._read_file(handle, buffer, size, self._ctypes.byref(count), None):
            raise self._error("ReadFile failed")
        return buffer.raw[: count.value]

    def write(self, handle, data: bytes) -> int:
        from ctypes import wintypes

        count = wintypes.DWORD()
        if not self._write_file(
            handle, data, len(data), self._ctypes.byref(count), None
        ):
            raise self._error("WriteFile failed")
        return int(count.value)

    def flush(self, handle) -> None:
        if not self._flush(handle):
            raise self._error("FlushFileBuffers failed")

    def security(self, handle) -> dict:
        from literate_ai.adapters.project_layout_native_security import (
            native_security_identity_of_handle,
        )

        return native_security_identity_of_handle(handle)

    def user_sid(self) -> str:
        from literate_ai.adapters.project_layout_migration import _nt_current_user_sid

        return _nt_current_user_sid()

    def close(self, handle) -> None:
        self._close(handle)

    def find_first(self, directory: str):
        """(search handle, first name): ONE entry per call, no read-ahead
        by this process (ERROR_NO_MORE_FILES ends the enumeration)."""
        data = self._find_data()
        handle = self._find_first(
            directory.rstrip("\\/") + "\\*", self._ctypes.byref(data)
        )
        if not handle or handle == self._invalid:
            raise self._error(f"enumerate {directory}")
        return handle, data.file_name

    def find_next(self, handle):
        data = self._find_data()
        if not self._find_next(handle, self._ctypes.byref(data)):
            if self._ctypes.get_last_error() == 18:  # ERROR_NO_MORE_FILES
                return None
            raise self._error("FindNextFileW failed")
        return data.file_name

    def find_close(self, handle) -> None:
        self._find_close_function(handle)


__all__ = [
    "Held",
    "ace_triples",
    "children",
    "close",
    "create_file",
    "entry",
    "make_directory",
    "modelled",
    "open_node",
    "read_file",
    "require_private",
    "security",
    "sid_string",
    "stat_of",
    "windows",
]

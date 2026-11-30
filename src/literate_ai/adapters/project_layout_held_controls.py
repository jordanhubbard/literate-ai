"""Native custody of held layout coordination descriptors; grants no ownership.

POSIX behaviour is unchanged: directories are held by ``O_DIRECTORY`` descriptors,
controls are opened relative to them with ``dir_fd``, and no registry is kept.

Windows differs in two ways that the original owners must respect:

* Byte-range locks are mandatory. While an owner holds a coordination lock byte,
  a second handle cannot read it (ERROR_LOCK_VIOLATION). Owners therefore register
  their held descriptors here and the coordination observers read a held file only
  through its holder's own descriptor, after proving by native file ID that the
  name still resolves to that descriptor (as ``native_project_removal`` does).
* A file, or a directory containing an open file, can be renamed only when every
  open handle allows FILE_SHARE_DELETE. Held directories and controls are opened
  through the existing reparse-aware ``_Kernel32Windows`` wrapper with delete
  sharing, so the owner's own exclusive rename of the held namespace remains
  possible while every identity check stays bound to the native file ID.

Nothing here is serialized, reconstructed from a journal, or used as a writer.
"""

from __future__ import annotations

import hashlib
import os
import stat
from contextlib import contextmanager
from contextvars import ContextVar
from pathlib import Path

from literate_ai._filesystem import stat_is_link_or_reparse
from literate_ai.adapters.project_layout_planning import ProjectLayoutPlanError, _stamp

_MAX_CONTROL_BYTES = 1024 * 1024
_HELD: ContextVar[tuple[int, ...]] = ContextVar(
    "project_layout_held_controls", default=()
)


def _windows() -> bool:
    return os.name == "nt"


def _kernel():
    from literate_ai._cache_lock import _Kernel32Windows

    return _Kernel32Windows()


def _osfhandle(descriptor: int) -> int:
    import msvcrt

    return msvcrt.get_osfhandle(descriptor)


def _fail(message: str) -> None:
    raise ProjectLayoutPlanError("recovery_conflict", message)


def descriptor_native(descriptor: int) -> tuple[str, list[int]]:
    """The recorded native key: POSIX (dev, ino); Windows volume + file index."""
    if _windows():
        return "nt", list(_kernel().file_identity(_osfhandle(descriptor)))
    node = os.fstat(descriptor)
    return "posix", [node.st_dev, node.st_ino]


@contextmanager
def registered(descriptors):
    """Expose held lock descriptors to same-thread observers (Windows only)."""
    descriptors = tuple(descriptors)
    if not _windows() or not descriptors:
        yield
        return
    if any(type(fd) is not int or fd < 0 for fd in descriptors):
        raise TypeError("held coordination descriptors must be open integers")
    token = _HELD.set((*_HELD.get(), *descriptors))
    try:
        yield
    finally:
        _HELD.reset(token)


def held_view(path: Path):
    """Return the coordination view through its holder's descriptor, else None.

    None means "not held here": the caller's original reader runs unchanged. The
    returned mapping has exactly the keys of ``_coordination_view``.
    """
    held = held_read(path)
    return None if held is None else held[0]


def held_read(path: Path):
    """``(view, bytes)`` read through this process's holder, else None."""
    held = _HELD.get()
    if not _windows() or not held:
        return None
    path = Path(path)
    try:
        before = path.lstat()
    except FileNotFoundError:
        return None
    if (
        stat_is_link_or_reparse(before)
        or not stat.S_ISREG(before.st_mode)
        or before.st_nlink != 1
        or before.st_size > _MAX_CONTROL_BYTES
    ):
        return None  # the original reader refuses with its own typed result
    kernel = _kernel()
    probe = kernel.open_reparse_aware(str(path))
    try:
        identity = kernel.file_identity(probe)
    finally:
        kernel.close(probe)
    descriptor = next(
        (fd for fd in held if kernel.file_identity(_osfhandle(fd)) == identity),
        None,
    )
    if descriptor is None:
        return None
    from literate_ai._cache_lock import _identity_matches

    opened = os.fstat(descriptor)
    position = os.lseek(descriptor, 0, os.SEEK_CUR)
    try:
        os.lseek(descriptor, 0, os.SEEK_SET)
        payload = bytearray()
        while len(payload) <= _MAX_CONTROL_BYTES:
            block = os.read(descriptor, _MAX_CONTROL_BYTES + 1 - len(payload))
            if not block:
                break
            payload.extend(block)
    finally:
        os.lseek(descriptor, position, os.SEEK_SET)
    after = os.fstat(descriptor)
    closing = path.lstat()
    if (
        stat_is_link_or_reparse(closing)
        or not _identity_matches(path, closing, descriptor, after)
        or kernel.file_identity(_osfhandle(descriptor)) != identity
        or len(payload) != opened.st_size
        or len(payload) > _MAX_CONTROL_BYTES
        or _stamp(opened) != _stamp(after)
        or _stamp(before) != _stamp(closing)
    ):
        _fail("held coordination endpoint changed during read")
    return {
        "node": [after.st_dev, after.st_ino, after.st_mode],
        "native_kind": "nt",
        "native_node": list(identity),
        "mode": stat.S_IMODE(after.st_mode),
        "identity": "sha256:" + hashlib.sha256(payload).hexdigest(),
        "size": len(payload),
    }, bytes(payload)


class HeldDirectory:
    """One held original directory; callers compare its node with their record."""

    def __init__(self, path: Path, stack) -> None:
        path = Path(path)
        if not _windows():
            self._fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            stack.callback(os.close, self._fd)
            return
        named = path.lstat()
        if stat_is_link_or_reparse(named) or not stat.S_ISDIR(named.st_mode):
            _fail("held coordination directory is redirected")
        self._kernel = _kernel()
        # Delete sharing permits the owner's own exclusive rename of this
        # directory; every later use proves the native ID is unchanged.
        self._handle = self._kernel.open_reparse_aware(
            str(path), share_delete=True, share_write=True
        )
        stack.callback(self._kernel.close, self._handle)
        self._identity = self._kernel.file_identity(self._handle)
        if self.node(path) is None:
            _fail("held coordination directory changed while opening")

    def node(self, path: Path) -> list[int] | None:
        """POSIX: the held descriptor's node. Windows: the node at ``path`` only
        when that name still resolves to the held native directory, else None."""
        if not _windows():
            observed = os.fstat(self._fd)
            return [observed.st_dev, observed.st_ino, observed.st_mode]
        path = Path(path)
        try:
            named = path.lstat()
            probe = self._kernel.open_reparse_aware(str(path))
        except OSError:
            return None
        try:
            same = (
                self._kernel.file_identity(probe)
                == self._kernel.file_identity(self._handle)
                == self._identity
            )
        finally:
            self._kernel.close(probe)
        closing = path.lstat()
        if (
            not same
            or stat_is_link_or_reparse(closing)
            or not stat.S_ISDIR(closing.st_mode)
            or _stamp(named)[:3] != _stamp(closing)[:3]
        ):
            return None
        return [closing.st_dev, closing.st_ino, closing.st_mode]

    def open_control(self, name: str, path: Path) -> int:
        """Open one direct control leaf of this directory, currently at ``path``."""
        if not _windows():
            return os.open(
                name, os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=self._fd
            )
        import msvcrt

        if Path(name).name != name or name in {"", ".", ".."}:
            _fail("held coordination control must be a direct leaf")
        leaf = Path(path) / name
        named = leaf.lstat()
        if (
            stat_is_link_or_reparse(named)
            or not stat.S_ISREG(named.st_mode)
            or named.st_nlink != 1
        ):
            _fail("held coordination control is redirected or not direct data")
        handle = self._kernel.open_reparse_aware(
            str(leaf), share_delete=True, share_write=True
        )
        try:
            descriptor = msvcrt.open_osfhandle(
                handle, os.O_RDONLY | getattr(os, "O_BINARY", 0)
            )
        except BaseException:
            self._kernel.close(handle)
            raise
        try:
            # The parent name must still be this held directory after the open;
            # callers then bind the leaf to its recorded native file ID.
            if self.node(path) is None or stat_is_link_or_reparse(leaf.lstat()):
                _fail("held coordination directory changed while opening control")
        except BaseException:
            os.close(descriptor)
            raise
        return descriptor


__all__ = [
    "HeldDirectory",
    "descriptor_native",
    "held_read",
    "held_view",
    "registered",
]

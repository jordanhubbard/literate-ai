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

Every entry point is a plain module function whose dependencies are module
globals it names directly (closures receive them as captured locals). Consumers
keep the existing original-delegate discipline of ``catalog_finalization._bind``:
the originals of ``BOUND_DEPENDENCIES`` (and the consumer's own imported names)
are captured at the consumer's import, and every use is preceded and followed by
a check that each attribute is still the same function with the same code,
defaults and keyword defaults. A callback that substitutes any of them refuses.
This module imports no layout planner at import time, so the planner may bind it.
Nothing here is serialized, reconstructed from a journal, or used as a writer.
"""

from __future__ import annotations

import hashlib
import os
import stat
from contextlib import contextmanager, nullcontext
from contextvars import ContextVar
from pathlib import Path
from types import SimpleNamespace

from literate_ai._cache_lock import _identity_matches
from literate_ai._filesystem import stat_is_link_or_reparse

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


def _open_osfhandle(handle: int) -> int:
    import msvcrt

    return msvcrt.open_osfhandle(handle, os.O_RDONLY | getattr(os, "O_BINARY", 0))


def _fail(message: str) -> None:
    from literate_ai.adapters.project_layout_planning import ProjectLayoutPlanError

    raise ProjectLayoutPlanError("recovery_conflict", message)


def _stamp_of(value: os.stat_result) -> tuple[int, ...]:
    from literate_ai.adapters.project_layout_planning import _stamp

    return _stamp(value)


def descriptor_native(descriptor: int) -> tuple[str, list[int]]:
    """The recorded native key: POSIX (dev, ino); Windows volume + file index."""
    if _windows():
        return "nt", list(_kernel().file_identity(_osfhandle(descriptor)))
    node = os.fstat(descriptor)
    return "posix", [node.st_dev, node.st_ino]


@contextmanager
def _registration(held, descriptors):
    token = held.set((*held.get(), *descriptors))
    try:
        yield
    finally:
        held.reset(token)


def registered(descriptors):
    """Expose held lock descriptors to same-thread observers (Windows only)."""
    descriptors = tuple(descriptors)
    if not _windows() or not descriptors:
        return nullcontext()
    if any(type(fd) is not int or fd < 0 for fd in descriptors):
        raise TypeError("held coordination descriptors must be open integers")
    return _registration(_HELD, descriptors)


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
        or _stamp_of(opened) != _stamp_of(after)
        or _stamp_of(before) != _stamp_of(closing)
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


def hold_directory(path: Path, stack):
    """Hold one original directory; callers compare ``node(path)`` with records.

    Returns ``node(path)`` and ``open_control(name, path)``. POSIX: the held
    descriptor's node and a ``dir_fd`` open (``path`` unused). Windows: the node
    at ``path`` only while that name resolves to the held native directory (else
    None), and a delete-sharing control open whose parent is re-proved after it.
    """
    path = Path(path)
    windows, fail, stamp = _windows(), _fail, _stamp_of
    reparse, lstat_of, wrap = stat_is_link_or_reparse, Path.lstat, _open_osfhandle
    if not windows:
        held = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        stack.callback(os.close, held)

        def node(_path):
            observed = os.fstat(held)
            return [observed.st_dev, observed.st_ino, observed.st_mode]

        def open_control(name, _path):
            return os.open(name, os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=held)

        return SimpleNamespace(node=node, open_control=open_control)

    named = lstat_of(path)
    if reparse(named) or not stat.S_ISDIR(named.st_mode):
        fail("held coordination directory is redirected")
    kernel = _kernel()
    # Delete sharing permits the owner's own exclusive rename of this
    # directory; every later use proves the native ID is unchanged.
    handle = kernel.open_reparse_aware(str(path), share_delete=True, share_write=True)
    stack.callback(kernel.close, handle)
    identity = kernel.file_identity(handle)

    def node(current):
        current = Path(current)
        try:
            first = lstat_of(current)
            probe = kernel.open_reparse_aware(str(current))
        except OSError:
            return None
        try:
            same = (
                kernel.file_identity(probe) == kernel.file_identity(handle) == identity
            )
        finally:
            kernel.close(probe)
        closing = lstat_of(current)
        if (
            not same
            or reparse(closing)
            or not stat.S_ISDIR(closing.st_mode)
            or stamp(first)[:3] != stamp(closing)[:3]
        ):
            return None
        return [closing.st_dev, closing.st_ino, closing.st_mode]

    def open_control(name, current):
        if Path(name).name != name or name in {"", ".", ".."}:
            fail("held coordination control must be a direct leaf")
        leaf = Path(current) / name
        observed = lstat_of(leaf)
        if (
            reparse(observed)
            or not stat.S_ISREG(observed.st_mode)
            or observed.st_nlink != 1
        ):
            fail("held coordination control is redirected or not direct data")
        opened = kernel.open_reparse_aware(
            str(leaf), share_delete=True, share_write=True
        )
        try:
            descriptor = wrap(opened)
        except BaseException:
            kernel.close(opened)
            raise
        try:
            # The parent name must still be this held directory after the open;
            # callers then bind the leaf to its recorded native file ID.
            if node(current) is None or reparse(lstat_of(leaf)):
                fail("held coordination directory changed while opening control")
        except BaseException:
            os.close(descriptor)
            raise
        return descriptor

    if node(path) is None:
        fail("held coordination directory changed while opening")
    return SimpleNamespace(node=node, open_control=open_control)


# The functions a consumer must bind through its existing delegate checks.
BOUND_ENTRY_POINTS = (
    "descriptor_native",
    "held_read",
    "held_view",
    "hold_directory",
    "registered",
)
# Module attributes those entry points reach.
BOUND_DEPENDENCIES = (
    *BOUND_ENTRY_POINTS,
    "_fail",
    "_kernel",
    "_open_osfhandle",
    "_osfhandle",
    "_registration",
    "_stamp_of",
    "_windows",
    "_identity_matches",
    "stat_is_link_or_reparse",
)


def seal_dependencies(fail, *extra, binding=None):
    """Capture original delegates now; return ``check()`` that calls ``fail``.

    The same identity + code/defaults seal as ``catalog_finalization._bind``.
    ``extra`` adds ``(module, name)`` pairs owned by the consumer (its imported
    names, or another module's attribute that reaches this one). ``binding``
    names the consumer's ``(module, name)`` that must keep holding the check.
    """
    import sys

    module = sys.modules[__name__]
    rows = []
    for owner, name in (*((module, name) for name in BOUND_DEPENDENCIES), *extra):
        value = vars(owner)[name]
        rows.append(
            (
                owner,
                name,
                value,
                getattr(value, "__code__", None),
                getattr(value, "__defaults__", None),
                getattr(value, "__kwdefaults__", None),
            )
        )
    rows = tuple(rows)

    def check():
        if binding is not None and vars(binding[0]).get(binding[1]) is not check:
            fail("original held-control delegate check changed")
        for owner, name, value, code, defaults, keywords in rows:
            if vars(owner).get(name) is not value or (
                code is not None
                and (
                    value.__code__ is not code
                    or value.__defaults__ is not defaults
                    or value.__kwdefaults__ is not keywords
                )
            ):
                fail("original held-control delegate changed")

    return check


__all__ = [
    "BOUND_DEPENDENCIES",
    "seal_dependencies",
    "BOUND_ENTRY_POINTS",
    "descriptor_native",
    "held_read",
    "held_view",
    "hold_directory",
    "registered",
]

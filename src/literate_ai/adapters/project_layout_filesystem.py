"""Migration leaf I/O; original owners remain live and the caller owns its journal.

Windows file fsync is retained. Windows directory checks below certify current
namespace identity, NOT POSIX permission bits or power-loss-durable renames.
This helper does not enable migration on an unsupported platform.
"""

from __future__ import annotations

import os
import stat
import struct
import sys
from pathlib import Path

from literate_ai._filesystem import require_safe_directory, stat_is_link_or_reparse


def _windows():
    return os.name == "nt"


def _read(path, *, maximum_bytes, fail, stamp):
    require_safe_directory(path.parent)
    before = path.lstat()
    if (
        not stat.S_ISREG(before.st_mode)
        or stat_is_link_or_reparse(before)
        or before.st_nlink != 1
        or before.st_size > maximum_bytes
    ):
        fail("path_unsafe", f"migration requires bounded direct file {path.name}")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    flags |= getattr(os, "O_BINARY", 0)
    with os.fdopen(os.open(path, flags), "rb") as stream:
        if stamp(os.fstat(stream.fileno())) != stamp(before):
            fail(
                "plan_stale", f"migration file changed before observation: {path.name}"
            )
        content = stream.read(maximum_bytes + 1)
    if stamp(path.lstat()) != stamp(before) or len(content) != before.st_size:
        fail("plan_stale", f"migration file changed during observation: {path.name}")
    return (
        [before.st_dev, before.st_ino, before.st_mode],
        content,
        stat.S_IMODE(before.st_mode),
    )


def read_migration_file(path: Path, *, maximum_bytes, fail, stamp):
    """Return the existing wire identity; add native Windows custody, not a new ID."""
    path = Path(path)
    if not _windows():
        return _read(path, maximum_bytes=maximum_bytes, fail=fail, stamp=stamp)
    from literate_ai._cache_lock import _Kernel32Windows
    from literate_ai.adapters.qualification_workspace_namespace import (
        hold_qualification_workspace_namespace,
    )

    # Ancestors are held before the first leaf metadata/read access. Keeping the
    # original leaf handle with no-write/no-delete sharing also excludes a
    # same-size, restored-timestamp writer, not merely name substitution.
    with hold_qualification_workspace_namespace(path.parent, read_only=True) as current:
        kernel = _Kernel32Windows()
        handle = kernel.open_reparse_aware(
            str(path), share_delete=False, share_write=False
        )
        try:
            original = kernel.file_identity(handle)
            current()
            result = _read(path, maximum_bytes=maximum_bytes, fail=fail, stamp=stamp)
            probe = kernel.open_reparse_aware(
                str(path), share_delete=False, share_write=False
            )
            try:
                if (
                    kernel.file_identity(probe) != original
                    or kernel.file_identity(handle) != original
                ):
                    fail("plan_stale", f"migration native file changed: {path.name}")
            finally:
                kernel.close(probe)
            current()
            return result
        finally:
            kernel.close(handle)


def _creation_witness(path: Path, descriptor: int):
    """The owner-issued NATIVE witness of a leaf, from its CREATING descriptor:
    ``[dev, ino, st_mode]`` and the complete security identity.

    Windows reads security from the ALREADY-HELD creating handle (no second
    open, share flags unchanged); POSIX reads it by path. Either way the path
    is bound to the creating descriptor's node before and after the read."""
    from literate_ai._cache_lock import _identity_matches

    opened = os.fstat(descriptor)
    before = path.lstat()
    if _windows():
        import msvcrt

        from literate_ai.adapters.project_layout_native_security import (
            native_security_identity_of_handle,
        )

        security = native_security_identity_of_handle(msvcrt.get_osfhandle(descriptor))
    else:
        from literate_ai.adapters.project_layout_native_security import (
            native_security_identity,
        )

        security = native_security_identity(path)
    after = path.lstat()
    if not all(
        _identity_matches(path, value, descriptor, opened) for value in (before, after)
    ):
        raise ValueError("migration journal native file changed")
    return [opened.st_dev, opened.st_ino, opened.st_mode], security


class DirectoryCreationCustodyError(ValueError):
    """Typed refusal: a staged directory's creation could not be proved.

    Raised BEFORE any mode change of the node in question, and the helper
    never removes, renames or rewrites either the created node or any
    replacement: both are retained for inspection (``code`` is public)."""

    code = "project.layout.directory_creation_unproved"

    def __init__(self, detail: str):
        super().__init__(f"{self.code}: {detail}")


def _refuse_directory(detail):
    raise DirectoryCreationCustodyError(detail)


_IN_MOVED_FROM, _IN_MOVED_TO, _IN_CREATE, _IN_DELETE = 0x40, 0x80, 0x100, 0x200
_IN_DELETE_SELF, _IN_MOVE_SELF, _IN_Q_OVERFLOW = 0x400, 0x800, 0x4000
_IN_ISDIR, _IN_ONLYDIR = 0x40000000, 0x01000000
_IN_NAMESPACE = (
    _IN_MOVED_FROM
    | _IN_MOVED_TO
    | _IN_CREATE
    | _IN_DELETE
    | _IN_DELETE_SELF
    | _IN_MOVE_SELF
)


class _NamespaceEvents:
    """Linux kernel namespace-event custody of ONE held directory inode.

    The watch is registered on the HELD descriptor's inode (``/proc/self/fd``)
    BEFORE the owner's ``mkdirat``; the kernel queues every create, rename and
    delete in that directory synchronously with the operation. The owner's
    creation is proved only if the queue holds exactly its own
    ``IN_CREATE|IN_ISDIR`` for the name: a swap (rename aside, move out,
    delete, foreign create/move in) or a queue overflow is visible and
    refused. Not a hostile-root defence; this is the owner's private staging."""

    def __init__(self, descriptor: int):
        import ctypes

        libc = ctypes.CDLL(None, use_errno=True)
        init = getattr(libc, "inotify_init1", None)
        add = getattr(libc, "inotify_add_watch", None)
        if init is None or add is None:
            _refuse_directory("kernel namespace events unavailable")
        init.argtypes, init.restype = [ctypes.c_int], ctypes.c_int
        add.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_uint32]
        add.restype = ctypes.c_int
        self._fd = init(os.O_NONBLOCK | os.O_CLOEXEC)
        if self._fd < 0:
            _refuse_directory("kernel namespace events unavailable")
        target = f"/proc/self/fd/{descriptor}".encode()
        self._wd = add(self._fd, target, _IN_NAMESPACE | _IN_ONLYDIR)
        if self._wd < 0:
            os.close(self._fd)
            _refuse_directory("held staging parent cannot be watched")

    def drain(self):
        events, buffer = [], b""
        while True:
            try:
                chunk = os.read(self._fd, 65536)
            except BlockingIOError:
                break
            if not chunk:
                break
            buffer += chunk
        offset = 0
        while offset + 16 <= len(buffer):
            wd, mask, cookie, length = struct.unpack_from("iIII", buffer, offset)
            raw = buffer[offset + 16 : offset + 16 + length]
            events.append((wd, mask, cookie, raw.split(b"\0", 1)[0]))
            offset += 16 + length
        if offset != len(buffer):
            _refuse_directory("kernel namespace event record truncated")
        return events

    def require(self, expected):
        events = self.drain()
        if any(mask & _IN_Q_OVERFLOW for _wd, mask, _c, _n in events) or (
            events != expected
        ):
            _refuse_directory(
                "staging parent namespace changed around the owner's creation"
            )

    def close(self):
        os.close(self._fd)


def _private_staging_parent(descriptor: int):
    """The held parent must be the OWNER's private staging directory."""
    held = os.fstat(descriptor)
    if (
        not stat.S_ISDIR(held.st_mode)
        or held.st_uid != os.geteuid()
        or held.st_mode & 0o077
    ):
        _refuse_directory("staging parent is not the owner's private directory")
    return held


def _kernel_creation_events_supported() -> bool:
    """Only Linux inotify gives an ordered, per-name, synchronous kernel record
    of the held parent's namespace. Darwin kqueue ``EVFILT_VNODE`` coalesces
    every ``NOTE_WRITE``/``NOTE_LINK`` on the parent into one knote without a
    name, so a swap between ``mkdirat`` and the first drain is
    indistinguishable from the owner's own creation; Darwin has no
    directory-creating ``open`` either. A listing comparison cannot see the
    original moved OUT of the parent. No sound proof exists there, so those
    platforms refuse typed instead of claiming custody."""
    return sys.platform.startswith("linux")


def create_witnessed_directory(path: Path, mode: int):
    """Create a fresh owned directory inside the owner's private staging and
    return ``(node, security)`` of the node the owner PROVABLY created.

    Closes the Codex counter (codex-directory-creating-witness-counter.json):
    the previous ``mkdir``-then-``open`` adopted a same-mode replacement.

    POSIX: the parent is held by descriptor and must be the owner's private
    staging (owner uid, no group/other bits). ``mkdirat`` creates the name
    with mode 0700 (never more open), the name is opened
    ``O_DIRECTORY|O_NOFOLLOW`` relative to the held parent, and the node is
    adopted only after the creation is PROVED: on Linux, the kernel's queued
    namespace events for the held parent inode (registered before
    ``mkdirat``) must be exactly this one ``IN_CREATE|IN_ISDIR``. Darwin and
    every other non-Linux POSIX platform have no sound creation proof (see
    ``_kernel_creation_events_supported``) and refuse typed BEFORE
    ``mkdirat``: nothing is created and no custody is claimed (OPEN: a native
    Darwin creation proof; not a deferral of the requirement). Then the opened node
    must be an empty directory owned by the owner whose ``..`` is the held
    parent (link counts are not used: btrfs/APFS differ). Only then is
    the planned mode applied through the descriptor, and the witness is read
    with the path bound to the descriptor before and after. Any failure is a
    typed ``DirectoryCreationCustodyError`` raised before any mode change of
    the node; neither the created node nor a replacement is removed or moved.

    PRIVATE-PARENT REQUIREMENT (merge contract, e.g. renewal's shared
    staging): ``path.parent`` must already be a directory held by the caller
    whose owner is the effective uid and whose mode has NO group/other bits
    (``mode & 0o077 == 0``); the callers' ``<incoming>/directories`` (0700
    under a ``mkdtemp`` stage) satisfy it. A staging root directly under a
    shared ``.literate`` does NOT: create a private 0700 stage below it first.
    The predicate is never broadened; a non-private parent refuses typed
    before ``mkdirat``. Darwin/other POSIX: typed refusal above.

    Windows (SOURCE SHAPE; native proof pending): ``NtCreateFile`` with
    ``FILE_CREATE|FILE_DIRECTORY_FILE`` relative to the held parent handle
    returns the CREATING handle (no later open by name); the witness is read
    from that handle and the path must resolve to its native ID."""
    path = Path(path)
    if _windows():
        return _create_witnessed_directory_windows(path, mode)
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    parent = os.open(path.parent, flags)
    events = None
    try:
        held = _private_staging_parent(parent)
        if not _kernel_creation_events_supported():
            _refuse_directory(
                f"no kernel creation proof on {sys.platform}; nothing created"
            )
        events = _NamespaceEvents(parent)
        events.require([])
        os.mkdir(path.name, 0o700, dir_fd=parent)
        descriptor = os.open(path.name, flags, dir_fd=parent)
        try:
            name = os.fsencode(path.name)
            events.require([(events._wd, _IN_CREATE | _IN_ISDIR, 0, name)])
            opened = os.fstat(descriptor)
            upward = os.stat("..", dir_fd=descriptor, follow_symlinks=False)
            if (
                not stat.S_ISDIR(opened.st_mode)
                or opened.st_uid != os.geteuid()
                or os.listdir(descriptor)
                or (upward.st_dev, upward.st_ino) != (held.st_dev, held.st_ino)
                or _private_staging_parent(parent).st_ino != held.st_ino
            ):
                _refuse_directory("opened node is not the owner's fresh directory")
            # Ownership proved: only now may the planned mode be applied.
            os.fchmod(descriptor, mode)
            witness = _creation_witness(path, descriptor)
            events.require([])
            return witness
        finally:
            os.close(descriptor)
    finally:
        if events is not None:
            events.close()
        os.close(parent)


# --- Shared-parent creating witness (top stages) -----------------------------

_IN_UNMOUNT, _IN_IGNORED = 0x2000, 0x8000
# Events about the WATCHED parent itself (moved, deleted, unmounted, watch
# dropped): the held parent is no longer the bound one.
_IN_SELF = _IN_DELETE_SELF | _IN_MOVE_SELF | _IN_UNMOUNT | _IN_IGNORED
_STAGE_CREATED = _IN_CREATE | _IN_ISDIR


class WitnessedStage(tuple):
    """``(path, parent_node, parent_security, node, security)`` of a top stage
    the owner provably created under a held, bound SHARED parent."""

    __slots__ = ()

    def __new__(cls, path, parent_node, parent_security, node, security):
        return tuple.__new__(cls, (path, parent_node, parent_security, node, security))

    path = property(lambda self: self[0])
    parent_node = property(lambda self: self[1])
    parent_security = property(lambda self: self[2])
    node = property(lambda self: self[3])
    security = property(lambda self: self[4])


class _TargetEvents(_NamespaceEvents):
    """NAME-FILTERED namespace custody of a held SHARED parent.

    A shared parent (``litai/.literate``, a journal parent) has legitimate
    sibling traffic, so unlike ``_NamespaceEvents.require`` this collects only
    the events that NAME the owner's exact random target and ignores the
    others. Typed refusals (``DirectoryCreationCustodyError``):

    * ``IN_Q_OVERFLOW``: events were lost, so absence cannot be proved;
    * any event about the parent itself (moved, deleted, unmounted, watch
      dropped): the held parent is no longer bound;
    * for the target name, anything other than exactly ONE
      ``IN_CREATE|IN_ISDIR`` (the owner's own ``mkdirat``): a rename away
      (``IN_MOVED_FROM``), a rename onto it (``IN_MOVED_TO``), a delete
      (``IN_DELETE``) or a second create is a substitution.

    inotify merges an event only into an IDENTICAL tail event; every swap of
    the target contains a ``MOVED_FROM`` or ``DELETE`` naming it, which can
    never merge into the owner's ``IN_CREATE``."""

    def __init__(self, descriptor: int, name: bytes):
        super().__init__(descriptor)
        self._name = name
        self.named = []

    def collect(self):
        for wd, mask, _cookie, raw in self.drain():
            if mask & _IN_Q_OVERFLOW:
                _refuse_directory("kernel namespace event queue overflowed")
            if wd != self._wd or mask & _IN_SELF:
                _refuse_directory("held shared parent was moved, removed or unwatched")
            if raw == self._name:
                self.named.append(mask)
        return list(self.named)

    def require(self, expected):
        if self.collect() != expected:
            _refuse_directory(
                "the stage name was renamed, removed or replaced around the "
                "owner's creation"
            )


def _process_umask() -> int:
    """The creation mask WITHOUT changing it (``os.umask`` would race other
    threads): Linux ``/proc/self/status`` ``Umask:``."""
    try:
        with open("/proc/self/status", encoding="ascii") as stream:
            for line in stream:
                if line.startswith("Umask:"):
                    return int(line.split()[1], 8)
    except (OSError, ValueError):
        pass
    _refuse_directory("process creation mask unavailable")


def _bound_shared_parent(parent: Path, descriptor: int, expected_parent):
    """The held parent's native identity and security, bound to ``parent``'s
    path and, when given, to the caller's RECORDED ``expected_parent``
    (``{"node": [dev, ino, ...], "security": native security identity}``)."""
    from literate_ai.adapters.project_layout_native_security import (
        native_security_identity_of_handle,
    )

    held = os.fstat(descriptor)
    live = parent.lstat()
    if (
        not stat.S_ISDIR(held.st_mode)
        or stat_is_link_or_reparse(live)
        or (live.st_dev, live.st_ino) != (held.st_dev, held.st_ino)
    ):
        _refuse_directory("shared staging parent is not the held parent")
    security = native_security_identity_of_handle(descriptor)
    if expected_parent is not None and (
        list(expected_parent["node"])[:2] != [held.st_dev, held.st_ino]
        or expected_parent["security"] != security
    ):
        _refuse_directory("held shared parent is not the recorded parent")
    return held, security


def _require_fresh_stage(descriptor, held, parent_security):
    """Native identity and security of the opened target BEFORE any change:
    an empty directory owned by the effective uid, at exactly the owner's
    ``mkdirat`` mode under the current creation mask (plus the parent's
    set-group-ID inheritance), whose ``..`` is the held parent, and whose
    POSIX ACLs are exactly the parent's default-ACL inheritance (none when
    the parent has no default ACL)."""
    from literate_ai.adapters.project_layout_native_security import (
        native_security_identity_of_handle,
    )

    opened = os.fstat(descriptor)
    upward = os.stat("..", dir_fd=descriptor, follow_symlinks=False)
    inherited_gid = held.st_mode & stat.S_ISGID
    acl = native_security_identity_of_handle(descriptor)["acl"]
    default = parent_security["acl"].get("system.posix_acl_default")
    if default is None:
        # No default ACL: the kernel applies the creation mask; no ACL xattr.
        mode_ok = stat.S_IMODE(opened.st_mode) == (
            (0o700 & ~_process_umask()) | inherited_gid
        )
        acl_ok = all(value is None for value in acl.values())
    else:
        # Default ACL: the mask is NOT applied; the 0700 request bounds the
        # mode (group class = ACL mask & 0), the default ACL is copied, and an
        # access ACL exists only when it is not minimal.
        mode_ok = stat.S_IMODE(opened.st_mode) & ~(0o700 | inherited_gid) == 0
        acl_ok = acl.get("system.posix_acl_default") == default
    if (
        not stat.S_ISDIR(opened.st_mode)
        or opened.st_uid != os.geteuid()
        or opened.st_gid not in {os.getegid(), held.st_gid}
        or not mode_ok
        or not acl_ok
        or os.listdir(descriptor)
        or (upward.st_dev, upward.st_ino) != (held.st_dev, held.st_ino)
    ):
        _refuse_directory("opened stage is not the owner's fresh directory")


def _apply_private_stage_policy(path: Path, descriptor: int, mode: int):
    """After custody is proved: ``fchmod`` and removal of inherited POSIX ACLs
    through the descriptor; then the path-bound witness, which must show
    exactly the private policy."""
    from literate_ai.adapters.project_layout_native_security import (
        native_security_identity_of_handle,
    )

    os.fchmod(descriptor, mode)
    for attribute, value in sorted(
        native_security_identity_of_handle(descriptor)["acl"].items()
    ):
        if value is not None:
            os.removexattr(descriptor, attribute)
    node, security = _creation_witness(path, descriptor)
    opened = os.fstat(descriptor)
    if security != {
        "kind": "posix",
        "mode": mode,
        "uid": opened.st_uid,
        "gid": opened.st_gid,
        "acl": {key: None for key in security["acl"]},
    }:
        _refuse_directory("stage cannot take its private policy")
    return node, security


def create_witnessed_stage(
    parent: Path, prefix: str, *, mode: int = 0o700, expected_parent=None
):
    """Create the owner's PRIVATE top stage ``parent/<prefix><random>`` under a
    held, bound SHARED parent and return a ``WitnessedStage`` for the node the
    owner PROVABLY created (Codex-approved shared-parent creating witness).

    SEPARATE contract from ``create_witnessed_directory``, whose private-parent
    predicate stays strict and is NOT waived here: a shared parent may carry
    group bits and legitimate sibling traffic, so custody of the one name the
    owner creates is proved by NAME-FILTERED kernel events instead.

    Linux: the parent is opened ``O_DIRECTORY|O_NOFOLLOW`` and bound to its
    path and, when given, to the caller's recorded ``expected_parent`` native
    identity and security; an inotify watch is registered on the HELD inode
    before ``mkdirat(<random name>, 0700)``; the target is opened relative to
    the held descriptor; exactly one ``IN_CREATE|IN_ISDIR`` may name the
    target (``_TargetEvents``), other names' events are ignored, an overflow
    or a parent self-event refuses. The opened node's identity and security
    are validated (``_require_fresh_stage``) BEFORE any change; only then is
    the private policy applied through the descriptor
    (``_apply_private_stage_policy``). The final drain must add nothing for
    the name and the parent must still be the bound one (node, security,
    path).

    ``mode`` must be private: the stage is the private parent of
    ``create_witnessed_directory``.

    Every refusal is a typed ``DirectoryCreationCustodyError`` raised before
    any change to an unproved node; nothing is removed or moved, so the
    owner's node and any substitute are both preserved.

    Darwin/other POSIX: no sound creation proof (``DARWIN-CUSTODY-DESIGN.md``)
    -> typed refusal BEFORE ``mkdirat`` (interim safety, NOT completion).
    Windows (SOURCE SHAPE, native proof pending): ``NtCreateFile``
    ``FILE_CREATE|FILE_DIRECTORY_FILE`` relative to the held parent handle,
    bound to the recorded parent identity and security."""
    import secrets

    if mode & ~0o700:
        raise ValueError("a top stage mode must be private (no group/other bits)")
    if (
        not prefix
        or "/" in prefix
        or "\\" in prefix
        or "\0" in prefix
        or prefix in {".", ".."}
    ):
        raise ValueError("invalid stage prefix")
    parent = Path(parent)
    name = prefix + secrets.token_hex(16)
    if _windows():
        record = {"expected": expected_parent}
        node, security = _create_witnessed_directory_windows(
            parent / name, mode, parent_record=record
        )
        return WitnessedStage(
            parent / name, record["node"], record["security"], node, security
        )
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    held_fd = os.open(parent, flags)
    events = None
    try:
        held, parent_security = _bound_shared_parent(parent, held_fd, expected_parent)
        if not _kernel_creation_events_supported():
            _refuse_directory(
                f"no kernel creation proof on {sys.platform}; nothing created"
            )
        events = _TargetEvents(held_fd, os.fsencode(name))
        events.require([])
        os.mkdir(name, 0o700, dir_fd=held_fd)
        descriptor = os.open(name, flags, dir_fd=held_fd)
        try:
            events.require([_STAGE_CREATED])
            _require_fresh_stage(descriptor, held, parent_security)
            # Creation proved: only now may the private policy be applied.
            node, security = _apply_private_stage_policy(
                parent / name, descriptor, mode
            )
            os.fsync(descriptor)
            os.fsync(held_fd)
            events.require([_STAGE_CREATED])
            again, again_security = _bound_shared_parent(parent, held_fd, None)
            if (again.st_dev, again.st_ino) != (held.st_dev, held.st_ino) or (
                again_security != parent_security
            ):
                _refuse_directory("held shared parent changed while held")
            return WitnessedStage(
                parent / name,
                [held.st_dev, held.st_ino, held.st_mode],
                parent_security,
                node,
                security,
            )
        finally:
            os.close(descriptor)
    finally:
        if events is not None:
            events.close()
        os.close(held_fd)


def create_witnessed_staging(
    parent: Path, prefix: str, children, *, expected_parent=None
):
    """ADAPTER for renewal's ``create_owned_staging(parent, prefix, children,
    fail)`` (the integrator switches it at merge): the private top stage under
    the shared parent through ``create_witnessed_stage``, then each child
    through the strict private helper ``create_witnessed_directory(stage /
    child, 0o700)``. Returns renewal's exact shape
    ``(path, parent_node, {".": (node, security), child: (node, security)})``
    with ``node = [dev, ino, st_mode]``. Refusals are typed
    ``DirectoryCreationCustodyError``; nothing is removed on refusal."""
    stage = create_witnessed_stage(parent, prefix, expected_parent=expected_parent)
    witnesses = {".": (stage.node, stage.security)}
    for child in children:
        witnesses[child] = create_witnessed_directory(stage.path / child, 0o700)
    if _windows():
        if sorted(os.listdir(stage.path)) != sorted(children):
            _refuse_directory("stage gained foreign members")
        return stage.path, list(stage.parent_node), witnesses
    descriptor = os.open(stage.path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        opened = os.fstat(descriptor)
        if [opened.st_dev, opened.st_ino] != list(stage.node[:2]) or sorted(
            os.listdir(descriptor)
        ) != sorted(children):
            _refuse_directory("stage gained foreign members or was replaced")
        os.fsync(descriptor)
    finally:
        os.close(descriptor)
    return stage.path, list(stage.parent_node), witnesses


_FILE_CREATE, _FILE_DIRECTORY_FILE = 2, 0x1
_FILE_SYNCHRONOUS_IO_NONALERT, _FILE_OPEN_REPARSE_POINT = 0x20, 0x200000
_FILE_OPEN_FOR_BACKUP_INTENT, _OBJ_CASE_INSENSITIVE = 0x4000, 0x40
# FILE_LIST_DIRECTORY | FILE_TRAVERSE | FILE_READ_ATTRIBUTES | READ_CONTROL
# | SYNCHRONIZE: enough to witness identity and security, never to write.
_DIRECTORY_ACCESS = 0x1 | 0x20 | 0x80 | 0x20000 | 0x100000


_NT_TYPES = None


def _nt_types():
    """The NT structures (built once; ``ctypes.wintypes`` imports anywhere)."""
    global _NT_TYPES
    if _NT_TYPES is None:
        import ctypes
        from ctypes import wintypes

        class _Unicode(ctypes.Structure):
            _fields_ = [
                ("length", wintypes.USHORT),
                ("maximum", wintypes.USHORT),
                ("buffer", wintypes.LPWSTR),
            ]

        class _Attributes(ctypes.Structure):
            _fields_ = [
                ("length", wintypes.ULONG),
                ("root", wintypes.HANDLE),
                ("name", ctypes.POINTER(_Unicode)),
                ("attributes", wintypes.ULONG),
                ("security", ctypes.c_void_p),
                ("quality", ctypes.c_void_p),
            ]

        class _Status(ctypes.Structure):
            _fields_ = [("status", ctypes.c_void_p), ("information", ctypes.c_void_p)]

        _NT_TYPES = (_Unicode, _Attributes, _Status)
    return _NT_TYPES


def _nt_create_file():
    """``ntdll!NtCreateFile`` with its complete declared signature."""
    import ctypes
    from ctypes import wintypes

    _Unicode, _Attributes, _Status = _nt_types()
    function = ctypes.WinDLL("ntdll").NtCreateFile
    function.argtypes = [
        ctypes.POINTER(wintypes.HANDLE),  # FileHandle
        wintypes.ULONG,  # DesiredAccess (ACCESS_MASK)
        ctypes.POINTER(_Attributes),  # ObjectAttributes
        ctypes.POINTER(_Status),  # IoStatusBlock
        ctypes.c_void_p,  # AllocationSize (PLARGE_INTEGER, NULL)
        wintypes.ULONG,  # FileAttributes
        wintypes.ULONG,  # ShareAccess
        wintypes.ULONG,  # CreateDisposition
        wintypes.ULONG,  # CreateOptions
        ctypes.c_void_p,  # EaBuffer
        wintypes.ULONG,  # EaLength
    ]
    function.restype = ctypes.c_long  # NTSTATUS
    return function


def _create_witnessed_directory_windows(path: Path, mode: int, *, parent_record=None):
    """SOURCE SHAPE (native Windows proof pending): one ``NtCreateFile``
    with ``FILE_CREATE|FILE_DIRECTORY_FILE`` relative to the held parent
    handle both creates the directory and returns its CREATING handle, shared
    without delete so it cannot be renamed or removed while witnessed. The
    native ID and security come from that handle; the path must resolve to
    the same ID before and after. ``mode`` has no Windows meaning here.

    ``parent_record`` (shared-parent top stage, ``create_witnessed_stage``):
    the HELD parent handle's native ID and security are bound to
    ``parent_record["expected"]`` (when not None) BEFORE ``NtCreateFile``,
    re-proved unchanged after it, and returned as ``parent_record["node"]``
    / ``["security"]``."""
    import ctypes
    from ctypes import wintypes

    from literate_ai.adapters.project_layout_held_controls import _kernel
    from literate_ai.adapters.project_layout_native_security import (
        native_security_identity_of_handle,
    )

    _Unicode, _Attributes, _Status = _nt_types()
    kernel = _kernel()
    parent = kernel.open_reparse_aware(str(path.parent), share_delete=False)
    handle = None
    try:
        parent_identity = kernel.file_identity(parent)
        if parent_record is not None:
            parent_security = native_security_identity_of_handle(parent)
            expected = parent_record.get("expected")
            if expected is not None and (
                list(expected["node"]) != list(parent_identity)
                or expected["security"] != parent_security
            ):
                _refuse_directory("held shared parent is not the recorded parent")
        # The backing buffer stays referenced (``text``) for the whole call;
        # the UNICODE_STRING holds an LPWSTR cast of it, lengths in bytes
        # without the terminator.
        text = ctypes.create_unicode_buffer(path.name)
        size = len(path.name) * ctypes.sizeof(ctypes.c_wchar)
        name = _Unicode(
            size,
            size + ctypes.sizeof(ctypes.c_wchar),
            ctypes.cast(text, wintypes.LPWSTR),
        )
        attributes = _Attributes(
            ctypes.sizeof(_Attributes),
            parent,
            ctypes.pointer(name),
            _OBJ_CASE_INSENSITIVE,
            None,
            None,
        )
        created, status = wintypes.HANDLE(), _Status()
        result = _nt_create_file()(
            ctypes.byref(created),
            _DIRECTORY_ACCESS,
            ctypes.byref(attributes),
            ctypes.byref(status),
            None,
            0,
            0x1 | 0x2,  # FILE_SHARE_READ | FILE_SHARE_WRITE; never DELETE
            _FILE_CREATE,
            _FILE_DIRECTORY_FILE
            | _FILE_SYNCHRONOUS_IO_NONALERT
            | _FILE_OPEN_REPARSE_POINT
            | _FILE_OPEN_FOR_BACKUP_INTENT,
            None,
            0,
        )
        del text  # referenced until after the call returns
        if result != 0:
            _refuse_directory(
                f"creating directory handle refused ({result & 0xFFFFFFFF:#x})"
            )
        handle = created.value
        identity = kernel.file_identity(handle)
        if kernel.file_identity(parent) != parent_identity:
            _refuse_directory("held staging parent changed")
        if parent_record is not None:
            if native_security_identity_of_handle(parent) != parent_security:
                _refuse_directory("held shared parent changed while held")
            parent_record["node"] = list(parent_identity)
            parent_record["security"] = parent_security
        before = path.lstat()
        security = native_security_identity_of_handle(handle)
        probe = kernel.open_reparse_aware(str(path))
        try:
            same = kernel.file_identity(probe) == identity
        finally:
            kernel.close(probe)
        after = path.lstat()
        if not same or (before.st_dev, before.st_ino) != (after.st_dev, after.st_ino):
            _refuse_directory("path does not resolve to the creating handle")
        return [after.st_dev, after.st_ino, after.st_mode], security
    finally:
        if handle is not None:
            kernel.close(handle)
        kernel.close(parent)


def write_witnessed_file(path: Path, build, mode: int = 0o600):
    """Create a fresh owned leaf whose bytes may bind its OWN creation witness.

    ``build(node, security)`` returns the content after the creating
    descriptor's ``fstat`` and security are taken; returns that witness. The
    leaf is never replaced: the witness is of the node that holds the bytes.
    """
    return write_migration_file(path, build, mode)


def write_secured_copy(path: Path, content: bytes, mode: int, wanted=None):
    """Create a fresh staged payload and return its ORIGINAL creating-descriptor
    witness ``(node, security)``.

    ``wanted``: the required complete security policy (a COPY keeps its
    source's owner/group/ACL at the planned mode). POSIX applies owner/group
    and every POSIX ACL extended attribute THROUGH the creating descriptor
    (never by path), then the witness is read from that descriptor with the
    path bound to it before and after; the policy must equal ``wanted``, else
    the payload is refused before publication (it is only in the owner's
    unpublished staging). Windows: the policy is not applied; a differing
    witness refuses. The witness is never a later path re-capture.
    """
    path = Path(path)
    if _windows():
        witness = write_migration_file(path, lambda _node, _security: content, mode)
    else:
        from literate_ai.adapters.project_layout_native_security import (
            native_security_identity,
        )

        with path.open("xb") as stream:
            descriptor = stream.fileno()
            os.fchmod(descriptor, mode)
            if wanted is not None and wanted.get("kind") == "posix":
                current = native_security_identity(path)
                if os.fstat(descriptor).st_ino != path.lstat().st_ino:
                    raise ValueError("staged payload native file changed")
                if (current["uid"], current["gid"]) != (wanted["uid"], wanted["gid"]):
                    os.fchown(descriptor, wanted["uid"], wanted["gid"])
                    os.fchmod(descriptor, mode)
                for name, value in sorted(wanted["acl"].items()):
                    present = current["acl"].get(name)
                    if value is None and present is not None:
                        os.removexattr(descriptor, name)
                    elif value is not None and value != present:
                        os.setxattr(descriptor, name, bytes.fromhex(value))
            stream.write(content)
            stream.flush()
            os.fsync(descriptor)
            witness = _creation_witness(path, descriptor)
        live = path.lstat()
        if [live.st_dev, live.st_ino] != witness[0][:2]:
            raise ValueError("staged payload native file changed")
    if wanted is not None and witness[1] != wanted:
        raise ValueError("staged payload would change its source's access control")
    return witness


def write_migration_file(path: Path, content, mode: int = 0o600):
    """Create only a fresh owned journal leaf; keep failed originals for recovery.

    ``content`` is bytes, or a builder (see ``write_witnessed_file``); the
    creating descriptor's witness is returned (POSIX: ``fstat`` + security).
    """
    path = Path(path)
    witness = None
    if not _windows():
        # Preserve the original POSIX order, flags and error behavior.
        with path.open("xb") as stream:
            os.fchmod(stream.fileno(), mode)
            if callable(content):
                # Only a witnessed write reads its creation witness.
                witness = _creation_witness(path, stream.fileno())
                content = content(*witness)
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        if witness is not None:
            live = path.lstat()
            if [live.st_dev, live.st_ino] != witness[0][:2]:
                raise ValueError("migration journal native file changed")
        return witness
    import msvcrt

    from literate_ai._cache_lock import _Kernel32Windows
    from literate_ai.adapters.qualification_workspace_namespace import (
        hold_qualification_workspace_namespace,
    )

    # Writable parent namespace custody permits child creation, but denies
    # ancestor deletion/rename. The new leaf stays open throughout publication.
    with hold_qualification_workspace_namespace(path.parent) as current:
        current()
        with path.open("xb") as stream:
            kernel = _Kernel32Windows()
            original = kernel.file_identity(msvcrt.get_osfhandle(stream.fileno()))
            handle = kernel.open_reparse_aware(str(path), share_delete=False)
            try:
                if kernel.file_identity(handle) != original:
                    raise ValueError("migration journal native file changed")
                current()
                # Windows chmod represents read-only, not POSIX ACL/mode bits.
                os.chmod(path, mode)
                if callable(content):
                    # The held creating handle; never a second open.
                    witness = _creation_witness(path, stream.fileno())
                    content = content(*witness)
                stream.write(content)
                stream.flush()
                os.fsync(stream.fileno())
                node = path.lstat()
                if (
                    stat_is_link_or_reparse(node)
                    or not stat.S_ISREG(node.st_mode)
                    or node.st_nlink != 1
                    or node.st_size != len(content)
                    or bool(node.st_mode & stat.S_IWRITE) != bool(mode & stat.S_IWRITE)
                    or kernel.file_identity(handle) != original
                    or kernel.file_identity(msvcrt.get_osfhandle(stream.fileno()))
                    != original
                ):
                    raise ValueError("migration journal native file changed")
                current()
            finally:
                kernel.close(handle)
    return witness


def flush_migration_directory(directory: Path) -> None:
    """POSIX fsync; Windows original namespace check, with no durability claim."""
    if not _windows():
        descriptor = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(descriptor)
        finally:
            os.close(descriptor)
        return
    from literate_ai.adapters.qualification_workspace_namespace import (
        hold_qualification_workspace_namespace,
    )

    # As in ProjectConfigurationStore publication, Windows cannot fsync an
    # ordinary directory descriptor. Journal contents were fsynced separately.
    # Whole-operation admission must decide the supported crash-consistency
    # contract; this leaf helper cannot certify it by swallowing an OS error.
    with hold_qualification_workspace_namespace(directory, read_only=True) as current:
        current()

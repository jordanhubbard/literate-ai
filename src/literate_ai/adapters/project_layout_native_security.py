"""Complete observed access-control identity of one moved node; data, never a grant.

Windows: the security descriptor is read through the node's own reparse-aware
handle (the existing ``_Kernel32Windows.open_reparse_aware``; GENERIC_READ
includes READ_CONTROL) with ``GetSecurityInfo``, following the explicit Win32
prototype style of ``release_runner_channel._nt_security``. The identity binds
the owner SID, the primary group SID, the descriptor control word (DACL
present/defaulted/protected/auto-inherited, owner/group defaulted; only the
representation bit SE_SELF_RELATIVE is masked) and the RAW DACL bytes. Raw bytes
keep ACE order, types, inheritance flags, masks, SIDs and object/callback ACE
bodies, so a change to any of them is a difference. A NULL DACL is ``None``.

POSIX: mode, owner, group and, where the filesystem exposes them, the POSIX ACL
extended attributes (access and default) as raw bytes.

A same-volume exclusive rename keeps the security descriptor, so a layout move
(for example a repo-local operator config, P8) must observe the SAME identity
before and after; any difference refuses as foreign state. Privacy policy stays
with the config loader owner.

``release_runner_channel._nt_security`` (owner + ACE type/mask/SID) remains the
input of the custodian privacy policy only. It omits the group, control flags,
inheritance flags and object/callback bodies and is NOT preservation evidence.
"""

from __future__ import annotations

import errno
import os
import stat
import struct
from pathlib import Path

from literate_ai._filesystem import stat_is_link_or_reparse
from literate_ai.adapters.project_layout_filesystem import charge_access
from literate_ai.adapters.project_layout_planning import ProjectLayoutPlanError

_SE_SELF_RELATIVE = 0x8000
_POSIX_ACL_ATTRIBUTES = ("system.posix_acl_access", "system.posix_acl_default")


def _fail(suffix: str, message: str) -> None:
    raise ProjectLayoutPlanError(suffix, message)


def decode_acl(raw: bytes) -> list[dict]:
    """Validate an ACL's framing and return its ACEs (type, flags, mask, body).

    ``body`` is every byte after the mask (SID, object GUIDs, callback data), so
    the decoded view is as complete as the raw bytes. Malformed framing refuses.
    """
    if type(raw) is not bytes or len(raw) < 8:
        _fail("foreign_state", "malformed DACL header")
    revision, _sbz1, size, count, _sbz2 = struct.unpack_from("<BBHHH", raw, 0)
    if revision not in (2, 4) or size != len(raw):
        _fail("foreign_state", "malformed DACL size or revision")
    aces, offset = [], 8
    for _ in range(count):
        if offset + 8 > size:
            _fail("foreign_state", "malformed ACE header")
        kind, flags, ace_size = struct.unpack_from("<BBH", raw, offset)
        if ace_size < 8 or ace_size % 4 or offset + ace_size > size:
            _fail("foreign_state", "malformed ACE size")
        (mask,) = struct.unpack_from("<I", raw, offset + 4)
        aces.append(
            {
                "type": kind,
                "flags": flags,
                "mask": mask,
                "body": raw[offset + 8 : offset + ace_size].hex(),
            }
        )
        offset += ace_size
    return aces


def _nt_descriptor(path: Path):  # pragma: no cover - native Windows only
    """(owner SID, group SID, control, raw DACL bytes | None) via the node handle."""
    from literate_ai._cache_lock import _Kernel32Windows

    kernel = _Kernel32Windows()
    handle = kernel.open_reparse_aware(str(path), share_delete=False, share_write=False)
    try:
        return _nt_descriptor_of_handle(handle)
    finally:
        kernel.close(handle)


def _nt_descriptor_of_handle(handle: int):  # pragma: no cover - native Windows only
    """(owner SID, group SID, control, raw DACL bytes | None) of an open handle
    that has READ_CONTROL (GENERIC_READ includes it)."""
    import ctypes
    from ctypes import wintypes

    advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    get_info = advapi32.GetSecurityInfo
    get_info.argtypes = [
        wintypes.HANDLE,
        ctypes.c_int,  # SE_OBJECT_TYPE
        wintypes.DWORD,  # SECURITY_INFORMATION
        ctypes.POINTER(ctypes.c_void_p),  # ppsidOwner
        ctypes.POINTER(ctypes.c_void_p),  # ppsidGroup
        ctypes.POINTER(ctypes.c_void_p),  # ppDacl
        ctypes.POINTER(ctypes.c_void_p),  # ppSacl
        ctypes.POINTER(ctypes.c_void_p),  # ppSecurityDescriptor
    ]
    get_info.restype = wintypes.DWORD
    get_control = advapi32.GetSecurityDescriptorControl
    get_control.argtypes = [
        ctypes.c_void_p,
        ctypes.POINTER(wintypes.WORD),
        ctypes.POINTER(wintypes.DWORD),
    ]
    get_control.restype = wintypes.BOOL
    to_string = advapi32.ConvertSidToStringSidW
    to_string.argtypes = [ctypes.c_void_p, ctypes.POINTER(wintypes.LPWSTR)]
    to_string.restype = wintypes.BOOL
    local_free = kernel32.LocalFree
    local_free.argtypes = [ctypes.c_void_p]
    local_free.restype = ctypes.c_void_p

    def sid_string(sid):
        if not sid.value:
            return None
        text = wintypes.LPWSTR()
        if not to_string(sid, ctypes.byref(text)):
            _fail("foreign_state", "SID conversion failed")
        try:
            return text.value
        finally:
            local_free(ctypes.cast(text, ctypes.c_void_p))

    owner, group, dacl, descriptor = (ctypes.c_void_p() for _ in range(4))
    status = get_info(
        handle,
        1,  # SE_FILE_OBJECT
        0x1 | 0x2 | 0x4,  # OWNER | GROUP | DACL_SECURITY_INFORMATION
        ctypes.byref(owner),
        ctypes.byref(group),
        ctypes.byref(dacl),
        None,
        ctypes.byref(descriptor),
    )
    if status != 0:
        _fail("foreign_state", f"security descriptor unavailable ({status})")
    try:
        control, revision = wintypes.WORD(), wintypes.DWORD()
        if not get_control(descriptor, ctypes.byref(control), ctypes.byref(revision)):
            _fail("foreign_state", "security descriptor control unavailable")
        raw = None
        if dacl.value:
            # ACL header: AclRevision(1) Sbz1(1) AclSize(2) AceCount(2) Sbz2(2).
            size = ctypes.cast(
                ctypes.c_void_p(dacl.value + 2), ctypes.POINTER(ctypes.c_ushort)
            )[0]
            raw = ctypes.string_at(dacl.value, size)
        return sid_string(owner), sid_string(group), int(control.value), raw
    finally:
        local_free(descriptor)


def _posix_acl_attributes(path) -> dict:
    result = {}
    getxattr = getattr(os, "getxattr", None)
    absent = {
        errno.ENODATA,
        getattr(errno, "ENOATTR", errno.ENODATA),
        errno.ENOTSUP,
        errno.EOPNOTSUPP,
    }
    for name in _POSIX_ACL_ATTRIBUTES:
        value = None
        if getxattr is not None:
            try:
                value = (
                    getxattr(path, name).hex()
                    if isinstance(path, int)
                    else getxattr(path, name, follow_symlinks=False).hex()
                )
            except OSError as error:
                if error.errno not in absent:
                    raise
        result[name] = value
    return result


def native_security_identity(path: Path, *, descriptor=None) -> dict:
    """Return the complete access-control identity of a direct file or directory.

    ``descriptor`` substitutes the native Windows reader (model tests); it
    returns ``(owner, group, control, raw_dacl_bytes_or_None)``.
    """
    path = Path(path)
    charge_access(path)
    node = path.lstat()
    if stat_is_link_or_reparse(node) or not (
        stat.S_ISREG(node.st_mode) or stat.S_ISDIR(node.st_mode)
    ):
        _fail("path_unsafe", f"unsafe security node: {path}")
    if os.name != "nt" and descriptor is None:
        return {
            "kind": "posix",
            "mode": stat.S_IMODE(node.st_mode),
            "uid": node.st_uid,
            "gid": node.st_gid,
            "acl": _posix_acl_attributes(path),
        }
    owner, group, control, raw = (descriptor or _nt_descriptor)(path)
    if raw is not None:
        decode_acl(raw)  # framing must be valid; the identity keeps raw bytes
    return {
        "kind": "nt",
        "owner": owner,
        "group": group,
        "control": int(control) & ~_SE_SELF_RELATIVE,
        "dacl": None if raw is None else raw.hex(),
    }


def native_security_identity_of_handle(handle: int) -> dict:
    """The same identity as ``native_security_identity``, read from an open
    node: a Windows HANDLE with READ_CONTROL, or a POSIX file descriptor.
    Used when a node is held exclusively and no second open may succeed."""
    if os.name == "nt":
        owner, group, control, raw = _nt_descriptor_of_handle(handle)
        if raw is not None:
            decode_acl(raw)
        return {
            "kind": "nt",
            "owner": owner,
            "group": group,
            "control": int(control) & ~_SE_SELF_RELATIVE,
            "dacl": None if raw is None else raw.hex(),
        }
    node = os.fstat(handle)
    return {
        "kind": "posix",
        "mode": stat.S_IMODE(node.st_mode),
        "uid": node.st_uid,
        "gid": node.st_gid,
        "acl": _posix_acl_attributes(handle),
    }


def require_security_preserved(before: dict, after: dict, *, path: str) -> None:
    """Refuse a moved node whose access-control identity changed in any field."""
    if before != after:
        changed = sorted(
            key for key in set(before) | set(after) if before.get(key) != after.get(key)
        )
        _fail(
            "foreign_state",
            f"access control changed across move ({', '.join(changed)}): {path}",
        )


__all__ = [
    "decode_acl",
    "native_security_identity",
    "native_security_identity_of_handle",
    "require_security_preserved",
]

"""Observed access-control identity of one moved node; data, never a grant.

POSIX binds mode, owner and group. Windows binds the owner SID and the DACL
ACE list read by the existing advapi32 reader
(``release_runner_channel._nt_security``); a NULL DACL is recorded as ``None``.
A same-volume exclusive rename keeps the security descriptor, so a layout move
(for example a repo-local operator config, P8) must observe the SAME identity
before and after; any difference refuses as foreign state. This does not judge
whether the policy is private; the config loader owner keeps that check.

Limitation (stated, not hidden): the existing reader keeps ACE type, mask and
SID only. ACE inheritance flags and object/callback ACE bodies are not part of
the identity, so an explicit->inherited change with the same rights is not
detected here.
"""

from __future__ import annotations

import os
import stat
from pathlib import Path

from literate_ai._filesystem import stat_is_link_or_reparse
from literate_ai.adapters.project_layout_planning import ProjectLayoutPlanError


def native_security_identity(path: Path, *, security=None) -> dict:
    """Return the canonical access-control identity of a direct file or dir."""
    path = Path(path)
    node = path.lstat()
    if stat_is_link_or_reparse(node) or not (
        stat.S_ISREG(node.st_mode) or stat.S_ISDIR(node.st_mode)
    ):
        raise ProjectLayoutPlanError("path_unsafe", f"unsafe security node: {path}")
    if os.name != "nt" and security is None:
        return {
            "kind": "posix",
            "mode": stat.S_IMODE(node.st_mode),
            "uid": node.st_uid,
            "gid": node.st_gid,
        }
    if security is None:
        from literate_ai.adapters.release_runner_channel import _nt_security

        security = _nt_security
    owner, aces = security(os.fspath(path))
    return {
        "kind": "nt",
        "owner": owner,
        "dacl": None
        if aces is None
        else [[int(kind), int(mask), str(sid)] for kind, mask, sid in aces],
    }


def require_security_preserved(before: dict, after: dict, *, path: str) -> None:
    """Refuse a moved node whose access-control identity changed."""
    if before != after:
        raise ProjectLayoutPlanError(
            "foreign_state", f"access control changed across move: {path}"
        )


__all__ = ["native_security_identity", "require_security_preserved"]

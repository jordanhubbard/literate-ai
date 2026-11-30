"""Shared private operator-input guard for configuration readers.

The guard binds one file and its parent: a regular file with a single link, both
owned by the effective user, without group or other access (``private``) or
without group or other write access. It returns their identity and policy so a
caller can require them unchanged later. It neither reads nor trusts content;
``PinnedInputClosure`` separately rejects every symbolic link in the path.
Native Windows key custody needs an ACL-backed implementation; Unix mode bits
are not treated as a DACL.
"""

from __future__ import annotations

import os
import stat
from pathlib import Path

from literate_ai._filesystem import require_safe_directory


class PrivateInputUnsafeError(ValueError):
    """The file or its parent does not satisfy the private-input policy."""


def private_input_guard(path: Path, *, private: bool) -> tuple:
    """Return the file and parent identity tuple, or refuse an unsafe input."""
    require_safe_directory(path.parent)
    parent = path.parent.lstat()
    node = path.lstat()
    if (
        not stat.S_ISREG(node.st_mode)
        or node.st_nlink != 1
        or node.st_uid != os.geteuid()
        or parent.st_uid != os.geteuid()
        or stat.S_IMODE(node.st_mode) & (0o077 if private else 0o022)
        or stat.S_IMODE(parent.st_mode) & (0o077 if private else 0o022)
    ):
        raise PrivateInputUnsafeError("private_input_unsafe")
    return (
        node.st_dev,
        node.st_ino,
        node.st_mode,
        node.st_uid,
        node.st_gid,
        node.st_nlink,
        parent.st_dev,
        parent.st_ino,
        parent.st_mode,
        parent.st_uid,
        parent.st_gid,
    )


__all__ = ["PrivateInputUnsafeError", "private_input_guard"]

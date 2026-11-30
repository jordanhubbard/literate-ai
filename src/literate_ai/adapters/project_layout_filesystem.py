"""Migration leaf I/O; original owners remain live and the caller owns its journal.

Windows file fsync is retained. Windows directory checks below certify current
namespace identity, NOT POSIX permission bits or power-loss-durable renames.
This helper does not enable migration on an unsupported platform.
"""

from __future__ import annotations

import os
import stat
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


def create_witnessed_directory(path: Path, mode: int):
    """Create a fresh owned directory and return ``(node, security)`` from a
    descriptor/handle opened relative to the held parent right after
    ``mkdir``.

    OPEN (Codex counter, codex-directory-creating-witness-counter.json): this
    is NOT a creating witness. POSIX ``mkdir`` returns no descriptor, so a
    same-mode directory swapped in between ``mkdir`` and the ``openat`` is
    adopted. Owner-controlled publication that cannot adopt a replacement (or
    a typed refusal preserving both nodes) is still required; until then the
    directory witness is a held-descriptor capture, not creation proof.

    POSIX: ``mkdir`` relative to the held parent descriptor, then the new
    name is opened ``O_DIRECTORY|O_NOFOLLOW`` relative to that same held
    parent, its mode set through that descriptor, and the witness read with
    the path bound to the descriptor before and after (``_creation_witness``).
    Windows: the new directory is opened as a reparse-aware held handle and
    its security is read from that handle; the path must resolve to the held
    native ID before and after."""
    path = Path(path)
    if _windows():
        from literate_ai.adapters.project_layout_held_controls import _kernel
        from literate_ai.adapters.project_layout_native_security import (
            native_security_identity_of_handle,
        )

        path.mkdir(mode=mode)
        kernel = _kernel()
        handle = kernel.open_reparse_aware(str(path))
        try:
            identity = kernel.file_identity(handle)
            before = path.lstat()
            security = native_security_identity_of_handle(handle)
            probe = kernel.open_reparse_aware(str(path))
            try:
                same = kernel.file_identity(probe) == identity
            finally:
                kernel.close(probe)
            after = path.lstat()
        finally:
            kernel.close(handle)
        if not same or (before.st_dev, before.st_ino) != (after.st_dev, after.st_ino):
            raise ValueError("migration staging directory changed")
        return [after.st_dev, after.st_ino, after.st_mode], security
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    parent = os.open(path.parent, flags)
    try:
        os.mkdir(path.name, mode, dir_fd=parent)
        descriptor = os.open(path.name, flags, dir_fd=parent)
        try:
            os.fchmod(descriptor, mode)
            return _creation_witness(path, descriptor)
        finally:
            os.close(descriptor)
    finally:
        os.close(parent)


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

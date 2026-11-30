"""Constraint 4 for renewal publication: the copy-security policy for rewrites.

A producer renewal REWRITES a placed lock/audit pair. The after-image is a
fresh file staged in the owner's private journal, so without a policy it
carries the staging directory's owner, group and inherited ACL. Both renewal
owners (framework v2, catalog @3) instead apply the SAME policy as core's
fresh copies (``project_layout_filesystem.write_secured_copy``):

- the rewrite keeps its placed predecessor's owner, group and COMPLETE ACL
  (POSIX extended attributes; Windows owner, group, control and DACL);
- at the PLANNED mode, which is the normal producer's ordinary replacement
  mode: the finite pair publisher admits only ``preserve_mode=False``, and
  the ordinary atomic writer (``ProjectConfigurationStore._replace``:
  ``mkstemp``) publishes such a replacement at ``0o600``. D1 = A admits only
  that normal producer action, so the mode contract is not changed here.
- OR REFUSE: a predecessor access ACL whose mask conflicts with ``0o600``
  (setting the ACL rewrites the mode's group class) cannot be reproduced at
  the planned mode, so the after-image is refused before publication (it is
  only in unpublished private staging; the placed inputs are untouched).

Owner, group, ACL and mode are applied THROUGH the creating descriptor, the
witness is that descriptor's, and any mismatch refuses before publication.
The journal binds ``after_security`` and its decoder requires
``after_mode == 0o600`` and
``after_security == rewrite_policy(before_security, 0o600)``.

Staging directories are created by ``create_owned_staging``: ``mkdirat``
relative to a HELD parent descriptor, ``openat`` relative to that same held
descriptor, and the subdirectories ``mkdirat``/``openat`` relative to the
held staging descriptor. Custody is proved BEFORE any ``fchmod`` or ACL
change: the opened node is the name's node, the held parent's listing gained
exactly that one name (and, where the filesystem counts subdirectory links,
exactly one link), the directory is empty, owned by this process, has one
link pair and no group/other bits. Any observable substitution refuses typed
and preserves BOTH nodes (nothing is removed). The witnesses are read from the
held descriptors, never by a later path capture.

OPEN (residual, NOT closed; Codex): POSIX ``mkdir`` returns no descriptor,
so a replacement indistinguishable through every observation above (same
owner, private mode, empty, no ACL; the original renamed OUT of the parent or
removed, at the same name) between ``mkdirat`` and ``openat`` is still
adopted. The parent listing/link accounting refuses only the observable
substitutions; it does not close this. Core-12 owns the directory-custody fix
(held parent FD, mkdir/open relative to it in owned staging, no-replace
publication or a typed refusal keeping both nodes); the merge must unify this
helper onto that one approach. Windows creation is a path capture with
listing accounting; native Windows custody is UNQUALIFIED.
"""

from __future__ import annotations

import os
import secrets
import stat
from pathlib import Path

from literate_ai.adapters import project_layout_filesystem as secured_filesystem

ORDINARY_REPLACEMENT_MODE = 0o600
STAGING_MODE = 0o700


def rewrite_policy(before_security, mode=ORDINARY_REPLACEMENT_MODE):
    """The required complete security of a rewrite: its placed predecessor's
    owner, group and ACL at the planned mode (Windows has no mode field)."""
    if type(before_security) is not dict:
        raise ValueError("renewal predecessor security is malformed")
    if before_security.get("kind") == "posix":
        return {**before_security, "mode": mode}
    return dict(before_security)


def stage_after_image(path, content, before_security, fail):
    """Create the staged after-image under the rewrite policy and return its
    creating-descriptor witness ``(node, security)``; refuse before
    publication when the policy cannot be applied or the witness differs."""
    try:
        wanted = rewrite_policy(before_security, ORDINARY_REPLACEMENT_MODE)
        node, security = secured_filesystem.write_secured_copy(
            Path(path), content, ORDINARY_REPLACEMENT_MODE, wanted
        )
    except (OSError, ValueError, AttributeError) as error:
        fail(
            "renewal after-image cannot take its predecessor's access control "
            f"at the ordinary replacement mode ({type(error).__name__}: {error}); "
            "refused before publication"
        )
    if security != wanted:
        fail("renewal after-image security differs from its rewrite policy")
    return list(node), security


def require_rewrite_policy(row, fail):
    """Decoder binding: the recorded after-image security IS the policy."""
    if row["after_mode"] != ORDINARY_REPLACEMENT_MODE:
        fail("renewal after-image mode is not the ordinary replacement mode")
    try:
        wanted = rewrite_policy(row["before_security"], ORDINARY_REPLACEMENT_MODE)
    except ValueError:
        fail("renewal predecessor security is malformed")
    if row["after_security"] != wanted:
        fail("renewal after-image security differs from its rewrite policy")


_FLAGS = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)


def _node(value):
    return [value.st_dev, value.st_ino, value.st_mode]


def _private_security(descriptor, fail):
    """Apply the private staging policy through the HELD descriptor (only
    after custody is proved), then read the witness from it."""
    from literate_ai.adapters.project_layout_native_security import (
        native_security_identity_of_handle,
    )

    os.fchmod(descriptor, STAGING_MODE)
    for name, value in sorted(
        native_security_identity_of_handle(descriptor)["acl"].items()
    ):
        if value is not None:
            os.removexattr(descriptor, name)
    security = native_security_identity_of_handle(descriptor)
    opened = os.fstat(descriptor)
    if security != {
        "kind": "posix",
        "mode": STAGING_MODE,
        "uid": opened.st_uid,
        "gid": opened.st_gid,
        "acl": {name: None for name in security["acl"]},
    }:
        fail("renewal staging directory cannot take its private policy")
    return _node(opened), security


def _create_child(held, name, fail):
    """``mkdirat`` + ``openat`` relative to the held parent; custody proved
    before any change; returns the open child descriptor."""
    before = frozenset(os.listdir(held))
    links = os.fstat(held).st_nlink
    if name in before:
        fail("renewal staging name already exists")
    os.mkdir(name, STAGING_MODE, dir_fd=held)
    descriptor = os.open(name, _FLAGS, dir_fd=held)
    try:
        opened = os.fstat(descriptor)
        named = os.stat(name, dir_fd=held, follow_symlinks=False)
        after = frozenset(os.listdir(held))
        counted = links >= 2 and opened.st_nlink == 2
        if (
            not stat.S_ISDIR(opened.st_mode)
            or (named.st_dev, named.st_ino) != (opened.st_dev, opened.st_ino)
            or after != before | {name}
            or (counted and os.fstat(held).st_nlink != links + 1)
            or opened.st_nlink not in (1, 2)
            or os.listdir(descriptor)
            or opened.st_uid != os.geteuid()
            or stat.S_IMODE(opened.st_mode) & 0o077
        ):
            # Both nodes stay: nothing created or observed here is removed.
            fail("renewal staging directory was substituted before it was held")
        return descriptor
    except BaseException:
        os.close(descriptor)
        raise


def create_owned_staging(parent, prefix, children, fail):
    """Create the private staging directory ``parent/<prefix><random>`` and its
    ``children`` (see the module documentation). Returns
    ``(path, parent_node, {".": (node, security), child: (node, security)})``.
    """
    parent = Path(parent)
    name = prefix + secrets.token_hex(16)
    if os.name == "nt":
        return _create_windows(parent, name, children, fail)
    held = os.open(parent, _FLAGS)
    try:
        opened = os.fstat(held)
        live = parent.lstat()
        if (live.st_dev, live.st_ino) != (opened.st_dev, opened.st_ino):
            fail("renewal staging parent changed before it was held")
        staging = _create_child(held, name, fail)
        try:
            witnesses = {".": _private_security(staging, fail)}
            for child in children:
                descriptor = _create_child(staging, child, fail)
                try:
                    witnesses[child] = _private_security(descriptor, fail)
                finally:
                    os.close(descriptor)
            if sorted(os.listdir(staging)) != sorted(children):
                fail("renewal staging directory gained foreign members")
            os.fsync(staging)
        finally:
            os.close(staging)
        os.fsync(held)
        if _node(os.fstat(held))[:2] != _node(parent.lstat())[:2]:
            fail("renewal staging parent changed while held")
        return parent / name, _node(opened), witnesses
    finally:
        os.close(held)


def _create_windows(parent, name, children, fail):
    from literate_ai.adapters.project_layout_native_security import (
        native_security_identity,
    )

    witnesses = {}
    for directory, member in ((parent, name), *((parent / name, c) for c in children)):
        before = frozenset(os.listdir(directory))
        (directory / member).mkdir(mode=STAGING_MODE)
        if frozenset(os.listdir(directory)) != before | {member}:
            fail("renewal staging directory was substituted before it was held")
        key = "." if member == name and directory == parent else member
        witnesses[key] = (
            _node((directory / member).lstat()),
            native_security_identity(directory / member),
        )
    return parent / name, _node(parent.lstat()), witnesses


__all__ = [
    "ORDINARY_REPLACEMENT_MODE",
    "STAGING_MODE",
    "create_owned_staging",
    "require_rewrite_policy",
    "rewrite_policy",
    "stage_after_image",
]

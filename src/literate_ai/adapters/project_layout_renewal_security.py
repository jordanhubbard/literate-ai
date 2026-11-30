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
import sys
from pathlib import Path

from literate_ai import _cache_lock as cache_lock
from literate_ai import _filesystem as base_filesystem
from literate_ai.adapters import project_layout_filesystem as secured_filesystem
from literate_ai.adapters import project_layout_native_security as native_security

ORDINARY_REPLACEMENT_MODE = 0o600
STAGING_MODE = 0o700


def rewrite_policy(before_security, mode):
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
    require_policy(fail)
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
    require_policy(fail)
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
    native_security_identity_of_handle = (
        native_security.native_security_identity_of_handle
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
    require_policy(fail)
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
    native_security_identity = native_security.native_security_identity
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


def closure_current():
    """True only when every policy value, every closure binding and every
    closure function's code/defaults are the originals."""
    namespace = globals()
    return not (
        any(
            type(namespace.get(name)) is not int or namespace.get(name) != value
            for name, value in _EXPECTED_POLICY.items()
        )
        or any(
            vars(module).get(name) is not original
            for module, name, original in ORIGINAL_CLOSURE
        )
        or any(
            function.__code__ is not code
            or function.__defaults__ is not defaults
            or function.__kwdefaults__ is not keywords
            or not _same_cells(_cells(function), cells)
            for function, code, defaults, keywords, cells in _FUNCTIONS
        )
    )


_EMPTY_CELL = object()


def _cells(function):
    """Closure cell contents (``_EMPTY_CELL`` marks an empty cell)."""
    contents = []
    for cell in function.__closure__ or ():
        try:
            contents.append(cell.cell_contents)
        except ValueError:
            contents.append(_EMPTY_CELL)
    return tuple(contents)


def _same_cells(current, original):
    """Cell contents compared by IDENTITY (holding the originals keeps their
    identities from being reused)."""
    return len(current) == len(original) and all(
        now is then for now, then in zip(current, original, strict=True)
    )


def require_policy(fail):
    """Validate the policy values and the whole invoked closure before use."""
    if not closure_current():
        fail("renewal security policy or its invoked closure changed")


# Semantic code fingerprint (audited for CPython 3.11-3.14; Codex
# exception-table counter). Every code-object field that affects execution is
# digested:
#
# - ``co_code``: the UNSPECIALIZED bytecode. The adaptive interpreter rewrites
#   ``_co_code_adaptive`` in place as a function warms up (measured on 3.11.16,
#   3.12.3, 3.13.15 and 3.14.7: after 5000 calls ``_co_code_adaptive`` was the
#   ONLY field that changed); ``co_code`` is the de-specialized,
#   de-instrumented form and does not vary. ``_co_code_adaptive`` is excluded
#   for that reason, not because it is irrelevant: ``co_code`` is its source.
# - ``co_exceptiontable``: the zero-cost exception handler ranges. The same
#   ``co_code`` with an empty table runs differently (handled -> unhandled).
# - ``co_consts`` recursively (nested code objects by this fingerprint; values
#   by exact type and ``repr``, so ``0``/``False``/``0.0``/``-0.0`` differ).
# - ``co_names``, ``co_varnames``, ``co_freevars``, ``co_cellvars``: the name
#   tables the bytecode indexes (globals/attributes, locals, closure layout).
# - ``co_argcount``, ``co_posonlyargcount``, ``co_kwonlyargcount``,
#   ``co_nlocals``, ``co_stacksize``, ``co_flags``: call binding, frame layout
#   and kind (generator/coroutine/varargs/varkeywords/optimized...).
# - ``co_name``, ``co_qualname``: kept although partly diagnostic, because a
#   nested code constant's names become the ``__name__``/``__qualname__`` of
#   the function ``MAKE_FUNCTION`` builds from it, which code can observe.
#
# Excluded, each genuinely non-semantic for execution:
# - ``co_filename``: tracebacks, warnings locations and ``inspect`` only; it
#   is also checkout-path dependent, so including it would make identity
#   differ per worktree without any behaviour difference.
# - ``co_firstlineno``, ``co_linetable``, ``co_lnotab`` (deprecated alias of
#   the line table), and the derived ``co_lines()``/``co_positions()``: source
#   positions for tracebacks, tracing line events and debuggers.
# - ``co_branches()`` (3.14): a method DERIVED from ``co_code``.
# - ``_co_code_adaptive``: see ``co_code`` above.
# ``marshal.dumps`` is not used: its reference flags follow live refcounts,
# so the same code can marshal differently once it has run.
_CODE_FIELDS = (
    "co_name",
    "co_qualname",
    "co_argcount",
    "co_posonlyargcount",
    "co_kwonlyargcount",
    "co_nlocals",
    "co_stacksize",
    "co_flags",
    "co_code",
    "co_exceptiontable",
    "co_names",
    "co_varnames",
    "co_freevars",
    "co_cellvars",
)


def code_fingerprint(code):
    """A deterministic digest of every execution-relevant code-object field
    (``_CODE_FIELDS`` plus ``co_consts`` recursively)."""
    import hashlib

    fields = tuple((name, getattr(code, name)) for name in _CODE_FIELDS) + (
        ("co_consts", [value_fingerprint(value) for value in code.co_consts]),
    )
    return "sha256:" + hashlib.sha256(repr(fields).encode()).hexdigest()


def function_fingerprint(function, _active=()):
    """A deterministic digest of what CALLING ``function`` executes: its code,
    ``__defaults__``, ``__kwdefaults__`` and closure cell contents (an empty
    cell is recorded as empty). Recursion through closures is cycle-safe."""
    import hashlib

    if any(function is active for active in _active):
        return "cycle:" + function.__qualname__
    active = (*_active, function)
    cells = []
    for cell in function.__closure__ or ():
        try:
            contents = cell.cell_contents
        except ValueError:
            cells.append(("empty",))
        else:
            cells.append(value_fingerprint(contents, active))
    fields = (
        function.__qualname__,
        code_fingerprint(function.__code__),
        value_fingerprint(function.__defaults__, active),
        value_fingerprint(function.__kwdefaults__, active),
        cells,
    )
    return "sha256:" + hashlib.sha256(repr(fields).encode()).hexdigest()


def value_fingerprint(value, _active=()):
    """A deterministic, process-independent description of a constant,
    default or closure-cell value. Scalars by exact type and ``repr``;
    containers recursively; functions by ``function_fingerprint``; code by
    ``code_fingerprint``; modules by name; classes by module and qualname; a
    module's globals dictionary by its module name (its members are pinned by
    the owners' binding tables). Any other object is described by its type
    only, because its default ``repr`` carries a per-process address; such
    objects are pinned in-process by identity in the binding tables."""
    import types

    kind = type(value)
    if (
        value is None
        or value is Ellipsis
        or kind
        in (
            bool,
            int,
            float,
            complex,
            str,
            bytes,
            slice,
        )
    ):
        return (kind.__name__, repr(value))
    if kind is types.CodeType:
        return ("code", code_fingerprint(value))
    if kind in (tuple, list):
        return (kind.__name__, [value_fingerprint(item, _active) for item in value])
    if kind in (frozenset, set):
        return (
            kind.__name__,
            sorted((value_fingerprint(item, _active) for item in value), key=repr),
        )
    if kind is dict:
        for module in tuple(sys.modules.values()):
            if getattr(module, "__dict__", None) is value:
                return ("namespace", module.__name__)
        return (
            "dict",
            sorted(
                (
                    (value_fingerprint(key, _active), value_fingerprint(item, _active))
                    for key, item in value.items()
                ),
                key=repr,
            ),
        )
    if kind is types.FunctionType:
        return ("function", function_fingerprint(value, _active))
    if kind is types.ModuleType:
        return ("module", value.__name__)
    if isinstance(value, type):
        return ("type", value.__module__, value.__qualname__)
    return ("object", kind.__module__, kind.__qualname__)


def closure_identity_parts():
    """Deterministic bytes of the CURRENT invoked closure for the producer
    identity: functions by ``function_fingerprint`` (code, defaults, keyword
    defaults, closure cells); values by type and repr; modules by name."""
    import types

    for module, name, _original in ORIGINAL_CLOSURE:
        current = vars(module).get(name)
        head = f"{module.__name__}:{name}:".encode()
        if isinstance(current, types.FunctionType):
            yield head + current.__qualname__.encode() + b"\0"
            yield function_fingerprint(current).encode()
        elif isinstance(current, types.ModuleType):
            yield head + b"module:" + current.__name__.encode()
        elif isinstance(current, type):
            yield (
                head
                + b"type:"
                + current.__module__.encode()
                + current.__qualname__.encode()
            )
        elif isinstance(current, (int, str, tuple, bytes)) or current is None:
            yield head + type(current).__name__.encode() + repr(current).encode()
        else:
            yield head + b"object:" + type(current).__qualname__.encode()


# The ACTUAL invoked closure (Codex producer-mode identity counter): every
# function, private helper, policy value and module reference the renewal
# security path reads, in this module and in the delegates it calls. Policy
# VALUES are pinned, not only bytecode: ``marshal(__code__)`` does not change
# when a global does.
_CLOSURE_NAMES = (
    (
        __name__,
        (
            "ORDINARY_REPLACEMENT_MODE",
            "STAGING_MODE",
            "_FLAGS",
            "rewrite_policy",
            "stage_after_image",
            "require_rewrite_policy",
            "require_policy",
            "closure_current",
            "_cells",
            "_same_cells",
            "_EMPTY_CELL",
            "_CODE_FIELDS",
            "code_fingerprint",
            "function_fingerprint",
            "value_fingerprint",
            "closure_identity_parts",
            "_node",
            "_private_security",
            "_create_child",
            "create_owned_staging",
            "_create_windows",
            "os",
            "secrets",
            "stat",
            "sys",
            "Path",
            "secured_filesystem",
            "native_security",
            "cache_lock",
            "base_filesystem",
        ),
    ),
    (
        secured_filesystem.__name__,
        (
            "write_secured_copy",
            "write_migration_file",
            "_creation_witness",
            "_windows",
            "stat_is_link_or_reparse",
            "os",
            "stat",
            "Path",
        ),
    ),
    (
        native_security.__name__,
        (
            "native_security_identity",
            "native_security_identity_of_handle",
            "_posix_acl_attributes",
            "_POSIX_ACL_ATTRIBUTES",
            "_SE_SELF_RELATIVE",
            "_nt_descriptor",
            "_nt_descriptor_of_handle",
            "decode_acl",
            "stat_is_link_or_reparse",
            "_fail",
            "errno",
            "os",
            "stat",
        ),
    ),
    (cache_lock.__name__, ("_identity_matches",)),
    (base_filesystem.__name__, ("stat_is_link_or_reparse",)),
)
_MODULES = {
    module.__name__: module
    for module in (
        sys.modules[__name__],
        secured_filesystem,
        native_security,
        cache_lock,
        base_filesystem,
    )
}
ORIGINAL_CLOSURE = tuple(
    (_MODULES[module], name, vars(_MODULES[module])[name])
    for module, names in _CLOSURE_NAMES
    for name in names
)
_EXPECTED_POLICY = {
    "ORDINARY_REPLACEMENT_MODE": 0o600,
    "STAGING_MODE": 0o700,
    "_FLAGS": os.O_RDONLY
    | getattr(os, "O_DIRECTORY", 0)
    | getattr(os, "O_NOFOLLOW", 0),
}


_FUNCTIONS = tuple(
    (value, value.__code__, value.__defaults__, value.__kwdefaults__, _cells(value))
    for _module, _name, value in ORIGINAL_CLOSURE
    if type(value) is type(rewrite_policy)
)


__all__ = [
    "ORIGINAL_CLOSURE",
    "closure_current",
    "closure_identity_parts",
    "require_policy",
    "ORDINARY_REPLACEMENT_MODE",
    "STAGING_MODE",
    "create_owned_staging",
    "require_rewrite_policy",
    "rewrite_policy",
    "stage_after_image",
]

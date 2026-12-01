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

Staging directories are created by ``create_owned_staging``.

TOP STAGE ``parent/<prefix><random>`` (``parent`` is the SHARED
``litai/.literate`` or journal parent): ``mkdirat`` relative to a HELD parent
descriptor, ``openat`` relative to that same held descriptor. Custody is
proved BEFORE any ``fchmod`` or ACL change: the opened node is the name's
node, the held parent's listing gained exactly that one name (and, where the
filesystem counts subdirectory links, exactly one link), the directory is
empty, owned by this process, has one link pair and no group/other bits. Any
observable substitution refuses typed and preserves BOTH nodes (nothing is
removed). The private policy is then applied through the held descriptor.

CHILDREN (renewal integration merge): every directory inside the top stage
is created by core's ONE creating-witness helper
``project_layout_filesystem.create_witnessed_directory`` (the stage is the
owner's euid 0700 directory, so its private-parent predicate holds): Linux
proves the creation by the held parent's kernel namespace events; Darwin and
other non-Linux POSIX refuse typed ``project.layout.directory_creation_unproved``
before ``mkdirat``; Windows uses the ``NtCreateFile`` creating handle (SOURCE
SHAPE). The stage path must resolve to the HELD stage before and after each
creation, each witnessed child must be the held stage's member of that name,
and its security must equal the private policy, else typed refusal.

OPEN (residual, NOT closed; Codex): the TOP STAGE under a SHARED parent.
POSIX ``mkdir`` returns no descriptor, so a replacement indistinguishable
through every observation above (same owner, private mode, empty, no ACL;
the original renamed OUT of the parent or removed, at the same name) between
``mkdirat`` and ``openat`` is still adopted. This residual is IDENTICAL to
core's own top stage (``tempfile.mkdtemp`` in the framework transaction) and
is OPEN for BOTH owners until the shared-parent creating witness (separate
core branch) is merged; it is not claimed closed here. Windows top-stage
creation is a path capture with listing accounting; native Windows custody is
UNQUALIFIED.
"""

from __future__ import annotations

import builtins
import dataclasses
import os
import secrets
import stat
import sys
from pathlib import Path

from literate_ai import _cache_lock as cache_lock
from literate_ai import _filesystem as base_filesystem
from literate_ai.adapters import component_lock_operations as lock_operations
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


def _held_stage(stage, held, fail):
    """The stage PATH (which the creating-witness helper opens) must resolve
    to the HELD stage descriptor's node."""
    opened = os.fstat(held)
    live = os.lstat(stage)
    if (live.st_dev, live.st_ino) != (opened.st_dev, opened.st_ino):
        fail("renewal staging directory changed while held")


def _witnessed_child(stage, held, child, fail):
    """One stage child through core's creating-witness helper, bound to the
    HELD stage (its path resolves to the held node before and after, the
    witnessed node is the held stage's member of that name) and to the
    private staging policy. A failed creation proof raises the helper's typed
    ``DirectoryCreationCustodyError``; nothing is removed."""
    _held_stage(stage, held, fail)
    node, security = secured_filesystem.create_witnessed_directory(
        stage / child, STAGING_MODE
    )
    _held_stage(stage, held, fail)
    member = os.stat(child, dir_fd=held, follow_symlinks=False)
    if [member.st_dev, member.st_ino] != list(node[:2]):
        fail("renewal staging directory is not the held stage's member")
    if security != {
        "kind": "posix",
        "mode": STAGING_MODE,
        "uid": member.st_uid,
        "gid": member.st_gid,
        "acl": {name: None for name in security.get("acl", {})},
    }:
        fail("renewal staging directory cannot take its private policy")
    return list(node), security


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
                witnesses[child] = _witnessed_child(parent / name, staging, child, fail)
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
    # Top stage (OPEN residual, see the module documentation): path capture
    # with listing accounting.
    before = frozenset(os.listdir(parent))
    (parent / name).mkdir(mode=STAGING_MODE)
    if frozenset(os.listdir(parent)) != before | {name}:
        fail("renewal staging directory was substituted before it was held")
    witnesses = {
        ".": (_node((parent / name).lstat()), native_security_identity(parent / name))
    }
    # Children: core's creating handle (NtCreateFile FILE_CREATE; SOURCE SHAPE).
    for child in children:
        node, security = secured_filesystem.create_witnessed_directory(
            parent / name / child, STAGING_MODE
        )
        witnesses[child] = (list(node), security)
    if sorted(os.listdir(parent / name)) != sorted(children):
        fail("renewal staging directory gained foreign members")
    return parent / name, _node(parent.lstat()), witnesses


def closure_current():
    """True only when every policy value, every closure binding and every
    closure function's code, defaults, keyword defaults and closure cells are
    the originals: the same objects AND the same owned semantic state (a
    mutable default/keyword-default dict or captured object mutated in place
    keeps its identity, so its state fingerprint is compared too)."""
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
            or _state_fingerprint(function) != state
            for function, code, defaults, keywords, cells, state in _FUNCTIONS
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
    identities from being reused); their STATE is compared separately."""
    return len(current) == len(original) and all(
        now is then for now, then in zip(current, original, strict=True)
    )


def _state_fingerprint(function):
    """The owned semantic state a call reads besides its code: defaults,
    keyword defaults and closure cell contents (fresh fingerprinter)."""
    return Fingerprinter().function_state(function)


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


def _unsupported(message):
    from literate_ai.adapters.project_layout_planning import ProjectLayoutPlanError

    raise ProjectLayoutPlanError(
        UNSUPPORTED_IDENTITY_VALUE.removeprefix("project.layout."), message
    )


UNSUPPORTED_IDENTITY_VALUE = "project.layout.renewal_identity_unsupported_value"
_SCALARS = (bool, int, float, complex, str, bytes, slice)
_INFINITE = float("inf")
_HEAPTYPE = 1 << 9
# Python 3.15's immutable builtin mapping (PEP 814): ``dataclasses`` uses an
# empty one as every ``Field.metadata`` default (3.11-3.14: a mappingproxy).
# Bound, like frozenset, by its CURRENT contents; EXACT type only.
_FROZENDICT = getattr(builtins, "frozendict", None)
# Module-level MARKERS whose entire meaning is their identity, reached by the
# real producer closure. EXACTLY these, never a type or a family:
#
# - ``dataclasses.MISSING``: the "no default" marker ``dataclasses`` stores in
#   ``Field.default``/``Field.default_factory`` of every field without one;
#   reached through ``__dataclass_fields__`` of the producer's prepared classes
#   (``publish_prepared_pair`` -> ``require`` -> ``raw_current`` ->
#   ``PreparedComponentLock``). ``dataclasses`` compares it ONLY by ``is``; it
#   carries no state. 3.11-3.14: a stateless ``_MISSING_TYPE()`` instance;
#   3.15: a ``builtins.sentinel`` (PEP 661), which has no Python-visible state
#   to bind and so refused typed (Codex ce9/bc46 replay).
#
# Bound as ``("marker", owning module, attribute)`` only when the value IS the
# object captured here at import AND that module attribute still IS it; any
# other object of the marker's type (a substituted ``sentinel('MISSING')`` or
# ``_MISSING_TYPE()``) refuses typed, and every other ``builtins.sentinel`` /
# unknown type still refuses typed through the general path.
_MODULE_MARKERS = ((dataclasses, "MISSING", dataclasses.MISSING),)
# Module-level CUSTODY REGISTRIES the real producer closure reaches. EXACTLY
# these; never a type, a family, or "any dict holding weak references":
#
# - ``component_lock_operations._PREPARED_ADMISSIONS``: the issuance table of
#   ``PreparedComponentLock`` objects (``id -> (weakref.ref(prepared),
#   original members, preimage, admission, nested)``). Reached as the
#   ``registry`` cell of ``_bind_prepared_validator.<locals>.raw_current``
#   (``publish_prepared_pair`` -> cell ``aliases`` -> ``require`` -> cell
#   ``raw_current``; also through ``_PREPARED_GLOBAL_ORIGIN``). rs3 path,
#   pl-renewal-obj/diag6/trace2.log.
#
# Why its CONTENTS are not producer behaviour: an entry exists exactly while
# one issued preparation is alive; it is consulted only to ADMIT a presented
# object as that original issuance (identity of the weak referent plus the
# recorded original members and preimage), and every admission is re-proved
# on every call by ``_validate_prepared_component_origin`` (the code that
# reads the table is bound through the functions' code above). Which
# preparations are alive in this process never selects producer output; it
# differs between plan and apply for an unchanged producer (the plan-time
# preparation is released, apply issues its own), so binding contents would
# be neither stable nor semantic. The table itself IS custody state: bound as
# ``("registry", owning module, attribute)`` only when the value IS the dict
# captured here at import, of exact type ``dict``, AND the module attribute
# still IS it AND ``sys.modules`` still holds that module; otherwise refused
# typed. A substituted dict anywhere in the closure is NOT this object, so it
# takes the general path (bound by contents; a weak reference in it refuses),
# which changes the identity or refuses.
_ADMISSION_REGISTRIES = (
    (
        lock_operations,
        "_PREPARED_ADMISSIONS",
        lock_operations._PREPARED_ADMISSIONS,
    ),
)


class Fingerprinter:
    """One deterministic fingerprint pass (one ``producer_identity`` call).

    Every value is bound by its OWNED SEMANTIC STATE, never by type alone:

    - scalars (``None``, ``...``, bool/int/float/complex/str/bytes/slice) by
      exact type and ``repr`` (immutable);
    - tuple/list ordered, frozenset/set sorted, dict and (3.15) the exact
      builtin ``frozendict`` sorted, recursively (the CURRENT contents, so an
      in-place mutation changes the digest);
    - the identity-only module markers in ``_MODULE_MARKERS`` (exactly
      ``dataclasses.MISSING``) by owning module and attribute name, verified
      to BE the live attribute; a substituted object of its type refuses;
    - the custody registries in ``_ADMISSION_REGISTRIES`` (exactly
      ``component_lock_operations._PREPARED_ADMISSIONS``) by owning module
      and attribute name, verified to BE the live attribute; their contents
      (live issuances, weak references) are custody, not behaviour;
    - code by ``_CODE_FIELDS`` + ``co_consts``; functions by qualname, code,
      ``__defaults__``, ``__kwdefaults__``, closure cells and ``__dict__``;
    - classes defined in ``literate_ai`` by bases and their whole ``__dict__``;
      interpreter/stdlib classes and builtin functions by module and qualname
      (the interpreter is the identity's platform boundary, like the stdlib
      functions the producer calls through its globals);
    - C descriptors (member/getset/wrapper/method descriptors, method-wrapper)
      by owner class and name: immutable; property/classmethod/staticmethod,
      bound methods and ``functools.partial`` by their parts;
    - instances of Python-defined classes by type, ``__dict__`` and every slot;
    - a module, or a module's globals dict, by module name: the members the
      producer reads through it are pinned by the binding tables that the
      owners check on every call (``_bindings``, ``closure_current``,
      ``_PREPARED_CLASS_ORIGIN``), and their values are digested there.

    Anything else REFUSES with the typed ``UNSUPPORTED_IDENTITY_VALUE``. A
    cycle is represented deterministically as ``("cycle", distance)`` (how
    many levels up the path the revisited object is); too deep a structure
    refuses typed. Memoization is per instance only (no global cache), keyed
    by identity with the object held alive, and only for sub-results that do
    not refer above themselves (context-free)."""

    def __init__(self):
        self._memo = {}
        self._path = {}
        self._depth = 0
        self._low = _INFINITE

    def code(self, code):
        import hashlib

        return self._guard(
            lambda: (
                "sha256:"
                + hashlib.sha256(
                    repr(
                        tuple((name, getattr(code, name)) for name in _CODE_FIELDS)
                        + (("co_consts", [self.value(v) for v in code.co_consts]),)
                    ).encode()
                ).hexdigest()
            )
        )

    def function(self, function):
        import hashlib

        return (
            "sha256:"
            + hashlib.sha256(
                repr(self._guard(lambda: self.value(function))).encode()
            ).hexdigest()
        )

    def function_state(self, function):
        return self._guard(
            lambda: (
                self.value(function.__defaults__),
                self.value(function.__kwdefaults__),
                self._cells(function),
            )
        )

    def _guard(self, compute):
        try:
            return compute()
        except RecursionError:
            _unsupported("renewal identity value nests too deeply")

    def _cells(self, function):
        cells = []
        for cell in function.__closure__ or ():
            try:
                contents = cell.cell_contents
            except ValueError:
                cells.append(("empty",))
            else:
                cells.append(self.value(contents))
        return cells

    def value(self, value):
        kind = type(value)
        if value is None or value is Ellipsis or kind in _SCALARS:
            return (kind.__name__, repr(value))
        key = id(value)
        if key in self._path:
            self._low = min(self._low, self._path[key])
            return ("cycle", self._depth - self._path[key])
        hit = self._memo.get(key)
        if hit is not None and hit[0] is value:
            return hit[1]
        level = self._depth
        self._path[key] = level
        self._depth += 1
        saved, self._low = self._low, _INFINITE
        try:
            result = self._describe(value, kind)
        finally:
            self._depth -= 1
            del self._path[key]
            inner, self._low = self._low, min(saved, self._low)
        if inner >= level:
            self._memo[key] = (value, result)
        return result

    def _items(self, values):
        return [self.value(item) for item in values]

    def _sorted(self, values):
        return sorted(self._items(values), key=repr)

    def _mapping(self, mapping):
        return sorted(
            ((self.value(k), self.value(v)) for k, v in mapping.items()), key=repr
        )

    def _describe(self, value, kind):
        import enum
        import functools
        import types

        for module, name, original in _ADMISSION_REGISTRIES:
            if value is original:
                if (
                    kind is not dict
                    or vars(module).get(name) is not original
                    or sys.modules.get(module.__name__) is not module
                ):
                    _unsupported(
                        f"renewal identity registry {module.__name__}.{name} is "
                        "no longer the live module attribute"
                    )
                return ("registry", module.__name__, name)
        for module, name, original in _MODULE_MARKERS:
            if value is original:
                if vars(module).get(name) is not original or (
                    sys.modules.get(module.__name__) is not module
                ):
                    _unsupported(
                        f"renewal identity marker {module.__name__}.{name} is no "
                        "longer the live module attribute"
                    )
                return ("marker", module.__name__, name)
            if kind is type(original):
                _unsupported(
                    "renewal identity cannot bind a substituted "
                    f"{kind.__module__}.{kind.__qualname__} value (only "
                    f"{module.__name__}.{name} itself)"
                )
        if kind is types.CodeType:
            return ("code", self.code(value))
        if kind in (tuple, list):
            return (kind.__name__, self._items(value))
        if kind in (frozenset, set):
            return (kind.__name__, self._sorted(value))
        if kind is dict:
            for module in tuple(sys.modules.values()):
                if getattr(module, "__dict__", None) is value:
                    return ("namespace", module.__name__)
            return ("dict", self._mapping(value))
        if _FROZENDICT is not None and kind is _FROZENDICT:
            return ("frozendict", self._mapping(value))
        if kind is types.MappingProxyType:
            # A read-only VIEW: its current contents are the underlying state.
            return ("mappingproxy", self._mapping(value))
        if kind is types.FunctionType:
            return (
                "function",
                value.__module__,
                value.__qualname__,
                self.code(value.__code__),
                self.value(value.__defaults__),
                self.value(value.__kwdefaults__),
                self._cells(value),
                self._mapping(vars(value)),
            )
        if kind is types.ModuleType:
            return ("module", value.__name__)
        if isinstance(value, type):
            head = ("type", value.__module__, value.__qualname__)
            if not str(value.__module__).startswith("literate_ai"):
                return head
            return (
                *head,
                self._items(value.__bases__),
                self._mapping(dict(vars(value))),
            )
        if kind in (types.BuiltinFunctionType, types.BuiltinMethodType):
            owner = value.__self__
            return (
                "builtin",
                value.__module__,
                value.__qualname__,
                self.value(owner),
            )
        if kind in (
            types.MemberDescriptorType,
            types.GetSetDescriptorType,
            types.WrapperDescriptorType,
            types.MethodDescriptorType,
            types.ClassMethodDescriptorType,
        ):
            owner = value.__objclass__
            return (
                "descriptor",
                kind.__name__,
                owner.__module__,
                owner.__qualname__,
                value.__name__,
            )
        if kind is types.MethodWrapperType:
            return ("method-wrapper", value.__name__, self.value(value.__self__))
        if kind is property:
            return ("property", self._items((value.fget, value.fset, value.fdel)))
        if kind in (classmethod, staticmethod):
            return (kind.__name__, self.value(value.__func__))
        if kind is types.MethodType:
            return ("method", self.value(value.__func__), self.value(value.__self__))
        if kind is functools.partial:
            return (
                "partial",
                self.value(value.func),
                self.value(value.args),
                self.value(value.keywords),
            )
        if isinstance(value, enum.Enum):
            # A member: its class (by name; its members are class state),
            # its name and its CURRENT value.
            return (
                "enum",
                kind.__module__,
                kind.__qualname__,
                value.name,
                self.value(value._value_),
            )
        if kind is object:
            # A bare ``object()`` (``_EMPTY_CELL``) has no state at all; its
            # identity is pinned by the binding table that holds it.
            return ("object",)
        if self._python_defined(kind):
            return ("instance", self.value(kind), self._instance_state(value, kind))
        _unsupported(
            "renewal identity cannot bind the semantic state of a "
            f"{kind.__module__}.{kind.__qualname__} value"
        )

    @staticmethod
    def _python_defined(kind):
        return all(
            base is object or base.__flags__ & _HEAPTYPE and "__module__" in vars(base)
            for base in kind.__mro__
        ) and (
            "__dict__" in dir(kind)
            or any("__slots__" in vars(base) for base in kind.__mro__)
        )

    def _instance_state(self, value, kind):
        missing = object()
        slots = []
        for base in kind.__mro__:
            names = vars(base).get("__slots__", ())
            for name in (names,) if isinstance(names, str) else names:
                if name in ("__dict__", "__weakref__"):
                    continue
                attribute = name
                if name.startswith("__") and not name.endswith("__"):
                    attribute = f"_{base.__name__.lstrip('_')}{name}"
                current = getattr(value, attribute, missing)
                slots.append(
                    (
                        base.__qualname__,
                        name,
                        ("unset",) if current is missing else self.value(current),
                    )
                )
        state = getattr(value, "__dict__", None)
        return (slots, None if state is None else self._mapping(state))


def code_fingerprint(code):
    """A deterministic digest of every execution-relevant code-object field
    (``_CODE_FIELDS`` plus ``co_consts`` recursively)."""
    return Fingerprinter().code(code)


def function_fingerprint(function, fingerprinter=None):
    """A deterministic digest of what CALLING ``function`` executes: code,
    ``__defaults__``, ``__kwdefaults__``, closure cell contents and function
    attributes, each by its owned semantic state (see ``Fingerprinter``)."""
    return (fingerprinter or Fingerprinter()).function(function)


def value_fingerprint(value, fingerprinter=None):
    """A deterministic description of a value's owned semantic state, or the
    typed ``UNSUPPORTED_IDENTITY_VALUE`` refusal (see ``Fingerprinter``)."""
    found = fingerprinter or Fingerprinter()
    return found._guard(lambda: found.value(value))


def closure_identity_parts(fingerprinter=None):
    """Deterministic bytes of the CURRENT invoked closure for the producer
    identity: every binding by its owned semantic state (``Fingerprinter``)."""
    found = fingerprinter or Fingerprinter()
    for module, name, _original in ORIGINAL_CLOSURE:
        current = vars(module).get(name)
        head = f"{module.__name__}:{name}:".encode()
        yield head + repr(found._guard(lambda c=current: found.value(c))).encode()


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
            "_state_fingerprint",
            "_unsupported",
            "UNSUPPORTED_IDENTITY_VALUE",
            "_SCALARS",
            "_HEAPTYPE",
            "_FROZENDICT",
            "_MODULE_MARKERS",
            "_ADMISSION_REGISTRIES",
            "lock_operations",
            "Fingerprinter",
            "_CODE_FIELDS",
            "code_fingerprint",
            "function_fingerprint",
            "value_fingerprint",
            "closure_identity_parts",
            "_node",
            "_private_security",
            "_create_child",
            "_held_stage",
            "_witnessed_child",
            "create_owned_staging",
            "_create_windows",
            "os",
            "secrets",
            "stat",
            "sys",
            "builtins",
            "dataclasses",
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
            "create_witnessed_directory",
            "_create_witnessed_directory_windows",
            "DirectoryCreationCustodyError",
            "_refuse_directory",
            "_NamespaceEvents",
            "_private_staging_parent",
            "_kernel_creation_events_supported",
            "_IN_MOVED_FROM",
            "_IN_MOVED_TO",
            "_IN_CREATE",
            "_IN_DELETE",
            "_IN_DELETE_SELF",
            "_IN_MOVE_SELF",
            "_IN_Q_OVERFLOW",
            "_IN_ISDIR",
            "_IN_ONLYDIR",
            "_IN_NAMESPACE",
            "_nt_types",
            "_nt_create_file",
            "_FILE_CREATE",
            "_FILE_DIRECTORY_FILE",
            "_FILE_SYNCHRONOUS_IO_NONALERT",
            "_FILE_OPEN_REPARSE_POINT",
            "_FILE_OPEN_FOR_BACKUP_INTENT",
            "_OBJ_CASE_INSENSITIVE",
            "_DIRECTORY_ACCESS",
            "_windows",
            "stat_is_link_or_reparse",
            "os",
            "stat",
            "struct",
            "sys",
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
    (
        value,
        value.__code__,
        value.__defaults__,
        value.__kwdefaults__,
        _cells(value),
        _state_fingerprint(value),
    )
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

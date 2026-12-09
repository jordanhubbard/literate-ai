"""OBSERVE / pure DERIVE split for planner currentness (PROJECT-LAYOUT-001).

A planner's currentness proof (``_read_selection`` for the metadata owner)
interleaves live reads with derivation. This module separates them without
moving any read:

* Every live read of the proof runs inside an **owner call**: a function
  wrapped by :func:`observed` (or called through :func:`observed_call`).
  Owner calls are the existing read owners (capture, Git, context discovery,
  store loads, bounded file reads, stat-family probes, ...), unchanged.
* **OBSERVE** = the ordered sequence of owner calls with their complete
  outcomes (returned value, exception, and the post-call state of every
  mutable argument), recorded as an :class:`Observation`.
* **DERIVE** = everything else in the proof. It reads only owner outcomes, so
  it is a pure function of the observation. :func:`serving` runs DERIVE with
  owner calls answered from an observation; the I/O-guard harness runs it
  with every filesystem/process/native primitive blocked and requires the
  identical result (tests/critical/test_project_layout_observe_derive.py).

Currentness (:func:`current_identity`) at EVERY boundary performs a FRESH
OBSERVE: each recorded owner call is executed again, live, with the same
arguments, in the same order, under the caller's active read ledger (so every
bound and charge happens BEFORE the I/O exactly as in the full proof). If every
outcome is canonically equal to the recorded one, DERIVE is a pure function of
identical inputs, so its identity is the recorded identity. Induction: with
outcomes 1..k equal, the full proof would issue call k+1 with exactly the
recorded arguments, so the fresh OBSERVE performs exactly the full proof's
reads. On the first difference (including a fresh outcome that cannot be
encoded) the full proof runs as today, consuming the fresh outcomes already
read - their own live result/exception objects and the live post-call state
of mutated arguments, each read once, in the original order - and
continuing live; its result, typed errors and their precedence are the full
proof's own. Two cases read again instead, and are stated, not hidden: a
fresh result that shares a node with its own arguments (its identity cannot
be handed over; the full proof restarts from scratch), and a DERIVE that
asks for a different call than the fresh outcome at that position (not
reachable for a deterministic DERIVE; the remaining proof reads live).

Rejected shortcuts are not used: no stamp-only comparison (outcomes carry the
full bytes, rows and censuses the owners return), no skipped boundary, no
persisted trust (an observation lives only in the issuing predecessor's
memory), no index/stamp substitution, and no name or subtree exemption.
Equality is strict: an outcome that cannot be canonically encoded makes the
observation unusable and the full proof runs.
"""

from __future__ import annotations

import dataclasses
import enum
import functools
import os
import types
from contextlib import contextmanager
from contextvars import ContextVar
from pathlib import PurePath
from types import MappingProxyType

__all__ = [
    "Observation",
    "ObservationMismatch",
    "current_identity",
    "observable_state",
    "observed",
    "observed_call",
    "recording",
    "serving",
]

_ACTIVE: ContextVar = ContextVar("project_layout_observation", default=None)
_STATE: dict[type, object] = {}
_REFERENCE: set[type] = set()
_SHARED: set[type] = set()


class Unobservable(Exception):
    """A value without a strict canonical encoding (never equal)."""


class ObservationMismatch(AssertionError):
    """DERIVE asked for an owner call the observation does not hold."""


def observable_state(cls, state=None, *, reference: bool = False, shared: bool = False):
    """Register a canonical encoding for one owner result class.

    ``state(value)`` returns the complete value state (encoded strictly);
    ``reference=True`` encodes by object identity (for issued, immutable
    owner objects such as planned predecessors, held alive by the record).
    ``shared=True``: an identity-BOUND owner object (an original Component
    store bound to its namespace registry) is ENCODED by its complete state
    (``state`` must include the registry binding its reads depend on) but
    never copied: the record holds the original object, so a fresh OBSERVE
    re-reads through the same bound owner. Because such an object can
    change after it was recorded, :func:`observe_again` compares every
    re-executed call's arguments with the recorded key BEFORE the call and
    treats any difference as a difference (no read is performed).
    """
    if reference:
        _REFERENCE.add(cls)
    else:
        _STATE[cls] = state or (lambda value: dict(vars(value)))
        if shared:
            _SHARED.add(cls)
    return cls


_LEAVES = (type(None), bool, int, float, str, bytes, os.stat_result)


def _named_function(value) -> bool:
    """A module-level function or builtin: code identity, no captured state."""
    if type(value) is types.BuiltinFunctionType:
        return getattr(value, "__self__", None) is None or isinstance(
            value.__self__, types.ModuleType
        )
    return (
        type(value) is types.FunctionType
        and value.__closure__ is None
        and "<locals>" not in value.__qualname__
    )


def _leaf(value) -> bool:
    return (
        _named_function(value)
        or type(value) in _LEAVES
        or isinstance(value, (PurePath, enum.Enum, type))
        or type(value) in _REFERENCE
    )


def canonical(value, memo=None):
    """A strict, order- and ALIAS-preserving canonical encoding.

    Every non-leaf node except immutable tuples/frozensets (containers,
    dataclasses, state objects, exceptions) is numbered on first sight; a repeated
    node encodes as ``("alias", n)``, so two encodings are equal only when
    the sharing structure is equal too (``a is b`` is observable).
    Raises Unobservable for anything without a strict encoding."""
    if memo is None:
        memo = {}
    # Tuples and frozensets are immutable values (CPython may intern or
    # share them, e.g. ``()``): encoded by value; their mutable members are
    # identity-tracked.
    if not _leaf(value) and type(value) not in (tuple, frozenset):
        seen = memo.get(id(value))
        if seen is not None:
            return ("alias", seen[0])
        memo[id(value)] = (len(memo), value)  # keeps the node alive
    return _encode(value, memo)


def _encode(value, memo):
    kind = type(value)
    if _named_function(value):
        return ("function", value.__module__, value.__qualname__)
    c = functools.partial(canonical, memo=memo)
    if value is None or kind in (bool, int, str):
        return (kind.__name__, value)
    if kind is float:
        return ("float", value.hex())
    if kind in (bytes, bytearray, memoryview):
        return ("bytes", bytes(value))
    if isinstance(value, PurePath):
        return ("path", kind.__name__, str(value))
    if kind in (tuple, list):
        return (kind.__name__, tuple(c(item) for item in value))
    if kind in (dict, MappingProxyType) or isinstance(value, dict):
        return (
            "dict",
            kind.__name__,
            tuple((c(k), c(v)) for k, v in value.items()),
        )
    if kind in (set, frozenset):
        # Iteration order is part of the encoding (strict): a DERIVE that
        # iterates a set sees the same order only for equal encodings.
        return (kind.__name__, tuple(c(item) for item in value))
    if kind is os.stat_result:
        # Every field except access time (no planner reads it; reading a
        # file may advance it): full ns stamps, not the int-second tuple.
        return (
            "stat",
            tuple(
                getattr(value, name, None)
                for name in (
                    "st_mode",
                    "st_ino",
                    "st_dev",
                    "st_nlink",
                    "st_uid",
                    "st_gid",
                    "st_size",
                    "st_mtime_ns",
                    "st_ctime_ns",
                    "st_birthtime_ns",
                    "st_file_attributes",
                    "st_reparse_tag",
                    "st_flags",
                )
            ),
        )
    if isinstance(value, enum.Enum):
        return ("enum", _name(kind), c(value.value))
    if isinstance(value, type):
        return ("type", _name(value))
    if kind in _REFERENCE:
        return ("ref", _name(kind), id(value))
    if kind in _STATE:
        return ("state", _name(kind), c(_STATE[kind](value)))
    if dataclasses.is_dataclass(value):
        return (
            "dataclass",
            _name(kind),
            tuple(
                (field.name, c(getattr(value, field.name)))
                for field in dataclasses.fields(value)
            ),
        )
    if isinstance(value, BaseException):
        return _canonical_exception(value, memo)
    raise Unobservable(_name(kind))


def _name(kind: type) -> str:
    return f"{kind.__module__}.{kind.__qualname__}"


# Builtin exception bases whose complete state is ``args`` plus the
# attributes encoded below. Any other C-level exception type is
# UNOBSERVABLE (the full proof always runs), never silently equal.
_EXCEPTION_BASES = (
    BaseException,
    Exception,
    ArithmeticError,
    AssertionError,
    AttributeError,
    EOFError,
    ImportError,
    IndexError,
    KeyError,
    LookupError,
    MemoryError,
    NotImplementedError,
    OverflowError,
    RecursionError,
    RuntimeError,
    StopIteration,
    TypeError,
    UnicodeError,
    UnicodeDecodeError,
    UnicodeEncodeError,
    UnicodeTranslateError,
    ValueError,
    ZeroDivisionError,
)
_OSERROR_STATE = ("errno", "strerror", "filename", "filename2", "winerror")
_EXCEPTION_STATE = {
    ImportError: ("name", "path", "msg"),
    AttributeError: ("name", "obj"),
    StopIteration: ("value",),
    UnicodeDecodeError: ("encoding", "object", "start", "end", "reason"),
    UnicodeEncodeError: ("encoding", "object", "start", "end", "reason"),
    UnicodeTranslateError: ("object", "start", "end", "reason"),
}


def _builtin_base(kind: type) -> type:
    for base in kind.__mro__:
        if base.__module__ == "builtins":
            return base
    raise Unobservable(_name(kind))


def _slot_names(kind: type) -> tuple[str, ...]:
    names = []
    for base in kind.__mro__:
        if base.__module__ == "builtins":
            break
        slots = base.__dict__.get("__slots__", ())
        for name in (slots,) if isinstance(slots, str) else slots:
            if name not in ("__dict__", "__weakref__") and name not in names:
                names.append(name)
    return tuple(names)


def _canonical_exception(value: BaseException, memo=None):
    """Complete exception state: type, args, builtin slots (OSError
    errno/strerror/filename/filename2/winerror, ...), Python slots and
    ``__dict__`` (notes included), explicit cause/context and suppression.
    A builtin base outside the reviewed set is UNOBSERVABLE."""
    kind = type(value)
    base = _builtin_base(kind)
    if issubclass(base, OSError):
        builtin = tuple((name, getattr(value, name, None)) for name in _OSERROR_STATE)
    elif base in _EXCEPTION_BASES:
        builtin = tuple(
            (name, getattr(value, name, None))
            for name in _EXCEPTION_STATE.get(base, ())
        )
    else:
        raise Unobservable(_name(kind))
    slots = tuple(
        (name, getattr(value, name))
        for name in _slot_names(kind)
        if hasattr(value, name)
    )

    def canonical_m(item):
        return canonical(item, memo)

    return (
        "exception",
        _name(kind),
        canonical_m(value.args),
        canonical_m(builtin),
        canonical_m(slots),
        canonical_m(dict(sorted(getattr(value, "__dict__", {}).items()))),
        canonical_m(value.__cause__),
        canonical_m(value.__context__),
        value.__suppress_context__,
    )


def _clone(value, memo=None):
    """A deep, alias-free copy of every supported value.

    Immutable leaves are shared; every container, dataclass (frozen or not:
    a frozen dataclass may hold mutable fields), registered state object and
    exception is rebuilt recursively. Registered REFERENCE types (issued,
    frozen planned predecessors) are shared by identity. Anything else is
    UNOBSERVABLE: the call still runs once, but its observation never proves
    equality."""
    if memo is None:
        memo = {}
    kind = type(value)
    if value is None or kind in (bool, int, float, str, bytes, os.stat_result):
        return value
    if (
        isinstance(value, (PurePath, enum.Enum, type))
        or kind in _REFERENCE
        or kind in _SHARED
        or _named_function(value)
    ):
        return value
    key = id(value)
    if key in memo:
        return memo[key][0]
    if kind in (bytearray,):
        copy_ = bytearray(value)
    elif kind is memoryview:
        copy_ = bytes(value)
    elif kind is dict:
        copy_ = {}
        memo[key] = (copy_, value)
        for k, v in value.items():
            copy_[_clone(k, memo)] = _clone(v, memo)
    elif kind is list:
        copy_ = []
        memo[key] = (copy_, value)
        copy_.extend(_clone(item, memo) for item in value)
    elif kind is set:
        copy_ = {_clone(item, memo) for item in value}
    elif kind is frozenset:
        copy_ = frozenset(_clone(item, memo) for item in value)
    elif kind is tuple:
        copy_ = tuple(_clone(item, memo) for item in value)
    elif kind is MappingProxyType:
        copy_ = MappingProxyType(_clone(dict(value), memo))
    elif kind in _STATE or (
        dataclasses.is_dataclass(value) and not isinstance(value, type)
    ):
        copy_ = object.__new__(kind)
        memo[key] = (copy_, value)
        if dataclasses.is_dataclass(value):
            names = [field.name for field in dataclasses.fields(value)]
        else:
            names = []
        state = dict(getattr(value, "__dict__", {}))
        for name in names:
            object.__setattr__(copy_, name, _clone(getattr(value, name), memo))
        for name, item in state.items():
            if name not in names:
                object.__setattr__(copy_, name, _clone(item, memo))
        for name in _slot_names(kind):
            if name not in names and hasattr(value, name):
                object.__setattr__(copy_, name, _clone(getattr(value, name), memo))
    elif isinstance(value, BaseException):
        _canonical_exception(value, {})  # supported exception types only
        import copy as _copy

        try:
            copy_ = _copy.copy(value)
        except Exception:
            # An ``__init__(code, message)`` cannot be re-run from ``args``:
            # rebuild without ``__init__``; the complete-state check below
            # decides whether the copy is faithful.
            copy_ = kind.__new__(kind, *value.args)
        memo[key] = (copy_, value)
        base = _builtin_base(kind)
        names = (
            _OSERROR_STATE
            if issubclass(base, OSError)
            else _EXCEPTION_STATE.get(base, ())
        )
        for name in (*names, *_slot_names(kind)):
            if hasattr(value, name):
                if getattr(value, name) is None and getattr(copy_, name, None) is None:
                    # An unset native slot (e.g. OSError.filename2) stays
                    # unset: setting it to None changes ``str(exc)``.
                    continue
                try:
                    setattr(copy_, name, _clone(getattr(value, name), memo))
                except (AttributeError, TypeError):
                    pass
        for name, item in getattr(value, "__dict__", {}).items():
            object.__setattr__(copy_, name, _clone(item, memo))
        copy_.__cause__ = _clone(value.__cause__, memo)
        copy_.__context__ = _clone(value.__context__, memo)
        copy_.__suppress_context__ = value.__suppress_context__
        if canonical(copy_) != canonical(value) or str(copy_) != str(value):
            # The copy would not reproduce the exception's complete state.
            raise Unobservable(_name(kind))
    else:
        raise Unobservable(_name(kind))
    memo[key] = (copy_, value)  # the original stays alive: ids stay unique
    return copy_


def _mutable(value) -> bool:
    return type(value) in (dict, list, set)


def _restore(target, state) -> None:
    if type(target) is dict:
        target.clear()
        target.update(state)
    elif type(target) is list:
        target[:] = state
    else:
        target.clear()
        target.update(state)


@dataclasses.dataclass(slots=True)
class _Outcome:
    """One owner call: arguments, result or exception, mutated arguments."""

    name: str
    function: object
    args: tuple  # pristine (pre-call) copies, for the fresh OBSERVE
    kwargs: dict
    key: object  # canonical (name, args, kwargs); None if unencodable
    raised: BaseException | None
    result: object  # an independent copy, for serving
    after: tuple  # ((position, post-call state), ...) of mutable arguments
    encoded: object  # canonical outcome; None if unencodable
    live: object = None  # (result, exception) of the live call, delivered once
    live_args: tuple = ()  # ((position, live mutated argument object), ...)
    shares_args: bool = False  # the live result/exception reaches an argument


def _key(name, args, kwargs):
    return canonical((name, tuple(args), dict(sorted(kwargs.items()))))


def _strict(compute):
    """The encoding/copy, or None (unobservable). ANY failure to encode or
    copy (not only Unobservable: e.g. an exception class whose ``__init__``
    does not take its own ``args``) makes the outcome unobservable; it never
    escapes into the owner call, so recording stays transparent."""
    try:
        return compute()
    except Exception:
        return None


def _nodes(value) -> set[int]:
    """Ids of every non-leaf node reachable in ``value``'s encoding."""
    memo: dict = {}
    canonical(value, memo)
    return set(memo)


def _reach(value, seen=None) -> set[int]:
    """Ids of every identity-bearing node reachable from ``value``, for ANY
    value (encodable or not): containers, dataclasses, ``__dict__`` and slot
    state, exception state; unknown objects count as nodes themselves."""
    if seen is None:
        seen = set()
    stack = [value]
    while stack:
        item = stack.pop()
        if _leaf(item):
            continue
        kind = type(item)
        if kind not in (tuple, frozenset):
            if id(item) in seen:
                continue
            seen.add(id(item))
        if kind in (dict, MappingProxyType) or isinstance(item, dict):
            stack.extend(item.keys())
            stack.extend(item.values())
        elif kind in (tuple, list, set, frozenset):
            stack.extend(item)
        else:
            if dataclasses.is_dataclass(item):
                stack.extend(getattr(item, f.name) for f in dataclasses.fields(item))
            stack.extend(getattr(item, "__dict__", {}).values())
            stack.extend(
                getattr(item, name) for name in _slot_names(kind) if hasattr(item, name)
            )
            if isinstance(item, BaseException):
                stack.extend((item.args, item.__cause__, item.__context__))
    return seen


def _execute(
    name, function, args, kwargs, memo: dict, clones: dict
) -> tuple[_Outcome, object]:
    """Run one owner call live, exactly once; return (outcome, live result).

    The call's own exceptions are captured in the outcome (the caller
    re-raises them); interrupts that are not ``Exception`` propagate. The
    outcome is UNENCODABLE (never proves equality, never served) when any
    part lacks a strict encoding or when the result/exception graph shares
    a node with an argument (that identity cannot be reproduced).

    ``memo``/``clones`` span the WHOLE observation, so sharing across owner
    calls is never silently equal. An outcome whose result, exception or
    mutated argument reaches a node already seen in an earlier outcome is
    UNENCODABLE: that node may carry new state, which an alias would hide
    (the full proof runs instead)."""
    key = _strict(lambda: _key(name, args, kwargs))
    pristine = _strict(lambda: _clone((tuple(args), dict(kwargs))))
    if pristine is None:
        key = None
        pristine = ((), {})
    pristine_args, pristine_kwargs = pristine
    raised = result = None
    try:
        result = function(*args, **kwargs)
    except Exception as exc:
        raised = exc
    arguments = tuple(args) + tuple(kwargs.values())
    mutated = tuple(
        (index, value) for index, value in enumerate(arguments) if _mutable(value)
    )
    reached = _reach(mutated)
    returned = _reach((result, raised))
    shares_args = bool(returned & _reach(arguments))
    # A node already seen in an EARLIER outcome may carry new state (an
    # owner, or DERIVE, changed it); an alias would hide that state, so such
    # an outcome is unencodable and forces the full proof.
    if reached & memo.keys() or returned & memo.keys() or shares_args:
        encoded = copied = None
    else:
        encoded = _strict(lambda: canonical((result, raised, mutated), memo))
        copied = _strict(lambda: _clone((result, raised, mutated), clones))
    if encoded is None or copied is None:
        encoded = copied = None
    outcome = _Outcome(
        name,
        function,
        pristine_args,
        pristine_kwargs,
        key,
        None if copied is None else copied[1],
        None if copied is None else copied[0],
        () if copied is None else copied[2],
        encoded,
    )
    outcome.live = (result, raised)
    outcome.live_args = mutated
    outcome.shares_args = shares_args
    return outcome, result


def _deliver(outcome: _Outcome, args, kwargs, *, fresh: bool, clones: dict):
    """Answer one owner call. A FRESH outcome (the full proof after a
    difference) hands over the live result/exception objects themselves,
    exactly once, so every identity relation is the live read's own; a
    recorded outcome (the I/O-guard harness) hands over an alias-preserving
    copy. Mutated arguments receive the call's post-call state."""
    arguments = tuple(args) + tuple(kwargs.values())
    if fresh:
        # Exactly the live read: its own result/exception objects and the
        # live post-call state of each mutated argument (shallow transfer,
        # so every inner object is the live call's own).
        if outcome.shares_args:
            raise _Restart()
        for index, state in outcome.live_args:
            _restore(arguments[index], state)
        result, raised = outcome.live
        outcome.live = None
        if raised is not None:
            raise raised
        return result
    copies = _clone(outcome.after, clones)
    for index, state in copies:
        _restore(arguments[index], state)
    result = _clone(outcome.result, clones)
    raised = _clone(outcome.raised, clones)
    if raised is not None:
        raise raised.with_traceback(None)
    return result


class _Restart(BaseException):
    """Internal: a fresh outcome cannot be handed over with its exact
    identities; the full proof restarts from scratch (DERIVE cannot catch
    this: it is not an ``Exception``)."""


class _Recorder:
    __slots__ = ("outcomes", "complete", "depth", "memo", "clones")

    def __init__(self):
        self.outcomes: list[_Outcome] = []
        self.complete = True
        self.depth = 0
        self.memo: dict = {}  # observation-wide identity map (encoding)
        self.clones: dict = {}  # observation-wide identity map (copies)

    def call(self, name, function, args, kwargs):
        self.depth += 1
        try:
            outcome, result = _execute(
                name, function, args, kwargs, self.memo, self.clones
            )
        finally:
            self.depth -= 1
        if outcome.key is None or outcome.encoded is None:
            # The call ran once; its outcome has no strict encoding, so
            # this observation can never prove equality.
            self.complete = False
        self.outcomes.append(outcome)
        live_result, live_raised = outcome.live
        outcome.live = None
        if live_raised is not None:
            raise live_raised
        return live_result


class _Server:
    """Answer owner calls from outcomes, in order; then (``live``) pass on."""

    __slots__ = ("outcomes", "position", "live", "depth", "clones")

    def __init__(self, outcomes, *, live: bool):
        self.outcomes = list(outcomes)
        self.position = 0
        self.live = live
        self.depth = 0
        self.clones: dict = {}  # one identity map across every delivery

    def call(self, name, function, args, kwargs):
        if self.position < len(self.outcomes):
            outcome = self.outcomes[self.position]
            key = _strict(lambda: _key(name, args, kwargs))
            if (
                key is not None
                and key == outcome.key
                and (self.live or outcome.encoded is not None)
            ):
                self.position += 1
                return _deliver(
                    outcome, args, kwargs, fresh=self.live, clones=self.clones
                )
            if not self.live:
                raise ObservationMismatch(
                    f"DERIVE requested {name} at {self.position}; "
                    f"the observation holds {outcome.name}"
                )
            # Not reachable for a deterministic DERIVE; stay correct: the
            # remaining proof reads live.
            self.position = len(self.outcomes)
        if not self.live:
            raise ObservationMismatch(f"DERIVE requested an unobserved {name}")
        self.depth += 1
        try:
            return function(*args, **kwargs)
        finally:
            self.depth -= 1


def observed_call(name: str, function, /, *args, **kwargs):
    """Run one owner call through the active observation (if any).

    Without an active observation, or nested inside another owner call,
    this is exactly ``function(*args, **kwargs)``."""
    ledger = _ACTIVE.get()
    if ledger is None or ledger.depth:
        return function(*args, **kwargs)
    return ledger.call(name, function, args, kwargs)


def observed(name: str):
    """Decorate one read owner (see :func:`observed_call`)."""

    def decorate(function):
        @functools.wraps(function)
        def owner(*args, **kwargs):
            return observed_call(name, function, *args, **kwargs)

        owner.__observed_owner__ = name
        return owner

    return decorate


class Observation:
    """One recorded OBSERVE and the DERIVE value computed from it."""

    __slots__ = ("outcomes", "value")

    def __init__(self, outcomes, value):
        self.outcomes = tuple(outcomes)
        self.value = value

    def __reduce__(self):
        raise TypeError("an observation is never persisted")


@contextmanager
def recording():
    """Record the owner calls of one full proof.

    Yields a holder; ``holder.observation(value)`` returns the
    :class:`Observation` (or None when some outcome had no strict
    encoding, or an enclosing observation could not see these reads)."""
    outer = _ACTIVE.get()
    if outer is not None and not outer.depth and type(outer) is _Recorder:
        # These reads would be invisible to the enclosing record.
        outer.complete = False
    recorder = _Recorder()
    token = _ACTIVE.set(recorder)
    try:
        yield _Holder(recorder)
    finally:
        _ACTIVE.reset(token)


class _Holder:
    __slots__ = ("_recorder",)

    def __init__(self, recorder):
        self._recorder = recorder

    def observation(self, value):
        if not self._recorder.complete:
            return None
        return Observation(self._recorder.outcomes, value)


@contextmanager
def serving(outcomes, *, live: bool):
    """Run DERIVE with owner calls answered from ``outcomes`` in order.

    ``live=False`` (the I/O-guard harness): every owner call must be answered
    and nothing else may be asked. ``live=True`` (the full proof after a
    difference): the given fresh outcomes answer first, the rest reads live.
    """
    outer = _ACTIVE.get()
    if outer is not None and not outer.depth and type(outer) is _Recorder:
        outer.complete = False
    server = _Server(outcomes, live=live)
    token = _ACTIVE.set(server)
    try:
        yield server
    finally:
        _ACTIVE.reset(token)


def observe_again(observation: Observation) -> tuple[bool, list]:
    """FRESH OBSERVE: every recorded owner call, live, in order.

    Returns ``(equal, fresh)``; ``fresh`` holds the live outcomes read so
    far (stops at the first difference)."""
    fresh: list[_Outcome] = []
    memo: dict = {}
    clones: dict = {}
    token = _ACTIVE.set(None)
    try:
        for recorded in observation.outcomes:
            args = tuple(_clone(a) for a in recorded.args)
            kwargs = {k: _clone(v) for k, v in recorded.kwargs.items()}
            if _strict(functools.partial(_key, recorded.name, args, kwargs)) != (
                recorded.key
            ):
                # A shared (identity-bound) argument changed state since it
                # was recorded: the full proof would not issue this call with
                # these arguments. A difference, decided before any read.
                return False, fresh
            outcome, _result = _execute(
                recorded.name,
                recorded.function,
                args,
                kwargs,
                memo,
                clones,
            )
            fresh.append(outcome)
            if outcome.encoded is None or outcome.encoded != recorded.encoded:
                return False, fresh
    finally:
        _ACTIVE.reset(token)
    return True, fresh


def current_identity(holder: list, derive):
    """Currentness of one proof at a boundary (see the module docstring).

    ``holder`` is the issuing owner's one-slot list holding its
    :class:`Observation` (or None); ``derive()`` is today's full proof and
    returns its identity. The first full proof is recorded; a later boundary
    re-observes and reuses the recorded identity only on full equality."""
    observation = holder[0]
    if observation is None:
        with recording() as record:
            value = derive()
        holder[0] = record.observation(value)
        return value
    equal, fresh = observe_again(observation)
    if equal:
        return observation.value
    try:
        with serving(fresh, live=True):
            return derive()
    except _Restart:
        return derive()

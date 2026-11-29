"""One read-only currentness guard call's shared forest description comparisons.

The pass grants nothing. It only lets ``retained_layout_forest_observation``
compare an owner's complete saved/program/frontier descriptions once while one
outermost guard runs, then compare them again before that guard returns.
"""

from __future__ import annotations

import threading
from contextvars import ContextVar
from functools import wraps

_FRAME = ContextVar("retained_layout_description_pass", default=None)


def shared_description(owner, value, seal, require):
    """Run ``require(value, seal)`` unless this guard call already ran it.

    Outside a pass, or on another thread, ``require`` always runs. Inside one,
    the first comparison for the same owner, value and seal objects is reused,
    and a reused comparison runs again when the pass closes.
    """
    frame = _FRAME.get()
    if frame is None or frame[0] != threading.get_ident():
        require(value, seal)
        return
    # Each entry holds its objects, so their identities stay unique meanwhile.
    key = owner, id(value), id(seal)
    observed = frame[1].get(key)
    if observed is None or observed[0] is not value or observed[1] is not seal:
        require(value, seal)
        frame[1][key] = [value, seal, require, False]
    else:
        observed[3] = True


class _DescriptionScope:
    """Share description comparisons across one complete read-only guard call.

    Enclose only a guard that performs no effect and yields to no caller.
    Every lifetime, identity, policy, admission and journal check still runs
    on each observation. Before the outermost scope exits normally it closes
    with no frame active and compares every reused description afresh, so a
    change made while the guard ran still refuses that guard call. A nested
    scope joins the outermost one.
    """

    __slots__ = ("_observed", "_token")

    def __enter__(self):
        self._token = None
        if _FRAME.get() is None:
            self._observed = {}
            self._token = _FRAME.set((threading.get_ident(), self._observed))
        return self

    def __exit__(self, kind, error, traceback):
        if self._token is None:
            return False
        _FRAME.reset(self._token)
        self._token = None
        if kind is None:
            for value, seal, require, reused in self._observed.values():
                if reused:
                    require(value, seal)
        return False


def description_scope():
    """Return one read-only guard call's description comparison scope."""
    return _DescriptionScope()


def description_pass(guard):
    """Run one read-only guard method inside a ``description_scope``."""

    @wraps(guard)
    def checked(*args, **kwargs):
        with description_scope():
            return guard(*args, **kwargs)

    return checked

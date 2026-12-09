"""Global lock-order custody ledger (PROJECT-LAYOUT-001 S7, design §8).

Every acquisition site of the six layout-update lock levels declares its
level EXPLICITLY at the call (never inferred from a file name):

- L1 layout lease (``ProjectConfigurationStore._lock`` with a lease root)
- L2 lifecycle coordinates (legacy, future, contained)
- L3 producer record locks (metadata/continuation reservations)
- L4 manifest write lock
- L5 Component writer fences (sources then destinations)
- L6 cache and runtime locks (output/config owner)

The ledger always tracks this context's held coordinates. While an update
envelope ENFORCES it (``enforced()``, entered by the composer for apply and
recovery), every new OS acquisition must follow the §8.3 partial order
(never below the highest level held), no coordinate is OS-acquired twice,
and nested L1/L2 requests are borrows (``borrowing``). A violation is a
typed, bounded refusal (``project.layout.lock_order``) BEFORE the OS call,
so the composer compensates; outside an envelope nothing changes.
"""

from __future__ import annotations

import os
from collections.abc import Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from pathlib import Path

LEVELS = {"L1": 1, "L2": 2, "L3": 3, "L4": 4, "L5": 5, "L6": 6}

_HELD: ContextVar[tuple] = ContextVar("litai_lock_order_held", default=())
_ENFORCED: ContextVar[list | None] = ContextVar(
    "litai_lock_order_enforced", default=None
)


class LockOrderError(ValueError):
    """Typed, bounded refusal of an out-of-order or duplicate acquisition."""

    code = "project.layout.lock_order"

    def __init__(self, message: str) -> None:
        super().__init__(message)
        self.message = message


def _key(coordinate) -> str:
    return os.path.normcase(os.path.abspath(os.fspath(Path(coordinate))))


def _level(level: str) -> int:
    if level not in LEVELS:
        raise LockOrderError(f"undeclared lock level: {level!r}")
    return LEVELS[level]


def held() -> tuple:
    """This context's held ``(level, coordinate)`` rows, oldest first."""
    return _HELD.get()


@contextmanager
def acquiring(level: str, coordinate) -> Iterator[None]:
    """Declare one OS acquisition of ``coordinate`` at ``level``."""
    rank = _level(level)
    key = _key(coordinate)
    rows = _HELD.get()
    record = _ENFORCED.get()
    if record is not None:
        if any(other == key for _, other in rows):
            record.append(("refused", level, key))
            raise LockOrderError(f"coordinate is already held in this context: {key}")
        top = max((LEVELS[name] for name, _ in rows), default=0)
        if rank < top:
            record.append(("refused", level, key))
            raise LockOrderError(
                f"{level} requested while a later level is held: {key}"
            )
        record.append(("acquire", level, key))
    _HELD.set((*rows, (level, key)))
    try:
        yield
    finally:
        # Releases need not be LIFO (a lifecycle reservation drops L1 while
        # L2 stays held): drop exactly this row, never restore a snapshot.
        current = list(_HELD.get())
        for index in range(len(current) - 1, -1, -1):
            if current[index] == (level, key):
                del current[index]
                break
        _HELD.set(tuple(current))
        if record is not None:
            record.append(("release", level, key))


def borrowing(level: str, coordinate) -> None:
    """Record a borrow of an already-held coordinate (no OS acquisition)."""
    _level(level)
    record = _ENFORCED.get()
    if record is not None:
        record.append(("borrow", level, _key(coordinate)))


@contextmanager
def enforced() -> Iterator[list]:
    """Enforce the global order for this context; yields the event record."""
    record: list = []
    token = _ENFORCED.set(record)
    try:
        yield record
    finally:
        _ENFORCED.reset(token)


__all__ = ["LEVELS", "LockOrderError", "acquiring", "borrowing", "enforced", "held"]

"""Actual I/O of one composed operation, charged by participant and phase.

ADR 0081 requires actual I/O to be counted, not a synthetic marker per step.
This meter observes real events of the operation's own execution context,
within the stated limits below:

* ``open``, ``list`` and ``launch`` come from CPython audit events (``open``;
  ``os.listdir`` and ``os.scandir``; ``subprocess.Popen``, ``os.posix_spawn``,
  ``os.fork`` and ``os.exec``) raised while a charge is active in this
  context. Each is one event with the opened or listed path;
* ``read`` is the Linux ``/proc/self/io`` ``rchar``/``syscr`` delta of each
  charged segment: the actual bytes and read system calls of this process
  (reads of its own child pipes included), recorded as one event whose
  amount is the bytes and whose coordinate names the call count;
* ``sign`` and ``verify`` are the actual Ed25519 operations
  (``security.evidence.ed25519.SIGNATURE_METER``).

STATED LIMITS (no universal all-I/O claim is made from this meter):

* it sees only THIS process: opens, reads and listings made by child
  processes (the bound roadmap child, the documentation unit child, a git
  or toolchain probe) are NOT counted; only their launch is;
* ``read`` is a process-wide ``/proc/self/io`` delta, so a concurrent
  thread's reads in the same segment are misattributed to it, and the meter's
  own two reads of ``/proc/self/io`` per segment are included in it;
* audit ``open`` fires before the system call, so a failed open still
  counts; ``lstat``/``stat``, ``mmap`` and descriptor-relative reads have no
  audit event and are counted only where an owner records them;
* a segment nested inside another is charged to the inner segment only;
* the hook is not proven complete for every native extension's I/O.

Coordinates are prefixed ``os:`` so they are distinct from the owners' own
labelled records. The hook is process-wide once installed (CPython has no
removal), but it only acts while THIS context holds a charge, and it never
changes an outcome. ``lstat`` raises no audit event; the stamp owners record
each of their own ``lstat`` calls.
"""

from __future__ import annotations

import os
import sys
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from contextvars import ContextVar

from literate_ai.security.evidence.ed25519 import SIGNATURE_METER

_CHARGE: ContextVar[tuple | None] = ContextVar(
    "literate_ai_operation_meter_charge", default=None
)
_INSTALL = threading.Lock()
_INSTALLED = False
_LAUNCH_EVENTS = frozenset(
    {"subprocess.Popen", "os.posix_spawn", "os.posix_spawnp", "os.fork", "os.exec"}
)
_LIST_EVENTS = frozenset({"os.listdir", "os.scandir"})
PROC_IO = "/proc/self/io"
# Coordinates of the aggregate read records. None of them names a path, so a
# path-prefix query can never attribute them (``measured`` reports None).
AGGREGATE = "os:aggregate"
OBSERVER = "os:observer-overhead"
UNMEASURED = "os:unmeasured"


def _audit(event: str, args: tuple) -> None:
    charge = _CHARGE.get()
    if charge is None:
        return
    record = charge[0]
    if event == "open":
        path = args[0] if args else None
        if isinstance(path, bytes):
            path = os.fsdecode(path)
        record("open", f"os:{path}", 0)
    elif event in _LIST_EVENTS:
        path = args[0] if args else None
        record("list", f"os:{path}", 0)
    elif event in _LAUNCH_EVENTS:
        target = args[0] if args else None
        record("launch", f"os:{event}:{target}", 0)


def _install() -> None:
    global _INSTALLED
    with _INSTALL:
        if not _INSTALLED:
            sys.addaudithook(_audit)
            _INSTALLED = True


def _process_io() -> tuple[int, int, int] | None:
    """(rchar, syscr, bytes of this read) of this process, OUTSIDE any charge.

    The counters reported exclude this read itself; its own byte count is
    returned so the observer's cost can be labelled separately.
    """

    try:
        with open(PROC_IO, "rb") as handle:
            content = handle.read(4096)
    except OSError:
        return None
    values = {}
    for line in content.decode("ascii", "replace").splitlines():
        name, _, value = line.partition(":")
        if value.strip().isdigit():
            values[name.strip()] = int(value.strip())
    if "rchar" not in values or "syscr" not in values:
        return None
    return values["rchar"], values["syscr"], len(content)


@contextmanager
def charge(ledger, participant: str, phase: str) -> Iterator[None]:
    """Charge every actual event of this context to (participant, phase)."""

    _install()

    def record(kind: str, coordinate: str, amount: int) -> None:
        ledger.record(participant, phase, kind, coordinate, amount)

    def signature(kind: str) -> None:
        ledger.record(participant, phase, kind, "os:ed25519", 0)

    outer = _CHARGE.get()
    outer_signature = SIGNATURE_METER.get()
    token = _CHARGE.set(None)
    try:
        start = _process_io()
    finally:
        _CHARGE.reset(token)
    token = _CHARGE.set((record,))
    signature_token = SIGNATURE_METER.set(signature)
    try:
        yield
    finally:
        SIGNATURE_METER.reset(signature_token)
        _CHARGE.reset(token)
        pause = _CHARGE.set(None)
        try:
            end = _process_io()
        finally:
            _CHARGE.reset(pause)
        if start is None or end is None:
            # UNAVAILABLE, never a usable 0: ``measured`` reports None.
            ledger.record(participant, phase, "read", UNMEASURED, 0)
        else:
            # The start snapshot's own read lands inside the delta (one call,
            # ``start[2]`` bytes): labelled separately, total preserved.
            total = max(end[0] - start[0], 0)
            overhead = min(start[2], total)
            calls = max(end[1] - start[1], 0)
            ledger.record(
                participant,
                phase,
                "read",
                f"{AGGREGATE}:syscalls={max(calls - 1, 0)}",
                total - overhead,
            )
            ledger.record(participant, phase, "read", OBSERVER, overhead)
        del outer, outer_signature


__all__ = ["AGGREGATE", "OBSERVER", "PROC_IO", "UNMEASURED", "charge"]

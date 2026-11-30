"""Same-execution native-input mediation for one child process (ADR 0079, S4d-1).

A supervisor runs one child under a seccomp ``SECCOMP_RET_USER_NOTIF`` filter
compiled from the reviewed tables in ``contracts/native_mediation.py``:

- **Namespace.** ``bind_namespace`` turns reviewed path specs into held objects:
  every file is copied once into a sealed memfd and digested; directories are
  held with a normalized listing; links, absences and synthetic answers are
  bound facts. The kernel never resolves a path the child supplies.
- **Descriptor custody.** An ``openat`` is answered by opening a NEW description
  of the held object in the supervisor and injecting it with
  ``SECCOMP_IOCTL_NOTIF_ADDFD`` + ``SECCOMP_ADDFD_FLAG_SEND``. Path-taking calls
  are never continued; stat, access, readlink, getdents and uname are emulated
  from bound, normalized facts.
- **Executable provenance.** Executable pages come only from a fresh private
  mapping of a sealed image without ``MAP_ANONYMOUS`` or ``PROT_WRITE``;
  ``mprotect``/``pkey_mprotect`` with ``PROT_EXEC`` are refused, so nothing that
  is or was writable ever becomes executable.
- **Launch.** A ctypes bootstrap stage resets inherited state, installs the
  filter and ``execveat``s the sealed dynamic loader; the loader opens the
  runtime executable through the namespace. The stage's exec is the only
  continued call that reads child memory, and it is checked for a single task.
- **Default deny.** Anything not allowed in the kernel or answered by a reviewed
  handler is refused, and every refusal is a sticky Unknown.

The result is ALWAYS Unknown in this slice. ``MediatedRun`` is an observation
record: it closes no residual itself (a mediated S1 subject closes the
``MEDIATED_SUBJECT_CLOSURES`` residuals; ``kernel-provided-inputs`` stays open)
and grants no coverage, marker, record, trust,
signing, skip or reuse authority; a constructed or serialized record is not
evidence that a run was mediated.
"""

from __future__ import annotations

import contextlib
import ctypes
import errno
import hashlib
import json
import os
import platform
import re
import secrets
import select
import signal
import stat
import struct
import subprocess
import sys
import threading
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field

from literate_ai.contracts import native_mediation as policy
from literate_ai.contracts.identity import canonical_identity

try:  # POSIX only. The portable policy, filter compiler and interpreter need none
    import fcntl  # of it; without it mediation is unsupported (Unknown).
except ImportError:  # pragma: no cover - exercised by an import-isolation test
    fcntl = None

# ---------------------------------------------------------------------------
# Errors and results
# ---------------------------------------------------------------------------


class MediationUnknown(Exception):
    """Mediation cannot establish its facts; the result is Unknown."""

    def __init__(self, reason: str) -> None:
        self.reason = reason
        super().__init__(reason)


@dataclass(frozen=True, slots=True)
class MediationSupport:
    supported: bool
    reason: str
    facts: tuple[tuple[str, str], ...] = ()


@dataclass(frozen=True, slots=True)
class MediatedRun:
    """What one mediated child did. An observation, never an authority.

    ``refusals`` lists every sticky Unknown reason. ``unknown`` is True by
    construction in this slice: no residual closes and no decision reads it.
    """

    refusals: tuple[str, ...]
    returncode: int | None
    stdout: bytes
    stderr: bytes
    notifications: int
    counts: tuple[tuple[str, str, int], ...]
    journal: tuple[tuple[str, str, str], ...]
    namespace_identity: str | None
    policy_identity: str
    launch_identity: str | None
    kernel_inputs: tuple[tuple[str, str], ...]
    discovered: tuple[tuple[str, str], ...] = ()
    open_residuals: tuple[str, ...] = policy.OPEN_RESIDUALS
    kernel_inputs_identity: str | None = None
    transcript_identity: str | None = None
    executable_images: tuple[str, ...] = ()

    @property
    def unknown(self) -> bool:
        return True

    @property
    def refused(self) -> bool:
        return bool(self.refusals)


# ---------------------------------------------------------------------------
# Classic BPF: compile the reviewed tables and interpret programs for tests
# ---------------------------------------------------------------------------

BPF_LD_W_ABS = 0x20
BPF_JMP_JA = 0x05
BPF_JMP_JEQ_K = 0x15
BPF_JMP_JSET_K = 0x45
BPF_RET_K = 0x06
SECCOMP_RET_KILL_PROCESS = 0x80000000
SECCOMP_RET_USER_NOTIF = 0x7FC00000
SECCOMP_RET_ALLOW = 0x7FFF0000
SECCOMP_RET_TRACE = 0x7FF00000
_NR_OFFSET = 0
_ARCH_OFFSET = 4


def _arg_offset(index: int, high: bool) -> int:
    return 16 + 8 * index + (4 if high else 0)


class _Assembler:
    def __init__(self) -> None:
        self.code: list[list[object]] = []
        self.labels: dict[str, int] = {}
        self._serial = 0

    def fresh(self, prefix: str) -> str:
        self._serial += 1
        return f"{prefix}{self._serial}"

    def label(self, name: str) -> None:
        if name in self.labels:
            raise ValueError(f"duplicate BPF label {name}")
        self.labels[name] = len(self.code)

    def load(self, offset: int) -> None:
        self.code.append([BPF_LD_W_ABS, None, None, offset])

    def jump(self, opcode: int, k: int, true: str | None, false: str | None) -> None:
        self.code.append([opcode, true, false, k])

    def always(self, target: str) -> None:
        self.code.append([BPF_JMP_JA, None, None, target])

    def ret(self, value: int) -> None:
        self.code.append([BPF_RET_K, None, None, value])

    def assemble(self) -> tuple[tuple[int, int, int, int], ...]:
        out = []
        for index, (code, true, false, k) in enumerate(self.code):
            if code == BPF_JMP_JA:
                out.append((code, 0, 0, self._offset(index, k, 0xFFFFFFFF)))
            else:
                out.append(
                    (
                        int(code),
                        self._offset(index, true, 255),
                        self._offset(index, false, 255),
                        int(k),
                    )
                )
        return tuple(out)

    def _offset(self, index: int, target: object, limit: int) -> int:
        if target is None:
            return 0
        distance = self.labels[str(target)] - (index + 1)
        if not 0 <= distance <= limit:
            raise ValueError("BPF jump out of range")
        return distance


def _emit_condition(
    asm: _Assembler, condition: policy.ArgumentCondition, refuse: str
) -> None:
    low = _arg_offset(condition.argument, False)
    high = _arg_offset(condition.argument, True)
    if condition.kind in {"high-zero", "low-in"}:
        asm.load(high)
        asm.jump(BPF_JMP_JEQ_K, 0, None, refuse)
    if condition.kind == "low-clear":
        asm.load(low)
        asm.jump(BPF_JMP_JSET_K, condition.mask, refuse, None)
    elif condition.kind == "low-in":
        accepted = asm.fresh("in")
        asm.load(low)
        for value in condition.values:
            asm.jump(BPF_JMP_JEQ_K, value, accepted, None)
        asm.always(refuse)
        asm.label(accepted)
    elif condition.kind == "low-nonzero":
        asm.load(low)
        asm.jump(BPF_JMP_JEQ_K, 0, refuse, None)
    elif condition.kind == "nonzero":
        accepted = asm.fresh("nz")
        asm.load(low)
        asm.jump(BPF_JMP_JEQ_K, 0, None, accepted)
        asm.load(high)
        asm.jump(BPF_JMP_JEQ_K, 0, refuse, None)
        asm.label(accepted)
    elif condition.kind == "zero":
        asm.load(low)
        asm.jump(BPF_JMP_JEQ_K, 0, None, refuse)
        asm.load(high)
        asm.jump(BPF_JMP_JEQ_K, 0, None, refuse)


def mediation_filter_program() -> tuple[tuple[int, int, int, int], ...]:
    """The seccomp program for the reviewed aarch64 tables.

    Foreign ABI: KILL_PROCESS. ``KERNEL_ALLOW``: ALLOW. ``KERNEL_ALLOW_IF``:
    ALLOW when every condition holds, else USER_NOTIF. A call that would be
    allowed and is in ``KERNEL_RESULT_CHECKED`` is TRACE instead (the owner
    checks its result). Everything else: USER_NOTIF, where the supervisor
    answers or refuses.
    """

    checked = {number for number, _name, _rule in policy.KERNEL_RESULT_CHECKED}
    asm = _Assembler()
    asm.load(_ARCH_OFFSET)
    asm.jump(BPF_JMP_JEQ_K, policy.AUDIT_ARCH_AARCH64, "native", None)
    asm.ret(SECCOMP_RET_KILL_PROCESS)
    asm.label("native")
    asm.load(_NR_OFFSET)
    for number, _name in policy.KERNEL_ALLOW:
        target = "trace" if number in checked else "allow"
        asm.jump(BPF_JMP_JEQ_K, number, target, None)
    asm.always("conditional")
    asm.label("allow")
    asm.ret(SECCOMP_RET_ALLOW)
    asm.label("trace")
    asm.ret(SECCOMP_RET_TRACE)
    asm.label("conditional")
    for number, _name, conditions in policy.KERNEL_ALLOW_IF:
        following = asm.fresh("next")
        refuse = asm.fresh("notify")
        asm.load(_NR_OFFSET)
        asm.jump(BPF_JMP_JEQ_K, number, None, following)
        for condition in conditions:
            _emit_condition(asm, condition, refuse)
        asm.ret(SECCOMP_RET_TRACE if number in checked else SECCOMP_RET_ALLOW)
        asm.label(refuse)
        asm.ret(SECCOMP_RET_USER_NOTIF)
        asm.label(following)
    asm.ret(SECCOMP_RET_USER_NOTIF)
    return asm.assemble()


def filter_bytes(program: Sequence[tuple[int, int, int, int]]) -> bytes:
    return b"".join(struct.pack("<HBBI", *instruction) for instruction in program)


def evaluate_filter(
    program: Sequence[tuple[int, int, int, int]],
    number: int,
    arguments: Sequence[int] = (0, 0, 0, 0, 0, 0),
    *,
    arch: int = policy.AUDIT_ARCH_AARCH64,
    instruction_pointer: int = 0,
) -> int:
    """Interpret ``program`` on one ``seccomp_data``; the filter's return value.

    Supports exactly the instructions ``mediation_filter_program`` emits and
    raises on anything else, so a generator change cannot pass untested.
    """

    data = struct.pack(
        "<IIQ6Q",
        number & 0xFFFFFFFF,
        arch & 0xFFFFFFFF,
        instruction_pointer & 0xFFFFFFFFFFFFFFFF,
        *(value & 0xFFFFFFFFFFFFFFFF for value in arguments),
    )
    accumulator = 0
    pc = 0
    for _step in range(len(program) + 1):
        if not 0 <= pc < len(program):
            raise ValueError("BPF program counter out of range")
        code, true, false, k = program[pc]
        pc += 1
        if code == BPF_LD_W_ABS:
            if k % 4 or k + 4 > len(data):
                raise ValueError("BPF load out of range")
            (accumulator,) = struct.unpack_from("<I", data, k)
        elif code == BPF_JMP_JEQ_K:
            pc += true if accumulator == k else false
        elif code == BPF_JMP_JSET_K:
            pc += true if accumulator & k else false
        elif code == BPF_JMP_JA:
            pc += k
        elif code == BPF_RET_K:
            return k
        else:
            raise ValueError(f"unsupported BPF instruction {code:#x}")
    raise ValueError("BPF program did not return")


# ---------------------------------------------------------------------------
# Linux primitives (ctypes)
# ---------------------------------------------------------------------------

_SYS_SECCOMP = 277
_SYS_PIDFD_GETFD = 438
_SYS_KCMP = 272
_SYS_PROCESS_VM_READV = 270
_SYS_PROCESS_VM_WRITEV = 271
_SECCOMP_SET_MODE_FILTER = 1
_SECCOMP_GET_ACTION_AVAIL = 2
_SECCOMP_GET_NOTIF_SIZES = 3
_KCMP_FILE = 0
_FILTER_FLAGS = 1 | 8 | 16 | 32  # TSYNC | NEW_LISTENER | TSYNC_ESRCH | WAIT_KILLABLE
_IOCTL_RECV = 0xC0502100
_IOCTL_SEND = 0xC0182101
_IOCTL_ID_VALID = 0x40082102
_IOCTL_ADDFD = 0x40182103
_ADDFD_FLAG_SEND = 2
_USER_NOTIF_FLAG_CONTINUE = 1
_NOTIF = struct.Struct("<QIIiIQ6Q")
_RESPONSE = struct.Struct("<QqiI")
_ADDFD = struct.Struct("<QIIII")
_F_ADD_SEALS = 1033
_F_GET_SEALS = 1034
_SEALS = 1 | 2 | 4 | 8  # SEAL | SHRINK | GROW | WRITE
_MFD_CLOEXEC = 1
_MFD_ALLOW_SEALING = 2
_MFD_EXEC = 0x10
_STAGE_LISTENER = 4
# Standard input is a pipe carrying exactly the caller's payload, then closed.
_STDIN_MODE = "pipe-payload-then-eof"
_STAGE_EXEC_FD = 3
_LISTENER_LINK = "anon_inode:seccomp notify"
_COPY_CHUNK = 1024 * 1024
_REAP_SECONDS = 5.0


class _IOVec(ctypes.Structure):
    _fields_ = [("base", ctypes.c_void_p), ("length", ctypes.c_size_t)]


_LIBC = None


def _libc():
    global _LIBC
    if _LIBC is None:
        _LIBC = ctypes.CDLL(None, use_errno=True)
        _LIBC.syscall.restype = ctypes.c_long
    return _LIBC


def _syscall(number: int, *arguments: object) -> int:
    converted = [
        ctypes.c_long(value) if isinstance(value, int) else value for value in arguments
    ]
    result = _libc().syscall(ctypes.c_long(number), *converted)
    if result == -1:
        code = ctypes.get_errno()
        raise OSError(code, os.strerror(code))
    return int(result)


def _pidfd_getfd(pidfd: int, target: int) -> int:
    return _syscall(_SYS_PIDFD_GETFD, pidfd, target, 0)


def _same_file(pid: int, own: int, theirs: int) -> bool:
    try:
        return _syscall(_SYS_KCMP, os.getpid(), pid, _KCMP_FILE, own, theirs) == 0
    except OSError:
        return False


def _read_memory(pid: int, address: int, size: int) -> bytes:
    buffer = ctypes.create_string_buffer(size)
    local = _IOVec(ctypes.addressof(buffer), size)
    remote = _IOVec(address, size)
    count = _syscall(
        _SYS_PROCESS_VM_READV, pid, ctypes.byref(local), 1, ctypes.byref(remote), 1, 0
    )
    if count != size:
        raise OSError(errno.EFAULT, "short child memory read")
    return buffer.raw


def _write_memory(pid: int, address: int, data: bytes) -> None:
    buffer = ctypes.create_string_buffer(data, len(data))
    local = _IOVec(ctypes.addressof(buffer), len(data))
    remote = _IOVec(address, len(data))
    count = _syscall(
        _SYS_PROCESS_VM_WRITEV, pid, ctypes.byref(local), 1, ctypes.byref(remote), 1, 0
    )
    if count != len(data):
        raise OSError(errno.EFAULT, "short child memory write")


def _read_string(pid: int, address: int) -> bytes:
    """A NUL-terminated child string, read in page-bounded chunks, bounded."""

    collected = b""
    while len(collected) < policy.MAX_PATH_BYTES:
        cursor = address + len(collected)
        chunk = min(4096 - (cursor % 4096), policy.MAX_PATH_BYTES - len(collected))
        part = _read_memory(pid, cursor, chunk)
        end = part.find(b"\0")
        if end >= 0:
            return collected + part[:end]
        collected += part
    raise MediationUnknown("path-too-long")


def _proc_read(path: str, limit: int = policy.MAX_PROC_READ_BYTES) -> bytes:
    descriptor = os.open(path, os.O_RDONLY | os.O_CLOEXEC)
    try:
        chunks = []
        size = 0
        while True:
            chunk = os.read(descriptor, min(65536, limit + 1 - size))
            if not chunk:
                return b"".join(chunks)
            chunks.append(chunk)
            size += len(chunk)
            if size > limit:
                raise MediationUnknown("proc-read-bound")
    finally:
        os.close(descriptor)


def _status_fields(pid: int | str) -> dict[str, str]:
    text = _proc_read(f"/proc/{pid}/status", 65536).decode("ascii", "replace")
    fields = {}
    for line in text.splitlines():
        name, _sep, value = line.partition(":")
        fields[name.strip()] = value.strip()
    return fields


def _int32(value: int) -> int:
    value &= 0xFFFFFFFF
    return value - (1 << 32) if value & 0x80000000 else value


class MediationDeadline:
    """The caller's ONE original deadline on its ONE clock; it only tightens.

    Every phase of a mediated child (launch, every service step, every frame
    write, every read, the maps probes the caller makes between them, finish
    and release) checks this same object, so no phase can restart a budget
    from a stale float snapshot or measure it on a different clock. ``clock``
    defaults to ``time.monotonic`` looked up at each call.
    """

    __slots__ = ("_clock", "_value")

    def __init__(self, value: float, clock=None) -> None:
        if type(value) not in (int, float):
            raise TypeError("mediation deadline must be a number")
        self._value = float(value)
        self._clock = clock

    def now(self) -> float:
        return self._clock() if self._clock is not None else time.monotonic()

    @property
    def value(self) -> float:
        return self._value

    def tighten(self, value: float) -> None:
        """Move the deadline earlier; a later value is ignored."""

        if type(value) not in (int, float):
            raise TypeError("mediation deadline must be a number")
        self._value = min(self._value, float(value))

    def remaining(self) -> float:
        return self._value - self.now()

    def expired(self) -> bool:
        return self.now() >= self._value

    def require(self, phase: str) -> None:
        if self.expired():
            raise MediationUnknown(f"deadline:{phase}")


def _remaining(deadline) -> float:
    if isinstance(deadline, MediationDeadline):
        return deadline.remaining()
    return deadline - time.monotonic()


def _require_deadline(deadline, phase: str) -> None:
    if _remaining(deadline) <= 0:
        raise MediationUnknown(f"deadline:{phase}")


# ---------------------------------------------------------------------------
# Support detection
# ---------------------------------------------------------------------------

_CANARY = r"""
import ctypes, os, sys
libc = ctypes.CDLL(None, use_errno=True)
sc = libc.syscall
sc.restype = ctypes.c_long
L = ctypes.c_long
prog = bytes.fromhex(sys.argv[1])
buf = ctypes.create_string_buffer(prog, len(prog))
class P(ctypes.Structure):
    _fields_ = [("len", ctypes.c_ushort), ("filter", ctypes.c_void_p)]
fp = P(len(prog) // 8, ctypes.addressof(buf))
os.closerange(3, 65536)
if libc.ptrace(L(0), L(0), L(0), L(0)) != 0:
    os._exit(12)
if libc.prctl(L(38), L(1), L(0), L(0), L(0)) != 0:
    os._exit(10)
listener = sc(L(277), L(1), L(int(sys.argv[2])), ctypes.byref(fp))
injected = sc(L(173)) if listener == 3 else -1
import stat
ok = injected >= 0 and stat.S_ISREG(os.fstat(injected).st_mode)
sys.stdout.write("%d %d %d\n" % (listener, injected, ok))
sys.stdout.flush()
sys.stdin.readline()
os._exit(0 if ok else 11)
"""


def _canary_program() -> bytes:
    asm = _Assembler()
    asm.load(_NR_OFFSET)
    asm.jump(BPF_JMP_JEQ_K, 173, None, "allow")
    asm.ret(SECCOMP_RET_USER_NOTIF)
    asm.label("allow")
    asm.ret(SECCOMP_RET_ALLOW)
    return filter_bytes(asm.assemble())


def _sealed_memfd(name: str, data: bytes, deadline: float) -> int:
    """A sealed copy of ``data`` under the caller's ONE absolute deadline."""

    _require_deadline(deadline, "seal")
    descriptor = _memfd(name)
    try:
        _write_all(descriptor, data, deadline)
        fcntl.fcntl(descriptor, _F_ADD_SEALS, _SEALS)
        _verify_sealed(
            descriptor, len(data), hashlib.sha256(data).hexdigest(), deadline, name
        )
    except BaseException:
        os.close(descriptor)
        raise
    return descriptor


def _memfd(name: str) -> int:
    flags = _MFD_CLOEXEC | _MFD_ALLOW_SEALING
    if os.path.exists("/proc/sys/vm/memfd_noexec"):
        flags |= _MFD_EXEC
    return os.memfd_create(name[:200] or "litai", flags)


def mediation_support(*, stage_python: str, deadline: float) -> MediationSupport:
    """All required kernel features, or the first missing one. Never a fallback."""

    facts: list[tuple[str, str]] = []
    try:
        if sys.platform != policy.SUPPORTED_PLATFORM:
            return MediationSupport(False, "platform")
        if platform.machine() != policy.SUPPORTED_MACHINE:
            return MediationSupport(False, "machine")
        if (
            fcntl is None
            or not hasattr(select, "poll")
            or not hasattr(os, "pidfd_open")
        ):
            return MediationSupport(False, "posix-primitives-unavailable")
        for name, expected in (
            ("O_DIRECTORY", policy.O_DIRECTORY),
            ("O_NOFOLLOW", policy.O_NOFOLLOW),
            ("O_NONBLOCK", policy.O_NONBLOCK),
            ("O_CLOEXEC", policy.O_CLOEXEC),
        ):
            if getattr(os, name, None) != expected:
                return MediationSupport(False, f"constant:{name}")
        status = _status_fields("self")
        if status.get("Seccomp") != "0" or status.get("Seccomp_filters") != "0":
            return MediationSupport(False, "owner-already-filtered")
        scope = _proc_read("/proc/sys/kernel/yama/ptrace_scope", 64).strip()
        facts.append(("ptrace_scope", scope.decode("ascii", "replace")))
        if scope != b"1":
            return MediationSupport(False, "ptrace-scope", tuple(facts))
        try:
            noexec = _proc_read("/proc/sys/vm/memfd_noexec", 64).strip()
        except FileNotFoundError:
            noexec = b"absent"
        facts.append(("memfd_noexec", noexec.decode("ascii", "replace")))
        if noexec == b"2":
            return MediationSupport(False, "memfd-noexec", tuple(facts))
        action = ctypes.c_uint32(SECCOMP_RET_USER_NOTIF)
        _syscall(_SYS_SECCOMP, _SECCOMP_GET_ACTION_AVAIL, 0, ctypes.byref(action))
        sizes = (ctypes.c_uint16 * 3)()
        _syscall(_SYS_SECCOMP, _SECCOMP_GET_NOTIF_SIZES, 0, ctypes.byref(sizes))
        facts.append(("notif_sizes", ",".join(str(value) for value in sizes)))
        if tuple(sizes) != (80, 24, 64):
            return MediationSupport(False, "notification-sizes", tuple(facts))
        _require_deadline(deadline, "support")
        reason = _run_canary(stage_python, deadline)
        if reason is not None:
            return MediationSupport(False, reason, tuple(facts))
        _require_deadline(deadline, "support")
    except MediationUnknown as exc:
        return MediationSupport(False, exc.reason, tuple(facts))
    except (OSError, ValueError) as exc:
        return MediationSupport(
            False, f"support-error:{type(exc).__name__}", tuple(facts)
        )
    return MediationSupport(True, "supported", tuple(facts))


def _run_canary(stage_python: str, deadline: float) -> str | None:
    """USER_NOTIF, the flag set, pidfd_getfd, ADDFD+SEND and kcmp, end to end."""

    from literate_ai.adapters._processes import (
        create_process_tree_ownership,
        terminate_process_tree,
    )

    # One custody scope from the sealed allocation to the final release: any
    # handle may still be unset when a step fails, and every one is retired.
    sealed = pidfd = listener = -1
    ownership = process = None
    body_failed = False
    try:
        sealed = _sealed_memfd("litai-canary", b"canary", deadline)
        _require_deadline(deadline, "canary")
        ownership = create_process_tree_ownership()
        _require_deadline(deadline, "canary")
        process = subprocess.Popen(
            [
                stage_python,
                "-I",
                "-S",
                "-c",
                _CANARY,
                _canary_program().hex(),
                str(_FILTER_FLAGS),
            ],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            env={},
            close_fds=True,
            **ownership.popen_options,
        )
        ownership.bind(process.pid)
        pidfd = os.pidfd_open(process.pid)
        listener = _acquire_listener(process, pidfd, 3, deadline)
        if listener < 0:
            # The canary requests PTRACE_TRACEME first, as the stage does: a
            # host without it cannot take the exec stop and is Unsupported.
            return "ptrace-traceme" if process.poll() == 12 else "canary-listener"
        notice = _receive(listener, deadline)
        if notice is None:
            return "canary-receive"
        identifier, _pid, _flags, number, _arch, _ip, *_args = notice
        if number != 173:
            return "canary-syscall"
        injected = fcntl.ioctl(
            listener,
            _IOCTL_ADDFD,
            bytearray(_ADDFD.pack(identifier, _ADDFD_FLAG_SEND, sealed, 0, 0)),
            True,
        )
        line = _read_line(process, deadline)
        parts = line.split()
        if parts != [b"3", str(injected).encode(), b"1"]:
            return "canary-addfd-send"
        if not _same_file(process.pid, sealed, injected):
            return "canary-kcmp"
        process.stdin.write(b"\n")
        process.stdin.flush()
        remaining = max(_remaining(deadline), 0.001)
        if process.wait(remaining) != 0:
            return "canary-exit"
        return None
    except MediationUnknown as exc:
        return exc.reason
    except (OSError, subprocess.TimeoutExpired):
        return "canary-failed"
    except BaseException:
        body_failed = True
        raise
    finally:
        _retire_launch(
            process,
            ownership,
            (pidfd, listener, sealed),
            terminate_process_tree,
            preserve=body_failed,
        )


def _retire_launch(
    process, ownership, descriptors, terminate, *, preserve: bool
) -> None:
    """Retire one launch: every step runs even when an earlier one fails.

    Termination, reaping, stream closes, ``ownership.release`` and descriptor
    closes are each attempted. The first cleanup failure is re-raised after
    all of them, unless ``preserve`` says a primary error is already in flight,
    which then stays the error the caller sees.
    """

    first: BaseException | None = None

    def attempt(step) -> None:
        nonlocal first
        try:
            step()
        except BaseException as exc:
            if first is None:
                first = exc

    if process is not None:
        attempt(lambda: terminate(process, ownership=ownership))
        attempt(lambda: _reap(process))
        for stream in (process.stdin, process.stdout, process.stderr):
            if stream is not None:
                attempt(stream.close)
    if ownership is not None:
        attempt(ownership.release)
    for descriptor in descriptors:
        if descriptor >= 0:
            attempt(lambda descriptor=descriptor: _close_quietly(descriptor))
    if first is not None and not preserve:
        raise first


def _close_quietly(descriptor: int) -> None:
    with contextlib.suppress(OSError):
        os.close(descriptor)


def _read_line(process, deadline: float) -> bytes:
    descriptor = process.stdout.fileno()
    data = b""
    while b"\n" not in data:
        remaining = _remaining(deadline)
        if remaining <= 0:
            raise MediationUnknown("deadline:canary")
        ready, _w, _x = select.select([descriptor], [], [], remaining)
        if not ready:
            continue
        chunk = os.read(descriptor, 256)
        if not chunk or len(data) > 256:
            break
        data += chunk
    return data.split(b"\n", 1)[0]


class _TracedPopen(subprocess.Popen):
    """The owned child, traced by the owner thread: poll and wait see stops.

    Every wait status is read with ``__WALL``; a ptrace stop goes to
    ``on_stop`` (the supervisor's classification) and never becomes a return
    code. Only the tracer thread may call these.
    """

    on_stop = None
    # A stop read before the supervisor can classify it (no ``on_stop`` yet):
    # kept, never discarded, for ``_wait_traced`` or the supervisor.
    pending_stop: int | None = None

    def _traced_poll(self) -> int | None:
        if self.returncode is not None:
            return self.returncode
        while True:
            if self.pending_stop is not None:
                if self.on_stop is None:
                    return None
                status, self.pending_stop = self.pending_stop, None
                self.on_stop(status)
                continue
            try:
                waited, status = os.waitpid(self.pid, os.WNOHANG | _WALL)
            except ChildProcessError:
                return self.returncode
            if waited != self.pid:
                return None
            if os.WIFSTOPPED(status):
                if self.on_stop is None:
                    self.pending_stop = status
                    return None
                self.on_stop(status)
                continue
            self.returncode = os.waitstatus_to_exitcode(status)
            return self.returncode

    def poll(self):  # type: ignore[override]
        return self._traced_poll()

    def wait(self, timeout=None):  # type: ignore[override]
        end = None if timeout is None else time.monotonic() + timeout
        while self._traced_poll() is None:
            if end is not None and time.monotonic() >= end:
                raise subprocess.TimeoutExpired(self.args, timeout)
            time.sleep(0.001)
        return self.returncode


class _StopWaker:
    """Wakes the owner's poll loop when the traced child stops or exits.

    A ptrace stop raises no descriptor event, and every result-checked call
    (KERNEL_RESULT_CHECKED) stops the child twice. One helper thread blocks in
    ``waitid(WNOWAIT)`` (the status stays for the owner, which alone reaps and
    resumes) and writes one byte to a pipe the poll loop watches; it then
    waits until the owner has consumed that status (``acknowledge``). It
    never calls ptrace, never reaps and never touches the namespace.
    """

    def __init__(self, pid: int) -> None:
        self._pid = pid
        self.reader, self._writer = os.pipe2(os.O_CLOEXEC | os.O_NONBLOCK)
        self._ack = threading.Event()
        self._closed = False
        self._thread = threading.Thread(
            target=self._run, name="litai-mediation-stops", daemon=True
        )
        self._thread.start()

    def _run(self) -> None:
        options = os.WEXITED | os.WSTOPPED | os.WNOWAIT | _WALL
        while not self._closed:
            try:
                os.waitid(os.P_PID, self._pid, options)
            except ChildProcessError:
                return
            except OSError:
                return
            with contextlib.suppress(OSError):
                os.write(self._writer, b".")
            self._ack.wait()
            self._ack.clear()

    def acknowledge(self) -> None:
        with contextlib.suppress(OSError):
            while os.read(self.reader, 64):
                pass
        self._ack.set()

    def close(self) -> None:
        """After the child is reaped: the helper's next wait ends it."""

        self._closed = True
        self._ack.set()
        self._thread.join(_REAP_SECONDS)
        if not self._thread.is_alive():
            _close_quietly(self.reader)
            _close_quietly(self._writer)


def _reap(process) -> None:
    for _attempt in range(2):
        try:
            process.wait(timeout=_REAP_SECONDS)
            return
        except subprocess.TimeoutExpired:
            with contextlib.suppress(OSError):
                process.kill()


def _acquire_listener(process, pidfd: int, number: int, deadline: float) -> int:
    """The child's listener descriptor, by pidfd_getfd, bounded by ``deadline``."""

    while _remaining(deadline) > 0:
        try:
            candidate = _pidfd_getfd(pidfd, number)
        except OSError:
            candidate = -1
        if candidate >= 0:
            try:
                link = os.readlink(f"/proc/self/fd/{candidate}")
            except OSError:
                link = ""
            if link == _LISTENER_LINK:
                return candidate
            os.close(candidate)
        if process.poll() is not None:
            return -1
        time.sleep(0.0005)
    return -1


def _receive(listener: int, deadline: float) -> tuple | None:
    poller = select.poll()
    poller.register(listener, select.POLLIN)
    while True:
        remaining = _remaining(deadline)
        if remaining <= 0:
            return None
        events = poller.poll(max(int(remaining * 1000), 1))
        for _fd, event in events:
            if event & select.POLLIN:
                buffer = bytearray(_NOTIF.size)
                try:
                    fcntl.ioctl(listener, _IOCTL_RECV, buffer, True)
                except OSError as exc:
                    if exc.errno in {errno.ENOENT, errno.EINTR}:
                        continue
                    raise
                return _NOTIF.unpack(bytes(buffer))
            if event & (select.POLLHUP | select.POLLERR):
                return None


# ---------------------------------------------------------------------------
# Namespace
# ---------------------------------------------------------------------------

NAMESPACE_KINDS = (
    "file",
    "image",
    "directory",
    "link",
    "absent",
    "synthetic-absent",
    "synthetic-link",
    # Owner-held objects keyed by a fixed VIRTUAL key (policy.VIRTUAL_ROOT);
    # bound only through bind_namespace(owned_cwd=..., startup_archive=...).
    "owned-directory",
    "held-archive",
)
_VIRTUAL_KINDS = frozenset({"owned-directory", "held-archive"})
_DT_UNKNOWN, _DT_DIR, _DT_REG, _DT_LNK = 0, 4, 8, 10


@dataclass(frozen=True, slots=True)
class NamespaceSpec:
    """One reviewed namespace key. ``target`` only for ``synthetic-link``."""

    path: str
    kind: str
    target: str | None = None

    def __post_init__(self) -> None:
        if self.kind not in NAMESPACE_KINDS:
            raise ValueError(f"unknown namespace kind: {self.kind}")
        if self.kind in _VIRTUAL_KINDS or (
            self.path == policy.VIRTUAL_ROOT
            or self.path.startswith(policy.VIRTUAL_ROOT + "/")
        ):
            raise ValueError("virtual keys are bound only by their owners")
        if (
            not self.path.startswith("/")
            or _normalize(self.path) != self.path
            or ".." in self.path.split("/")
        ):
            raise ValueError("namespace keys are normalized absolute paths")
        if (self.kind == "synthetic-link") != (self.target is not None):
            raise ValueError("only a synthetic link has a target")


@dataclass(slots=True)
class _Entry:
    path: str
    kind: str
    index: int = 0
    memfd: int = -1
    dirfd: int = -1
    memfd_key: tuple[int, int] | None = None
    digest: str | None = None
    size: int = 0
    mode: int = 0
    mtime_ns: int = 0
    target: str | None = None
    names: tuple[tuple[str, int], ...] = ()
    members: tuple[tuple[str, str], ...] = ()
    # Physical custody of an owned directory: (device, inode) and the path it
    # was bound from. Never part of the identity.
    physical: tuple[int, int] | None = None
    source: str | None = None

    @property
    def is_file(self) -> bool:
        return self.kind in {"file", "image", "held-archive"}

    @property
    def is_directory(self) -> bool:
        return self.kind in {"directory", "owned-directory"}

    @property
    def is_link(self) -> bool:
        return self.kind in {"link", "synthetic-link"}

    @property
    def is_absent(self) -> bool:
        return self.kind in {"absent", "synthetic-absent"}

    def document(self) -> list[object]:
        return [
            self.path,
            self.kind,
            self.digest,
            self.size,
            self.mode,
            self.mtime_ns,
            self.target,
            [list(item) for item in self.names],
            [list(item) for item in self.members],
        ]


def _normalize(path: str) -> str:
    parts = [part for part in path.split("/") if part not in {"", "."}]
    return "/" + "/".join(parts)


class BoundNamespace:
    """Held, sealed namespace objects. Close it (or use ``with``) to release."""

    def __init__(self, entries: dict[str, _Entry], cwd: str) -> None:
        self.entries = entries
        self.cwd = cwd
        self.total_bytes = sum(
            entry.size for entry in entries.values() if entry.is_file
        )
        self.utsname = tuple(os.uname())
        # Diagnostic only: the physical directory an owned cwd stands for.
        self.owned_source: str | None = None
        # The binding process and thread: the only owner that may close it.
        self._owner = _owner_key()
        self._closed = False
        self._renumber()
        self.identity = canonical_identity(
            {
                "schema": policy.NAMESPACE_EMULATION_VERSION,
                "cwd": cwd,
                "entries": [entries[key].document() for key in sorted(entries)],
            }
        ).uri

    def _renumber(self) -> None:
        for index, key in enumerate(sorted(self.entries), start=1):
            self.entries[key].index = index
        self.by_memfd = {
            entry.memfd_key: entry
            for entry in self.entries.values()
            if entry.memfd_key is not None
        }

    @property
    def closed(self) -> bool:
        return self._closed

    def require_open(self) -> None:
        if self._closed:
            raise MediationUnknown("namespace-closed")

    def admit(self, path: str) -> None:
        """Preflight for one new key, BEFORE any bind, open, read or allocation."""

        self.require_open()
        if path == policy.VIRTUAL_ROOT or path.startswith(policy.VIRTUAL_ROOT + "/"):
            raise MediationUnknown(f"namespace-virtual:{path}")
        _require_room(self.entries, path)

    def add(self, entry: _Entry) -> None:
        """The only way to grow a bound namespace (discovery; never reviewed).

        Ownership, duplicate, entry-count and byte budgets are rechecked; a
        refused entry is retired here, so its held objects never leak.
        """

        try:
            self.admit(entry.path)
            size = entry.size if entry.is_file else 0
            if self.total_bytes + size > policy.MAX_TOTAL_BYTES:
                raise MediationUnknown("bind-total-bound")
        except MediationUnknown:
            _retire(entry)
            raise
        self.entries[entry.path] = entry
        self.total_bytes += size
        self._renumber()

    def require_intact(self, deadline) -> None:
        """Re-verify every held object before its observation is released.

        Each sealed copy (file, image, archive) must still carry every seal and
        read back exactly its digested bytes; an owned working directory must
        still be the same physical directory (device, inode) and still be
        empty. Physical custody is checked here; identities never change.
        """

        self.require_open()
        for key in sorted(self.entries):
            entry = self.entries[key]
            _require_deadline(deadline, "release")
            if entry.is_file:
                if entry.memfd < 0 or entry.digest is None:
                    raise MediationUnknown(f"release-unheld:{key}")
                _verify_sealed(
                    entry.memfd,
                    entry.size,
                    entry.digest.removeprefix("sha256:"),
                    deadline,
                    key,
                )
            elif entry.kind == "owned-directory":
                _require_owned_directory(entry)
        _require_deadline(deadline, "release")

    @property
    def owned_here(self) -> bool:
        """True only in the process and thread that bound this namespace."""

        return _is_owner(self._owner)

    def close(self) -> bool:
        """Close every held object once and retire its descriptor number.

        Handles are dropped before closing, so a later close or use can never
        touch a descriptor number the process has since reused. Only the
        binding process and thread may close: a call from another thread or a
        forked process changes nothing and returns False. Returns True only for
        the one call that retired the namespace.
        """

        if self._closed or not self.owned_here:
            return False
        self._closed = True
        self.by_memfd = {}
        for entry in self.entries.values():
            _retire(entry)
        return True

    def __enter__(self) -> BoundNamespace:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()


# A token replaced in every forked child. A forked process keeps the parent's
# Python objects, including the forking thread's Thread object, and a forked
# descendant can later be given a recycled PID equal to the original owner's;
# the token tells it apart regardless.
_PROCESS_TOKEN: list[object] = [object()]


def _renew_process_token() -> None:
    _PROCESS_TOKEN[0] = object()


if hasattr(os, "register_at_fork"):
    os.register_at_fork(after_in_child=_renew_process_token)


def _owner_key() -> tuple[int, threading.Thread, object]:
    """(PID, thread OBJECT, process token): never a reusable ident alone."""

    return os.getpid(), threading.current_thread(), _PROCESS_TOKEN[0]


def _is_owner(owner: tuple[int, threading.Thread, object]) -> bool:
    """True only in the recorded process, thread object AND process token.

    Another thread is another object, even when it reuses a finished thread's
    ident; a forked process has a new token, even when it has (or later gets)
    a PID equal to the owner's.
    """

    pid, thread, token = owner
    return (
        pid == os.getpid()
        and thread is threading.current_thread()
        and token is _PROCESS_TOKEN[0]
    )


def _same_owner(first, second) -> bool:
    return first[0] == second[0] and first[1] is second[1] and first[2] is second[2]


def _require_room(entries: Mapping[str, _Entry], path: str) -> None:
    """The one entry bound, shared by initial binding and discovery."""

    if path in entries:
        raise MediationUnknown(f"namespace-duplicate:{path}")
    if len(entries) >= policy.MAX_NAMESPACE_ENTRIES:
        raise MediationUnknown("namespace-entry-bound")


def _retire(entry: _Entry) -> None:
    descriptors = (entry.memfd, entry.dirfd)
    entry.memfd = entry.dirfd = -1
    entry.memfd_key = None
    for descriptor in descriptors:
        if descriptor >= 0:
            with contextlib.suppress(OSError):
                os.close(descriptor)


def _write_all(descriptor: int, data: bytes, deadline: float) -> None:
    """Write every byte, accepting short writes; a zero-byte write is refused."""

    view = memoryview(data)
    while view:
        _require_deadline(deadline, "bind")
        written = os.write(descriptor, view)
        if written <= 0:
            raise MediationUnknown("bind-write-stalled")
        view = view[written:]
    _require_deadline(deadline, "bind")


def _verify_sealed(
    memfd: int, size: int, digest: str, deadline: float, path: str
) -> os.stat_result:
    """The sealed copy must hold exactly the digested bytes before it is served."""

    sealed = os.fstat(memfd)
    seals = fcntl.fcntl(memfd, _F_GET_SEALS)
    if sealed.st_size != size or seals & _SEALS != _SEALS:
        raise MediationUnknown(f"bind-sealed-mismatch:{path}")
    served = hashlib.sha256()
    offset = 0
    while offset < size:
        _require_deadline(deadline, "bind")
        chunk = os.pread(memfd, min(_COPY_CHUNK, size - offset), offset)
        if not chunk:
            raise MediationUnknown(f"bind-sealed-mismatch:{path}")
        served.update(chunk)
        offset += len(chunk)
    if os.pread(memfd, 1, size) or served.hexdigest() != digest:
        raise MediationUnknown(f"bind-sealed-mismatch:{path}")
    _require_deadline(deadline, "bind")
    return sealed


def _bind_file(entry: _Entry, deadline: float, total: int) -> None:
    flags = os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_NOCTTY
    try:
        source = os.open(entry.path, flags)
    except OSError as exc:
        raise MediationUnknown(f"bind-open:{entry.path}") from exc
    try:
        before = os.fstat(source)
        if not stat.S_ISREG(before.st_mode):
            raise MediationUnknown(f"bind-not-regular:{entry.path}")
        if before.st_size > policy.MAX_FILE_BYTES:
            raise MediationUnknown(f"bind-file-bound:{entry.path}")
        if total + before.st_size > policy.MAX_TOTAL_BYTES:
            raise MediationUnknown("bind-total-bound")
        memfd = _memfd(os.path.basename(entry.path))
        try:
            digest = hashlib.sha256()
            offset = 0
            while offset < before.st_size:
                _require_deadline(deadline, "bind")
                chunk = os.pread(
                    source, min(_COPY_CHUNK, before.st_size - offset), offset
                )
                if not chunk:
                    break
                digest.update(chunk)
                _write_all(memfd, chunk, deadline)
                offset += len(chunk)
            after = os.fstat(source)
            key = (before.st_dev, before.st_ino, before.st_size, before.st_ctime_ns)
            if key != (after.st_dev, after.st_ino, after.st_size, after.st_ctime_ns):
                raise MediationUnknown(f"bind-changed:{entry.path}")
            if offset != before.st_size:
                raise MediationUnknown(f"bind-short:{entry.path}")
            fcntl.fcntl(memfd, _F_ADD_SEALS, _SEALS)
            sealed = _verify_sealed(
                memfd, before.st_size, digest.hexdigest(), deadline, entry.path
            )
        except BaseException:
            os.close(memfd)
            raise
    finally:
        os.close(source)
    entry.memfd = memfd
    entry.memfd_key = (sealed.st_dev, sealed.st_ino)
    entry.digest = f"sha256:{digest.hexdigest()}"
    entry.size = before.st_size
    entry.mode = before.st_mode
    entry.mtime_ns = before.st_mtime_ns


def _dirent_type(item: os.DirEntry) -> int:
    if item.is_symlink():
        return _DT_LNK
    if item.is_dir(follow_symlinks=False):
        return _DT_DIR
    if item.is_file(follow_symlinks=False):
        return _DT_REG
    return _DT_UNKNOWN


def _bind_directory(entry: _Entry, deadline: float) -> None:
    flags = os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_DIRECTORY
    try:
        held = os.open(entry.path, flags)
    except OSError as exc:
        raise MediationUnknown(f"bind-open:{entry.path}") from exc
    try:
        facts = os.fstat(held)
        names = []
        with os.scandir(held) as listing:
            for item in listing:
                if len(names) >= policy.MAX_DIRECTORY_ENTRIES:
                    raise MediationUnknown(f"bind-directory-bound:{entry.path}")
                names.append((item.name, _dirent_type(item)))
                if len(names) % 256 == 0:
                    _require_deadline(deadline, "bind")
    except BaseException:
        os.close(held)
        raise
    entry.dirfd = held
    entry.names = tuple(sorted(names))
    entry.mode = facts.st_mode
    entry.mtime_ns = facts.st_mtime_ns


def _bind_entry(spec: NamespaceSpec, deadline: float, total: int) -> _Entry:
    _require_deadline(deadline, "bind")
    entry = _Entry(spec.path, spec.kind, target=spec.target)
    if (
        spec.kind.startswith("synthetic-")
        and (
            spec.path,
            spec.kind,
            spec.target,
        )
        not in policy.SYNTHETIC_ANSWERS
    ):
        raise MediationUnknown(f"synthetic-unreviewed:{spec.path}")
    if spec.kind == "synthetic-absent":
        return entry
    if spec.kind == "synthetic-link":
        entry.mode = stat.S_IFLNK | 0o777
        entry.size = len(spec.target.encode("utf-8", "surrogateescape"))
        return entry
    if spec.kind == "absent":
        try:
            os.lstat(spec.path)
        except (FileNotFoundError, NotADirectoryError):
            return entry
        except OSError as exc:
            raise MediationUnknown(f"bind-absence-unprovable:{spec.path}") from exc
        raise MediationUnknown(f"bind-absent-but-present:{spec.path}")
    if spec.kind == "link":
        facts = os.lstat(spec.path)
        if not stat.S_ISLNK(facts.st_mode):
            raise MediationUnknown(f"bind-not-link:{spec.path}")
        target = os.readlink(spec.path)
        if (
            len(target.encode("utf-8", "surrogateescape"))
            > policy.MAX_LINK_TARGET_BYTES
        ):
            raise MediationUnknown(f"bind-link-bound:{spec.path}")
        entry.target = target
        entry.mode = facts.st_mode
        entry.size = len(target.encode("utf-8", "surrogateescape"))
        entry.mtime_ns = facts.st_mtime_ns
        return entry
    if spec.kind == "directory":
        _bind_directory(entry, deadline)
        return entry
    _bind_file(entry, deadline, total)
    return entry


def _bind_owned_directory(source: str, deadline) -> _Entry:
    """The owned working directory: physically held, served at a VIRTUAL key.

    The physical directory must be a real, empty directory owned by this user
    and private to it (no group or other permission bits). Its descriptor and
    (device, inode) are custody only: the namespace identity and every served
    fact use ``policy.OWNED_CWD_KEY``, ``OWNED_DIRECTORY_MODE``, mtime 0 and an
    empty listing, so two fresh owned directories are the same semantic input.
    """

    _require_deadline(deadline, "bind")
    if not isinstance(source, str) or not source.startswith("/"):
        raise MediationUnknown("bind-owned-cwd")
    flags = os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_DIRECTORY
    try:
        held = os.open(source, flags)
    except OSError as exc:
        raise MediationUnknown("bind-owned-cwd") from exc
    entry = _Entry(policy.OWNED_CWD_KEY, "owned-directory")
    entry.dirfd = held
    try:
        facts = os.fstat(held)
        if (
            not stat.S_ISDIR(facts.st_mode)
            or facts.st_uid != os.geteuid()
            or facts.st_mode & 0o077
        ):
            raise MediationUnknown("bind-owned-cwd-not-private")
        entry.physical = (facts.st_dev, facts.st_ino)
        entry.source = source
        _require_owned_directory(entry)
        entry.mode = policy.OWNED_DIRECTORY_MODE
        entry.mtime_ns = 0
        entry.names = ()
        # Every check after the open, the final deadline included, stays under
        # the retirement guard: a refused entry never escapes holding its fd.
        _require_deadline(deadline, "bind")
    except BaseException:
        _retire(entry)
        raise
    return entry


def _require_owned_directory(entry: _Entry) -> None:
    """Custody: the held directory is still at its path, and still empty."""

    if entry.dirfd < 0 or entry.physical is None or entry.source is None:
        raise MediationUnknown("owned-cwd-unheld")
    try:
        named = os.lstat(entry.source)
        facts = os.fstat(entry.dirfd)
        with os.scandir(entry.dirfd) as listing:
            written = next(iter(listing), None) is not None
    except OSError as exc:
        raise MediationUnknown("owned-cwd-unreadable") from exc
    if (
        (facts.st_dev, facts.st_ino) != entry.physical
        or (named.st_dev, named.st_ino) != entry.physical
        or not stat.S_ISDIR(named.st_mode)
    ):
        raise MediationUnknown("owned-cwd-replaced")
    if written:
        raise MediationUnknown("owned-cwd-written")


def _bind_held_archive(archive: object, deadline) -> _Entry:
    """The S1b sealed startup archive, served at ``policy.STARTUP_ARCHIVE_KEY``.

    Only a ``SealedStartupArchive`` is accepted, checked by its owner
    (``_require_startup_archive``: sealed, exact size and digest). The entry
    holds its OWN duplicate of the sealed memfd; each open is a new open
    description of it (ADDFD), so the child inherits no archive descriptor and
    the archive owner's descriptor number never enters any identity.
    """

    _require_deadline(deadline, "bind")
    try:
        from literate_ai.adapters.builders.python import (
            SealedStartupArchive,
            _require_startup_archive,
        )
    except ImportError as exc:
        raise MediationUnknown("startup-archive-owner-unavailable") from exc
    if type(archive) is not SealedStartupArchive:
        raise MediationUnknown("startup-archive-type")
    try:
        _require_startup_archive(archive)
        duplicate = fcntl.fcntl(archive.descriptor, fcntl.F_DUPFD_CLOEXEC, 0)
    except Exception as exc:  # noqa: BLE001 - every owner refusal is Unknown
        raise MediationUnknown("startup-archive-refused") from exc
    entry = _Entry(policy.STARTUP_ARCHIVE_KEY, "held-archive")
    entry.memfd = duplicate
    try:
        sealed = _verify_sealed(
            duplicate,
            archive.size,
            archive.digest.removeprefix("sha256:"),
            deadline,
            entry.path,
        )
        entry.memfd_key = (sealed.st_dev, sealed.st_ino)
        entry.digest = archive.digest
        entry.size = archive.size
        entry.mode = policy.HELD_ARCHIVE_MODE
        entry.mtime_ns = 0
        entry.members = tuple(archive.members)
        _require_deadline(deadline, "bind")
    except BaseException:
        _retire(entry)
        raise
    return entry


def bind_namespace(
    specs: Sequence[NamespaceSpec],
    *,
    cwd: str,
    deadline,
    owned_cwd: str | None = None,
    startup_archive: object | None = None,
) -> BoundNamespace:
    """Hold every reviewed key. Any failure closes what was held and is Unknown.

    With ``owned_cwd`` (a physical, private, empty directory) ``cwd`` must be
    ``policy.OWNED_CWD_KEY``; with ``startup_archive`` (a
    ``SealedStartupArchive``) the archive is bound at
    ``policy.STARTUP_ARCHIVE_KEY``. Both count against the entry bound.
    """

    virtual = (owned_cwd is not None) + (startup_archive is not None)
    if len(specs) + virtual > policy.MAX_NAMESPACE_ENTRIES:
        raise MediationUnknown("namespace-entry-bound")
    if (owned_cwd is not None) != (cwd == policy.OWNED_CWD_KEY):
        raise MediationUnknown("namespace-cwd")
    entries: dict[str, _Entry] = {}
    total = 0
    try:
        for spec in specs:
            _require_room(entries, spec.path)
            entry = _bind_entry(spec, deadline, total)
            entries[spec.path] = entry
            if entry.is_file:
                total += entry.size
        if owned_cwd is not None:
            entries[policy.OWNED_CWD_KEY] = _bind_owned_directory(owned_cwd, deadline)
        if startup_archive is not None:
            archive = _bind_held_archive(startup_archive, deadline)
            entries[policy.STARTUP_ARCHIVE_KEY] = archive
            total += archive.size
            if total > policy.MAX_TOTAL_BYTES:
                raise MediationUnknown("bind-total-bound")
        if entries.get(cwd) is None or not entries[cwd].is_directory:
            raise MediationUnknown("namespace-cwd")
        _require_deadline(deadline, "bind")
    except BaseException:
        for entry in entries.values():
            _retire(entry)
        raise
    namespace = BoundNamespace(entries, cwd)
    namespace.owned_source = owned_cwd
    return namespace


def _encode_device() -> int:
    major, minor = policy.NORMALIZED_DEVICE_MAJOR, policy.NORMALIZED_DEVICE_MINOR
    return (minor & 0xFF) | ((major & 0xFFF) << 8) | ((minor & ~0xFF) << 12)


_STAT = struct.Struct("<QQIIIIQQqiiqqQqQqQII")
_STATX_HEAD = struct.Struct("<IIQIIIHHQQQQ")
_STATX_TIME = struct.Struct("<qIi")
_STATX_TAIL = struct.Struct("<IIIIQII")
_STATX_MASK = 0x7FF | 0x800  # STATX_BASIC_STATS | STATX_BTIME


def _entry_facts(entry: _Entry) -> tuple[int, ...]:
    """(dev, ino, mode, nlink, uid, gid, size, blksize, blocks, sec, nsec)."""

    size = entry.size
    nlink = 1
    if entry.is_directory:
        size = policy.NORMALIZED_BLOCK_SIZE
        nlink = 2
    seconds, nanoseconds = divmod(entry.mtime_ns, 1_000_000_000)
    return (
        _encode_device(),
        entry.index,
        entry.mode,
        nlink,
        0,
        0,
        size,
        policy.NORMALIZED_BLOCK_SIZE,
        (size + 511) // 512,
        seconds,
        nanoseconds,
    )


def _pipe_facts(index: int) -> tuple[int, ...]:
    """Reviewed normalized facts of supervisor stdio pipe ``index`` (0, 1, 2)."""

    return (
        _encode_device(),
        policy.PIPE_INODE_BASE + index,
        policy.PIPE_MODE,
        1,
        0,
        0,
        0,
        policy.NORMALIZED_BLOCK_SIZE,
        0,
        0,
        0,
    )


# struct sysinfo on Linux aarch64 (112 bytes): uptime, loads[3], totalram,
# freeram, sharedram, bufferram, totalswap, freeswap, procs, pad, totalhigh,
# freehigh, mem_unit.
_SYSINFO = struct.Struct("<q3Q6QHH4xQQI4x")


def _sysinfo_answer() -> bytes:
    values = dict(policy.NORMALIZED_SYSINFO)
    return _SYSINFO.pack(
        values["uptime"],
        *values["loads"],
        values["totalram"],
        values["freeram"],
        values["sharedram"],
        values["bufferram"],
        values["totalswap"],
        values["freeswap"],
        values["procs"],
        0,
        values["totalhigh"],
        values["freehigh"],
        values["mem_unit"],
    )


_SYSINFO_ANSWER = _sysinfo_answer()


def _pack_stat(facts: tuple[int, ...]) -> bytes:
    dev, ino, mode, nlink, uid, gid, size, blksize, blocks, sec, nsec = facts
    return _STAT.pack(
        dev,
        ino,
        mode,
        nlink,
        uid,
        gid,
        0,
        0,
        size,
        blksize,
        0,
        blocks,
        sec,
        nsec,
        sec,
        nsec,
        sec,
        nsec,
        0,
        0,
    )


def _pack_statx(facts: tuple[int, ...]) -> bytes:
    dev, ino, mode, nlink, uid, gid, size, blksize, blocks, sec, nsec = facts
    major = (dev >> 8) & 0xFFF | ((dev >> 32) & ~0xFFF)
    minor = (dev & 0xFF) | ((dev >> 12) & ~0xFF)
    head = _STATX_HEAD.pack(
        _STATX_MASK,
        blksize,
        0,
        nlink,
        uid,
        gid,
        mode & 0xFFFF,
        0,
        ino,
        size,
        blocks,
        0,
    )
    times = _STATX_TIME.pack(sec, nsec, 0) * 4
    tail = _STATX_TAIL.pack(0, 0, major & 0xFFFFFFFF, minor & 0xFFFFFFFF, 0, 0, 0)
    return head + times + tail + bytes(96)


def _dirent_records(entry: _Entry) -> tuple[bytes, ...]:
    names = ((".", _DT_DIR), ("..", _DT_DIR), *entry.names)
    records = []
    for index, (name, kind) in enumerate(names, start=1):
        encoded = name.encode("utf-8", "surrogateescape") + b"\0"
        length = (19 + len(encoded) + 7) & ~7
        record = struct.pack("<QqHB", index, index, length, kind) + encoded
        records.append(record.ljust(length, b"\0"))
    return tuple(records)


# ---------------------------------------------------------------------------
# Bootstrap stage
# ---------------------------------------------------------------------------

_STAGE = r"""
import ctypes, json, os, signal, sys
s = json.loads(sys.argv[1])
libc = ctypes.CDLL(None, use_errno=True)
sc = libc.syscall
sc.restype = ctypes.c_long
L = ctypes.c_long
for n in range(1, signal.NSIG):
    try:
        signal.signal(n, signal.SIG_DFL)
    except (OSError, ValueError, RuntimeError):
        pass
signal.pthread_sigmask(signal.SIG_SETMASK, ())
os.umask(0o022)
for resource, soft, hard in s["limits"]:
    limit = (ctypes.c_uint64 * 2)(soft, hard)
    if sc(L(261), L(0), L(resource), ctypes.byref(limit), None) != 0:
        os._exit(117)
if libc.personality(L(s["personality"])) == -1:
    os._exit(116)
os.sched_setaffinity(0, s["cpus"])
# The SVE vector length the exec'd child starts with (reviewed); a host
# without SVE refuses the call, and the exec stop then requires no SVE.
libc.prctl(L(50), L(s["sve_vl"] | (1 << 18)), L(0), L(0), L(0))
# PR_SET_SPECULATION_CTRL(PR_SPEC_STORE_BYPASS, PR_SPEC_DISABLE): a fixed
# per-thread state that persists across exec; the inherited check requires it.
libc.prctl(L(53), L(0), L(4), L(0), L(0))
os.fchdir(s["cwd"])
if s["exec"] != 3:
    os.dup2(s["exec"], 3, inheritable=False)
else:
    os.set_inheritable(3, False)
prog = bytes.fromhex(s["filter"])
buf = ctypes.create_string_buffer(prog, len(prog))
class P(ctypes.Structure):
    _fields_ = [("len", ctypes.c_ushort), ("filter", ctypes.c_void_p)]
fp = P(len(prog) // 8, ctypes.addressof(buf))
def strings(items):
    a = (ctypes.c_char_p * (len(items) + 1))()
    for i, x in enumerate(items):
        a[i] = x.encode("utf-8", "surrogateescape")
    return a
argv = strings(s["argv"])
envp = strings(s["env"])
empty = ctypes.c_char_p(b"")
a277, a1, aflags = L(277), L(1), L(s["flags"])
a281, a3, aempty = L(281), L(3), L(0x1000)
fpref = ctypes.byref(fp)
if sc(L(436), L(4), L(0xFFFFFFFF), L(0)) != 0:
    os._exit(119)
# The owner thread that spawned this stage becomes its tracer; it sets the
# exec-event options at this SIGSTOP and continues without the signal.
if libc.ptrace(L(0), L(0), L(0), L(0)) != 0:
    os._exit(115)
os.kill(os.getpid(), signal.SIGSTOP)
if libc.prctl(L(38), L(1), L(0), L(0), L(0)) != 0:
    os._exit(118)
# Nothing between installing the filter and exec: a failed install never execs.
(sc(a281, a3, empty, argv, envp, aempty)
 if sc(a277, a1, aflags, fpref) == 4 else os._exit(120))
os._exit(121)
"""
STAGE_DIGEST = "sha256:" + hashlib.sha256(_STAGE.encode("utf-8")).hexdigest()


def mediation_policy_identity() -> str:
    """The reviewed tables, the compiled filter and the stage, as one identity."""

    return canonical_identity(
        {
            "policy": policy.native_mediation_policy_identity(),
            "filter": "sha256:"
            + hashlib.sha256(filter_bytes(mediation_filter_program())).hexdigest(),
            "stage": STAGE_DIGEST,
        }
    ).uri


# ---------------------------------------------------------------------------
# Supervisor
# ---------------------------------------------------------------------------

_ERRNO = {name: getattr(errno, name) for name in ("EPERM", "ENOSYS", "EACCES")}
_REFUSED = {
    number: (name, code, reason) for number, name, code, reason in policy.REFUSED
}
_SEEK_SET, _SEEK_CUR = 0, 1
_KERNEL_STATE_ROOTS = ("/proc", "/sys", "/dev")


class _Refusal(Exception):
    def __init__(self, code: int, reason: str, detail: str = "") -> None:
        self.code = code
        self.reason = reason
        self.detail = detail
        super().__init__(reason)


class _Emulated(Exception):
    """An answer from bound facts: value, or ``-errno``."""

    def __init__(self, value: int) -> None:
        self.value = value
        super().__init__(value)


@dataclass(slots=True)
class _Description:
    source: int
    entry: _Entry
    records: tuple[bytes, ...]
    cursor: int = 0


@dataclass
class _Supervisor:
    namespace: BoundNamespace
    process: subprocess.Popen
    pidfd: int
    listener: int
    exec_memfd: int
    deadline: object
    discover: bool
    pipes: dict[int, int]
    loader_key: str = ""
    refusals: list[str] = field(default_factory=list)
    journal: list[tuple[str, str, str]] = field(default_factory=list)
    counts: dict[tuple[str, str], int] = field(default_factory=dict)
    kernel_inputs: list[tuple[str, str]] = field(default_factory=list)
    discovered: list[tuple[str, str]] = field(default_factory=list)
    directories: list[_Description] = field(default_factory=list)
    # Every image key ever mapped executable (the kernel-mapped loader, then
    # each CHECKED mmap continued): the historical set, kept apart from any
    # snapshot of the current mappings.
    executable_images: list[str] = field(default_factory=list)
    # Bound kernel inputs read at the inherited-state check.
    kernel_facts: dict[str, object] | None = None
    # Bytes of the reviewed getrandom stream already served (call order).
    random_offset: int = 0
    at_random_bound: bool = False
    # The exec-stop record (D36): set only after the stop was taken, the
    # auxv cleared and bound, read back, and the child detached.
    exec_stop: dict[str, int] | None = None
    # Answered clock reads (call order; one task).
    clock_reads: int = 0
    # Image keys whose every word was scanned for counter reads.
    counter_scanned: list[str] = field(default_factory=list)
    # STDIN_DELIVERY: frames not yet delivered, end of file decided, and the
    # one notified stdin read waiting for its delivery.
    stdin_frames: list[bytes] = field(default_factory=list)
    stdin_closed: bool = False
    stdin_waiting: tuple[int, int] | None = None
    notifications: int = 0
    exec_done: bool = False
    state_checked: bool = False
    fatal: bool = False
    # KERNEL_RESULT_CHECKED: the call taken at its seccomp-event stop, whose
    # exit stop is next; how many were checked; stage stops before exec.
    traced: tuple[int, list[int], int | None] | None = None
    traced_results: int = 0
    pre_exec_stops: int = 0
    # The last CONTINUED executable mmap, checked at the next event:
    # (image key, offset, length, address, fixed, executable rows before).
    pending_map: tuple | None = None

    # -- bookkeeping -------------------------------------------------------

    def refuse(self, reason: str, detail: str = "", *, fatal: bool = False) -> None:
        self.refusals.append(f"{reason}:{detail}" if detail else reason)
        if fatal:
            self.fatal = True

    def record(self, name: str, answer: str, detail: str) -> None:
        self.counts[(name, answer)] = self.counts.get((name, answer), 0) + 1
        if len(self.journal) >= policy.MAX_JOURNAL_RECORDS:
            if not self.fatal:
                self.refuse("journal-bound", fatal=True)
            return
        self.journal.append((name, answer, detail[:512]))

    # -- responses ---------------------------------------------------------

    def respond(self, identifier: int, value: int, *, cont: bool = False) -> None:
        error = value if value < 0 else 0
        payload = _RESPONSE.pack(
            identifier,
            0 if error else value,
            error,
            _USER_NOTIF_FLAG_CONTINUE if cont else 0,
        )
        try:
            fcntl.ioctl(self.listener, _IOCTL_SEND, bytearray(payload), True)
        except OSError as exc:
            if exc.errno != errno.ENOENT:
                self.refuse("send-failed", str(exc.errno), fatal=True)

    def child_memory_fault(self) -> _Emulated:
        """A supervisor answer could not reach (or read) the child's memory.

        process_vm_readv/writev fault the child's pages in; under host memory
        pressure that can fail even for a valid pointer. Answering EFAULT would
        hand the child a host-pressure-dependent result (D48), so the run is a
        sticky Unknown; the child still gets EFAULT.
        """

        self.refuse("child-memory-fault", fatal=True)
        return _Emulated(-errno.EFAULT)

    def valid(self, identifier: int) -> bool:
        try:
            fcntl.ioctl(
                self.listener,
                _IOCTL_ID_VALID,
                bytearray(struct.pack("<Q", identifier)),
                True,
            )
            return True
        except OSError:
            return False

    def inject(self, identifier: int, source: int, cloexec: bool) -> int:
        payload = _ADDFD.pack(
            identifier,
            _ADDFD_FLAG_SEND,
            source,
            0,
            policy.O_CLOEXEC if cloexec else 0,
        )
        return fcntl.ioctl(self.listener, _IOCTL_ADDFD, bytearray(payload), True)

    # -- namespace resolution ---------------------------------------------

    def tracked(self, pid: int, descriptor: int) -> _Description | None:
        for description in self.directories:
            if _same_file(pid, description.source, descriptor):
                return description
        return None

    def resolve(self, pid: int, dirfd: int, raw: bytes) -> tuple[str, bool]:
        try:
            path = raw.decode("utf-8", "surrogateescape")
        except UnicodeDecodeError as exc:  # pragma: no cover - surrogateescape
            raise _Refusal(errno.EACCES, "path-encoding") from exc
        trailing = path.endswith("/") and path != "/"
        if path.startswith("/"):
            base = ""
        elif _int32(dirfd) == policy.AT_FDCWD:
            base = self.namespace.cwd
        else:
            description = self.tracked(pid, _int32(dirfd))
            if description is None:
                raise _Refusal(errno.EBADF, "dirfd-untracked", path)
            base = description.entry.path
        parts: list[str] = []
        components = [part for part in (base + "/" + path).split("/") if part]
        if len(components) > policy.MAX_PATH_COMPONENTS:
            raise _Refusal(errno.ENAMETOOLONG, "path-components", path)
        for part in components:
            if part == ".":
                continue
            if part == "..":
                prefix = "/" + "/".join(parts)
                if parts:
                    holder = self.lookup(prefix)
                    if not holder.is_directory:
                        raise _Refusal(errno.EACCES, "dotdot-unbound", path)
                    parts.pop()
                continue
            parts.append(part)
        if parts[:2] == ["proc", str(self.process.pid)]:
            parts[1] = "self"
        return "/" + "/".join(parts), trailing

    def lookup(self, key: str) -> _Entry:
        entry = self.namespace.entries.get(key)
        if entry is not None:
            return entry
        # A path below a bound non-directory is answered as the kernel would,
        # from bound facts only: ENOTDIR below a sealed file or archive, ENOENT
        # below a bound absence. Nothing below a link is followed here.
        parts = key.split("/")
        for depth in range(len(parts) - 1, 1, -1):
            ancestor = self.namespace.entries.get("/".join(parts[:depth]))
            if ancestor is None:
                continue
            if ancestor.is_file:
                raise _Emulated(-errno.ENOTDIR)
            if ancestor.is_absent:
                raise _Emulated(-errno.ENOENT)
            break
        if not self.discover:
            raise _Refusal(errno.EACCES, "unlisted-path", key)
        if key in _KERNEL_STATE_ROOTS or key.startswith(
            tuple(root + "/" for root in _KERNEL_STATE_ROOTS)
        ):
            # Live kernel state (and the supervisor's own /proc/self) is never
            # bound from the host; only a reviewed synthetic entry may answer it.
            raise _Refusal(errno.EACCES, "kernel-state-path", key)
        try:
            self.namespace.admit(key)
        except MediationUnknown as exc:
            raise _Refusal(errno.EACCES, exc.reason, key) from exc
        try:
            facts = os.lstat(key)
            if stat.S_ISLNK(facts.st_mode):
                kind = "link"
            elif stat.S_ISDIR(facts.st_mode):
                kind = "directory"
            elif stat.S_ISREG(facts.st_mode):
                kind = "file"
            else:
                raise _Refusal(errno.EACCES, "unbindable-path", key)
        except (FileNotFoundError, NotADirectoryError):
            kind = "absent"
        except OSError as exc:
            raise _Refusal(errno.EACCES, "unbindable-path", key) from exc
        try:
            entry = _bind_entry(
                NamespaceSpec(key, kind), self.deadline, self.namespace.total_bytes
            )
        except MediationUnknown as exc:
            raise _Refusal(errno.EACCES, "unbindable-path", key) from exc
        try:
            self.namespace.add(entry)
        except MediationUnknown as exc:
            raise _Refusal(errno.EACCES, exc.reason, key) from exc
        self.discovered.append((kind, key))
        self.refuse("discovered", key)
        return entry

    def follow(self, entry: _Entry) -> _Entry:
        for _depth in range(policy.MAX_LINK_DEPTH):
            if not entry.is_link:
                return entry
            target = entry.target or ""
            if not target.startswith("/"):
                target = entry.path.rsplit("/", 1)[0] + "/" + target
            key, _trailing = self.resolve(0, policy.AT_FDCWD, target.encode())
            entry = self.lookup(key)
        if entry.is_link:
            raise _Emulated(-errno.ELOOP)
        return entry

    def named(self, pid: int, dirfd: int, raw: bytes, nofollow: bool) -> _Entry:
        key, trailing = self.resolve(pid, dirfd, raw)
        entry = self.lookup(key)
        if not nofollow or trailing:
            entry = self.follow(entry)
        if entry.is_absent:
            raise _Emulated(-errno.ENOENT)
        if trailing and not entry.is_directory and not entry.is_link:
            raise _Emulated(-errno.ENOTDIR)
        return entry

    # -- descriptor facts --------------------------------------------------

    def descriptor_facts(self, pid: int, descriptor: int) -> tuple[int, ...]:
        try:
            duplicate = _pidfd_getfd(self.pidfd, descriptor)
        except OSError as exc:
            raise _Emulated(-errno.EBADF) from exc
        try:
            facts = os.fstat(duplicate)
        finally:
            os.close(duplicate)
        if stat.S_ISDIR(facts.st_mode):
            description = self.tracked(pid, descriptor)
            if description is None:
                raise _Refusal(errno.EACCES, "directory-untracked")
            return _entry_facts(description.entry)
        entry = self.namespace.by_memfd.get((facts.st_dev, facts.st_ino))
        if entry is not None:
            return _entry_facts(entry)
        if stat.S_ISFIFO(facts.st_mode):
            for index, inode in sorted(self.pipes.items()):
                if facts.st_ino == inode:
                    return _pipe_facts(index)
        raise _Refusal(errno.EACCES, "descriptor-unbound")

    # -- handlers ----------------------------------------------------------

    def h_openat(self, pid: int, identifier: int, args: list[int]) -> str:
        raw = _read_string(pid, args[1])
        flags = args[2]
        if flags & policy.O_ACCMODE != policy.O_RDONLY:
            raise _Refusal(errno.EROFS, "write-open", raw.decode(errors="replace"))
        if flags >> 32 or flags & ~policy.OPEN_ALLOWED_FLAGS & 0xFFFFFFFF:
            raise _Refusal(errno.EACCES, "open-flags", f"{flags:#x}")
        nofollow = bool(flags & policy.O_NOFOLLOW)
        key, trailing = self.resolve(pid, args[0], raw)
        entry = self.lookup(key)
        if entry.is_link and nofollow:
            raise _Emulated(-errno.ELOOP)
        entry = self.follow(entry)
        if entry.is_absent:
            raise _Emulated(-errno.ENOENT)
        directory = bool(flags & policy.O_DIRECTORY) or trailing
        if not self.valid(identifier):
            return "gone"
        extra = flags & policy.O_NONBLOCK
        if entry.is_directory:
            if len(self.directories) >= policy.MAX_DIRECTORY_DESCRIPTIONS:
                raise _Refusal(errno.EMFILE, "directory-description-bound")
            source = os.open(
                ".",
                os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | extra,
                dir_fd=entry.dirfd,
            )
            try:
                self.inject(identifier, source, bool(flags & policy.O_CLOEXEC))
            except OSError as exc:
                os.close(source)
                if exc.errno == errno.ENOENT:
                    return "gone"
                raise
            self.directories.append(_Description(source, entry, _dirent_records(entry)))
            return f"addfd directory {entry.path}"
        if directory:
            raise _Emulated(-errno.ENOTDIR)
        source = os.open(
            f"/proc/self/fd/{entry.memfd}", os.O_RDONLY | os.O_CLOEXEC | extra
        )
        try:
            self.inject(identifier, source, bool(flags & policy.O_CLOEXEC))
        except OSError as exc:
            if exc.errno == errno.ENOENT:
                return "gone"
            raise
        finally:
            os.close(source)
        return f"addfd {entry.kind} {entry.path}"

    def h_stat(self, pid: int, identifier: int, args: list[int], number: int) -> str:
        if number == 80:
            facts = self.descriptor_facts(pid, _int32(args[0]))
            self.write_answer(pid, identifier, args[1], _pack_stat(facts))
            return "fstat"
        is_statx = number == 291
        flags = args[2] if is_statx else args[3]
        allowed = policy.STATX_ALLOWED_FLAGS if is_statx else policy.STAT_ALLOWED_FLAGS
        if flags >> 32 or flags & ~allowed:
            raise _Refusal(errno.EINVAL, "stat-flags", f"{flags:#x}")
        raw = _read_string(pid, args[1])
        if raw == b"" and flags & policy.AT_EMPTY_PATH:
            facts = self.descriptor_facts(pid, _int32(args[0]))
            detail = "descriptor"
        else:
            entry = self.named(
                pid, args[0], raw, bool(flags & policy.AT_SYMLINK_NOFOLLOW)
            )
            facts = _entry_facts(entry)
            detail = entry.path
        buffer = args[4] if is_statx else args[2]
        packed = _pack_statx(facts) if is_statx else _pack_stat(facts)
        self.write_answer(pid, identifier, buffer, packed)
        return detail

    def write_answer(
        self, pid: int, identifier: int, address: int, data: bytes
    ) -> None:
        if not self.valid(identifier):
            raise _Emulated(-errno.ESRCH)
        try:
            _write_memory(pid, address, data)
        except OSError as exc:
            raise self.child_memory_fault() from exc
        raise _Emulated(0)

    def h_access(self, pid: int, identifier: int, args: list[int], number: int) -> str:
        raw = _read_string(pid, args[1])
        mode = args[2] & 0xFFFFFFFF
        flags = args[3] if number == 439 else 0
        if flags >> 32 or flags & ~policy.ACCESS_ALLOWED_FLAGS or mode & ~0o7:
            raise _Refusal(errno.EINVAL, "access-flags", f"{flags:#x}")
        entry = self.named(pid, args[0], raw, bool(flags & policy.AT_SYMLINK_NOFOLLOW))
        if mode & os.W_OK:
            raise _Emulated(-errno.EROFS)
        if mode & os.X_OK and not entry.mode & 0o111:
            raise _Emulated(-errno.EACCES)
        raise _Emulated(0)

    def h_readlink(self, pid: int, identifier: int, args: list[int]) -> str:
        raw = _read_string(pid, args[1])
        size = _int32(args[3])
        if size <= 0:
            raise _Emulated(-errno.EINVAL)
        key, _trailing = self.resolve(pid, args[0], raw)
        entry = self.lookup(key)
        if entry.is_absent:
            raise _Emulated(-errno.ENOENT)
        if not entry.is_link:
            raise _Emulated(-errno.EINVAL)
        target = (entry.target or "").encode("utf-8", "surrogateescape")[:size]
        if not self.valid(identifier):
            raise _Emulated(-errno.ESRCH)
        try:
            _write_memory(pid, args[2], target)
        except OSError as exc:
            raise self.child_memory_fault() from exc
        raise _Emulated(len(target))

    def h_getdents(self, pid: int, identifier: int, args: list[int]) -> str:
        description = self.tracked(pid, _int32(args[0]))
        if description is None:
            raise _Refusal(errno.EBADF, "getdents-untracked")
        limit = min(args[2] & 0xFFFFFFFF, policy.MAX_DIRENT_RESPONSE_BYTES)
        out = bytearray()
        cursor = description.cursor
        while cursor < len(description.records):
            record = description.records[cursor]
            if len(out) + len(record) > limit:
                break
            out += record
            cursor += 1
        if not out and cursor < len(description.records):
            raise _Emulated(-errno.EINVAL)
        if out:
            if not self.valid(identifier):
                raise _Emulated(-errno.ESRCH)
            try:
                _write_memory(pid, args[1], bytes(out))
            except OSError as exc:
                raise self.child_memory_fault() from exc
        description.cursor = cursor
        raise _Emulated(len(out))

    def h_lseek(self, pid: int, identifier: int, args: list[int]) -> str:
        description = self.tracked(pid, _int32(args[0]))
        if description is None:
            return "continue"
        offset = args[1] - (1 << 64) if args[1] >> 63 else args[1]
        whence = args[2] & 0xFFFFFFFF
        if whence == _SEEK_SET and 0 <= offset <= len(description.records):
            description.cursor = offset
            raise _Emulated(offset)
        if whence == _SEEK_CUR and offset == 0:
            raise _Emulated(description.cursor)
        raise _Refusal(errno.EINVAL, "directory-seek")

    def h_uname(self, pid: int, identifier: int, args: list[int]) -> str:
        sysname, _node, release, version, machine = self.namespace.utsname
        packed = b"".join(
            value.encode("utf-8", "replace")[:64].ljust(65, b"\0")
            for value in (
                sysname,
                policy.NORMALIZED_NODENAME,
                release,
                version,
                machine,
                policy.NORMALIZED_DOMAINNAME,
            )
        )
        self.write_answer(pid, identifier, args[0], packed)
        return "uname"

    def h_getcwd(self, pid: int, identifier: int, args: list[int]) -> str:
        value = self.namespace.cwd.encode("utf-8", "surrogateescape") + b"\0"
        size = args[1]
        if size >> 63 or size < len(value):
            raise _Emulated(-errno.ERANGE)
        if not self.valid(identifier):
            raise _Emulated(-errno.ESRCH)
        try:
            _write_memory(pid, args[0], value)
        except OSError as exc:
            raise self.child_memory_fault() from exc
        raise _Emulated(len(value))

    def h_process_id(self, number: int) -> str:
        ids = dict(policy.EMULATED_PROCESS_IDS)
        name = {96: "tid", 172: "pid", 173: "ppid", 178: "tid"}[number]
        raise _Emulated(ids[name])

    def h_getrandom(self, pid: int, identifier: int, args: list[int]) -> str:
        """The reviewed deterministic stream, in call order; never kernel entropy."""

        address, count, flags = args[0], args[1], args[2]
        if flags >> 32 or flags & ~policy.GETRANDOM_FLAGS:
            raise _Refusal(errno.EINVAL, "getrandom-flags", f"{flags:#x}")
        if count > policy.MAX_GETRANDOM_BYTES:
            raise _Refusal(errno.EINVAL, "getrandom-bound", str(count))
        if count == 0:
            raise _Emulated(0)
        data = _random_stream(self.random_offset, count)
        if not self.valid(identifier):
            raise _Emulated(-errno.ESRCH)
        try:
            _write_memory(pid, address, data)
        except OSError as exc:
            raise self.child_memory_fault() from exc
        self.random_offset += count
        raise _Emulated(count)

    def h_sysinfo(self, pid: int, identifier: int, args: list[int]) -> str:
        self.write_answer(pid, identifier, args[0], _SYSINFO_ANSWER)
        return "sysinfo"

    def h_fcntl(self, args: list[int]) -> str:
        """fcntl notified on descriptor 0 or for an unlisted command."""

        command = args[1]
        if _int32(args[0]) == 0 and command in {
            policy.F_GETFD,
            policy.F_SETFD,
            policy.F_GETFL,
            policy.F_GET_SEALS,
        }:
            return "continue fcntl stdin query"
        if _int32(args[0]) == 0 and command in {
            policy.F_DUPFD,
            policy.F_DUPFD_CLOEXEC,
        }:
            raise _Refusal(errno.EPERM, "stdin-descriptor")
        raise _Refusal(errno.ENOSYS, policy.DEFAULT_REFUSAL[1], "nr25")

    def stdin_is_pipe(self, pid: int) -> bool:
        try:
            return os.stat(f"/proc/{pid}/fd/0").st_ino == self.pipes[0]
        except OSError:
            return False

    def h_stdin_read(
        self, pid: int, identifier: int, args: list[int], number: int
    ) -> str:
        """A read or readv of descriptor 0: served by STDIN_DELIVERY."""

        if not self.stdin_is_pipe(pid):
            # Descriptor 0 now names another file: a continued read's result
            # would go unchecked (CONTINUED_RESULT_CHECKS), so it is refused.
            raise _Refusal(errno.EBADF, "stdin-replaced")
        if number == 63:
            requested = args[2]
        else:
            count = args[2]
            if count > policy.MAX_READV_SEGMENTS:
                raise _Refusal(errno.EINVAL, "readv-bound", str(count))
            try:
                raw = _read_memory(pid, args[1], 16 * count) if count else b""
            except OSError as exc:
                raise self.child_memory_fault() from exc
            requested = sum(
                struct.unpack_from("<QQ", raw, 16 * index)[1] for index in range(count)
            )
        if self.stdin_waiting is not None:
            raise MediationUnknown("stdin-second-reader")  # pragma: no cover
        if requested == 0:
            return "continue read stdin-empty"
        self.stdin_waiting = (identifier, requested)
        self.serve_stdin()
        return "deferred"

    def stdin_drained(self) -> bool:
        """Every byte queued for a continued stdin read was consumed."""

        writer = self.process.stdin
        if writer is None or writer.closed:
            return True
        try:
            queued = struct.unpack(
                "<i", fcntl.ioctl(writer.fileno(), _FIONREAD, bytes(4))
            )[0]
        except OSError:
            return False
        return queued == 0

    def offer_stdin(self, data: bytes) -> None:
        self.stdin_frames.append(data)
        self.serve_stdin()

    def close_stdin(self) -> None:
        self.stdin_closed = True
        self.serve_stdin()

    def serve_stdin(self) -> None:
        """Answer the waiting stdin read, if the next delivery is decided.

        The pipe is empty (every earlier delivery was consumed whole by its
        read), so writing min(requested, chunk) bytes of the current frame and
        continuing makes the read return exactly those bytes.
        """

        if self.stdin_waiting is None or self.fatal:
            return
        identifier, requested = self.stdin_waiting
        writer = self.process.stdin
        if self.stdin_frames:
            frame = self.stdin_frames[0]
            chunk = frame[: min(requested, policy.STDIN_DELIVERY_CHUNK)]
            try:
                queued = struct.unpack(
                    "<i", fcntl.ioctl(writer.fileno(), _FIONREAD, bytes(4))
                )[0]
                if queued != 0:
                    raise MediationUnknown("stdin-not-drained")
                # The child stays in its notified read until the WHOLE chunk is
                # queued: transport short writes are filled here, never seen.
                view = memoryview(chunk)
                while view:
                    # The one deadline bounds every iteration, short or not.
                    if _remaining(self.deadline) <= 0:
                        raise MediationUnknown("deadline:stdin")
                    try:
                        written = os.write(writer.fileno(), view)
                    except BlockingIOError:
                        written = -1
                    if written == 0:
                        raise MediationUnknown("stdin-stalled")
                    if written > 0:
                        view = view[written:]
            except OSError as exc:
                self.refuse("stdin-broken", str(exc.errno), fatal=True)
                return
            except MediationUnknown as exc:
                self.refuse(exc.reason, fatal=True)
                return
            if len(chunk) == len(frame):
                self.stdin_frames.pop(0)
            else:
                self.stdin_frames[0] = frame[len(chunk) :]
            self.record("read", "stdin", str(len(chunk)))
        elif self.stdin_closed:
            if not writer.closed:
                if not self.stdin_drained():
                    self.refuse("stdin-not-drained", fatal=True)
                    return
                writer.close()
            self.record("read", "stdin", "eof")
        else:
            return
        self.stdin_waiting = None
        if self.valid(identifier):
            self.respond(identifier, 0, cont=True)

    def h_clock(self, pid: int, identifier: int, args: list[int], number: int) -> str:
        """Reviewed clocks (CLOCK_BASES): base + n * CLOCK_STEP_NS, in call order."""

        if number == 169:
            # gettimeofday: CLOCK_REALTIME in microseconds; a zero timezone.
            base = dict((nr, b) for nr, _name, b in policy.CLOCK_BASES)[0]
        else:
            clock = _int32(args[0])
            bases = {nr: b for nr, _name, b in policy.CLOCK_BASES}
            if clock not in bases:
                raise _Refusal(errno.EINVAL, "clock-refused", str(clock))
            base = bases[clock]
            if number == 114:
                if not args[1]:
                    raise _Emulated(0)
                self.write_answer(
                    pid,
                    identifier,
                    args[1],
                    struct.pack("<qq", 0, policy.CLOCK_RESOLUTION_NS),
                )
        self.clock_reads += 1
        now = base * 1_000_000_000 + self.clock_reads * policy.CLOCK_STEP_NS
        seconds, nanoseconds = divmod(now, 1_000_000_000)
        if number == 113:
            self.write_answer(
                pid, identifier, args[1], struct.pack("<qq", seconds, nanoseconds)
            )
        if args[1]:
            if not self.valid(identifier):
                raise _Emulated(-errno.ESRCH)
            try:
                _write_memory(pid, args[1], bytes(8))
            except OSError as exc:
                raise self.child_memory_fault() from exc
        if not args[0]:
            raise _Emulated(0)
        self.write_answer(
            pid,
            identifier,
            args[0],
            struct.pack("<qq", seconds, nanoseconds // 1_000),
        )
        return "clock"  # pragma: no cover - write_answer always raises

    def h_prlimit(self, pid: int, identifier: int, args: list[int]) -> str:
        target, resource, new_limit, old_limit = (
            _int32(args[0]),
            args[1],
            args[2],
            args[3],
        )
        if target not in {0, self.process.pid}:
            raise _Refusal(errno.EPERM, "resource-other-process", str(target))
        if new_limit:
            raise _Refusal(errno.EPERM, "resource-limit-change", str(resource))
        reviewed = {item[0]: item for item in policy.RESOURCE_LIMITS}
        if resource not in reviewed:
            raise _Refusal(errno.EPERM, "resource-query-unreviewed", str(resource))
        _number, _name, _label, soft, hard = reviewed[resource]
        if not old_limit:
            raise _Emulated(0)
        self.write_answer(pid, identifier, old_limit, struct.pack("<QQ", soft, hard))
        return "prlimit64"

    def h_mmap(self, pid: int, identifier: int, args: list[int]) -> str:
        prot, flags, descriptor = args[2], args[3], _int32(args[4])
        if prot >> 32 or flags >> 32:
            raise _Refusal(errno.EACCES, "mapping-high-bits")
        if not prot & policy.PROT_EXEC:
            raise _Refusal(errno.EACCES, "mapping-unexpected")
        if flags & policy.MAP_ANONYMOUS:
            raise _Refusal(errno.EPERM, "anonymous-executable-mapping")
        if prot & policy.PROT_WRITE:
            raise _Refusal(errno.EPERM, "writable-executable-mapping")
        if prot & ~policy.EXECUTABLE_MAP_ALLOWED_PROT:
            raise _Refusal(errno.EPERM, "executable-mapping-prot", f"{prot:#x}")
        if flags & policy.MAP_TYPE != policy.MAP_PRIVATE:
            raise _Refusal(errno.EPERM, "executable-mapping-not-private")
        if flags & ~policy.EXECUTABLE_MAP_ALLOWED_FLAGS:
            raise _Refusal(errno.EPERM, "executable-mapping-flags", f"{flags:#x}")
        try:
            duplicate = _pidfd_getfd(self.pidfd, descriptor)
        except OSError as exc:
            raise _Refusal(errno.EBADF, "executable-mapping-descriptor") from exc
        try:
            facts = os.fstat(duplicate)
            entry = self.namespace.by_memfd.get((facts.st_dev, facts.st_ino))
            if entry is None:
                raise _Refusal(errno.EACCES, "executable-mapping-unbound")
            if entry.kind != "image":
                if not (self.discover and entry.kind == "file"):
                    raise _Refusal(
                        errno.EACCES, "executable-mapping-not-image", entry.path
                    )
                entry.kind = "image"
                self.discovered.append(("image", entry.path))
                self.refuse("discovered-image", entry.path)
            self.scan_counter_reads(entry.path, duplicate)
        finally:
            os.close(duplicate)
        if entry.path not in self.executable_images:
            self.executable_images.append(entry.path)
        try:
            before = frozenset(row for row in _executable_layout(pid) if "x" in row[2])
        except OSError as exc:
            raise _Refusal(errno.EACCES, "executable-mapping-maps") from exc
        self.pending_map = (
            entry.memfd_key,
            args[5],
            args[1],
            args[0],
            bool(flags & (policy.MAP_FIXED | policy.MAP_FIXED_NOREPLACE)),
            before,
        )
        return f"continue image {entry.path}"

    def h_madvise(self, pid: int, args: list[int]) -> str:
        """Advice outside ``MADVISE_KERNEL_ADVICE`` (S4d, D54).

        MADV_FREE only: an unaligned start is EINVAL and a zero length 0, as
        the kernel answers; a range wholly covered by private anonymous
        mappings is a no-op success, so the child always reads its own bytes
        back, never pressure-dependent zeros. Every other shape, and every
        other advice, is refused.
        """

        start, length, advice = args[0], args[1], args[2]
        emulated = {nr for nr, _name, _outcome in policy.MADVISE_EMULATED_ADVICE}
        if advice >> 32 or advice not in emulated:
            raise _Refusal(errno.EINVAL, "madvise-advice", f"{advice:#x}")
        page = os.sysconf("SC_PAGE_SIZE")
        if start % page:
            raise _Emulated(-errno.EINVAL)
        if length == 0:
            raise _Emulated(0)
        end = start + (length + page - 1) // page * page
        if end > 1 << 64 or end <= start:
            raise _Refusal(errno.EINVAL, "madvise-free-shape", "overflow")
        if not self.private_anonymous(pid, start, end):
            raise _Refusal(errno.EINVAL, "madvise-free-shape", f"{start:#x}")
        raise _Emulated(0)

    def private_anonymous(self, pid: int, start: int, end: int) -> bool:
        """[start, end) is wholly covered by private anonymous mappings."""

        try:
            raw = _proc_read(f"/proc/{pid}/maps")
        except OSError as exc:
            raise MediationUnknown("maps-unreadable") from exc
        cursor = start
        for line in raw.decode("ascii", "replace").splitlines():
            parts = line.split(None, 5)
            if len(parts) < 5:
                raise MediationUnknown("maps-malformed")
            low, high = (int(value, 16) for value in parts[0].split("-"))
            if high <= cursor or low >= end:
                continue
            label = parts[5].strip() if len(parts) == 6 else ""
            if (
                low > cursor
                or int(parts[4]) != 0
                or parts[1][3:4] != "p"
                or label not in policy.MADVISE_ANONYMOUS_LABELS
            ):
                return False
            cursor = high
            if cursor >= end:
                return True
        return False

    def scan_counter_reads(self, key: str, descriptor: int) -> None:
        """Every 4-aligned word of a sealed image, before it first executes.

        A counter-reading instruction (``policy.COUNTER_READ_ENCODINGS``) is a
        fatal Unknown: the child could read the time without a syscall.
        """

        if key in self.counter_scanned:
            return
        sites = _counter_read_sites(descriptor)
        if sites:
            label, offset = sites[0]
            reason = f"counter-instruction:{key}@{offset:#x}:{label}"
            self.refuse(reason, fatal=True)
            raise MediationUnknown(reason)
        self.counter_scanned.append(key)
        self.record("counter-scan", "clean", key)

    def h_exec(self, pid: int, identifier: int, args: list[int], number: int) -> str:
        if self.exec_done or number != 281 or pid != self.process.pid:
            raise _Refusal(errno.EPERM, "exec-refused")
        if _int32(args[0]) != _STAGE_EXEC_FD or args[4] != policy.AT_EMPTY_PATH:
            raise _Refusal(errno.EPERM, "bootstrap-exec-shape")
        if _read_string(pid, args[1]) != b"":
            raise _Refusal(errno.EPERM, "bootstrap-exec-path")
        if not _same_file(pid, self.exec_memfd, _STAGE_EXEC_FD):
            raise _Refusal(errno.EPERM, "bootstrap-exec-image")
        status = _status_fields(pid)
        if status.get("Threads") != "1":
            raise _Refusal(errno.EPERM, "bootstrap-not-single-task")
        # The exec stop needs this owner thread as the stage's only tracer.
        if status.get("TracerPid") != str(threading.get_native_id()):
            raise _Refusal(errno.EPERM, "exec-stop-untraced")
        self.exec_done = True
        if self.loader_key and self.loader_key not in self.executable_images:
            self.executable_images.append(self.loader_key)
        return "continue bootstrap"

    # -- dispatch ----------------------------------------------------------

    def handle(self, notice: tuple) -> None:
        identifier, pid, _flags, number, arch, _ip, *args = notice
        self.notifications += 1
        name = policy.syscall_name(number) or f"nr{number}"
        if self.notifications > policy.MAX_NOTIFICATIONS:
            self.refuse("notification-bound", fatal=True)
            self.respond(identifier, -errno.ENOSYS)
            return
        if arch != policy.AUDIT_ARCH_AARCH64:
            self.refuse("foreign-abi", fatal=True)
            self.respond(identifier, -errno.ENOSYS)
            return
        if pid != self.process.pid:
            self.refuse("unexpected-task", str(pid), fatal=True)
            self.respond(identifier, -errno.EPERM)
            return
        if not self.exec_done and number != 281:
            self.refuse("pre-exec-syscall", name, fatal=True)
            self.respond(identifier, -errno.ENOSYS)
            return
        if self.exec_done:
            self.verify_continued(pid)
        if self.exec_done and not self.state_checked:
            self.state_checked = True
            try:
                self.check_inherited_state(pid)
            except MediationUnknown as exc:
                self.refuse(exc.reason, fatal=True)
                self.respond(identifier, -errno.EPERM)
                return
        try:
            detail = self.dispatch(pid, identifier, number, args)
        except _Emulated as answer:
            self.record(name, "emulated", str(answer.value))
            if self.valid(identifier):
                self.respond(identifier, answer.value)
            return
        except _Refusal as refusal:
            self.refuse(refusal.reason, refusal.detail)
            self.record(name, "refused", f"{refusal.reason} {refusal.detail}")
            self.respond(identifier, -refusal.code)
            return
        except MediationUnknown as exc:
            self.refuse(exc.reason)
            self.record(name, "refused", exc.reason)
            self.respond(identifier, -errno.EACCES)
            return
        except OSError as exc:
            self.refuse("supervisor-error", f"{name}:{exc.errno}", fatal=True)
            self.respond(identifier, -errno.EIO)
            return
        if detail in {"gone", "deferred"}:
            return
        if detail.startswith("addfd"):
            self.record(name, "addfd", detail)
            return
        if detail.startswith("continue"):
            self.record(name, "continued", detail)
            if self.valid(identifier):
                self.respond(identifier, 0, cont=True)
            if detail == "continue bootstrap":
                try:
                    self.bind_exec_stop(pid)
                except MediationUnknown as exc:
                    self.refuse(exc.reason, fatal=True)
            return
        raise AssertionError(f"handler returned {detail!r}")  # pragma: no cover

    def dispatch(self, pid: int, identifier: int, number: int, args: list[int]) -> str:
        if number == 56:
            return self.h_openat(pid, identifier, args)
        if number in {79, 80, 291}:
            return self.h_stat(pid, identifier, args, number)
        if number in {48, 439}:
            return self.h_access(pid, identifier, args, number)
        if number == 78:
            return self.h_readlink(pid, identifier, args)
        if number == 61:
            return self.h_getdents(pid, identifier, args)
        if number == 62:
            return self.h_lseek(pid, identifier, args)
        if number == 160:
            return self.h_uname(pid, identifier, args)
        if number == 17:
            return self.h_getcwd(pid, identifier, args)
        if number in {96, 172, 173, 178}:
            return self.h_process_id(number)
        if number == 278:
            return self.h_getrandom(pid, identifier, args)
        if number == 179:
            return self.h_sysinfo(pid, identifier, args)
        if number in {113, 114, 169}:
            return self.h_clock(pid, identifier, args, number)
        if number == 293:
            raise _Emulated(-errno.ENOSYS)
        if number in {63, 65}:
            return self.h_stdin_read(pid, identifier, args, number)
        if number in {23, 24}:
            raise _Refusal(errno.EPERM, "stdin-descriptor")
        if number == 25:
            return self.h_fcntl(args)
        if number == 261:
            return self.h_prlimit(pid, identifier, args)
        if number == 222:
            return self.h_mmap(pid, identifier, args)
        if number in {221, 281}:
            return self.h_exec(pid, identifier, args, number)
        if number == 233:
            return self.h_madvise(pid, args)
        if number == 98:
            raise _Refusal(errno.ENOSYS, "futex-operation", f"{args[1]:#x}")
        if number in {226, 288} and args[2] & policy.PROT_EXEC:
            raise _Refusal(errno.EACCES, "executable-protection")
        if number in _REFUSED:
            _name, code, reason = _REFUSED[number]
            raise _Refusal(_ERRNO[code], reason)
        raise _Refusal(errno.ENOSYS, policy.DEFAULT_REFUSAL[1], f"nr{number}")

    # -- inherited state ---------------------------------------------------

    def bind_exec_stop(self, pid: int) -> None:
        """At the continued bootstrap exec, before any loader instruction.

        Requires PTRACE_EVENT_EXEC for this child and then the execveat's own
        syscall-exit stop at AT_ENTRY. There it rewrites every
        EXEC_STOP_CLEARED_AUXV entry of the initial stack to (AT_IGNORE, 0),
        writes AT_RANDOM_BYTES, reads both back, scans the loader for counter
        reads, unmaps every EXEC_STOP_UNMAPPED mapping through the loader's
        first ``svc #0``, requires exactly those mappings gone, restores the
        saved registers and detaches without a signal. Anything else is Unknown.
        """

        deadline = self.deadline
        status = _wait_traced(self.process, deadline, self.listener)
        while os.WIFSTOPPED(status) and status >> 8 == _SECCOMP_STOP:
            self.pre_exec_stop(pid)
            status = _wait_traced(self.process, deadline, self.listener)
        if not os.WIFSTOPPED(status) or status >> 8 != (
            signal.SIGTRAP | _PTRACE_EVENT_EXEC << 8
        ):
            raise MediationUnknown("exec-stop-event")
        try:
            former = ctypes.c_ulong()
            _ptrace(_PTRACE_GETEVENTMSG, pid, 0, ctypes.addressof(former))
            if former.value != pid:
                raise MediationUnknown("exec-stop-event")
            loader = os.fstat(self.exec_memfd)
            running = os.stat(f"/proc/{pid}/exe")
            if (running.st_dev, running.st_ino) != (loader.st_dev, loader.st_ino):
                raise MediationUnknown("exec-stop-image")
            # The next stop must be the execveat's own syscall exit, returning
            # to the loader's entry: no loader instruction has run.
            info = _syscall_stop(self.process, deadline, self.listener)
            if info[0] != _SYSCALL_EXIT or info[4:6] != (0, 0):
                raise MediationUnknown("exec-stop-not-exec-exit")
            saved = _get_registers(pid)
            pc, sp = saved[32], saved[31]
            if info[2:4] != (pc, sp):
                raise MediationUnknown("exec-stop-not-exec-exit")
            entries = _initial_auxv(pid, sp)
            maps = _executable_layout(pid)
        except OSError as exc:
            raise MediationUnknown("exec-stop-unreadable") from exc
        kinds = [kind for _slot, kind, _value in entries]
        entry = [value for _slot, kind, value in entries if kind == 9]
        if entry != [pc]:
            raise MediationUnknown("exec-stop-not-at-entry")
        cleared = []
        for number, _name in policy.EXEC_STOP_CLEARED_AUXV:
            slots = [slot for slot, kind, _value in entries if kind == number]
            if len(slots) > 1:
                raise MediationUnknown("exec-stop-auxv-duplicate")
            cleared.extend(slots)
        if kinds.count(25) != 1:
            raise MediationUnknown("exec-stop-auxv-random")
        pointer = next(value for _slot, kind, value in entries if kind == 25)
        hwcap = next((value for _slot, kind, value in entries if kind == 16), 0)
        self.scan_counter_reads(self.loader_key or "loader", self.exec_memfd)
        try:
            for slot in cleared:
                _clear_auxv_entry(pid, slot)
            _bind_at_random(pid, pointer)
            ignored = struct.pack("<QQ", policy.AT_IGNORE, 0)
            if any(_read_memory(pid, slot, 16) != ignored for slot in cleared):
                raise MediationUnknown("exec-stop-auxv-not-cleared")
            if _read_memory(pid, pointer, 16) != AT_RANDOM_BYTES:
                raise MediationUnknown("exec-stop-random-unbound")
            hardware = _bind_hardware_state(pid, hwcap)
            svc = _loader_syscall_instruction(pid, maps, loader, self.exec_memfd)
            removed = [row for row in maps if row[6] in policy.EXEC_STOP_UNMAPPED]
            for start, end, *_rest in removed:
                result = _inject_munmap(
                    self.process, saved, svc, start, end - start, deadline
                )
                if result != 0:
                    raise MediationUnknown(f"exec-stop-unmap:{-result}")
            if any(
                row[6] in policy.EXEC_STOP_UNMAPPED for row in _executable_layout(pid)
            ):
                raise MediationUnknown("exec-stop-vdso-mapped")
            guards = [
                row for row in removed if row[6] == policy.EXEC_STOP_SIGRETURN_GUARD
            ]
            for start, end, *_rest in guards:
                result = _inject_guard(
                    self.process, saved, svc, start, end - start, deadline
                )
                if result != start:
                    raise MediationUnknown("exec-stop-sigreturn-guard")
            after = _executable_layout(pid)
            expected = sorted(
                [row for row in maps if row not in removed]
                + [(start, end, "---p", 0, 0, 0, "") for start, end, *_r in guards]
            )
            if after != expected:
                raise MediationUnknown("exec-stop-layout")
            _set_registers(pid, saved)
            if _get_registers(pid) != saved:
                raise MediationUnknown("exec-stop-registers")
            # Stay the tracer without syscall stops: every later signal
            # delivery to the child is a stop this owner classifies.
            _ptrace(_PTRACE_CONT, pid, 0, 0)
        except OSError as exc:
            raise MediationUnknown("exec-stop-write") from exc
        self.exec_stop = {
            "entry": pc,
            "cleared": len(cleared),
            "random": pointer,
            "unmapped": len(removed),
            "guarded": len(guards),
            **hardware,
        }
        self.at_random_bound = True
        self.record(
            "exec-stop",
            "bound",
            f"cleared={len(cleared)} random=1 unmapped={len(removed)}",
        )

    def on_stop(self, status: int) -> None:
        """A ptrace stop seen while reaping: classify the signal, then resume.

        A fault signal the kernel raised for the child's own instruction, or a
        signal the child sent itself, is delivered unchanged. Any other signal
        (sent by another process, or raised by the kernel for a timing reason
        such as SIGXCPU) is suppressed and makes the run Unknown, whatever the
        child's handler would have done. Before the exec stop completed every
        stop is unexpected.
        """

        pid = self.process.pid
        signo = os.WSTOPSIG(status)
        if self.exec_stop is None:
            if status >> 8 == _SECCOMP_STOP and not self.exec_done:
                self.pre_exec_stop(pid)
                return
            self.refuse("exec-stop-unexpected-stop", str(signo), fatal=True)
            return
        if status >> 8 == _SECCOMP_STOP or signo == signal.SIGTRAP | 0x80:
            self.on_result_stop(pid, status)
            return
        self.verify_continued(pid)
        try:
            info = ctypes.create_string_buffer(128)
            _ptrace(_PTRACE_GETSIGINFO, pid, 0, ctypes.addressof(info))
            number, _errno, code, _pad, sender = struct.unpack_from(
                "<iiiii", info.raw, 0
            )
        except OSError:
            return  # the child is already gone (a kill in flight)
        own = code <= 0 and sender == pid
        fault = code > 0 and number in _FAULT_SIGNALS
        if number != signo or not (own or fault):
            self.refuse(f"external-signal:{signo}:{code}", fatal=True)
            delivered = 0
        else:
            self.record("signal", "delivered", f"{signo}:{code}")
            delivered = signo
        with contextlib.suppress(OSError):
            _ptrace(_PTRACE_CONT, pid, 0, delivered)

    def pre_exec_stop(self, pid: int) -> None:
        """A seccomp-event stop of the stage before its exec: continue it.

        The stage's memory is replaced at exec, so its own calls' results are
        never inputs of the child; the number of such stops is bounded.
        """

        self.pre_exec_stops += 1
        if self.pre_exec_stops > _MAX_PRE_EXEC_TRACE_STOPS:
            self.refuse("pre-exec-trace-bound", fatal=True)
            return
        with contextlib.suppress(OSError):
            _ptrace(_PTRACE_CONT, pid, 0, 0)

    def on_result_stop(self, pid: int, status: int) -> None:
        """KERNEL_RESULT_CHECKED: the entry (seccomp event) and exit stops.

        At the PTRACE_EVENT_SECCOMP stop the call and its arguments are taken
        and the child is resumed to that call's syscall-exit stop; there the
        result the child will see is checked (``check_result``) before the
        child continues. Any other ordering is Unknown.
        """

        buffer = ctypes.create_string_buffer(88)
        try:
            _ptrace(_PTRACE_GET_SYSCALL_INFO, pid, 88, ctypes.addressof(buffer))
        except OSError:
            return  # the child is already gone (a kill in flight)
        op, arch = struct.unpack_from("<B3xI", buffer.raw, 0)
        if arch != policy.AUDIT_ARCH_AARCH64:
            self.refuse("kernel-result-stop", "arch", fatal=True)
            return
        if status >> 8 == _SECCOMP_STOP:
            if op != _SYSCALL_SECCOMP or self.traced is not None:
                self.refuse("kernel-result-stop", "entry", fatal=True)
                return
            self.verify_continued(pid)
            number, *arguments = struct.unpack_from("<Q6Q", buffer.raw, 24)
            # The requested size of a vectored call is taken HERE, before the
            # call runs: readv/preadv may overwrite their own iovec array.
            requested = None
            if _RESULT_RULES.get(number) in {"readv", "preadv", "writev"}:
                try:
                    requested = self.iovec_total(pid, arguments[1], arguments[2])
                except MediationUnknown:
                    requested = -1
                if requested < 0:
                    self.refuse("kernel-result-iovec", str(number), fatal=True)
            self.traced = (number, arguments, requested)
            self.traced_results += 1
            if self.traced_results > policy.MAX_TRACED_RESULTS:
                self.refuse("kernel-result-bound", fatal=True)
            with contextlib.suppress(OSError):
                _ptrace(_PTRACE_SYSCALL, pid, 0, 0)
            return
        if op != _SYSCALL_EXIT or self.traced is None:
            self.refuse("kernel-result-stop", "exit", fatal=True)
            return
        number, arguments, requested = self.traced
        self.traced = None
        value, _is_error = struct.unpack_from("<qB", buffer.raw, 24)
        try:
            self.check_result(pid, number, arguments, value, requested)
        except MediationUnknown as exc:
            self.refuse(exc.reason, fatal=True)
        with contextlib.suppress(OSError):
            _ptrace(_PTRACE_CONT, pid, 0, 0)

    def check_result(
        self,
        pid: int,
        number: int,
        arguments: list[int],
        value: int,
        requested: int | None = None,
    ) -> None:
        """The result of one KERNEL_RESULT_CHECKED call (child stopped).

        ``requested`` is the vectored calls' total, taken at the entry stop
        (never re-read after the call, which may have overwritten it).
        """

        rule = _RESULT_RULES.get(number)
        name = policy.syscall_name(number) or f"nr{number}"
        if rule is None:
            raise MediationUnknown(f"kernel-result-unexpected:{name}")
        key = (name, "checked")
        self.counts[key] = self.counts.get(key, 0) + 1
        if -value in policy.KERNEL_RESTART_CODES:
            raise MediationUnknown(f"kernel-result:{name}:restart")
        if value < 0 and -value in _RESULT_FAILURES[rule]:
            raise MediationUnknown(f"kernel-result:{name}:{errno.errorcode[-value]}")
        if rule == "brk":
            if arguments[0] and value != arguments[0]:
                raise MediationUnknown("kernel-result:brk:unmoved")
            return
        if value < 0 or rule not in {
            "read",
            "readv",
            "pread",
            "preadv",
            "write",
            "writev",
        }:
            return
        if rule in {"read", "pread", "write"}:
            requested = arguments[2]
        elif requested is None or requested < 0:
            raise MediationUnknown(f"kernel-result:{name}:iovec")
        if value == requested:
            return
        if value > requested or rule in {"write", "writev"}:
            raise MediationUnknown(f"kernel-result:{name}:short")
        # A short read is the file's end, or a failed copy: only the first is
        # allowed, and only for a sealed regular file of the namespace.
        size, position = self.sealed_extent(pid, _int32(arguments[0]))
        end = arguments[3] + value if rule in {"pread", "preadv"} else position
        if end != size:
            raise MediationUnknown(f"kernel-result:{name}:short")

    def iovec_total(self, pid: int, address: int, count: int) -> int:
        """Total length of a child iovec array; -1 above the segment bound."""

        if count > policy.MAX_READV_SEGMENTS:
            return -1
        try:
            raw = _read_memory(pid, address, 16 * count) if count else b""
        except OSError as exc:
            self.refuse("child-memory-fault", fatal=True)
            raise MediationUnknown("child-memory-fault") from exc
        return sum(
            struct.unpack_from("<QQ", raw, 16 * index)[1] for index in range(count)
        )

    def sealed_extent(self, pid: int, descriptor: int) -> tuple[int, int]:
        """(sealed size, file position) of a namespace file the child holds."""

        try:
            duplicate = _pidfd_getfd(self.pidfd, descriptor)
        except OSError as exc:
            raise MediationUnknown("kernel-result-descriptor") from exc
        try:
            facts = os.fstat(duplicate)
            entry = self.namespace.by_memfd.get((facts.st_dev, facts.st_ino))
            if entry is None or not entry.is_file:
                raise MediationUnknown("kernel-result-descriptor")
            position = os.lseek(duplicate, 0, os.SEEK_CUR)
        finally:
            os.close(duplicate)
        return entry.size, position

    def verify_continued(self, pid: int) -> None:
        """Check the result of the last CONTINUED executable mmap, if any.

        Called at the child's next event (a notification or a stop), before
        that event is served: the maps must hold a new executable row of the
        same sealed image covering the requested range (CONTINUED_RESULT_CHECKS).
        """

        pending, self.pending_map = self.pending_map, None
        if pending is None:
            return
        key, offset, length, address, fixed, before = pending
        try:
            after = _executable_layout(pid)
        except (OSError, MediationUnknown):
            self.refuse("continued-result:mmap:unreadable", fatal=True)
            return
        page = os.sysconf("SC_PAGE_SIZE")
        length = (length + page - 1) // page * page
        for row in after:
            start, end, perms, row_offset, device, inode, _label = row
            if row in before or "x" not in perms or (device, inode) != key:
                continue
            first = row_offset + ((address - start) if fixed else 0)
            if fixed and not start <= address < end:
                continue
            if fixed and first != offset:
                continue
            base = start + (offset - row_offset)
            if row_offset <= offset and base >= start and base + length <= end:
                return
        self.refuse("continued-result:mmap", f"{offset:#x}", fatal=True)

    def check_inherited_state(self, pid: int) -> None:
        """At the first post-exec notification: what the child inherited."""

        if self.exec_stop is None:
            raise MediationUnknown("exec-stop-missing")
        status = _status_fields(pid)
        for name, expected in (
            ("NoNewPrivs", "1"),
            ("Seccomp", "2"),
            ("Seccomp_filters", "1"),
            ("Threads", "1"),
            ("TracerPid", str(threading.get_native_id())),
        ):
            if status.get(name) != expected:
                raise MediationUnknown(f"inherited-{name}")
        for name in ("SigBlk", "SigIgn"):
            if int(status.get(name, "1"), 16) != 0:
                raise MediationUnknown(f"inherited-{name}")
        if status.get("Umask") != "0022":
            raise MediationUnknown("inherited-umask")
        personality = _proc_read(f"/proc/{pid}/personality", 64).strip()
        try:
            persona = int(personality, 16)
        except ValueError as exc:
            raise MediationUnknown("inherited-personality") from exc
        if persona != policy.CHILD_PERSONALITY:
            raise MediationUnknown("inherited-personality")
        descriptors = os.listdir(f"/proc/{pid}/fd")
        if len(descriptors) > policy.MAX_TARGET_DESCRIPTORS:
            raise MediationUnknown("inherited-descriptor-bound")
        if sorted(descriptors) != ["0", "1", "2"]:
            raise MediationUnknown("inherited-descriptors")
        for number, inode in self.pipes.items():
            if os.stat(f"/proc/{pid}/fd/{number}").st_ino != inode:
                raise MediationUnknown("inherited-stdio")
            # Blocking descriptions only (F_SETFL is refused): no EAGAIN.
            flags = None
            for line in _proc_read(f"/proc/{pid}/fdinfo/{number}", 4096).splitlines():
                if line.startswith(b"flags:"):
                    flags = int(line.split()[1], 8)
            if flags is None or flags & policy.O_NONBLOCK:
                raise MediationUnknown("inherited-nonblocking-stdio")
        cwd = os.stat(f"/proc/{pid}/cwd")
        held = os.fstat(self.namespace.entries[self.namespace.cwd].dirfd)
        if (cwd.st_dev, cwd.st_ino) != (held.st_dev, held.st_ino):
            raise MediationUnknown("inherited-cwd")
        loader = os.fstat(self.exec_memfd)
        maps_text = _proc_read(f"/proc/{pid}/maps").decode("ascii", "replace")
        for line in maps_text.splitlines():
            parts = line.split(None, 5)
            if len(parts) < 5 or "x" not in parts[1]:
                continue
            if _map_key(parts) != (loader.st_dev, loader.st_ino):
                raise MediationUnknown("inherited-executable-mapping")
        for line in maps_text.splitlines():
            parts = line.split(None, 5)
            if len(parts) == 6 and parts[5].strip() in policy.EXEC_STOP_UNMAPPED:
                raise MediationUnknown("inherited-vdso")
        limits = _limits_table(_proc_read(f"/proc/{pid}/limits", 65536))
        applied = {name: (soft, hard) for name, soft, hard, _units in limits}
        for _number, resource, label, soft, hard in policy.RESOURCE_LIMITS:
            if applied.get(label) != (str(soft), str(hard)):
                raise MediationUnknown(f"inherited-limit:{resource}")
        _chosen, cpus = _cpu_affinity()
        if _cpu_list(status.get("Cpus_allowed_list", "")) != cpus:
            raise MediationUnknown("inherited-cpu-affinity")
        if (
            status.get("Speculation_Store_Bypass")
            not in policy.SPECULATION_STORE_BYPASS_STATES
        ):
            raise MediationUnknown("inherited-speculation-store-bypass")
        raw_auxv = _proc_read(f"/proc/{pid}/auxv", 65536)
        _require_hardware_profile(raw_auxv)
        auxv = _auxv_facts(pid, raw_auxv)
        # AT_RANDOM was bound and AT_SYSINFO_EHDR cleared at the exec stop, on
        # the initial stack the loader reads; /proc/<pid>/auxv is the kernel's
        # saved copy and still lists the kernel's values. The pointer must be
        # the one bound there.
        if [
            value
            for offset in range(0, len(raw_auxv) - 15, 16)
            for kind, value in [struct.unpack_from("<QQ", raw_auxv, offset)]
            if kind == 25
        ] != [self.exec_stop["random"]]:
            raise MediationUnknown("inherited-auxv-random")
        sysname, _node, release, version, machine = self.namespace.utsname
        self.kernel_facts = {
            "uname": [sysname, release, version, machine],
            "auxv": auxv,
            "limits": [list(row) for row in limits],
            "cpu": _cpu_identity(),
            "memory": _memory_facts(),
        }


def _cpu_list(text: str) -> tuple[int, ...] | None:
    """A kernel CPU list ("0-3,8") as sorted CPU numbers; None if malformed."""

    cpus: set[int] = set()
    for part in text.strip().split(","):
        match = re.fullmatch(r"([0-9]+)(?:-([0-9]+))?", part)
        if match is None:
            return None
        first = int(match.group(1))
        last = int(match.group(2) or first)
        if last < first or last - first > 4096:
            return None
        cpus.update(range(first, last + 1))
    return tuple(sorted(cpus))


def _require_hardware_profile(raw_auxv: bytes) -> None:
    """The reviewed profile has no SME and no MTE (policy.UNSUPPORTED_HWCAP2)."""

    hwcap2 = 0
    for offset in range(0, len(raw_auxv) - 15, 16):
        kind, value = struct.unpack_from("<QQ", raw_auxv, offset)
        if kind == 0:
            break
        if kind == 26:
            hwcap2 = value
    for bit, name in policy.UNSUPPORTED_HWCAP2:
        if hwcap2 & bit:
            raise MediationUnknown(f"unsupported-hardware:{name}")


AT_RANDOM_BYTES = hashlib.sha256(policy.AT_RANDOM_SEED.encode("ascii")).digest()[:16]


def _random_stream(offset: int, count: int) -> bytes:
    """Bytes [offset, offset+count) of the reviewed SHA-256 counter stream."""

    seed = policy.GETRANDOM_SEED.encode("ascii")
    first, last = offset // 32, (offset + count - 1) // 32
    blocks = b"".join(
        hashlib.sha256(seed + index.to_bytes(8, "little")).digest()
        for index in range(first, last + 1)
    )
    start = offset - first * 32
    return blocks[start : start + count]


_FIONREAD = 0x541B
_STOP_POLL_MS = 20
_PTRACE_GETSIGINFO = 0x4202
# Synchronous faults of the child's own instruction (si_code > 0).
_FAULT_SIGNALS = frozenset({4, 5, 7, 8, 11, 31})  # ILL TRAP BUS FPE SEGV SYS
_F_GETPIPE_SZ = 1032
_MAP_GUARD = 0x02 | 0x20 | 0x100000  # MAP_PRIVATE|MAP_ANONYMOUS|MAP_FIXED_NOREPLACE
_PTRACE_CONT = 7
_PTRACE_DETACH = 17
_PTRACE_SYSCALL = 24
_PTRACE_SETOPTIONS = 0x4200
_PTRACE_GETEVENTMSG = 0x4201
_PTRACE_GETREGSET = 0x4204
_PTRACE_SETREGSET = 0x4205
_PTRACE_GET_SYSCALL_INFO = 0x420E
# TRACESYSGOOD | TRACEEXEC | EXITKILL
# TRACESYSGOOD | TRACEEXEC | TRACESECCOMP | EXITKILL
_PTRACE_OPTIONS = 0x1 | 0x10 | 0x80 | 0x100000
_PTRACE_EVENT_SECCOMP = 7
_SYSCALL_SECCOMP = 3
_SECCOMP_STOP = signal.SIGTRAP | _PTRACE_EVENT_SECCOMP << 8
# Seccomp-event stops the stage may take between installing its filter and
# its exec (its interpreter's own calls; its memory is discarded at exec).
_MAX_PRE_EXEC_TRACE_STOPS = 64
_RESULT_RULES = {number: rule for number, _name, rule in policy.KERNEL_RESULT_CHECKED}
_RESULT_FAILURES = {
    rule: frozenset(getattr(errno, name) for name in names)
    for rule, names in policy.KERNEL_RESULT_FAILURES
}
_PTRACE_EVENT_EXEC = 4
_SYSCALL_ENTRY, _SYSCALL_EXIT = 1, 2
_NT_PRSTATUS = 1
_WALL = 0x40000000


def _counter_read_sites(descriptor: int) -> list[tuple[str, int]]:
    """(label, offset) of every 4-aligned counter-reading word of an image."""

    encodings = policy.COUNTER_READ_ENCODINGS
    if any(mask & 0xFFFF0000 != 0xFFFF0000 for _label, mask, _value in encodings):
        raise MediationUnknown("counter-encoding-unsupported")  # pragma: no cover
    # Every mask fixes the two high bytes: they prefilter candidate words, and
    # each candidate's whole word is then tested against every (mask, value).
    pattern = re.compile(
        b"|".join(
            sorted(
                {
                    re.escape(bytes([(value >> 16) & 0xFF, value >> 24]))
                    for _label, _mask, value in encodings
                }
            )
        ),
        re.DOTALL,
    )
    size = os.fstat(descriptor).st_size
    if size > policy.MAX_FILE_BYTES:
        raise MediationUnknown("counter-scan-bound")
    sites = []
    chunk = 4 * 1024 * 1024
    for base in range(0, size, chunk):
        # Exact bytes for every range: a short read or early end of file is
        # Unknown, never a silently unscanned hole.
        want = min(chunk, size - base)
        data = os.pread(descriptor, want, base)
        if len(data) != want:
            raise MediationUnknown("counter-scan-short-read")
        for match in pattern.finditer(data):
            offset = match.start() - 2
            if offset < 0 or offset % 4:
                continue
            (word,) = struct.unpack_from("<I", data, offset)
            for label, mask, value in encodings:
                if word & mask == value:
                    sites.append((label, base + offset))
    if os.pread(descriptor, 1, size):
        raise MediationUnknown("counter-scan-size")
    return sites


def _ptrace(request: int, pid: int, address: int, data: int) -> int:
    libc = _libc()
    libc.ptrace.restype = ctypes.c_long
    result = libc.ptrace(
        ctypes.c_long(request),
        ctypes.c_long(pid),
        ctypes.c_void_p(address),
        ctypes.c_void_p(data),
    )
    if result == -1:
        code = ctypes.get_errno()
        raise OSError(code, os.strerror(code))
    return int(result)


def _wait_traced(process, deadline, listener: int = -1) -> int:
    """The owned child's next wait status, bounded by ``deadline``.

    With a listener, a pending notification first means the child ran on
    without the expected stop: Unknown. An exit is reaped here, so its status
    is handed to ``process`` (never lost to a later poll).
    """

    poller = None
    if listener >= 0:
        poller = select.poll()
        poller.register(listener, select.POLLIN)
    pending = getattr(process, "pending_stop", None)
    if pending is not None:
        # Read earlier by a non-classifying poll: this IS the next status.
        process.pending_stop = None
        return pending
    while True:
        try:
            waited, status = os.waitpid(process.pid, os.WNOHANG | os.WUNTRACED | _WALL)
        except ChildProcessError as exc:
            raise MediationUnknown("exec-stop-missing") from exc
        if waited == process.pid:
            if os.WIFEXITED(status) or os.WIFSIGNALED(status):
                process.returncode = os.waitstatus_to_exitcode(status)
                raise MediationUnknown("exec-stop-missing")
            return status
        if poller is not None and poller.poll(0):
            raise MediationUnknown("exec-stop-missing")
        if _remaining(deadline) <= 0:
            raise MediationUnknown("deadline:exec-stop")
        time.sleep(0.0002)


def _set_exec_options(process, deadline) -> None:
    """At the stage's own SIGSTOP: the exec-event options, then continue."""

    status = _wait_traced(process, deadline)
    if not os.WIFSTOPPED(status) or os.WSTOPSIG(status) != signal.SIGSTOP:
        raise MediationUnknown("exec-stop-prestop")
    try:
        _ptrace(_PTRACE_SETOPTIONS, process.pid, 0, _PTRACE_OPTIONS)
        _ptrace(_PTRACE_CONT, process.pid, 0, 0)
    except OSError as exc:
        raise MediationUnknown("exec-stop-options") from exc


def _get_registers(pid: int) -> list[int]:
    """The ptrace-stopped child's aarch64 user_pt_regs (x0..x30, sp, pc, pstate)."""

    registers = (ctypes.c_uint64 * 34)()
    vector = _IOVec(ctypes.addressof(registers), ctypes.sizeof(registers))
    _ptrace(_PTRACE_GETREGSET, pid, _NT_PRSTATUS, ctypes.addressof(vector))
    if vector.length != ctypes.sizeof(registers):
        raise OSError(errno.EIO, "short register set")
    return [int(value) for value in registers]


def _set_registers(pid: int, values: Sequence[int]) -> None:
    registers = (ctypes.c_uint64 * 34)(*values)
    vector = _IOVec(ctypes.addressof(registers), ctypes.sizeof(registers))
    _ptrace(_PTRACE_SETREGSET, pid, _NT_PRSTATUS, ctypes.addressof(vector))


def _syscall_stop(process, deadline, listener: int = -1) -> tuple[int, ...]:
    """Resume to the next syscall stop; (op, nr-or-0, ip, sp, value, is_error).

    The stop must be a TRACESYSGOOD syscall stop of this child; for an entry
    stop ``value`` holds the first argument and ``is_error`` the second.
    """

    pid = process.pid
    _ptrace(_PTRACE_SYSCALL, pid, 0, 0)
    status = _wait_traced(process, deadline, listener)
    if os.WIFSTOPPED(status) and status >> 8 == _SECCOMP_STOP:
        # An injected result-checked call (KERNEL_RESULT_CHECKED) stops once
        # more between its entry and exit; its exit is classified here.
        _ptrace(_PTRACE_SYSCALL, pid, 0, 0)
        status = _wait_traced(process, deadline, listener)
    if not os.WIFSTOPPED(status) or os.WSTOPSIG(status) != signal.SIGTRAP | 0x80:
        raise MediationUnknown("exec-stop-unexpected-stop")
    buffer = ctypes.create_string_buffer(88)
    _ptrace(_PTRACE_GET_SYSCALL_INFO, pid, 88, ctypes.addressof(buffer))
    op, arch, ip, sp = struct.unpack_from("<B3xIQQ", buffer.raw, 0)
    if arch != policy.AUDIT_ARCH_AARCH64:
        raise MediationUnknown("exec-stop-unexpected-stop")
    if op == _SYSCALL_ENTRY:
        number, first, second = struct.unpack_from("<QQQ", buffer.raw, 24)
        return (op, number, ip, sp, first, second)
    if op == _SYSCALL_EXIT:
        value, is_error = struct.unpack_from("<qB", buffer.raw, 24)
        return (op, 0, ip, sp, value, is_error)
    raise MediationUnknown("exec-stop-unexpected-stop")


def _executable_layout(pid: int) -> list[tuple]:
    """Every /proc/<pid>/maps row as (start, end, perms, offset, dev, ino, label)."""

    rows = []
    for line in _proc_read(f"/proc/{pid}/maps").decode("ascii", "replace").splitlines():
        parts = line.split(None, 5)
        if len(parts) < 5:
            raise MediationUnknown("maps-malformed")
        start, end = (int(value, 16) for value in parts[0].split("-"))
        label = parts[5].strip() if len(parts) == 6 else ""
        rows.append((start, end, parts[1], int(parts[2], 16), *_map_key(parts), label))
    return rows


def _loader_syscall_instruction(
    pid: int, maps: list[tuple], loader: os.stat_result, memfd: int
) -> int:
    """Address of the first ``svc #0`` in the sealed loader's executable mapping."""

    word = struct.pack("<I", policy.EXEC_STOP_SYSCALL_INSTRUCTION)
    for start, end, perms, offset, device, inode, _label in maps:
        if "x" not in perms or (device, inode) != (loader.st_dev, loader.st_ino):
            continue
        data = os.pread(memfd, end - start, offset)
        position = data.find(word)
        while position >= 0 and position % 4:
            position = data.find(word, position + 1)
        if position >= 0:
            address = start + position
            if _read_memory(pid, address, 4) != word:
                raise MediationUnknown("exec-stop-syscall-instruction")
            return address
    raise MediationUnknown("exec-stop-syscall-instruction")


def _inject_syscall(
    process, saved: list[int], svc: int, number: int, arguments, deadline
) -> int:
    """Run one syscall on the stopped child at ``svc``; its result.

    Entry and exit stops are classified (number and first two arguments at
    entry); the caller restores ``saved`` afterwards.
    """

    registers = list(saved)
    for index, value in enumerate(arguments):
        registers[index] = value
    registers[8], registers[32] = number, svc
    _set_registers(process.pid, registers)
    entry = _syscall_stop(process, deadline)
    if (
        entry[0] != _SYSCALL_ENTRY
        or entry[1] != number
        or entry[4:6] != tuple(arguments[:2])
    ):
        raise MediationUnknown("exec-stop-inject-entry")
    exit_ = _syscall_stop(process, deadline)
    if exit_[0] != _SYSCALL_EXIT:
        raise MediationUnknown("exec-stop-inject-exit")
    return exit_[4]


def _inject_munmap(
    process, saved: list[int], svc: int, start: int, length: int, deadline
) -> int:
    """munmap(start, length) on the stopped child."""

    return _inject_syscall(process, saved, svc, 215, [start, length], deadline)


def _inject_guard(
    process, saved: list[int], svc: int, start: int, length: int, deadline
) -> int:
    """An anonymous PROT_NONE MAP_FIXED_NOREPLACE mapping at ``start``."""

    return _inject_syscall(
        process,
        saved,
        svc,
        222,
        [start, length, 0, _MAP_GUARD, 0xFFFFFFFFFFFFFFFF, 0],
        deadline,
    )


def _initial_auxv(pid: int, sp: int) -> list[tuple[int, int, int]]:
    """(slot address, type, value) of each auxv entry on the initial stack."""

    pages: dict[int, bytes] = {}

    def word(address: int) -> int:
        page = address & ~0xFFF
        if page not in pages:
            if len(pages) >= policy.EXEC_STOP_MAX_STACK_PAGES:
                raise MediationUnknown("exec-stop-stack-bound")
            pages[page] = _read_memory(pid, page, 4096)
        return struct.unpack_from("<Q", pages[page], address - page)[0]

    argc = word(sp)
    if argc > policy.EXEC_STOP_MAX_ARGUMENTS:
        raise MediationUnknown("exec-stop-stack-bound")
    cursor = sp + 8 + 8 * argc
    if word(cursor) != 0:
        raise MediationUnknown("exec-stop-stack-shape")
    cursor += 8
    for _index in range(policy.EXEC_STOP_MAX_ENVIRONMENT + 1):
        cursor += 8
        if word(cursor - 8) == 0:
            break
    else:
        raise MediationUnknown("exec-stop-stack-bound")
    entries = []
    for _index in range(policy.EXEC_STOP_MAX_AUXV + 1):
        kind, value = word(cursor), word(cursor + 8)
        if kind == 0:
            return entries
        entries.append((cursor, kind, value))
        cursor += 16
    raise MediationUnknown("exec-stop-stack-bound")


def _clear_auxv_entry(pid: int, slot: int) -> None:
    """Rewrite one initial-stack auxv entry to (AT_IGNORE, 0)."""

    _write_memory(pid, slot, struct.pack("<QQ", policy.AT_IGNORE, 0))


_NT_ARM_SVE = 0x405
_NT_ARM_PACA_KEYS = 0x407
_NT_ARM_PACG_KEYS = 0x408


def _get_regset(pid: int, note: int, size: int) -> bytes:
    buffer = ctypes.create_string_buffer(size)
    vector = _IOVec(ctypes.addressof(buffer), size)
    _ptrace(_PTRACE_GETREGSET, pid, note, ctypes.addressof(vector))
    return buffer.raw[: vector.length]


def _set_regset(pid: int, note: int, data: bytes) -> None:
    buffer = ctypes.create_string_buffer(data, len(data))
    vector = _IOVec(ctypes.addressof(buffer), len(data))
    _ptrace(_PTRACE_SETREGSET, pid, note, ctypes.addressof(vector))


def _pac_key(name: str) -> bytes:
    return hashlib.sha256(f"{policy.PAC_KEY_SEED}:{name}".encode("ascii")).digest()[:16]


PAC_ADDRESS_KEYS = b"".join(_pac_key(name) for name in ("ia", "ib", "da", "db"))
PAC_GENERIC_KEY = _pac_key("ga")


def _bind_hardware_state(pid: int, hwcap: int) -> dict[str, int]:
    """At the exec stop: the reviewed PAC keys and the SVE vector length.

    With HWCAP_PACA/HWCAP_PACG the child's per-exec random keys are replaced
    by the reviewed keys and read back; with HWCAP_SVE its vector length must
    be ``SVE_VECTOR_LENGTH_BYTES`` (set by the stage for this exec). Anything
    else is Unknown (``policy.HARDWARE_INPUTS``).
    """

    bound = {"pac": 0, "sve_vl": 0}
    try:
        if hwcap & policy.HWCAP_PACA:
            _set_regset(pid, _NT_ARM_PACA_KEYS, PAC_ADDRESS_KEYS)
            if _get_regset(pid, _NT_ARM_PACA_KEYS, 64) != PAC_ADDRESS_KEYS:
                raise MediationUnknown("exec-stop-pac-unbound")
            bound["pac"] |= 1
        if hwcap & policy.HWCAP_PACG:
            _set_regset(pid, _NT_ARM_PACG_KEYS, PAC_GENERIC_KEY)
            if _get_regset(pid, _NT_ARM_PACG_KEYS, 16) != PAC_GENERIC_KEY:
                raise MediationUnknown("exec-stop-pac-unbound")
            bound["pac"] |= 2
        if hwcap & policy.HWCAP_SVE:
            header = _get_regset(pid, _NT_ARM_SVE, 16)
            if len(header) < 10:
                raise MediationUnknown("exec-stop-sve-vector-length")
            (length,) = struct.unpack_from("<H", header, 8)
            if length != policy.SVE_VECTOR_LENGTH_BYTES:
                raise MediationUnknown("exec-stop-sve-vector-length")
            bound["sve_vl"] = length
    except OSError as exc:
        raise MediationUnknown("exec-stop-hardware-unbound") from exc
    return bound


def _bind_at_random(pid: int, pointer: int) -> None:
    """Write AT_RANDOM_BYTES over the child's 16 AT_RANDOM bytes."""

    if not pointer:
        raise MediationUnknown("exec-stop-auxv-random")
    _write_memory(pid, pointer, AT_RANDOM_BYTES)


def _cpu_registers(pattern: str) -> dict[int, str]:
    """CPU number -> one identification register value; else Unknown."""

    import glob

    paths = glob.glob(pattern)
    if not paths or len(paths) > 4096:
        raise MediationUnknown("cpu-identity-unavailable")
    values = {}
    for path in paths:
        match = re.search(r"/cpu([0-9]+)/regs/", path)
        try:
            value = _proc_read(path, 64).strip().decode("ascii")
        except (OSError, UnicodeDecodeError) as exc:
            raise MediationUnknown("cpu-identity-unavailable") from exc
        if match is None or not re.fullmatch(r"0x[0-9a-f]{16}", value):
            raise MediationUnknown("cpu-identity-unavailable")
        values[int(match.group(1))] = value
    return values


def _cpu_affinity() -> tuple[str, tuple[int, ...]]:
    """(MIDR class, its CPUs) under ``policy.CPU_AFFINITY_RULE``."""

    midr = _cpu_registers(policy.CPU_IDENTITY_GLOB)
    counts: dict[str, int] = {}
    for value in midr.values():
        counts[value] = counts.get(value, 0) + 1
    chosen = sorted(counts, key=lambda value: (-counts[value], value))[0]
    return chosen, tuple(sorted(cpu for cpu, value in midr.items() if value == chosen))


def _cpu_identity() -> list[str]:
    """The bound CPU facts (a host fact); else Unknown.

    Every CPU's MIDR_EL1 (sorted), every CPU's REVIDR_EL1 (sorted), the
    affinity class the child is pinned to, and the boot parameters' digest:
    together with uname and the HWCAPs they fix what a child can read from
    the emulated identification registers (``policy.HARDWARE_INPUTS``).
    """

    midr = _cpu_registers(policy.CPU_IDENTITY_GLOB)
    revidr = _cpu_registers(policy.CPU_REVISION_GLOB)
    chosen, cpus = _cpu_affinity()
    try:
        boot = _proc_read(policy.BOOT_PARAMETERS_PATH, 65536)
    except OSError as exc:
        raise MediationUnknown("cpu-identity-unavailable") from exc
    return [
        *sorted(midr.values()),
        *(f"revidr:{value}" for value in sorted(revidr.values())),
        f"affinity:{chosen}:{','.join(str(cpu) for cpu in cpus)}",
        "boot:sha256:" + hashlib.sha256(boot).hexdigest(),
    ]


def _elf_dynamic_symbol(read, name: str) -> int | None:
    """st_value of a named .dynsym symbol of a little-endian ELF64; bounded."""

    header = read(0, 64)
    if len(header) < 64 or header[:4] != b"\x7fELF" or header[4] != 2 or header[5] != 1:
        return None
    (shoff,) = struct.unpack_from("<Q", header, 0x28)
    entsize, count = struct.unpack_from("<HH", header, 0x3A)
    if entsize < 64 or not 0 < count <= 1024:
        return None
    sections = read(shoff, entsize * count)
    if len(sections) != entsize * count:
        return None
    rows = [
        struct.unpack_from("<IIQQQQIIQQ", sections, index * entsize)
        for index in range(count)
    ]
    for _name, kind, _f, _a, offset, size, link, _i, _al, symsize in rows:
        if kind != 11 or symsize != 24 or not 0 < size <= 4 * 1024 * 1024:
            continue
        if not 0 <= link < count:
            return None
        strtab = rows[link]
        strings = read(strtab[4], min(strtab[5], 4 * 1024 * 1024))
        table = read(offset, size)
        wanted = name.encode("ascii")
        for index in range(len(table) // 24):
            st_name, _info, _other, _shndx, value, _size = struct.unpack_from(
                "<IBBHQQ", table, index * 24
            )
            end = strings.find(b"\0", st_name)
            if end >= 0 and strings[st_name:end] == wanted:
                return value
        return None
    return None


def _limits_table(raw: bytes) -> tuple[tuple[str, str, str, str], ...]:
    """``/proc/<pid>/limits`` as (name, soft, hard, units) rows; else Unknown."""

    try:
        lines = raw.decode("ascii").splitlines()
    except UnicodeDecodeError as exc:
        raise MediationUnknown("inherited-limits-unreadable") from exc
    if not lines or not lines[0].startswith("Limit"):
        raise MediationUnknown("inherited-limits-unreadable")
    rows = []
    for line in lines[1:]:
        name = line[:26].strip()
        values = line[26:].split()
        if not name or len(values) not in {2, 3}:
            raise MediationUnknown("inherited-limits-unreadable")
        rows.append((name, values[0], values[1], values[2] if len(values) == 3 else ""))
    return tuple(rows)


def _auxv_facts(pid: int, raw: bytes) -> list[list[object]]:
    """The reviewed, bound auxv entries; AT_PLATFORM strings are dereferenced.

    Process-specific values (addresses, AT_RANDOM) are skipped, never bound.
    Any unreviewed type, a malformed vector or AT_SECURE != 0 is Unknown.
    """

    bound = dict(policy.AUXV_BOUND)
    strings = dict(policy.AUXV_BOUND_STRINGS)
    skipped = dict(policy.AUXV_PROCESS_SPECIFIC)
    if len(raw) % 16:
        raise MediationUnknown("inherited-auxv-malformed")
    facts: list[list[object]] = []
    seen = set()
    terminated = False
    for offset in range(0, len(raw), 16):
        kind, value = struct.unpack_from("<QQ", raw, offset)
        if terminated:
            if kind or value:
                raise MediationUnknown("inherited-auxv-malformed")
            continue
        if kind == 0:
            terminated = True
            continue
        if kind in seen:
            raise MediationUnknown(f"inherited-auxv-duplicate:{kind}")
        seen.add(kind)
        if kind in bound:
            if kind == 23 and value != 0:
                raise MediationUnknown("inherited-auxv-secure")
            facts.append([bound[kind], value])
        elif kind in strings:
            facts.append([strings[kind], _auxv_string(pid, value)])
        elif kind not in skipped:
            raise MediationUnknown(f"inherited-auxv-unreviewed:{kind}")
    if not terminated:
        raise MediationUnknown("inherited-auxv-malformed")
    return sorted(facts, key=lambda item: str(item[0]))


def _auxv_string(pid: int, address: int) -> str:
    """A bounded NUL-terminated string read from the child (never the pointer)."""

    limit = policy.MAX_AUXV_STRING_BYTES
    try:
        raw = _read_memory(pid, address, limit + 1)
    except OSError:
        # A string near the end of a mapping: read up to the page boundary.
        page = 4096 - (address % 4096)
        try:
            raw = _read_memory(pid, address, min(limit + 1, page))
        except OSError as exc:
            raise MediationUnknown("inherited-auxv-string") from exc
    end = raw.find(b"\0")
    if end < 0 or end > limit:
        raise MediationUnknown("inherited-auxv-string")
    try:
        return raw[:end].decode("ascii")
    except UnicodeDecodeError as exc:
        raise MediationUnknown("inherited-auxv-string") from exc


def kernel_inputs_identity(facts: Mapping[str, object]) -> str:
    """The bound kernel inputs of one child: uname, reviewed auxv, limits table.

    A pure function of the facts, so a consumer can compute it from its own
    reading; changing any bound input changes it. Unbound kernel inputs
    (``policy.UNBOUND_KERNEL_INPUTS``) are not in it and stay a residual.
    """

    if set(facts) != {"uname", "auxv", "limits", "cpu", "memory"}:
        raise ValueError("kernel-input facts are uname, auxv, limits, cpu, memory")
    return canonical_identity(
        {
            "schema": "literate-ai/native-mediation-kernel-inputs@4",
            "uname": list(facts["uname"]),
            "auxv": [list(item) for item in facts["auxv"]],
            "limits": [list(item) for item in facts["limits"]],
            "cpu": list(facts["cpu"]),
            "memory": [list(item) for item in facts["memory"]],
        }
    ).uri


def _memory_facts() -> list[list[object]]:
    """The bound allocation-failure facts (``policy.MEMORY_FACTS``); else Unknown.

    Overcommit modes other than ``policy.OVERCOMMIT_MODES`` make an anonymous
    mapping's failure depend on every process's commit: Unknown.
    """

    facts: list[list[object]] = []
    meminfo: dict[str, str] = {}
    try:
        for line in _proc_read("/proc/meminfo", 65536).decode("ascii").splitlines():
            name, _sep, value = line.partition(":")
            meminfo[name.strip()] = value.strip()
        for name, path in policy.MEMORY_FACTS:
            if path == "/proc/meminfo":
                value = meminfo[name]
                if not value.endswith(" kB"):
                    raise ValueError(name)
                facts.append([name, int(value[:-3])])
            else:
                facts.append([name, int(_proc_read(path, 64).strip())])
    except (OSError, KeyError, ValueError, UnicodeDecodeError) as exc:
        raise MediationUnknown("memory-facts") from exc
    if dict(facts)["overcommit_memory"] not in policy.OVERCOMMIT_MODES:
        raise MediationUnknown("overcommit-mode")
    return facts


def elf_interpreter(data: bytes) -> str | None:
    """PT_INTERP of a little-endian ELF64 image held as bytes."""

    def read(offset: int, size: int) -> bytes:
        return data[offset : offset + size]

    return _elf_interpreter(read)


def elf_interpreter_of_descriptor(descriptor: int) -> str | None:
    """PT_INTERP read through a held descriptor (bounded reads)."""

    return _elf_interpreter(lambda offset, size: os.pread(descriptor, size, offset))


def _elf_interpreter(read) -> str | None:
    header = read(0, 64)
    if len(header) < 64 or header[:4] != b"\x7fELF" or header[4] != 2 or header[5] != 1:
        return None
    (phoff,) = struct.unpack_from("<Q", header, 0x20)
    entry_size, count = struct.unpack_from("<HH", header, 0x36)
    if entry_size < 56 or count > 256:
        return None
    table = read(phoff, entry_size * count)
    if len(table) != entry_size * count:
        return None
    for index in range(count):
        kind, _flags, offset, _vaddr, _paddr, size = struct.unpack_from(
            "<IIQQQQ", table, index * entry_size
        )
        if kind == 3:
            if not 0 < size <= policy.MAX_PATH_BYTES:
                return None
            raw = read(offset, size)
            if len(raw) != size:
                return None
            path = raw.split(b"\0", 1)[0].decode("utf-8", "surrogateescape")
            return path if path.startswith("/") else None
    return None


def _unknown_run(reason: str, namespace: BoundNamespace | None) -> MediatedRun:
    return MediatedRun(
        refusals=(reason,),
        returncode=None,
        stdout=b"",
        stderr=b"",
        notifications=0,
        counts=(),
        journal=(),
        namespace_identity=None if namespace is None else namespace.identity,
        policy_identity=mediation_policy_identity(),
        launch_identity=None,
        kernel_inputs=(),
    )


def _map_key(parts: Sequence[str]) -> tuple[int, int]:
    """(device, inode) of one ``/proc/<pid>/maps`` row; malformed is Unknown."""

    try:
        major, minor = parts[3].split(":")
        return os.makedev(int(major, 16), int(minor, 16)), int(parts[4])
    except (IndexError, ValueError) as exc:
        raise MediationUnknown("maps-malformed") from exc


# ---------------------------------------------------------------------------
# Incremental mediated child, original live authority (S4d-2)
# ---------------------------------------------------------------------------
#
# Lifetime (one process, one thread; nothing below is serializable):
#
#   MediationAuthority(namespace)        outer owner; owns the bound namespace
#   |  MediatedChild.launch(...)         the child, its pipes, pidfd, listener
#   |  |  read_line / write_frame ...    logical frames, ONE tightening deadline
#   |  |  finish(projection=P)           child reaped, launch handles retired,
#   |  |                                 sealed objects re-verified
#   |  '-> (MediatedRun, MediationWitness bound to child, transcript, P)
#   |  ... caller's later local checks, still inside the authority ...
#   '- authority.close()                 outermost finally: every witness is
#                                        retired, the namespace is closed
#
# A witness is live only while its authority is open, only in the issuing
# process and thread, and only if it is the exact object the authority
# registered. A copy, a forgery, a witness from another authority, one used
# after close or in a forked process is never live, and a closed authority
# never issues again: nothing is resurrected. Liveness closes no residual.

_PRIVATE = object()
_STDIN_PAYLOAD, _STDIN_EXCHANGE = policy.STDIN_MODES


def _not_serializable(self, *_args):
    raise TypeError(f"{type(self).__name__} is a live owner and cannot be copied")


class MediationWitness:
    """Issued only by ``MediatedChild.finish`` under a ``MediationAuthority``.

    It records the identities of one exact clean child (policy, namespace,
    launch, kernel inputs, stdin transcript) and the caller's canonical subject
    projection. It is evidence only for ``authority.verify`` and
    ``authority.closed_residuals`` in the issuing process and thread while the
    authority is open; it closes nothing by itself.
    """

    __slots__ = (
        "_authority",
        "_nonce",
        "_owner",
        "_child",
        "_projection",
        "_identities",
        "_retired",
    )

    def __init__(self, token, authority, child, projection, identities) -> None:
        if token is not _PRIVATE:
            raise TypeError("a mediation witness is issued only by its child")
        self._authority = authority
        self._nonce = secrets.token_bytes(32)
        self._owner = _owner_key()
        self._child = child
        self._projection = projection
        self._identities = dict(identities)
        self._retired = False

    __reduce__ = __reduce_ex__ = __copy__ = __deepcopy__ = _not_serializable

    @property
    def identities(self) -> dict[str, str | None]:
        return dict(self._identities)

    @property
    def projection(self) -> str:
        return self._projection

    def is_live(self) -> bool:
        authority = self._authority
        return (
            type(authority) is MediationAuthority
            and not self._retired
            and authority._live()
            and authority._issued.get(self._nonce) is self
            and _same_owner(self._owner, authority._owner)
            and _is_owner(self._owner)
        )

    def __repr__(self) -> str:
        state = "live" if self.is_live() else "retired"
        return f"MediationWitness({state})"


def _enforced_profile(supervisor, stdin_drained: bool) -> str | None:
    """The enforced-profile record of one clean child, or None.

    Present only when every binding the kernel-inputs closure relies on was
    actually made for this child (``policy.KERNEL_INPUTS_CLOSURE``).
    """

    stop = supervisor.exec_stop
    facts = supervisor.kernel_facts
    if (
        stop is None
        or not {"random", "unmapped", "pac", "sve_vl"} <= set(stop)
        or facts is None
        or not any(str(item).startswith("affinity:") for item in facts["cpu"])
        or not supervisor.state_checked
        or not supervisor.at_random_bound
        or supervisor.traced is not None
        or supervisor.pending_map is not None
        or not stdin_drained
        or supervisor.refusals
    ):
        return None
    return canonical_identity(
        {
            "schema": policy.KERNEL_INPUTS_CLOSURE_SCHEMA,
            "exec_stop": {key: stop[key] for key in sorted(stop) if key != "random"},
            "kernel_inputs": kernel_inputs_identity(facts),
            "results_checked": supervisor.traced_results,
        }
    ).uri


class MediationAuthority:
    """The explicit outer owner of one bound namespace and its witnesses.

    Open it in the outermost frame that needs the decision and close it in that
    frame's ``finally``. Children launched under it may exit and be retired;
    the sealed namespace and the witness registry stay owned here until
    ``close``. A child's own cleanup never closes the namespace.
    """

    __slots__ = ("_namespace", "_owner", "_issued", "_closed")

    def __init__(self, namespace: BoundNamespace) -> None:
        if type(namespace) is not BoundNamespace:
            raise TypeError("a mediation authority owns a bound namespace")
        namespace.require_open()
        if not namespace.owned_here:
            raise MediationUnknown("authority-foreign-namespace")
        self._namespace = namespace
        self._owner = _owner_key()
        self._issued: dict[bytes, MediationWitness] = {}
        self._closed = False

    __reduce__ = __reduce_ex__ = __copy__ = __deepcopy__ = _not_serializable

    def _live(self) -> bool:
        return (
            not self._closed and not self._namespace.closed and _is_owner(self._owner)
        )

    def require_owner(self) -> None:
        if not self._live():
            raise MediationUnknown("authority-not-live")

    @property
    def namespace(self) -> BoundNamespace:
        self.require_owner()
        return self._namespace

    @property
    def closed(self) -> bool:
        return self._closed

    def _issue(self, child, projection: str, identities) -> MediationWitness:
        self.require_owner()
        witness = MediationWitness(_PRIVATE, self, child, projection, identities)
        if witness._nonce in self._issued:  # pragma: no cover - 256 random bits
            raise MediationUnknown("witness-nonce-collision")
        self._issued[witness._nonce] = witness
        return witness

    def verify(self, witness: object, projection: str) -> bool:
        """True only for a live witness THIS authority issued for ``projection``."""

        return (
            type(witness) is MediationWitness
            and witness._authority is self
            and witness.is_live()
            and type(projection) is str
            and witness._projection == projection
        )

    def closed_residuals(self, witness: object, projection: str) -> tuple[str, ...]:
        """The residuals the reviewed mediated-only closure removes, or ().

        Only from a live witness THIS authority issued for ``projection`` whose
        identities meet ``policy.KERNEL_INPUTS_CLOSURE``. A ``MediatedRun``,
        a subject, a copied or retired witness, or any other object closes
        nothing.
        """

        if not self.verify(witness, projection):
            return ()
        identities = witness._identities
        if (
            identities.get("policy") != mediation_policy_identity()
            or not identities.get("kernel_inputs")
            or not identities.get("enforced_profile")
            or policy.UNBOUND_KERNEL_INPUTS
        ):
            return ()
        return (policy.KERNEL_INPUTS_RESIDUAL,)

    def _owner_call(self) -> bool:
        return _is_owner(self._owner)

    def retire(self, witness: object) -> bool:
        """Retire one witness this authority issued; only its owner may.

        A call from another thread or a forked process changes nothing and
        returns False, as does a witness that is not this authority's.
        """

        if (
            not self._owner_call()
            or type(witness) is not MediationWitness
            or witness._authority is not self
            or witness._retired
        ):
            return False
        witness._retired = True
        if self._issued.get(witness._nonce) is witness:
            del self._issued[witness._nonce]
        return True

    def close(self) -> bool:
        """Retire every witness, then close the namespace, exactly once.

        Only the owning process and thread may close: a call from another
        thread or a forked process leaves the authority, its issued witnesses
        and the namespace intact and returns False. Returns True only for the
        one call that closed it.
        """

        if self._closed or not self._owner_call():
            return False
        self._closed = True
        issued, self._issued = self._issued, {}
        for witness in issued.values():
            witness._retired = True
        self._namespace.close()
        return True

    def __enter__(self) -> MediationAuthority:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()


class MediatedChild:
    """One mediated child, driven step by step by its owner (S4d-2).

    Only ``launch`` creates one (or returns an Unknown ``MediatedRun`` when no
    child was started). Every method runs in the launching process and thread,
    checks the ONE ``MediationDeadline`` before and after, and answers the
    child's notifications while it waits. ``read_line`` and ``write_frame``
    move LOGICAL lines and frames; transport chunking is never bound. Caps are
    checked before any allocation, copy or hash. Any refusal is sticky: the
    child can no longer yield a witness. ``finish`` reaps the child, retires
    its launch handles (never the namespace) and re-verifies every held object.
    """

    def __init__(self, token) -> None:
        if token is not _PRIVATE:
            raise TypeError("a mediated child is created only by launch")

    __reduce__ = __reduce_ex__ = __copy__ = __deepcopy__ = _not_serializable

    # -- launch ----------------------------------------------------------------

    @classmethod
    def launch(
        cls,
        namespace: BoundNamespace,
        *,
        executable: str,
        arguments: Sequence[str],
        environment: Mapping[str, str],
        deadline,
        stage_python: str,
        stdin: object = b"",
        exchange: bool = False,
        discover: bool = False,
        authority: MediationAuthority | None = None,
    ) -> MediatedChild | MediatedRun:
        from literate_ai.adapters._processes import (
            create_process_tree_ownership,
            terminate_process_tree,
        )

        if not isinstance(deadline, MediationDeadline):
            deadline = MediationDeadline(deadline)
        if namespace.closed:
            # Before any feature probe or descriptor use: retired handles are gone.
            return _unknown_run("namespace-closed", None)
        if authority is not None and (
            type(authority) is not MediationAuthority
            or not authority._live()
            or authority._namespace is not namespace
        ):
            return _unknown_run("authority-not-live", namespace)
        if deadline.expired():
            return _unknown_run("deadline:entry", namespace)
        support = mediation_support(stage_python=stage_python, deadline=deadline)
        if not support.supported:
            return _unknown_run(f"unsupported:{support.reason}", namespace)
        if deadline.expired():
            return _unknown_run("deadline:support", namespace)
        try:
            program, interpreter_key, loader = _resolve_launch(namespace, executable)
        except MediationUnknown as exc:
            return _unknown_run(exc.reason, namespace)
        if deadline.expired():
            return _unknown_run("deadline:resolve", namespace)
        if exchange:
            if stdin is not None:
                return _unknown_run("stdin-mode", namespace)
            mode = _STDIN_EXCHANGE
            stdin_document: dict[str, object] = {"mode": mode}
            payload = b""
        else:
            # Strict bytes only, as annotated: no conversion or copy of a
            # mutable buffer, and the byte cap applies before any hashing.
            if type(stdin) is not bytes:
                return _unknown_run("stdin-type", namespace)
            if len(stdin) > policy.MAX_STDIN_BYTES:
                return _unknown_run("stdin-bound", namespace)
            if deadline.expired():
                return _unknown_run("deadline:stdin", namespace)
            mode = _STDIN_PAYLOAD
            payload = stdin
            stdin_document = {
                "mode": mode,
                "size": len(stdin),
                "digest": "sha256:" + hashlib.sha256(stdin).hexdigest(),
            }
        try:
            argv, env, launch_identity = _launch_identity(
                namespace,
                program,
                interpreter_key,
                loader,
                executable=executable,
                arguments=arguments,
                environment=environment,
                stdin_document=stdin_document,
            )
        except MediationUnknown as exc:
            return _unknown_run(exc.reason, namespace)
        spec = json.dumps(
            {
                "exec": loader.memfd,
                "cwd": namespace.entries[namespace.cwd].dirfd,
                "argv": argv,
                "env": env,
                "limits": [
                    [number, soft, hard]
                    for number, _name, _label, soft, hard in policy.RESOURCE_LIMITS
                ],
                "personality": policy.CHILD_PERSONALITY,
                "cpus": list(_cpu_affinity()[1]),
                "sve_vl": policy.SVE_VECTOR_LENGTH_BYTES,
                "filter": filter_bytes(mediation_filter_program()).hex(),
                "flags": _FILTER_FLAGS,
            }
        )
        if deadline.expired():
            # Validation, hashing and spec construction consumed the budget.
            return _unknown_run("deadline:prepare", namespace)
        child = cls(_PRIVATE)
        child._namespace = namespace
        child._authority = authority
        child._deadline = deadline
        child._mode = mode
        child._discover = discover
        child._launch_identity = launch_identity
        child._executable = executable
        child._loader = loader
        child._owner = _owner_key()
        child._terminate = terminate_process_tree
        child._ownership = child._process = child._supervisor = None
        child._pidfd = child._listener = -1
        child._stdout = bytearray()
        child._stderr = bytearray()
        child._consumed = 0
        child._frames: list[tuple[str, int, str]] = []
        child._stdin_total = 0
        child._eof = False
        child._streams: dict[int, tuple[bytearray, int, str]] = {}
        child._listening = False
        child._waker = None
        child._finished = False
        child._early: list[str] = []
        try:
            deadline.require("launch")
            child._ownership = create_process_tree_ownership()
            deadline.require("launch")
            child._process = _TracedPopen(
                [stage_python, "-I", "-S", "-c", _STAGE, spec],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                pass_fds=(loader.memfd, namespace.entries[namespace.cwd].dirfd),
                env={},
                close_fds=True,
                **child._ownership.popen_options,
            )
            child._ownership.bind(child._process.pid)
            child._pidfd = os.pidfd_open(child._process.pid)
            _set_exec_options(child._process, deadline)
            child._listener = _acquire_listener(
                child._process, child._pidfd, _STAGE_LISTENER, deadline
            )
            if child._listener < 0:
                child._early.append("bootstrap-listener")
                return child._abandon()
            child._start_service(payload)
        except (OSError, MediationUnknown) as exc:
            reason = (
                f"launch-error:{exc.errno}" if isinstance(exc, OSError) else exc.reason
            )
            child._early.append(reason)
            return child._abandon()
        except BaseException:
            child._retire(preserve=True)
            raise
        return child

    def _start_service(self, payload: bytes) -> None:
        process = self._process
        self._supervisor = _Supervisor(
            namespace=self._namespace,
            process=process,
            pidfd=self._pidfd,
            listener=self._listener,
            exec_memfd=self._loader.memfd,
            deadline=self._deadline,
            discover=self._discover,
            pipes={
                0: os.fstat(process.stdin.fileno()).st_ino,
                1: os.fstat(process.stdout.fileno()).st_ino,
                2: os.fstat(process.stderr.fileno()).st_ino,
            },
            loader_key=self._loader.path,
        )
        process.on_stop = self._supervisor.on_stop
        self._poller = select.poll()
        self._waker = _StopWaker(process.pid)
        self._poller.register(self._waker.reader, select.POLLIN)
        self._streams = {
            process.stdout.fileno(): (
                self._stdout,
                policy.MAX_STDOUT_BYTES,
                "stdout-bound",
            ),
            process.stderr.fileno(): (
                self._stderr,
                policy.MAX_STDERR_BYTES,
                "stderr-bound",
            ),
        }
        for descriptor in self._streams:
            os.set_blocking(descriptor, False)
            self._poller.register(descriptor, select.POLLIN)
        self._poller.register(self._listener, select.POLLIN)
        self._listening = True
        self._writer = process.stdin.fileno()
        os.set_blocking(self._writer, False)
        if fcntl.fcntl(self._writer, _F_GETPIPE_SZ) < policy.STDIN_DELIVERY_CHUNK:
            raise MediationUnknown("stdin-pipe-capacity")
        if self._mode == _STDIN_PAYLOAD:
            # One frame, end of file decided up front; bytes enter the pipe only
            # in answer to the child's reads (STDIN_DELIVERY).
            if payload:
                self._supervisor.stdin_frames.append(payload)
            self._supervisor.stdin_closed = True
            self._eof = True

    def _abandon(self) -> MediatedRun:
        """Launch failed after resources were taken: retire them, Unknown."""

        self._finished = True
        self._retire(preserve=False)
        return MediatedRun(
            refusals=tuple(dict.fromkeys(self._early)),
            returncode=None,
            stdout=b"",
            stderr=b"",
            notifications=0,
            counts=(),
            journal=(),
            namespace_identity=self._namespace.identity,
            policy_identity=mediation_policy_identity(),
            launch_identity=self._launch_identity,
            kernel_inputs=(),
        )

    # -- ownership and state ---------------------------------------------------

    def _require_owner(self) -> None:
        if not _is_owner(self._owner):
            raise MediationUnknown("child-foreign-owner")

    def _require_active(self, phase: str) -> None:
        self._require_owner()
        if self._finished:
            raise MediationUnknown("child-finished")
        if self._supervisor.fatal:
            raise MediationUnknown("child-refused")
        self._deadline.require(phase)

    def _fail(self, reason: str) -> MediationUnknown:
        self._supervisor.refuse(reason, fatal=True)
        return MediationUnknown(reason)

    @property
    def pid(self) -> int:
        return self._process.pid

    @property
    def namespace(self) -> BoundNamespace:
        return self._namespace

    @property
    def deadline(self) -> MediationDeadline:
        return self._deadline

    @property
    def launch_identity(self) -> str:
        return self._launch_identity

    @property
    def loader_key(self) -> str:
        return self._loader.path

    @property
    def executable_key(self) -> str:
        return self._executable

    @property
    def executable_images(self) -> tuple[str, ...]:
        """Every image key ever mapped executable, in first-mapping order."""

        return tuple(self._supervisor.executable_images)

    @property
    def kernel_inputs_identity(self) -> str | None:
        facts = self._supervisor.kernel_facts
        return None if facts is None else kernel_inputs_identity(facts)

    @property
    def refusals(self) -> tuple[str, ...]:
        return tuple(self._supervisor.refusals)

    def transcript_identity(self) -> str:
        return canonical_identity(
            {
                "mode": self._mode,
                "frames": [list(frame) for frame in self._frames],
                "eof": self._eof,
            }
        ).uri

    # -- the service loop ------------------------------------------------------

    def _satisfied(self, want: str, limit: int) -> bool:
        if want == "line":
            if self._stdout.find(b"\n", self._consumed) >= 0:
                return True
            if len(self._stdout) - self._consumed > limit:
                raise self._fail("line-bound")
            if self._process.stdout.fileno() not in self._streams:
                raise self._fail("stdout-closed-early")
            return False
        # "exit": the child's listener and both streams have closed.
        return not self._listening and not self._streams

    def _service(self, want: str, limit: int = 0) -> None:
        """Answer notifications and move stdio until the OWNED predicate holds.

        ``want`` names one internal protocol predicate (a complete line, the
        pending frame written, or the child gone); no caller callback runs.
        """

        supervisor = self._supervisor
        while not self._satisfied(want, limit):
            if supervisor.fatal:
                raise MediationUnknown("child-refused")
            remaining = self._deadline.remaining()
            if remaining <= 0:
                supervisor.refuse("deadline:serve", fatal=True)
                raise MediationUnknown("deadline:serve")
            if not (self._listening or self._streams):
                raise self._fail(f"{want}-unreachable")
            # A signal-delivery stop produces no descriptor event: look at the
            # child's wait status at least every _STOP_POLL_MS.
            timeout = min(max(int(remaining * 1000), 1), _STOP_POLL_MS)
            woken = False
            for descriptor, event in self._poller.poll(timeout):
                if supervisor.fatal:
                    break
                if descriptor == self._listener:
                    self._on_listener(event)
                elif descriptor in self._streams:
                    self._on_readable(descriptor)
                elif self._waker is not None and descriptor == self._waker.reader:
                    woken = True
            self._process.poll()
            if woken:
                self._waker.acknowledge()
        self._deadline.require("serve")

    def _on_listener(self, event: int) -> None:
        if event & select.POLLIN:
            buffer = bytearray(_NOTIF.size)
            try:
                fcntl.ioctl(self._listener, _IOCTL_RECV, buffer, True)
            except OSError as exc:
                if exc.errno in {errno.ENOENT, errno.EINTR}:
                    return
                self._supervisor.refuse("receive-failed", str(exc.errno), fatal=True)
                return
            self._supervisor.handle(_NOTIF.unpack(bytes(buffer)))
        elif event & (select.POLLHUP | select.POLLERR):
            self._poller.unregister(self._listener)
            self._listening = False

    def _on_readable(self, descriptor: int) -> None:
        sink, cap, reason = self._streams[descriptor]
        room = cap - len(sink)
        try:
            # Never more than one byte past the cumulative cap is allocated.
            chunk = os.read(descriptor, min(65536, room + 1))
        except BlockingIOError:
            return
        if not chunk:
            self._poller.unregister(descriptor)
            del self._streams[descriptor]
            return
        if len(chunk) > room:
            raise self._fail(reason)
        sink += chunk

    # -- the logical protocol --------------------------------------------------

    def read_line(self, limit: int) -> bytes:
        """The next complete stdout line (without ``\\n``), at most ``limit`` bytes."""

        if type(limit) is not int or limit <= 0:
            raise ValueError("line limit must be a positive integer")
        self._require_active("read")
        self._service("line", limit)
        end = self._stdout.find(b"\n", self._consumed)
        if end - self._consumed > limit:
            raise self._fail("line-bound")
        line = bytes(self._stdout[self._consumed : end])
        self._consumed = end + 1
        self._deadline.require("read")
        return line

    def write_frame(self, kind: str, data: bytes) -> None:
        """Deliver one whole LOGICAL frame; it is bound only once fully written."""

        self._require_active("write")
        if self._mode != _STDIN_EXCHANGE:
            raise self._fail("stdin-mode")
        if kind not in policy.EXCHANGE_FRAME_KINDS:
            raise self._fail("stdin-frame-kind")
        # Strict bytes BEFORE any length, copy or hash of the caller's object.
        if type(data) is not bytes:
            raise self._fail("stdin-type")
        if self._eof:
            raise self._fail("stdin-closed")
        if len(self._frames) >= policy.MAX_EXCHANGE_FRAMES:
            raise self._fail("stdin-frames")
        if not data:
            raise self._fail("stdin-empty-frame")
        if self._stdin_total + len(data) > policy.MAX_STDIN_BYTES:
            raise self._fail("stdin-bound")
        digest = "sha256:" + hashlib.sha256(data).hexdigest()
        self._deadline.require("write")
        # Bound once accepted: the child sees it only through its own reads,
        # each served whole from this frame (STDIN_DELIVERY).
        self._frames.append((kind, len(data), digest))
        self._stdin_total += len(data)
        self._supervisor.offer_stdin(data)
        if self._supervisor.fatal:
            raise MediationUnknown("child-refused")
        self._deadline.require("write")

    def close_stdin(self) -> None:
        """Deliver end-of-file; bound in the transcript."""

        self._require_active("write")
        if self._eof:
            raise self._fail("stdin-closed")
        self._eof = True
        self._supervisor.close_stdin()
        if self._supervisor.fatal:
            raise MediationUnknown("child-refused")

    def require_running_loader(self) -> None:
        """``/proc/<pid>/exe`` must be exactly the supervisor's sealed loader."""

        self._require_active("proc-exe")
        try:
            running = os.stat(f"/proc/{self._process.pid}/exe")
            loader = os.fstat(self._loader.memfd)
        except OSError as exc:
            raise self._fail("proc-exe-unreadable") from exc
        if (running.st_dev, running.st_ino) != (loader.st_dev, loader.st_ino):
            raise self._fail("proc-exe-not-loader")

    def verify_loader_guards(self) -> None:
        """The loader's guards must derive from the bound AT_RANDOM bytes.

        Proves the exec-stop AT_RANDOM write happened before the loader's security
        initialization consumed the kernel's bytes: each exported guard in the
        sealed loader (``AT_RANDOM_GUARD_SYMBOLS``) is read from the child and
        compared with its value derived from ``AT_RANDOM_BYTES``. Anything else
        (a missing symbol, an unreadable page, a different value) is Unknown.
        """

        self._require_active("guards")
        if not self._supervisor.at_random_bound:
            raise self._fail("at-random-unbound")
        loader = self._loader
        key = loader.memfd_key
        base = None
        try:
            raw = _proc_read(f"/proc/{self._process.pid}/maps")
        except OSError as exc:
            raise self._fail("maps-unreadable") from exc
        for line in raw.decode("ascii", "replace").splitlines():
            parts = line.split(None, 5)
            if len(parts) >= 5 and _map_key(parts) == key and int(parts[2], 16) == 0:
                start = int(parts[0].split("-")[0], 16)
                base = start if base is None else min(base, start)
        if base is None:
            raise self._fail("guard-loader-unmapped")

        def read(offset, size):
            return os.pread(loader.memfd, size, offset)

        for symbol, first, last, mask in policy.AT_RANDOM_GUARD_SYMBOLS:
            value = _elf_dynamic_symbol(read, symbol)
            if value is None:
                raise self._fail(f"guard-symbol-unavailable:{symbol}")
            try:
                observed = int.from_bytes(
                    _read_memory(self._process.pid, base + value, 8), "little"
                )
            except OSError as exc:
                raise self._fail(f"guard-unreadable:{symbol}") from exc
            expected = int.from_bytes(AT_RANDOM_BYTES[first:last], "little") & mask
            if observed != expected:
                raise self._fail(f"guard-unbound:{symbol}")
        self._deadline.require("guards")

    def current_mappings(self) -> tuple[tuple[str, ...], tuple[str, ...]]:
        """(executable image keys, data file keys) mapped in the child NOW.

        Several VMA ranges of one image are one key. Every executable mapping
        must be a sealed namespace image (the exec stop unmapped the vDSO);
        every file-backed data mapping must be a namespace file. Anything else
        is Unknown.
        """

        self._require_active("maps")
        try:
            raw = _proc_read(f"/proc/{self._process.pid}/maps")
        except OSError as exc:
            raise self._fail("maps-unreadable") from exc
        executable: set[str] = set()
        data: set[str] = set()
        for line in raw.decode("ascii", "replace").splitlines():
            parts = line.split(None, 5)
            if len(parts) < 5:
                raise self._fail("maps-malformed")
            label = parts[5].strip() if len(parts) == 6 else ""
            if label in policy.EXEC_STOP_UNMAPPED:
                raise self._fail("maps-vdso")
            key = _map_key(parts)
            if key[1] == 0:
                if "x" in parts[1]:
                    raise self._fail("maps-anonymous-executable")
                continue
            entry = self._namespace.by_memfd.get(key)
            if entry is None:
                raise self._fail("maps-unbound")
            if "x" in parts[1]:
                if entry.kind != "image":
                    raise self._fail(f"maps-executable-not-image:{entry.path}")
                executable.add(entry.path)
            else:
                data.add(entry.path)
        data -= executable
        self._deadline.require("maps")
        return tuple(sorted(executable)), tuple(sorted(data))

    # -- finish ----------------------------------------------------------------

    def finish(
        self, *, projection: str | None = None
    ) -> tuple[MediatedRun, MediationWitness | None]:
        """Reap the child and report; a witness only for a clean exchange.

        The witness additionally needs an authority, the caller's canonical
        subject ``projection``, exit 0, no refusal, the bootstrap exec and the
        inherited state checked, a complete exchange (at least one frame, the
        last a ``release`` frame, then end-of-file), no unread output and every
        held object re-verified.
        """

        self._require_owner()
        if self._finished:
            raise MediationUnknown("child-finished")
        self._finished = True
        supervisor = self._supervisor
        refusals: list[str] = []
        returncode = None
        body_failed = False
        try:
            try:
                if not supervisor.fatal:
                    self._service("exit")
                remaining = self._deadline.remaining()
                if remaining > 0 and self._process.poll() is None:
                    with contextlib.suppress(subprocess.TimeoutExpired):
                        self._process.wait(remaining)
            except MediationUnknown as exc:
                if exc.reason not in {"child-refused", "deadline:serve"}:
                    refusals.append(exc.reason)
            except OSError as exc:
                refusals.append(f"serve-error:{exc.errno}")
            returncode = self._process.poll()
        except BaseException:
            body_failed = True
            raise
        finally:
            stdin_drained = supervisor.stdin_drained()
            self._retire(preserve=body_failed)
        refusals = list(supervisor.refusals) + refusals
        if supervisor.pending_map is not None:
            refusals.append("continued-result:mmap:unchecked")
        if supervisor.traced is not None and returncode == 0:
            refusals.append("kernel-result:unchecked")
        if not stdin_drained:
            refusals.append("stdin-not-drained")
        if not supervisor.exec_done:
            refusals.append("bootstrap-exec-missing")
        elif not supervisor.state_checked:
            refusals.append("inherited-state-unchecked")
        if returncode is None:
            refusals.append("deadline:child")
        elif returncode != 0:
            refusals.append(f"exit:{returncode}")
        if self._deadline.expired() and "deadline:child" not in refusals:
            refusals.append("deadline:exit")
        if self._mode == _STDIN_EXCHANGE:
            if not self._frames or self._frames[-1][0] != "release" or not self._eof:
                refusals.append("exchange-incomplete")
            if supervisor.stdin_frames:
                refusals.append("stdin-undelivered")
            if len(self._stdout) != self._consumed:
                refusals.append("unexpected-output")
            if self._stderr:
                refusals.append("unexpected-stderr")
        try:
            self._namespace.require_intact(self._deadline)
        except MediationUnknown as exc:
            refusals.append(exc.reason)
        facts = supervisor.kernel_facts
        kernel_identity = None if facts is None else kernel_inputs_identity(facts)
        run = MediatedRun(
            refusals=tuple(dict.fromkeys(refusals)),
            returncode=returncode,
            stdout=bytes(self._stdout),
            stderr=bytes(self._stderr),
            notifications=supervisor.notifications,
            counts=tuple(
                sorted(
                    (name, answer, n) for (name, answer), n in supervisor.counts.items()
                )
            ),
            journal=tuple(supervisor.journal),
            namespace_identity=None if self._discover else self._namespace.identity,
            policy_identity=mediation_policy_identity(),
            launch_identity=self._launch_identity,
            kernel_inputs=tuple(
                (str(name), str(value)) for name, value in (facts or {}).get("auxv", ())
            ),
            discovered=tuple(supervisor.discovered),
            kernel_inputs_identity=kernel_identity,
            transcript_identity=self.transcript_identity(),
            executable_images=tuple(supervisor.executable_images),
        )
        witness = None
        if (
            self._authority is not None
            and type(projection) is str
            and self._mode == _STDIN_EXCHANGE
            and not self._discover
            and not run.refusals
            and run.returncode == 0
        ):
            witness = self._authority._issue(
                self,
                projection,
                {
                    "policy": run.policy_identity,
                    "namespace": run.namespace_identity,
                    "launch": run.launch_identity,
                    "kernel_inputs": run.kernel_inputs_identity,
                    "transcript": run.transcript_identity,
                    "enforced_profile": _enforced_profile(supervisor, stdin_drained),
                },
            )
        return run, witness

    def _retire(self, *, preserve: bool) -> None:
        """Retire THIS child's launch handles; the namespace is never touched."""

        supervisor = self._supervisor
        sources = tuple(
            description.source
            for description in (supervisor.directories if supervisor else ())
        )
        if supervisor is not None:
            supervisor.directories = []
        process, ownership = self._process, self._ownership
        descriptors = (self._pidfd, self._listener, *sources)
        waker, self._waker = self._waker, None
        self._ownership = None
        self._pidfd = self._listener = -1
        self._listening = False
        self._streams = {}
        try:
            _retire_launch(
                process,
                ownership,
                descriptors,
                self._terminate,
                preserve=preserve,
            )
        finally:
            if waker is not None:
                waker.close()

    def close(self) -> None:
        """Abandon an unfinished child (no witness). Foreign callers touch nothing."""

        if not _is_owner(self._owner) or self._finished:
            return
        self._finished = True
        self._retire(preserve=False)

    def __enter__(self) -> MediatedChild:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()


def _resolve_launch(namespace: BoundNamespace, executable: str):
    """(runtime image, PT_INTERP key, sealed loader image); else Unknown.

    The ONE resolution both a launch and a zero-child projection use.
    """

    program = namespace.entries.get(executable)
    if program is None or program.kind != "image":
        raise MediationUnknown("executable-not-image")
    interpreter_key = elf_interpreter_of_descriptor(program.memfd)
    if interpreter_key is None:
        raise MediationUnknown("executable-without-interpreter")
    loader = namespace.entries.get(interpreter_key)
    for _depth in range(policy.MAX_LINK_DEPTH):
        if loader is None or not loader.is_link:
            break
        target = loader.target or ""
        if not target.startswith("/"):
            target = loader.path.rsplit("/", 1)[0] + "/" + target
        loader = namespace.entries.get(_normalize(target))
    if loader is None or loader.kind != "image":
        raise MediationUnknown("interpreter-not-image")
    return program, interpreter_key, loader


def _launch_identity(
    namespace: BoundNamespace,
    program: _Entry,
    interpreter_key: str,
    loader: _Entry,
    *,
    executable: str,
    arguments: Sequence[str],
    environment: Mapping[str, str],
    stdin_document: Mapping[str, object],
) -> tuple[list[str], list[str], str]:
    """(argv, env, launch identity): the ONE identity a launch and a projection use."""

    argv = [interpreter_key, "--argv0", executable, executable, *arguments]
    env = [f"{key}={value}" for key, value in sorted(environment.items())]
    if sum(len(item.encode("utf-8", "surrogateescape")) + 1 for item in argv + env) > (
        policy.MAX_ARGUMENT_BYTES
    ):
        raise MediationUnknown("argument-bound")
    identity = canonical_identity(
        {
            "mode": policy.LAUNCH_MODE,
            "interpreter": interpreter_key,
            "interpreter_digest": loader.digest,
            "executable": executable,
            "executable_digest": program.digest,
            "arguments": list(arguments),
            "environment": env,
            "cwd": namespace.cwd,
            # The payload is an input: its delivery mode, size and digest are
            # bound; an exchange binds its frames in the transcript.
            "stdin": dict(stdin_document),
        }
    ).uri
    return argv, env, identity


def exchange_launch_identity(
    namespace: BoundNamespace,
    *,
    executable: str,
    arguments: Sequence[str],
    environment: Mapping[str, str],
) -> str:
    """The launch identity an exchange-mode child WOULD have; no child, no process.

    Computed by exactly the resolution and identity helpers ``launch`` uses.
    """

    namespace.require_open()
    program, interpreter_key, loader = _resolve_launch(namespace, executable)
    return _launch_identity(
        namespace,
        program,
        interpreter_key,
        loader,
        executable=executable,
        arguments=arguments,
        environment=environment,
        stdin_document={"mode": _STDIN_EXCHANGE},
    )[2]


def _elf_program_header_facts(read) -> tuple[int, int]:
    """(e_phentsize, e_phnum) of a little-endian ELF64 image; else Unknown."""

    header = read(0, 64)
    if len(header) < 64 or header[:4] != b"\x7fELF" or header[4] != 2 or header[5] != 1:
        raise MediationUnknown("projection-loader-not-elf")
    entry_size, count = struct.unpack_from("<HH", header, 0x36)
    return entry_size, count


def kernel_projection(namespace: BoundNamespace, executable: str) -> dict[str, object]:
    """The kernel-input facts a child of ``executable`` WOULD bind; no child.

    From the projecting process itself: its uname as bound by the namespace,
    its reviewed auxv values and strings (``_auxv_facts`` rules, AT_SECURE 0),
    and its limits table. Then exactly what differs in the child: the
    ``AUXV_FROM_LOADER_IMAGE`` values come from the sealed loader's ELF header
    (the child executes the loader), and the stage's ``RESOURCE_LIMITS``
    replace their rows. Any unreviewed auxv type is Unknown, as in a child.
    """

    namespace.require_open()
    _program, _interpreter_key, loader = _resolve_launch(namespace, executable)
    entry_size, count = _elf_program_header_facts(
        lambda offset, size: os.pread(loader.memfd, size, offset)
    )
    image = {"AT_PHENT": entry_size, "AT_PHNUM": count, "AT_FLAGS": 0}
    names = {name for _number, name in policy.AUXV_FROM_LOADER_IMAGE}
    if set(image) != names:
        raise MediationUnknown("projection-loader-fields")
    own = _auxv_facts(os.getpid(), _proc_read("/proc/self/auxv", 65536))
    auxv = sorted(
        [[name, image[name] if name in names else value] for name, value in own],
        key=lambda item: str(item[0]),
    )
    present = {name for name, _value in auxv}
    if not names <= present:
        raise MediationUnknown("projection-loader-fields")
    stage = {
        label: (str(soft), str(hard))
        for _n, _r, label, soft, hard in (policy.RESOURCE_LIMITS)
    }
    limits = []
    for name, soft, hard, units in _limits_table(
        _proc_read("/proc/self/limits", 65536)
    ):
        if name in stage:
            soft, hard = stage[name]
        limits.append([name, soft, hard, units])
    sysname, _node, release, version, machine = namespace.utsname
    return {
        "uname": [sysname, release, version, machine],
        "auxv": auxv,
        "limits": limits,
        "cpu": _cpu_identity(),
        "memory": _memory_facts(),
    }


@dataclass(frozen=True, slots=True)
class MediatedInputProjection:
    """The zero-child projection of one mediated launch's bound inputs (S4d-3a)."""

    policy: str
    namespace: str
    launch: str
    kernel_inputs: str
    runtime_namespace: str

    @property
    def identity(self) -> str:
        return canonical_identity(
            {
                "schema": policy.MEDIATED_PROJECTION_SCHEMA,
                "policy": self.policy,
                "namespace": self.namespace,
                "launch": self.launch,
                "kernel_inputs": self.kernel_inputs,
                "runtime_namespace": self.runtime_namespace,
            }
        ).uri


def mediated_input_projection(
    namespace: BoundNamespace,
    *,
    executable: str,
    arguments: Sequence[str],
    environment: Mapping[str, str],
    runtime_namespace: str,
) -> MediatedInputProjection:
    """Policy, namespace, launch and kernel-input identities; no child, no process.

    It starts nothing: no probe, canary, toolchain discovery or support check.
    ``runtime_namespace`` is the caller's reviewed shape identity.
    """

    if type(runtime_namespace) is not str or not runtime_namespace:
        raise ValueError("projection needs the reviewed runtime-namespace identity")
    return MediatedInputProjection(
        policy=mediation_policy_identity(),
        namespace=namespace.identity,
        launch=exchange_launch_identity(
            namespace,
            executable=executable,
            arguments=arguments,
            environment=environment,
        ),
        kernel_inputs=kernel_inputs_identity(kernel_projection(namespace, executable)),
        runtime_namespace=runtime_namespace,
    )


def run_mediated(
    namespace: BoundNamespace,
    *,
    executable: str,
    arguments: Sequence[str],
    environment: Mapping[str, str],
    stdin: bytes = b"",
    deadline,
    stage_python: str,
    discover: bool = False,
) -> MediatedRun:
    """Run ``executable`` under the sealed loader named by its PT_INTERP.

    ``deadline`` is the caller's ONE deadline (a monotonic value or a
    ``MediationDeadline``); every phase checks it before and after. ``stdin``
    is delivered whole, then end-of-file. ``discover`` binds unlisted keys from
    the host and is always refused (Unknown); it exists to draft reviewed
    namespaces. A thin wrapper over ``MediatedChild``; it never issues a witness.
    """

    child = MediatedChild.launch(
        namespace,
        executable=executable,
        arguments=arguments,
        environment=environment,
        deadline=deadline,
        stage_python=stage_python,
        stdin=stdin,
        discover=discover,
    )
    if isinstance(child, MediatedRun):
        return child
    run, _witness = child.finish()
    return run

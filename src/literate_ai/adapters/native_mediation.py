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
record: it closes no residual and grants no coverage, marker, record, trust,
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
import select
import stat
import struct
import subprocess
import sys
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
    ALLOW when every condition holds, else USER_NOTIF. Everything else:
    USER_NOTIF, where the supervisor answers or refuses.
    """

    asm = _Assembler()
    asm.load(_ARCH_OFFSET)
    asm.jump(BPF_JMP_JEQ_K, policy.AUDIT_ARCH_AARCH64, "native", None)
    asm.ret(SECCOMP_RET_KILL_PROCESS)
    asm.label("native")
    asm.load(_NR_OFFSET)
    for number, _name in policy.KERNEL_ALLOW:
        asm.jump(BPF_JMP_JEQ_K, number, "allow", None)
    asm.always("conditional")
    asm.label("allow")
    asm.ret(SECCOMP_RET_ALLOW)
    asm.label("conditional")
    for number, _name, conditions in policy.KERNEL_ALLOW_IF:
        following = asm.fresh("next")
        refuse = asm.fresh("notify")
        asm.load(_NR_OFFSET)
        asm.jump(BPF_JMP_JEQ_K, number, None, following)
        for condition in conditions:
            _emit_condition(asm, condition, refuse)
        asm.ret(SECCOMP_RET_ALLOW)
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


def _require_deadline(deadline: float, phase: str) -> None:
    if time.monotonic() >= deadline:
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
            return "canary-listener"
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
        remaining = max(deadline - time.monotonic(), 0.001)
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
        remaining = deadline - time.monotonic()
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

    while time.monotonic() < deadline:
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
        remaining = deadline - time.monotonic()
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
)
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

    @property
    def is_file(self) -> bool:
        return self.kind in {"file", "image"}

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

    def close(self) -> None:
        """Close every held object once and retire its descriptor number.

        Handles are dropped before closing, so a later close or use can never
        touch a descriptor number the process has since reused.
        """

        if self._closed:
            return
        self._closed = True
        self.by_memfd = {}
        for entry in self.entries.values():
            _retire(entry)

    def __enter__(self) -> BoundNamespace:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()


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


def bind_namespace(
    specs: Sequence[NamespaceSpec], *, cwd: str, deadline: float
) -> BoundNamespace:
    """Hold every reviewed key. Any failure closes what was held and is Unknown."""

    if len(specs) > policy.MAX_NAMESPACE_ENTRIES:
        raise MediationUnknown("namespace-entry-bound")
    entries: dict[str, _Entry] = {}
    total = 0
    try:
        for spec in specs:
            _require_room(entries, spec.path)
            entry = _bind_entry(spec, deadline, total)
            entries[spec.path] = entry
            if entry.is_file:
                total += entry.size
        if entries.get(cwd) is None or entries[cwd].kind != "directory":
            raise MediationUnknown("namespace-cwd")
        _require_deadline(deadline, "bind")
    except BaseException:
        for entry in entries.values():
            _retire(entry)
        raise
    return BoundNamespace(entries, cwd)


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
    if entry.kind == "directory":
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


def _live_facts(facts: os.stat_result) -> tuple[int, ...]:
    seconds, nanoseconds = divmod(facts.st_mtime_ns, 1_000_000_000)
    return (
        facts.st_dev,
        facts.st_ino,
        facts.st_mode,
        facts.st_nlink,
        facts.st_uid,
        facts.st_gid,
        facts.st_size,
        facts.st_blksize,
        facts.st_blocks,
        seconds,
        nanoseconds,
    )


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
core = (ctypes.c_uint64 * 2)(0, 0)
if sc(L(261), L(0), L(4), ctypes.byref(core), None) != 0:
    os._exit(117)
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
    deadline: float
    discover: bool
    pipes: dict[int, int]
    refusals: list[str] = field(default_factory=list)
    journal: list[tuple[str, str, str]] = field(default_factory=list)
    counts: dict[tuple[str, str], int] = field(default_factory=dict)
    kernel_inputs: list[tuple[str, str]] = field(default_factory=list)
    discovered: list[tuple[str, str]] = field(default_factory=list)
    directories: list[_Description] = field(default_factory=list)
    notifications: int = 0
    exec_done: bool = False
    state_checked: bool = False
    fatal: bool = False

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
                    if holder.kind != "directory":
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
        if trailing and entry.kind != "directory" and not entry.is_link:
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
        if not (stat.S_ISFIFO(facts.st_mode) or stat.S_ISCHR(facts.st_mode)):
            raise _Refusal(errno.EACCES, "descriptor-unbound")
        self.kernel_inputs.append(("live-descriptor-facts", str(descriptor)))
        return _live_facts(facts)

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
        if entry.kind == "directory":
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
            raise _Emulated(-errno.EFAULT) from exc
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
            raise _Emulated(-errno.EFAULT) from exc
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
                raise _Emulated(-errno.EFAULT) from exc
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
        packed = b"".join(
            value.encode("utf-8", "replace")[:64].ljust(65, b"\0")
            for value in (*self.namespace.utsname, "")
        )
        self.kernel_inputs.append(("uname", " ".join(self.namespace.utsname)))
        self.write_answer(pid, identifier, args[0], packed)
        return "uname"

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
        finally:
            os.close(duplicate)
        entry = self.namespace.by_memfd.get((facts.st_dev, facts.st_ino))
        if entry is None:
            raise _Refusal(errno.EACCES, "executable-mapping-unbound")
        if entry.kind != "image":
            if not (self.discover and entry.kind == "file"):
                raise _Refusal(errno.EACCES, "executable-mapping-not-image", entry.path)
            entry.kind = "image"
            self.discovered.append(("image", entry.path))
            self.refuse("discovered-image", entry.path)
        return f"continue image {entry.path}"

    def h_exec(self, pid: int, identifier: int, args: list[int], number: int) -> str:
        if self.exec_done or number != 281 or pid != self.process.pid:
            raise _Refusal(errno.EPERM, "exec-refused")
        if _int32(args[0]) != _STAGE_EXEC_FD or args[4] != policy.AT_EMPTY_PATH:
            raise _Refusal(errno.EPERM, "bootstrap-exec-shape")
        if _read_string(pid, args[1]) != b"":
            raise _Refusal(errno.EPERM, "bootstrap-exec-path")
        if not _same_file(pid, self.exec_memfd, _STAGE_EXEC_FD):
            raise _Refusal(errno.EPERM, "bootstrap-exec-image")
        if _status_fields(pid).get("Threads") != "1":
            raise _Refusal(errno.EPERM, "bootstrap-not-single-task")
        self.exec_done = True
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
        if detail == "gone":
            return
        if detail.startswith("addfd"):
            self.record(name, "addfd", detail)
            return
        if detail.startswith("continue"):
            self.record(name, "continued", detail)
            if self.valid(identifier):
                self.respond(identifier, 0, cont=True)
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
        if number == 222:
            return self.h_mmap(pid, identifier, args)
        if number in {221, 281}:
            return self.h_exec(pid, identifier, args, number)
        if number in {226, 288} and args[2] & policy.PROT_EXEC:
            raise _Refusal(errno.EACCES, "executable-protection")
        if number in _REFUSED:
            _name, code, reason = _REFUSED[number]
            raise _Refusal(_ERRNO[code], reason)
        raise _Refusal(errno.ENOSYS, policy.DEFAULT_REFUSAL[1], f"nr{number}")

    # -- inherited state ---------------------------------------------------

    def check_inherited_state(self, pid: int) -> None:
        """At the first post-exec notification: what the child inherited."""

        status = _status_fields(pid)
        for name, expected in (
            ("NoNewPrivs", "1"),
            ("Seccomp", "2"),
            ("Seccomp_filters", "1"),
            ("Threads", "1"),
        ):
            if status.get(name) != expected:
                raise MediationUnknown(f"inherited-{name}")
        for name in ("SigBlk", "SigIgn"):
            if int(status.get(name, "1"), 16) != 0:
                raise MediationUnknown(f"inherited-{name}")
        if status.get("Umask") != "0022":
            raise MediationUnknown("inherited-umask")
        personality = _proc_read(f"/proc/{pid}/personality", 64).strip()
        if int(personality or b"1", 16) != 0:
            raise MediationUnknown("inherited-personality")
        descriptors = os.listdir(f"/proc/{pid}/fd")
        if len(descriptors) > policy.MAX_TARGET_DESCRIPTORS:
            raise MediationUnknown("inherited-descriptor-bound")
        if sorted(descriptors) != ["0", "1", "2"]:
            raise MediationUnknown("inherited-descriptors")
        for number, inode in self.pipes.items():
            if os.stat(f"/proc/{pid}/fd/{number}").st_ino != inode:
                raise MediationUnknown("inherited-stdio")
        cwd = os.stat(f"/proc/{pid}/cwd")
        held = os.fstat(self.namespace.entries[self.namespace.cwd].dirfd)
        if (cwd.st_dev, cwd.st_ino) != (held.st_dev, held.st_ino):
            raise MediationUnknown("inherited-cwd")
        loader = os.fstat(self.exec_memfd)
        for line in (
            _proc_read(f"/proc/{pid}/maps").decode("ascii", "replace").splitlines()
        ):
            parts = line.split(None, 5)
            if len(parts) < 5 or "x" not in parts[1]:
                continue
            label = parts[5].strip() if len(parts) == 6 else ""
            if label == "[vdso]":
                continue
            if int(parts[4]) != loader.st_ino:
                raise MediationUnknown("inherited-executable-mapping")
        limits = _proc_read(f"/proc/{pid}/limits", 65536)
        core = [
            line
            for line in limits.decode("ascii", "replace").splitlines()
            if line.startswith("Max core file size")
        ]
        if not core or core[0].split()[4:6] != ["0", "0"]:
            raise MediationUnknown("inherited-core-limit")
        self.kernel_inputs.append(
            ("limits", "sha256:" + hashlib.sha256(limits).hexdigest())
        )
        auxv = _proc_read(f"/proc/{pid}/auxv", 65536)
        for offset in range(0, len(auxv) - 15, 16):
            kind, value = struct.unpack_from("<QQ", auxv, offset)
            if kind == 16:
                self.kernel_inputs.append(("AT_HWCAP", f"{value:#x}"))
            elif kind == 26:
                self.kernel_inputs.append(("AT_HWCAP2", f"{value:#x}"))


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


def run_mediated(
    namespace: BoundNamespace,
    *,
    executable: str,
    arguments: Sequence[str],
    environment: Mapping[str, str],
    stdin: bytes = b"",
    deadline: float,
    stage_python: str,
    discover: bool = False,
) -> MediatedRun:
    """Run ``executable`` under the sealed loader named by its PT_INTERP.

    ``deadline`` is the caller's ONE monotonic deadline; every phase checks it
    before and after. ``discover`` binds unlisted keys from the host and is
    always refused (Unknown); it exists to draft reviewed namespaces.
    """

    from literate_ai.adapters._processes import (
        create_process_tree_ownership,
        terminate_process_tree,
    )

    if namespace.closed:
        # Before any feature probe or descriptor use: retired handles are gone.
        return _unknown_run("namespace-closed", None)
    if time.monotonic() >= deadline:
        return _unknown_run("deadline:entry", namespace)
    support = mediation_support(stage_python=stage_python, deadline=deadline)
    if not support.supported:
        return _unknown_run(f"unsupported:{support.reason}", namespace)
    if time.monotonic() >= deadline:
        return _unknown_run("deadline:support", namespace)
    program = entry = namespace.entries.get(executable)
    if program is None or program.kind != "image":
        return _unknown_run("executable-not-image", namespace)
    interpreter_key = elf_interpreter_of_descriptor(program.memfd)
    if interpreter_key is None:
        return _unknown_run("executable-without-interpreter", namespace)
    loader = namespace.entries.get(interpreter_key)
    for _depth in range(policy.MAX_LINK_DEPTH):
        if loader is None or not loader.is_link:
            break
        target = loader.target or ""
        if not target.startswith("/"):
            target = loader.path.rsplit("/", 1)[0] + "/" + target
        loader = namespace.entries.get(_normalize(target))
    if loader is None or loader.kind != "image":
        return _unknown_run("interpreter-not-image", namespace)
    if time.monotonic() >= deadline:
        return _unknown_run("deadline:resolve", namespace)
    # Strict bytes only, as annotated: no conversion or copy of a mutable
    # buffer, and the byte cap applies before any hashing of the payload.
    if type(stdin) is not bytes:
        return _unknown_run("stdin-type", namespace)
    if len(stdin) > policy.MAX_STDIN_BYTES:
        return _unknown_run("stdin-bound", namespace)
    if time.monotonic() >= deadline:
        return _unknown_run("deadline:stdin", namespace)
    argv = [interpreter_key, "--argv0", executable, executable, *arguments]
    env = [f"{key}={value}" for key, value in sorted(environment.items())]
    if sum(len(item.encode("utf-8", "surrogateescape")) + 1 for item in argv + env) > (
        policy.MAX_ARGUMENT_BYTES
    ):
        return _unknown_run("argument-bound", namespace)
    launch_identity = canonical_identity(
        {
            "mode": policy.LAUNCH_MODE,
            "interpreter": interpreter_key,
            "interpreter_digest": loader.digest,
            "executable": executable,
            "executable_digest": entry.digest,
            "arguments": list(arguments),
            "environment": env,
            # The payload is an input: its delivery mode, size and digest are
            # bound; the bytes themselves are not recorded.
            "stdin": {
                "mode": _STDIN_MODE,
                "size": len(stdin),
                "digest": "sha256:" + hashlib.sha256(stdin).hexdigest(),
            },
        }
    ).uri
    spec = json.dumps(
        {
            "exec": loader.memfd,
            "cwd": namespace.entries[namespace.cwd].dirfd,
            "argv": argv,
            "env": env,
            "filter": filter_bytes(mediation_filter_program()).hex(),
            "flags": _FILTER_FLAGS,
        }
    )
    if time.monotonic() >= deadline:
        # Validation, hashing and spec construction consumed the budget.
        return _unknown_run("deadline:prepare", namespace)
    ownership = process = supervisor = None
    pidfd = listener = -1
    stdout = bytearray()
    stderr = bytearray()
    refusals: list[str] = []
    returncode = None
    body_failed = False
    try:
        _require_deadline(deadline, "launch")
        ownership = create_process_tree_ownership()
        _require_deadline(deadline, "launch")
        process = subprocess.Popen(
            [stage_python, "-I", "-S", "-c", _STAGE, spec],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            pass_fds=(loader.memfd, namespace.entries[namespace.cwd].dirfd),
            env={},
            close_fds=True,
            **ownership.popen_options,
        )
        ownership.bind(process.pid)
        pidfd = os.pidfd_open(process.pid)
        listener = _acquire_listener(process, pidfd, _STAGE_LISTENER, deadline)
        if listener < 0:
            refusals.append("bootstrap-listener")
        else:
            pipes = {
                0: os.fstat(process.stdin.fileno()).st_ino,
                1: os.fstat(process.stdout.fileno()).st_ino,
                2: os.fstat(process.stderr.fileno()).st_ino,
            }
            supervisor = _Supervisor(
                namespace=namespace,
                process=process,
                pidfd=pidfd,
                listener=listener,
                exec_memfd=loader.memfd,
                deadline=deadline,
                discover=discover,
                pipes=pipes,
            )
            _serve(supervisor, process, stdin, stdout, stderr)
            refusals.extend(supervisor.refusals)
            if not supervisor.exec_done:
                refusals.append("bootstrap-exec-missing")
            elif not supervisor.state_checked:
                refusals.append("inherited-state-unchecked")
        remaining = deadline - time.monotonic()
        if (
            remaining > 0
            and process.poll() is None
            and not (supervisor is not None and supervisor.fatal)
        ):
            with contextlib.suppress(subprocess.TimeoutExpired):
                process.wait(remaining)
        returncode = process.poll()
        if returncode is None:
            refusals.append("deadline:child")
        elif returncode != 0:
            refusals.append(f"exit:{returncode}")
    except OSError as exc:
        refusals.append(f"launch-error:{exc.errno}")
    except MediationUnknown as exc:
        refusals.append(exc.reason)
    except BaseException:
        body_failed = True
        raise
    finally:
        sources = tuple(
            description.source
            for description in (supervisor.directories if supervisor else ())
        )
        _retire_launch(
            process,
            ownership,
            (pidfd, listener, *sources),
            terminate_process_tree,
            preserve=body_failed,
        )
    if time.monotonic() >= deadline and "deadline:child" not in refusals:
        refusals.append("deadline:exit")
    counts = (
        tuple(
            sorted((name, answer, n) for (name, answer), n in supervisor.counts.items())
        )
        if supervisor
        else ()
    )
    return MediatedRun(
        refusals=tuple(dict.fromkeys(refusals)),
        returncode=returncode,
        stdout=bytes(stdout),
        stderr=bytes(stderr),
        notifications=supervisor.notifications if supervisor else 0,
        counts=counts,
        journal=tuple(supervisor.journal) if supervisor else (),
        namespace_identity=None if discover else namespace.identity,
        policy_identity=mediation_policy_identity(),
        launch_identity=launch_identity,
        kernel_inputs=tuple(supervisor.kernel_inputs) if supervisor else (),
        discovered=tuple(supervisor.discovered) if supervisor else (),
    )


def _serve(
    supervisor: _Supervisor,
    process: subprocess.Popen,
    payload: bytes,
    stdout: bytearray,
    stderr: bytearray,
) -> None:
    """Answer notifications and move stdio until the child is done or the deadline."""

    poller = select.poll()
    streams = {
        process.stdout.fileno(): (stdout, policy.MAX_STDOUT_BYTES, "stdout-bound"),
        process.stderr.fileno(): (stderr, policy.MAX_STDERR_BYTES, "stderr-bound"),
    }
    for descriptor in streams:
        os.set_blocking(descriptor, False)
        poller.register(descriptor, select.POLLIN)
    poller.register(supervisor.listener, select.POLLIN)
    writer = process.stdin.fileno()
    os.set_blocking(writer, False)
    pending = memoryview(payload)
    if pending:
        poller.register(writer, select.POLLOUT)
    else:
        process.stdin.close()
    listening = True
    while (listening or streams) and not supervisor.fatal:
        remaining = supervisor.deadline - time.monotonic()
        if remaining <= 0:
            supervisor.refuse("deadline:serve", fatal=True)
            return
        for descriptor, event in poller.poll(max(int(remaining * 1000), 1)):
            if descriptor == supervisor.listener:
                if event & select.POLLIN:
                    buffer = bytearray(_NOTIF.size)
                    try:
                        fcntl.ioctl(supervisor.listener, _IOCTL_RECV, buffer, True)
                    except OSError as exc:
                        if exc.errno in {errno.ENOENT, errno.EINTR}:
                            continue
                        supervisor.refuse("receive-failed", str(exc.errno), fatal=True)
                        return
                    supervisor.handle(_NOTIF.unpack(bytes(buffer)))
                elif event & (select.POLLHUP | select.POLLERR):
                    poller.unregister(descriptor)
                    listening = False
            elif descriptor == writer:
                try:
                    written = os.write(writer, pending[:65536])
                except BlockingIOError:
                    continue
                except OSError:
                    written = len(pending)
                pending = pending[written:]
                if not pending:
                    poller.unregister(writer)
                    process.stdin.close()
            elif descriptor in streams:
                sink, limit, reason = streams[descriptor]
                try:
                    chunk = os.read(descriptor, 65536)
                except BlockingIOError:
                    continue
                if not chunk:
                    poller.unregister(descriptor)
                    del streams[descriptor]
                    continue
                sink += chunk
                if len(sink) > limit:
                    supervisor.refuse(reason, fatal=True)
                    return

"""Closed provider broker: the production confinement owner (ADR 0082).

REQUIRED source intelligence runs the configured CodeGraph provider (case C,
``source_intelligence_binding``) under this broker. The broker is
parameterized by a reviewed architecture
profile (``source_intelligence_arch``). Only a QUALIFIED profile executes:
Linux aarch64. The Linux x86_64 profile is implemented and unit-tested only
and refuses typed BEFORE any execution, like every other platform
(``project.source_intelligence_confinement_unavailable``): Linux x86_64
execution and the macOS/Windows positive mechanisms are OPEN release
blockers, never completion.

The broker is the provider's ptrace tracer and the holder of its seccomp
USER_NOTIF listener. It never resolves a provider-supplied path on the host
and never hands the provider a host object:

- the provider is executed from a SEALED, execute-only loader memfd, so its
  mm is non-dumpable (witnessed at the exec stop before the loader runs);
- every path argument is copied out by the stopped provider thread itself
  (an injected ``write`` into the broker's copy-out pipe); memory answers are
  injected ``read``s from the broker's copy-in pipe; descriptor answers go
  through ``SECCOMP_IOCTL_NOTIF_ADDFD`` behind a per-run 64-bit cookie;
- no path system call is ever continued; every permitted RE-ENTRY of a
  rewound call is validated against the pending original request (number,
  all six arguments, task and instruction pointer) BEFORE it may proceed, and
  anything unexpected kills the provider (no ``PT_CONT``);
- copy-in is a BOUNDED chunked transfer: the broker's end is non-blocking,
  each chunk is at most the pipe's CURRENT free capacity, the reader is
  injected for exactly the bytes written, and every chunk is charged to the
  ONE original deadline (no reset, no extension);
- ONE original deadline (``Deadline``) covers the support probe, the stage
  hand-over, every provider command and transfer, the notification waits and
  the shutdown witness; its expiry is ``..._command_timeout``, distinct from
  unsupported-before-execution, with no fallback and no retry;
- directory listings come from a bounded, IMMUTABLE per-parent index built
  once per namespace (preprocessing counted and bounded); the description's
  kernel cursor is the entry index, so duplicated descriptors share it and
  reopens do not; any observable inconsistency refuses.

Nothing here is acceptance: C2 release acceptance is on HOLD pending root's
review of this exact source (ADR 0082, Unmet obligations)."""

from __future__ import annotations

import ctypes
import errno
import hashlib
import json
import math
import os
import platform
import select
import signal
import socket
import struct
import sys
import threading
import time
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from typing import Any

from literate_ai.project_source_index import ProjectSourceIntelligenceError
from literate_ai.source_intelligence_arch import (
    AARCH64,
    PROFILES,
    X32_SYSCALL_BIT,
    ArchProfile,
    admits,
    profile_for,
)

try:  # POSIX only; the module must stay importable on Windows (typed refusal)
    import fcntl
except ImportError:  # pragma: no cover - Windows
    fcntl = None  # type: ignore[assignment]

UNAVAILABLE = "project.source_intelligence_confinement_unavailable"
DEADLINE_EXPIRED = "project.source_intelligence_command_timeout"
PROVIDER_REFUSED = "project.source_intelligence_provider_refused"
UNWITNESSED = "project.source_intelligence_shutdown_unwitnessed"
LIMIT = "project.source_intelligence_snapshot_limit"
CHANGED = "project.source_intelligence_command_changed"


def _refuse(code: str, message: str):
    raise ProjectSourceIntelligenceError(code, message)


# --------------------------------------------------------------------------
# The ONE original deadline


class Deadline:
    """One monotonic budget fixed when the owner step starts. It is charged,
    never reset or extended; every waiting point takes ``remaining()``."""

    def __init__(self, seconds: float, *, clock: Callable[[], float] = time.monotonic):
        if not seconds > 0:
            raise ValueError("the source-intelligence deadline must be positive")
        self._clock = clock
        self.seconds = float(seconds)
        self.started = clock()
        self.expires = self.started + self.seconds

    def remaining(self) -> float:
        return max(0.0, self.expires - self._clock())

    def remaining_ms(self) -> int:
        return int(math.ceil(self.remaining() * 1000))

    def expired(self) -> bool:
        return self._clock() >= self.expires

    def require(self, stage: str) -> None:
        if self.expired():
            _refuse(
                DEADLINE_EXPIRED,
                f"the original source-intelligence deadline expired ({stage})",
            )


# --------------------------------------------------------------------------
# Kernel facts (Linux aarch64 generic syscall ABI)

AUDIT_ARCH_AARCH64 = 0xC00000B7
RET_KILL_PROCESS = 0x80000000
RET_ERRNO = 0x00050000
RET_USER_NOTIF = 0x7FC00000
RET_TRACE = 0x7FF00000
RET_ALLOW = 0x7FFF0000
NOTIF_RECV = 0xC0502100
NOTIF_SEND = 0xC0182101
NOTIF_ADDFD = 0x40182103
ADDFD_FLAG_SEND = 2
FIONREAD = 0x541B
F_GETPIPE_SZ = 1032
F_GET_SEALS = 1034
# Numeric (linux/fcntl.h): some CPython builds omit the fcntl seal names
# (found natively: a python-build-standalone 3.14 on the x86_64 worker).
F_ADD_SEALS = 1033
PT_TRACEME, PT_CONT, PT_SYSCALL = 0, 7, 24
PT_SETOPTIONS, PT_GETEVENTMSG, PT_GETSIGINFO = 0x4200, 0x4201, 0x4202
PT_GETREGSET, PT_SETREGSET, PT_GET_SYSCALL_INFO = 0x4204, 0x4205, 0x420E
TRACE_OPTIONS = 0x1 | 0x8 | 0x10 | 0x40 | 0x80 | 0x100000
EVENT_CLONE, EVENT_EXEC, EVENT_EXIT, EVENT_SECCOMP = 3, 4, 6, 7
OP_ENTRY, OP_EXIT, OP_SECCOMP = 1, 2, 3
NT_PRSTATUS, NT_ARM_SYSTEM_CALL = 1, 0x404
WALL = 0x40000000
AT_FDCWD, AT_EMPTY_PATH, AT_REMOVEDIR = -100, 0x1000, 0x200
O_ACCMODE, O_CREAT, O_EXCL, O_TRUNC, O_APPEND = 3, 0o100, 0o200, 0o1000, 0o2000
O_DIRECTORY, O_CLOEXEC = 0o40000, 0o2000000
PR_SET_NO_NEW_PRIVS, PR_GET_DUMPABLE = 38, 3
PAGE = 4096
PATH_MAX = 4096
REG_PC, REG_NR = 32, 8
DEFAULT_TRACE_DATA = 0xFFFF
DIRECTORY_SEALS = 0x1F  # SEAL | SHRINK | GROW | WRITE | FUTURE_WRITE
INPUT_SEALS = 0xF  # SEAL | SHRINK | GROW | WRITE
DIRECTORY_SIZE_BASE = 1 << 44
THREAD_CLONE_FLAGS = 0x3D0F00
FD_COPY_OUT, FD_COPY_IN, FD_IMAGE, FD_HANDOVER = 1000, 1001, 1002, 1003

SYSCALLS = AARCH64.syscalls  # the qualified profile's table (ADR 0082 §3)
SYSCALL_NAMES = {number: name for name, number in SYSCALLS.items()}
XATTR_NUMBERS = AARCH64.xattr_numbers  # setxattr .. fremovexattr

# --------------------------------------------------------------------------
# Reviewed policy tables (ADR 0082 §3). Data only; compiled below.

KERNEL_ALLOWED = (
    "read",
    "write",
    "readv",
    "writev",
    "pread64",
    "pwrite64",
    "preadv",
    "pwritev",
    "lseek",
    "close",
    "close_range",
    "dup",
    "dup3",
    "fstatfs",
    "fsync",
    "fdatasync",
    "ftruncate",
    "mmap",
    "munmap",
    "mremap",
    "mprotect",
    "madvise",
    "brk",
    "futex",
    "set_robust_list",
    "rseq",
    "set_tid_address",
    "gettid",
    "getpid",
    "getppid",
    "getuid",
    "geteuid",
    "getgid",
    "getegid",
    "capget",
    "sched_getaffinity",
    "sched_getparam",
    "sched_getscheduler",
    "sched_yield",
    "uname",
    "getrandom",
    "clock_gettime",
    "clock_getres",
    "clock_nanosleep",
    "nanosleep",
    "gettimeofday",
    "rt_sigaction",
    "rt_sigprocmask",
    "rt_sigreturn",
    "rt_sigsuspend",
    "sigaltstack",
    "exit",
    "exit_group",
    "epoll_create1",
    "epoll_ctl",
    "epoll_pwait",
    "epoll_pwait2",
    "eventfd2",
    "pipe2",
    "ppoll",
    "pselect6",
    "membarrier",
    "sysinfo",
    "getrusage",
    "umask",
    "setsockopt",
    "getsockopt",
    "shutdown",
    "wait4",
    "waitid",
)
STAGE_ONLY = ("sendmsg", "recvmsg", "seccomp")  # F1 allows; F2 refuses
DESCRIPTOR_SERVED = ("fstat", "getdents64")
PATH_SERVED = (
    "openat",
    "newfstatat",
    "statx",
    "faccessat",
    "faccessat2",
    "readlinkat",
    "getcwd",
    "chdir",
    "execveat",
    "execve",
    "unlinkat",
    "mkdirat",
    "renameat2",
    "truncate",
)
SIGNAL_CHECKED = ("tgkill", "tkill")
NULL_PATH_FORMS = ("newfstatat", "statx")
REFUSED_EPERM = (
    "fchmod",
    "fchmodat",
    "fchown",
    "fchownat",
    "utimensat",
    "fallocate",
    "flock",
    "socket",
    "bind",
    "listen",
    "accept",
    "connect",
    "sendto",
    "recvfrom",
    "recvmmsg",
    "sendmmsg",
    "ptrace",
    "process_vm_readv",
    "process_vm_writev",
    "kcmp",
    "pidfd_open",
    "pidfd_getfd",
    "pidfd_send_signal",
    "kill",
    "memfd_create",
    "memfd_secret",
    "userfaultfd",
    "open_by_handle_at",
    "name_to_handle_at",
    "setns",
    "unshare",
    "mount",
    "umount2",
    "pivot_root",
    "chroot",
    "symlinkat",
    "linkat",
    "mknodat",
    "statfs",
    "open_tree",
    "move_mount",
    "fsopen",
    "fchdir",
)
REFUSED_ENOSYS = (
    "clone3",
    "io_uring_setup",
    "io_uring_enter",
    "io_uring_register",
    "openat2",
)
IOCTL_ALLOWED = (0x5401, 0x5421, 0x5451, 0x5450)  # TCGETS FIONBIO FIOCLEX FIONCLEX
FCNTL_ALLOWED = (0, 1, 2, 3, 4, 5, 6, 7, 1030, 1034)
PRCTL_ALLOWED = (15, 16, PR_GET_DUMPABLE, 0x53564D41)
BENIGN_UNLISTED = frozenset({"sched_getscheduler"})

# Reviewed kernel/host views outside every namespace root, answered ENOENT
# (enumerated from the actual provider runs; never continued). Any other
# outside path is an UNREVIEWED path: sticky refusal.
KERNEL_VIEW_ABSENT = frozenset(
    {
        "/etc/ld.so.preload",
        "/dev/null",
        "/dev/urandom",
        "/etc/localtime",
        "/etc/ssl/openssl.cnf",
        "/proc/meminfo",
        "/proc/self/cgroup",
        "/proc/self/maps",
        "/proc/stat",
        "/proc/sys/vm/overcommit_memory",
        "/proc/version",
        "/proc/version_signature",
        "/sys/devices/system/cpu/online",
        "/sys/fs/cgroup/memory.max",
        "/sys/fs/cgroup/memory/memory.limit_in_bytes",
        "/usr/share/zoneinfo",
    }
)

# Bounds (declared; preprocessing AND emission are charged).
LISTING_ENTRIES = 200_000
LISTING_BYTES = 64 << 20
COPY_IN_CHUNK = 1 << 20
STREAM_LIMIT = 1 << 20


class _Program:
    """A classic-BPF program assembled from self-contained blocks."""

    def __init__(self):
        self.code: list[tuple[int, int, int, int]] = []

    def op(self, code, k, jt=0, jf=0):
        self.code.append((code, jt, jf, k & 0xFFFFFFFF))

    def load(self, offset):
        self.op(0x20, offset)

    def ret(self, value):
        self.op(0x06, value)

    def jeq(self, k, jt, jf):
        self.op(0x15, k, jt, jf)

    def when(self, number, block: _Program):
        """``if nr == number: <block>`` (block ends in a return)."""
        self.jeq(number, 0, len(block.code))
        self.code.extend(block.code)

    def assemble(self) -> bytes:
        return b"".join(struct.pack("<HBBI", *row) for row in self.code)


def _ret(value) -> _Program:
    block = _Program()
    block.ret(value)
    return block


def compile_f1(cookie: int, arch: ArchProfile = AARCH64) -> bytes:
    """F1: the closed, default-deny provider policy (ADR 0082 §3) for one
    reviewed architecture profile. The aarch64 program is byte-identical to
    the one P2-P11 exercised (the profile adds no rows there)."""
    numbers = arch.syscalls
    low, high = cookie & 0xFFFFFFFF, cookie >> 32
    program = _Program()
    program.load(4)
    program.jeq(arch.audit_arch, 1, 0)
    program.ret(RET_KILL_PROCESS)
    program.load(0)
    if arch.kill_x32:
        # The x32 ABI shares AUDIT_ARCH_X86_64: any number with the x32 bit
        # (and everything above it) KILLS (ADR 0082 §12).
        program.op(0x35, X32_SYSCALL_BIT, 0, 1)  # jge
        program.ret(RET_KILL_PROCESS)
    for name in KERNEL_ALLOWED + arch.kernel_allowed_extra + STAGE_ONLY:
        program.when(numbers[name], _ret(RET_ALLOW))
    for name in REFUSED_EPERM + arch.refused_eperm_extra:
        program.when(numbers[name], _ret(RET_ERRNO | errno.EPERM))
    for number in arch.xattr_numbers:
        program.when(number, _ret(RET_ERRNO | errno.EPERM))
    for name in REFUSED_ENOSYS + arch.refused_enosys_extra:
        program.when(numbers[name], _ret(RET_ERRNO | errno.ENOSYS))
    for name in SIGNAL_CHECKED:
        program.when(numbers[name], _ret(RET_TRACE | numbers[name]))
    clone = _Program()  # exactly the glibc thread flags, else EPERM
    clone.load(16)
    clone.jeq(THREAD_CLONE_FLAGS, 0, 3)
    clone.load(20)
    clone.jeq(0, 0, 1)
    clone.ret(RET_ALLOW)
    clone.ret(RET_ERRNO | errno.EPERM)
    program.when(numbers["clone"], clone)
    for name, offset, allowed, denial in (
        ("ioctl", 24, IOCTL_ALLOWED, errno.ENOTTY),
        ("fcntl", 24, FCNTL_ALLOWED, errno.EINVAL),
        ("prctl", 16, PRCTL_ALLOWED, errno.EPERM),
        ("socketpair", 16, (1,), errno.EPERM),
    ) + tuple(arch.argument_checked_extra):
        block = _Program()
        block.load(offset)
        for value in allowed:
            block.jeq(value, 0, 1)
            block.ret(RET_ALLOW)
        block.ret(RET_ERRNO | denial)
        program.when(numbers[name], block)
    limit = _Program()  # prlimit64 on pid 0 only
    limit.load(16)
    limit.jeq(0, 0, 3)
    limit.load(20)
    limit.jeq(0, 0, 1)
    limit.ret(RET_ALLOW)
    limit.ret(RET_ERRNO | errno.EPERM)
    program.when(numbers["prlimit64"], limit)
    for name in NULL_PATH_FORMS:
        # The broker's own fd-only rewrite: cookie in x5 AND args[1] == NULL.
        # A provider NULL path without the cookie is traced (served).
        block = _Program()
        block.load(56)
        block.jeq(low, 0, 8)
        block.load(60)
        block.jeq(high, 0, 6)
        block.load(24)
        block.jeq(0, 0, 3)
        block.load(28)
        block.jeq(0, 0, 1)
        block.ret(RET_ALLOW)
        block.ret(RET_ERRNO | errno.EPERM)
        block.ret(RET_TRACE | numbers[name])
        program.when(numbers[name], block)
    for name in DESCRIPTOR_SERVED:
        program.when(numbers[name], _ret(RET_TRACE | numbers[name]))
    for name in PATH_SERVED + arch.legacy_served:
        block = _Program()  # cookie -> USER_NOTIF (descriptor answer), else TRACE
        block.load(56)
        block.jeq(low, 0, 3)
        block.load(60)
        block.jeq(high, 0, 1)
        block.ret(RET_USER_NOTIF)
        block.ret(RET_TRACE | numbers[name])
        program.when(numbers[name], block)
    program.ret(RET_TRACE | DEFAULT_TRACE_DATA)
    return program.assemble()


def compile_f2(arch: ArchProfile = AARCH64) -> bytes:
    """F2: installed after the listener hand-over; refuses the hand-over
    calls from then on (stacked filters take the strictest result)."""
    program = _Program()
    program.load(0)
    for name in STAGE_ONLY:
        program.when(arch.syscalls[name], _ret(RET_ERRNO | errno.EPERM))
    program.ret(RET_ALLOW)
    return program.assemble()


def policy_identity(arch: ArchProfile = AARCH64) -> str:
    """The policy identity (tables and the compiled bytes with a zero cookie).
    The aarch64 rows are unchanged; another profile adds its own rows."""
    rows = {
        "arch": arch.name,
        "kernel_allowed": list(KERNEL_ALLOWED),
        "stage_only": list(STAGE_ONLY),
        "descriptor_served": list(DESCRIPTOR_SERVED),
        "path_served": list(PATH_SERVED),
        "signal_checked": list(SIGNAL_CHECKED),
        "null_path_forms": list(NULL_PATH_FORMS),
        "refused_eperm": list(REFUSED_EPERM),
        "refused_enosys": list(REFUSED_ENOSYS),
        "ioctl": list(IOCTL_ALLOWED),
        "fcntl": list(FCNTL_ALLOWED),
        "prctl": list(PRCTL_ALLOWED),
        "f1": hashlib.sha256(compile_f1(0, arch)).hexdigest(),
        "f2": hashlib.sha256(compile_f2(arch)).hexdigest(),
        "kernel_view_absent": sorted(KERNEL_VIEW_ABSENT),
    }
    if arch is not AARCH64:
        rows.update(
            audit_arch=arch.audit_arch,
            kill_x32=arch.kill_x32,
            numbers=sorted(arch.syscalls.items()),
            kernel_allowed_extra=list(arch.kernel_allowed_extra),
            refused_eperm_extra=list(arch.refused_eperm_extra),
            refused_enosys_extra=list(arch.refused_enosys_extra),
            argument_checked_extra=[
                [n, o, list(v), e] for n, o, v, e in arch.argument_checked_extra
            ],
            legacy_served=list(arch.legacy_served),
            stat_layout=arch.stat_layout,
            proc_fd_readlink_absent=arch.proc_fd_readlink_absent,
            kernel_view_absent_extra=sorted(arch.kernel_view_absent_extra),
        )
    return _digest(rows)


def _digest(value) -> str:
    blob = json.dumps(value, sort_keys=True, separators=(",", ":")).encode()
    return "sha256:" + hashlib.sha256(blob).hexdigest()


# --------------------------------------------------------------------------
# libc


_LIBC = None


def _libc():
    global _LIBC
    if _LIBC is None:
        library = ctypes.CDLL(None, use_errno=True)
        library.syscall.restype = ctypes.c_long
        library.ptrace.restype = ctypes.c_long
        library.ptrace.argtypes = [
            ctypes.c_long,
            ctypes.c_long,
            ctypes.c_void_p,
            ctypes.c_void_p,
        ]
        library.prctl.restype = ctypes.c_int
        library.prctl.argtypes = [
            ctypes.c_int,
            ctypes.c_ulong,
            ctypes.c_ulong,
            ctypes.c_ulong,
            ctypes.c_ulong,
        ]
        library.ioctl.restype = ctypes.c_int
        library.ioctl.argtypes = [ctypes.c_int, ctypes.c_ulong, ctypes.c_void_p]
        _LIBC = library
    return _LIBC


def _ioctl(fd: int, request: int, payload: bytes) -> bytes:
    buffer = ctypes.create_string_buffer(payload, len(payload))
    if _libc().ioctl(fd, request, buffer) < 0:
        code = ctypes.get_errno()
        raise OSError(code, os.strerror(code))
    return buffer.raw


def pipe_pending(fd: int) -> int:
    """Bytes currently queued in a pipe (either end)."""
    value = ctypes.c_int(0)
    if _libc().ioctl(fd, FIONREAD, ctypes.byref(value)) < 0:
        code = ctypes.get_errno()
        raise OSError(code, os.strerror(code))
    return value.value


def _filter_pointer(program: bytes):
    """A ``struct sock_fprog`` for ``program`` (buffers kept alive)."""
    code = ctypes.create_string_buffer(program, len(program))
    header = ctypes.create_string_buffer(
        struct.pack("<HxxxxxxQ", len(program) // 8, ctypes.addressof(code)), 16
    )
    return code, header


def dumpable() -> int:
    return _libc().prctl(PR_GET_DUMPABLE, 0, 0, 0, 0)


# --------------------------------------------------------------------------
# Support (refuses BEFORE any execution; distinct from deadline expiry)


# QUALIFIED profiles only (native positive executed and reviewed). x86_64 is
# implemented but unqualified: it refuses typed before any probe or stage.
SUPPORTED_ARCHITECTURES = tuple(
    name for name, item in PROFILES.items() if item.qualified
)


def support_facts(
    deadline: Deadline,
    *,
    simulate: Callable[[], None] | None = None,
    qualification_grant: object = None,
) -> dict:
    """Probe each required kernel feature by exercising it in a disposable
    child: architecture, GET_ACTION_AVAIL for USER_NOTIF and TRACE, a
    NEW_LISTENER filter, the ADDFD ioctl, close_range and the fd-only
    NULL-path statx form. Bounded by the original deadline."""
    deadline.require("support probe")
    facts: dict[str, Any] = {"platform": sys.platform, "arch": platform.machine()}
    if not sys.platform.startswith("linux") or not (
        platform.machine() in SUPPORTED_ARCHITECTURES
        or admits(profile_for(), qualification_grant)
    ):
        return facts
    numbers = profile_for().syscalls
    reader, writer = os.pipe2(os.O_CLOEXEC)
    pid = os.fork()
    if pid == 0:  # pragma: no cover - disposable child
        result: dict[str, Any] = {}
        try:
            os.close(reader)
            library = _libc()
            if library.prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0:
                raise OSError(ctypes.get_errno(), "no_new_privs")
            if simulate is not None:
                simulate()
            for label, action in (("user_notif", RET_USER_NOTIF), ("trace", RET_TRACE)):
                value = ctypes.c_uint32(action)
                code = library.syscall(numbers["seccomp"], 2, 0, ctypes.byref(value))
                result[f"action_{label}"] = code == 0
            allow = _Program()
            allow.ret(RET_ALLOW)
            _code, header = _filter_pointer(allow.assemble())
            listener = library.syscall(numbers["seccomp"], 1, 8, header)
            result["new_listener"] = listener >= 0
            if listener >= 0:
                try:
                    _ioctl(listener, NOTIF_ADDFD, struct.pack("<QIIII", 0, 0, 0, 0, 0))
                    result["addfd"] = False
                except OSError as exc:
                    result["addfd"] = exc.errno == errno.ENOENT
            spare = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
            buffer = ctypes.create_string_buffer(256)
            result["null_path_statx"] = (
                library.syscall(
                    numbers["statx"], spare, None, AT_EMPTY_PATH, 0x7FF, buffer
                )
                == 0
            )
            # Any fresh slot above ``spare`` (never a fixed number: a fixed
            # 4000 fails under a default RLIMIT_NOFILE soft limit of 1024 and
            # would be a FALSE "unsupported"; found natively on x86_64).
            high = fcntl.fcntl(spare, fcntl.F_DUPFD_CLOEXEC, spare + 1)
            closed = library.syscall(
                numbers["close_range"],
                ctypes.c_uint(high),
                ctypes.c_uint(0xFFFFFFFF),
                ctypes.c_uint(0),
            )
            result["close_range"] = (
                closed == 0 and not _fd_open(high) and _fd_open(spare)
            )
        except BaseException as exc:  # noqa: BLE001 - reported as a fact
            result["probe_error"] = type(exc).__name__
        os.write(writer, json.dumps(result).encode())
        os._exit(0)
    os.close(writer)
    data = b""
    try:
        poller = select.poll()
        poller.register(reader, select.POLLIN | select.POLLHUP)
        while True:
            if not poller.poll(deadline.remaining_ms()):
                os.kill(pid, signal.SIGKILL)
                os.waitpid(pid, 0)
                deadline.require("support probe")
                _refuse(
                    DEADLINE_EXPIRED, "the support probe outlived the original deadline"
                )
            chunk = os.read(reader, 65536)
            if not chunk:
                break
            data += chunk
    finally:
        os.close(reader)
    try:
        os.waitpid(pid, 0)
    except ChildProcessError:
        pass
    try:
        facts.update(json.loads(data or b"{}"))
    except ValueError:
        facts["probe_error"] = "unreadable"
    return facts


def require_qualified_profile(machine: str | None = None) -> None:
    """No-probe gate used at PLANNING and before the applied re-binding: a
    KNOWN but UNQUALIFIED profile (x86_64: bound and reviewed, never executed
    natively) refuses typed before any custody or execution. Unknown
    platforms keep their own refusals (binding shape, ``require_support``)."""
    profile = PROFILES.get(machine or platform.machine())
    if (
        sys.platform.startswith("linux")
        and profile is not None
        and not profile.qualified
    ):
        _refuse(
            UNAVAILABLE,
            f"{profile.unqualified_reason}; refused before any execution "
            "(an open release blocker, not completion)",
        )


REQUIRED_FEATURES = (
    "action_user_notif",
    "action_trace",
    "new_listener",
    "addfd",
    "close_range",
    "null_path_statx",
)


def require_support(
    deadline: Deadline, *, simulate=None, qualification_grant: object = None
) -> dict:
    """Typed refusal BEFORE any provider execution when a required feature is
    absent. Missing NULL-path statx is a typed refusal (an OPEN blocker for
    that cell), never a new kernel minimum and never a fallback."""
    if sys.platform.startswith("win"):  # UNQUALIFIED design; typed refusal
        from literate_ai.source_intelligence_windows import require_windows_support

        require_windows_support(deadline)
    if sys.platform == "darwin":  # BLOCKED (creating custody); typed refusal
        from literate_ai.source_intelligence_darwin import require_darwin_support

        require_darwin_support(deadline)
    facts = support_facts(
        deadline, simulate=simulate, qualification_grant=qualification_grant
    )
    profile = (
        PROFILES.get(facts["arch"]) if facts["platform"].startswith("linux") else None
    )
    granted = profile is not None and admits(profile, qualification_grant)
    if profile is not None and not granted:
        _refuse(
            UNAVAILABLE,
            f"{profile.unqualified_reason}; refused before any execution "
            "(an open release blocker, not completion)",
        )
    if not facts["platform"].startswith("linux") or not (
        facts["arch"] in SUPPORTED_ARCHITECTURES or granted
    ):
        _refuse(
            UNAVAILABLE,
            f"the closed provider broker is proven only on Linux aarch64; "
            f"{facts['platform']}/{facts['arch']} execution is an open release blocker",
        )
    missing = [name for name in REQUIRED_FEATURES if facts.get(name) is not True]
    if missing or "probe_error" in facts:
        _refuse(
            UNAVAILABLE,
            "the closed provider broker is unsupported here (missing: "
            + ", ".join(
                missing + ([facts["probe_error"]] if "probe_error" in facts else [])
            )
            + ")",
        )
    return facts


DESCRIPTOR_HEADROOM = 256
_DESCRIPTOR_LOCK = threading.Lock()
_DESCRIPTOR_PENDING = [0]  # descriptors promised to reservations still sealing


class reserve_descriptors:
    """Reserve ``count`` descriptors for the inputs sealed INSIDE this context.

    Every sealed input is a HELD memfd, so a bound bundle (1318 ``lib/`` files
    on x86_64) plus the snapshot can exceed a default RLIMIT_NOFILE soft limit
    of 1024 (found natively on the x86_64 worker: EMFILE while sealing). Under
    one process lock, the limit is RE-READ and only ever RAISED, to cover the
    descriptors in use, every overlapping reservation still pending and this
    one, within the process's existing hard limit; a hard limit that cannot hold
    them is a typed refusal that revokes nothing (Codex counter
    codex-c2-descriptor-reservation-concurrency-counter: a stale read lowered a
    completed reservation). No host limit is changed and nothing falls back."""

    def __init__(self, count: int):
        self.count = int(count)
        self._held = False
        import resource

        with _DESCRIPTOR_LOCK:
            soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
            needed = (
                len(os.listdir("/proc/self/fd"))
                + _DESCRIPTOR_PENDING[0]
                + self.count
                + DESCRIPTOR_HEADROOM
            )
            if soft != resource.RLIM_INFINITY and needed > soft:
                if hard != resource.RLIM_INFINITY and needed > hard:
                    _refuse(
                        UNAVAILABLE,
                        f"the sealed provider inputs need {needed} descriptors "
                        f"but the RLIMIT_NOFILE hard limit is {hard} "
                        "(no host limit is changed; an open blocker for this host)",
                    )
                resource.setrlimit(
                    resource.RLIMIT_NOFILE, (needed, hard)
                )  # only ever raised
            _DESCRIPTOR_PENDING[0] += self.count
            self._held = True

    def release(self) -> None:
        with _DESCRIPTOR_LOCK:
            if self._held:
                _DESCRIPTOR_PENDING[0] -= self.count
                self._held = False

    def __enter__(self):
        return self

    def __exit__(self, *_exc):
        self.release()
        return False


def _fd_open(fd: int) -> bool:
    try:
        os.fstat(fd)
    except OSError:
        return False
    return True


# --------------------------------------------------------------------------
# Sealed inputs: exact writes, read back from the ACTUAL memfd bytes


MFD_EXEC = 0x0010


@dataclass(frozen=True)
class SealedObject:
    fd: int
    digest: str
    size: int
    mode: int
    ino: int


def _memfd(label: str, flags: int) -> int:
    try:
        return os.memfd_create(label, flags | MFD_EXEC)
    except OSError as exc:
        if exc.errno != errno.EINVAL:
            raise
        return os.memfd_create(label, flags)


def read_exact(fd: int, size: int) -> bytes:
    chunks, offset = [], 0
    while offset < size:
        chunk = os.pread(fd, min(1 << 20, size - offset), offset)
        if not chunk:
            break
        chunks.append(chunk)
        offset += len(chunk)
    return b"".join(chunks)


def seal_exact(
    label: str, data: bytes, mode: int, *, expected: str | None = None
) -> SealedObject:
    """Write ``data`` into a new memfd EXACTLY (short writes looped and the
    size checked), seal it WRITE|GROW|SHRINK|SEAL, then read the sealed bytes
    BACK and require them equal to ``data``; the identity is the digest of
    the read-back bytes. ``expected`` (a bound digest) must match."""
    fd = _memfd("litai-c2:" + label[-200:], os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
    try:
        view = memoryview(data)
        while view:
            written = os.write(fd, view)
            if written <= 0:
                _refuse(UNAVAILABLE, "a sealed provider input could not be written")
            view = view[written:]
        os.fchmod(fd, mode)
        fcntl.fcntl(
            fd,
            F_ADD_SEALS,
            INPUT_SEALS,  # WRITE | GROW | SHRINK | SEAL
        )
        status = os.fstat(fd)
        if fcntl.fcntl(fd, F_GET_SEALS) != INPUT_SEALS or status.st_size != len(data):
            _refuse(UNAVAILABLE, "a sealed provider input has the wrong seals or size")
        back = read_exact(fd, status.st_size)
        if back != data:
            _refuse(UNAVAILABLE, "a sealed provider input reads back differently")
        digest = "sha256:" + hashlib.sha256(back).hexdigest()
        if expected is not None and digest != expected:
            _refuse(CHANGED, f"a bound provider input changed: {label}")
        return SealedObject(fd, digest, status.st_size, mode, status.st_ino)
    except BaseException:
        os.close(fd)
        raise


def sealed_digest(sealed: SealedObject) -> str:
    """Re-read a sealed object's ACTUAL bytes (currentness at release)."""
    return "sha256:" + hashlib.sha256(read_exact(sealed.fd, sealed.size)).hexdigest()


# --------------------------------------------------------------------------
# Namespace (finite, sealed, with an immutable per-parent index)


def normalize(path: str, cwd: str = "/") -> str:
    combined = path if path.startswith("/") else cwd.rstrip("/") + "/" + path
    parts: list[str] = []
    for segment in combined.split("/"):
        if segment in ("", "."):
            continue
        if segment == "..":
            if parts:
                parts.pop()
        else:
            parts.append(segment)
    return "/" + "/".join(parts)


def _parent(key: str) -> str:
    return key.rsplit("/", 1)[0] or "/"


def _record_length(name: str) -> int:
    return (19 + len(name.encode("utf-8", "surrogateescape")) + 1 + 7) & ~7


def _synthetic_inode(key: str) -> int:
    return (
        int.from_bytes(
            hashlib.sha256(key.encode("utf-8", "surrogateescape")).digest()[:6],
            "little",
        )
        | 1
    )


class ProviderNamespace:
    """The finite namespace of one C2 apply: sealed inputs, the reviewed
    roots, links and output directories, and ONE directory proxy per
    directory key. The per-parent index is built once here (bounded and
    counted) and never rebuilt per directory or per call."""

    def __init__(
        self,
        files: Mapping[str, SealedObject],
        *,
        roots: Iterable[str],
        output_directories: Iterable[str],
        links: Mapping[str, str],
        cwd: str,
        entry_limit: int = LISTING_ENTRIES,
        byte_limit: int = LISTING_BYTES,
    ):
        self.files = dict(files)
        self.roots = frozenset(roots)
        self.output_directories = frozenset(output_directories)
        self.links = dict(links)
        self.cwd = cwd
        for key in (
            list(self.files)
            + list(self.roots)
            + list(self.output_directories)
            + list(self.links)
        ):
            if normalize(key) != key:
                _refuse(UNAVAILABLE, f"a namespace key is not normalized: {key}")
        directories = {"/"} | set(self.roots) | set(self.output_directories)
        for key in self.files:
            parent = _parent(key)
            while parent not in directories:
                directories.add(parent)
                parent = _parent(parent)
        for key in list(directories):
            while key != "/":
                key = _parent(key)
                directories.add(key)
        if set(self.files) & directories:
            _refuse(UNAVAILABLE, "a namespace key is both a file and a directory")
        self.directories = frozenset(directories)
        children: dict[str, dict[str, tuple[int, int, str]]] = {
            key: {} for key in self.directories
        }
        for key in self.directories:
            if key != "/":
                children[_parent(key)][key.rsplit("/", 1)[1]] = (
                    _synthetic_inode(key),
                    4,
                    key,
                )
        for key, sealed in self.files.items():
            children[_parent(key)][key.rsplit("/", 1)[1]] = (sealed.ino, 8, key)
        self.preprocessed = {"entries": 0, "bytes": 0}
        index: dict[str, tuple[tuple[str, int, int, str], ...]] = {}
        for key, members in children.items():
            rows = [
                (".", _synthetic_inode(key), 4, key),
                ("..", _synthetic_inode(_parent(key)), 4, _parent(key)),
            ]
            rows += [
                (name, ino, kind, member)
                for name, (ino, kind, member) in sorted(members.items())
            ]
            self.preprocessed["entries"] += len(rows)
            self.preprocessed["bytes"] += sum(_record_length(row[0]) for row in rows)
            if (
                self.preprocessed["entries"] > entry_limit
                or self.preprocessed["bytes"] > byte_limit
            ):
                _refuse(
                    LIMIT, "the provider namespace listing exceeds its declared bound"
                )
            index[key] = tuple(rows)
        self.index = index
        self.entry_limit, self.byte_limit = entry_limit, byte_limit
        self.proxies: dict[str, int] = {}
        self.directory_by_size: dict[int, str] = {}
        try:
            for position, key in enumerate(sorted(self.directories)):
                size = DIRECTORY_SIZE_BASE + position
                fd = os.memfd_create(
                    "litai-c2-directory", os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING
                )
                self.proxies[key] = fd
                os.ftruncate(fd, size)
                fcntl.fcntl(fd, F_ADD_SEALS, DIRECTORY_SEALS & ~1)
                fcntl.fcntl(fd, F_ADD_SEALS, 1)
                if (
                    fcntl.fcntl(fd, F_GET_SEALS) != DIRECTORY_SEALS
                    or os.fstat(fd).st_size != size
                ):
                    _refuse(UNAVAILABLE, "a directory proxy has the wrong seal class")
                self.directory_by_size[size] = key
        except BaseException:
            self.close()
            raise

    def under_root(self, key: str) -> bool:
        return any(
            key == root or key.startswith(root.rstrip("/") + "/") for root in self.roots
        )

    def identity(self) -> str:
        return _digest(
            {
                "files": sorted(
                    (key, sealed.digest) for key, sealed in self.files.items()
                ),
                "directories": sorted(self.directories),
                "output_directories": sorted(self.output_directories),
                "links": sorted(self.links.items()),
                "roots": sorted(self.roots),
                "kernel_view_absent": sorted(KERNEL_VIEW_ABSENT),
                "cwd": self.cwd,
            }
        )

    def listing(
        self, key: str, outputs: OutputStore
    ) -> tuple[tuple[str, int, int, str], ...]:
        """The immutable index rows; an output directory appends the outputs
        currently present (a bounded, separately owned set)."""
        rows = self.index[key]
        if key not in self.output_directories:
            return rows
        present = []
        for member in sorted(outputs.names_in(key)):
            if member.rsplit("/", 1)[1] not in {row[0] for row in rows}:
                present.append(
                    (member.rsplit("/", 1)[1], outputs.inode(member), 8, member)
                )
        return rows + tuple(present)

    def close(self) -> None:
        for fd in self.proxies.values():
            try:
                os.close(fd)
            except OSError:
                pass
        self.proxies.clear()


class OutputStore:
    """Unsealed output memfds only the broker created (no ``MFD_ALLOW_SEALING``:
    their seal set is exactly ``F_SEAL_SEAL``). Persists across the commands
    of one C2 build; nothing here is a host object."""

    LIMIT = 16

    def __init__(self, directories: Iterable[str], names: Iterable[str]):
        self.directories = frozenset(directories)
        self.allowed = frozenset(names)
        self.members: dict[str, int] = {}

    def permitted(self, key: str) -> bool:
        return (
            _parent(key) in self.directories and key.rsplit("/", 1)[1] in self.allowed
        )

    def names_in(self, directory: str):
        return [key for key in self.members if _parent(key) == directory]

    def inode(self, key: str) -> int:
        return os.fstat(self.members[key]).st_ino

    def create(self, key: str) -> int:
        if not self.permitted(key) or len(self.members) >= self.LIMIT:
            raise PermissionError(key)
        fd = os.memfd_create("litai-c2-output", os.MFD_CLOEXEC)
        self.members[key] = fd
        return fd

    def seed(self, key: str, data: bytes) -> str:
        """The bound pre-image into a fresh output, written exactly and read
        back; returns the digest of the read-back bytes."""
        fd = self.create(key)
        view = memoryview(data)
        while view:
            view = view[os.write(fd, view) :]
        back = read_exact(fd, os.fstat(fd).st_size)
        if back != data:
            _refuse(UNAVAILABLE, "the bound pre-image reads back differently")
        return "sha256:" + hashlib.sha256(back).hexdigest()

    def remove(self, key: str) -> None:
        os.close(self.members.pop(key))

    def read(self, key: str, limit: int) -> bytes | None:
        fd = self.members.get(key)
        if fd is None:
            return None
        size = os.fstat(fd).st_size
        if size > limit:
            _refuse(LIMIT, "a provider output exceeded its configured limit")
        data = read_exact(fd, size)
        if len(data) != size:
            _refuse(PROVIDER_REFUSED, "a provider output changed while it was read")
        return data

    def size(self, key: str) -> int | None:
        fd = self.members.get(key)
        return None if fd is None else os.fstat(fd).st_size

    def close(self) -> None:
        for fd in self.members.values():
            try:
                os.close(fd)
            except OSError:
                pass
        self.members.clear()


# --------------------------------------------------------------------------
# Tracer ports (the kernel boundary; replaceable in unit tests)


class Ports:
    def __init__(
        self,
        pidfd_getter: Callable[[], int | None] = lambda: None,
        arch: ArchProfile = AARCH64,
    ):
        self._pidfd = pidfd_getter
        self.arch = arch

    def ptrace(self, request, tid, address=None, data=None) -> int:
        result = _libc().ptrace(request, tid, address, data)
        if result < 0:
            code = ctypes.get_errno()
            if code == errno.ESRCH and request in (PT_CONT, PT_SYSCALL):
                return -1  # killed meanwhile; its exit is reaped normally
            raise OSError(code, f"ptrace({request}): {os.strerror(code)}")
        return result

    def registers(self, tid) -> list[int]:
        words = self.arch.regset_words
        buffer = (ctypes.c_uint64 * words)()
        vector = (ctypes.c_uint64 * 2)(ctypes.addressof(buffer), words * 8)
        self.ptrace(PT_GETREGSET, tid, NT_PRSTATUS, ctypes.addressof(vector))
        if vector[1] != words * 8:
            raise OSError(
                errno.EIO, "the tracee register set is not the profile's layout"
            )
        return list(buffer)

    def set_registers(self, tid, registers) -> None:
        words = self.arch.regset_words
        if len(registers) != words:
            raise ValueError("a register set of the wrong profile layout")
        buffer = (ctypes.c_uint64 * words)(
            *[value & 0xFFFFFFFFFFFFFFFF for value in registers]
        )
        vector = (ctypes.c_uint64 * 2)(ctypes.addressof(buffer), words * 8)
        self.ptrace(PT_SETREGSET, tid, NT_PRSTATUS, ctypes.addressof(vector))

    def set_number(self, tid, number) -> None:
        if self.arch.number_regset is not None:  # aarch64: NT_ARM_SYSTEM_CALL
            value = ctypes.c_int(number)
            vector = (ctypes.c_uint64 * 2)(ctypes.addressof(value), 4)
            self.ptrace(
                PT_SETREGSET, tid, self.arch.number_regset, ctypes.addressof(vector)
            )
            return
        # x86_64: the number IS orig_rax in NT_PRSTATUS (-1 skips the call).
        registers = self.registers(tid)
        registers[self.arch.nr] = number & 0xFFFFFFFFFFFFFFFF
        self.set_registers(tid, registers)

    def operation(self, tid) -> int:
        buffer = ctypes.create_string_buffer(96)
        self.ptrace(PT_GET_SYSCALL_INFO, tid, 96, buffer)
        return buffer.raw[0]

    def event_message(self, tid) -> int:
        value = ctypes.c_ulong()
        self.ptrace(PT_GETEVENTMSG, tid, None, ctypes.addressof(value))
        return value.value

    def signal_info(self, tid) -> tuple[int, int, int]:
        buffer = ctypes.create_string_buffer(128)
        self.ptrace(PT_GETSIGINFO, tid, None, buffer)
        number, _error, code = struct.unpack_from("<iii", buffer.raw, 0)
        (sender,) = struct.unpack_from("<i", buffer.raw, 16)
        return number, code, sender

    def resume(self, tid, signal_number=0) -> None:
        self.ptrace(PT_CONT, tid, None, signal_number)

    def step_syscall(self, tid) -> None:
        self.ptrace(PT_SYSCALL, tid, None, 0)

    def kill(self) -> None:
        pidfd = self._pidfd()
        if pidfd is not None:
            try:
                signal.pidfd_send_signal(pidfd, signal.SIGKILL)
            except OSError:
                pass


# --------------------------------------------------------------------------
# The broker


@dataclass
class _Pending:
    """One thread's in-flight request. ``expect`` is the EXACT re-entry the
    broker permitted (number, six arguments, instruction pointer); any other
    re-entry is refused before it may proceed."""

    kind: str  # gen | reentry | fd | fd_done | restore
    saved: list
    generator: Any = None
    at: str = "entry"
    expect: tuple | None = None
    descriptor: tuple | None = None


@dataclass
class ProviderRun:
    exit_status: int
    stdout: bytes
    stderr: bytes
    witness: dict
    counters: dict
    served: dict
    refused: dict
    identity: dict


def _signed(value: int) -> int:
    return ctypes.c_int64(value & 0xFFFFFFFFFFFFFFFF).value


def _proc_self_fd(key: str) -> bool:
    """Exactly ``/proc/self/fd/<decimal>`` (a reviewed READLINK-only absence)."""
    prefix = "/proc/self/fd/"
    rest = key[len(prefix) :] if key.startswith(prefix) else ""
    return rest.isascii() and rest.isdigit() and len(rest) <= 10


def _fd_argument(value: int) -> int:
    return ctypes.c_int32(value & 0xFFFFFFFF).value


class Broker:
    """One provider command under the closed broker (one stage, one exec).

    The calling thread is the tracer: every ptrace request is issued by it.
    The only other threads are the deadline watchdog (it sends SIGKILL via
    the pidfd) and the bounded stdout/stderr drains."""

    # The qualified profile unless the instance names another (a broker made
    # without __init__, as unit harnesses do, stays the aarch64 profile).
    arch: ArchProfile = AARCH64
    sys = AARCH64.syscalls

    def __init__(
        self,
        namespace: ProviderNamespace,
        outputs: OutputStore,
        *,
        loader: SealedObject,
        argv: list[str],
        environment: Mapping[str, str],
        deadline: Deadline,
        ports: Ports | None = None,
        stream_limit: int = STREAM_LIMIT,
        arch: ArchProfile | None = None,
        qualification_grant: object = None,
    ):
        # The provider runs on THIS host's architecture: one reviewed profile
        # for the policy, the registers, the rewind and the stat layout.
        self.arch = arch or profile_for() or AARCH64
        self.sys = self.arch.syscalls
        # TEST-ONLY (QualificationGrant); production (run_provider) never passes one.
        self._qualification = qualification_grant
        self.namespace = namespace
        self.outputs = outputs
        self.loader = loader
        self.argv = list(argv)
        self.environment = dict(environment)
        self.deadline = deadline
        self.ports = ports or Ports(lambda: getattr(self, "pidfd", None), self.arch)
        self.stream_limit = stream_limit
        self.cookie = int.from_bytes(os.urandom(8), "little") | 1
        self.cwd = namespace.cwd
        self.pending: dict[int, _Pending] = {}
        self.tids: set[int] = set()
        self.started: set[int] = set()
        self.busy: int | None = None
        self.deferred: list[tuple[int, int]] = []
        self.leader: int | None = None
        self.exit_status: int | None = None
        self.exec_done = False
        self.sticky: list[str] = []
        self.foreign_signals: list[dict] = []
        self.served: dict[str, int] = {}
        self.refused: dict[str, int] = {}
        self.counters = {
            "trace_stops": 0,
            "copy_out": 0,
            "copy_in_chunks": 0,
            "copy_in_bytes": 0,
            "addfd": 0,
            "rewrites": 0,
            "reentries_validated": 0,
            "deferred": 0,
            "oracle": 0,
            "listing_entries": 0,
            "listing_bytes": 0,
            "injected": 0,
        }
        self.co_r = self.ci_r = self.ci_w = None
        self.listener = None
        self.pidfd = None
        self._finished = threading.Event()
        self._expired = threading.Event()

    # ----------------------------------------------------------- refusal
    def _stick(self, reason: str) -> None:
        self.sticky.append(reason)

    def _abort(self, reason: str) -> None:
        """Refuse: record, kill the whole provider; never resume the task."""
        self._stick(reason)
        self.ports.kill()

    # ----------------------------------------------------------- launch
    def launch(self) -> None:
        self.deadline.require("provider launch")
        if (
            not admits(self.arch, getattr(self, "_qualification", None))
            or self.arch is not profile_for()
        ):
            _refuse(
                UNAVAILABLE,
                self.arch.unqualified_reason or "the broker profile is not this host's",
            )
        library = _libc()
        co_r, co_w = os.pipe2(os.O_CLOEXEC | os.O_NONBLOCK)
        os.set_blocking(co_w, True)  # provider end blocks; broker end never does
        ci_r, ci_w = os.pipe2(os.O_CLOEXEC | os.O_NONBLOCK)
        os.set_blocking(ci_r, True)  # provider end blocks; broker end never does
        stdin_r, stdin_w = os.pipe2(os.O_CLOEXEC)
        out_r, out_w = os.pipe2(os.O_CLOEXEC)
        err_r, err_w = os.pipe2(os.O_CLOEXEC)
        parent_socket, child_socket = socket.socketpair(
            socket.AF_UNIX, socket.SOCK_STREAM
        )
        f1_code, f1 = _filter_pointer(compile_f1(self.cookie, self.arch))
        f2_code, f2 = _filter_pointer(compile_f2(self.arch))
        numbers = self.sys
        argv = [item.encode() for item in self.argv]
        envp = [
            f"{key}={value}".encode() for key, value in sorted(self.environment.items())
        ]
        c_argv = (ctypes.c_char_p * (len(argv) + 1))(*argv, None)
        c_envp = (ctypes.c_char_p * (len(envp) + 1))(*envp, None)
        empty = ctypes.c_char_p(b"")
        moves = (
            (stdin_r, 0),
            (out_w, 1),
            (err_w, 2),
            (co_w, FD_COPY_OUT),
            (ci_r, FD_COPY_IN),
            (self.loader.fd, FD_IMAGE),
            (child_socket.fileno(), FD_HANDOVER),
        )
        keep = sorted(target for _source, target in moves)
        pid = os.fork()
        if pid == 0:  # pragma: no cover - the stage (broker code, pre-exec)
            try:
                # (1) alias-safe moves: every source to a fresh slot ABOVE all
                # targets first, only then to its fixed slot.
                staged = [
                    (fcntl.fcntl(src, fcntl.F_DUPFD_CLOEXEC, FD_HANDOVER + 1), dst)
                    for src, dst in moves
                ]
                for temporary, target in staged:
                    os.dup2(
                        temporary,
                        target,
                        inheritable=target in (0, 1, 2, FD_COPY_OUT, FD_COPY_IN),
                    )
                # (2) verified kernel range closes over the WHOLE space.
                previous = -1
                for kept in keep + [None]:
                    low, high = previous + 1, 0xFFFFFFFF if kept is None else kept - 1
                    if (
                        low <= high
                        and library.syscall(
                            numbers["close_range"],
                            ctypes.c_uint(low),
                            ctypes.c_uint(high),
                            ctypes.c_uint(0),
                        )
                        != 0
                    ):
                        os._exit(126)
                    if kept is not None:
                        previous = kept
                # (3) the exact descriptor-table witness (plus the listing's own).
                seen = sorted(int(name) for name in os.listdir("/proc/self/fd"))
                extra = [fd for fd in seen if fd not in keep]
                if [fd for fd in seen if fd in keep] != keep or len(extra) != 1:
                    os._exit(127)
                handover = socket.socket(fileno=FD_HANDOVER)
                if library.ptrace(PT_TRACEME, 0, None, None) != 0:
                    os._exit(120)
                os.kill(os.getpid(), signal.SIGSTOP)
                if library.prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0:
                    os._exit(121)
                listener = library.syscall(numbers["seccomp"], 1, 8, f1)
                if listener < 0:
                    os._exit(122)
                socket.send_fds(handover, [b"L"], [listener])
                os.close(listener)
                if library.syscall(numbers["seccomp"], 1, 0, f2) != 0:
                    os._exit(123)
                library.syscall(
                    numbers["execveat"], FD_IMAGE, empty, c_argv, c_envp, AT_EMPTY_PATH
                )
                os._exit(124)
            except BaseException:
                os._exit(125)
        del f1_code, f2_code
        child_socket.close()
        for fd in (stdin_r, out_w, err_w, co_w, ci_r):
            if fd != ci_r:
                os.close(fd)
        os.close(stdin_w)  # the provider's stdin reads EOF
        self.co_r, self.ci_w = co_r, ci_w
        self.ci_r = ci_r  # the broker's copy: drains leftovers only by FIONREAD count
        self.stage = pid
        self.pidfd = os.pidfd_open(pid)
        self.leader = pid
        self.tids.add(pid)
        self.started.add(pid)
        self._watchdog = threading.Thread(target=self._watch, daemon=True)
        self._watchdog.start()
        self._streams = {"stdout": bytearray(), "stderr": bytearray()}
        self._drains = [
            threading.Thread(target=self._drain, args=(out_r, "stdout"), daemon=True),
            threading.Thread(target=self._drain, args=(err_r, "stderr"), daemon=True),
        ]
        for drain in self._drains:
            drain.start()
        _tid, status = os.waitpid(pid, WALL)
        if not os.WIFSTOPPED(status) or os.WSTOPSIG(status) != signal.SIGSTOP:
            self.tids.discard(pid)
            self._finished.set()
            parent_socket.close()
            self.deadline.require("provider stage")
            code = (
                os.waitstatus_to_exitcode(status) if not os.WIFSTOPPED(status) else None
            )
            _refuse(
                UNAVAILABLE,
                "the provider stage could not close its descriptor domain "
                f"(exit {code})",
            )
        self.ports.ptrace(PT_SETOPTIONS, pid, None, TRACE_OPTIONS)
        self.ports.resume(pid)
        parent_socket.setblocking(False)
        poller = select.poll()
        poller.register(parent_socket.fileno(), select.POLLIN)
        try:
            while self.listener is None:
                if self.deadline.expired() or self._expired.is_set():
                    self.ports.kill()
                    self._reap_all()
                    self.deadline.require("listener hand-over")
                if poller.poll(1):
                    message, fds, _flags, _address = socket.recv_fds(
                        parent_socket, 1, 1
                    )
                    if not fds:
                        self._reap_all()
                        status = self.exit_status
                        code = (
                            os.waitstatus_to_exitcode(status)
                            if status is not None
                            else None
                        )
                        _refuse(
                            UNAVAILABLE,
                            "the provider stage ended before the hand-over "
                            f"(exit {code})",
                        )
                    self.listener = fds[0]
                    continue
                self._step(block=False)
                if not self.tids:
                    _refuse(
                        UNAVAILABLE, "the provider stage ended before the hand-over"
                    )
        finally:
            parent_socket.close()

    def _watch(self) -> None:
        if not self._finished.wait(self.deadline.remaining()):
            self._expired.set()
            self.ports.kill()

    def _drain(self, fd: int, name: str) -> None:
        with os.fdopen(fd, "rb", buffering=0) as stream:
            while True:
                chunk = stream.read(65536)
                if not chunk:
                    return
                if len(self._streams[name]) + len(chunk) > self.stream_limit:
                    self._stick(f"{name}_limit")
                    continue
                self._streams[name].extend(chunk)

    # ----------------------------------------------------------- tracer loop
    def run(self) -> ProviderRun:
        try:
            if self.listener is None:
                self.launch()
            while self.tids:
                if not self._step(block=True):
                    break
            return self._conclude()
        finally:
            self._finished.set()
            self.close()

    def _reap_all(self) -> None:
        while self.tids:
            if not self._step(block=True):
                break

    def _step(self, block: bool) -> bool:
        try:
            tid, status = os.waitpid(-1, WALL | (0 if block else os.WNOHANG))
        except ChildProcessError:
            self.tids.clear()
            return False
        except InterruptedError:
            return True
        if tid == 0:
            return True
        if os.WIFEXITED(status) or os.WIFSIGNALED(status):
            if tid not in self.tids:
                self._stick("foreign_child_reaped")
                return True
            self.tids.discard(tid)
            self.pending.pop(tid, None)
            self.deferred = [(t, d) for t, d in self.deferred if t != tid]
            if tid == self.leader:
                self.exit_status = status
                # Reaped BEFORE the original budget expired (not by the
                # watchdog's kill): a later missing POLLHUP is an escape.
                self._leader_reaped_in_time = not (
                    self._expired.is_set() or self.deadline.expired()
                )
            if self.busy == tid:
                self._release(tid)
            return True
        if not os.WIFSTOPPED(status):
            return True
        number, event = os.WSTOPSIG(status), status >> 16
        if tid not in self.started:
            # A new thread (TRACECLONE) reports its initial SIGSTOP once.
            self.tids.add(tid)
            if number == signal.SIGSTOP:
                self.started.add(tid)
                self.ports.resume(tid)
                return True
        if number == signal.SIGTRAP and event == EVENT_SECCOMP:
            self.counters["trace_stops"] += 1
            self._on_seccomp(tid, self.ports.event_message(tid))
            return True
        if number == (signal.SIGTRAP | 0x80):
            self._on_syscall_stop(tid)
            return True
        if number == signal.SIGTRAP and event in (EVENT_CLONE, EVENT_EXEC, EVENT_EXIT):
            if event == EVENT_CLONE:
                child = self.ports.event_message(tid)
                self.tids.add(child)
            elif event == EVENT_EXEC:
                self._witness_exec(tid)
            self.ports.resume(tid)
            return True
        # Signal-delivery stop: only kernel-generated and own-group signals.
        signo, code, sender = self.ports.signal_info(tid)
        if code <= 0 and sender != self.leader:
            self.foreign_signals.append({"signal": signo, "code": code})
            self._abort("foreign_signal")
            return True
        self.ports.resume(tid, number)
        return True

    def _witness_exec(self, tid: int) -> None:
        """Non-dumpability BEFORE the loader runs: the broker itself is
        denied the provider's memory (ADR 0082 §2)."""
        if tid != self.leader or not self.exec_done:
            self._abort("unexpected_exec")
            return
        protected = True
        try:
            fd = os.open(f"/proc/{tid}/mem", os.O_RDONLY | os.O_CLOEXEC)
        except PermissionError:
            pass
        except OSError:
            protected = False
        else:
            os.close(fd)
            protected = False
        if not protected:
            self._abort("provider_dumpable")
        self.counters["exec_witnessed"] = 1 if protected else 0

    # ----------------------------------------------------------- seccomp stops
    def _on_seccomp(self, tid: int, data: int) -> None:
        if self.busy is not None and self.busy != tid:
            self.deferred.append((tid, data))
            self.counters["deferred"] += 1
            return
        self.busy = tid
        try:
            self._seccomp(tid, data)
        finally:
            if tid not in self.pending:
                self._release(tid)

    def _release(self, tid: int) -> None:
        if self.busy != tid:
            return
        self.busy = None
        while self.deferred and self.busy is None:
            waiting, data = self.deferred.pop(0)
            if waiting in self.tids:
                self._on_seccomp(waiting, data)

    def _matches(self, pending: _Pending, tid: int, registers: list[int]) -> bool:
        number, arguments, pointer = pending.expect
        arch = self.arch
        return (
            tid in self.tids
            and registers[arch.nr] == number
            and tuple(arch.arguments(registers)) == arguments
            and registers[arch.pc] == pointer
        )

    def _seccomp(self, tid: int, data: int) -> None:
        registers = self.ports.registers(tid)
        pending = self.pending.get(tid)
        if pending is not None:
            # The ONLY seccomp stop permitted while a request is pending is
            # the exact re-entry the broker rewound (repair: validated BEFORE
            # it may proceed; anything else is refused, never continued).
            if (
                pending.kind == "reentry"
                and pending.expect is not None
                and data == (pending.expect[0] & 0xFFFF)
                and self._matches(pending, tid, registers)
            ):
                del self.pending[tid]
                self.counters["reentries_validated"] += 1
                self.ports.resume(tid)
                return
            self._refuse_reentry(tid, pending, registers, data)
            return
        arch = self.arch
        number = registers[arch.nr]
        name = arch.names.get(number)
        if data == DEFAULT_TRACE_DATA:
            label = name or str(number)
            if label not in BENIGN_UNLISTED:
                self._stick(f"unlisted:{label}")
            self._skip(tid, registers, -errno.ENOSYS)
            return
        if name is None or data != number:
            self._abort(f"trace_data_mismatch:{number}:{data}")
            return
        arguments = arch.arguments(registers)
        if name in SIGNAL_CHECKED:
            target = arguments[0]
            target_ok = (
                target == self.leader if name == "tgkill" else target in self.tids
            )
            if target_ok:
                self.ports.resume(tid)
            else:
                self._skip(tid, registers, -errno.EPERM)
            return
        # A legacy path call (x86_64 ``open``, ``stat``, ...) is answered as its
        # ``*at`` form; the ORIGINAL registers stay the pending request.
        handled, view, legacy = arch.canonical(name, arguments)
        if legacy:
            self._count(self.served, f"legacy:{name}")
        self.pending[tid] = _Pending(
            "gen", registers, generator=self._handler(handled, view, legacy=legacy)
        )
        self._advance(tid, None)

    def _refuse_reentry(self, tid, pending, registers, data) -> None:
        expected = pending.expect[0] if pending.expect else None
        names, observed = self.arch.names, registers[self.arch.nr]
        self.ports.set_number(tid, -1)  # the unexpected call can never run
        self._abort(
            "reentry_mismatch:"
            f"{names.get(expected, expected)}->"
            f"{names.get(observed, observed)}:{pending.kind}:{data}"
        )

    def _skip(self, tid, registers, value) -> None:
        changed = list(registers)
        changed[self.arch.result] = value & 0xFFFFFFFFFFFFFFFF
        self.ports.set_registers(tid, changed)
        self.ports.set_number(tid, -1)
        self.ports.resume(tid)

    # ----------------------------------------------------------- sequences
    def _advance(self, tid: int, value) -> None:
        pending = self.pending[tid]
        try:
            step = pending.generator.send(value)
        except StopIteration as stop:
            self._answer(tid, stop.value)
            return
        number, arguments = step
        self.counters["injected"] += 1
        self._inject(tid, number, arguments)

    def _inject(self, tid: int, number: int, arguments) -> None:
        arch = self.arch
        pending = self.pending[tid]
        registers = list(pending.saved)
        values = list(arguments) + list(arch.arguments(pending.saved))[len(arguments) :]
        arch.place_arguments(registers, values)
        if pending.at == "entry":
            self.ports.set_registers(tid, registers)
            self.ports.set_number(tid, number)
            pending.at = "exit"
            self.ports.step_syscall(tid)
            return
        # Re-execute the syscall instruction (svc / syscall) with ``number``.
        arch.rewind_to(registers, number, pending.saved[arch.pc])
        self.ports.set_registers(tid, registers)
        pending.expect = (
            number,
            tuple(arch.arguments(registers)),
            pending.saved[arch.pc],
        )
        self.ports.step_syscall(tid)

    def _on_syscall_stop(self, tid: int) -> None:
        operation = self.ports.operation(tid)
        pending = self.pending.get(tid)
        if pending is None:
            self._abort("unexpected_syscall_stop")
            return
        registers = self.ports.registers(tid)
        if operation == OP_ENTRY:
            # The entry stop of a REWOUND call: exactly what was permitted.
            if pending.expect is None or not self._matches(pending, tid, registers):
                self._refuse_reentry(tid, pending, registers, -1)
                return
            pending.expect = None
            self.counters["reentries_validated"] += 1
            self.ports.step_syscall(tid)
            if pending.kind == "fd":
                self._serve_notification(tid, pending)
            return
        if operation != OP_EXIT:
            self._abort("unexpected_syscall_operation")
            return
        arch = self.arch
        if pending.kind == "gen":
            self._advance(tid, _signed(registers[arch.result]))
            return
        if pending.kind in ("fd_done", "restore"):
            registers[arch.args[5]] = pending.saved[arch.args[5]]  # scrub the cookie
            registers[arch.args[1]] = pending.saved[
                arch.args[1]
            ]  # and a NULL-path rewrite
            self.ports.set_registers(tid, registers)
            del self.pending[tid]
            self.ports.resume(tid)
            self._release(tid)
            return
        self._abort(f"unexpected_exit_stop:{pending.kind}")

    def _answer(self, tid: int, answer) -> None:
        arch = self.arch
        pending = self.pending[tid]
        saved, at = pending.saved, pending.at
        kind = answer[0]
        original = (saved[arch.nr], tuple(arch.arguments(saved)), saved[arch.pc])
        if kind in ("errno", "value"):
            value = -answer[1] if kind == "errno" else answer[1]
            del self.pending[tid]
            if at == "entry":
                self._skip(tid, saved, value)
            else:
                registers = list(saved)
                registers[arch.result] = value & 0xFFFFFFFFFFFFFFFF
                self.ports.set_registers(tid, registers)
                self.ports.resume(tid)
            self._release(tid)
            return
        if kind == "continue":
            if at == "entry":
                del self.pending[tid]
                self.ports.resume(tid)
                self._release(tid)
                return
            registers = list(saved)
            arch.rewind_to(registers, saved[arch.nr], saved[arch.pc])
            self.ports.set_registers(tid, registers)
            self.pending[tid] = _Pending("reentry", saved, expect=original)
            self.ports.resume(tid)
            return
        if kind in ("fd", "rewrite_null"):
            registers = list(saved)
            registers[arch.args[5]] = self.cookie
            if kind == "rewrite_null":
                registers[arch.args[1]] = 0
                self.counters["rewrites"] += 1
            if at == "exit":
                arch.rewind_to(registers, saved[arch.nr], saved[arch.pc])
            self.ports.set_registers(tid, registers)
            follow = _Pending(
                "restore" if kind == "rewrite_null" else "fd",
                saved,
                descriptor=None if kind == "rewrite_null" else answer[1:4],
            )
            if at == "exit":
                follow.expect = (
                    saved[arch.nr],
                    tuple(arch.arguments(registers)),
                    saved[arch.pc],
                )
            self.pending[tid] = follow
            self.ports.step_syscall(tid)
            if at == "entry" and kind == "fd":
                # The seccomp recheck routes the cookie call to the listener.
                self._serve_notification(tid, follow)
            return
        raise AssertionError(answer)

    def _serve_notification(self, tid: int, pending: _Pending) -> None:
        poller = select.poll()
        poller.register(self.listener, select.POLLIN)
        if not poller.poll(self.deadline.remaining_ms()):
            self._abort("notification_deadline")
            return
        raw = _ioctl(self.listener, NOTIF_RECV, bytes(80))
        identifier, task, _flags, number, arch, pointer = struct.unpack_from(
            "<QIIiIQ", raw
        )
        arguments = struct.unpack_from("<6Q", raw, 32)
        saved = pending.saved
        profile = self.arch
        if (
            task != tid
            or number != saved[profile.nr]
            or arch != profile.audit_arch
            or pointer != saved[profile.pc]
            or arguments[5] != self.cookie
            or tuple(arguments[:5])
            != tuple(
                value & 0xFFFFFFFFFFFFFFFF for value in profile.arguments(saved)[:5]
            )
        ):
            _ioctl(
                self.listener,
                NOTIF_SEND,
                struct.pack("<QqiI", identifier, 0, -errno.EPERM, 0),
            )
            self._abort("notification_mismatch")
            return
        source, access, cloexec = pending.descriptor
        fresh = os.open(f"/proc/self/fd/{source}", access | os.O_CLOEXEC)
        try:
            _ioctl(
                self.listener,
                NOTIF_ADDFD,
                struct.pack(
                    "<QIIII",
                    identifier,
                    ADDFD_FLAG_SEND,
                    fresh,
                    0,
                    O_CLOEXEC if cloexec else 0,
                ),
            )
            self.counters["addfd"] += 1
        finally:
            os.close(fresh)
        pending.kind = "fd_done"

    # ----------------------------------------------------------- sub-sequences
    def _g_string(self, pointer: int):
        """Copy out a NUL-terminated string page by page (the provider thread
        writes it into the broker's pipe). Returns ``str`` or an errno."""
        collected = bytearray()
        while True:
            if pipe_pending(self.co_r) != 0:
                self._stick("copy_out_interference")
                return errno.EFAULT
            length = PAGE - (pointer & (PAGE - 1))
            written = yield (self.sys["write"], [FD_COPY_OUT, pointer, length])
            if written < 0:
                return errno.EFAULT
            if written == 0 or written > length or pipe_pending(self.co_r) != written:
                self._stick("copy_out_inconsistent")
                return errno.EFAULT
            chunk = os.read(self.co_r, written)
            if len(chunk) != written:
                self._stick("copy_out_inconsistent")
                return errno.EFAULT
            self.counters["copy_out"] += 1
            collected += chunk
            if 0 in chunk:
                return bytes(collected[: collected.index(0)]).decode(
                    "utf-8", "surrogateescape"
                )
            if len(collected) >= PATH_MAX:
                return errno.ENAMETOOLONG
            pointer += written

    def _g_copy_in(self, data: bytes, pointer: int):
        """BOUNDED copy-in (repair 1): the broker's end is non-blocking; each
        chunk is at most the pipe's CURRENT free capacity; the provider read
        is injected for exactly the bytes written, so neither side can block;
        every chunk is charged to the one original deadline. Returns 0 or an
        errno."""
        offset = 0
        while offset < len(data):
            if self.deadline.expired():
                self._abort("deadline_during_copy_in")
                return errno.EINTR
            if pipe_pending(self.ci_w) != 0:
                self._stick("copy_in_interference")
                return errno.EFAULT
            capacity = fcntl.fcntl(self.ci_w, F_GETPIPE_SZ)
            chunk = data[
                offset : offset + min(len(data) - offset, capacity, COPY_IN_CHUNK)
            ]
            try:
                written = os.write(self.ci_w, chunk)
            except BlockingIOError:
                written = 0
            if written <= 0:
                self._stick("copy_in_stalled")
                return errno.EFAULT
            count = yield (self.sys["read"], [FD_COPY_IN, pointer + offset, written])
            self.counters["copy_in_chunks"] += 1
            if count != written:
                leftover = pipe_pending(self.ci_w)
                if leftover:
                    os.read(self.ci_r, leftover)  # exactly what is queued: never blocks
                if count == -errno.EFAULT:
                    return errno.EFAULT
                self._stick("copy_in_inconsistent")
                return errno.EFAULT
            self.counters["copy_in_bytes"] += written
            offset += written
        return 0

    def _g_oracle(self, fd: int):
        """Register-only descriptor identity (F_GET_SEALS, cursor, sealed
        size, cursor restored). Returns (directory key, cursor), None (not a
        directory proxy) or an errno."""
        self.counters["oracle"] += 1
        seals = yield (self.sys["fcntl"], [fd, F_GET_SEALS, 0])
        if seals == -errno.EBADF:
            return errno.EBADF
        if seals != DIRECTORY_SEALS:
            return None
        cursor = yield (self.sys["lseek"], [fd, 0, os.SEEK_CUR])
        size = yield (self.sys["lseek"], [fd, 0, os.SEEK_END])
        restored = yield (self.sys["lseek"], [fd, cursor, os.SEEK_SET])
        key = self.namespace.directory_by_size.get(size)
        if cursor < 0 or size < 0 or restored != cursor or key is None:
            self._stick("oracle_inconsistent")
            return errno.EBADF
        return key, cursor

    def _g_resolve(self, dirfd: int, path: str):
        if path.startswith("/") or dirfd == AT_FDCWD:
            return normalize(path, self.cwd)
        found = yield from self._g_oracle(dirfd)
        if found is None:
            return errno.ENOTDIR
        if isinstance(found, int):
            return found
        return normalize(found[0].rstrip("/") + "/" + path) if path else found[0]

    def _count(self, table: dict, key: str) -> None:
        table[key] = table.get(key, 0) + 1

    def _deny(self, name, key, code):
        self._count(self.refused, f"{name}:{errno.errorcode.get(code, code)}")
        return ("errno", code)

    def _handler(self, name: str, a: list[int], *, legacy: bool = False):
        namespace, outputs = self.namespace, self.outputs
        if name == "getcwd":
            text = self.cwd.encode() + b"\0"
            if len(text) > a[1]:
                return ("errno", errno.ERANGE)
            failed = yield from self._g_copy_in(text, a[0])
            return ("errno", failed) if failed else ("value", len(text))
        if name == "getdents64":
            return (yield from self._g_listing(a))
        if name == "fstat":
            found = yield from self._g_oracle(_fd_argument(a[0]))
            if found is None:
                return ("continue",)
            if isinstance(found, int):
                return ("errno", found)
            failed = yield from self._g_copy_in(
                self._stat_bytes(self._stat(found[0])), a[1]
            )
            return ("errno", failed) if failed else ("value", 0)
        position = 0 if name in ("truncate", "chdir", "execve") else 1
        dirfd = AT_FDCWD if position == 0 else _fd_argument(a[0])
        path = yield from self._g_string(a[position])
        if isinstance(path, int):
            return ("errno", path)
        if legacy and path == "":
            # A legacy path call has no AT_EMPTY_PATH form: the kernel's ENOENT.
            return self._deny(name, path, errno.ENOENT)
        if name == "execveat":
            if (
                not self.exec_done
                and dirfd == FD_IMAGE
                and path == ""
                and a[4] == AT_EMPTY_PATH
            ):
                self.exec_done = True
                return ("continue",)
            return self._deny(name, path, errno.EACCES)
        if name == "execve":
            return self._deny(name, path, errno.EACCES)
        flags_index = 3 if name == "newfstatat" else 2
        if (
            name in ("newfstatat", "statx")
            and path == ""
            and a[flags_index] & AT_EMPTY_PATH
        ):
            found = yield from self._g_oracle(dirfd)
            if found is None:
                return ("rewrite_null",)
            if isinstance(found, int):
                return ("errno", found)
            key = found[0]
        else:
            key = yield from self._g_resolve(dirfd, path)
            if isinstance(key, int):
                return self._deny(name, path, key)
        sealed = namespace.files.get(key)
        output = outputs.permitted(key)
        known = (
            sealed is not None
            or key in namespace.directories
            or key in namespace.links
            or output
            or namespace.under_root(key)
            or key in KERNEL_VIEW_ABSENT
            or key in self.arch.kernel_view_absent_extra
            or (
                name == "readlinkat"
                and self.arch.proc_fd_readlink_absent
                and _proc_self_fd(key)
            )
        )
        if not known:
            self._stick("unreviewed_path")
            return self._deny(name, key, errno.ENOENT)
        if name == "openat":
            flags = a[2]
            access = flags & O_ACCMODE
            if key in namespace.directories:
                if access != os.O_RDONLY or flags & O_CREAT:
                    return self._deny(name, key, errno.EISDIR)
                self._count(self.served, "open:directory")
                return ("fd", namespace.proxies[key], os.O_RDONLY, flags & O_CLOEXEC)
            if flags & O_DIRECTORY and (sealed is not None or key in outputs.members):
                return self._deny(name, key, errno.ENOTDIR)
            if sealed is not None:
                if access != os.O_RDONLY or flags & (O_TRUNC | O_EXCL):
                    return self._deny(name, key, errno.EACCES)
                self._count(self.served, "open:input")
                return ("fd", sealed.fd, os.O_RDONLY, flags & O_CLOEXEC)
            if output:
                fd = outputs.members.get(key)
                if fd is None:
                    if not flags & O_CREAT:
                        return self._deny(name, key, errno.ENOENT)
                    try:
                        fd = outputs.create(key)
                    except PermissionError:
                        return self._deny(name, key, errno.EACCES)
                elif flags & O_CREAT and flags & O_EXCL:
                    return self._deny(name, key, errno.EEXIST)
                if flags & O_TRUNC:
                    os.ftruncate(fd, 0)
                self._count(self.served, "open:output")
                return (
                    "fd",
                    fd,
                    (access & O_ACCMODE) | (flags & O_APPEND),
                    flags & O_CLOEXEC,
                )
            return self._deny(
                name, key, errno.EACCES if flags & O_CREAT else errno.ENOENT
            )
        if name in ("newfstatat", "statx"):
            status = self._stat(key)
            if status is None:
                return self._deny(name, key, errno.ENOENT)
            data = (
                self._stat_bytes(status)
                if name == "newfstatat"
                else self._pack_statx(status)
            )
            failed = yield from self._g_copy_in(
                data, a[2] if name == "newfstatat" else a[4]
            )
            self._count(self.served, name)
            return ("errno", failed) if failed else ("value", 0)
        if name in ("faccessat", "faccessat2"):
            if self._stat(key) is None:
                return self._deny(name, key, errno.ENOENT)
            if a[2] & 2 and not output and key not in namespace.output_directories:
                return self._deny(name, key, errno.EROFS)
            self._count(self.served, name)
            return ("value", 0)
        if name == "readlinkat":
            if key in namespace.links:
                target = namespace.links[key].encode()[: a[3]]
                failed = yield from self._g_copy_in(target, a[2])
                return ("errno", failed) if failed else ("value", len(target))
            return self._deny(
                name, key, errno.EINVAL if self._stat(key) else errno.ENOENT
            )
        if name == "chdir":
            if key in namespace.directories:
                self.cwd = key
                return ("value", 0)
            return self._deny(name, key, errno.ENOENT)
        if name == "unlinkat":
            if output and key in outputs.members and not a[2] & AT_REMOVEDIR:
                outputs.remove(key)
                self._count(self.served, name)
                return ("value", 0)
            return self._deny(
                name, key, errno.ENOENT if self._stat(key) is None else errno.EACCES
            )
        if name == "mkdirat":
            return self._deny(
                name, key, errno.EEXIST if self._stat(key) else errno.EACCES
            )
        if name == "renameat2":
            return self._deny(name, key, errno.EXDEV)
        return self._deny(name, key, errno.EACCES)

    def _g_listing(self, a):
        """``getdents64`` from the immutable per-parent index, starting at the
        description's cursor (the entry index). A cursor past the end is an
        observable inconsistency: refused."""
        fd, buffer, count = _fd_argument(a[0]), a[1], a[2] & 0xFFFFFFFF
        found = yield from self._g_oracle(fd)
        if found is None:
            return ("errno", errno.ENOTDIR)
        if isinstance(found, int):
            return ("errno", found)
        key, cursor = found
        rows = self.namespace.listing(key, self.outputs)
        if cursor > len(rows):
            self._stick("listing_cursor_inconsistent")
            return ("errno", errno.EINVAL)
        packed = bytearray()
        index = cursor
        while index < len(rows):
            name, inode, kind, _member = rows[index]
            raw = name.encode("utf-8", "surrogateescape")
            length = _record_length(name)
            if len(packed) + length > count:
                break
            record = struct.pack("<QqHB", inode, index + 1, length, kind) + raw + b"\0"
            packed += record + b"\0" * (length - len(record))
            index += 1
        if index == cursor and cursor < len(rows):
            return ("errno", errno.EINVAL)
        self.counters["listing_entries"] += index - cursor
        self.counters["listing_bytes"] += len(packed)
        if (
            self.counters["listing_entries"] > self.namespace.entry_limit
            or self.counters["listing_bytes"] > self.namespace.byte_limit
        ):
            self._stick("listing_bound")
            return ("errno", errno.ENOMEM)
        if not packed:
            return ("value", 0)
        failed = yield from self._g_copy_in(bytes(packed), buffer)
        if failed:
            return ("errno", failed)
        moved = yield (self.sys["lseek"], [fd, index, os.SEEK_SET])
        if moved != index:
            self._stick("listing_cursor_update_failed")
            return ("errno", errno.EIO)
        self._count(self.served, "listing")
        return ("value", len(packed))

    def _stat(self, key: str):
        namespace = self.namespace
        if key in namespace.directories:
            mode = 0o40755 if key in namespace.output_directories else 0o40555
            return ("directory", mode, 4096, _synthetic_inode(key))
        if key in namespace.files:
            sealed = namespace.files[key]
            return ("file", 0o100444 | (sealed.mode & 0o111), sealed.size, sealed.ino)
        if key in self.outputs.members:
            status = os.fstat(self.outputs.members[key])
            return ("file", 0o100644, status.st_size, status.st_ino)
        return None

    @staticmethod
    def _pack_stat(status) -> bytes:
        """The generic (aarch64) ``struct stat`` answer."""
        return AARCH64.pack_stat(status, os.getuid(), os.getgid())

    def _stat_bytes(self, status) -> bytes:
        """``struct stat`` in THIS profile's layout (x86_64 differs)."""
        return self.arch.pack_stat(status, os.getuid(), os.getgid())

    @staticmethod
    def _pack_statx(status) -> bytes:
        kind, mode, size, inode = status
        head = struct.pack(
            "<IIQIIIHHQQQQ",
            0x7FF,
            4096,
            0,
            2 if kind == "directory" else 1,
            os.getuid(),
            os.getgid(),
            mode,
            0,
            inode,
            size,
            (size + 511) // 512,
            0,
        )
        body = head + b"\0" * 64 + struct.pack("<IIII", 0, 0, 0, 0xC2B)
        return body + b"\0" * (256 - len(body))

    # ----------------------------------------------------------- shutdown
    def _conclude(self) -> ProviderRun:
        """Owned shutdown BEFORE any output read: reaped leader, readable
        pidfd and the listener's POLLHUP, all within the original deadline."""
        witness = {"pidfd_readable": False, "listener_pollhup": False}
        if self.pidfd is not None:
            poller = select.poll()
            poller.register(self.pidfd, select.POLLIN)
            witness["pidfd_readable"] = bool(poller.poll(self.deadline.remaining_ms()))
        if self.listener is not None:
            poller = select.poll()
            poller.register(self.listener, select.POLLHUP)
            while not witness["listener_pollhup"]:
                events = poller.poll(min(50, self.deadline.remaining_ms()))
                if any(flags & select.POLLHUP for _fd, flags in events):
                    witness["listener_pollhup"] = True
                elif self.deadline.expired():
                    break
        self._finished.set()
        for drain in getattr(self, "_drains", ()):
            drain.join(self.deadline.remaining())
        if (
            getattr(self, "_leader_reaped_in_time", False)
            and witness["pidfd_readable"]
            and not witness["listener_pollhup"]
        ):
            # ADR 0082 §8 (P4 escape): the leader's thread group was reaped in
            # time, yet a task still holding the filter outlived the whole
            # witness wait. That is an unwitnessed shutdown, never a
            # deadline, and no output is read.
            _refuse(UNWITNESSED, "a filtered task outlived the reaped provider leader")
        if self._expired.is_set() or self.deadline.expired():
            _refuse(
                DEADLINE_EXPIRED,
                "the provider outlived the original source-intelligence deadline",
            )
        if not (witness["pidfd_readable"] and witness["listener_pollhup"]):
            _refuse(UNWITNESSED, "the provider's shutdown was not witnessed")
        if any(drain.is_alive() for drain in getattr(self, "_drains", ())):
            _refuse(UNWITNESSED, "a provider stream outlived the witnessed shutdown")
        if self.foreign_signals or self.sticky:
            _refuse(
                PROVIDER_REFUSED,
                "the provider run is refused: " + ", ".join(sorted(set(self.sticky))),
            )
        if self.exit_status is None:
            _refuse(UNWITNESSED, "the provider leader was not reaped")
        return ProviderRun(
            os.waitstatus_to_exitcode(self.exit_status),
            bytes(self._streams["stdout"]),
            bytes(self._streams["stderr"]),
            witness,
            dict(self.counters),
            dict(self.served),
            dict(self.refused),
            {
                "policy": policy_identity(self.arch),
                "namespace": self.namespace.identity(),
                "launch": _digest(
                    {
                        "argv": self.argv,
                        "environment": sorted(
                            (key, value)
                            for key, value in self.environment.items()
                            if key != "CODEGRAPH_HOST_PPID"
                        ),
                        "loader": self.loader.digest,
                        "loader_mode": oct(self.loader.mode),
                    }
                ),
            },
        )

    def close(self) -> None:
        for name in ("listener", "pidfd", "co_r", "ci_w", "ci_r"):
            fd = getattr(self, name)
            if fd is not None:
                try:
                    os.close(fd)
                except OSError:
                    pass
                setattr(self, name, None)


def run_provider(
    namespace: ProviderNamespace,
    outputs: OutputStore,
    *,
    loader: SealedObject,
    argv: list[str],
    environment: Mapping[str, str],
    deadline: Deadline,
) -> ProviderRun:
    """One provider command under the closed broker (typed refusals)."""
    deadline.require("provider command")
    if dumpable() == 1:
        _refuse(
            UNAVAILABLE, "the broker must run inside the protected (non-dumpable) owner"
        )
    return Broker(
        namespace,
        outputs,
        loader=loader,
        argv=argv,
        environment=environment,
        deadline=deadline,
    ).run()


__all__ = [
    "Broker",
    "Deadline",
    "OutputStore",
    "Ports",
    "ProviderNamespace",
    "ProviderRun",
    "SealedObject",
    "compile_f1",
    "compile_f2",
    "policy_identity",
    "require_support",
    "reserve_descriptors",
    "run_provider",
    "seal_exact",
    "sealed_digest",
]

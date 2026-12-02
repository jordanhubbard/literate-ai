"""Per-architecture profiles of the closed provider broker (ADR 0082 §3, §12).

A profile is REVIEWED DATA: the seccomp audit arch, the syscall numbers, the
tracer's register layout (``NT_PRSTATUS``), the re-execution (rewind) rule,
the architecture-only policy rows and the ``struct stat`` layout the broker
answers with. The broker, the binding and the protected owner are
parameterized by it; nothing here executes anything.

QUALIFICATION is separate from implementation. ``qualified`` is True only
for a profile whose native positive (P2-P9) has been executed and reviewed:
Linux aarch64. Linux x86_64 is IMPLEMENTED (tables, registers, legacy
served calls, stat layout) and COMPILED/UNIT-TESTED ONLY: it has never run
natively, so every x86_64 execution path refuses typed
(``project.source_intelligence_confinement_unavailable``) before any stage
exists. That refusal is an OPEN release blocker, never completion.

x86_64 syscall numbers were resolved through libseccomp 2.5.5
(``seccomp_syscall_resolve_name_arch(SCMP_ARCH_X86_64, name)``), the same
independent source as P10; every name resolved. The aarch64 numbers are the
production table that P2-P11 exercised (also cross-checked against
libseccomp, 0 mismatches). ``tests/critical/test_source_intelligence_arch``
re-resolves both tables when libseccomp is present.
"""

from __future__ import annotations

import errno
import platform
import struct
import weakref
from collections.abc import Mapping
from dataclasses import dataclass, field

AUDIT_ARCH_AARCH64 = 0xC00000B7
AUDIT_ARCH_X86_64 = 0xC000003E
X32_SYSCALL_BIT = 0x40000000
EM_AARCH64 = 183
EM_X86_64 = 62
NT_ARM_SYSTEM_CALL = 0x404
AT_FDCWD = -100
AT_SYMLINK_NOFOLLOW = 0x100
AT_REMOVEDIR = 0x200
O_WRONLY, O_CREAT, O_TRUNC = 1, 0o100, 0o1000
ARCH_SET_FS, ARCH_GET_FS = 0x1002, 0x1003

AARCH64_SYSCALLS = {
    "getcwd": 17,
    "eventfd2": 19,
    "epoll_create1": 20,
    "epoll_ctl": 21,
    "epoll_pwait": 22,
    "dup": 23,
    "dup3": 24,
    "fcntl": 25,
    "ioctl": 29,
    "flock": 32,
    "mknodat": 33,
    "mkdirat": 34,
    "unlinkat": 35,
    "symlinkat": 36,
    "linkat": 37,
    "umount2": 39,
    "mount": 40,
    "pivot_root": 41,
    "statfs": 43,
    "fstatfs": 44,
    "truncate": 45,
    "ftruncate": 46,
    "fallocate": 47,
    "faccessat": 48,
    "chdir": 49,
    "fchdir": 50,
    "chroot": 51,
    "fchmod": 52,
    "fchmodat": 53,
    "fchownat": 54,
    "fchown": 55,
    "openat": 56,
    "close": 57,
    "pipe2": 59,
    "getdents64": 61,
    "lseek": 62,
    "read": 63,
    "write": 64,
    "readv": 65,
    "writev": 66,
    "pread64": 67,
    "pwrite64": 68,
    "preadv": 69,
    "pwritev": 70,
    "pselect6": 72,
    "ppoll": 73,
    "readlinkat": 78,
    "newfstatat": 79,
    "fstat": 80,
    "fsync": 82,
    "fdatasync": 83,
    "utimensat": 88,
    "capget": 90,
    "exit": 93,
    "exit_group": 94,
    "waitid": 95,
    "set_tid_address": 96,
    "unshare": 97,
    "futex": 98,
    "set_robust_list": 99,
    "nanosleep": 101,
    "clock_gettime": 113,
    "clock_getres": 114,
    "clock_nanosleep": 115,
    "ptrace": 117,
    "sched_getscheduler": 120,
    "sched_getparam": 121,
    "sched_getaffinity": 123,
    "sched_yield": 124,
    "kill": 129,
    "tkill": 130,
    "tgkill": 131,
    "sigaltstack": 132,
    "rt_sigsuspend": 133,
    "rt_sigaction": 134,
    "rt_sigprocmask": 135,
    "rt_sigreturn": 139,
    "uname": 160,
    "getrusage": 165,
    "umask": 166,
    "prctl": 167,
    "gettimeofday": 169,
    "getpid": 172,
    "getppid": 173,
    "getuid": 174,
    "geteuid": 175,
    "getgid": 176,
    "getegid": 177,
    "gettid": 178,
    "sysinfo": 179,
    "socket": 198,
    "socketpair": 199,
    "bind": 200,
    "listen": 201,
    "accept": 202,
    "connect": 203,
    "sendto": 206,
    "recvfrom": 207,
    "setsockopt": 208,
    "getsockopt": 209,
    "shutdown": 210,
    "sendmsg": 211,
    "recvmsg": 212,
    "brk": 214,
    "munmap": 215,
    "mremap": 216,
    "clone": 220,
    "execve": 221,
    "mmap": 222,
    "mprotect": 226,
    "madvise": 233,
    "recvmmsg": 243,
    "wait4": 260,
    "prlimit64": 261,
    "name_to_handle_at": 264,
    "open_by_handle_at": 265,
    "setns": 268,
    "sendmmsg": 269,
    "process_vm_readv": 270,
    "process_vm_writev": 271,
    "kcmp": 272,
    "renameat2": 276,
    "seccomp": 277,
    "getrandom": 278,
    "memfd_create": 279,
    "execveat": 281,
    "userfaultfd": 282,
    "membarrier": 283,
    "statx": 291,
    "rseq": 293,
    "pidfd_send_signal": 424,
    "io_uring_setup": 425,
    "io_uring_enter": 426,
    "io_uring_register": 427,
    "open_tree": 428,
    "move_mount": 429,
    "fsopen": 430,
    "pidfd_open": 434,
    "clone3": 435,
    "close_range": 436,
    "openat2": 437,
    "pidfd_getfd": 438,
    "faccessat2": 439,
    "epoll_pwait2": 441,
    "memfd_secret": 447,
}

# libseccomp 2.5.5, SCMP_ARCH_X86_64 (every name resolved; no x32 numbers).
X86_64_SYSCALLS = {
    "read": 0,
    "write": 1,
    "open": 2,
    "close": 3,
    "stat": 4,
    "fstat": 5,
    "lstat": 6,
    "poll": 7,
    "lseek": 8,
    "mmap": 9,
    "mprotect": 10,
    "munmap": 11,
    "brk": 12,
    "rt_sigaction": 13,
    "rt_sigprocmask": 14,
    "rt_sigreturn": 15,
    "ioctl": 16,
    "pread64": 17,
    "pwrite64": 18,
    "readv": 19,
    "writev": 20,
    "access": 21,
    "pipe": 22,
    "select": 23,
    "sched_yield": 24,
    "mremap": 25,
    "madvise": 28,
    "dup": 32,
    "dup2": 33,
    "pause": 34,
    "nanosleep": 35,
    "getpid": 39,
    "socket": 41,
    "connect": 42,
    "accept": 43,
    "sendto": 44,
    "recvfrom": 45,
    "sendmsg": 46,
    "recvmsg": 47,
    "shutdown": 48,
    "bind": 49,
    "listen": 50,
    "socketpair": 53,
    "setsockopt": 54,
    "getsockopt": 55,
    "clone": 56,
    "fork": 57,
    "vfork": 58,
    "execve": 59,
    "exit": 60,
    "wait4": 61,
    "kill": 62,
    "uname": 63,
    "fcntl": 72,
    "flock": 73,
    "fsync": 74,
    "fdatasync": 75,
    "truncate": 76,
    "ftruncate": 77,
    "getdents": 78,
    "getcwd": 79,
    "chdir": 80,
    "fchdir": 81,
    "rename": 82,
    "mkdir": 83,
    "rmdir": 84,
    "creat": 85,
    "link": 86,
    "unlink": 87,
    "symlink": 88,
    "readlink": 89,
    "chmod": 90,
    "fchmod": 91,
    "chown": 92,
    "fchown": 93,
    "lchown": 94,
    "umask": 95,
    "gettimeofday": 96,
    "getrusage": 98,
    "sysinfo": 99,
    "ptrace": 101,
    "getuid": 102,
    "getgid": 104,
    "geteuid": 107,
    "getegid": 108,
    "getppid": 110,
    "getpgrp": 111,
    "capget": 125,
    "rt_sigsuspend": 130,
    "sigaltstack": 131,
    "utime": 132,
    "mknod": 133,
    "uselib": 134,
    "ustat": 136,
    "statfs": 137,
    "fstatfs": 138,
    "sysfs": 139,
    "sched_getparam": 143,
    "sched_getscheduler": 145,
    "modify_ldt": 154,
    "pivot_root": 155,
    "prctl": 157,
    "arch_prctl": 158,
    "chroot": 161,
    "mount": 165,
    "umount2": 166,
    "iopl": 172,
    "ioperm": 173,
    "gettid": 186,
    "setxattr": 188,
    "lsetxattr": 189,
    "fsetxattr": 190,
    "getxattr": 191,
    "lgetxattr": 192,
    "fgetxattr": 193,
    "listxattr": 194,
    "llistxattr": 195,
    "flistxattr": 196,
    "removexattr": 197,
    "lremovexattr": 198,
    "fremovexattr": 199,
    "tkill": 200,
    "time": 201,
    "futex": 202,
    "sched_getaffinity": 204,
    "epoll_create": 213,
    "getdents64": 217,
    "set_tid_address": 218,
    "clock_gettime": 228,
    "clock_getres": 229,
    "clock_nanosleep": 230,
    "exit_group": 231,
    "epoll_wait": 232,
    "epoll_ctl": 233,
    "tgkill": 234,
    "utimes": 235,
    "waitid": 247,
    "openat": 257,
    "mkdirat": 258,
    "mknodat": 259,
    "fchownat": 260,
    "futimesat": 261,
    "newfstatat": 262,
    "unlinkat": 263,
    "renameat": 264,
    "linkat": 265,
    "symlinkat": 266,
    "readlinkat": 267,
    "fchmodat": 268,
    "faccessat": 269,
    "pselect6": 270,
    "ppoll": 271,
    "unshare": 272,
    "set_robust_list": 273,
    "utimensat": 280,
    "epoll_pwait": 281,
    "eventfd": 284,
    "fallocate": 285,
    "eventfd2": 290,
    "epoll_create1": 291,
    "dup3": 292,
    "pipe2": 293,
    "preadv": 295,
    "pwritev": 296,
    "recvmmsg": 299,
    "prlimit64": 302,
    "name_to_handle_at": 303,
    "open_by_handle_at": 304,
    "sendmmsg": 307,
    "setns": 308,
    "process_vm_readv": 310,
    "process_vm_writev": 311,
    "kcmp": 312,
    "renameat2": 316,
    "seccomp": 317,
    "getrandom": 318,
    "memfd_create": 319,
    "execveat": 322,
    "userfaultfd": 323,
    "membarrier": 324,
    "statx": 332,
    "rseq": 334,
    "pidfd_send_signal": 424,
    "io_uring_setup": 425,
    "io_uring_enter": 426,
    "io_uring_register": 427,
    "open_tree": 428,
    "move_mount": 429,
    "fsopen": 430,
    "pidfd_open": 434,
    "clone3": 435,
    "close_range": 436,
    "openat2": 437,
    "pidfd_getfd": 438,
    "faccessat2": 439,
    "epoll_pwait2": 441,
    "memfd_secret": 447,
}

_X86_64_XATTR = (
    "setxattr",
    "lsetxattr",
    "fsetxattr",
    "getxattr",
    "lgetxattr",
    "fgetxattr",
    "listxattr",
    "llistxattr",
    "flistxattr",
    "removexattr",
    "lremovexattr",
    "fremovexattr",
)

# x86_64 legacy PATH calls: SERVED exactly like their ``*at`` form, NEVER
# continued (ADR 0082 §12). Each maps the raw arguments to the canonical
# call the broker's handlers answer; the ORIGINAL call (raw registers) is
# what a descriptor answer re-executes behind the cookie.
_LEGACY = {
    "open": ("openat", lambda a: [AT_FDCWD, a[0], a[1], a[2], 0, 0]),
    "creat": (
        "openat",
        lambda a: [AT_FDCWD, a[0], O_CREAT | O_WRONLY | O_TRUNC, a[1], 0, 0],
    ),
    "stat": ("newfstatat", lambda a: [AT_FDCWD, a[0], a[1], 0, 0, 0]),
    "lstat": (
        "newfstatat",
        lambda a: [AT_FDCWD, a[0], a[1], AT_SYMLINK_NOFOLLOW, 0, 0],
    ),
    "access": ("faccessat", lambda a: [AT_FDCWD, a[0], a[1], 0, 0, 0]),
    "readlink": ("readlinkat", lambda a: [AT_FDCWD, a[0], a[1], a[2], 0, 0]),
    "mkdir": ("mkdirat", lambda a: [AT_FDCWD, a[0], a[1], 0, 0, 0]),
    "rmdir": ("unlinkat", lambda a: [AT_FDCWD, a[0], AT_REMOVEDIR, 0, 0, 0]),
    "unlink": ("unlinkat", lambda a: [AT_FDCWD, a[0], 0, 0, 0, 0]),
    "rename": ("renameat2", lambda a: [AT_FDCWD, a[0], AT_FDCWD, a[1], 0, 0]),
    "renameat": ("renameat2", lambda a: [a[0], a[1], a[2], a[3], 0, 0]),
}


@dataclass(frozen=True)
class ArchProfile:
    """One architecture's reviewed broker profile (see the module docstring)."""

    name: str
    audit_arch: int
    elf_machine: int
    syscalls: Mapping[str, int]
    regset_words: int
    nr: int  # register holding the number at entry / seccomp stops
    reexec_nr: tuple[int, ...]  # registers the instruction reads on a rewind
    result: int
    args: tuple[int, int, int, int, int, int]
    pc: int
    rewind: int  # bytes of the syscall instruction
    number_regset: int | None  # NT_ARM_SYSTEM_CALL, or None (set ``nr`` itself)
    kill_x32: bool
    xattr_numbers: tuple[int, ...]
    kernel_allowed_extra: tuple[str, ...] = ()
    refused_eperm_extra: tuple[str, ...] = ()
    refused_enosys_extra: tuple[str, ...] = ()
    argument_checked_extra: tuple = ()  # (name, offset, allowed, errno)
    legacy_served: tuple[str, ...] = ()
    stat_layout: str = "generic"
    # ``readlinkat("/proc/self/fd/<n>")`` answered ENOENT as a REVIEWED kernel
    # view (never a magic-link open, never continued). Observed natively on the
    # x86_64 worker: glibc 2.43's rtld readlinks the descriptor of the main
    # program it opened; glibc 2.39 (the aarch64 host) never did.
    proc_fd_readlink_absent: bool = False
    # Reviewed architecture-only kernel views answered ENOENT (never continued),
    # enumerated from this profile's actual native provider runs.
    kernel_view_absent_extra: tuple[str, ...] = ()
    ld_cache_flags: int = 0
    qualified: bool = False
    unqualified_reason: str = ""
    names: Mapping[int, str] = field(default=None, compare=False, repr=False)  # type: ignore[assignment]

    def __post_init__(self):
        object.__setattr__(self, "names", {n: k for k, n in self.syscalls.items()})

    # ---- register views -------------------------------------------------
    def arguments(self, registers) -> list[int]:
        return [registers[index] for index in self.args]

    def place_arguments(self, registers, values) -> None:
        for index, value in zip(
            self.args, values, strict=False
        ):  # a prefix may be placed
            registers[index] = value & 0xFFFFFFFFFFFFFFFF

    def rewind_to(self, registers, number: int, pointer: int) -> None:
        """Re-execute the syscall instruction that ended at ``pointer`` with
        ``number`` (x86_64 reads ``rax``; aarch64 reads ``x8``)."""
        registers[self.pc] = pointer - self.rewind
        for index in self.reexec_nr:
            registers[index] = number & 0xFFFFFFFFFFFFFFFF

    def canonical(self, name: str, arguments: list[int]) -> tuple[str, list[int], bool]:
        """``(handler name, handler arguments, legacy)``: a legacy path call is
        answered as its ``*at`` form; everything else is unchanged."""
        if name in self.legacy_served:
            target, convert = _LEGACY[name]
            return target, convert(arguments), True
        return name, arguments, False

    def pack_stat(self, status, uid: int, gid: int) -> bytes:
        kind, mode, size, inode = status
        links = 2 if kind == "directory" else 1
        if self.stat_layout == "x86_64":
            # struct stat (x86_64): dev ino nlink mode uid gid pad rdev size
            # blksize blocks, three timespecs, three reserved: 144 bytes.
            return struct.pack(
                "<QQQIIIiQqqq6q3q",
                0xC2B,
                inode,
                links,
                mode,
                uid,
                gid,
                0,
                0,
                size,
                4096,
                (size + 511) // 512,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
            )
        # The generic (asm-generic, aarch64) struct stat: 128 bytes.
        return struct.pack(
            "<QQIIIIQQqiiqqQqQqQII",
            0xC2B,
            inode,
            mode,
            links,
            uid,
            gid,
            0,
            0,
            size,
            4096,
            0,
            (size + 511) // 512,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
        )


AARCH64 = ArchProfile(
    name="aarch64",
    audit_arch=AUDIT_ARCH_AARCH64,
    elf_machine=EM_AARCH64,
    syscalls=AARCH64_SYSCALLS,
    regset_words=34,  # x0..x30, sp, pc, pstate (272 bytes)
    nr=8,
    reexec_nr=(8,),
    result=0,
    args=(0, 1, 2, 3, 4, 5),
    pc=32,
    rewind=4,
    number_regset=NT_ARM_SYSTEM_CALL,
    kill_x32=False,
    xattr_numbers=tuple(range(5, 17)),  # setxattr .. fremovexattr
    stat_layout="generic",
    ld_cache_flags=0x0A03,  # FLAG_ELF_LIBC6 | FLAG_AARCH64_LIB64
    qualified=True,
)

X86_64 = ArchProfile(
    name="x86_64",
    audit_arch=AUDIT_ARCH_X86_64,
    elf_machine=EM_X86_64,
    syscalls=X86_64_SYSCALLS,
    # user_regs_struct: r15 r14 r13 r12 rbp rbx r11 r10 r9 r8 rax rcx rdx rsi
    # rdi orig_rax rip cs eflags rsp ss fs_base gs_base ds es fs gs (216 bytes)
    regset_words=27,
    nr=15,  # orig_rax
    reexec_nr=(10, 15),  # the ``syscall`` instruction reads rax
    result=10,  # rax
    args=(14, 13, 12, 7, 9, 8),  # rdi rsi rdx r10 r8 r9 (cookie in r9)
    pc=16,  # rip
    rewind=2,  # ``syscall`` is 0f 05
    number_regset=None,  # orig_rax is set through NT_PRSTATUS
    kill_x32=True,
    xattr_numbers=tuple(X86_64_SYSCALLS[name] for name in _X86_64_XATTR),
    kernel_allowed_extra=(
        "pipe",
        "dup2",
        "poll",
        "select",
        "epoll_wait",
        "epoll_create",
        "eventfd",
        "time",
        "getpgrp",
        "pause",
    ),
    refused_eperm_extra=(
        "chmod",
        "chown",
        "lchown",
        "link",
        "symlink",
        "mknod",
        "utime",
        "utimes",
        "futimesat",
        "fork",
        "vfork",
        "uselib",
        "ustat",
        "sysfs",
        "iopl",
        "ioperm",
        "modify_ldt",
    ),
    refused_enosys_extra=("getdents",),  # glibc uses getdents64; no proxy serving
    argument_checked_extra=(
        ("arch_prctl", 16, (ARCH_SET_FS, ARCH_GET_FS), errno.EPERM),
    ),
    legacy_served=tuple(_LEGACY),
    stat_layout="x86_64",
    proc_fd_readlink_absent=True,
    # Observed natively on the x86_64 worker: V8 reads the TSC frequency in
    # ``init`` (x86 only).
    kernel_view_absent_extra=("/sys/devices/system/cpu/cpu0/tsc_freq_khz",),
    ld_cache_flags=0x0303,  # FLAG_ELF_LIBC6 | FLAG_X8664_LIB64
    qualified=False,
    unqualified_reason=(
        "the Linux x86_64 broker profile is implemented and unit-tested only "
        "(compiled tables, register layout, legacy served calls); it has never "
        "executed natively (P2-P9 on x86_64 is an open release blocker)"
    ),
)

PROFILES = {profile.name: profile for profile in (AARCH64, X86_64)}


class QualificationGrant:
    """TEST-ONLY native-qualification capability (ADR 0082, the x86_64 plan).

    It lets an explicit qualification harness run ONE named, registered but
    UNQUALIFIED profile through the production broker, support probe and
    protected-owner entry on its own host, so the native cells can execute
    BEFORE the release flag is flipped. It never changes the profile:
    ``X86_64.qualified`` stays False and every production entry still refuses.

    Production can never reach it:
    - no module under ``literate_ai`` constructs one (the package AST is
      scanned by ``tests/critical/test_source_intelligence_qualification_entry``);
    - no production entry accepts one: ``run_provider``, the source-
      intelligence step, ``require_qualified_profile`` and the CLI process
      entry (``enter_from_process_entry``) have no such parameter; only the
      low-level ``support_facts``/``require_support``/``Broker`` and
      ``reexec_protected`` take an explicit keyword, which production never
      passes;
    - it is not configuration: no environment variable, file or flag enables
      it, and an object not issued by this constructor (a copy, a pickle, an
      ``object.__new__`` instance or a duck type) is never admitted.
    """

    __slots__ = ("profile", "purpose", "__weakref__")

    def __init__(self, profile: ArchProfile, *, purpose: str):
        if (
            not isinstance(profile, ArchProfile)
            or PROFILES.get(profile.name) is not profile
        ):
            raise ValueError(
                "a qualification grant names exactly one registered profile"
            )
        if profile.qualified:
            raise ValueError("a qualified profile needs no qualification grant")
        if not isinstance(purpose, str) or not purpose.startswith(
            "native-qualification:"
        ):
            raise ValueError(
                "a qualification grant states its native-qualification purpose"
            )
        object.__setattr__(self, "profile", profile)
        object.__setattr__(self, "purpose", purpose)
        _GRANTS.add(self)

    def __setattr__(self, name, value):
        raise AttributeError("a qualification grant is immutable")

    def __reduce__(self):
        raise TypeError("a qualification grant is never serialized")

    def __copy__(self):
        raise TypeError("a qualification grant is never copied")

    def __deepcopy__(self, memo):
        raise TypeError("a qualification grant is never copied")


_GRANTS: weakref.WeakSet[QualificationGrant] = weakref.WeakSet()


def admits(profile: ArchProfile | None, qualification_grant: object = None) -> bool:
    """A profile may execute when it is QUALIFIED, or when the caller holds
    an issued test-only grant for exactly that profile (never another)."""
    if profile is None:
        return False
    if profile.qualified:
        return True
    return (
        type(qualification_grant) is QualificationGrant
        and qualification_grant in _GRANTS
        and qualification_grant.profile is profile
        and PROFILES.get(profile.name) is profile
    )


def profile_for(machine: str | None = None) -> ArchProfile | None:
    return PROFILES.get(machine or platform.machine())


__all__ = [
    "AARCH64",
    "ArchProfile",
    "PROFILES",
    "QualificationGrant",
    "admits",
    "X86_64",
    "profile_for",
]

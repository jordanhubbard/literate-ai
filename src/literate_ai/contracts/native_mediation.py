"""Reviewed mediation policy for same-execution native-input mediation (ADR 0079).

This file is REVIEWED data, not an analyzer. It names, for Linux aarch64 only, the
exact seccomp disposition of every system call a mediated child may make, the
mapping (W^X and executable provenance) rules, the open-flag rules, the stat and
directory-listing normalization, the resource bounds and the kernel features the
owner requires. ``adapters/native_mediation.py`` compiles the filter from these
tables and answers notifications by them; changing any entry needs a new review.

Groups:

- ``KERNEL_ALLOW``: the filter returns ALLOW in the kernel. Register-only calls,
  or calls on descriptors and memory the child already holds; none names a file.
  A kernel-allowed call in ``KERNEL_RESULT_CHECKED`` is returned as
  ``SECCOMP_RET_TRACE`` instead: the kernel still performs it, and the owner
  (the child's persistent tracer) checks its result at the syscall-exit stop.
- ``KERNEL_ALLOW_IF``: ALLOW only when every argument condition holds; otherwise
  the call goes to the supervisor, which refuses it (sticky Unknown), except
  the reviewed answers named with the call (``MADVISE_EMULATED_ADVICE``) and
  the ``CHECKED`` forms.
- ``EMULATED``: answered by the supervisor from bound facts or by injecting a
  supervisor-held descriptor (ADDFD with SEND). Never continued.
- ``CHECKED``: register-only calls the supervisor may continue after a check.
- Every other number, including numbers outside the known range, reaches the
  supervisor's default branch: ``ENOSYS`` plus a sticky Unknown. A foreign
  syscall ABI is killed by the filter.

A mediated S1 subject closes only the residuals of ``MEDIATED_SUBJECT_CLOSURES``;
``kernel-provided-inputs`` stays open. The mediated run is an observation: it
grants no coverage, marker, record, trust, signing, skip or reuse authority
(ADR 0079).
"""

from __future__ import annotations

from dataclasses import dataclass

from .identity import canonical_identity

NATIVE_MEDIATION_POLICY_SCHEMA = "literate-ai/native-mediation-policy@1"
# Version of the namespace model: path resolution, entry kinds and the
# normalization of served stat facts and directory listings.
NAMESPACE_EMULATION_VERSION = "literate-ai/native-mediation-namespace@2"

SUPPORTED_PLATFORM = "linux"
SUPPORTED_MACHINE = "aarch64"
AUDIT_ARCH_AARCH64 = 0xC00000B7

# The only launch shape: the kernel maps the dynamic loader from its sealed copy;
# the loader opens the runtime executable through the mediated namespace. The
# kernel never resolves PT_INTERP by path.
LAUNCH_MODE = "loader-explicit"


@dataclass(frozen=True, slots=True)
class ArgumentCondition:
    """One condition on a 64-bit syscall argument, as the filter checks it.

    ``kind``:
    - ``high-zero``: the upper 32 bits are zero;
    - ``low-clear``: ``low & mask == 0``;
    - ``low-in``: the low 32 bits are one of ``values`` (and implies high-zero);
    - ``nonzero``: the 64-bit value is not zero;
    - ``zero``: the 64-bit value is zero.
    """

    argument: int
    kind: str
    mask: int = 0
    values: tuple[int, ...] = ()

    def __post_init__(self) -> None:
        if self.argument not in range(6):
            raise ValueError("syscall argument index must be 0..5")
        if self.kind not in {
            "high-zero",
            "low-clear",
            "low-in",
            "low-nonzero",
            "nonzero",
            "zero",
        }:
            raise ValueError(f"unknown argument condition: {self.kind}")
        if self.kind == "low-clear" and not 0 < self.mask <= 0xFFFFFFFF:
            raise ValueError("low-clear needs a 32-bit mask")
        if self.kind == "low-in" and not self.values:
            raise ValueError("low-in needs values")

    def to_dict(self) -> dict[str, object]:
        return {
            "argument": self.argument,
            "kind": self.kind,
            "mask": self.mask,
            "values": list(self.values),
        }


PROT_READ = 0x1
PROT_WRITE = 0x2
PROT_EXEC = 0x4
PROT_BTI = 0x10
MAP_SHARED = 0x01
MAP_PRIVATE = 0x02
MAP_TYPE = 0x0F
MAP_FIXED = 0x10
MAP_ANONYMOUS = 0x20
MAP_DENYWRITE = 0x0800
MAP_FIXED_NOREPLACE = 0x100000
MREMAP_MAYMOVE = 1
MREMAP_FIXED = 2

# Kernel-allowed calls (aarch64 asm-generic numbers).
KERNEL_ALLOW: tuple[tuple[int, str], ...] = (
    (57, "close"),
    (64, "write"),
    (66, "writev"),
    (67, "pread64"),
    (69, "preadv"),
    (93, "exit"),
    (94, "exit_group"),
    (99, "set_robust_list"),
    (132, "sigaltstack"),
    (134, "rt_sigaction"),
    (135, "rt_sigprocmask"),
    (139, "rt_sigreturn"),
    (174, "getuid"),
    (175, "geteuid"),
    (176, "getgid"),
    (177, "getegid"),
    (214, "brk"),
    (215, "munmap"),
    (436, "close_range"),
)

_NOT_EXECUTABLE = (
    ArgumentCondition(2, "high-zero"),
    ArgumentCondition(2, "low-clear", mask=PROT_EXEC),
)
# futex (S4d, D48 follow-up). The PI family (LOCK_PI, UNLOCK_PI, TRYLOCK_PI,
# WAIT_REQUEUE_PI, CMP_REQUEUE_PI, LOCK_PI2) makes the kernel write the
# caller's REAL host thread id into the futex word, bypassing the emulated
# gettid (EMULATED_PROCESS_IDS). Only the non-PI commands below, with the
# PRIVATE and CLOCK_REALTIME flags, reach the kernel; every other operation,
# the PI family included, is refused.
FUTEX_PRIVATE_FLAG = 128
FUTEX_CLOCK_REALTIME = 256
FUTEX_KERNEL_COMMANDS: tuple[tuple[int, str], ...] = (
    (0, "FUTEX_WAIT"),
    (1, "FUTEX_WAKE"),
    (3, "FUTEX_REQUEUE"),
    (4, "FUTEX_CMP_REQUEUE"),
    (5, "FUTEX_WAKE_OP"),
    (9, "FUTEX_WAIT_BITSET"),
    (10, "FUTEX_WAKE_BITSET"),
)
FUTEX_REFUSED_COMMANDS: tuple[tuple[int, str], ...] = (
    (6, "FUTEX_LOCK_PI"),
    (7, "FUTEX_UNLOCK_PI"),
    (8, "FUTEX_TRYLOCK_PI"),
    (11, "FUTEX_WAIT_REQUEUE_PI"),
    (12, "FUTEX_CMP_REQUEUE_PI"),
    (13, "FUTEX_LOCK_PI2"),
)
FUTEX_KERNEL_OPERATIONS = tuple(
    command | flags
    for command, _name in FUTEX_KERNEL_COMMANDS
    for flags in (
        0,
        FUTEX_PRIVATE_FLAG,
        FUTEX_CLOCK_REALTIME,
        FUTEX_PRIVATE_FLAG | FUTEX_CLOCK_REALTIME,
    )
)
# madvise (S4d, D54). Only advice whose effect on the child's memory CONTENT
# is a function of the child's own mappings is kernel-allowed:
# - NORMAL, RANDOM, SEQUENTIAL, WILLNEED: access hints, content unchanged;
# - DONTNEED: a private anonymous page reads zeros afterwards, a private file
#   page re-reads its sealed bytes, a shared page keeps its content;
# - DONTFORK, DOFORK, WIPEONFORK, KEEPONFORK: fork only (clone is refused);
# - HUGEPAGE, NOHUGEPAGE: page size only, content unchanged;
# - DONTDUMP, DODUMP: core dumps only (RLIMIT_CORE is 0).
# MADV_FREE marks private anonymous pages lazily freeable: later reads return
# the old bytes or zeros depending on host memory pressure, a successful-call
# input channel. It is notified and answered by the supervisor: a start that
# is not page-aligned is EINVAL (as the kernel answers); a length of zero is
# 0; a range wholly covered by private anonymous mappings (inode 0, private,
# no file label other than [heap] or [stack]) is a no-op success (an allowed
# MADV_FREE outcome only there: the kernel may always keep the bytes), so the
# child always reads its own bytes back. Any other shape (unmapped or
# partially mapped, file-backed or shared, a length that overflows) is
# refused: it is a sticky Unknown, never a success the kernel would not give.
# Every other advice (REMOVE, MERGEABLE, UNMERGEABLE, COLD, PAGEOUT,
# POPULATE_*, DONTNEED_LOCKED, COLLAPSE, the guard and poisoning advice and
# any unknown value) is refused: their result or success depends on host
# memory, KSM or reclaim state.
MADV_FREE = 8
MADVISE_KERNEL_ADVICE: tuple[tuple[int, str], ...] = (
    (0, "MADV_NORMAL"),
    (1, "MADV_RANDOM"),
    (2, "MADV_SEQUENTIAL"),
    (3, "MADV_WILLNEED"),
    (4, "MADV_DONTNEED"),
    (10, "MADV_DONTFORK"),
    (11, "MADV_DOFORK"),
    (14, "MADV_HUGEPAGE"),
    (15, "MADV_NOHUGEPAGE"),
    (16, "MADV_DONTDUMP"),
    (17, "MADV_DODUMP"),
    (18, "MADV_WIPEONFORK"),
    (19, "MADV_KEEPONFORK"),
)
MADVISE_EMULATED_ADVICE: tuple[tuple[int, str, str], ...] = (
    (
        MADV_FREE,
        "MADV_FREE",
        "unaligned start EINVAL; zero length 0; wholly private anonymous "
        "range no-op success; any other shape refused",
    ),
)
MADVISE_ANONYMOUS_LABELS = ("", "[heap]", "[stack]")
F_DUPFD, F_GETFD, F_SETFD, F_GETFL = 0, 1, 2, 3
F_DUPFD_CLOEXEC, F_GET_SEALS = 1030, 1034
TCGETS, TIOCGWINSZ, FIONCLEX, FIOCLEX = 0x5401, 0x5413, 0x5450, 0x5451

# The stdin pipe is descriptor 0 (low 32 bits, as the kernel reads it). Reads
# of it are served by the supervisor (STDIN_DELIVERY); duplicating it is
# refused; fcntl on it is notified and only the query commands continue.
_NOT_STDIN = (ArgumentCondition(0, "low-nonzero"),)

# ALLOW only when every condition holds; otherwise the supervisor refuses.
KERNEL_ALLOW_IF: tuple[tuple[int, str, tuple[ArgumentCondition, ...]], ...] = (
    # Non-PI futex operations only (FUTEX_KERNEL_OPERATIONS).
    (98, "futex", (ArgumentCondition(1, "low-in", values=FUTEX_KERNEL_OPERATIONS),)),
    (23, "dup", _NOT_STDIN),
    (24, "dup3", (*_NOT_STDIN, ArgumentCondition(1, "low-nonzero"))),
    (63, "read", _NOT_STDIN),
    (65, "readv", _NOT_STDIN),
    (
        25,
        "fcntl",
        (
            *_NOT_STDIN,
            ArgumentCondition(
                1,
                "low-in",
                values=(
                    F_DUPFD,
                    F_GETFD,
                    F_SETFD,
                    F_GETFL,
                    F_DUPFD_CLOEXEC,
                    F_GET_SEALS,
                ),
            ),
        ),
    ),
    (
        29,
        "ioctl",
        (
            ArgumentCondition(
                1, "low-in", values=(TCGETS, TIOCGWINSZ, FIONCLEX, FIOCLEX)
            ),
        ),
    ),
    # Executable mappings are created only through the supervisor (CHECKED).
    (222, "mmap", _NOT_EXECUTABLE),
    # Content-deterministic advice only (MADVISE_KERNEL_ADVICE). Notified
    # advice: MADV_FREE is answered as a no-op success
    # (MADVISE_EMULATED_ADVICE); every other advice is refused.
    (
        233,
        "madvise",
        (
            ArgumentCondition(
                2, "low-in", values=tuple(nr for nr, _ in MADVISE_KERNEL_ADVICE)
            ),
        ),
    ),
    # Adding or keeping PROT_EXEC by re-protection is always refused: executable
    # bytes may only come from a fresh mapping of a sealed image (MAPPING_RULES).
    (226, "mprotect", _NOT_EXECUTABLE),
    (288, "pkey_mprotect", _NOT_EXECUTABLE),
    # Relocation keeps each page's protection and contents. Aliasing
    # (old_size == 0) and MREMAP_DONTUNMAP or unknown flags are refused.
    (
        216,
        "mremap",
        (
            ArgumentCondition(1, "nonzero"),
            ArgumentCondition(3, "high-zero"),
            ArgumentCondition(
                3, "low-clear", mask=0xFFFFFFFF & ~(MREMAP_MAYMOVE | MREMAP_FIXED)
            ),
        ),
    ),
)

# Answered by the supervisor from bound facts or descriptor injection.
EMULATED: tuple[tuple[int, str], ...] = (
    # The child sees the owned working directory's VIRTUAL key, never the
    # physical path the supervisor holds.
    (17, "getcwd"),
    (48, "faccessat"),
    (56, "openat"),
    (61, "getdents64"),
    # Process identifiers: reviewed constants (EMULATED_PROCESS_IDS), never the
    # live ones. set_tid_address registers nothing in the kernel; a single-task
    # child never relies on the exit-time clear of its tid word.
    (96, "set_tid_address"),
    (78, "readlinkat"),
    (79, "newfstatat"),
    (80, "fstat"),
    (160, "uname"),
    (172, "getpid"),
    (173, "getppid"),
    (178, "gettid"),
    # A reviewed normalized struct sysinfo (NORMALIZED_SYSINFO): a policy fact.
    (179, "sysinfo"),
    # Reviewed clocks (CLOCK_BASES, CLOCK_STEP_NS): the loader never learns of
    # the vDSO (EXEC_STOP clears AT_SYSINFO_EHDR), so libc takes these syscall
    # fallbacks, which the supervisor answers in call order (one task).
    (113, "clock_gettime"),
    (114, "clock_getres"),
    (169, "gettimeofday"),
    # Queries only, of the reviewed RESOURCE_LIMITS the stage set; every other
    # resource, any change and any other process are refused.
    (261, "prlimit64"),
    # A reviewed deterministic stream (GETRANDOM_SEED), never kernel entropy.
    (278, "getrandom"),
    # Answered ENOSYS: a registered rseq area would carry the kernel's current
    # CPU number into the child on every migration (a scheduling input that no
    # syscall reveals); libc treats ENOSYS as rseq unavailable.
    (293, "rseq"),
    (291, "statx"),
    (439, "faccessat2"),
)

# Register-only calls the supervisor may continue after its check.
CHECKED: tuple[tuple[int, str], ...] = (
    # Emulated on a supervisor-tracked directory description; continued for any
    # other descriptor (no memory argument, single-task child).
    (62, "lseek"),
    # Continued exactly once: the bootstrap stage's exec of the sealed loader.
    (281, "execveat"),
    # Continued only under MAPPING_RULES when PROT_EXEC is requested.
    (222, "mmap"),
    # Notified only on the stdin pipe (descriptor 0): read and readv are
    # continued after the supervisor's STDIN_DELIVERY write; fcntl only for
    # F_GETFD, F_SETFD, F_GETFL and F_GET_SEALS.
    (25, "fcntl"),
    (63, "read"),
    (65, "readv"),
)

# Named refusals (errno, reason). Every other number takes the default branch.
REFUSED: tuple[tuple[int, str, str, str], ...] = (
    (220, "clone", "EPERM", "clone-refused"),
    (435, "clone3", "ENOSYS", "clone-refused"),
    (221, "execve", "EPERM", "exec-refused"),
    (437, "openat2", "ENOSYS", "openat2-refused"),
    (264, "name_to_handle_at", "EPERM", "handle-open-refused"),
    (265, "open_by_handle_at", "EPERM", "handle-open-refused"),
    (425, "io_uring_setup", "ENOSYS", "io-uring-refused"),
    (426, "io_uring_enter", "ENOSYS", "io-uring-refused"),
    (427, "io_uring_register", "ENOSYS", "io-uring-refused"),
    (279, "memfd_create", "EPERM", "memfd-create-refused"),
    (447, "memfd_secret", "EPERM", "memfd-create-refused"),
    (277, "seccomp", "EPERM", "control-refused"),
    (117, "ptrace", "EPERM", "control-refused"),
    (270, "process_vm_readv", "EPERM", "control-refused"),
    (271, "process_vm_writev", "EPERM", "control-refused"),
    (434, "pidfd_open", "EPERM", "control-refused"),
    (438, "pidfd_getfd", "EPERM", "control-refused"),
    (272, "kcmp", "EPERM", "control-refused"),
    (280, "bpf", "EPERM", "control-refused"),
    (282, "userfaultfd", "EPERM", "control-refused"),
    (92, "personality", "EPERM", "control-refused"),
    (167, "prctl", "EPERM", "control-refused"),
    (49, "chdir", "EPERM", "control-refused"),
    (50, "fchdir", "EPERM", "control-refused"),
    (51, "chroot", "EPERM", "control-refused"),
    (196, "shmat", "EPERM", "mapping-refused"),
    (234, "remap_file_pages", "EPERM", "mapping-refused"),
    (453, "map_shadow_stack", "EPERM", "mapping-refused"),
)
DEFAULT_REFUSAL = ("ENOSYS", "unexpected-syscall")

# Executable-page provenance. Invariant: every page mapped PROT_EXEC in the
# child holds the bytes of a sealed image at the mapped offset and was never
# writable while mapped.
# - The kernel maps the sealed loader at exec; after the bootstrap only CHECKED
#   mmap may create an executable mapping, and only when every rule holds.
# - mprotect/pkey_mprotect with PROT_EXEC are always refused, so no page that is,
#   or ever was, writable or anonymous becomes executable, and W+X never exists.
# - mremap keeps protection and contents; aliasing forms are refused.
# - shmat, remap_file_pages, map_shadow_stack, personality (READ_IMPLIES_EXEC),
#   process_vm_writev, ptrace, userfaultfd and io_uring are refused; any opened
#   /proc file is unlisted, so /proc/self/mem cannot be written.
# - The first post-exec check requires CHILD_PERSONALITY, that every executable
#   mapping is the sealed loader and that no EXEC_STOP_UNMAPPED mapping exists.
EXECUTABLE_MAP_REQUIRED_FLAGS = MAP_PRIVATE
EXECUTABLE_MAP_ALLOWED_FLAGS = (
    MAP_PRIVATE | MAP_FIXED | MAP_DENYWRITE | MAP_FIXED_NOREPLACE
)
EXECUTABLE_MAP_ALLOWED_PROT = PROT_READ | PROT_EXEC | PROT_BTI
MAPPING_RULES = (
    "MAP_ANONYMOUS with PROT_EXEC is refused whatever the descriptor",
    "PROT_WRITE with PROT_EXEC is refused",
    "an executable mapping must be MAP_PRIVATE without MAP_SHARED or unknown flags",
    "an executable mapping's descriptor must name a sealed image of the namespace",
    "upper 32 bits of prot and flags must be zero",
    "mprotect and pkey_mprotect with PROT_EXEC are refused",
    "mremap with old_size 0, MREMAP_DONTUNMAP or unknown flags is refused",
)

# openat: read-only opens with only these flags; anything else is refused.
O_ACCMODE = 0o3
O_RDONLY = 0
O_NONBLOCK = 0o4000
O_NOCTTY = 0o400
O_DIRECTORY = 0o40000
O_NOFOLLOW = 0o100000
O_LARGEFILE = 0o400000
O_CLOEXEC = 0o2000000
OPEN_ALLOWED_FLAGS = (
    O_NONBLOCK | O_NOCTTY | O_DIRECTORY | O_NOFOLLOW | O_LARGEFILE | O_CLOEXEC
)
AT_FDCWD = -100
AT_SYMLINK_NOFOLLOW = 0x100
AT_EACCESS = 0x200
AT_NO_AUTOMOUNT = 0x800
AT_EMPTY_PATH = 0x1000
AT_STATX_SYNC_TYPE = 0x6000
STAT_ALLOWED_FLAGS = AT_SYMLINK_NOFOLLOW | AT_NO_AUTOMOUNT | AT_EMPTY_PATH
STATX_ALLOWED_FLAGS = STAT_ALLOWED_FLAGS | AT_STATX_SYNC_TYPE
ACCESS_ALLOWED_FLAGS = AT_EACCESS | AT_SYMLINK_NOFOLLOW

# Served facts. A namespace entry is presented with a constant device, an inode
# derived from its sorted position, uid/gid 0, the host mode, size and mtime, and
# atime = ctime = btime = mtime, so served facts are a function of the reviewed
# content and never of incidental host inode numbers.
NORMALIZED_DEVICE_MAJOR = 0
NORMALIZED_DEVICE_MINOR = 0x4C
NORMALIZED_BLOCK_SIZE = 4096
# Directory listings: "." and ".." then entries sorted by name; d_ino is the
# 1-based record index, d_off the index of the next record; d_type from lstat
# (DT_UNKNOWN for other types). lseek on a listing accepts SEEK_SET to a record
# index and SEEK_CUR 0 only.

# Reviewed synthetic answers for kernel-state paths no owner can pin. The child's
# own "/proc/<pid>/" prefix is presented as "/proc/self/". Live kernel state is
# never bound from the host; any other /proc, /sys or /dev key is refused.
SYNTHETIC_ANSWERS: tuple[tuple[str, str, str | None], ...] = (
    # Read by native startup code (stack and mapping introspection); answered
    # ENOENT so the outcome does not depend on live address-space layout.
    ("/proc/self/maps", "synthetic-absent", None),
    # Read by the C library allocator (heap trimming policy); answered ENOENT so
    # no live kernel tunable is consulted.
    ("/proc/sys/vm/overcommit_memory", "synthetic-absent", None),
)

# Owner-held objects that have no stable host path. Each is keyed by a fixed
# VIRTUAL key, so the child, the namespace identity and the launch identity
# never see an incidental physical path or descriptor number. The supervisor
# keeps the physical object (directory descriptor, sealed memfd) and verifies
# its custody separately; the served facts are the normalized ones below.
VIRTUAL_ROOT = "/.litai-mediated"
# The owned, empty working directory: served as an empty directory with this
# mode, mtime 0 and uid/gid 0. getcwd answers this key.
OWNED_CWD_KEY = VIRTUAL_ROOT + "/cwd"
OWNED_DIRECTORY_MODE = 0o040700
# The S1b sealed startup archive (only a SealedStartupArchive may be bound
# here): served as a new open description of the sealed memfd.
STARTUP_ARCHIVE_KEY = VIRTUAL_ROOT + "/startup-archive.zip"
HELD_ARCHIVE_MODE = 0o100444

# Normalized facts for the three supervisor-owned stdio pipes (fstat of 0, 1, 2
# or a duplicate of one): constant device, inode PIPE_INODE_BASE + stdio index,
# S_IFIFO|0600, uid/gid 0, size 0, mtime 0. The real pipes are verified by inode
# at the inherited-state check, separately. Any other FIFO or character device
# is refused.
PIPE_MODE = 0o010600
PIPE_INODE_BASE = 0x10000

# uname: sysname, release, version and machine are bound kernel inputs (see
# kernel_inputs_identity in the adapter); the host name is not served.
NORMALIZED_NODENAME = "litai-mediated"
NORMALIZED_DOMAINNAME = "(none)"

# sysinfo: one reviewed normalized answer, a policy fact (never the host's).
NORMALIZED_SYSINFO = (
    ("uptime", 0),
    ("loads", (0, 0, 0)),
    ("totalram", 8 * 1024 * 1024 * 1024),
    ("freeram", 4 * 1024 * 1024 * 1024),
    ("sharedram", 0),
    ("bufferram", 0),
    ("totalswap", 0),
    ("freeswap", 0),
    ("procs", 1),
    ("totalhigh", 0),
    ("freehigh", 0),
    ("mem_unit", 1),
)

# Resource limits: the stage SETS each (soft, hard) before installing the
# filter; the inherited-state check requires exactly these values; prlimit64
# queries (new_limit NULL, own process) of these resources are answered from
# this table. A query of any other resource, a change and a query of another
# process are refused. The whole /proc/<pid>/limits table is also bound into
# the kernel-inputs identity.
RESOURCE_LIMITS: tuple[tuple[int, str, str, int, int], ...] = (
    (3, "RLIMIT_STACK", "Max stack size", 8 * 1024 * 1024, 8 * 1024 * 1024),
    (4, "RLIMIT_CORE", "Max core file size", 0, 0),
    (7, "RLIMIT_NOFILE", "Max open files", 1024, 1024),
)

# Auxiliary vector, read once from /proc/<pid>/auxv after the bootstrap exec.
# BOUND values and dereferenced BOUND_STRINGS enter the kernel-inputs identity;
# PROCESS_SPECIFIC values are addresses or per-exec data, never bound into a
# stable identity (AT_RANDOM bytes stay an unbound kernel input). Any other
# type is Unknown. AT_SECURE must be 0.
AUXV_BOUND: tuple[tuple[int, str], ...] = (
    (4, "AT_PHENT"),
    (5, "AT_PHNUM"),
    (6, "AT_PAGESZ"),
    (8, "AT_FLAGS"),
    (11, "AT_UID"),
    (12, "AT_EUID"),
    (13, "AT_GID"),
    (14, "AT_EGID"),
    (16, "AT_HWCAP"),
    (17, "AT_CLKTCK"),
    (23, "AT_SECURE"),
    (26, "AT_HWCAP2"),
    (27, "AT_RSEQ_FEATURE_SIZE"),
    (28, "AT_RSEQ_ALIGN"),
    (29, "AT_HWCAP3"),
    (30, "AT_HWCAP4"),
    (51, "AT_MINSIGSTKSZ"),
)
AUXV_BOUND_STRINGS: tuple[tuple[int, str], ...] = (
    (15, "AT_PLATFORM"),
    (24, "AT_BASE_PLATFORM"),
)
AUXV_PROCESS_SPECIFIC: tuple[tuple[int, str], ...] = (
    (0, "AT_NULL"),
    (3, "AT_PHDR"),
    (7, "AT_BASE"),
    (9, "AT_ENTRY"),
    (25, "AT_RANDOM"),
    (31, "AT_EXECFN"),
    (33, "AT_SYSINFO_EHDR"),
)
MAX_AUXV_STRING_BYTES = 64
# The bound auxv values that describe the EXECUTED program, which in the child
# is the sealed loader (exec'd directly). A zero-child projection computes them
# from the loader image's ELF header (e_phentsize, e_phnum; flags 0), never
# from the projecting process's own auxv (S4d-3).
AUXV_FROM_LOADER_IMAGE: tuple[tuple[int, str], ...] = (
    (4, "AT_PHENT"),
    (5, "AT_PHNUM"),
    (8, "AT_FLAGS"),
)
# The identity domain of the zero-child input projection (S4d-3).
MEDIATED_PROJECTION_SCHEMA = "literate-ai/mediated-input-projection@1"

# Enforceable bindings of former kernel inputs (S4d-3, A6). Each is a policy
# fact, so changing one changes the policy identity:
# - process identifiers are answered from EMULATED_PROCESS_IDS;
# - getrandom bytes are the SHA-256 counter stream of GETRANDOM_SEED, consumed
#   in call order (one task), at most MAX_GETRANDOM_BYTES per call, flags
#   within GETRANDOM_FLAGS;
# - the stage sets CHILD_PERSONALITY (ADDR_NO_RANDOMIZE: no stack, mmap, brk or
#   vDSO randomization for the owned child only) and the inherited-state check
#   requires exactly it;
# - at the owned child's exec stop (EXEC_STOP), before the loader's first
#   instruction, the 16 AT_RANDOM bytes are overwritten with AT_RANDOM_BYTES;
#   the loader's exported __stack_chk_guard and __pointer_chk_guard must then
#   equal the values derived from them (AT_RANDOM_GUARD_SYMBOLS), or the run is
#   Unknown;
# - at the same stop the initial stack's AT_SYSINFO_EHDR entry is rewritten to
#   AT_IGNORE, so the loader never uses the vDSO and every clock read is one of
#   the EMULATED clock syscalls, answered from CLOCK_BASES and CLOCK_STEP_NS;
# - the per-CPU MIDR_EL1 identification registers (CPU_IDENTITY_GLOB) are bound
#   into the kernel-inputs identity.
EMULATED_PROCESS_IDS: tuple[tuple[str, int], ...] = (
    ("pid", 2),
    ("ppid", 1),
    ("tid", 2),
)
GETRANDOM_SEED = "literate-ai/native-mediation-getrandom@1"
GETRANDOM_FLAGS = 0x1 | 0x2 | 0x4  # GRND_NONBLOCK | GRND_RANDOM | GRND_INSECURE
MAX_GETRANDOM_BYTES = 64 * 1024
CHILD_PERSONALITY = 0x0040000  # ADDR_NO_RANDOMIZE
AT_RANDOM_SEED = "literate-ai/native-mediation-at-random@1"
# (symbol, byte range of the 16 AT_RANDOM bytes, low-byte mask): glibc derives
# the stack guard from bytes 0..8 with the low byte cleared (little endian) and
# the pointer guard from bytes 8..16.
AT_RANDOM_GUARD_SYMBOLS: tuple[tuple[str, int, int, int], ...] = (
    ("__stack_chk_guard", 0, 8, 0xFFFFFFFFFFFFFF00),
    ("__pointer_chk_guard", 8, 16, 0xFFFFFFFFFFFFFFFF),
)
CPU_IDENTITY_GLOB = "/sys/devices/system/cpu/cpu*/regs/identification/midr_el1"
CPU_REVISION_GLOB = "/sys/devices/system/cpu/cpu*/regs/identification/revidr_el1"
BOOT_PARAMETERS_PATH = "/proc/cmdline"

# Unprivileged-readable hardware state (S4d D64/D65 consolidated review). Each
# row is (state, how a child reads it, disposition, mechanism). Dispositions:
# "bound" (reset or set to a reviewed value in the owned child and checked),
# "refused" (its instruction is refused by the sealed-image scan), "profile"
# (the reviewed profile requires the feature absent; present is Unknown),
# "identity" (a host fact folded into the kernel-inputs identity), "own" (the
# child's own state, set only by its own deterministic code).
HARDWARE_INPUTS: tuple[tuple[str, str, str, str], ...] = (
    ("RNDR/RNDRRS", "MRS S3_3_C2_C4_{0,1}", "refused", "COUNTER_READ_ENCODINGS"),
    (
        "generic timer and PMU",
        "MRS CRn=14 / CRn=9",
        "refused",
        "COUNTER_READ_ENCODINGS",
    ),
    (
        "SVE vector length",
        "RDVL/CNTB, no syscall",
        "bound",
        "stage PR_SVE_SET_VL(SVE_VECTOR_LENGTH_BYTES | ONEXEC); the exec stop "
        "requires NT_ARM_SVE vl == SVE_VECTOR_LENGTH_BYTES when HWCAP_SVE",
    ),
    (
        "SME streaming vector length, ZA",
        "RDSVL, SMSTART",
        "profile",
        "HWCAP2_SME absent",
    ),
    ("MTE random tags", "IRG", "profile", "HWCAP2_MTE absent"),
    (
        "pointer-authentication keys",
        "PACIA/PACIB/PACDA/PACDB/PACGA results in memory",
        "bound",
        "the exec stop sets NT_ARM_PACA_KEYS and NT_ARM_PACG_KEYS to the "
        "reviewed keys of PAC_KEY_SEED and reads them back, before the "
        "loader's first instruction",
    ),
    (
        "MIDR_EL1 (emulated MRS) and the C library's cached copy",
        "MRS MIDR_EL1; ld.so cpu features",
        "bound",
        "the stage pins the child to the CPUs of one MIDR class "
        "(CPU_AFFINITY_RULE); the inherited-state check requires that set; "
        "the class is in the kernel-inputs identity",
    ),
    (
        "CTR_EL0, DCZID_EL0",
        "MRS (direct or emulated)",
        "bound",
        "same CPU class (CPU_AFFINITY_RULE)",
    ),
    (
        "ID_* registers (incl. ID_AA64*), REVIDR_EL1, MPIDR_EL1",
        "MRS (emulated, system-wide sanitized)",
        "refused",
        "COUNTER_READ_ENCODINGS refuses every such MRS in a sealed image; the "
        "HWCAPs (auxv), every CPU's MIDR and REVIDR, uname and the boot "
        "parameters' digest are also in the kernel-inputs identity",
    ),
    (
        "speculative store bypass (PSTATE.SSBS)",
        "MRS SSBS; the per-thread PR_SPEC_STORE_BYPASS state, inherited across exec",
        "bound",
        "the stage sets PR_SPEC_STORE_BYPASS to PR_SPEC_DISABLE; the "
        "inherited-state check requires a SPECULATION_STORE_BYPASS_STATES "
        "status; MRS SSBS is refused by the scan",
    ),
    ("TPIDR_EL0, TPIDRRO_EL0, FPCR, FPSR", "MRS", "own", "set by the child's own code"),
)
SVE_VECTOR_LENGTH_BYTES = 16
# /proc/<pid>/status "Speculation_Store_Bypass" values after the stage's
# PR_SPEC_DISABLE: a fixed state, or a CPU or kernel that is not per-thread
# controllable. "thread vulnerable" (the stage's setting did not take) and
# every other value are Unknown.
SPECULATION_STORE_BYPASS_STATES = (
    "globally mitigated",
    "not vulnerable",
    "thread force mitigated",
    "thread mitigated",
)
PAC_KEY_SEED = "literate-ai/native-mediation-pac-keys@1"
HWCAP_SVE = 1 << 22
HWCAP_PACA = 1 << 30
HWCAP_PACG = 1 << 31
UNSUPPORTED_HWCAP2: tuple[tuple[int, str], ...] = (
    (1 << 18, "HWCAP2_MTE"),
    (1 << 23, "HWCAP2_SME"),
)
CPU_AFFINITY_RULE = (
    "the CPUs whose MIDR_EL1 is the most common value; on a tie, the lowest "
    "MIDR_EL1 value"
)

# The owned child's pre-instruction exec stop (S4d-3, D36). The stage requests
# PTRACE_TRACEME from the owner thread that spawned it and stops itself with
# SIGSTOP before its filter; the owner sets PTRACE_O_TRACEEXEC,
# PTRACE_O_TRACESYSGOOD and PTRACE_O_EXITKILL and continues it without the
# signal. The continued bootstrap execveat then reports PTRACE_EVENT_EXEC (the
# former thread id must be the child), and the next stop must be the
# execveat's own syscall-exit stop (PTRACE_GET_SYSCALL_INFO: exit, value 0)
# whose instruction pointer is AT_ENTRY: the loader has executed no
# instruction. At that stop the supervisor walks the initial stack (argc, argv,
# envp, auxv) within the bounds below, rewrites each EXEC_STOP_CLEARED_AUXV
# entry to (AT_IGNORE, 0), writes AT_RANDOM_BYTES and reads both back. It then
# removes every EXEC_STOP_UNMAPPED mapping by running munmap on the stopped
# child at the first EXEC_STOP_SYSCALL_INSTRUCTION of the sealed loader's
# executable mapping (entry and exit stops classified), requires the mappings
# to equal the previous ones minus exactly those, restores and re-reads the
# saved registers, and detaches without a signal before the inherited-state
# check, which then requires TracerPid 0 and no such mapping. Any other stop,
# a notification or exit first, or any failed step is Unknown; a host without
# PTRACE_TRACEME is Unsupported.
EXEC_STOP_PROTOCOL = "ptrace-traceme-sigstop-traceexec-syscall-exit@2"
AT_IGNORE = 1
EXEC_STOP_CLEARED_AUXV: tuple[tuple[int, str], ...] = ((33, "AT_SYSINFO_EHDR"),)
EXEC_STOP_BOUND_AUXV: tuple[tuple[int, str], ...] = ((25, "AT_RANDOM"),)
EXEC_STOP_MAX_STACK_PAGES = 64
EXEC_STOP_MAX_ARGUMENTS = 4096
EXEC_STOP_MAX_ENVIRONMENT = 8192
EXEC_STOP_MAX_AUXV = 64
EXEC_STOP_UNMAPPED = ("[vdso]", "[vvar]", "[vvar_vclock]")
EXEC_STOP_SYSCALL_INSTRUCTION = 0xD4000001  # svc #0
# After the unmap, the former [vdso] range is reserved PROT_NONE (an anonymous
# MAP_FIXED_NOREPLACE mapping made the same way). libc does not set
# SA_RESTORER on aarch64, so a signal handler returns through the vDSO
# trampoline address: that return now always faults, so an asynchronous
# signal that reaches a handler ends the run (Unknown) instead of resuming at
# a scheduling-dependent point, and nothing else can be mapped there by
# address-space reuse.
EXEC_STOP_SIGRETURN_GUARD = "[vdso]"

# Kernel-enforced allocation failures (S4d-3). Under overcommit modes 0 and 1
# an anonymous mapping or brk fails only on the bound limits table, the
# deterministic layout, vm.max_map_count, or (mode 0) a request larger than
# MemTotal + SwapTotal; these are bound into the kernel-inputs identity. Mode 2
# depends on every process's commit and is Unknown. A page that cannot be
# supplied at fault time is an OOM kill (a signal: the run is Unknown).
MEMORY_FACTS = (
    ("overcommit_memory", "/proc/sys/vm/overcommit_memory"),
    ("max_map_count", "/proc/sys/vm/max_map_count"),
    ("MemTotal", "/proc/meminfo"),
    ("SwapTotal", "/proc/meminfo"),
)
OVERCOMMIT_MODES = (0, 1)

# Counter-reading instructions (S4d-3, D36). With the vDSO unmapped, no
# executable anonymous or writable memory (MAPPING_RULES) and only sealed
# images mapped executable, every instruction the child can execute is a byte
# of a sealed image. Each image is scanned in full, at every 4-aligned offset,
# when it is first mapped executable (the loader at the exec stop, every
# other image at its CHECKED mmap). A word matching any (label, mask, value)
# here is Unknown, so CNTVCT_EL0, CNTPCT_EL0 and their self-synchronized forms
# (and every other generic-timer or PMU MRS) are unreachable in a known run.
# The hardware random-number reads RNDR and RNDRRS (MRS S3_3_C2_C4_0 and
# S3_3_C2_C4_1, any Rt) are refused the same way: HWCAP2_RNG (bound through
# AT_HWCAP2) only says the feature exists, it does not bind the values, so
# they would bypass the emulated getrandom on a host that has them.
COUNTER_READ_ENCODINGS: tuple[tuple[str, int, int], ...] = (
    ("mrs-generic-timer: op0=3 op1=3 CRn=14", 0xFFFFF000, 0xD53BE000),
    ("mrs-pmu: op0=3 op1=3 CRn=9", 0xFFFFF000, 0xD53B9000),
    ("mrs-rndr: S3_3_C2_C4_0", 0xFFFFFFE0, 0xD53B2400),
    ("mrs-rndrrs: S3_3_C2_C4_1", 0xFFFFFFE0, 0xD53B2420),
    # Identification registers other than MIDR_EL1 (which the CPU class binds):
    # every ID_* register (op1=0 CRn=0 CRm=1..7), REVIDR_EL1 and MPIDR_EL1.
    ("mrs-id-register: S3_0_C0_C1", 0xFFFFFF00, 0xD5380100),
    ("mrs-id-register: S3_0_C0_C2", 0xFFFFFF00, 0xD5380200),
    ("mrs-id-register: S3_0_C0_C3", 0xFFFFFF00, 0xD5380300),
    ("mrs-id-register: S3_0_C0_C4..C7", 0xFFFFFC00, 0xD5380400),
    ("mrs-revidr: S3_0_C0_C0_6", 0xFFFFFFE0, 0xD53800C0),
    ("mrs-mpidr: S3_0_C0_C0_5", 0xFFFFFFE0, 0xD53800A0),
    # PSTATE.SSBS (per-thread speculation control, SPECULATION_STORE_BYPASS).
    ("mrs-ssbs: S3_3_C4_C2_6", 0xFFFFFFE0, 0xD53B42C0),
)

# Reviewed clocks (clock id, name, base seconds). The n-th answered clock read
# of a run (every clock_gettime and gettimeofday, in call order, n from 1)
# reports base + n * CLOCK_STEP_NS nanoseconds: monotonic, deterministic, and
# never the host's time. clock_getres reports CLOCK_RESOLUTION_NS. Any other
# clock id (including per-process and per-thread CPU clocks by pid) is refused.
CLOCK_BASES: tuple[tuple[int, str, int], ...] = (
    (0, "CLOCK_REALTIME", 946_684_800),
    (1, "CLOCK_MONOTONIC", 1_000),
    (2, "CLOCK_PROCESS_CPUTIME_ID", 0),
    (3, "CLOCK_THREAD_CPUTIME_ID", 0),
    (4, "CLOCK_MONOTONIC_RAW", 1_000),
    (5, "CLOCK_REALTIME_COARSE", 946_684_800),
    (6, "CLOCK_MONOTONIC_COARSE", 1_000),
    (7, "CLOCK_BOOTTIME", 1_000),
)
CLOCK_STEP_NS = 1_000
CLOCK_RESOLUTION_NS = 1

# Kernel inputs that are NOT bound; each keeps kernel-provided-inputs open.
# Kernel allocation failure inside calls the KERNEL answers (D48). Every
# kernel-allowed call that allocates or copies to or from child memory is in
# KERNEL_RESULT_CHECKED: the filter returns SECCOMP_RET_TRACE for it, the
# owner takes the PTRACE_EVENT_SECCOMP stop, resumes to that call's
# syscall-exit stop and reads its result with PTRACE_GET_SYSCALL_INFO. A
# result in the rule's failure set (KERNEL_RESULT_FAILURES), a kernel restart
# code, a brk that did not move the break as asked, a short write, or a short
# read that does not end exactly at the sealed file's end is a sticky Unknown.
# So a VMA, anon_vma or page-table allocation failure in the memory-map
# calls, an EFAULT or short count from a user copy that could not fault a page
# in, a pipe-buffer failure on a stdout or stderr write, and descriptor-table
# growth failure all end the run Unknown, never a clean result.
# The calls the supervisor CONTINUES are checked before the child's next call
# is served (CONTINUED_RESULT_CHECKS). Calls left plain ALLOW (close, exit,
# exit_group, set_robust_list, rt_sigreturn and the uid/gid queries) neither
# allocate nor copy a result the child acts on. A page fault outside a call
# that cannot be met is an OOM kill, never a clean run. Nothing is left
# unbound here; the residual decision stays with review (OPEN_RESIDUALS).
SECCOMP_TRACE_PROTOCOL = "ret-trace-event-seccomp-then-syscall-exit@1"
KERNEL_RESULT_CHECKED: tuple[tuple[int, str, str], ...] = (
    (23, "dup", "fd"),
    (24, "dup3", "fd"),
    (25, "fcntl", "fd"),
    (29, "ioctl", "copy"),
    (63, "read", "read"),
    (64, "write", "write"),
    (65, "readv", "readv"),
    (66, "writev", "writev"),
    (67, "pread64", "pread"),
    (69, "preadv", "preadv"),
    (98, "futex", "futex"),
    (132, "sigaltstack", "copy"),
    (134, "rt_sigaction", "copy"),
    (135, "rt_sigprocmask", "copy"),
    (214, "brk", "brk"),
    (215, "munmap", "mm"),
    (216, "mremap", "mm"),
    (222, "mmap", "mm"),
    (226, "mprotect", "mm"),
    (233, "madvise", "mm"),
    (288, "pkey_mprotect", "mm"),
    (436, "close_range", "fd"),
)
# Error results that may come from host memory state, by rule. futex EAGAIN
# (the word changed) and ETIMEDOUT are the call's own semantics, not failures.
KERNEL_RESULT_FAILURES: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("brk", ()),
    ("copy", ("EFAULT", "ENOMEM", "EINTR")),
    ("fd", ("ENOMEM", "EINTR")),
    ("futex", ("EFAULT", "ENOMEM", "EINTR")),
    ("mm", ("ENOMEM", "EAGAIN", "EFAULT", "EINTR")),
    ("pread", ("EFAULT", "ENOMEM", "EAGAIN", "EINTR")),
    ("preadv", ("EFAULT", "ENOMEM", "EAGAIN", "EINTR")),
    ("read", ("EFAULT", "ENOMEM", "EAGAIN", "EINTR")),
    ("readv", ("EFAULT", "ENOMEM", "EAGAIN", "EINTR")),
    ("write", ("EFAULT", "ENOMEM", "EAGAIN", "EINTR")),
    ("writev", ("EFAULT", "ENOMEM", "EAGAIN", "EINTR")),
)
# Kernel restart codes (ERESTARTSYS .. ERESTART_RESTARTBLOCK) at an exit stop
# mean a signal interrupted the call: Unknown under every rule.
KERNEL_RESTART_CODES = (512, 513, 514, 516)
KERNEL_RESULT_SHAPES = (
    "brk(addr != 0) must return addr",
    "write and writev must return the whole requested count",
    "read, readv, pread64 and preadv may return less than requested only "
    "when the call ends exactly at the end of a sealed regular file",
)
# Calls the supervisor continues after its check, and how each continued
# result is checked before the child's next call is served.
CONTINUED_RESULT_CHECKS: tuple[tuple[str, str], ...] = (
    (
        "mmap",
        "executable mmap: at the next event the maps hold a new executable row "
        "of the same sealed image covering the requested offset and length "
        "(at the requested address for MAP_FIXED); at finish an unchecked one "
        "is Unknown",
    ),
    (
        "read/readv of stdin",
        "the stdin pipe is empty before the next delivery, before end of file "
        "and at finish; a read of a replaced descriptor 0 is refused",
    ),
    (
        "lseek and fcntl queries",
        "no allocation and no copy to child memory; nothing to check",
    ),
)
MAX_TRACED_RESULTS = 2_000_000
UNBOUND_KERNEL_INPUTS: tuple[str, ...] = ()

# The exact kernel behaviour each binding relies on (named, not a blanket
# trust of the kernel), with the control that exercises it.
KERNEL_SEMANTICS: tuple[tuple[str, str, str], ...] = (
    (
        "stdin-read",
        "a blocking pipe read with bytes queued returns min(requested, queued) "
        "at once; with no writer and nothing queued it returns 0",
        "STDIN_DELIVERY; test_stdin_reads_return_exactly_the_read_shaped_delivery",
    ),
    (
        "nonblocking",
        "O_NONBLOCK changes only through F_SETFL, FIONBIO or a new open; the "
        "stdio descriptions are created blocking",
        "F_SETFL and FIONBIO refused; inherited-nonblocking-stdio check",
    ),
    (
        "signals",
        "the owner stays the child's ptrace tracer (no syscall stops), so every "
        "signal delivery except SIGKILL first stops the child for the tracer, "
        "even an ignored one; PTRACE_GETSIGINFO names its origin. Only a fault "
        "of the child's own instruction or a signal it sent itself is "
        "delivered; every other one is suppressed and the run is Unknown, "
        "whatever a handler would have done (return, _exit(0), siglongjmp)",
        "test_an_asynchronous_signal_is_unknown_even_with_a_native_exit_0; "
        "SIGKILL and terminating signals end the run",
    ),
    (
        "notification-wait",
        "a USER_NOTIF wait under WAIT_KILLABLE_RECV is not interrupted by a "
        "non-fatal signal once received",
        "SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV in the filter flags",
    ),
    (
        "kernel-results",
        "SECCOMP_RET_TRACE with PTRACE_O_TRACESECCOMP stops the child at "
        "PTRACE_EVENT_SECCOMP before the call; resuming with PTRACE_SYSCALL "
        "stops it at that call's syscall-exit stop, where "
        "PTRACE_GET_SYSCALL_INFO gives the result the child will see",
        "test_a_kernel_result_failure_is_unknown; "
        "test_kernel_results_are_checked_in_a_real_child",
    ),
    (
        "supervisor-child-memory",
        "process_vm_readv/process_vm_writev fault the child's pages in and can "
        "fail for a valid pointer under host memory pressure; every answer the "
        "supervisor writes to or reads from child memory that fails is a "
        "sticky Unknown, never a plain EFAULT result",
        "test_a_failed_child_memory_answer_is_a_sticky_unknown",
    ),
    (
        "madvise",
        "only MADVISE_KERNEL_ADVICE reaches the kernel, whose effect on memory "
        "content is a function of the child's own mappings; MADV_FREE (old "
        "bytes or zeros by host memory pressure) is answered as a no-op "
        "success; every other advice is refused",
        "test_only_content_deterministic_advice_is_kernel_allowed; "
        "test_madvise_free_is_a_no_op_and_unreviewed_advice_refuses; "
        "test_native_madvise_free_shapes",
    ),
    (
        "futex",
        "only non-PI futex commands reach the kernel; the PI family, which "
        "writes the real host thread id into the futex word, is refused",
        "test_only_non_pi_futex_operations_are_kernel_allowed; "
        "test_native_futex_pi_is_refused",
    ),
    (
        "overcommit-admission",
        "only the admission test of an anonymous mapping or brk: mode 1 always "
        "passes; mode 0 fails only above MemTotal + SwapTotal "
        "(__vm_enough_memory); later allocations are NOT covered",
        "MEMORY_FACTS in the kernel-inputs identity; overcommit-mode refusal",
    ),
)

# Standard input. ``pipe-payload-then-eof`` binds one payload given up front.
# ``exchange`` binds the ordered LOGICAL frames written (kind, size, sha256;
# never the bytes) and whether end-of-file was delivered; transport chunk
# boundaries are scheduling and never bound. MAX_STDIN_BYTES applies across all
# frames and is checked before any copy or hash.
STDIN_MODES = ("pipe-payload-then-eof", "exchange")
# Read-shaped delivery (S4d-3, timing): the supervisor writes stdin bytes into
# the pipe only while the child is in a notified read or readv of it, and only
# min(requested, STDIN_DELIVERY_CHUNK) bytes of the CURRENT frame (a payload is
# one frame), into the empty pipe, before continuing that read. So every read
# returns exactly that many bytes, never bytes of two frames and never a count
# that depends on when the caller wrote; with no frame pending the read waits
# (it is never EAGAIN: F_SETFL is refused and the stdio descriptions are
# blocking), and after close and the last frame it returns end of file.
STDIN_DELIVERY = "read-shaped@1"
STDIN_DELIVERY_CHUNK = 64 * 1024
MAX_READV_SEGMENTS = 1024
EXCHANGE_FRAME_KINDS = ("payload", "release")
MAX_EXCHANGE_FRAMES = 16

# Resource bounds. Exceeding any bound is a sticky Unknown.
MAX_NAMESPACE_ENTRIES = 4096
MAX_FILE_BYTES = 256 * 1024 * 1024
MAX_TOTAL_BYTES = 1024 * 1024 * 1024
MAX_DIRECTORY_ENTRIES = 8192
MAX_LINK_TARGET_BYTES = 4096
MAX_LINK_DEPTH = 8
MAX_PATH_BYTES = 4096
MAX_PATH_COMPONENTS = 256
MAX_NOTIFICATIONS = 200_000
MAX_JOURNAL_RECORDS = 20_000
MAX_DIRENT_RESPONSE_BYTES = 64 * 1024
MAX_DIRECTORY_DESCRIPTIONS = 256
MAX_STDIN_BYTES = 64 * 1024 * 1024
MAX_STDOUT_BYTES = 4 * 1024 * 1024
MAX_STDERR_BYTES = 64 * 1024
MAX_PROC_READ_BYTES = 1024 * 1024
MAX_TARGET_DESCRIPTORS = 64
MAX_ARGUMENT_BYTES = 256 * 1024

# Kernel features the owner requires; any missing one is Unknown, never an
# unmediated run.
REQUIRED_KERNEL_FEATURES = (
    "seccomp filter mode and no filter already on the owner",
    "SECCOMP_RET_USER_NOTIF",
    "notification sizes 80/24/64",
    "SECCOMP_FILTER_FLAG_NEW_LISTENER|TSYNC|TSYNC_ESRCH|WAIT_KILLABLE_RECV",
    "SECCOMP_IOCTL_NOTIF_ADDFD with SECCOMP_ADDFD_FLAG_SEND",
    "pidfd_open and pidfd_getfd",
    "kcmp KCMP_FILE",
    "process_vm_readv and process_vm_writev",
    "close_range",
    "memfd_create with sealing, executable memfd (vm.memfd_noexec != 2)",
    "kernel.yama.ptrace_scope == 1",
    "on the owned child: PTRACE_TRACEME, PTRACE_SETOPTIONS (TRACEEXEC, "
    "TRACESYSGOOD, TRACESECCOMP, EXITKILL), PTRACE_SYSCALL, PTRACE_GET_SYSCALL_INFO, "
    "PTRACE_GETEVENTMSG, PTRACE_GETREGSET/SETREGSET NT_PRSTATUS, PTRACE_DETACH",
    "/proc/<pid>/{maps,fd,status,auxv,personality,cwd} readable",
)

# What a mediated run does not establish. Each item keeps results Unknown.
NOT_CLAIMED = (
    "only the S1 residuals of MEDIATED_SUBJECT_CLOSURES and, under "
    "KERNEL_INPUTS_CLOSURE, kernel-provided-inputs close, only for a mediated "
    "subject with a live, complete witness; the unmediated subject, S4b "
    "runtime residuals, publication and the production gates are unchanged",
    "kernel-provided-inputs are open for every run without that witness: "
    "uname, the reviewed auxv values and "
    "strings, the limits table and the CPU identification registers are bound "
    "into the kernel-inputs identity; sysinfo, resource limits, stdio pipe "
    "facts, process identifiers, getrandom, AT_RANDOM, the address layout and "
    "the libc clock syscalls (vDSO unadvertised and unmapped at the exec stop, "
    "no counter-reading instruction in any executable image) are enforced "
    "policy facts; stdin reaches the child only as read-shaped deliveries and "
    "every signal from outside the child makes the run Unknown "
    "(KERNEL_SEMANTICS); MADV_FREE is a no-op, a failed supervisor access "
    "to child memory is Unknown, and every kernel-answered call that can fail "
    "on host memory state has its result checked (KERNEL_RESULT_CHECKED, "
    "CONTINUED_RESULT_CHECKS); the residual closes only per "
    "KERNEL_INPUTS_CLOSURE",
    "a live mediation witness proves only that this process issued it for one "
    "exact child, transcript and subject projection; only "
    "MediationAuthority.closed_residuals reads it, under KERNEL_INPUTS_CLOSURE",
    "the kernel, root, LSMs, binfmt handlers and same-uid ancestors that may "
    "ptrace the child are trusted",
    "the namespace is a model: '..' only across bound directories, host "
    "intermediate symlinks resolved at bind, normalized stat and listings",
    "Linux aarch64 only; every other platform or architecture is Unknown",
    "a mediated-run record grants no coverage, marker, record, trust, signing, "
    "skip or reuse authority, and is not proof of subject completeness",
)
OPEN_RESIDUALS = ("kernel-provided-inputs",)
KERNEL_INPUTS_RESIDUAL = "kernel-provided-inputs"

# The reviewed MEDIATED-ONLY closure of kernel-provided-inputs (S4d). Every
# mediated run starts with OPEN_RESIDUALS; the residual is removed only for a
# subject whose evidence meets EVERY condition here, checked by
# MediationAuthority.closed_residuals from the run's live witness, never from
# a MediatedRun record, a subject's own fields or a type. Unsupported hardware
# or any failed binding refuses the run, so no witness is issued and the
# residual stays. The unmediated subject's residuals are unchanged.
KERNEL_INPUTS_CLOSURE_SCHEMA = "literate-ai/mediated-kernel-inputs-closure@1"
KERNEL_INPUTS_CLOSURE: tuple[str, ...] = (
    "the witness is live: issued by this authority, in its owning process and "
    "thread, not retired, and verifies for the subject's observation identity",
    "the witness was issued only for a clean, complete exchange: exit 0, no "
    "refusal (every HARDWARE_INPUTS, KERNEL_RESULT_CHECKED and "
    "CONTINUED_RESULT_CHECKS failure is a refusal), bootstrap exec and "
    "inherited state checked, every held object re-verified",
    "the witness's policy identity is this reviewed policy and it carries the "
    "kernel-inputs identity",
    "the witness carries the enforced-profile record: the exec stop bound "
    "AT_RANDOM, the vDSO removal, the PAC keys and the SVE vector length; the "
    "inherited state bound the CPU class and the speculation state; no kernel "
    "result or continued result was left unchecked; stdin was drained",
    "UNBOUND_KERNEL_INPUTS is empty",
)

# S1 PythonExecutionSubject residuals a MEDIATED subject closes (S4d item 2),
# each with the mechanism that closes it. They close only for a subject whose
# mediation section is present and whose child mapped no data file, and only
# through a run whose witness was issued (clean exit, no refusal, every held
# object re-verified). ``kernel-provided-inputs`` stays open, so every
# mediated result stays Unknown.
# Shared facts: every descriptor the child holds after exec is stdio 0-2
# (inherited-state check), an ADDFD-injected new description of a SEALED
# namespace copy or archive, a held directory (emulated listing), or a dup of
# one of these; every other descriptor-creating call is refused; an unlisted
# path is refused (no discovery); every sealed copy's digest is in the
# namespace identity, which the projection and the pin fold.
MEDIATED_SUBJECT_CLOSURES: tuple[tuple[str, str], ...] = (
    (
        "unmapped-native-file-reads",
        "every read, pread or readv of a file reads a sealed namespace copy "
        "whose digest is bound; kernel-state paths are synthetic or refused",
    ),
    (
        "transient-loader-activity-between-snapshots",
        "no snapshot is relied on: every open is answered by the supervisor "
        "from bound keys and every executable mapping is a CHECKED mmap "
        "recorded in the executable history, which must be unchanged at exit",
    ),
    (
        "mapped-image-temporal",
        "every executable image (the loader at exec, every CHECKED mmap) is a "
        "memfd sealed against write, shrink, grow and seal changes, so its "
        "bytes cannot change while mapped; each copy is re-read at release",
    ),
    (
        "non-executable-data-mappings",
        "a file-backed data mapping can only map a held sealed copy; the "
        "subject requires that no data file is mapped at either snapshot",
    ),
    (
        "bytecode-cache-unobserved",
        "no namespace key is a __pycache__ path or a .pyc/.pyo file and the "
        "sealed archive holds only .py members, so no bytecode cache can be "
        "opened; write opens are refused; stdlib is compiled from the "
        "pinned payload",
    ),
)


def syscall_name(number: int) -> str | None:
    for table in (KERNEL_ALLOW, EMULATED, CHECKED):
        for nr, name in table:
            if nr == number:
                return name
    for nr, name, _conditions in KERNEL_ALLOW_IF:
        if nr == number:
            return name
    for nr, name, _errno, _reason in REFUSED:
        if nr == number:
            return name
    return None


def native_mediation_policy_document() -> dict[str, object]:
    return {
        "schema": NATIVE_MEDIATION_POLICY_SCHEMA,
        "namespace": NAMESPACE_EMULATION_VERSION,
        "platform": SUPPORTED_PLATFORM,
        "machine": SUPPORTED_MACHINE,
        "audit_arch": AUDIT_ARCH_AARCH64,
        "launch": LAUNCH_MODE,
        "kernel_allow": [[nr, name] for nr, name in KERNEL_ALLOW],
        "kernel_allow_if": [
            [nr, name, [item.to_dict() for item in conditions]]
            for nr, name, conditions in KERNEL_ALLOW_IF
        ],
        "emulated": [[nr, name] for nr, name in EMULATED],
        "checked": [[nr, name] for nr, name in CHECKED],
        "refused": [list(item) for item in REFUSED],
        "default_refusal": list(DEFAULT_REFUSAL),
        "executable_map": {
            "required_flags": EXECUTABLE_MAP_REQUIRED_FLAGS,
            "allowed_flags": EXECUTABLE_MAP_ALLOWED_FLAGS,
            "allowed_prot": EXECUTABLE_MAP_ALLOWED_PROT,
            "rules": list(MAPPING_RULES),
        },
        "open_allowed_flags": OPEN_ALLOWED_FLAGS,
        "stat_allowed_flags": STAT_ALLOWED_FLAGS,
        "statx_allowed_flags": STATX_ALLOWED_FLAGS,
        "access_allowed_flags": ACCESS_ALLOWED_FLAGS,
        "madvise": {
            "kernel": [list(item) for item in MADVISE_KERNEL_ADVICE],
            "emulated": [list(item) for item in MADVISE_EMULATED_ADVICE],
            "anonymous_labels": list(MADVISE_ANONYMOUS_LABELS),
        },
        "futex": {
            "kernel": [list(item) for item in FUTEX_KERNEL_COMMANDS],
            "refused": [list(item) for item in FUTEX_REFUSED_COMMANDS],
            "flags": [FUTEX_PRIVATE_FLAG, FUTEX_CLOCK_REALTIME],
        },
        "normalized_device": [NORMALIZED_DEVICE_MAJOR, NORMALIZED_DEVICE_MINOR],
        "normalized_block_size": NORMALIZED_BLOCK_SIZE,
        "synthetic_answers": [list(item) for item in SYNTHETIC_ANSWERS],
        "virtual_keys": {
            "root": VIRTUAL_ROOT,
            "owned_cwd": OWNED_CWD_KEY,
            "owned_directory_mode": OWNED_DIRECTORY_MODE,
            "startup_archive": STARTUP_ARCHIVE_KEY,
            "held_archive_mode": HELD_ARCHIVE_MODE,
        },
        "pipe": {"mode": PIPE_MODE, "inode_base": PIPE_INODE_BASE},
        "uname": {
            "nodename": NORMALIZED_NODENAME,
            "domainname": NORMALIZED_DOMAINNAME,
        },
        "sysinfo": [
            [name, list(value) if isinstance(value, tuple) else value]
            for name, value in NORMALIZED_SYSINFO
        ],
        "resource_limits": [list(item) for item in RESOURCE_LIMITS],
        "auxv": {
            "bound": [list(item) for item in AUXV_BOUND],
            "bound_strings": [list(item) for item in AUXV_BOUND_STRINGS],
            "process_specific": [list(item) for item in AUXV_PROCESS_SPECIFIC],
            "string_bytes": MAX_AUXV_STRING_BYTES,
            "from_loader_image": [list(item) for item in AUXV_FROM_LOADER_IMAGE],
        },
        "projection_schema": MEDIATED_PROJECTION_SCHEMA,
        "unbound_kernel_inputs": list(UNBOUND_KERNEL_INPUTS),
        "kernel_results": {
            "protocol": SECCOMP_TRACE_PROTOCOL,
            "checked": [list(item) for item in KERNEL_RESULT_CHECKED],
            "failures": [[rule, list(names)] for rule, names in KERNEL_RESULT_FAILURES],
            "restart_codes": list(KERNEL_RESTART_CODES),
            "shapes": list(KERNEL_RESULT_SHAPES),
            "continued": [list(item) for item in CONTINUED_RESULT_CHECKS],
            "bound": MAX_TRACED_RESULTS,
        },
        "kernel_semantics": [list(item) for item in KERNEL_SEMANTICS],
        "bound_kernel_inputs": {
            "process_ids": [list(item) for item in EMULATED_PROCESS_IDS],
            "getrandom": [GETRANDOM_SEED, GETRANDOM_FLAGS, MAX_GETRANDOM_BYTES],
            "personality": CHILD_PERSONALITY,
            "at_random": [
                AT_RANDOM_SEED,
                [
                    [symbol, first, last, f"{mask:#018x}"]
                    for symbol, first, last, mask in AT_RANDOM_GUARD_SYMBOLS
                ],
            ],
            "cpu_identity": CPU_IDENTITY_GLOB,
            "hardware": {
                "inputs": [list(item) for item in HARDWARE_INPUTS],
                "sve_vector_length": SVE_VECTOR_LENGTH_BYTES,
                "pac_key_seed": PAC_KEY_SEED,
                "hwcap": [HWCAP_SVE, HWCAP_PACA, HWCAP_PACG],
                "unsupported_hwcap2": [list(item) for item in UNSUPPORTED_HWCAP2],
                "affinity": CPU_AFFINITY_RULE,
                "store_bypass": list(SPECULATION_STORE_BYPASS_STATES),
                "revision": CPU_REVISION_GLOB,
                "boot_parameters": BOOT_PARAMETERS_PATH,
            },
            "exec_stop": {
                "protocol": EXEC_STOP_PROTOCOL,
                "at_ignore": AT_IGNORE,
                "cleared_auxv": [list(item) for item in EXEC_STOP_CLEARED_AUXV],
                "bound_auxv": [list(item) for item in EXEC_STOP_BOUND_AUXV],
                "bounds": [
                    EXEC_STOP_MAX_STACK_PAGES,
                    EXEC_STOP_MAX_ARGUMENTS,
                    EXEC_STOP_MAX_ENVIRONMENT,
                    EXEC_STOP_MAX_AUXV,
                ],
                "unmapped": list(EXEC_STOP_UNMAPPED),
                "syscall_instruction": f"{EXEC_STOP_SYSCALL_INSTRUCTION:#010x}",
                "sigreturn_guard": EXEC_STOP_SIGRETURN_GUARD,
            },
            "memory": [
                [list(item) for item in MEMORY_FACTS],
                list(OVERCOMMIT_MODES),
            ],
            "counter_read_encodings": [
                [label, f"{mask:#010x}", f"{value:#010x}"]
                for label, mask, value in COUNTER_READ_ENCODINGS
            ],
            "clocks": {
                "bases": [list(item) for item in CLOCK_BASES],
                "step_ns": CLOCK_STEP_NS,
                "resolution_ns": CLOCK_RESOLUTION_NS,
            },
        },
        "stdin": {
            "delivery": [STDIN_DELIVERY, STDIN_DELIVERY_CHUNK, MAX_READV_SEGMENTS],
            "modes": list(STDIN_MODES),
            "frame_kinds": list(EXCHANGE_FRAME_KINDS),
            "frames": MAX_EXCHANGE_FRAMES,
        },
        "bounds": {
            "namespace_entries": MAX_NAMESPACE_ENTRIES,
            "file_bytes": MAX_FILE_BYTES,
            "total_bytes": MAX_TOTAL_BYTES,
            "directory_entries": MAX_DIRECTORY_ENTRIES,
            "link_target_bytes": MAX_LINK_TARGET_BYTES,
            "link_depth": MAX_LINK_DEPTH,
            "path_bytes": MAX_PATH_BYTES,
            "path_components": MAX_PATH_COMPONENTS,
            "notifications": MAX_NOTIFICATIONS,
            "journal_records": MAX_JOURNAL_RECORDS,
            "dirent_response_bytes": MAX_DIRENT_RESPONSE_BYTES,
            "directory_descriptions": MAX_DIRECTORY_DESCRIPTIONS,
            "stdin_bytes": MAX_STDIN_BYTES,
            "stdout_bytes": MAX_STDOUT_BYTES,
            "stderr_bytes": MAX_STDERR_BYTES,
            "proc_read_bytes": MAX_PROC_READ_BYTES,
            "target_descriptors": MAX_TARGET_DESCRIPTORS,
            "argument_bytes": MAX_ARGUMENT_BYTES,
        },
        "required_kernel_features": list(REQUIRED_KERNEL_FEATURES),
        "not_claimed": list(NOT_CLAIMED),
        "open_residuals": list(OPEN_RESIDUALS),
        "kernel_inputs_closure": [
            KERNEL_INPUTS_CLOSURE_SCHEMA,
            KERNEL_INPUTS_RESIDUAL,
            list(KERNEL_INPUTS_CLOSURE),
        ],
        "mediated_subject_closures": [list(item) for item in MEDIATED_SUBJECT_CLOSURES],
    }


def native_mediation_policy_identity() -> str:
    return canonical_identity(native_mediation_policy_document()).uri

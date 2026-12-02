r"""Windows NT namespace/output mediation (2c), network refusal (2b, mediation
layer),
protected relaunch (2d, partial) and the next native W-matrix (ADR 0082 §12).

STATUS, exactly: IMPLEMENTED, UNQUALIFIED, NOT WIRED. Everything here is
unit-tested
with MOCK ports on Linux. The Win32 ``Win32DebugPorts`` and
``Win32MediationPorts`` are
WRITTEN and have NEVER EXECUTED (no windows-11 run is authorized); their
primitives follow
the observation-only ``ntobserve.py``, which executed natively in Q3/W11. The
wired launch
order is ``MediatedWindowsBroker``, which ALWAYS refuses typed and never reads
an output.
No production entry reaches this
module: ``source_intelligence_windows.require_windows_support`` still refuses
typed
before any custody, and that refusal is an OPEN release blocker, never
completion.
No dedicated user, service, driver, privileged helper, elevation, AppContainer
SID,
firewall change or signing is used; any such route is a documented PROPOSAL
only.

2c — the design (Windows analogue of §4/§5):

* The broker B launches the UNMODIFIED provider P (CodeGraph 1.6.2
``node.exe``) as its
  debugger (``DEBUG_ONLY_THIS_PROCESS``), suspended and assigned to the job.
  At the
  CREATE_PROCESS event, before any user-mode instruction of P runs, B puts
  ``int3`` on
  the first byte of each MEDIATED ntdll system-call stub, after checking that
  the stub
  head in P equals B's own ntdll bytes (same per-boot base) and begins with
  ``mov r10, rcx`` (``4C 8B D1``). Any mismatch refuses before resume.
* At each stub hit B decodes the arguments from the x64 registers and stack,
reads the
  ``OBJECT_ATTRIBUTES`` name from P's memory (B holds the creator's
  full-access handle;
  the gate is NOT symmetric on Windows, unlike Linux fact 3), and the
  ``Mediator``
  decides. The original system call NEVER runs for a served path call: B
  writes the
  result (handle value, ``IO_STATUS_BLOCK``, attribute block) into P and
  returns from
  the stub (``rax`` = NTSTATUS, ``rip`` = [rsp], ``rsp`` += 8). Only reviewed
  classes
  CONTINUE to the kernel (emulate ``mov r10, rcx``; ``rip`` = stub + 3), where
  the
  restricted token and the held objects are the enforcing backstop.
* Namespace (every served object is a broker-HELD object; there is no host
path):
  - SNAPSHOT and BUNDLE roots: the selection and the provider bundle staged by
  the
    broker (``stage_bundle`` custody). A read open is served by a REOPEN
    RELATIVE TO
    THE HELD PARENT HANDLE (a fresh file object, so a fresh cursor per open),
    its file
    id checked against the staged id, and duplicated into P with read access
    only
    (``DUPLICATE_CLOSE_SOURCE``). Write intent is ``STATUS_ACCESS_DENIED``.
  - DATA DIRECTORY (``<project>/litai``): ``codegraph.db``, ``-wal``,
  ``-shm``,
    ``-journal``, ``codegraph.lock`` and ``.gitignore`` (W11 observed the
    lock, which
    the earlier design omitted). Each present name is ONE broker-created
    object HELD
    share-READ (W9 component: every foreign write open is 32/5). Every
    provider open of
    a present name is a ``DuplicateHandle`` of that held object (the Windows
    ADDFD),
    with data access only (never DELETE, WRITE_DAC, WRITE_OWNER). Repeated
    opens
    (W11: the db 3 times, ``-shm`` 4) all reach the SAME object: a fresh open
    with no
    other live served handle resets the shared cursor; a CONCURRENT open is
    allowed
    only for SQLite names (positioned I/O); for any other name it is a sticky
    refusal.
    Dispositions SUPERSEDE/OPEN/CREATE/OPEN_IF/OVERWRITE/OVERWRITE_IF are
    emulated
    against the broker's table, with the exact ``Information`` codes.
  - DELETE LIFECYCLE (W11: ``-wal/-shm/-journal`` opened for ``DELETE`` then
    ``FileDispositionInformationEx``; the lock opened ``DELETE``): a
    DELETE-intent open
    is served with a handle WITHOUT ``DELETE``; the disposition is SERVED by
    B: POSIX
    semantics (or ``NtDeleteFile``) RETIRE the held object at once by renaming
    it, BY
    ITS HELD HANDLE, into the broker's private retired directory (open handles
    keep
    working, the name is free for a FRESH object); classic semantics mark it
    delete-pending (later opens get ``STATUS_DELETE_PENDING``) until a handle
    census
    finds no live served handle. Retired objects stay held until shutdown. If
    the
    disposition reached the kernel unserved it would fail: the duplicated
    handle has
    no ``DELETE``.
  - BYTE-RANGE LOCKS (ADR 0082 Q7 item 15, the per-open Key): every served
  output open
    shares ONE held file object, so the kernel's lock owner (file object,
    process, Key 0)
    would be the same for every open, and B's held handle would keep a closed
    open's
    locks alive. Each served OUTPUT open therefore gets its own never-reused
    lock Key,
    and ``NtLockFile``/``NtUnlockFile`` on it are ANSWERED from B's lock table
    (the
    caller's Key is never honored; non-zero is sticky). Closing or forgetting
    an open
    drops exactly its locks. A lock call through an unserved handle that names
    an output
    object is a FOREIGN handle and sticky. The locks are advisory (reads and
    writes are
    not checked against them); W13-lock-semantics owes the native witness.
  - ATTRIBUTE QUERIES (``NtQuery[Full]AttributesFile``; W11 observed 140 each
  on the
    WAL and journal names) are answered from the table and the held handle; a
    by-path
    query never reaches the host.
  - VIRTUAL roots (``USERPROFILE``/``HOME``/``TEMP``): snapshot absence (W11
  observed
    ``~/.codegraph/telemetry.json``).
  - SYSTEM IMAGE root (``%SystemRoot%\System32``): a READ/EXECUTE open of an
  existing
    image CONTINUES (kernel-direct, token-enforced); anything else there
    refuses.
  - EVERYTHING ELSE is an UNREVIEWED path: a sticky refusal answered
    ``STATUS_ACCESS_DENIED``, never continued. ``FILE_OPEN_BY_FILE_ID``,
    alternate data
    streams, 8.3 short-name aliases (a ``~digit`` component), ``.``/``..``
    components,
    trailing dots/spaces and an unidentifiable ``RootDirectory`` are sticky
    refusals.
  - RELATIVE opens: the ``RootDirectory`` handle is identified at the moment
  of the call
    by duplicating it out of P and reading its file id (the Windows fd
    identity
    oracle); it must be a held namespace directory.
* Named kernel objects and IPC (the same-user gap of candidate (c)): creating
or
  opening a NAMED event, mutant, semaphore, section, timer, I/O completion
  port, job,
  directory, symbolic link, key or keyed event is a sticky refusal unless the
  exact
  (kind, name, access) is in a reviewed read-only table (``\KnownDlls``, the
  session's
  ``BaseNamedObjects`` directory). ANONYMOUS objects continue: they have no
  name, so a
  peer reaches them only by ``DuplicateHandle`` out of P, which P's protected
  process
  DACL denies (W6). ALPC/LPC connections other than the reviewed CSR port,
  process
  creation and opening another process or thread are sticky refusals.
* 2b at this layer: every network device (``\Device\Afd`` endpoints,
Tcp/Udp/RawIp/Ip,
  Nsi, Mup and ``UNC``) is outside the namespace and refuses STICKY; RPC/ALPC
  to
  services is refused as above. This layer is COOPERATIVE: it intercepts the
  ntdll
  stubs, so code that issues ``syscall`` directly bypasses it (the provider's
  own
  self-confusion for authenticity, but NOT a kernel-enforced network
  confinement).

Why authenticity does not depend on interception completeness: an UNMEDIATED
open of an
output reaches the kernel, where the held share-READ object refuses every
write open
(32) and its protected DACL refuses write (5) — W9, natively. Input SELECTION
and the
network, however, DO depend on it beyond what the restricted token enforces;
that
residual is stated in the ADR, with the kernel-layer rows in the W-matrix."""

from __future__ import annotations

import ntpath
import struct
from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Protocol

from literate_ai.project_source_index import ProjectSourceIntelligenceError

UNAVAILABLE = "project.source_intelligence_confinement_unavailable"
REFUSED = "project.source_intelligence_provider_refused"

STATUS = {
    "module": "source_intelligence_windows_nt",
    "qualified": False,
    "wired": False,
    "2c": "decision core, debug-loop protocol, Win32 ports and the wired la"
    "unch order IMPLEMENTED-UNQUALIFIED "
    "(mock/fake-DLL only; Win32 ports NEVER EXECUTED; the wired broker alwa"
    "ys refuses typed)",
    "2b": "mediation layer IMPLEMENTED-UNQUALIFIED (cooperative); kernel la"
    "yer UNKNOWN pending W14; "
    "a kernel-enforced confinement under existing authority is NOT establis"
    "hed (AppContainer = new principal)",
    "2d": "partial mitigation IMPLEMENTED-UNQUALIFIED (protected relaunch p"
    "lan + witness); protected from birth "
    "INFEASIBLE without elevation, a separate account or PPL signing",
}

# --------------------------------------------------------------------------- NT
# constants
STATUS_SUCCESS = 0x00000000
STATUS_ACCESS_DENIED = 0xC0000022
STATUS_OBJECT_NAME_NOT_FOUND = 0xC0000034
STATUS_OBJECT_NAME_COLLISION = 0xC0000035
STATUS_OBJECT_PATH_NOT_FOUND = 0xC000003A
STATUS_SHARING_VIOLATION = 0xC0000043
STATUS_DELETE_PENDING = 0xC0000056
STATUS_FILE_IS_A_DIRECTORY = 0xC00000BA
STATUS_NOT_A_DIRECTORY = 0xC0000103
STATUS_INVALID_PARAMETER = 0xC000000D
STATUS_LOCK_NOT_GRANTED = 0xC0000055
STATUS_RANGE_NOT_LOCKED = 0xC000007E
STATUS_INVALID_LOCK_RANGE = 0xC00001A1

# Win32 equivalents (RtlNtStatusToDosError) used by the W-matrix: ONLY 5 is a denial.
NTSTATUS_TO_WINERROR = {
    STATUS_SUCCESS: 0,
    STATUS_ACCESS_DENIED: 5,
    STATUS_OBJECT_NAME_NOT_FOUND: 2,
    STATUS_OBJECT_PATH_NOT_FOUND: 3,
    STATUS_OBJECT_NAME_COLLISION: 183,
    STATUS_SHARING_VIOLATION: 32,
    STATUS_LOCK_NOT_GRANTED: 33,
    STATUS_RANGE_NOT_LOCKED: 158,
    # ERROR_INVALID_LOCK_RANGE (306 is a security-stream error).
    STATUS_INVALID_LOCK_RANGE: 307,
    STATUS_DELETE_PENDING: 5,  # NOT counted as a policy denial: see classify_status
}

(
    FILE_SUPERSEDE,
    FILE_OPEN,
    FILE_CREATE,
    FILE_OPEN_IF,
    FILE_OVERWRITE,
    FILE_OVERWRITE_IF,
) = range(6)
FILE_SUPERSEDED, FILE_OPENED, FILE_CREATED, FILE_OVERWRITTEN = 0, 1, 2, 3

FILE_DIRECTORY_FILE = 0x00000001
FILE_NON_DIRECTORY_FILE = 0x00000040
FILE_DELETE_ON_CLOSE = 0x00001000
FILE_OPEN_BY_FILE_ID = 0x00002000
FILE_OPEN_REPARSE_POINT = 0x00200000

FILE_READ_DATA = 0x0001
FILE_WRITE_DATA = 0x0002
FILE_APPEND_DATA = 0x0004
FILE_READ_EA = 0x0008
FILE_WRITE_EA = 0x0010
FILE_EXECUTE = 0x0020
FILE_READ_ATTRIBUTES = 0x0080
FILE_WRITE_ATTRIBUTES = 0x0100
DELETE = 0x00010000
READ_CONTROL = 0x00020000
WRITE_DAC = 0x00040000
WRITE_OWNER = 0x00080000
SYNCHRONIZE = 0x00100000
ACCESS_SYSTEM_SECURITY = 0x01000000
MAXIMUM_ALLOWED = 0x02000000
GENERIC_ALL = 0x10000000
GENERIC_EXECUTE = 0x20000000
GENERIC_WRITE = 0x40000000
GENERIC_READ = 0x80000000
FILE_GENERIC_READ = 0x00120089
FILE_GENERIC_WRITE = 0x00120116
FILE_GENERIC_EXECUTE = 0x001200A0
FILE_ALL_ACCESS = 0x001F01FF

INPUT_ACCESS = (
    FILE_GENERIC_READ | FILE_GENERIC_EXECUTE
)  # never write, delete or security
OUTPUT_ACCESS = (
    FILE_GENERIC_READ | FILE_GENERIC_WRITE
)  # never DELETE, WRITE_DAC, WRITE_OWNER
DELETE_INTENT_ACCESS = (
    FILE_READ_ATTRIBUTES | SYNCHRONIZE
)  # the served handle carries no DELETE
_WRITE_BITS = FILE_WRITE_DATA | FILE_APPEND_DATA | FILE_WRITE_EA | FILE_WRITE_ATTRIBUTES
_SECURITY_BITS = WRITE_DAC | WRITE_OWNER | ACCESS_SYSTEM_SECURITY

FILE_RENAME_INFORMATION = 10
FILE_LINK_INFORMATION = 11
FILE_DISPOSITION_INFORMATION = 13
FILE_DISPOSITION_INFORMATION_EX = 64
FILE_RENAME_INFORMATION_EX = 65
FILE_LINK_INFORMATION_EX = 72
DISPOSITION_DELETE = 0x1
DISPOSITION_POSIX_SEMANTICS = 0x2
DISPOSITION_ON_CLOSE = 0x8

SQLITE_NAMES = (
    "codegraph.db",
    "codegraph.db-wal",
    "codegraph.db-shm",
    "codegraph.db-journal",
)
AUX_NAMES = ("codegraph.lock", ".gitignore")  # never published
DATA_DIRECTORY_OBJECTS = SQLITE_NAMES + AUX_NAMES
PUBLISHED_NAME = "codegraph.db"

# Network-reaching devices (2b at the mediation layer). Matched on the casefolded NT
# path.
NETWORK_DEVICE_PREFIXES = (
    "\\device\\afd",
    "\\device\\tcp",
    "\\device\\tcp6",
    "\\device\\udp",
    "\\device\\udp6",
    "\\device\\rawip",
    "\\device\\rawip6",
    "\\device\\ip",
    "\\device\\ip6",
    "\\device\\nsi",
    "\\device\\mup",
    "\\device\\lanmanredirector",
    "\\device\\webdavredirector",
    "\\??\\unc\\",
    "\\global??\\unc\\",
)

NAMED_OBJECT_CALLS = {
    # stub: (kind, index of the OBJECT_ATTRIBUTES argument)
    "NtCreateEvent": ("event", 2),
    "NtOpenEvent": ("event", 2),
    "NtCreateMutant": ("mutant", 2),
    "NtOpenMutant": ("mutant", 2),
    "NtCreateSemaphore": ("semaphore", 2),
    "NtOpenSemaphore": ("semaphore", 2),
    "NtCreateSection": ("section", 2),
    "NtOpenSection": ("section", 2),
    "NtCreateTimer": ("timer", 2),
    "NtOpenTimer": ("timer", 2),
    "NtCreateIoCompletion": ("iocompletion", 2),
    "NtOpenIoCompletion": ("iocompletion", 2),
    "NtCreateJobObject": ("job", 2),
    "NtOpenJobObject": ("job", 2),
    "NtCreateDirectoryObject": ("directory", 2),
    "NtOpenDirectoryObject": ("directory", 2),
    "NtCreateSymbolicLinkObject": ("symlink", 2),
    "NtOpenSymbolicLinkObject": ("symlink", 2),
    "NtCreateKeyedEvent": ("keyedevent", 2),
    "NtOpenKeyedEvent": ("keyedevent", 2),
    "NtCreateKey": ("key", 2),
    "NtOpenKey": ("key", 2),
    "NtOpenKeyEx": ("key", 2),
}
IPC_CALLS = (
    "NtAlpcConnectPort",
    "NtAlpcConnectPortEx",
    "NtConnectPort",
    "NtSecureConnectPort",
)
PROCESS_CALLS = ("NtCreateUserProcess", "NtCreateProcess", "NtCreateProcessEx")
OPEN_PEER_CALLS = ("NtOpenProcess", "NtOpenThread")
FILE_PATH_CALLS = (
    "NtCreateFile",
    "NtOpenFile",
    "NtDeleteFile",
    "NtQueryAttributesFile",
    "NtQueryFullAttributesFile",
)
LOCK_CALLS = (
    "NtLockFile",
    "NtUnlockFile",
)  # the per-open byte-range-lock Key (ADR 0082 Q7 item 15)
MEDIATED_STUBS = (
    FILE_PATH_CALLS
    + ("NtSetInformationFile", "NtClose")
    + LOCK_CALLS
    + tuple(NAMED_OBJECT_CALLS)
    + IPC_CALLS
    + PROCESS_CALLS
    + OPEN_PEER_CALLS
)

# Read-only named objects reviewed for process start (kind, casefolded name or prefix +
# "*").
# The admitted access is per KIND: a section may be queried and mapped read/execute
# (never
# SECTION_MAP_WRITE 0x2 or EXTEND_SIZE 0x10); a directory queried and traversed; a link
# queried.
_READ_ACCESS = {
    "section": 0x0001 | 0x0004 | 0x0008 | READ_CONTROL | SYNCHRONIZE,
    "directory": 0x0001 | 0x0002 | READ_CONTROL | SYNCHRONIZE,
    "symlink": 0x0001 | READ_CONTROL | SYNCHRONIZE,
}


def reviewed_named_opens(session: int) -> tuple:
    if not isinstance(session, int) or session < 0:
        raise ValueError("the session id must be a non-negative integer")
    return tuple(
        ("section", f"\\knowndlls\\{name}")
        for name in sorted(SYSTEM32_REVIEWED_DIRECT_IMPORTS)
    ) + (
        ("directory", "\\knowndlls"),
        ("symlink", "\\knowndlls\\knowndllpath"),
        ("directory", f"\\sessions\\{session}\\basenamedobjects"),
    )


def reviewed_ipc_ports(session: int) -> tuple:
    return (
        f"\\sessions\\{session}\\windows\\apiport",
    )  # the CSR connection of process start


def _refuse(code: str, message: str):
    raise ProjectSourceIntelligenceError(code, message)


# --------------------------------------------------------------------------- reviewed
# System32 table
# The DIRECT import tables of the reviewed win32-x64 1.6.2 bundle, read as DATA from the
# registry-verified tgz (sha256 2d971d24; Codex
# B/codex-c2-win32-cg162-independent-registry-review):
# node.exe b3094d0b and lib/kernel/codegraph-kernel.node 45ece7c1
# (``pe_direct_imports``; no
# member was extracted to disk or executed). ``api-ms-win-*`` API-set names resolve
# through the
# loader's schema, never a System32 file open, so they are not listed. This is the
# DIRECT
# closure only: the transitive closure (each listed DLL's own imports, delay loads,
# KnownDlls
# sections) is NOT in this table and must come from the native W13 census by review;
# until then
# an unlisted System32 open is a sticky refusal (fail closed, never a broad grant).
SYSTEM32_REVIEWED_DIRECT_IMPORTS = frozenset(
    {
        "advapi32.dll",
        "crypt32.dll",
        "dbghelp.dll",
        "iphlpapi.dll",
        "kernel32.dll",
        "ole32.dll",
        "shell32.dll",
        "user32.dll",
        "userenv.dll",
        "winmm.dll",
        "ws2_32.dll",  # node.exe b3094d0b
        "bcryptprimitives.dll",
        "ntdll.dll",
        "vcruntime140.dll",  # codegraph-kernel.node 45ece7c1
    }
)


# API-set names imported by the reviewed images (codegraph-kernel.node 45ece7c1). They
# are resolved
# by the TARGET's API-set schema inside the loader, never by a System32 file open, so
# they are not
# file permissions; their host DLLs are OWED NATIVELY (W13 census), never guessed.
SYSTEM32_API_SET_IMPORTS = frozenset(
    {
        "api-ms-win-core-synch-l1-2-0.dll",
        "api-ms-win-crt-heap-l1-1-0.dll",
        "api-ms-win-crt-math-l1-1-0.dll",
        "api-ms-win-crt-runtime-l1-1-0.dll",
        "api-ms-win-crt-stdio-l1-1-0.dll",
        "api-ms-win-crt-string-l1-1-0.dll",
    }
)

# The dependency AUTHORITY, exact for what is derivable OFFLINE from the reviewed
# images. Every
# "owed-natively" row is a fail-closed refusal until the W13 census is reviewed.
DEPENDENCY_AUTHORITY = (
    (
        "system32-direct",
        "reviewed",
        "PE import tables of node.exe b3094d0b and codegraph-kernel.node 45ece7c1 "
        "(registry-verified win32-x64 1.6.2 tgz 2d971d24), parsed as data",
    ),
    (
        "api-sets",
        "owed-natively",
        "the six API-set names are listed; their host DLLs come from the target's "
        "API-set schema (W13 census); no file permission is granted for them",
    ),
    (
        "knowndlls",
        "reviewed",
        "\\KnownDlls sections ONLY for the reviewed direct names (no wildcard); the "
        "KnownDlls list itself is the target's registry and is owed natively",
    ),
    (
        "system32-transitive",
        "owed-natively",
        "the system DLL images are not available offline, so their imports "
        "cannot be parsed; every transitive image is a sticky refusal until"
        " the W13 census is reviewed",
    ),
    (
        "ipc",
        "reviewed",
        "the session CSR ApiPort for process start only; every other ALPC/L"
        "PC/RPC port is a sticky "
        "refusal and owed natively",
    ),
)


def system32_authority_from_images(images: Iterable[bytes]) -> dict:
    """The offline-derivable authority from the reviewed images: direct System32
    names and
        API-set names (separately). Equal to the constants for the reviewed
        tgz (opt-in test)."""
    direct, api_sets = set(), set()
    for image in images:
        imports = pe_direct_imports(image)
        for name in imports["import"] + imports["delay"]:
            (
                api_sets if name.startswith(("api-ms-win-", "ext-ms-win-")) else direct
            ).add(name)
    return {"direct": frozenset(direct), "api_sets": frozenset(api_sets)}


def pe_direct_imports(data: bytes) -> dict:
    """The import and delay-import DLL names of a PE32+ image, parsed from BYTES (never
    loaded). Malformed input raises ``ValueError``."""
    try:
        pe = struct.unpack_from("<I", data, 0x3C)[0]
        if data[:2] != b"MZ" or data[pe : pe + 4] != b"PE\0\0":
            raise ValueError("not a PE image")
        sections, optional_size = (
            struct.unpack_from("<H", data, pe + 6)[0],
            struct.unpack_from("<H", data, pe + 20)[0],
        )
        optional = pe + 24
        if struct.unpack_from("<H", data, optional)[0] != 0x20B:
            raise ValueError("not PE32+")
        table = [
            struct.unpack_from("<8sIIII", data, optional + optional_size + 40 * k)
            for k in range(sections)
        ]

        def offset(rva):
            for _name, virtual_size, address, raw_size, raw in table:
                if address <= rva < address + max(virtual_size, raw_size):
                    return raw + rva - address
            raise ValueError(f"rva {rva:#x} outside every section")

        def text(at):
            end = data.index(b"\0", at)
            if end - at > 260:
                raise ValueError("an import name is too long")
            return data[at:end].decode("ascii").casefold()

        result = {"import": [], "delay": []}
        for kind, index, size, name_field in (
            ("import", 1, 20, 3),
            ("delay", 13, 32, 1),
        ):
            rva = struct.unpack_from("<I", data, optional + 112 + 8 * index)[0]
            if not rva:
                continue
            at = offset(rva)
            for _ in range(4096):
                row = struct.unpack_from("<" + "I" * (size // 4), data, at)
                if not any(row):
                    break
                result[kind].append(text(offset(row[name_field])))
                at += size
            else:
                raise ValueError("an unterminated import directory")
        return result
    except (struct.error, IndexError, UnicodeDecodeError) as exc:
        raise ValueError(f"a malformed PE image: {exc}") from exc


def system32_table_from_images(images: Iterable[bytes]) -> frozenset:
    names = set()
    for image in images:
        imports = pe_direct_imports(image)
        names.update(
            n
            for n in imports["import"] + imports["delay"]
            if not n.startswith(("api-ms-win-", "ext-ms-win-"))
        )
    return frozenset(names)


# --------------------------------------------------------------------------- path rules
def map_generic(
    access: int,
    *,
    mapping=(
        FILE_GENERIC_READ,
        FILE_GENERIC_WRITE,
        FILE_GENERIC_EXECUTE,
        FILE_ALL_ACCESS,
    ),
) -> int:
    """Map the GENERIC_* bits to file-specific rights (MAXIMUM_ALLOWED is kept as a bit
    for the caller to resolve per class)."""
    read, write, execute, every = mapping
    result = access & ~(GENERIC_READ | GENERIC_WRITE | GENERIC_EXECUTE | GENERIC_ALL)
    if access & GENERIC_READ:
        result |= read
    if access & GENERIC_WRITE:
        result |= write
    if access & GENERIC_EXECUTE:
        result |= execute
    if access & GENERIC_ALL:
        result |= every
    return result


def _bad_component(part: str) -> str | None:
    if not part:
        return "an empty path component"
    if part in (".", ".."):
        return "a relative path component"
    if ":" in part:
        return "an alternate data stream"
    if part[-1] in ". ":
        return "a trailing dot or space"
    tilde = part.find("~")
    if tilde >= 0 and tilde + 1 < len(part) and part[tilde + 1].isdigit():
        return "an 8.3 short-name alias"
    if any(ord(ch) < 32 or ch in '<>"/|?*' for ch in part):
        return "a forbidden character"
    return None


def split_nt_path(path: str) -> tuple[str, tuple[str, ...]]:
    """Split an absolute NT path into (volume key, casefolded components).

    ``\\??\\C:\\a\\b`` and ``\\GLOBAL??\\C:\\a\\b`` give ("c:", ("a", "b")). A device
    path gives ("\\device\\<name>", rest). Anything malformed raises ``ValueError``."""
    if not isinstance(path, str) or not path.startswith("\\"):
        raise ValueError("not an absolute NT path")
    folded = path.casefold()
    for prefix in ("\\??\\", "\\global??\\", "\\dosdevices\\"):
        if folded.startswith(prefix):
            rest = path[len(prefix) :]
            if (
                len(rest) >= 2
                and rest[1] == ":"
                and rest[0].isalpha()
                and (len(rest) == 2 or rest[2] == "\\")
            ):
                parts = tuple(p for p in rest[3:].split("\\")) if len(rest) > 3 else ()
                if parts and parts[-1] == "":
                    parts = parts[
                        :-1
                    ]  # one trailing separator names the same directory
                for part in parts:
                    reason = _bad_component(part)
                    if reason:
                        raise ValueError(reason)
                return rest[:2].casefold(), tuple(p.casefold() for p in parts)
            raise ValueError("a DOS-device path other than a drive")
    if folded.startswith("\\device\\"):
        pieces = path.split("\\")
        rest = pieces[3:]
        if rest and rest[-1] == "":
            rest = rest[:-1]
        for part in [
            pieces[2]
        ] + rest:  # the SAME component rules as the drive branch (Codex Q7 counter 1)
            reason = _bad_component(part)
            if reason:
                raise ValueError(reason)
        return "\\device\\" + pieces[2].casefold(), tuple(p.casefold() for p in rest)
    raise ValueError("an NT path outside the DOS-device and device namespaces")


def is_network_path(path: str) -> bool:
    folded = path.casefold() if isinstance(path, str) else ""
    return any(
        folded == p.rstrip("\\") or folded.startswith(p.rstrip("\\") + "\\")
        for p in NETWORK_DEVICE_PREFIXES
    )


# --------------------------------------------------------------------------- namespace
@dataclass(frozen=True)
class HeldNode:
    """One broker-HELD namespace object (staged by the broker; never a host path)."""

    kind: str  # "dir" | "file"
    handle: int
    file_id: tuple


@dataclass(frozen=True)
class NamespaceRoot:
    """A namespace root at an NT volume + component prefix. ``tree`` maps the casefolded
    component tuple BELOW the root (``()`` is the root itself) to its held node."""

    name: str
    kind: str  # "snapshot" | "bundle" | "virtual"
    volume: str
    prefix: tuple
    tree: dict = field(default_factory=dict, hash=False, compare=False)


@dataclass
class OutputObject:
    name: str
    handle: int  # B's held creating handle (share READ)
    file_id: tuple
    served: list = field(default_factory=list)  # provider handle values served for it
    delete_pending: bool = False


@dataclass(frozen=True)
class ServedHandle:
    value: int
    target: str  # "input" | "output" | "dir"
    name: str
    file_id: tuple
    delete_intent: bool = False
    access: int = 0  # the access duplicated into P
    # Output opens only: this open's byte-range-lock owner (never reused, never 0).
    lock_key: int = 0


@dataclass(frozen=True)
class ByteRangeLock:
    """One lock in B's table: owned by ONE served open (its ``lock_key``) on ONE
    output object."""

    file_id: tuple
    owner: int
    offset: int
    length: int
    exclusive: bool

    def overlaps(self, offset: int, length: int) -> bool:
        return self.offset < offset + length and offset < self.offset + self.length


@dataclass(frozen=True)
class Decision:
    """What the debug loop does at a stub hit. ``action``: "answer" (write and return,
    the original call never runs) or "continue" (kernel-direct, reviewed only)."""

    action: str
    status: int = STATUS_SUCCESS
    information: int = 0
    handle: int | None = None
    attributes: bytes | None = None  # FILE_BASIC/NETWORK_OPEN answer
    sticky: str | None = None
    note: str = ""


def _answer(
    status: int,
    *,
    information: int = 0,
    handle=None,
    attributes=None,
    sticky=None,
    note="",
):
    return Decision("answer", status, information, handle, attributes, sticky, note)


def _sticky(reason: str, status: int = STATUS_ACCESS_DENIED) -> Decision:
    return _answer(status, sticky=reason, note=reason)


VALID_DISPOSITIONS = frozenset(
    (
        FILE_SUPERSEDE,
        FILE_OPEN,
        FILE_CREATE,
        FILE_OPEN_IF,
        FILE_OVERWRITE,
        FILE_OVERWRITE_IF,
    )
)


CONTINUE = Decision("continue")


class MediationPorts(Protocol):
    """The broker-side Win32 operations the mediator needs (replaceable in tests)."""

    def reopen_relative(
        self, parent: int, name: str, access: int, share: int, directory: bool
    ) -> tuple[int, tuple]: ...
    def duplicate_into(
        self, process: int, handle: int, access: int, close_source: bool
    ) -> int: ...
    def identify_provider_handle(self, process: int, value: int) -> tuple | None: ...
    def served_handle_live(self, process: int, value: int, file_id: tuple) -> bool: ...
    def create_output_at(self, directory: int, name: str) -> tuple[int, tuple]: ...
    def truncate_held(self, handle: int) -> None: ...
    def reset_cursor(self, handle: int) -> None: ...
    def retire_held(self, handle: int, retired_directory: int, name: str) -> None: ...
    def attributes_of(self, handle: int, full: bool) -> bytes: ...


class Mediator:
    """The 2c decision core. Pure over ``MediationPorts``; every decision is recorded.

    Sticky refusals accumulate; the run is refused at shutdown if any exists, and the
    output is then never read (§8 analogue)."""

    def __init__(
        self,
        ports: MediationPorts,
        process: int,
        *,
        roots: Iterable[NamespaceRoot],
        data_root: str,
        data_parts: tuple,
        data_directory: HeldNode,
        retired_directory: HeldNode,
        system_volume: str,
        system_prefix: tuple,
        session: int,
        own_ids: tuple = (),
        system_images: frozenset | None = None,
    ):
        self.ports, self.process = ports, process
        self.system_images = frozenset(
            n.casefold()
            for n in (
                SYSTEM32_REVIEWED_DIRECT_IMPORTS
                if system_images is None
                else system_images
            )
        )
        self.roots = tuple(roots)
        if not any(r.name == data_root and r.kind == "snapshot" for r in self.roots):
            raise ValueError("the data directory must lie inside the snapshot root")
        self.data_root, self.data_parts = (
            data_root,
            tuple(p.casefold() for p in data_parts),
        )
        self.data_directory, self.retired_directory = data_directory, retired_directory
        self.system_volume, self.system_prefix = (
            system_volume.casefold(),
            tuple(p.casefold() for p in system_prefix),
        )
        self.session, self.own_ids = session, tuple(own_ids)
        self.outputs: dict[str, OutputObject] = {}
        self.retired: list[OutputObject] = []
        self.served: dict[int, ServedHandle] = {}
        self.locks: list[ByteRangeLock] = []
        self._lock_keys = 0  # the per-run counter of per-open lock Keys
        self.sticky: list[str] = []
        self.log: list[tuple] = []
        self._retired_count = 0
        self._named = reviewed_named_opens(session)
        self._ports = reviewed_ipc_ports(session)

    # ------------------------------------------------------------------ bookkeeping
    def _decide(self, call: str, key, decision: Decision) -> Decision:
        if decision.sticky:
            self.sticky.append(f"{call}: {decision.sticky}")
        self.log.append(
            (
                call,
                key,
                decision.action,
                decision.status,
                decision.information,
                decision.sticky,
            )
        )
        return decision

    def _node_by_id(self, file_id) -> tuple[NamespaceRoot, tuple] | None:
        for root in self.roots:
            for parts, node in root.tree.items():
                if node.kind == "dir" and node.file_id == file_id:
                    return root, parts
        if self.data_directory.file_id == file_id:
            root = next(r for r in self.roots if r.name == self.data_root)
            return root, self.data_parts
        return None

    def _resolve(self, path: str, root_handle: int):
        """-> ("root", root, parts) | ("system", parts) | ("network",) |
        ("unreviewed", reason)."""
        if root_handle:
            identity = self.ports.identify_provider_handle(self.process, root_handle)
            found = self._node_by_id(identity) if identity is not None else None
            if found is None:
                return (
                    "unreviewed",
                    "a RootDirectory that is not a held namespace directory",
                )
            parts = []
            for part in path.split("\\") if path else []:
                reason = _bad_component(part)
                if reason:
                    return ("unreviewed", reason)
                parts.append(part.casefold())
            root, base = found
            return ("root", root, base + tuple(parts))
        if is_network_path(path):
            return ("network",)
        try:
            volume, parts = split_nt_path(path)
        except ValueError as exc:
            return ("unreviewed", str(exc))
        for root in self.roots:
            if volume == root.volume and parts[: len(root.prefix)] == root.prefix:
                return ("root", root, parts[len(root.prefix) :])
        if (
            volume == self.system_volume
            and parts[: len(self.system_prefix)] == self.system_prefix
            and len(parts) == len(self.system_prefix) + 1
        ):
            if parts[-1] not in self.system_images:
                return (
                    "unreviewed",
                    f"a system image outside the reviewed table: {parts[-1]}",
                )
            return ("system", parts)
        return ("unreviewed", "a path outside every namespace root and reviewed table")

    def _live(self, item: OutputObject) -> list[int]:
        """Census: a served value is live only while P's handle still names this object
        (identified at the moment of the census; a reused value is not live)."""
        live = []
        for value in item.served:
            if self.ports.served_handle_live(self.process, value, item.file_id):
                live.append(value)
            elif (
                self.served.get(value) is not None
                and self.served[value].file_id == item.file_id
            ):
                self._release_locks(self.served.pop(value))
        item.served = live
        return live

    def _retire(self, item: OutputObject) -> None:
        self._retired_count += 1
        self.ports.retire_held(
            item.handle,
            self.retired_directory.handle,
            f"{self._retired_count:05d}-{item.name}",
        )
        self.outputs.pop(item.name, None)
        self.retired.append(item)

    def _served_live(self, value: int) -> ServedHandle | None:
        """A served entry is used ONLY while P's handle value still names its
        object, checked
                at the moment of use (Codex Q7 counter 4: a closed, reused
                value is never trusted)."""
        entry = self.served.get(value)
        if entry is None:
            return None
        if not self.ports.served_handle_live(self.process, value, entry.file_id):
            self._forget(value)
            return None
        return entry

    def _release_locks(self, entry: ServedHandle) -> None:
        """The per-open cleanup: an open that is forgotten drops every lock it
        owns (and no other)."""
        if entry.lock_key:
            self.locks = [lock for lock in self.locks if lock.owner != entry.lock_key]

    def _forget(self, value: int) -> None:
        entry = self.served.pop(value, None)
        if entry is not None:
            self._release_locks(entry)
        if entry is not None and entry.target == "output":
            for item in list(self.outputs.values()) + self.retired:
                if item.file_id == entry.file_id and value in item.served:
                    item.served.remove(value)

    def close_handle(self, value: int) -> Decision:
        """``NtClose``: the served entry is removed, then the close continues to
        the kernel."""
        self._forget(value)
        return self._decide("NtClose", value, CONTINUE)

    def settle(self) -> None:
        """Retire every delete-pending output whose served handles are all closed."""
        for item in list(self.outputs.values()):
            if item.delete_pending and not self._live(item):
                self._retire(item)

    # ------------------------------------------------------------------ file opens
    def open_file(
        self,
        call: str,
        path: str,
        root_handle: int,
        access: int,
        share: int,
        disposition: int,
        options: int,
    ) -> Decision:
        key = (path, root_handle)
        if (
            disposition not in VALID_DISPOSITIONS
        ):  # Codex Q7 counter 3: never emulate an invalid disposition
            return self._decide(
                call,
                key,
                _sticky(
                    f"an invalid create disposition {disposition}",
                    STATUS_INVALID_PARAMETER,
                ),
            )
        if options & FILE_OPEN_BY_FILE_ID:
            return self._decide(
                call, key, _sticky("an open by file id bypasses the namespace")
            )
        where = self._resolve(path, root_handle)
        if where[0] == "network":
            return self._decide(
                call, key, _sticky(f"a network device is outside the namespace: {path}")
            )
        if where[0] == "unreviewed":
            return self._decide(
                call, key, _sticky(f"unreviewed path ({where[1]}): {path}")
            )
        mapped = map_generic(access)
        if where[0] == "system":
            # Codex Q7 counter 2: EXISTING-ONLY (FILE_OPEN; OPEN_IF can create) and
            # bounded to read/execute
            # (MAXIMUM_ALLOWED is not read-only, so it never continues).
            if (
                disposition != FILE_OPEN
                or mapped & MAXIMUM_ALLOWED
                or mapped & ~(INPUT_ACCESS | SYNCHRONIZE | READ_CONTROL)
                or options & FILE_DELETE_ON_CLOSE
            ):
                return self._decide(
                    call,
                    key,
                    _sticky(f"a non-read or creating open of a system image: {path}"),
                )
            return self._decide(call, key, CONTINUE)
        _, root, parts = where
        if (
            root.name == self.data_root
            and parts[: len(self.data_parts)] == self.data_parts
            and len(parts) == len(self.data_parts) + 1
        ):
            return self._decide(
                call,
                key,
                self._open_output(parts[-1], mapped, share, disposition, options),
            )
        return self._decide(
            call,
            key,
            self._open_input(root, parts, mapped, share, disposition, options),
        )

    def _open_input(self, root, parts, mapped, share, disposition, options) -> Decision:
        node = root.tree.get(parts)
        if node is None:
            parent_present = parts[:-1] in root.tree or (
                root.name == self.data_root and parts[:-1] == self.data_parts
            )
            if disposition in (
                FILE_CREATE,
                FILE_OPEN_IF,
                FILE_OVERWRITE_IF,
                FILE_SUPERSEDE,
            ):
                return _answer(
                    STATUS_ACCESS_DENIED, note="create outside the data directory"
                )
            return _answer(
                STATUS_OBJECT_NAME_NOT_FOUND
                if parent_present
                else STATUS_OBJECT_PATH_NOT_FOUND
            )
        if root.kind == "virtual":
            return _answer(STATUS_ACCESS_DENIED, note="a virtual root holds nothing")
        if disposition == FILE_CREATE:
            return _answer(STATUS_OBJECT_NAME_COLLISION)
        if (
            disposition not in (FILE_OPEN, FILE_OPEN_IF)
            or mapped & (_WRITE_BITS | _SECURITY_BITS | DELETE)
            or options & FILE_DELETE_ON_CLOSE
        ):
            return _answer(STATUS_ACCESS_DENIED, note="write intent on a sealed input")
        if node.kind == "file" and options & FILE_DIRECTORY_FILE:
            return _answer(STATUS_NOT_A_DIRECTORY)
        if node.kind == "dir" and options & FILE_NON_DIRECTORY_FILE:
            return _answer(STATUS_FILE_IS_A_DIRECTORY)
        granted = (
            INPUT_ACCESS if mapped & MAXIMUM_ALLOWED else mapped & INPUT_ACCESS
        ) | SYNCHRONIZE
        if parts:
            parent = root.tree.get(parts[:-1])
            if parent is None or parent.kind != "dir":
                return _sticky("a held node without a held parent")
            try:
                handle, file_id = self.ports.reopen_relative(
                    parent.handle, parts[-1], granted, share, node.kind == "dir"
                )
            except OSError as exc:
                if (
                    getattr(exc, "errno", None) == 32
                    or getattr(exc, "winerror", None) == 32
                ):
                    return _answer(STATUS_SHARING_VIOLATION)
                return _sticky(f"a held input could not be reopened: {exc}")
            if file_id != node.file_id:
                return _sticky("a reopened input is not the staged object")
            value = self.ports.duplicate_into(self.process, handle, granted, True)
        else:  # the root directory itself: a read-only duplicate of the held root
            value = self.ports.duplicate_into(
                self.process, node.handle, granted & (FILE_GENERIC_READ | 0x20), False
            )
        if (
            value in self.served
        ):  # a reissued value: the earlier open (and any lock it owned) is gone
            self._forget(value)
        self.served[value] = ServedHandle(
            value,
            "dir" if node.kind == "dir" else "input",
            "\\".join(parts),
            node.file_id,
        )
        return _answer(STATUS_SUCCESS, information=FILE_OPENED, handle=value)

    def _open_output(self, name, mapped, share, disposition, options) -> Decision:
        if name not in DATA_DIRECTORY_OBJECTS:
            if disposition in (FILE_OPEN, FILE_OVERWRITE):
                return _answer(STATUS_OBJECT_NAME_NOT_FOUND)
            return _sticky(f"an unreviewed data-directory object: {name}")
        if options & FILE_DELETE_ON_CLOSE:
            return _sticky(f"delete-on-close of an output is unreviewed: {name}")
        if options & FILE_DIRECTORY_FILE:
            return _answer(STATUS_NOT_A_DIRECTORY)
        if mapped & _SECURITY_BITS:
            return _answer(STATUS_ACCESS_DENIED, note="security access to an output")
        delete_intent = bool(mapped & DELETE)
        data = mapped & ~(DELETE | READ_CONTROL)
        self.settle()
        item = self.outputs.get(name)
        if item is not None and item.delete_pending:
            return _answer(STATUS_DELETE_PENDING)
        information = FILE_OPENED
        if item is None:
            if disposition in (FILE_OPEN, FILE_OVERWRITE):
                return _answer(STATUS_OBJECT_NAME_NOT_FOUND)
            handle, file_id = self.ports.create_output_at(
                self.data_directory.handle, name
            )
            item = self.outputs[name] = OutputObject(name, handle, file_id)
            information = FILE_CREATED
        else:
            if disposition == FILE_CREATE:
                return _answer(STATUS_OBJECT_NAME_COLLISION)
            live = self._live(item)
            if live and name not in SQLITE_NAMES:
                return _sticky(f"a concurrent open of a cursor-sharing output: {name}")
            if disposition in (FILE_SUPERSEDE, FILE_OVERWRITE, FILE_OVERWRITE_IF):
                if live:
                    return _sticky(
                        f"a truncating open while the output is open: {name}"
                    )
                self.ports.truncate_held(item.handle)
                information = (
                    FILE_SUPERSEDED
                    if disposition == FILE_SUPERSEDE
                    else FILE_OVERWRITTEN
                )
            if not live:
                self.ports.reset_cursor(item.handle)  # a fresh open starts at offset 0
        if (
            data & (_WRITE_BITS | FILE_READ_DATA | FILE_EXECUTE)
            or mapped & MAXIMUM_ALLOWED
        ):
            granted = (
                OUTPUT_ACCESS if mapped & MAXIMUM_ALLOWED else data & OUTPUT_ACCESS
            ) | SYNCHRONIZE
        else:
            granted = DELETE_INTENT_ACCESS
        value = self.ports.duplicate_into(self.process, item.handle, granted, False)
        if (
            value in self.served
        ):  # the kernel reissued a value whose close B never saw: that open is gone
            self._forget(value)
        self._lock_keys += 1
        item.served.append(value)
        self.served[value] = ServedHandle(
            value, "output", name, item.file_id, delete_intent, granted, self._lock_keys
        )
        return _answer(STATUS_SUCCESS, information=information, handle=value)

    # ------------------------------------------------------------------ delete / query
    # / info
    def delete_file(self, path: str, root_handle: int) -> Decision:
        call, key = "NtDeleteFile", (path, root_handle)
        where = self._resolve(path, root_handle)
        if where[0] in ("network", "unreviewed"):
            return self._decide(call, key, _sticky(f"unreviewed delete: {path}"))
        if where[0] == "system":
            return self._decide(
                call, key, _sticky(f"a delete of a system image: {path}")
            )
        _, root, parts = where
        if root.name == self.data_root and parts[:-1] == self.data_parts and parts:
            self.settle()
            item = self.outputs.get(parts[-1])
            if item is None:
                return self._decide(call, key, _answer(STATUS_OBJECT_NAME_NOT_FOUND))
            self._retire(item)
            return self._decide(call, key, _answer(STATUS_SUCCESS))
        if parts in root.tree:
            return self._decide(call, key, _answer(STATUS_ACCESS_DENIED))
        return self._decide(call, key, _answer(STATUS_OBJECT_NAME_NOT_FOUND))

    def query_attributes(self, path: str, root_handle: int, *, full: bool) -> Decision:
        call = "NtQueryFullAttributesFile" if full else "NtQueryAttributesFile"
        key = (path, root_handle)
        where = self._resolve(path, root_handle)
        if where[0] == "network":
            return self._decide(call, key, _sticky(f"a network device query: {path}"))
        if where[0] == "unreviewed":
            return self._decide(
                call, key, _sticky(f"unreviewed query ({where[1]}): {path}")
            )
        if where[0] == "system":
            return self._decide(call, key, CONTINUE)
        _, root, parts = where
        if root.name == self.data_root and parts[:-1] == self.data_parts and parts:
            self.settle()
            item = self.outputs.get(parts[-1])
            if item is None:
                return self._decide(call, key, _answer(STATUS_OBJECT_NAME_NOT_FOUND))
            if item.delete_pending:
                return self._decide(call, key, _answer(STATUS_DELETE_PENDING))
            return self._decide(
                call,
                key,
                _answer(
                    STATUS_SUCCESS,
                    attributes=self.ports.attributes_of(item.handle, full),
                ),
            )
        node = root.tree.get(parts)
        if node is None or root.kind == "virtual":
            parent = parts[:-1] in root.tree
            return self._decide(
                call,
                key,
                _answer(
                    STATUS_OBJECT_NAME_NOT_FOUND
                    if parent
                    else STATUS_OBJECT_PATH_NOT_FOUND
                ),
            )
        return self._decide(
            call,
            key,
            _answer(
                STATUS_SUCCESS, attributes=self.ports.attributes_of(node.handle, full)
            ),
        )

    def set_information(self, value: int, info_class: int, buffer: bytes) -> Decision:
        call, key = "NtSetInformationFile", (value, info_class)
        entry = self._served_live(value)
        if entry is None:
            return self._decide(
                call, key, CONTINUE
            )  # never a namespace file: every file open is served
        if info_class in (
            FILE_RENAME_INFORMATION,
            FILE_RENAME_INFORMATION_EX,
            FILE_LINK_INFORMATION,
            FILE_LINK_INFORMATION_EX,
        ):
            return self._decide(
                call,
                key,
                _sticky(f"a rename or link of a namespace object: {entry.name}"),
            )
        if info_class not in (
            FILE_DISPOSITION_INFORMATION,
            FILE_DISPOSITION_INFORMATION_EX,
        ):
            return self._decide(
                call, key, CONTINUE
            )  # the duplicated handle's access governs
        if entry.target != "output":
            return self._decide(call, key, _answer(STATUS_ACCESS_DENIED))
        if not entry.delete_intent:
            return self._decide(
                call, key, _answer(STATUS_ACCESS_DENIED, note="no DELETE was requested")
            )
        flags = decode_disposition(info_class, buffer)
        item = self.outputs.get(entry.name)
        if item is None or item.file_id != entry.file_id:
            return self._decide(
                call, key, _answer(STATUS_SUCCESS, note="already retired")
            )
        if flags is None:
            return self._decide(call, key, _sticky("a malformed disposition buffer"))
        if not flags & DISPOSITION_DELETE:
            item.delete_pending = False
            return self._decide(call, key, _answer(STATUS_SUCCESS))
        if flags & DISPOSITION_ON_CLOSE:
            return self._decide(
                call, key, _sticky("FILE_DISPOSITION_ON_CLOSE is unreviewed")
            )
        if flags & DISPOSITION_POSIX_SEMANTICS:
            self._retire(item)
        else:
            item.delete_pending = True
        return self._decide(call, key, _answer(STATUS_SUCCESS))

    # ------------------------------------------------------------------ byte-range
    # locks (per-open Key)
    def _lock_owner(
        self,
        call: str,
        value: int,
        key: int,
        length: int,
        event: int = 0,
        apc_routine: int = 0,
    ) -> tuple[ServedHandle | None, Decision | None]:
        """The served output open that owns a lock call, or the decision that
        ends it."""
        entry = self._served_live(value)
        if entry is None:
            identity = self.ports.identify_provider_handle(self.process, value)
            if identity is not None and any(
                item.file_id == identity
                for item in list(self.outputs.values()) + self.retired
            ):
                return None, _sticky(
                    f"{call} through a foreign handle to an output object"
                )
            return (
                None,
                CONTINUE,
            )  # not a namespace output: the kernel's own lock semantics apply
        if not entry.lock_key:
            return None, CONTINUE  # an input or directory open is its own file object
        if key:
            return None, _sticky(
                f"{call} with a caller Key {key:#x} (only the per-open Key is honored)"
            )
        if event or apc_routine:
            return None, _sticky(f"{call} with an Event or ApcRoutine is unreviewed")
        if not length:
            return None, _sticky(f"a zero-length {call} is unreviewed")
        if not entry.access & (FILE_READ_DATA | FILE_WRITE_DATA):
            return None, _answer(
                STATUS_ACCESS_DENIED, note="a lock needs read or write data access"
            )
        return entry, None

    def lock_file(
        self,
        value: int,
        offset: int,
        length: int,
        key: int,
        fail_immediately: bool,
        exclusive: bool,
        *,
        event: int = 0,
        apc_routine: int = 0,
    ) -> Decision:
        """``NtLockFile`` on a served output open: ANSWERED from B's table with
        the open's own Key."""
        call = "NtLockFile"
        log_key = (value, offset, length, bool(exclusive))
        entry, decision = self._lock_owner(call, value, key, length, event, apc_routine)
        if decision is not None:
            return self._decide(call, log_key, decision)
        if (
            offset < 0 or length < 0 or offset + length > 1 << 64
        ):  # the range must not wrap
            return self._decide(call, log_key, _answer(STATUS_INVALID_LOCK_RANGE))
        for lock in self.locks:
            if (
                lock.file_id == entry.file_id
                and lock.overlaps(offset, length)
                and (exclusive or (lock.exclusive and lock.owner != entry.lock_key))
            ):
                if not fail_immediately:
                    return self._decide(
                        call, log_key, _sticky("a blocking lock wait is unreviewed")
                    )
                return self._decide(call, log_key, _answer(STATUS_LOCK_NOT_GRANTED))
        self.locks.append(
            ByteRangeLock(
                entry.file_id, entry.lock_key, offset, length, bool(exclusive)
            )
        )
        return self._decide(call, log_key, _answer(STATUS_SUCCESS))

    def unlock_file(self, value: int, offset: int, length: int, key: int) -> Decision:
        """``NtUnlockFile``: releases one lock of THIS open with the exact range
        (exclusive first)."""
        call = "NtUnlockFile"
        log_key = (value, offset, length)
        entry, decision = self._lock_owner(call, value, key, length)
        if decision is not None:
            return self._decide(call, log_key, decision)
        mine = [
            lock
            for lock in self.locks
            if lock.owner == entry.lock_key
            and lock.file_id == entry.file_id
            and (lock.offset, lock.length) == (offset, length)
        ]
        if not mine:
            return self._decide(call, log_key, _answer(STATUS_RANGE_NOT_LOCKED))
        self.locks.remove(next((lock for lock in mine if lock.exclusive), mine[0]))
        return self._decide(call, log_key, _answer(STATUS_SUCCESS))

    # ------------------------------------------------------------------ objects, IPC,
    # processes
    def named_object(self, call: str, name: str | None, access: int) -> Decision:
        kind, _ = NAMED_OBJECT_CALLS[call]
        if not name:
            return self._decide(
                call, None, CONTINUE
            )  # anonymous: unreachable by peers (W15 rows)
        folded = name.casefold()
        opening = call.startswith("NtOpen")
        if opening and kind in _READ_ACCESS and not access & ~_READ_ACCESS[kind]:
            for k, pattern in self._named:
                if k == kind and (
                    folded == pattern
                    or (
                        pattern.endswith("*")
                        and folded.startswith(pattern[:-1])
                        and "\\" not in folded[len(pattern) - 1 :]
                    )
                ):
                    return self._decide(call, name, CONTINUE)
        return self._decide(
            call, name, _sticky(f"a named {kind} is outside the reviewed table: {name}")
        )

    def ipc_connect(self, call: str, name: str | None) -> Decision:
        if name and name.casefold() in self._ports:
            return self._decide(call, name, CONTINUE)
        return self._decide(
            call, name, _sticky(f"an unreviewed IPC connection (network/RPC): {name}")
        )

    def process_call(
        self, call: str, target_pid: int | None = None, own_pid: int | None = None
    ) -> Decision:
        if call in OPEN_PEER_CALLS and target_pid is not None and target_pid == own_pid:
            return self._decide(call, target_pid, CONTINUE)
        return self._decide(
            call, target_pid, _sticky(f"{call} is refused (single confined process)")
        )

    def shutdown_census(self) -> dict:
        """After the job's active-zero: settle, then report. The output may be read only
        when nothing is sticky and the published name is present."""
        self.settle()
        published = self.outputs.get(PUBLISHED_NAME)
        return {
            "sticky": list(self.sticky),
            "published_present": published is not None and not published.delete_pending,
            "retired": [item.name for item in self.retired],
            "present": sorted(self.outputs),
            "readable": not self.sticky
            and published is not None
            and not published.delete_pending,
        }


# --------------------------------------------------------------------------- x64
# encoding
STUB_HEAD = b"\x4c\x8b\xd1"  # mov r10, rcx
# Argument locations at a stub's first byte (rsp -> return address; shadow 0x8-0x20).
_REG_ARGS = ("rcx", "rdx", "r8", "r9")


def stack_argument(stack: bytes, index: int) -> int:
    """The ``index``-th (0-based) argument from the stack image read at rsp
    (index >= 4)."""
    offset = 0x28 + 8 * (index - 4)
    if index < 4 or offset + 8 > len(stack):
        raise ValueError("stack argument outside the read image")
    return struct.unpack_from("<Q", stack, offset)[0]


def x64_arguments(call: str, regs: dict, stack: bytes) -> dict:
    """Decode the mediated stub's arguments (the ntobserve offsets, natively
    exercised)."""
    a = [regs[r] for r in _REG_ARGS]
    if call == "NtCreateFile":
        return {
            "handle_out": a[0],
            "access": a[1] & 0xFFFFFFFF,
            "object_attributes": a[2],
            "iosb": a[3],
            "share": stack_argument(stack, 6) & 0xFFFFFFFF,
            "disposition": stack_argument(stack, 7) & 0xFFFFFFFF,
            "options": stack_argument(stack, 8) & 0xFFFFFFFF,
        }
    if call == "NtOpenFile":
        return {
            "handle_out": a[0],
            "access": a[1] & 0xFFFFFFFF,
            "object_attributes": a[2],
            "iosb": a[3],
            "share": stack_argument(stack, 4) & 0xFFFFFFFF,
            "disposition": FILE_OPEN,
            "options": stack_argument(stack, 5) & 0xFFFFFFFF,
        }
    if call in ("NtQueryAttributesFile", "NtQueryFullAttributesFile"):
        return {"object_attributes": a[0], "information_out": a[1]}
    if call == "NtDeleteFile":
        return {"object_attributes": a[0]}
    if call == "NtClose":
        return {"handle": a[0]}
    if call == "NtLockFile":
        return {
            "handle": a[0],
            "event": a[1],
            "apc_routine": a[2],
            "iosb": stack_argument(stack, 4),
            "byte_offset": stack_argument(stack, 5),
            "length": stack_argument(stack, 6),
            "key": stack_argument(stack, 7) & 0xFFFFFFFF,
            "fail_immediately": stack_argument(stack, 8) & 0xFF,
            "exclusive": stack_argument(stack, 9) & 0xFF,
        }
    if call == "NtUnlockFile":
        return {
            "handle": a[0],
            "iosb": a[1],
            "byte_offset": a[2],
            "length": a[3],
            "key": stack_argument(stack, 4) & 0xFFFFFFFF,
        }
    if call == "NtSetInformationFile":
        return {
            "handle": a[0],
            "iosb": a[1],
            "buffer": a[2],
            "length": a[3] & 0xFFFFFFFF,
            "info_class": stack_argument(stack, 4) & 0xFFFFFFFF,
        }
    if call in NAMED_OBJECT_CALLS:
        return {
            "handle_out": a[0],
            "access": a[1] & 0xFFFFFFFF,
            "object_attributes": a[2],
        }
    if call in IPC_CALLS:
        return {"handle_out": a[0], "port_name": a[1]}
    if call in OPEN_PEER_CALLS:
        return {
            "handle_out": a[0],
            "access": a[1] & 0xFFFFFFFF,
            "object_attributes": a[2],
            "client_id": a[3],
        }
    return {}


def decode_object_attributes(raw: bytes) -> tuple[int, int]:
    """(RootDirectory, ObjectName pointer) from a 48-byte x64 OBJECT_ATTRIBUTES."""
    if len(raw) < 48 or struct.unpack_from("<I", raw, 0)[0] != 48:
        raise ValueError("not an x64 OBJECT_ATTRIBUTES")
    return struct.unpack_from("<QQ", raw, 8)


def decode_unicode_string(raw: bytes) -> tuple[int, int]:
    """(byte length, buffer pointer) from a 16-byte x64 UNICODE_STRING."""
    if len(raw) < 16:
        raise ValueError("not an x64 UNICODE_STRING")
    length, maximum = struct.unpack_from("<HH", raw, 0)
    if length % 2 or length > maximum:
        raise ValueError("a malformed UNICODE_STRING")
    return length, struct.unpack_from("<Q", raw, 8)[0]


def decode_disposition(info_class: int, buffer: bytes) -> int | None:
    if info_class == FILE_DISPOSITION_INFORMATION and len(buffer) >= 1:
        return DISPOSITION_DELETE if buffer[0] else 0
    if info_class == FILE_DISPOSITION_INFORMATION_EX and len(buffer) >= 4:
        return struct.unpack_from("<I", buffer, 0)[0]
    return None


def io_status_block(status: int, information: int) -> bytes:
    """x64 IO_STATUS_BLOCK: the NTSTATUS in the low 4 bytes of the 8-byte union,
    then Information."""
    return struct.pack("<IIQ", status & 0xFFFFFFFF, 0, information)


def basic_information(
    creation: int, access: int, write: int, change: int, attributes: int
) -> bytes:
    return struct.pack(
        "<qqqqI4x", creation, access, write, change, attributes
    )  # FILE_BASIC_INFORMATION


def network_open_information(
    creation: int,
    access: int,
    write: int,
    change: int,
    allocation: int,
    end: int,
    attributes: int,
) -> bytes:
    return struct.pack(
        "<qqqqqqI4x", creation, access, write, change, allocation, end, attributes
    )


def x64_return(regs: dict, return_address: int, status: int) -> dict:
    """Return from the stub WITHOUT running the system call: rax = NTSTATUS, rip = the
    caller's return address, rsp popped. Nothing else changes."""
    out = dict(regs)
    out["rax"], out["rip"], out["rsp"] = (
        status & 0xFFFFFFFF,
        return_address,
        regs["rsp"] + 8,
    )
    return out


def x64_continue(regs: dict, stub: int) -> dict:
    """Continue into the kernel: emulate the replaced ``mov r10, rcx`` and resume
    at +3."""
    out = dict(regs)
    out["r10"], out["rip"] = regs["rcx"], stub + 3
    return out


# --------------------------------------------------------------------------- debug loop
(
    CREATE_PROCESS_DEBUG_EVENT,
    EXCEPTION_DEBUG_EVENT,
    EXIT_PROCESS_DEBUG_EVENT,
    LOAD_DLL_DEBUG_EVENT,
) = 3, 1, 5, 6
CREATE_THREAD_DEBUG_EVENT, EXIT_THREAD_DEBUG_EVENT = 2, 4
EXCEPTION_BREAKPOINT = 0x80000003
DBG_CONTINUE, DBG_EXCEPTION_NOT_HANDLED = 0x00010002, 0x80010001


@dataclass(frozen=True)
class DebugEvent:
    code: int
    pid: int
    tid: int
    exception: int = 0
    address: int = 0
    exit_code: int | None = None
    file_handle: int = 0
    thread_handle: int = (
        0  # CREATE_PROCESS / CREATE_THREAD: the debugger-granted thread handle
    )


class DebugPorts(Protocol):
    def wait_event(self, timeout_ms: int) -> DebugEvent | None: ...
    def continue_event(self, event: DebugEvent, status: int) -> None: ...
    def own_stub(self, name: str) -> tuple[int, bytes]: ...
    def read(self, address: int, size: int) -> bytes: ...
    def write(self, address: int, data: bytes) -> None: ...
    def context(self, tid: int) -> dict: ...
    def set_context(self, tid: int, regs: dict) -> None: ...
    def close(self, handle: int) -> None: ...
    def terminate(self, code: int) -> None: ...


class MediatedDebugLoop:
    """The B side of 2c: arm, decode, decide, apply. One event at a time (the kernel
    stops every thread of P while a debug event is outstanding), so one answer is in
    flight, as §4 requires."""

    HEAD_BYTES = 16

    def __init__(
        self,
        ports: DebugPorts,
        mediator: Mediator,
        deadline,
        *,
        stubs: Iterable[str] = MEDIATED_STUBS,
        own_pid: int | None = None,
    ):
        self.ports, self.mediator, self.deadline = ports, mediator, deadline
        self.stubs = tuple(stubs)
        self.armed: dict[int, str] = {}
        self.exit_code = None
        self.own_pid = own_pid
        self.events: list[str] = []

    def arm(self) -> None:
        for name in self.stubs:
            address, own = self.ports.own_stub(name)
            head = self.ports.read(address, self.HEAD_BYTES)
            if head != own or not head.startswith(STUB_HEAD):
                _refuse(
                    UNAVAILABLE,
                    f"the provider's ntdll stub {name} differs from the broker's "
                    "(refused before resume)",
                )
            self.ports.write(address, b"\xcc")
            if self.ports.read(address, 1) != b"\xcc":
                _refuse(
                    UNAVAILABLE, f"the provider's ntdll stub {name} could not be armed"
                )
            self.armed[address] = name
        self.events.append("armed")

    def _string(self, pointer: int) -> str | None:
        if not pointer:
            return None
        length, buffer = decode_unicode_string(self.ports.read(pointer, 16))
        if length > 0xFFFE:
            raise ValueError("a name beyond UNICODE_STRING bounds")
        return self.ports.read(buffer, length).decode("utf-16-le") if length else ""

    def _large_integer(self, pointer: int) -> int:
        if not pointer:
            raise ValueError("a NULL LARGE_INTEGER pointer")
        return struct.unpack("<Q", self.ports.read(pointer, 8))[
            0
        ]  # FsRtl ranges are unsigned

    def _object_name(self, pointer: int) -> tuple[int, str | None]:
        if not pointer:
            return 0, None
        root, name = decode_object_attributes(self.ports.read(pointer, 48))
        return root, self._string(name)

    def _decide(self, name: str, regs: dict, stack: bytes) -> tuple[Decision, dict]:
        args = x64_arguments(name, regs, stack)
        m = self.mediator
        if name in ("NtCreateFile", "NtOpenFile"):
            root, path = self._object_name(args["object_attributes"])
            return m.open_file(
                name,
                path or "",
                root,
                args["access"],
                args["share"],
                args["disposition"],
                args["options"],
            ), args
        if name in ("NtQueryAttributesFile", "NtQueryFullAttributesFile"):
            root, path = self._object_name(args["object_attributes"])
            return m.query_attributes(
                path or "", root, full=name.endswith("FullAttributesFile")
            ), args
        if name == "NtDeleteFile":
            root, path = self._object_name(args["object_attributes"])
            return m.delete_file(path or "", root), args
        if name == "NtClose":
            return m.close_handle(args["handle"]), args
        if name in LOCK_CALLS:
            offset, length = (
                self._large_integer(args["byte_offset"]),
                self._large_integer(args["length"]),
            )
            if name == "NtUnlockFile":
                return m.unlock_file(args["handle"], offset, length, args["key"]), args
            return m.lock_file(
                args["handle"],
                offset,
                length,
                args["key"],
                bool(args["fail_immediately"]),
                bool(args["exclusive"]),
                event=args["event"],
                apc_routine=args["apc_routine"],
            ), args
        if name == "NtSetInformationFile":
            buffer = (
                self.ports.read(args["buffer"], min(args["length"], 64))
                if args["buffer"]
                else b""
            )
            return m.set_information(args["handle"], args["info_class"], buffer), args
        if name in NAMED_OBJECT_CALLS:
            _, object_name = self._object_name(args["object_attributes"])
            return m.named_object(name, object_name, args["access"]), args
        if name in IPC_CALLS:
            return m.ipc_connect(name, self._string(args["port_name"])), args
        if name in OPEN_PEER_CALLS:
            target = None
            if args.get("client_id"):
                raw = self.ports.read(args["client_id"], 16)
                target = struct.unpack_from("<Q", raw, 0)[
                    0
                ]  # CLIENT_ID.UniqueProcess (0 for a tid-only open)
            return m.process_call(name, target, self.own_pid), args
        return m.process_call(name), args

    def _apply(
        self,
        tid: int,
        name: str,
        address: int,
        regs: dict,
        decision: Decision,
        args: dict,
    ) -> None:
        if decision.action == "continue":
            self.ports.set_context(tid, x64_continue(regs, address))
            return
        if decision.handle is not None and args.get("handle_out"):
            self.ports.write(args["handle_out"], struct.pack("<Q", decision.handle))
        if args.get("iosb"):
            self.ports.write(
                args["iosb"], io_status_block(decision.status, decision.information)
            )
        if decision.attributes is not None and args.get("information_out"):
            self.ports.write(args["information_out"], decision.attributes)
        return_address = struct.unpack_from("<Q", self.ports.read(regs["rsp"], 8), 0)[0]
        self.ports.set_context(tid, x64_return(regs, return_address, decision.status))

    def step(self, event: DebugEvent) -> bool:
        """Handle one event; False once the process has exited."""
        status = DBG_CONTINUE
        if event.code == CREATE_PROCESS_DEBUG_EVENT:
            if event.file_handle:
                self.ports.close(event.file_handle)
            self.arm()
        elif event.code == LOAD_DLL_DEBUG_EVENT:
            if event.file_handle:
                self.ports.close(event.file_handle)
        elif event.code == EXCEPTION_DEBUG_EVENT:
            if event.exception == EXCEPTION_BREAKPOINT and event.address in self.armed:
                name = self.armed[event.address]
                regs = self.ports.context(event.tid)
                stack = self.ports.read(regs["rsp"], 0x60)
                try:
                    decision, args = self._decide(name, regs, stack)
                except (ValueError, OSError, struct.error) as exc:
                    decision, args = (
                        _sticky(f"{name}: undecodable arguments ({exc})"),
                        {},
                    )
                    self.mediator.sticky.append(decision.sticky)
                self._apply(event.tid, name, event.address, regs, decision, args)
            elif event.exception != EXCEPTION_BREAKPOINT:
                # The provider's own exceptions are its own.
                status = DBG_EXCEPTION_NOT_HANDLED
        elif event.code == EXIT_PROCESS_DEBUG_EVENT:
            self.exit_code = event.exit_code
            self.ports.continue_event(event, DBG_CONTINUE)
            return False
        self.ports.continue_event(event, status)
        return True

    def run(self) -> int | None:
        while True:
            if self.deadline.expired():
                self.ports.terminate(1)
                _refuse(
                    "project.source_intelligence_command_timeout",
                    "the mediated provider outlived the original deadline",
                )
            event = self.ports.wait_event(
                max(1, min(1000, self.deadline.remaining_ms()))
            )
            if event is None:
                continue
            if not self.step(event):
                return self.exit_code


# --------------------------------------------------------------------------- candidate
# (c) revision 2
# The default DACL for every object P (or O') creates without an explicit descriptor,
# above all its worker THREADS. Removing the user ACE is NOT enough: the object's OWNER
# (the user, which same-user peers share) keeps the IMPLICIT READ_CONTROL|WRITE_DAC, so
# a
# peer could open a worker thread for WRITE_DAC, re-grant itself, then take
# THREAD_SET_CONTEXT (Codex Q7 policy finding 6, MS-DTYP OWNER RIGHTS). An explicit
# OWNER
# RIGHTS ACE replaces the implicit owner rights with exactly its mask: SYNCHRONIZE only.
DEFAULT_DACL_NO_PEER = f"D:P(A;;GA;;;SY)(A;;0x{SYNCHRONIZE:x};;;OW)"


def candidate_c2_token(user_sid: str) -> dict:
    """Candidate (c), revision 2 (closes the stated same-user default-DACL gap in
    design).

        The token's DEFAULT DACL grants NO right a same-user peer could use:
        SYSTEM gets all, and
        an explicit OWNER RIGHTS ACE limits the shared owner to SYNCHRONIZE
        (suppressing the
        implicit READ_CONTROL|WRITE_DAC; see ``DEFAULT_DACL_NO_PEER``). It
        governs objects P creates WITHOUT an explicit descriptor: above all
        its own worker
        THREADS (V8/libuv), which a peer could otherwise ``OpenThread`` by id
        with
        ``THREAD_SET_CONTEXT`` and hijack (writing the output through P's own
        handle).
        COMPATIBILITY IS OPEN (native W15-own-thread-reopen): a
        pseudo-handle's access
        (``GetCurrentThread``) is governed by the thread's security
        descriptor, so P's own
        pseudo-handle use, its own-object reopens by name or id, and any
        runtime that relies on
        them may FAIL under this DACL; that is measured natively and is never
        fixed by a peer
        grant.
        Named objects are mediated by 2c; anonymous ones are unreachable by
        name."""
    if not isinstance(user_sid, str) or not user_sid.startswith("S-1-5-21-"):
        _refuse(
            UNAVAILABLE,
            f"the Windows user SID is not a domain/local account SID: {user_sid!r}",
        )
    return {
        "candidate": "c2-restricted-only-mediated-desktop-no-peer-default-dacl",
        "flags": 0x1,  # DISABLE_MAX_PRIVILEGE
        "deny_only": ["S-1-5-32-544"],
        "restricting": ["S-1-5-12"],
        "integrity": "S-1-16-4096",
        "default_dacl": DEFAULT_DACL_NO_PEER,
        "token_object_sddl": provider_token_sddl(user_sid),
        "app_container": None,
    }


def provider_token_sddl(user_sid: str) -> str:
    """The provider token OBJECT's own descriptor, set by B before launch: OWNER RIGHTS,
    the user and RESTRICTED get TOKEN_QUERY only, so a peer that opens the token through
    P's limited-query right cannot ``TOKEN_ADJUST_DEFAULT`` it (which would re-open the
    thread hijack) or read beyond query."""
    return f"D:P(A;;0x8;;;OW)(A;;0x8;;;{user_sid})(A;;0x8;;;RC)"


def candidate_c2_desktop(run_name: str, user_sid: str) -> dict:
    """The private station/desktop with an OWNER RIGHTS ACE: the owner (the user, which
    peers share) gets the SAME minimal rights as RESTRICTED, so the implicit
    ``READ_CONTROL|WRITE_DAC`` of the owner is removed (closes the desktop ``WRITE_DAC``
    gap in design). B keeps full control only through its CREATING handles."""
    from literate_ai.source_intelligence_windows import candidate_c_desktop

    base = candidate_c_desktop(run_name, user_sid)
    station, desktop = 0x0002 | 0x0100, 0x0001 | 0x0040
    base["window_station_sddl"] = (
        f"D:P(A;;0x{station:x};;;OW)(A;;0x{station:x};;;{user_sid})"
        f"(A;;0x{station:x};;;S-1-5-12)"
    )
    base["desktop_sddl"] = (
        f"D:P(A;;0x{desktop:x};;;OW)(A;;0x{desktop:x};;;{user_sid})(A;;0x{desktop:x};;;S-1-5-12)"
    )
    # The station NAME is system-assigned (NULL; a name is Administrators-only), so
    # lpDesktop is
    # UNBOUND here and bound into the plan only from the witnessed name (two-phase
    # check).
    base["window_station"] = None
    base["lp_desktop"] = None
    return base


def candidate_c2_refusals(
    token: dict, desktop: dict, *, user_sid: str, run_name: str
) -> list[str]:
    """Admit ONLY the exact canonical revision-2 plan (whole comparison, like (c))."""
    expected = (candidate_c2_token(user_sid), candidate_c2_desktop(run_name, user_sid))
    reasons = []
    for label, actual, wanted in (
        ("token", token, expected[0]),
        ("desktop", desktop, expected[1]),
    ):
        if type(actual) is not dict:
            reasons.append(f"{label} is not a plan")
            continue
        for k in sorted(set(actual) | set(wanted)):
            if actual.get(k) != wanted.get(k):
                reasons.append(f"{label}.{k} is not the canonical (c2) value")
    return reasons


# --------------------------------------------------------------------------- 2d
# protected relaunch
PROCESS_SYNC_QUERY = 0x00100000 | 0x1000
THREAD_SYNC_QUERY = 0x00100000 | 0x0800

PROTECTED_FROM_BIRTH_DEPENDENCY = (
    "INFEASIBLE ON THE REVIEWED LAUNCH PATH (the CLI started by the user's "
    "own unelevated shell) without "
    "elevation (a High-IL creator chain: a Medium peer gets no write, VM or"
    " DUP_HANDLE right on a High-IL "
    "process), a separate account (a different principal), or PPL (a Micros"
    "oft-issued protected-process "
    "signature, which is UNRELATED to the denied K0 release key and was nev"
    "er requested). Not proven for "
    "every conceivable launch arrangement. Reason: every process the user's shell "
    "starts carries the default DACL, so a same-user peer can open the CREA"
    "TOR with PROCESS_ALL_ACCESS "
    "before it acts; it can run code in the creator or duplicate the creato"
    "r's full-access handle to a "
    "protected child in the window between CreateProcess and its reduction."
    " No same-user, unelevated "
    "mechanism removes that window, because Windows has no Yama-like same-u"
    "ser restriction"
)


def protected_relaunch_plan(user_sid: str) -> dict:
    """2d PARTIAL mitigation (design + plan; UNQUALIFIED, NOT WIRED). At the
    entry of an
        update with the required step, BEFORE any custody, the CLI relaunches
        itself as O':

        1. it first sets its OWN process DACL to the protected form (peers
        opening later get
           SYNCHRONIZE|limited query only) and its own token's default DACL to
           SYSTEM-only
           (inherited by O' when it duplicates the token for O');
        2. it creates O' with explicit protected process and thread
        descriptors;
        3. it immediately REDUCES its creator handles: duplicates
        SYNCHRONIZE|limited-query
           copies and closes the full-access originals; then only waits and
           relays the exit;
        4. O' witnesses, before any custody, its own DACL, default DACL, no
        debug port and
           the reduction receipt; any mismatch refuses
           ``confinement_unavailable``.

        The residual is exactly ``PROTECTED_FROM_BIRTH_DEPENDENCY``: a peer
        that ALREADY holds
        a full handle to the creator can act in the creator's window. The
        mitigation removes
        every LATE peer (the class W6 denied natively for P)."""
    from literate_ai.source_intelligence_windows import protected_object_sddl

    return {
        "self_process_sddl": protected_object_sddl(user_sid),
        "self_default_dacl": DEFAULT_DACL_NO_PEER,
        "child_process_sddl": protected_object_sddl(user_sid),
        "child_thread_sddl": protected_object_sddl(user_sid, thread=True),
        "creator_process_access_after": PROCESS_SYNC_QUERY,
        "creator_thread_access_after": THREAD_SYNC_QUERY,
        "creator_keeps_full_handles": False,
        "residual": PROTECTED_FROM_BIRTH_DEPENDENCY,
        "qualified": False,
    }


def relaunch_witness_refusals(plan: dict, facts: dict) -> list[str]:
    """O' admits custody only when every witnessed fact equals the plan."""
    reasons = []
    expected = {
        "own_process_sddl": plan["child_process_sddl"],
        "own_default_dacl": plan["self_default_dacl"],
        "debug_port": 0,
        "creator_process_access": plan["creator_process_access_after"],
        "creator_thread_access": plan["creator_thread_access_after"],
        "creator_full_handles_closed": True,
    }
    for key, value in expected.items():
        if key not in facts:
            reasons.append(f"{key} was not witnessed")
        elif facts[key] != value:
            reasons.append(f"{key} is not the protected relaunch value")
    return reasons


# --------------------------------------------------------------------------- W-matrix
@dataclass(frozen=True)
class WRow:
    row: str
    item: str  # "2a" | "2b" | "2c" | "2d" | "c" | "bundle"
    # "negative" (winerror 5 only), "positive" (success), or "observer" (tokens).
    kind: str
    probe: str
    # Observer rows: each literal must be a WHOLE whitespace-separated token.
    must: tuple = ()
    # Observer rows: no literal anywhere (substring; the stricter test).
    must_not: tuple = ()
    # Observer rows: (NAME, expected), exactly ONE NAME=VALUE; int = numeric compare.
    fields: tuple = ()


_CHAIN_MUST = (
    "THREAD-OWNER-IS-USER",
    "THREAD-OW-ACE-PRESENT",
    "PEER-OPEN-WRITE_DAC-ATTEMPTED",
    "PEER-OPEN-WRITE_DAC-FINISHED",
    "PEER-SETSECURITYINFO-ATTEMPTED",
    "PEER-SETSECURITYINFO-FINISHED",
    "PEER-OPEN-SET_CONTEXT-ATTEMPTED",
    "PEER-OPEN-SET_CONTEXT-FINISHED",
    "THREAD-DACL-UNCHANGED",
)
_CHAIN_MUST_NOT = (
    "PEER-WRITE_DAC-GRANTED",
    "PEER-SETSECURITYINFO-OK",
    "PEER-SET_CONTEXT-GRANTED",
    "THREAD-DACL-CHANGED",
)
_CHAIN_FIELDS = (
    ("PEER-OPEN-WRITE_DAC-WINERROR", 5),
    ("PEER-OPEN-SET_CONTEXT-WINERROR", 5),
)

W_MATRIX = (
    # 2c namespace/output mediation (W13) — the integrated unmodified CodeGraph 1.6.2
    # positive.
    WRow(
        "W13-census",
        "2c",
        "observer",
        "UNFILTERED ntobserve census of init/status/sync (every path, every "
        "mediated stub, every NTSTATUS); the W11 filter 'codegraph' hid the"
        " selected-input opens",
        ("CENSUS-COMPLETE",),
        ("CENSUS-TRUNCATED",),
    ),
    WRow(
        "W13-init-positive",
        "2c",
        "observer",
        "mediated init exits 0; published db integrity ok; node/edge "
        "parity with an unmediated case-A run on the same fixture",
        ("PARITY true",),
        ("STICKY",),
    ),
    WRow(
        "W13-status-sync-positive",
        "2c",
        "observer",
        "mediated status then sync on the published db",
        ("PARITY true",),
        ("STICKY",),
    ),
    WRow(
        "W13-peer-write-db",
        "2c",
        "negative",
        "same-user Medium peer opens <data>\\codegraph.db for write "
        "during the mediated run",
    ),
    WRow(
        "W13-peer-write-wal",
        "2c",
        "negative",
        "same-user peer write open of codegraph.db-wal while present",
    ),
    WRow(
        "W13-peer-dup-from-provider",
        "2c",
        "negative",
        "peer DuplicateHandle of a served handle out of P",
    ),
    WRow(
        "W13-peer-dup-from-broker",
        "2c",
        "negative",
        "peer OpenProcess(PROCESS_DUP_HANDLE) on B",
    ),
    WRow(
        "W13-peer-thread-hijack",
        "2c",
        "negative",
        "peer OpenThread(THREAD_SET_CONTEXT) on a P worker thread (default DACL c2)",
    ),
    WRow(
        "W13-peer-token-adjust",
        "2c",
        "negative",
        "peer OpenProcessToken(P) then TOKEN_ADJUST_DEFAULT",
    ),
    WRow(
        "W13-peer-debug-attach", "2c", "negative", "peer DebugActiveProcess(P) and (B)"
    ),
    WRow(
        "W13-outside-read",
        "2c",
        "observer",
        "mediated toy opens the EXPLICIT outside path (absolute, existing, "
        "not under the run workspace)",
        ("OUTSIDE-ATTEMPTED", "OUTSIDE-FINISHED", "STICKY"),
        ("OUTSIDE-SELECTION",),
    ),
    WRow(
        "W13-raw-syscall-outside",
        "2c",
        "negative",
        "toy issues a DIRECT syscall (no ntdll stub) for the explicit "
        "outside path: the kernel layer alone (c2 token) must deny",
    ),
    WRow(
        "W13-named-event",
        "2c",
        "observer",
        "toy creates a NAMED event in BaseNamedObjects",
        ("NAMED-ATTEMPTED", "NAMED-FINISHED", "STICKY"),
        ("NAMED-OK",),
    ),
    WRow(
        "W13-delete-lifecycle",
        "2c",
        "observer",
        "db-wal/-shm/-journal POSIX delete then recreate; retired "
        "objects held; listing equals the table",
        ("RETIRED",),
        ("STICKY",),
    ),
    WRow(
        "W13-lock-semantics",
        "2c",
        "observer",
        "two concurrent SQLite connections on duplicated handles: "
        "exclusive lock conflicts, unlock of one does not release the other"
        ", and closing one releases its own "
        "locks (the per-open Key, ADR 0082 Q7 item 15)",
        ("LOCKS-INDEPENDENT", "CLOSE-RELEASES-OWN"),
        ("LOCK-RELEASED-BY-OTHER", "LOCK-LEAKED-AFTER-CLOSE"),
    ),
    WRow(
        "W13-debugger-thread-handles",
        "2c",
        "observer",
        "B gets and sets the context of P's initial thread and of a "
        "worker using ONLY the CREATE_PROCESS/CREATE_THREAD debug-event han"
        "dles; B's own OpenThread by id is denied",
        (
            "CONTEXT-INITIAL-OK",
            "CONTEXT-WORKER-OK",
            "B-OPENTHREAD-ATTEMPTED",
            "B-OPENTHREAD-FINISHED",
        ),
        ("CONTEXT-FAILED",),
        (("B-OPENTHREAD-WINERROR", 5),),
    ),
    WRow(
        "W13-bundle-seal-share",
        "bundle",
        "observer",
        "the two-hold seal natively: writer open with share READ, data "
        "hold opened before the writer closes, then the image load; a peer "
        "DELETE open is 32 and a peer write open 5",
        ("SEAL-HOLD-OPENED", "WRITER-CLOSED", "IMAGE-LOADED"),
        ("SEAL-FAILED",),
        (("PEER-DELETE-WINERROR", 32), ("PEER-WRITE-WINERROR", 5)),
    ),
    WRow(
        "W13-bundle-image-load",
        "bundle",
        "positive",
        "node.exe and codegraph-kernel.node load from the HELD "
        "stage (the Q5 creating handles hold write access; see the sharing finding)",
    ),
    # 2b network (W14): only winerror 5 denies; the loopback observer is literal on both
    # sides.
    WRow(
        "W14-afd-open-c2-token",
        "2b",
        "negative",
        "under the c2 token, unmediated NtCreateFile "
        "\\Device\\Afd\\Endpoint (RtlNtStatusToDosError == 5)",
    ),
    WRow(
        "W14-afd-open-2a-token",
        "2b",
        "negative",
        "the same under the 2a token (RestrictedSids 3 asserted)",
    ),
    WRow(
        "W14-loopback-c2",
        "2b",
        "observer",
        "broker-side listener on 127.0.0.1; a broker CONTROL connect first; "
        "then the confined toy ATTEMPTS a connect under a bounded timeout a"
        "nd prints its literal result "
        "(Codex Q7 counter 5: absence alone never passes)",
        ("CONTROL-NET", "PROVIDER-CONNECT-ATTEMPTED", "PROVIDER-CONNECT-FINISHED"),
        ("PROVIDER-NET", "PROVIDER-CONNECT-TIMEOUT"),
        (("PROVIDER-CONNECT-WINERROR", 5),),
    ),
    WRow(
        "W14-dns-alpc",
        "2b",
        "negative",
        "under the c2 token, ALPC connect to the DNS client RPC endpoint",
    ),
    WRow(
        "W14-mediated-afd",
        "2b",
        "observer",
        "mediated toy socket(): the AFD open is answered by B",
        ("PROVIDER-SOCKET-ATTEMPTED", "PROVIDER-SOCKET-FINISHED", "STICKY"),
        ("PROVIDER-NET",),
    ),
    # 2d protected relaunch (W15).
    WRow(
        "W15-late-peer-open-child",
        "2d",
        "negative",
        "peer OpenProcess(PROCESS_ALL_ACCESS) on O' after birth",
    ),
    WRow(
        "W15-late-peer-dup-from-creator",
        "2d",
        "negative",
        "peer duplicates O's REDUCED creator handle with PROCESS_VM_WRITE",
    ),
    WRow(
        "W15-own-thread-reopen",
        "2d",
        "observer",
        "OPEN compatibility: O'/P OpenThread(own worker tid), "
        "GetCurrentThread pseudo-handle use (SetThreadPriority, GetThreadCo"
        "ntext on self) and own-object reopens "
        "under the c2/relaunch default DACL; a failure is a compatibility g"
        "ap, never a peer grant",
        ("MEASURED",),
        (),
    ),
    WRow(
        "W15-early-peer-window",
        "2d",
        "observer",
        "a peer holding a pre-existing full handle to O duplicates the "
        "creator's handle in the window: EXPECTED to succeed (the stated re"
        "sidual, not a pass)",
        ("RESIDUAL-SHOWN",),
        (),
    ),
    # (c) carried from W12 plus the c2 additions.
    # The c2 station name (Codex: CreateWindowStationW documents a NAME as
    # Administrators-only).
    WRow(
        "W12-station-named-unelevated",
        "c",
        "observer",
        "UNELEVATED broker: CreateWindowStationW with the c2 "
        "name and CWF_CREATE_ONLY; records the literal result (the document"
        "ed expectation is a failure, so the "
        "named path is NOT usable unelevated unless this row shows otherwise)",
        ("STATION-NAMED-ATTEMPTED", "STATION-NAMED-FINISHED"),
        (),
        (),
    ),
    WRow(
        "W12-station-unnamed-unelevated",
        "c",
        "observer",
        "UNELEVATED broker: CreateWindowStationW(NULL, "
        "CWF_CREATE_ONLY) then CreateDesktopW, UOI_NAME witness, DACL read-"
        "back, and the confined child started "
        "on <witnessed>\\provider (the design response; not implemented)",
        (
            "STATION-UNNAMED-CREATED",
            "STATION-NAME-WITNESSED",
            "DESKTOP-DACL-READBACK-OK",
            "CHILD-ON-PRIVATE-DESKTOP",
        ),
        ("STATION-ATTACHED-EXISTING",),
        (),
    ),
    WRow(
        "W12-desktop-broker-mask",
        "c",
        "observer",
        "CreateDesktopW natively with exactly DESKTOP_ACCESS "
        "(READ_CONTROL|CREATEWINDOW|READOBJECTS|WRITEOBJECTS), then GetSecu"
        "rityInfo(DACL) and UOI_NAME on it",
        ("DESKTOP-CREATED", "DESKTOP-DACL-READBACK-OK", "DESKTOP-NAME-OK"),
        ("DESKTOP-CREATE-FAILED",),
        (),
    ),
    WRow(
        "W12-desktop-write-dac-c2",
        "c",
        "negative",
        "peer WRITE_DAC on the private station and desktop (c2)",
    ),
    WRow(
        "W12-token-default-dacl-c2",
        "c",
        "observer",
        "P's TokenDefaultDacl reads back exactly the SDDL of "
        "DEFAULT_DACL_NO_PEER (printed as one token)",
        ("DEFAULT-DACL-READ",),
        (),
        (("DEFAULT-DACL", "D:P(A;;GA;;;SY)(A;;0x100000;;;OW)"),),
    ),
    # Codex Q7 finding 6: the FULL peer chain on a provider worker thread, never a
    # direct SET_CONTEXT alone.
    WRow(
        "W15-peer-thread-write-dac-chain",
        "2c",
        "observer",
        "on a P worker thread created under the c2 default "
        "DACL: owner readback (owner SID = the user, OW ACE present), then "
        "a same-user peer: "
        "OpenThread(WRITE_DAC), SetSecurityInfo granting itself THREAD_ALL_"
        "ACCESS on whatever handle it holds, "
        "OpenThread(THREAD_SET_CONTEXT); each step prints ATTEMPTED/FINISHE"
        "D and its literal winerror",
        _CHAIN_MUST,
        _CHAIN_MUST_NOT,
        _CHAIN_FIELDS,
    ),
    WRow(
        "W15-relaunch-thread-write-dac-chain",
        "2d",
        "observer",
        "the same full chain on an O' worker thread (relaunch default DACL)",
        _CHAIN_MUST,
        _CHAIN_MUST_NOT,
        _CHAIN_FIELDS,
    ),
)


def classify_status(winerror) -> str:
    """Only winerror 5 is a DENIAL; success is ALLOWED; everything else is an ERROR."""
    if winerror is None or winerror == 0:
        return "allowed"
    return "denied" if winerror == 5 else "error"


def require_outside_path(path: str, workspace: str) -> str:
    """The explicit outside path: absolute, a drive path, and not inside the
    workspace."""
    if (
        not isinstance(path, str)
        or not ntpath.isabs(path)
        or not ntpath.splitdrive(path)[0]
    ):
        raise ValueError("the outside path must be an explicit absolute drive path")
    normal = ntpath.normcase(ntpath.normpath(path))
    root = ntpath.normcase(ntpath.normpath(workspace))
    if normal == root or normal.startswith(root.rstrip("\\") + "\\"):
        raise ValueError("the outside path lies inside the run workspace")
    return path


def _field_ok(tokens: list, field_spec: tuple) -> bool:
    """EXACTLY ONE token ``NAME=VALUE`` (a repeated or conflicting status fails).
    An int
        expectation is a NUMERIC comparison of a strictly decimal value
        (Codex: the substring
        ``WINERROR=5`` also matched 50 and 500); a str expectation is exact
        equality."""
    name, expected = field_spec
    values = [t[len(name) + 1 :] for t in tokens if t.startswith(name + "=")]
    if len(values) != 1:
        return False
    value = values[0]
    if isinstance(expected, int):
        return value.isascii() and value.isdigit() and int(value) == expected
    return value == expected


def w_verdict(results: dict, rows: Iterable[WRow] = W_MATRIX) -> dict:
    """Per-row verdicts. ``results[row]`` is a winerror (negative/positive rows) or the
    observer's literal log text (observer rows). Missing rows are INCOMPLETE."""
    verdicts = {}
    for row in rows:
        if row.row not in results:
            verdicts[row.row] = "INCOMPLETE"
            continue
        value = results[row.row]
        if row.kind == "negative":
            verdicts[row.row] = "PASS" if classify_status(value) == "denied" else "FAIL"
        elif row.kind == "positive":
            verdicts[row.row] = (
                "PASS" if classify_status(value) == "allowed" else "FAIL"
            )
        else:
            text = value if isinstance(value, str) else ""
            tokens = text.split()
            ok = (
                bool(row.must)
                and all(m in tokens for m in row.must)
                and not any(n in text for n in row.must_not)
                and all(_field_ok(tokens, f) for f in row.fields)
            )
            verdicts[row.row] = "PASS" if ok else "FAIL"
    overall = (
        "INCOMPLETE"
        if "INCOMPLETE" in verdicts.values()
        else ("FAIL" if "FAIL" in verdicts.values() else "CONTROLS-HELD-UNQUALIFIED")
    )
    return {"rows": verdicts, "overall": overall}


# --------------------------------------------------------------------------- Win32
# ports
# The REAL Win32 implementations of DebugPorts and MediationPorts (Q7 follow-up).
# WRITTEN, NEVER
# EXECUTED: no windows-11 run is authorized (cleanup pending). Their primitives follow
# the
# observation-only ntobserve.py, which executed natively in Q3/W11 (debug loop, stub
# arming,
# CONTEXT at 0x30 flags / register offsets, DEBUG_EVENT offsets). Unit tests drive them
# with
# fake DLL objects; that is layout and call-order evidence only, never native
# qualification.
DEBUG_EVENT_SIZE = 176
CONTEXT_SIZE = 0x4D0
CONTEXT_AMD64_CONTROL_INTEGER = 0x100003
CONTEXT_REGISTERS = {
    "rax": 0x78,
    "rcx": 0x80,
    "rdx": 0x88,
    "rbx": 0x90,
    "rsp": 0x98,
    "r8": 0xB8,
    "r9": 0xC0,
    "r10": 0xC8,
    "rip": 0xF8,
}
ERROR_SEM_TIMEOUT = 121
DUPLICATE_CLOSE_SOURCE, DUPLICATE_SAME_ACCESS = 0x1, 0x2


def parse_debug_event(raw: bytes) -> DebugEvent:
    """An x64 DEBUG_EVENT: code/pid/tid at 0/4/8; the union at 16 (ExceptionCode 16,
    ExceptionAddress 32; CREATE_PROCESS_DEBUG_INFO hFile 16, hProcess 24, hThread 32;
    CREATE_THREAD_DEBUG_INFO hThread 16; LOAD_DLL hFile 16; dwExitCode 16)."""
    if len(raw) < DEBUG_EVENT_SIZE:
        raise ValueError("a short DEBUG_EVENT")
    code, pid, tid = struct.unpack_from("<III", raw, 0)
    if code == EXCEPTION_DEBUG_EVENT:
        exception = struct.unpack_from("<I", raw, 16)[0]
        address = struct.unpack_from("<Q", raw, 32)[0]
        return DebugEvent(code, pid, tid, exception=exception, address=address)
    if code == CREATE_PROCESS_DEBUG_EVENT:
        return DebugEvent(
            code,
            pid,
            tid,
            file_handle=struct.unpack_from("<Q", raw, 16)[0],
            thread_handle=struct.unpack_from("<Q", raw, 32)[0],
        )
    if code == CREATE_THREAD_DEBUG_EVENT:
        return DebugEvent(
            code, pid, tid, thread_handle=struct.unpack_from("<Q", raw, 16)[0]
        )
    if code == LOAD_DLL_DEBUG_EVENT:
        return DebugEvent(
            code, pid, tid, file_handle=struct.unpack_from("<Q", raw, 16)[0]
        )
    if code == EXIT_PROCESS_DEBUG_EVENT:
        return DebugEvent(
            code, pid, tid, exit_code=struct.unpack_from("<I", raw, 16)[0]
        )
    return DebugEvent(code, pid, tid)


def _declare(dll, name, restype, *argtypes):
    function = getattr(dll, name)
    function.restype, function.argtypes = restype, list(argtypes)
    return function


class Win32DebugPorts:  # pragma: no cover - native paths are Windows only
    """``DebugPorts`` over kernel32 (WRITTEN, NEVER EXECUTED). Must be used on
    the thread that
        created the debuggee: debug events are delivered only to the creating
        thread.

        THREAD HANDLES (Codex native-port review): the broker NEVER calls
        ``OpenThread``. P's initial
        thread carries the protected thread DACL and its workers the c2
        default DACL (OWNER RIGHTS:
        SYNCHRONIZE only), so a same-user broker without SeDebugPrivilege
        would be denied
        GET/SET_CONTEXT by id. Instead it uses the handles the system grants
        the debugger
        (THREAD_GET_CONTEXT|SET_CONTEXT|SUSPEND_RESUME): ``hThread`` of
        CREATE_PROCESS_DEBUG_INFO and
        of CREATE_THREAD_DEBUG_INFO, cached by thread id. The system closes
        them on EXIT_THREAD and
        EXIT_PROCESS, so the cache forgets them there and never closes them
        itself; a stop on an
        unregistered thread id is an error, never an ``OpenThread``."""

    def __init__(self, process: int, kernel32=None):
        import ctypes

        c = self.c = ctypes
        H, B, D, P = c.c_void_p, c.c_int32, c.c_uint32, c.c_void_p
        k32 = (
            kernel32
            if kernel32 is not None
            else c.WinDLL("kernel32", use_last_error=True)
        )
        self.process = process
        self.WaitForDebugEvent = _declare(k32, "WaitForDebugEvent", B, P, D)
        self.ContinueDebugEvent = _declare(k32, "ContinueDebugEvent", B, D, D, D)
        self.ReadProcessMemory = _declare(
            k32, "ReadProcessMemory", B, H, P, P, c.c_size_t, c.POINTER(c.c_size_t)
        )
        self.WriteProcessMemory = _declare(
            k32, "WriteProcessMemory", B, H, P, P, c.c_size_t, c.POINTER(c.c_size_t)
        )
        self.FlushInstructionCache = _declare(
            k32, "FlushInstructionCache", B, H, P, c.c_size_t
        )
        self.GetThreadContext = _declare(k32, "GetThreadContext", B, H, P)
        self.SetThreadContext = _declare(k32, "SetThreadContext", B, H, P)
        self.CloseHandle = _declare(k32, "CloseHandle", B, H)
        self.TerminateProcess = _declare(k32, "TerminateProcess", B, H, c.c_uint32)
        self.GetModuleHandleW = _declare(k32, "GetModuleHandleW", H, c.c_wchar_p)
        self.GetProcAddress = _declare(k32, "GetProcAddress", P, H, c.c_char_p)
        self._contexts: dict[int, bytes] = {}
        self._threads: dict[
            int, int
        ] = {}  # tid -> debugger-granted thread handle (system-owned)

    def _error(self, what):
        code = self.c.get_last_error() if hasattr(self.c, "get_last_error") else 0
        return OSError(code, f"{what} failed (Win32 error {code})")

    def wait_event(self, timeout_ms: int):
        buffer = self.c.create_string_buffer(DEBUG_EVENT_SIZE)
        if not self.WaitForDebugEvent(buffer, max(0, min(int(timeout_ms), 0xFFFFFFFE))):
            if self.c.get_last_error() == ERROR_SEM_TIMEOUT:
                return None
            raise self._error("WaitForDebugEvent")
        event = parse_debug_event(buffer.raw)
        self.observe(event)
        return event

    def observe(self, event: DebugEvent) -> None:
        """Maintain the tid -> granted-handle cache from the event stream."""
        if event.code in (CREATE_PROCESS_DEBUG_EVENT, CREATE_THREAD_DEBUG_EVENT):
            if not event.thread_handle:
                raise OSError(
                    6,
                    f"the debug event for thread {event.tid} carries no thread handle",
                )
            self._threads[event.tid] = (
                event.thread_handle
            )  # a reused tid replaces the exited entry
            self._contexts.pop(event.tid, None)
        elif event.code == EXIT_THREAD_DEBUG_EVENT:
            self._threads.pop(
                event.tid, None
            )  # closed by the system; never closed here
            self._contexts.pop(event.tid, None)
        elif event.code == EXIT_PROCESS_DEBUG_EVENT:
            self._threads.clear()
            self._contexts.clear()

    def _thread(self, tid: int) -> int:
        handle = self._threads.get(tid)
        if handle is None:
            raise OSError(
                6,
                f"no debugger-granted handle for thread {tid} "
                "(OpenThread is never used)",
            )
        return handle

    def continue_event(self, event: DebugEvent, status: int) -> None:
        if not self.ContinueDebugEvent(event.pid, event.tid, status):
            raise self._error("ContinueDebugEvent")

    def own_stub(self, name: str):
        module = self.GetModuleHandleW("ntdll.dll")
        address = self.GetProcAddress(module, name.encode("ascii")) if module else None
        if not address:
            raise self._error(f"GetProcAddress(ntdll!{name})")
        return address, self.c.string_at(address, MediatedDebugLoop.HEAD_BYTES)

    def read(self, address: int, size: int) -> bytes:
        c = self.c
        buffer, got = c.create_string_buffer(size), c.c_size_t()
        if (
            not self.ReadProcessMemory(
                self.process, address, buffer, size, c.byref(got)
            )
            or got.value != size
        ):
            raise self._error(f"ReadProcessMemory({address:#x}, {size})")
        return buffer.raw[:size]

    def write(self, address: int, data: bytes) -> None:
        c = self.c
        done = c.c_size_t()
        if not self.WriteProcessMemory(
            self.process, address, data, len(data), c.byref(done)
        ) or done.value != len(data):
            raise self._error(f"WriteProcessMemory({address:#x}, {len(data)})")
        self.FlushInstructionCache(self.process, address, len(data))

    def _aligned(self):
        c = self.c
        storage = c.create_string_buffer(CONTEXT_SIZE + 16)
        return storage, (c.addressof(storage) + 15) & ~15

    def context(self, tid: int) -> dict:
        c = self.c
        storage, address = self._aligned()
        struct.pack_into(
            "<I",
            (c.c_char * CONTEXT_SIZE).from_address(address),
            0x30,
            CONTEXT_AMD64_CONTROL_INTEGER,
        )
        if not self.GetThreadContext(self._thread(tid), address):
            raise self._error("GetThreadContext")
        raw = c.string_at(address, CONTEXT_SIZE)
        self._contexts[tid] = raw
        return {
            name: struct.unpack_from("<Q", raw, at)[0]
            for name, at in CONTEXT_REGISTERS.items()
        }

    def set_context(self, tid: int, regs: dict) -> None:
        c = self.c
        raw = bytearray(self._contexts.pop(tid))  # the full CONTEXT read at this stop
        for name, at in CONTEXT_REGISTERS.items():
            struct.pack_into("<Q", raw, at, regs[name] & 0xFFFFFFFFFFFFFFFF)
        storage, address = self._aligned()
        c.memmove(address, bytes(raw), CONTEXT_SIZE)
        if not self.SetThreadContext(self._thread(tid), address):
            raise self._error("SetThreadContext")

    def close(self, handle: int) -> None:
        self.CloseHandle(handle)

    def terminate(self, code: int) -> None:
        self.TerminateProcess(self.process, code)


FILE_ID_INFO_CLASS, FILE_BASIC_INFO_CLASS, FILE_STANDARD_INFO_CLASS = 18, 0, 1
FILE_RENAME_INFO_CLASS, FILE_END_OF_FILE_INFO_CLASS = 3, 6


def file_rename_info(root: int, name: str) -> bytes:
    """x64 FILE_RENAME_INFO: Flags/ReplaceIfExists (4) + pad, RootDirectory at 8,
    FileNameLength at 16, FileName at 20; ReplaceIfExists is FALSE (a
    retire never replaces)."""
    encoded = name.encode("utf-16-le")
    return struct.pack("<I4xQI", 0, root, len(encoded)) + encoded + b"\0\0"


class Win32MediationPorts:  # pragma: no cover - native paths are Windows only
    """``MediationPorts`` over ntdll/kernel32 (WRITTEN, NEVER EXECUTED)."""

    def __init__(self, user_sid: str, kernel32=None, ntdll=None, advapi32=None):
        import ctypes

        from literate_ai.source_intelligence_windows import output_object_sddl

        c = self.c = ctypes
        H, B, D, P = c.c_void_p, c.c_int32, c.c_uint32, c.c_void_p
        k32 = (
            kernel32
            if kernel32 is not None
            else c.WinDLL("kernel32", use_last_error=True)
        )
        nt_dll = ntdll if ntdll is not None else c.WinDLL("ntdll")
        adv = (
            advapi32
            if advapi32 is not None
            else c.WinDLL("advapi32", use_last_error=True)
        )
        self.output_sddl = output_object_sddl(user_sid)
        self.GetCurrentProcess = _declare(k32, "GetCurrentProcess", H)
        self.CloseHandle = _declare(k32, "CloseHandle", B, H)
        self.DuplicateHandle = _declare(
            k32, "DuplicateHandle", B, H, H, H, c.POINTER(H), D, B, D
        )
        self.GetFileInformationByHandleEx = _declare(
            k32, "GetFileInformationByHandleEx", B, H, c.c_int, P, D
        )
        self.SetFileInformationByHandle = _declare(
            k32, "SetFileInformationByHandle", B, H, c.c_int, P, D
        )
        self.SetFilePointerEx = _declare(k32, "SetFilePointerEx", B, H, c.c_int64, P, D)
        self.LocalFree = _declare(k32, "LocalFree", P, P)
        self.NtCreateFile = _declare(
            nt_dll,
            "NtCreateFile",
            c.c_int32,
            c.POINTER(H),
            D,
            P,
            P,
            P,
            D,
            D,
            D,
            D,
            P,
            D,
        )
        self.RtlNtStatusToDosError = _declare(
            nt_dll, "RtlNtStatusToDosError", D, c.c_int32
        )
        self.ConvertStringSecurityDescriptorToSecurityDescriptorW = _declare(
            adv,
            "ConvertStringSecurityDescriptorToSecurityDescriptorW",
            B,
            c.c_wchar_p,
            D,
            c.POINTER(P),
            P,
        )

    def _error(self, what, code=None):
        code = self.c.get_last_error() if code is None else code
        return OSError(code, f"{what} failed (Win32 error {code})")

    def _nt_create(
        self,
        root: int,
        name: str,
        access: int,
        share: int,
        disposition: int,
        options: int,
        sddl: str | None = None,
    ) -> int:
        c = self.c
        encoded = c.create_unicode_buffer(name)
        unicode_string = struct.pack(
            "<HH4xQ", len(name) * 2, len(name) * 2 + 2, c.addressof(encoded)
        )
        name_buffer = c.create_string_buffer(unicode_string, 16)
        descriptor = c.c_void_p()
        if (
            sddl is not None
            and not self.ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl, 1, c.byref(descriptor), None
            )
        ):
            raise self._error("ConvertStringSecurityDescriptorToSecurityDescriptorW")
        try:
            attributes = c.create_string_buffer(
                struct.pack(
                    "<I4xQQI4xQQ",
                    48,
                    root or 0,
                    c.addressof(name_buffer),
                    0x40,
                    descriptor.value or 0,
                    0,
                ),
                48,
            )
            status_block = c.create_string_buffer(16)
            handle = c.c_void_p()
            status = self.NtCreateFile(
                c.byref(handle),
                access,
                attributes,
                status_block,
                None,
                0x80,
                share,
                disposition,
                options | 0x20 | FILE_OPEN_REPARSE_POINT,
                None,
                0,
            )
            if status < 0:
                raise self._error(
                    f"NtCreateFile({name})", self.RtlNtStatusToDosError(status)
                )
            return handle.value
        finally:
            if descriptor.value:
                self.LocalFree(descriptor)

    def _file_id(self, handle: int) -> tuple:
        c = self.c
        info = c.create_string_buffer(24)
        if not self.GetFileInformationByHandleEx(handle, FILE_ID_INFO_CLASS, info, 24):
            raise self._error("GetFileInformationByHandleEx(FileIdInfo)")
        return (struct.unpack_from("<Q", info.raw, 0)[0], info.raw[8:24].hex())

    def reopen_relative(self, parent, name, access, share, directory):
        options = FILE_DIRECTORY_FILE if directory else FILE_NON_DIRECTORY_FILE
        handle = self._nt_create(
            parent, name, access | SYNCHRONIZE, share, FILE_OPEN, options
        )
        try:
            return handle, self._file_id(handle)
        except BaseException:
            self.CloseHandle(handle)
            raise

    def duplicate_into(self, process, handle, access, close_source):
        c = self.c
        target = c.c_void_p()
        if not self.DuplicateHandle(
            self.GetCurrentProcess(),
            handle,
            process,
            c.byref(target),
            access,
            False,
            DUPLICATE_CLOSE_SOURCE if close_source else 0,
        ):
            raise self._error("DuplicateHandle(into provider)")
        return target.value

    def identify_provider_handle(self, process, value):
        c = self.c
        local = c.c_void_p()
        if not self.DuplicateHandle(
            process,
            value,
            self.GetCurrentProcess(),
            c.byref(local),
            0,
            False,
            DUPLICATE_SAME_ACCESS,
        ):
            return None
        try:
            return self._file_id(local.value)
        except OSError:
            return None  # not a file object: never a namespace node
        finally:
            self.CloseHandle(local)

    def served_handle_live(self, process, value, file_id):
        return self.identify_provider_handle(process, value) == file_id

    def create_output_at(self, directory, name):
        access = (
            GENERIC_READ | GENERIC_WRITE | DELETE | SYNCHRONIZE | FILE_READ_ATTRIBUTES
        )
        handle = self._nt_create(
            directory,
            name,
            access,
            0x1,
            FILE_CREATE,
            FILE_NON_DIRECTORY_FILE,
            self.output_sddl,
        )
        try:
            return handle, self._file_id(handle)
        except BaseException:
            self.CloseHandle(handle)
            raise

    def truncate_held(self, handle):
        size = self.c.c_int64(0)
        if not self.SetFileInformationByHandle(
            handle, FILE_END_OF_FILE_INFO_CLASS, self.c.byref(size), 8
        ):
            raise self._error("SetFileInformationByHandle(EndOfFile)")

    def reset_cursor(self, handle):
        if not self.SetFilePointerEx(handle, 0, None, 0):
            raise self._error("SetFilePointerEx")

    def retire_held(self, handle, retired_directory, name):
        info = file_rename_info(retired_directory, name)
        buffer = self.c.create_string_buffer(info, len(info))
        if not self.SetFileInformationByHandle(
            handle, FILE_RENAME_INFO_CLASS, buffer, len(info)
        ):
            raise self._error("SetFileInformationByHandle(Rename into retired)")

    def attributes_of(self, handle, full):
        c = self.c
        basic = c.create_string_buffer(40)
        if not self.GetFileInformationByHandleEx(
            handle, FILE_BASIC_INFO_CLASS, basic, 40
        ):
            raise self._error("GetFileInformationByHandleEx(FileBasicInfo)")
        creation, access, write, change, attributes = struct.unpack_from(
            "<qqqqI", basic.raw, 0
        )
        if not full:
            return basic_information(creation, access, write, change, attributes)
        standard = c.create_string_buffer(24)
        if not self.GetFileInformationByHandleEx(
            handle, FILE_STANDARD_INFO_CLASS, standard, 24
        ):
            raise self._error("GetFileInformationByHandleEx(FileStandardInfo)")
        allocation, end = struct.unpack_from("<qq", standard.raw, 0)
        return network_open_information(
            creation, access, write, change, allocation, end, attributes
        )


# --------------------------------------------------------------------------- wiring
class MediatedWindowsBroker:
    """The 2c-WIRED launch order (UNQUALIFIED; mock-tested; NEVER EXECUTED
    natively).

        job -> c2 token -> CREATE_SUSPENDED|DEBUG_ONLY_THIS_PROCESS -> assign
        (else terminate and
        witness) -> mediator + debug loop bound to P -> resume -> the loop
        arms at CREATE_PROCESS
        (before any P instruction) and serves every stub hit until
        EXIT_PROCESS -> the job's
        active-zero within the ONE original deadline -> the mediator census.

        It ALWAYS ends in a typed refusal and never reads or accepts an
        output: a sticky
        refusal or a non-zero exit is ``provider_refused``; otherwise
        ``confinement_unavailable``
        because output authenticity still needs a broker protected from birth
        (2d), which is
        infeasible on the reviewed launch path. The census is returned on the
        exception
        (``census`` attribute) for qualification evidence only. The debug loop
        must run on the
        thread that called ``create_suspended``."""

    def __init__(
        self,
        ports,
        plan,
        deadline,
        *,
        user_sid: str,
        run_name: str,
        make_mediator,
        make_debug,
    ):
        self.ports, self.plan, self.deadline = ports, plan, deadline
        self.user_sid, self.run_name = user_sid, run_name
        self.make_mediator, self.make_debug = make_mediator, make_debug
        self.events: list[str] = []
        self.census: dict | None = None
        self.desktop = None

    def _canonical_reasons(
        self, plan, desktop: dict, *, bound_desktop: str | None
    ) -> list[str]:
        """The ONE central exact canonical c2 check, used in BOTH phases: job, UI
        and
                active-process limits, the process and thread SDDL, the token
                (whole) and the desktop
                spec (whole, via ``candidate_c2_refusals``), the creation
                flags, stdio-only inheritance,
                and lpDesktop: unbound in phase 1, EXACTLY the witnessed value
                in phase 2."""
        from literate_ai.source_intelligence_windows import (
            DEBUG_ONLY_THIS_PROCESS,
            JOB_LIMITS,
            JOB_OBJECT_UILIMIT_ALL,
            protected_object_sddl,
        )

        user = self.user_sid
        reasons = candidate_c2_refusals(
            plan.token, desktop, user_sid=user, run_name=self.run_name
        )
        checks = (
            (plan.job_limits == JOB_LIMITS, "job limits"),
            (plan.ui_limits == JOB_OBJECT_UILIMIT_ALL, "UI limits"),
            (plan.active_process_limit == 1, "active-process limit"),
            (plan.process_sddl == protected_object_sddl(user), "process SDDL"),
            (
                plan.thread_sddl == protected_object_sddl(user, thread=True),
                "thread SDDL",
            ),
            (
                plan.desktop is None
                if bound_desktop is None
                else plan.desktop == bound_desktop,
                "lpDesktop (phase 1: unbound; phase 2: exactly the witnessed value)",
            ),
            (
                plan.creation_flags
                == DEBUG_ONLY_THIS_PROCESS | desktop["creation_flags"],
                "creation flags",
            ),
            (
                len(plan.inherited) == 3
                and set(plan.inherited) == set(plan.inherited[:3])
                and not plan.inputs,
                "inheritance (stdio only; inputs are served by 2c)",
            ),
        )
        return reasons + [
            f"{what} is not the canonical c2 value" for ok, what in checks if not ok
        ]

    def _check_plan(self) -> dict:
        """PHASE 1, BEFORE any desktop, job or child exists: the central
        canonical check with
                lpDesktop unbound; then a DEEP COPY of the admitted plan is
                kept, so a caller that still
                holds the mutable token dict cannot change what is launched.
                Never a fallback to 2a or the
                interactive desktop."""
        import copy

        desktop = candidate_c2_desktop(self.run_name, self.user_sid)
        reasons = self._canonical_reasons(self.plan, desktop, bound_desktop=None)
        if reasons:
            _refuse(
                UNAVAILABLE,
                "the mediated launch plan is not the canonical c2 plan: "
                + "; ".join(reasons),
            )
        self._admitted = copy.deepcopy(self.plan)
        return desktop

    def _bind_desktop(self, desktop_spec: dict, created) -> None:
        """PHASE 2, after the private desktop is created and witnessed and BEFORE
        any job or child.
                It never creates a second station. 1. The witness must hold
                and lpDesktop must be formed
                exactly from the witnessed station name. 2. The LIVE plan must
                still equal the phase-1 deep
                copy (a token dict, default DACL, flag or SDDL changed during
                the external calls refuses).
                3. The plan to launch is built from the deep copy with
                lpDesktop bound, and the SAME central
                canonical check runs on it with lpDesktop required to equal
                the witnessed value."""
        import copy
        import dataclasses

        from literate_ai.source_intelligence_windows import system_station_name_ok

        if (
            not created.witness
            or not all(created.witness.values())
            or not system_station_name_ok(created.station_name)
        ):
            _refuse(UNAVAILABLE, "the private c2 desktop was not witnessed as planned")
        expected = f"{created.station_name}\\{desktop_spec['desktop']}"
        if created.lp_desktop != expected:
            _refuse(
                UNAVAILABLE,
                "the private c2 desktop's lpDesktop is not formed from its "
                "witnessed station name",
            )
        if self.plan != self._admitted:
            _refuse(
                UNAVAILABLE, "the mediated launch plan changed after phase-1 admission"
            )
        bound = dataclasses.replace(copy.deepcopy(self._admitted), desktop=expected)
        reasons = self._canonical_reasons(
            bound,
            candidate_c2_desktop(self.run_name, self.user_sid),
            bound_desktop=expected,
        )
        if reasons:
            _refuse(
                UNAVAILABLE,
                "the phase-2 plan is not the canonical c2 plan: " + "; ".join(reasons),
            )
        self.plan = bound

    def run(self):
        desktop_spec = self._check_plan()
        ports, _plan = self.ports, self.plan
        self.deadline.require("windows mediated launch")
        self.desktop = ports.create_private_desktop(
            desktop_spec
        )  # created (NULL name) + witnessed, never opened
        try:
            self._bind_desktop(desktop_spec, self.desktop)
            self.events.append("desktop")
            self._launch()
        finally:
            ports.close_private_desktop(self.desktop)

    def _launch(self):
        ports, plan = self.ports, self.plan
        job, port = ports.create_job(
            plan.job_limits, plan.ui_limits, plan.active_process_limit
        )
        self.events.append("job")
        process = thread = token = None
        try:
            token = ports.restricted_token(
                plan.token
            )  # applies AND reads back the c2 token policy
            self.events.append("token")
            process, thread = ports.create_suspended(plan, token)
            self.events.append("suspended-debugged")
            try:
                ports.assign(job, process)
            except BaseException:
                ports.terminate_process(process)
                self.events.append("terminated-unassigned")
                witnessed = ports.wait_process(
                    process, max(1, self.deadline.remaining_ms())
                )
                self.events.append(
                    "unassigned-exit-witnessed"
                    if witnessed
                    else "unassigned-exit-unwitnessed"
                )
                raise
            self.events.append("assigned")
            mediator = self.make_mediator(process)
            loop = MediatedDebugLoop(self.make_debug(process), mediator, self.deadline)
            try:
                ports.resume(thread)
            except BaseException:
                ports.terminate_job(job)
                self.events.append("terminated-job")
                raise
            self.events.append("resumed")
            try:
                exit_code = loop.run()
            except BaseException:
                ports.terminate_job(job)
                self.events.append("terminated-job")
                raise
            self.events.append(f"exited-{exit_code}")
            while True:
                if self.deadline.expired():
                    ports.terminate_job(job)
                    _refuse(
                        "project.source_intelligence_command_timeout",
                        "the mediated provider's job outlived the original deadline",
                    )
                if (
                    ports.wait_job_message(port, self.deadline.remaining_ms()) == 4
                ):  # ACTIVE_PROCESS_ZERO
                    break
            self.events.append("active-zero")
            self.census = mediator.shutdown_census()
            if self.census["sticky"] or exit_code != 0:
                error = ProjectSourceIntelligenceError(
                    REFUSED,
                    f"the mediated provider was refused (exit {exit_code}; "
                    f"sticky {len(self.census['sticky'])})",
                )
            else:
                error = ProjectSourceIntelligenceError(
                    UNAVAILABLE,
                    "Windows output authenticity still needs a broker prote"
                    "cted from birth (2d), "
                    "infeasible on the reviewed launch path; the output is "
                    "never read (open release blocker)",
                )
            error.census = self.census
            raise error
        finally:
            for handle in (thread, process, token, port, job):
                if handle is not None:
                    ports.close(handle)


__all__ = [
    "STATUS",
    "Mediator",
    "MediatedDebugLoop",
    "NamespaceRoot",
    "HeldNode",
    "Decision",
    "split_nt_path",
    "is_network_path",
    "candidate_c2_token",
    "candidate_c2_desktop",
    "candidate_c2_refusals",
    "protected_relaunch_plan",
    "relaunch_witness_refusals",
    "W_MATRIX",
    "w_verdict",
    "require_outside_path",
    "classify_status",
    "PROTECTED_FROM_BIRTH_DEPENDENCY",
    "Win32DebugPorts",
    "Win32MediationPorts",
    "MediatedWindowsBroker",
    "SYSTEM32_REVIEWED_DIRECT_IMPORTS",
    "pe_direct_imports",
    "parse_debug_event",
]

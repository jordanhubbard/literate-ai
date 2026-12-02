"""Windows closed provider broker: DESIGN + mocked orchestration + unexecuted
Win32 ports (ADR 0082 §12).

Status words, exactly: the orchestration is unit-tested with MOCK ports; the
real Win32 ports (``Win32Ports``, ctypes) are written but have NEVER EXECUTED
(no Windows run yet); output authenticity is BLOCKED; production refuses
typed. NOTHING here has executed on Windows. Every production entry refuses
typed
(``project.source_intelligence_confinement_unavailable``) BEFORE any process,
job or file custody exists; that refusal is an OPEN release blocker, never
completion. The orchestration below is real code over an injectable API port
(``WindowsPorts``) so its ordering and refusal invariants are unit-tested
with mocks on any host. No dedicated user, service, driver, privileged helper
or privilege is used or proposed for use; any such idea is a proposal only.

The mechanism (each part is the Windows analogue of a Linux part):

1. CONFINEMENT (no new principal). The provider runs in a Job Object
   (``KILL_ON_JOB_CLOSE``, ``ACTIVE_PROCESS`` limit 1, ``DIE_ON_UNHANDLED_
   EXCEPTION``, every UI restriction, NO breakaway) under a RESTRICTED token
   created from the caller's own token (``CreateRestrictedToken`` with
   ``DISABLE_MAX_PRIVILEGE``, the Administrators alias deny-only) at LOW
   integrity. An AppContainer is NOT used by default: its package SID is a
   new security principal (no account, but a new SID) and any same-user
   process can launch into a known AppContainer, so it is recorded as a
   PROPOSAL only.
2. PROCESS-OBJECT CUSTODY (the analogue of non-dumpability, §1 fact 1). The
   provider's process and thread objects are created SUSPENDED with an
   explicit security descriptor whose ``OWNER RIGHTS`` ACE removes the
   owner's implicit ``READ_CONTROL|WRITE_DAC``; the user SID gets only
   ``SYNCHRONIZE|PROCESS_QUERY_LIMITED_INFORMATION``. A same-user peer
   without ``SeDebugPrivilege`` therefore cannot obtain ``PROCESS_VM_*``,
   ``PROCESS_DUP_HANDLE`` or thread-context rights (the Windows channels of
   ``/proc/<pid>/{mem,fd}``, ``process_vm_*``, ``pidfd_getfd`` and ptrace).
   The same descriptor protects the broker process itself (set at its
   creation, never after).
3. HANDLE CUSTODY (the analogue of sealed memfds and closed fd ingress).
   Inputs are per-run copies, each HELD by the broker for the whole run with
   share mode ``FILE_SHARE_READ`` only (no writer, no delete/rename can open
   them), bound by ``FileIdInfo`` (volume serial + 128-bit file id), refused
   if any component is a reparse point (``stat_is_link_or_reparse``; the
   attribute check covers junctions, symlinks and every other reparse tag).
   The child inherits EXACTLY the allowlisted handles
   (``PROC_THREAD_ATTRIBUTE_HANDLE_LIST``), nothing else.
4. LAUNCH. ``CreateProcessAsUserW`` with a RESTRICTED VERSION OF THE
   CALLER'S OWN primary token (documented to need no
   ``SeAssignPrimaryTokenPrivilege``), ``CREATE_SUSPENDED``, assigned to the
   job BEFORE the first instruction runs (resume only after
   ``AssignProcessToJobObject``).
5. SHUTDOWN WITNESS (the analogue of the pidfd + listener POLLHUP). The job's
   completion port must report ``JOB_OBJECT_MSG_ACTIVE_PROCESS_ZERO`` within
   the ONE original deadline before any output read.

THE UNRESOLVED POSITIVE (why every entry refuses): CodeGraph/SQLite opens
its outputs BY PATH. Any DACL entry that lets the provider's token write the
output store must grant the caller's user SID (restricted tokens and
AppContainers both require the normal access check to pass too), and a
same-user medium-integrity peer holds that SID. A conditional ACE on the
AppContainer identity does not help: a same-user peer can create a process
in the same AppContainer. Output authenticity therefore still needs either a
different principal (a PROPOSAL only, not authorized) or a proven OS
mechanism, with P3/P8-style same-user peer counters, before any claim."""

from __future__ import annotations

import os
import stat
import struct
import sys
from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Protocol

from literate_ai._filesystem import stat_is_link_or_reparse
from literate_ai.project_source_index import ProjectSourceIntelligenceError

UNAVAILABLE = "project.source_intelligence_confinement_unavailable"
DEADLINE_EXPIRED = "project.source_intelligence_command_timeout"
UNWITNESSED = "project.source_intelligence_shutdown_unwitnessed"

# Job object limits (winnt.h).
JOB_OBJECT_LIMIT_ACTIVE_PROCESS = 0x00000008
JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION = 0x00000400
JOB_OBJECT_LIMIT_BREAKAWAY_OK = 0x00000800
JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK = 0x00001000
JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x00002000
JOB_OBJECT_UILIMIT_ALL = 0x000000FF
JOB_OBJECT_MSG_ACTIVE_PROCESS_ZERO = 4
# Tokens and process creation.
DISABLE_MAX_PRIVILEGE = 0x1
CREATE_SUSPENDED = 0x00000004
EXTENDED_STARTUPINFO_PRESENT = 0x00080000
DEBUG_ONLY_THIS_PROCESS = 0x00000002
# The ONLY extra CreateProcessAsUserW flags a plan may carry (the c2 mediated launch):
# DEBUG_ONLY_THIS_PROCESS | DETACHED_PROCESS | CREATE_NO_WINDOW (no console, no
# conhost).
MEDIATED_CREATION_FLAGS = DEBUG_ONLY_THIS_PROCESS | 0x00000008 | 0x08000000
LOW_INTEGRITY_SID = "S-1-16-4096"
ADMINISTRATORS_SID = "S-1-5-32-544"
# Restricting SIDs (2a, UNQUALIFIED): CreateRestrictedToken's SidsToRestrict. With a
# restricting list the kernel runs a SECOND access check against ONLY these SIDs, so the
# provider reaches an object only when BOTH its normal SIDs and one of these are
# granted.
# RESTRICTED (S-1-5-12) is the dedicated well-known SID the broker grants on exactly its
# staged inputs and bundle; Users (S-1-5-32-545) covers system binaries/DLLs; the logon
# SID covers the session's window station/desktop. The user's profile and other
# user-only
# trees (ACEs for the user SID, SYSTEM, Administrators) fail the second check.
RESTRICTED_SID = "S-1-5-12"
USERS_SID = "S-1-5-32-545"
SE_GROUP_LOGON_ID = 0xC0000000
# Share modes and attributes.
FILE_SHARE_READ = 0x1
FILE_SHARE_WRITE = 0x2
FILE_SHARE_DELETE = 0x4
FILE_ATTRIBUTE_REPARSE_POINT = 0x400
# Access masks granted to the user SID on the protected objects.
SYNCHRONIZE = 0x00100000
PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
THREAD_QUERY_LIMITED_INFORMATION = 0x0800

JOB_LIMITS = (
    JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
    | JOB_OBJECT_LIMIT_ACTIVE_PROCESS
    | JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION
)
FORBIDDEN_JOB_LIMITS = (
    JOB_OBJECT_LIMIT_BREAKAWAY_OK | JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK
)


def protected_object_sddl(user_sid: str, *, thread: bool = False) -> str:
    """The process (or thread) object descriptor: a PROTECTED DACL; ``OW``
    (OWNER RIGHTS) and the user SID get only synchronize + limited query, so
    the owner's implicit ``READ_CONTROL|WRITE_DAC`` is removed."""
    query = (
        THREAD_QUERY_LIMITED_INFORMATION
        if thread
        else PROCESS_QUERY_LIMITED_INFORMATION
    )
    mask = f"0x{SYNCHRONIZE | query:x}"
    return f"O:{user_sid}D:P(A;;{mask};;;OW)(A;;{mask};;;{user_sid})"


STATUS = {
    "platform": "windows",
    "design": "job object, restricted low-IL token, OWNER RIGHTS process/th"
    "read DACL, held share-read "
    "inputs bound by file id, exact inherited-handle allowlist, reparse ref"
    "usal, suspended launch "
    "assigned before resume, completion-port active-zero witness",
    "orchestration": "unit-tested with mock ports only",
    "win32_ports": "Win32Ports (ctypes, typed SDK structures, declared argt"
    "ypes/restype, allowlist-only "
    "inheritance, full unwinding) repaired after Codex's buffer/cleanup cou"
    "nter; native runs are "
    "qualification evidence only",
    "qualified": False,
    "unqualified_reason": "never executed on Windows; native qualification not yet run",
    "blocked": "same-user by-path output authenticity: broker-owned share-e"
    "xclusive output objects are "
    "implemented (UNQUALIFIED), the NT-debugger mediation of the provider's"
    " by-path opens is NOT; "
    "network confinement and a broker protected from birth are also open; i"
    "nput confinement is OPEN: "
    "restricting SIDs {RESTRICTED, Users, logon} with a RESTRICTED ACE on e"
    "ach held input are implemented "
    "UNQUALIFIED (mock/unit only), the restricting set still admits any obj"
    "ect readable by Users or the "
    "logon SID (native negative controls required); a path-named provider b"
    "undle grant refuses typed, and "
    "the broker-created, broker-held directory custody (stage_bundle: creat"
    "e relative to held handles, "
    "inventory and grant by handle, per-entry deadline charge) is implement"
    "ed UNQUALIFIED (mock + Linux "
    "model only; the provider's by-path open of the held stage needs a native control)",
}


def _refuse(code: str, message: str):
    raise ProjectSourceIntelligenceError(code, message)


@dataclass(frozen=True)
class HeldInput:
    key: str  # namespace key
    path: str  # the per-run copy
    handle: int
    file_id: tuple  # (volume serial, file id)


@dataclass(frozen=True)
class WindowsLaunchPlan:
    argv: tuple[str, ...]
    environment: tuple[tuple[str, str], ...]
    job_limits: int
    ui_limits: int
    active_process_limit: int
    token: dict
    process_sddl: str
    thread_sddl: str
    inherited: tuple[int, ...]
    inputs: tuple[HeldInput, ...] = field(default=())
    # Extra CreateProcessAsUserW flags (the c2 mediated launch). Only
    # MEDIATED_CREATION_FLAGS
    # pass through; 0 keeps every earlier launch unchanged.
    creation_flags: int = 0
    # STARTUPINFO.lpDesktop ("station\\desktop") of a broker-CREATED, witnessed
    # PrivateDesktop;
    # None keeps every earlier launch unchanged (and is refused by the c2 mediated
    # broker).
    desktop: str | None = None


@dataclass(frozen=True)
class PrivateDesktop:
    r"""A broker-CREATED private window station + desktop (c2), held for the run.
    ``witness`` is
        the native read-back (names, exact DACL bytes, protected control) made
        at creation;
        ``station_name`` is the SYSTEM-ASSIGNED name read back by handle
        (UOI_NAME), and
        ``lp_desktop`` = "<station_name>\<desktop>" is bound into the plan
        only after it."""

    lp_desktop: str
    station: int
    desktop: int
    witness: dict = field(default_factory=dict, compare=False, hash=False)
    station_name: str = ""
    reservation: object = field(default=None, compare=False, hash=False, repr=False)


# The NAMED station path: CreateWindowStationW documents a NAME as Administrators-only,
# so it
# stays REFUSED until natively qualified unelevated (W12-station-named-unelevated).
# Never flipped
# by inference.
NAMED_STATION_QUALIFIED = False
# One mediated run per logon session: CWF_CREATE_ONLY refuses a second same-session
# station across
# processes (the system forms ONE name per logon session). Inside this process the slot
# is CLAIMED
# ATOMICALLY under a lock BEFORE the first Win32 call and released on every failure path
# and at
# close, so a second (or re-entrant) run is refused before any call, even while one is
# in flight.
_LIVE_PRIVATE_STATIONS: set = set()  # holds at most ONE reservation token
_STATION_SLOT_LOCK = __import__("threading").Lock()


def _claim_station_slot() -> object:
    with _STATION_SLOT_LOCK:
        if _LIVE_PRIVATE_STATIONS:
            raise OSError(
                170,
                "a private c2 desktop is live or being created: one mediate"
                "d run per logon session",
            )
        reservation = object()
        _LIVE_PRIVATE_STATIONS.add(reservation)
        return reservation


def _release_station_slot(reservation) -> None:
    with _STATION_SLOT_LOCK:
        _LIVE_PRIVATE_STATIONS.discard(reservation)


def system_station_name_ok(name) -> bool:
    """A witnessed system-assigned station name: non-empty text, at most 256
    characters, no
        backslash (it is joined into lpDesktop) and no control character. Its
        exact system format is
        undocumented and is NOT asserted (a native row records it)."""
    return (
        isinstance(name, str)
        and 0 < len(name) <= 256
        and "\\" not in name
        and not any(ord(ch) < 32 for ch in name)
    )


class WindowsPorts(Protocol):
    """The Win32 boundary (replaceable in unit tests). Every method either
    succeeds or raises ``OSError``."""

    def user_sid(self) -> str: ...
    def logon_sid(self) -> str: ...
    def grant_restricted(self, path: str, expected: tuple) -> None: ...
    def lstat(self, path: str) -> os.stat_result: ...
    def open_held(self, path: str, share: int) -> tuple[int, tuple]: ...
    def file_id(self, handle: int) -> tuple: ...
    def create_job(
        self, limits: int, ui_limits: int, active: int
    ) -> tuple[int, int]: ...
    def restricted_token(self, spec: dict) -> int: ...
    def create_suspended(
        self, plan: WindowsLaunchPlan, token: int
    ) -> tuple[int, int]: ...
    def assign(self, job: int, process: int) -> None: ...
    def resume(self, thread: int) -> None: ...
    def wait_job_message(self, port: int, timeout_ms: int) -> int | None: ...
    def terminate_job(self, job: int) -> None: ...
    def terminate_process(self, process: int) -> None: ...
    def wait_process(self, process: int, timeout_ms: int) -> bool: ...
    def close(self, handle: int) -> None: ...
    # Broker-owned output objects (ADR 0082 §12 Windows authenticity design;
    # UNQUALIFIED).
    def create_output(
        self, path: str, share: int, sddl: str | None
    ) -> tuple[int, tuple]: ...
    def duplicate_into(self, process: int, handle: int, access: int) -> int: ...
    def read_held(self, handle: int, limit: int) -> bytes: ...
    # Broker-CREATED, broker-HELD bundle custody (UNQUALIFIED; mock + Linux model only).
    def create_stage_directory(
        self, parent: str, name: str, sddl: str
    ) -> tuple[int, tuple]: ...
    def create_directory_at(
        self, parent: int, name: str, sddl: str
    ) -> tuple[int, tuple]: ...
    def create_file_at(
        self, parent: int, name: str, data: bytes, sddl: str
    ) -> tuple[int, tuple]: ...
    def entry_info(self, handle: int) -> tuple[tuple, int]: ...
    def enumerate_batch(
        self, directory: int, restart: bool, limit: int
    ) -> list[tuple[str, tuple, int]]: ...
    def grant_restricted_by_handle(self, handle: int, expected: tuple) -> None: ...
    def revoke_restricted_by_handle(self, handle: int, expected: tuple) -> None: ...
    # Q7 image-load repair (two holds, never DELETE): ``create_file_at`` returns the
    # file's
    # SECURITY hold (no data access) and keeps its writer internally; ``seal_file`` sets
    # the
    # sealed DACL through the security hold, opens the READ-ONLY data hold while the
    # writer is
    # still open, then closes the writer, and returns the data hold.
    def seal_file(
        self, parent: int, name: str, security: int, expected: tuple, sddl: str
    ) -> int: ...


def _components(path: str) -> Iterable[str]:
    current = os.path.abspath(path)
    chain = []
    while True:
        chain.append(current)
        parent = os.path.dirname(current)
        if parent == current:
            return reversed(chain)
        current = parent


def require_no_reparse(ports: WindowsPorts, path: str) -> None:
    """EVERY component of ``path`` must be a plain directory or (last) a
    regular file: a symlink, junction or any other reparse point refuses."""
    for component in _components(path):
        try:
            metadata = ports.lstat(component)
        except OSError as exc:
            _refuse(
                UNAVAILABLE,
                f"a Windows broker input is unavailable: {component} ({exc})",
            )
        if stat_is_link_or_reparse(metadata):
            _refuse(
                UNAVAILABLE,
                f"a Windows broker input crosses a reparse point: {component}",
            )
    if not stat.S_ISREG(ports.lstat(path).st_mode):
        _refuse(UNAVAILABLE, f"a Windows broker input is not a regular file: {path}")


def _logon_sid(text) -> str:
    """The session's logon SID is exactly ``S-1-5-5-X-Y``; anything else refuses."""
    parts = text.split("-") if isinstance(text, str) else []
    if (
        len(parts) != 6
        or parts[:4] != ["S", "1", "5", "5"]
        or not all(p.isdigit() for p in parts[4:])
    ):
        _refuse(
            UNAVAILABLE, f"the Windows logon SID is not one logon session SID: {text!r}"
        )
    return text


def restricting_sids(logon: str) -> tuple[str, str, str]:
    """The EXACT restricting set (2a): RESTRICTED, Users, the logon SID."""
    return (RESTRICTED_SID, USERS_SID, _logon_sid(logon))


def plan_launch(
    ports: WindowsPorts,
    argv: list[str],
    environment: dict[str, str],
    inputs: dict[str, str],
    stdio: tuple[int, int, int],
    bundle: HeldBundle | str | None = None,
) -> WindowsLaunchPlan:
    """Hold every input (reparse-free, share-read only, file-id bound) and
    build the exact launch plan. The restricted token gets the EXACT
    restricting set (``restricting_sids``), so the broker grants RESTRICTED
    read on each HELD staged input (bound to its held file id); nothing else
    gains an ACE. UNQUALIFIED: mock/unit only.

    A provider ``bundle`` grant REFUSES typed before anything is opened: a
    path-named bundle (a lexical stage check plus per-node file ids) cannot
    exclude an ancestor-directory redirection between inventory and grant
    (Codex counter codex-c2-win32-private-bundle-redirection-counter), so it
    needs broker-CREATED, broker-HELD directory custody through inventory and
    grant, with the original deadline and a per-entry charge during
    enumeration. A ``HeldBundle`` from ``stage_bundle`` (that custody;
    UNQUALIFIED, mock + Linux model only) is accepted; any path refuses.

    OPEN (Codex): the restricting set {RESTRICTED, Users, logon} does NOT
    limit reads to the selection; any object granting Users or the logon SID
    read passes the second access check too. Native negative controls
    (user-only, Users-read and logon-read objects outside the selection) are
    required before any input-confinement claim."""
    if bundle is not None and not isinstance(bundle, HeldBundle):
        _refuse(
            UNAVAILABLE,
            "the Windows provider bundle grant needs broker-held directory custody: "
            "a path-named bundle is never granted (ADR 0082 §12; use stage_bundle)",
        )
    if bundle is not None:
        admit_bundle(ports, bundle)  # canonical admission BEFORE any input is opened
    held: list[HeldInput] = []
    try:
        for key, path in sorted(inputs.items()):
            require_no_reparse(ports, path)
            handle, identity = ports.open_held(path, FILE_SHARE_READ)
            held.append(HeldInput(key, path, handle, identity))
            if ports.file_id(handle) != identity:
                _refuse(UNAVAILABLE, f"a Windows broker input was substituted: {path}")
        # The SID lookup and the plan construction follow the held opens, so
        # they unwind them too (Codex receipt
        # codex-c2-win32-repair-source-and-token-scope-review: user_sid()
        # raising after the opens leaked every held input).
        user = ports.user_sid()
        restricting = restricting_sids(ports.logon_sid())
        for item in held:
            ports.grant_restricted(item.path, item.file_id)
        return WindowsLaunchPlan(
            argv=tuple(argv),
            environment=tuple(sorted(environment.items())),
            job_limits=JOB_LIMITS,
            ui_limits=JOB_OBJECT_UILIMIT_ALL,
            active_process_limit=1,
            token={
                "flags": DISABLE_MAX_PRIVILEGE,
                "deny_only": [ADMINISTRATORS_SID],
                "restricting": list(restricting),
                "integrity": LOW_INTEGRITY_SID,
                "app_container": None,  # PROPOSAL only (new SID; joinable by peers)
            },
            process_sddl=protected_object_sddl(user),
            thread_sddl=protected_object_sddl(user, thread=True),
            inherited=tuple(stdio) + tuple(item.handle for item in held),
            inputs=tuple(held),
        )
    except BaseException:
        for item in held:
            ports.close(item.handle)
        raise


# ---------------------------------------------------------------------------
# Broker-CREATED, broker-HELD provider bundle custody (ADR 0082 §12; the repair
# of Codex counter codex-c2-win32-private-bundle-redirection-counter).
# UNQUALIFIED: mock ports and the Linux dir-fd model only; Win32Ports' native
# methods are written and have NEVER EXECUTED; the production entry still
# refuses typed. The broker never inventories or grants a pre-existing tree:
#
# - it CREATES the private stage directory itself (CREATE_NEW, protected DACL)
#   and HOLDS its handle (share READ, no DELETE sharing) for the whole run;
# - it creates every bundle directory and file RELATIVE TO A HELD PARENT HANDLE
#   (no path re-resolution), copying bytes from the reviewed member list;
# - every member is CHARGED against the ONE original deadline BEFORE it is
#   created, and the entry count and total bytes are capped before the first
#   create;
# - the inventory is BY HANDLE: each held directory is enumerated in bounded
#   batches; each entry is charged DURING enumeration (deadline + count, so a
#   flood refuses at the first excess entry, never after materialising a
#   list); it must be a created name, carry no reparse attribute and bind the
#   created file id; every held handle re-reports its created id;
# - each RESTRICTED read ACE is granted BY THE CREATED HANDLE on an entry the
#   broker owns, and removed BY HANDLE on release.
#
# OPEN (not closed by this custody): the provider still opens the bundle BY
# PATH, so the path from the volume root to the stage must resolve to the held
# stage at the provider's open (native control owed); input confinement of the
# restricting set, 2b network, 2c NT mediation and 2d a broker protected from
# birth stay release blockers.

BUNDLE_ENTRY_LIMIT = 20000
BUNDLE_BYTE_LIMIT = 512 << 20
BUNDLE_ENUMERATION_BATCH = 64
_RESERVED_NAMES = frozenset(
    {"CON", "PRN", "AUX", "NUL"}
    | {f"COM{i}" for i in range(1, 10)}
    | {f"LPT{i}" for i in range(1, 10)}
)
_FORBIDDEN_NAME_CHARACTERS = frozenset('<>:"/\\|?*')


def bundle_entry_sddl(user_sid: str) -> str:
    """A PROTECTED, non-inheriting DACL for one created bundle entry.

    The user SID gets ``FRFWFX`` (generic read/write/execute file rights) and
    NOT ``FA``: ``FA`` includes WRITE_DAC and WRITE_OWNER (standard rights), and
    an OWNER RIGHTS ACE only suppresses the owner's IMPLICIT rights, never an
    explicit grant to the same SID (Codex receipt
    codex-c2-win-held-bundle-admission-and-input-bound-counter). OWNER RIGHTS
    gets ``RC`` only, so the owner's implicit WRITE_DAC is removed too. The
    broker's own grant and revocation use its CREATING handle (WRITE_DAC
    requested at creation). NOT CLAIMED PRIVATE: a native negative that a
    same-user peer cannot WRITE_DAC/WRITE_OWNER (or make any other security
    change) on a created entry is owed before any security-custody claim."""
    return f"D:P(A;;RC;;;OW)(A;;FRFWFX;;;{user_sid})"


def bundle_file_sddl(user_sid: str) -> str:
    """A created bundle FILE's SEALED protected DACL (Q7 image-load repair), set
    through the
        file's security hold before its writer closes: the user gets read and
        execute only
        (``FRFX``), no write and no DELETE, because the read-only data hold
        shares WRITE (it is
        opened while the writer is still open), so the DACL alone refuses
        every later write
        open; the hold's missing DELETE sharing refuses any DELETE open (32).
        RESTRICTED keeps
        the read grant made before sealing. OWNER RIGHTS gets RC only (no
        implicit WRITE_DAC)."""
    return (
        f"D:P(A;;RC;;;OW)(A;;FRFX;;;{user_sid})"
        f"(A;;0x{FILE_GENERIC_READ:x};;;{RESTRICTED_SID})"
    )


# ---------------------------------------------------------------------------
# Windows SHARE RULE model (pure; CreateFileW "dwShareMode" and the I/O manager's
# share-access
# check). Only data-class access takes part: READ = FILE_READ_DATA|FILE_EXECUTE, WRITE =
# FILE_WRITE_DATA|FILE_APPEND_DATA, DELETE = DELETE. An open whose access has none of
# these
# (e.g. READ_CONTROL|WRITE_DAC|SYNCHRONIZE|FILE_READ_ATTRIBUTES) neither checks nor
# records
# share access. A new open conflicts when an existing data open lacks the share for the
# new
# access class, or the new share lacks a class an existing data open holds. Model only;
# the
# native control is W13-bundle-image-load.
_SHARE_CLASSES = (
    (0x0001 | 0x0020, FILE_SHARE_READ),
    (0x0002 | 0x0004, FILE_SHARE_WRITE),
    (0x00010000, FILE_SHARE_DELETE),
)


def _file_access_classes(access: int) -> int:
    mapped = access
    if access & 0x80000000:  # GENERIC_READ
        mapped |= FILE_GENERIC_READ
    if access & 0x40000000:  # GENERIC_WRITE
        mapped |= FILE_GENERIC_WRITE
    if access & 0x20000000:  # GENERIC_EXECUTE
        mapped |= 0x001200A0
    if access & 0x10000000:  # GENERIC_ALL
        mapped |= 0x001F01FF
    return sum(share for bits, share in _SHARE_CLASSES if mapped & bits)


def share_violation(existing, access: int, share: int) -> bool:
    """True when opening ``(access, share)`` while every ``(access, share)`` in
    ``existing``
        is open would fail with ERROR_SHARING_VIOLATION (32)."""
    wanted = _file_access_classes(access)
    if not wanted:
        return False
    for held_access, held_share in existing:
        held = _file_access_classes(held_access)
        if not held:
            continue
        if wanted & ~held_share or held & ~share:
            return True
    return False


# The EXACT access/share arguments of the bundle-file custody flow (used by Win32Ports
# and
# replayed through ``share_violation`` by the tests). SYNCHRONIZE 0x100000,
# FILE_READ_ATTRIBUTES 0x80, READ_CONTROL 0x20000, WRITE_DAC 0x40000.
BUNDLE_FILE_SECURITY = (
    0x00020000 | 0x00040000 | SYNCHRONIZE | 0x80,
    FILE_SHARE_READ,
)  # create: no data access
BUNDLE_FILE_WRITER = (
    0x80000000 | 0x40000000 | SYNCHRONIZE,
    FILE_SHARE_READ,
)  # proves no other writer
BUNDLE_FILE_HOLD = (
    0x80000000 | SYNCHRONIZE | 0x80,
    FILE_SHARE_READ | FILE_SHARE_WRITE,
)  # no DELETE, no WRITE
IMAGE_LOADER_OPEN = (
    0x80000000 | 0x0020 | SYNCHRONIZE,
    FILE_SHARE_READ | FILE_SHARE_DELETE,
)  # LdrLoadDll / image open


def _portable_name(name) -> str:
    if (
        not isinstance(name, str)
        or not name
        or len(name) > 255
        or name in {".", ".."}
        or name[-1] in ". "
        or any(ord(ch) < 32 or ch in _FORBIDDEN_NAME_CHARACTERS for ch in name)
        or name.split(".")[0].upper() in _RESERVED_NAMES
    ):
        _refuse(UNAVAILABLE, f"a Windows bundle member name is not portable: {name!r}")
    return name


@dataclass(frozen=True)
class BundleMember:
    """One reviewed member: ``parts`` relative to the stage root."""

    parts: tuple[str, ...]
    kind: str  # "dir" | "file"
    data: bytes = b""


@dataclass(frozen=True)
class HeldBundleEntry:
    parts: tuple[str, ...]
    kind: str
    handle: int
    file_id: tuple
    data_handle: int | None = (
        None  # files: the sealed READ-ONLY data hold (``handle`` = security hold)
    )


@dataclass(frozen=True)
class HeldBundle:
    """An ISSUED bundle custody. Its fields are immutable; whether it is live
    is held ONLY in the module's private issuance registry (never on the
    object), and ``admit_bundle`` re-derives everything before use."""

    path: str
    entries: tuple  # HeldBundleEntry, [0] is the stage root (parts == ())
    receipt: str  # sha256 over the canonical issued record


@dataclass
class _Issued:
    ports: object
    deadline: object
    receipt: str
    granted: list
    live: bool = True


_ISSUED: dict[
    int, tuple
] = {}  # id(bundle) -> (bundle, _Issued); identity-bound, never by value


def _bundle_receipt(path: str, entries) -> str:
    import hashlib
    import json

    record = {
        "schema": "literate-ai/windows-held-bundle@1",
        "path": path,
        "entries": [
            {
                "parts": list(e.parts),
                "kind": e.kind,
                "handle": e.handle,
                "file_id": list(e.file_id),
                "data_handle": e.data_handle,
            }
            for e in entries
        ],
    }
    return (
        "sha256:"
        + hashlib.sha256(
            json.dumps(
                record, sort_keys=True, separators=(",", ":"), default=str
            ).encode("utf-8")
        ).hexdigest()
    )


def _issued(ports, bundle) -> _Issued:
    row = _ISSUED.get(id(bundle))
    if (
        type(bundle) is not HeldBundle
        or row is None
        or row[0] is not bundle
        or row[1].ports is not ports
        or not row[1].live
        or type(bundle.entries) is not tuple
        or not bundle.entries
        or any(type(e) is not HeldBundleEntry for e in bundle.entries)
        or bundle.receipt != row[1].receipt
        or _bundle_receipt(bundle.path, bundle.entries) != row[1].receipt
    ):
        _refuse(
            UNAVAILABLE,
            "the Windows provider bundle is not a live custody issued by these ports "
            "(forged, stale, released, substituted or foreign)",
        )
    return row[1]


def admit_bundle(ports: WindowsPorts, bundle) -> HeldBundle:
    """Canonical admission BEFORE launch: the exact issued object, from these
    ports, live, under its ORIGINAL deadline, every entry granted by this
    custody, and every held handle still reporting its created id."""
    issued = _issued(ports, bundle)
    issued.deadline.require("windows bundle admission")
    if [id(e) for e in issued.granted] != [id(e) for e in bundle.entries]:
        _refuse(
            UNAVAILABLE, "the Windows provider bundle custody is not completely granted"
        )
    for entry in bundle.entries:
        for handle in (entry.handle, entry.data_handle):
            if handle is None:
                continue
            file_id, attributes = ports.entry_info(handle)
            if file_id != entry.file_id or attributes & FILE_ATTRIBUTE_REPARSE_POINT:
                _refuse(
                    UNAVAILABLE,
                    "a held Windows bundle entry changed identity before launch",
                )
        if entry.kind == "file" and entry.data_handle is None:
            _refuse(
                UNAVAILABLE,
                "a Windows bundle file is not sealed (no read-only data hold)",
            )
    return bundle


def _validated_members(
    members, entry_limit: int, byte_limit: int, deadline
) -> tuple[BundleMember, ...]:
    """Consume the member iterable LAZILY: the type, name, entry cap, byte cap
    and the original deadline are enforced per member DURING consumption, so
    at most ``entry_limit`` members are ever taken (refusal on the next)."""
    accepted: list[BundleMember] = []
    total, seen, directories = 0, set(), {()}
    for member in members:
        deadline.require("windows bundle members")
        if len(accepted) + 2 > entry_limit:  # the stage root is one entry
            _refuse(
                UNAVAILABLE,
                "the Windows bundle exceeds its entry limit (refused before"
                " any create)",
            )
        if (
            type(member) is not BundleMember
            or member.kind not in {"dir", "file"}
            or type(member.parts) is not tuple
            or type(member.data) is not bytes
        ):
            _refuse(UNAVAILABLE, "a Windows bundle member is malformed")
        parts = tuple(_portable_name(part) for part in member.parts)
        if not parts:
            _refuse(UNAVAILABLE, "a Windows bundle member path is empty")
        folded = tuple(part.casefold() for part in parts)
        if folded in seen:
            _refuse(
                UNAVAILABLE, f"a Windows bundle member is duplicated: {'/'.join(parts)}"
            )
        if folded[:-1] not in directories:
            _refuse(
                UNAVAILABLE,
                f"a Windows bundle member precedes its directory: {'/'.join(parts)}",
            )
        if member.kind == "dir" and member.data:
            _refuse(UNAVAILABLE, "a Windows bundle directory member carries data")
        total += len(member.data)
        if total > byte_limit:
            _refuse(
                UNAVAILABLE,
                "the Windows bundle exceeds its byte limit (refused before any create)",
            )
        seen.add(folded)
        if member.kind == "dir":
            directories.add(folded)
        accepted.append(member)
    return tuple(accepted)


def _inventory_by_handle(
    ports, path: str, entries: tuple, deadline, batch: int
) -> None:
    del path
    children: dict[tuple, dict[str, HeldBundleEntry]] = {}
    for entry in entries[1:]:
        children.setdefault(entry.parts[:-1], {})[entry.parts[-1].casefold()] = entry
    for directory in (e for e in entries if e.kind == "dir"):
        expected = children.get(directory.parts, {})
        seen: set[str] = set()
        restart = True
        while True:
            deadline.require(
                "windows bundle inventory batch"
            )  # also covers dot-only batches
            rows = ports.enumerate_batch(directory.handle, restart, batch)
            restart = False
            if not rows:
                break
            if len(rows) > batch:
                _refuse(
                    UNAVAILABLE, "a Windows bundle enumeration batch exceeded its bound"
                )
            for name, file_id, attributes in rows:
                if name in {".", ".."}:
                    continue
                deadline.require(
                    "windows bundle inventory"
                )  # charged DURING enumeration
                key = name.casefold() if isinstance(name, str) else name
                if key in seen or len(seen) >= len(expected):
                    _refuse(
                        UNAVAILABLE,
                        f"a Windows bundle directory holds a foreign entry: {name!r}",
                    )
                seen.add(key)
                child = expected.get(key)
                if child is None:
                    _refuse(
                        UNAVAILABLE,
                        f"a Windows bundle directory holds an unknown entry: {name!r}",
                    )
                if attributes & FILE_ATTRIBUTE_REPARSE_POINT:
                    _refuse(
                        UNAVAILABLE,
                        f"a Windows bundle entry is a reparse point: {name!r}",
                    )
                if file_id != child.file_id:
                    _refuse(
                        UNAVAILABLE, f"a Windows bundle entry was replaced: {name!r}"
                    )
        if seen != set(expected):
            _refuse(UNAVAILABLE, "a Windows bundle directory lost a created entry")
    for entry in entries:
        deadline.require("windows bundle identity")
        file_id, attributes = ports.entry_info(entry.handle)
        if file_id != entry.file_id or attributes & FILE_ATTRIBUTE_REPARSE_POINT:
            _refuse(UNAVAILABLE, "a held Windows bundle entry changed identity")


def stage_bundle(
    ports: WindowsPorts,
    parent: str,
    name: str,
    members,
    deadline,
    *,
    entry_limit: int = BUNDLE_ENTRY_LIMIT,
    byte_limit: int = BUNDLE_BYTE_LIMIT,
    batch: int = BUNDLE_ENUMERATION_BATCH,
) -> HeldBundle:
    """Create, hold, inventory (by handle) and grant the provider bundle, and
    ISSUE it (bound to these ports and this original deadline).

    UNQUALIFIED (mock + Linux model only). Any failure releases every grant
    (by handle) and every handle already taken, then re-raises."""
    if batch <= 0 or entry_limit <= 0 or byte_limit < 0:
        raise ValueError("bundle limits must be positive")
    _portable_name(name)
    members = _validated_members(members, entry_limit, byte_limit, deadline)
    deadline.require("windows bundle stage")
    user = ports.user_sid()
    sddl, sealed_sddl = bundle_entry_sddl(user), bundle_file_sddl(user)
    entries: list[HeldBundleEntry] = []
    granted: list[HeldBundleEntry] = []
    try:
        handle, file_id = ports.create_stage_directory(parent, name, sddl)
        entries.append(HeldBundleEntry((), "dir", handle, file_id))
        held = {(): entries[0]}
        identities = {file_id}
        for member in members:
            deadline.require("windows bundle create")  # charged BEFORE each create
            above = held[tuple(p.casefold() for p in member.parts[:-1])]
            if member.kind == "dir":
                handle, file_id = ports.create_directory_at(
                    above.handle, member.parts[-1], sddl
                )
            else:
                handle, file_id = ports.create_file_at(
                    above.handle, member.parts[-1], member.data, sddl
                )
            entry = HeldBundleEntry(member.parts, member.kind, handle, file_id)
            entries.append(entry)
            if file_id in identities:
                _refuse(UNAVAILABLE, "two Windows bundle entries share one file id")
            identities.add(file_id)
            held[tuple(p.casefold() for p in member.parts)] = entry
        path = os.path.join(parent, name)
        _inventory_by_handle(ports, path, tuple(entries), deadline, batch)
        for entry in entries:  # ONLY entries the broker created and holds
            deadline.require("windows bundle grant")
            ports.grant_restricted_by_handle(entry.handle, entry.file_id)
            granted.append(entry)
        # SEAL (Q7 finding; Codex counter codex-c2-bundle-seal-delete-sharing-counter):
        # a held
        # WRITE-capable handle blocks every later open that does not share WRITE (the
        # image open
        # of node.exe, LdrLoadDll of the addon: sharing violation 32), and a DELETE
        # request
        # against a share-READ creator is itself 32. So no handle ever asks for DELETE:
        # each
        # file's SECURITY hold (no data access, so it takes no part in sharing) sets the
        # sealed
        # DACL, the READ-ONLY data hold is opened while the writer is still open
        # (custody is
        # continuous), and only then the writer closes. Directories keep their creating
        # handles.
        for index, entry in enumerate(entries):
            if entry.kind != "file":
                continue
            deadline.require("windows bundle seal")
            parent = held[tuple(p.casefold() for p in entry.parts[:-1])]
            data = ports.seal_file(
                parent.handle, entry.parts[-1], entry.handle, entry.file_id, sealed_sddl
            )
            replacement = HeldBundleEntry(
                entry.parts, entry.kind, entry.handle, entry.file_id, data
            )
            entries[index] = replacement
            granted[granted.index(entry)] = replacement
            held[tuple(p.casefold() for p in entry.parts)] = replacement
        bundle = HeldBundle(path, tuple(entries), _bundle_receipt(path, entries))
        _ISSUED[id(bundle)] = (
            bundle,
            _Issued(ports, deadline, bundle.receipt, granted),
        )
        return bundle
    except BaseException:
        _release(ports, entries, granted)
        raise


def _release(ports, entries, granted) -> None:
    """Reverse order: every grant is revoked BY ITS SECURITY/CREATING handle; then every
    data hold and handle is closed. The stage is retained, never deleted by name."""
    failures = []
    for entry in reversed(granted):
        try:
            ports.revoke_restricted_by_handle(entry.handle, entry.file_id)
        except OSError as exc:
            failures.append(f"{'/'.join(entry.parts) or '.'}: {exc}")
    granted.clear()
    for entry in reversed(entries):
        if entry.data_handle is not None:
            ports.close(entry.data_handle)
        ports.close(entry.handle)
    if failures:
        _refuse(
            UNAVAILABLE,
            "a Windows bundle grant could not be removed by handle: "
            + "; ".join(failures),
        )


def release_bundle(ports: WindowsPorts, bundle: HeldBundle) -> None:
    """Remove every grant BY HANDLE (reverse order), then close every held
    handle (deepest first), and retire the issuance. Only the issuing ports
    may release a live issued bundle. A failed revocation is reported typed
    after every handle is closed; the stage is retained, never deleted by name."""
    issued = _issued(ports, bundle)
    issued.live = False
    _ISSUED.pop(id(bundle), None)
    _release(ports, list(bundle.entries), issued.granted)


# ---------------------------------------------------------------------------
# Input confinement, CANDIDATE (c): MEDIATE the provider's desktop and IPC needs
# instead of admitting a broadly readable namespace (ADR 0082 §12, Q5 design).
# DESIGN + pure planning only: UNQUALIFIED, unit-tested, NOT WIRED (plan_launch
# keeps the 2a set; require_windows_support still refuses typed). Nothing here
# executed on Windows.
#
# Why: 2a's restricting set {RESTRICTED, Users, logon} passes the second access
# check on ANY object readable by Users or the logon SID (Codex), and (a)
# {RESTRICTED, logon} still admits an explicit logon-read outside file (REFUTED).
# The logon SID was there for the window station/desktop; Users for system
# binaries. (c) removes BOTH and mediates each need explicitly:
#
# 1. TOKEN: restricting set EXACTLY {RESTRICTED}; Administrators deny-only;
#    DISABLE_MAX_PRIVILEGE; Low integrity; the token's DEFAULT DACL grants only
#    the user and RESTRICTED (objects the provider creates for itself, e.g. its
#    IOCP, events, sections, stay reachable to it and to no broader principal).
# 2. DESKTOP: a broker-created PRIVATE window station + desktop per run whose
#    protected DACLs grant RESTRICTED only the minimal rights the provider's
#    user32/conhost-free start needs, and the broker full control; the child's
#    STARTUPINFO lpDesktop names them. The interactive winsta/desktop (reached
#    via the logon SID) is never granted. The job's UI limits stay ALL.
# 3. CONSOLE/IPC: DETACHED_PROCESS | CREATE_NO_WINDOW (no conhost, no console
#    ALPC); stdio are broker-created anonymous pipes passed in the exact
#    inheritance allowlist (opened handles: no name lookup). No named pipe,
#    ALPC port or RPC endpoint is granted; any the provider needs is a
#    measured gap (W12 census), never a broad grant.
# 4. FILES: the selection and the bundle carry RESTRICTED read granted BY HANDLE
#    (held inputs; stage_bundle). System dependencies must be reachable by
#    RESTRICTED as shipped; the W12 positive census measures it. A system
#    dependency that is NOT RESTRICTED-readable is a typed refusal (provider
#    cannot run confined), NEVER a fallback to Users/logon.
# 5. RESIDUAL (stated, not hidden): any object that explicitly grants RESTRICTED
#    read (shipped system namespace, or a same-user peer adding a RESTRICTED ACE
#    to its own file) passes the second check. The SELECTION of what the
#    unmodified provider opens by path (selected inputs, every namespace and IPC,
#    not only the output SQLite paths) is enforced only by 2c (NT mediation),
#    which stays a release blocker; (c) narrows the namespace from "anything
#    Users or the logon session can read" to "the shipped RESTRICTED namespace
#    plus explicit grants".
# 6. SAME-USER GAP (OPEN, Codex): the default DACL and the station/desktop must
#    grant the USER SID (the provider's normal access check), and same-user
#    peers hold it; provider-created named sections, events, IOCPs and the
#    desktop's WRITE_DAC are therefore NOT shown protected from peers. Native
#    controls or mediation are required; removing Users and logon does not
#    close this.
#
# Required NATIVE controls on an aligned windows-11 (W12; only winerror 5 is a
# denial): NEGATIVES outside the selection: user-only ACL, explicit Users-read,
# explicit logon-read, Everyone-read, Authenticated-Users-read files, the
# interactive desktop (OpenDesktop "Default"), and a same-user WRITE_DAC on a
# created bundle entry; POSITIVES: each held input, the bundle (node + addon
# load), the system DLL closure, the private desktop; the actual CodeGraph
# 1.6.2 positive needs 2c and is NOT claimed by (c).

CANDIDATE_C = "c-restricted-only-mediated-desktop"
WINSTA_ALL_ACCESS = 0x37F
DETACHED_PROCESS = 0x00000008
CREATE_NO_WINDOW = 0x08000000
W12_NEGATIVES = (
    "user-only-acl",
    "users-read",
    "logon-read",
    "everyone-read",
    "authenticated-users-read",
    "interactive-desktop",
    "bundle-entry-write-dac",
)
W12_POSITIVES = (
    "held-input",
    "bundle-node",
    "bundle-addon",
    "system-dll-closure",
    "private-desktop",
)


def candidate_c_token(user_sid: str) -> dict:
    """The (c) token plan: restricting EXACTLY {RESTRICTED}; default DACL user +
    RESTRICTED only. UNQUALIFIED."""
    if not isinstance(user_sid, str) or not user_sid.startswith("S-1-5-21-"):
        _refuse(
            UNAVAILABLE,
            f"the Windows user SID is not a domain/local account SID: {user_sid!r}",
        )
    return {
        "candidate": CANDIDATE_C,
        "flags": DISABLE_MAX_PRIVILEGE,
        "deny_only": [ADMINISTRATORS_SID],
        "restricting": [RESTRICTED_SID],
        "integrity": LOW_INTEGRITY_SID,
        "default_dacl": f"D:P(A;;GA;;;{user_sid})(A;;GA;;;{RESTRICTED_SID})",
        "app_container": None,
    }


def candidate_c_desktop(run_name: str, user_sid: str) -> dict:
    """A PRIVATE window station + desktop per run. The broker (user) has full
    control; RESTRICTED gets only what a windowless start needs. Never the
    logon SID, never the interactive desktop. UNQUALIFIED: the exact RESTRICTED
    rights are a measured W12 positive, minimal by construction."""
    name = _portable_name(run_name)
    station = f"litai-si-{name}"
    return {
        "window_station": station,
        "window_station_sddl": (
            f"D:P(A;;0x{WINSTA_ALL_ACCESS:x};;;{user_sid})"
            f"(A;;0x{0x0002 | 0x0100:x};;;{RESTRICTED_SID})"
        ),
        "desktop": "provider",
        "desktop_sddl": (
            f"D:P(A;;GA;;;{user_sid})(A;;0x{0x0001 | 0x0040:x};;;{RESTRICTED_SID})"
        ),
        "lp_desktop": f"{station}\\provider",
        "creation_flags": DETACHED_PROCESS | CREATE_NO_WINDOW,
    }


def candidate_c_refusals(
    token: dict, desktop: dict, *, user_sid: str, run_name: str
) -> list[str]:
    """Admit ONLY the exact canonical (c) plan (empty list = admitted). The
    token AND the window station/desktop are compared WHOLE against the plan
    ``candidate_c_token``/``candidate_c_desktop`` issue for this user and run:
    any appended, removed or reordered ACE, SID, right or field refuses (Codex
    receipt codex-c2-win-candidate-c-policy-admission-counter: a blacklist
    admitted a World ACE, a Users GA on the desktop and an empty default DACL).

    NOT A PEER-ISOLATION CLAIM: the default DACL and the station/desktop grant
    the USER SID, which same-user peers share, so provider-created sections,
    events and IOCPs and the desktop's DACL are not shown to be protected from
    peer interference (native controls or mediation OPEN)."""
    reasons = []
    expected_token = candidate_c_token(user_sid)
    expected_desktop = candidate_c_desktop(run_name, user_sid)
    if type(token) is not dict or token != expected_token:
        fields = sorted(
            set(expected_token) | set(token if isinstance(token, dict) else {})
        )
        reasons += [
            f"token.{k} is not the canonical (c) value"
            for k in fields
            if not isinstance(token, dict) or token.get(k) != expected_token.get(k)
        ]
    if type(desktop) is not dict or desktop != expected_desktop:
        fields = sorted(
            set(expected_desktop) | set(desktop if isinstance(desktop, dict) else {})
        )
        reasons += [
            f"desktop.{k} is not the canonical (c) value"
            for k in fields
            if not isinstance(desktop, dict)
            or desktop.get(k) != expected_desktop.get(k)
        ]
    return reasons or (
        []
        if token == expected_token and desktop == expected_desktop
        else ["not canonical"]
    )


def classify_w12(winerror) -> str:
    """Only winerror 5 is a policy DENIAL; success is ALLOWED; anything else
    is an ERROR (never counted as a denial)."""
    if winerror is None or winerror == 0:
        return "allowed"
    return "denied" if winerror == 5 else "error"


def w12_verdict(rows: dict) -> str:
    """QUALIFYING only when every negative is denied and every positive allowed.
    UNQUALIFIED until produced natively on an aligned windows-11."""
    missing = [k for k in W12_NEGATIVES + W12_POSITIVES if k not in rows]
    if missing:
        return "INCOMPLETE"
    if any(classify_w12(rows[k]) != "denied" for k in W12_NEGATIVES):
        return "FAIL-NEGATIVE"
    if any(classify_w12(rows[k]) != "allowed" for k in W12_POSITIVES):
        return "FAIL-POSITIVE"
    return "CANDIDATE-C-CONTROLS-HELD"


# ---------------------------------------------------------------------------
# Broker-owned output objects (the designed Windows output-authenticity
# mechanism, ADR 0082 §12). UNQUALIFIED and NOT WIRED into any production
# entry: require_windows_support still refuses typed. What exists: the broker
# CREATES each output name itself (CREATE_NEW) and HOLDS the creating handle
# sharing READ only, so every other write open fails with a sharing violation
# whatever the DACL; the file DACL is protected (OWNER RIGHTS and the user get
# read only); the provider's ONLY write handles are DuplicateHandle copies (the
# Windows analogue of ADDFD); the broker reads back through its held handle.
# What does NOT exist: the NT-debugger mediation that maps the provider's
# by-path opens of these names onto the duplicated handles. Without it the
# UNMODIFIED provider opens its outputs by path and is itself denied.

OUTPUT_NAMES = (
    "codegraph.db",
    "codegraph.db-wal",
    "codegraph.db-shm",
    "codegraph.db-journal",
)
OUTPUT_SHARE = FILE_SHARE_READ  # writers excluded by the share mode, not only the DACL
FILE_GENERIC_READ = 0x00120089
FILE_GENERIC_WRITE = 0x00120116
OUTPUT_ACCESS = (
    FILE_GENERIC_READ | FILE_GENERIC_WRITE
)  # no DELETE, no WRITE_DAC/WRITE_OWNER
_DEFAULT_SDDL = object()


def output_object_sddl(user_sid: str) -> str:
    """A PROTECTED file DACL: OWNER RIGHTS (removing the owner's implicit
    READ_CONTROL|WRITE_DAC) and the user SID get generic read only. It governs
    LATER opens; the broker's creating handle keeps the access it requested."""
    mask = f"0x{FILE_GENERIC_READ:x}"
    return f"O:{user_sid}D:P(A;;{mask};;;OW)(A;;{mask};;;{user_sid})"


@dataclass(frozen=True)
class HeldOutput:
    key: str  # the output name
    path: str
    handle: int
    file_id: tuple


def hold_outputs(
    ports: WindowsPorts,
    directory: str,
    names: Iterable[str],
    user_sid: str,
    *,
    share: int = OUTPUT_SHARE,
    sddl=_DEFAULT_SDDL,
) -> tuple[HeldOutput, ...]:
    """Create and hold every output name (reparse-free directory, CREATE_NEW,
    file-id bound). Any failure releases every object already held. ``share``
    and ``sddl`` are parameters ONLY so a native control can widen them; the
    defaults are the design."""
    for component in _components(
        directory
    ):  # every component a plain directory, never a reparse point
        try:
            metadata = ports.lstat(component)
        except OSError as exc:
            _refuse(
                UNAVAILABLE,
                "a Windows broker output directory is unavailable: "
                f"{component} ({exc})",
            )
        if stat_is_link_or_reparse(metadata) or not stat.S_ISDIR(metadata.st_mode):
            _refuse(
                UNAVAILABLE,
                "a Windows broker output directory is not a plain directory: "
                f"{component}",
            )
    descriptor = output_object_sddl(user_sid) if sddl is _DEFAULT_SDDL else sddl
    held: list[HeldOutput] = []
    try:
        for name in names:
            if (
                os.sep in name
                or (os.altsep and os.altsep in name)
                or name in ("", ".", "..")
            ):
                _refuse(UNAVAILABLE, f"an output name is not one plain name: {name!r}")
            path = os.path.join(directory, name)
            handle, identity = ports.create_output(path, share, descriptor)
            held.append(HeldOutput(name, path, handle, identity))
            if ports.file_id(handle) != identity:
                _refuse(UNAVAILABLE, f"a Windows broker output was substituted: {path}")
        return tuple(held)
    except BaseException:
        for item in held:
            ports.close(item.handle)
        raise


def grant_outputs(
    ports: WindowsPorts, process: int, outputs: Iterable[HeldOutput]
) -> dict[str, int]:
    """Duplicate each held object into the (suspended) provider with
    ``OUTPUT_ACCESS`` only: the provider's handles are exactly these."""
    return {
        item.key: ports.duplicate_into(process, item.handle, OUTPUT_ACCESS)
        for item in outputs
    }


def read_output(ports: WindowsPorts, item: HeldOutput, limit: int) -> bytes:
    """Read back through the broker's HELD handle (never by path), bounded."""
    if ports.file_id(item.handle) != item.file_id:
        _refuse(UNAVAILABLE, f"a Windows broker output was substituted: {item.path}")
    data = ports.read_held(item.handle, limit + 1)
    if len(data) > limit:
        _refuse(UNAVAILABLE, f"a Windows broker output exceeds its limit: {item.path}")
    return data


class WindowsBroker:
    """Ordering and refusal invariants of one Windows provider run.

    UNQUALIFIED: reachable only through injected ports (unit tests); the
    production entry (``require_windows_support``) refuses before it."""

    def __init__(self, ports: WindowsPorts, plan: WindowsLaunchPlan, deadline):
        self.ports, self.plan, self.deadline = ports, plan, deadline
        self.events: list[str] = []

    def run(self) -> dict:
        ports, plan = self.ports, self.plan
        if (
            plan.job_limits & FORBIDDEN_JOB_LIMITS
            or not plan.job_limits & JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        ):
            _refuse(
                UNAVAILABLE,
                "the Windows job plan permits breakaway or survives its owner",
            )
        if set(plan.inherited) != set(plan.inherited[:3]) | {
            item.handle for item in plan.inputs
        }:
            _refuse(
                UNAVAILABLE,
                "the Windows inherited-handle list is not the exact allowlist",
            )
        restricting = plan.token.get("restricting") or []
        if len(restricting) != 3 or tuple(restricting) != restricting_sids(
            restricting[-1]
        ):
            _refuse(
                UNAVAILABLE,
                "the Windows token plan lacks the exact restricting SID set",
            )
        self.deadline.require("windows launch")
        job, port = ports.create_job(
            plan.job_limits, plan.ui_limits, plan.active_process_limit
        )
        self.events.append("job")
        process = thread = token = None
        try:
            token = ports.restricted_token(plan.token)
            self.events.append("token")
            process, thread = ports.create_suspended(plan, token)
            self.events.append("suspended")
            try:
                ports.assign(job, process)  # BEFORE the first instruction runs
            except BaseException:
                # CloseHandle does NOT terminate a process: an unassigned,
                # suspended child outside the job is terminated explicitly and
                # its exit witnessed before the error propagates.
                ports.terminate_process(process)
                self.events.append("terminated-unassigned")
                if not ports.wait_process(
                    process, max(1, self.deadline.remaining_ms())
                ):
                    self.events.append("unassigned-exit-unwitnessed")
                else:
                    self.events.append("unassigned-exit-witnessed")
                raise
            self.events.append("assigned")
            try:
                ports.resume(thread)
            except BaseException:
                ports.terminate_job(job)
                self.events.append("terminated-job")
                raise
            self.events.append("resumed")
            witnessed = False
            while not witnessed:
                if self.deadline.expired():
                    ports.terminate_job(job)
                    _refuse(
                        DEADLINE_EXPIRED,
                        "the Windows provider outlived the original deadline",
                    )
                message = ports.wait_job_message(port, self.deadline.remaining_ms())
                witnessed = message == JOB_OBJECT_MSG_ACTIVE_PROCESS_ZERO
            self.events.append("active-zero")
            for item in plan.inputs:  # custody held through the whole run
                if ports.file_id(item.handle) != item.file_id:
                    _refuse(
                        UNAVAILABLE,
                        f"a held Windows input changed identity: {item.key}",
                    )
            # The OPEN positive: a same-user peer could have written the
            # by-path output store during the run. Never read or accept it.
            _refuse(
                UNAVAILABLE,
                "Windows output authenticity against a same-user peer is unresolved "
                "(ADR 0082 §12); the output is never read (open release blocker)",
            )
        finally:
            for handle in (thread, process, token, port, job):
                if handle is not None:
                    ports.close(handle)
            for item in plan.inputs:
                ports.close(item.handle)
        raise AssertionError("unreachable")  # pragma: no cover


def win32_structures(c):
    """The SDK structures as typed ctypes ``Structure``s with EXPLICIT widths
    (DWORD/BOOL 32-bit, HANDLE/pointers/SIZE_T pointer-sized), so the x64
    layout is checkable on any 64-bit host (Codex counter
    codex-c2-win32-backend-buffer-and-cleanup-counter: raw offsets put
    ActiveProcessLimit at 24, which is MinimumWorkingSetSize)."""
    DWORD, BOOL, WORD, LPVOID, HANDLE = (
        c.c_uint32,
        c.c_int32,
        c.c_uint16,
        c.c_void_p,
        c.c_void_p,
    )
    LARGE_INTEGER, LPWSTR = c.c_int64, c.c_wchar_p

    class SECURITY_ATTRIBUTES(c.Structure):
        _fields_ = [
            ("nLength", DWORD),
            ("lpSecurityDescriptor", LPVOID),
            ("bInheritHandle", BOOL),
        ]

    class JOBOBJECT_BASIC_LIMIT_INFORMATION(c.Structure):
        _fields_ = [
            ("PerProcessUserTimeLimit", LARGE_INTEGER),
            ("PerJobUserTimeLimit", LARGE_INTEGER),
            ("LimitFlags", DWORD),
            ("MinimumWorkingSetSize", c.c_size_t),
            ("MaximumWorkingSetSize", c.c_size_t),
            ("ActiveProcessLimit", DWORD),
            ("Affinity", c.c_size_t),
            ("PriorityClass", DWORD),
            ("SchedulingClass", DWORD),
        ]

    class IO_COUNTERS(c.Structure):
        _fields_ = [
            (name, c.c_ulonglong)
            for name in (
                "ReadOperationCount",
                "WriteOperationCount",
                "OtherOperationCount",
                "ReadTransferCount",
                "WriteTransferCount",
                "OtherTransferCount",
            )
        ]

    class JOBOBJECT_EXTENDED_LIMIT_INFORMATION(c.Structure):
        _fields_ = [
            ("BasicLimitInformation", JOBOBJECT_BASIC_LIMIT_INFORMATION),
            ("IoInfo", IO_COUNTERS),
            ("ProcessMemoryLimit", c.c_size_t),
            ("JobMemoryLimit", c.c_size_t),
            ("PeakProcessMemoryUsed", c.c_size_t),
            ("PeakJobMemoryUsed", c.c_size_t),
        ]

    class JOBOBJECT_BASIC_UI_RESTRICTIONS(c.Structure):
        _fields_ = [("UIRestrictionsClass", DWORD)]

    class JOBOBJECT_ASSOCIATE_COMPLETION_PORT(c.Structure):
        _fields_ = [("CompletionKey", LPVOID), ("CompletionPort", HANDLE)]

    class JOBOBJECT_BASIC_ACCOUNTING_INFORMATION(c.Structure):
        _fields_ = [
            ("TotalUserTime", LARGE_INTEGER),
            ("TotalKernelTime", LARGE_INTEGER),
            ("ThisPeriodTotalUserTime", LARGE_INTEGER),
            ("ThisPeriodTotalKernelTime", LARGE_INTEGER),
            ("TotalPageFaultCount", DWORD),
            ("TotalProcesses", DWORD),
            ("ActiveProcesses", DWORD),
            ("TotalTerminatedProcesses", DWORD),
        ]

    class SID_AND_ATTRIBUTES(c.Structure):
        _fields_ = [("Sid", LPVOID), ("Attributes", DWORD)]

    class TOKEN_MANDATORY_LABEL(c.Structure):
        _fields_ = [("Label", SID_AND_ATTRIBUTES)]

    class STARTUPINFOW(c.Structure):
        _fields_ = [
            ("cb", DWORD),
            ("lpReserved", LPWSTR),
            ("lpDesktop", LPWSTR),
            ("lpTitle", LPWSTR),
            ("dwX", DWORD),
            ("dwY", DWORD),
            ("dwXSize", DWORD),
            ("dwYSize", DWORD),
            ("dwXCountChars", DWORD),
            ("dwYCountChars", DWORD),
            ("dwFillAttribute", DWORD),
            ("dwFlags", DWORD),
            ("wShowWindow", WORD),
            ("cbReserved2", WORD),
            ("lpReserved2", LPVOID),
            ("hStdInput", HANDLE),
            ("hStdOutput", HANDLE),
            ("hStdError", HANDLE),
        ]

    class STARTUPINFOEXW(c.Structure):
        _fields_ = [("StartupInfo", STARTUPINFOW), ("lpAttributeList", LPVOID)]

    class PROCESS_INFORMATION(c.Structure):
        _fields_ = [
            ("hProcess", HANDLE),
            ("hThread", HANDLE),
            ("dwProcessId", DWORD),
            ("dwThreadId", DWORD),
        ]

    class FILE_ID_INFO(c.Structure):
        _fields_ = [("VolumeSerialNumber", c.c_ulonglong), ("FileId", c.c_ubyte * 16)]

    class TRUSTEE_W(c.Structure):
        _fields_ = [
            ("pMultipleTrustee", LPVOID),
            ("MultipleTrusteeOperation", c.c_int),
            ("TrusteeForm", c.c_int),
            ("TrusteeType", c.c_int),
            ("ptstrName", LPVOID),
        ]

    class EXPLICIT_ACCESS_W(c.Structure):
        _fields_ = [
            ("grfAccessPermissions", DWORD),
            ("grfAccessMode", c.c_int),
            ("grfInheritance", DWORD),
            ("Trustee", TRUSTEE_W),
        ]

    return type(
        "SDK",
        (),
        {
            k: v
            for k, v in locals().items()
            if isinstance(v, type) and issubclass(v, c.Structure)
        },
    )


_ID_EXTD_NAME_OFFSET = 88  # FILE_ID_EXTD_DIR_INFO.FileName
_ID_EXTD_MINIMUM_RECORD = _ID_EXTD_NAME_OFFSET + 2


def parse_id_extd_directory_info(raw: bytes, volume) -> list[tuple[str, tuple, int]]:
    """Parse a FILE_ID_EXTD_DIR_INFO chain from ONE bounded native buffer, with
    typed checks: every record lies inside the buffer, NextEntryOffset is
    8-aligned, moves forward and leaves room for the record, the name length is
    even, non-zero and inside the record, and the row count never exceeds the
    buffer's record budget. Any violation raises ``OSError`` (refused by the
    caller); nothing is truncated or dropped silently."""
    size = len(raw)
    budget = size // _ID_EXTD_MINIMUM_RECORD
    rows: list[tuple[str, tuple, int]] = []
    offset = 0
    while True:
        if offset % 8 or offset + _ID_EXTD_MINIMUM_RECORD > size:
            raise OSError(1392, f"directory record outside its buffer at {offset}")
        following = int.from_bytes(raw[offset : offset + 4], "little")
        attributes = int.from_bytes(raw[offset + 56 : offset + 60], "little")
        length = int.from_bytes(raw[offset + 60 : offset + 64], "little")
        end = offset + _ID_EXTD_NAME_OFFSET + length
        if length == 0 or length % 2 or end > size:
            raise OSError(
                1392, f"directory record name length {length} invalid at {offset}"
            )
        if following and (following % 8 or following < _ID_EXTD_NAME_OFFSET + length):
            raise OSError(
                1392,
                f"directory record NextEntryOffset {following} invalid at {offset}",
            )
        identity = raw[offset + 72 : offset + 88].hex()
        try:
            name = raw[offset + _ID_EXTD_NAME_OFFSET : end].decode("utf-16-le")
        except UnicodeDecodeError as exc:
            raise OSError(
                1392, f"directory record name is not UTF-16 at {offset}"
            ) from exc
        rows.append((name, (volume, identity), attributes))
        if len(rows) > budget:
            raise OSError(1392, "directory records exceed the buffer's record budget")
        if not following:
            return rows
        offset += following


class Win32Ports:  # pragma: no cover - Windows only
    """The real Win32 boundary for ``WindowsBroker`` (ctypes, loaded lazily so
    this module imports everywhere). Every API has declared ``argtypes`` and
    ``restype`` (pointer-sized HANDLEs are never truncated to C int), every
    structure is a typed ctypes ``Structure`` matching the SDK layout, and every
    partial acquisition is released on failure. NOT QUALIFIED: native runs are
    qualification evidence only; the production entry still refuses typed."""

    GENERIC_READ = 0x80000000
    OPEN_EXISTING = 3
    FILE_FLAG_OPEN_REPARSE_POINT = 0x00200000
    TOKEN_ALL_ACCESS = 0xF01FF
    TOKEN_QUERY = 0x0008
    TOKEN_USER = 1
    TOKEN_GROUPS = 2
    READ_CONTROL = 0x00020000
    WRITE_DAC = 0x00040000
    SE_FILE_OBJECT = 1
    DACL_SECURITY_INFORMATION = 0x4
    GRANT_ACCESS = 1
    NO_INHERITANCE = 0
    TRUSTEE_IS_SID = 0
    TRUSTEE_IS_WELL_KNOWN_GROUP = 5
    TOKEN_INTEGRITY_LEVEL = 25
    SE_GROUP_INTEGRITY = 0x20
    JOB_BASIC_ACCOUNTING = 1
    JOB_UI_RESTRICTIONS = 4
    JOB_COMPLETION_PORT = 7
    JOB_EXTENDED_LIMITS = 9
    FILE_ID_INFO = 18
    HANDLE_LIST = 0x00020002
    HANDLE_FLAG_INHERIT = 0x1
    CREATE_UNICODE_ENVIRONMENT = 0x00000400
    STARTF_USESTDHANDLES = 0x100
    SDDL_REVISION_1 = 1
    WAIT_OBJECT_0 = 0
    WAIT_FAILED = 0xFFFFFFFF

    def __init__(self, kernel32=None, advapi32=None, user32=None):
        import ctypes

        c = self.c = ctypes
        HANDLE, BOOL, DWORD, LPVOID = c.c_void_p, c.c_int32, c.c_uint32, c.c_void_p
        LPCWSTR = LPWSTR = c.c_wchar_p
        self.INVALID_HANDLE_VALUE = c.c_void_p(-1).value  # pointer-sized -1
        self.S = win32_structures(c)
        S = self.S
        (
            SECURITY_ATTRIBUTES,
            SID_AND_ATTRIBUTES,
            STARTUPINFOEXW,
            PROCESS_INFORMATION,
        ) = (
            S.SECURITY_ATTRIBUTES,
            S.SID_AND_ATTRIBUTES,
            S.STARTUPINFOEXW,
            S.PROCESS_INFORMATION,
        )
        k32 = (
            kernel32
            if kernel32 is not None
            else c.WinDLL("kernel32", use_last_error=True)
        )
        adv = (
            advapi32
            if advapi32 is not None
            else c.WinDLL("advapi32", use_last_error=True)
        )
        self.declared = {}
        P = c.POINTER

        def declare(dll, name, restype, *argtypes):
            function = getattr(dll, name)
            function.restype, function.argtypes = restype, list(argtypes)
            self.declared[name] = function
            return function

        self.GetCurrentProcess = declare(k32, "GetCurrentProcess", HANDLE)
        self.CloseHandle = declare(k32, "CloseHandle", BOOL, HANDLE)
        self.LocalFree = declare(k32, "LocalFree", LPVOID, LPVOID)
        self.CreateFileW = declare(
            k32,
            "CreateFileW",
            HANDLE,
            LPCWSTR,
            DWORD,
            DWORD,
            P(SECURITY_ATTRIBUTES),
            DWORD,
            DWORD,
            HANDLE,
        )
        self.GetFileInformationByHandleEx = declare(
            k32, "GetFileInformationByHandleEx", BOOL, HANDLE, c.c_int, LPVOID, DWORD
        )
        self.SetHandleInformation = declare(
            k32, "SetHandleInformation", BOOL, HANDLE, DWORD, DWORD
        )
        self.CreateJobObjectW = declare(
            k32, "CreateJobObjectW", HANDLE, P(SECURITY_ATTRIBUTES), LPCWSTR
        )
        self.SetInformationJobObject = declare(
            k32, "SetInformationJobObject", BOOL, HANDLE, c.c_int, LPVOID, DWORD
        )
        self.QueryInformationJobObject = declare(
            k32,
            "QueryInformationJobObject",
            BOOL,
            HANDLE,
            c.c_int,
            LPVOID,
            DWORD,
            P(DWORD),
        )
        self.CreateIoCompletionPort = declare(
            k32, "CreateIoCompletionPort", HANDLE, HANDLE, HANDLE, c.c_size_t, DWORD
        )
        self.GetQueuedCompletionStatus = declare(
            k32,
            "GetQueuedCompletionStatus",
            BOOL,
            HANDLE,
            P(DWORD),
            P(c.c_size_t),
            P(LPVOID),
            DWORD,
        )
        self.AssignProcessToJobObject = declare(
            k32, "AssignProcessToJobObject", BOOL, HANDLE, HANDLE
        )
        self.TerminateJobObject = declare(
            k32, "TerminateJobObject", BOOL, HANDLE, c.c_uint32
        )
        self.TerminateProcess = declare(
            k32, "TerminateProcess", BOOL, HANDLE, c.c_uint32
        )
        self.WaitForSingleObject = declare(
            k32, "WaitForSingleObject", DWORD, HANDLE, DWORD
        )
        self.GetExitCodeProcess = declare(
            k32, "GetExitCodeProcess", BOOL, HANDLE, P(DWORD)
        )
        self.ResumeThread = declare(k32, "ResumeThread", DWORD, HANDLE)
        self.InitializeProcThreadAttributeList = declare(
            k32,
            "InitializeProcThreadAttributeList",
            BOOL,
            LPVOID,
            DWORD,
            DWORD,
            P(c.c_size_t),
        )
        self.UpdateProcThreadAttribute = declare(
            k32,
            "UpdateProcThreadAttribute",
            BOOL,
            LPVOID,
            DWORD,
            c.c_size_t,
            LPVOID,
            c.c_size_t,
            LPVOID,
            P(c.c_size_t),
        )
        self.DeleteProcThreadAttributeList = declare(
            k32, "DeleteProcThreadAttributeList", None, LPVOID
        )
        self.OpenProcessToken = declare(
            adv, "OpenProcessToken", BOOL, HANDLE, DWORD, P(HANDLE)
        )
        self.GetTokenInformation = declare(
            adv, "GetTokenInformation", BOOL, HANDLE, c.c_int, LPVOID, DWORD, P(DWORD)
        )
        self.SetTokenInformation = declare(
            adv, "SetTokenInformation", BOOL, HANDLE, c.c_int, LPVOID, DWORD
        )
        self.ConvertSidToStringSidW = declare(
            adv, "ConvertSidToStringSidW", BOOL, LPVOID, P(LPWSTR)
        )
        self.ConvertStringSidToSidW = declare(
            adv, "ConvertStringSidToSidW", BOOL, LPCWSTR, P(LPVOID)
        )
        self.GetLengthSid = declare(adv, "GetLengthSid", DWORD, LPVOID)
        self.GetSecurityInfo = declare(
            adv,
            "GetSecurityInfo",
            DWORD,
            HANDLE,
            c.c_int,
            DWORD,
            P(LPVOID),
            P(LPVOID),
            P(LPVOID),
            P(LPVOID),
            P(LPVOID),
        )
        self.SetSecurityInfo = declare(
            adv,
            "SetSecurityInfo",
            DWORD,
            HANDLE,
            c.c_int,
            DWORD,
            LPVOID,
            LPVOID,
            LPVOID,
            LPVOID,
        )
        self.SetEntriesInAclW = declare(
            adv,
            "SetEntriesInAclW",
            DWORD,
            c.c_ulong,
            P(S.EXPLICIT_ACCESS_W),
            LPVOID,
            P(LPVOID),
        )
        self.CreateRestrictedToken = declare(
            adv,
            "CreateRestrictedToken",
            BOOL,
            HANDLE,
            DWORD,
            DWORD,
            P(SID_AND_ATTRIBUTES),
            DWORD,
            LPVOID,
            DWORD,
            P(SID_AND_ATTRIBUTES),
            P(HANDLE),
        )
        self.ConvertStringSecurityDescriptorToSecurityDescriptorW = declare(
            adv,
            "ConvertStringSecurityDescriptorToSecurityDescriptorW",
            BOOL,
            LPCWSTR,
            DWORD,
            P(LPVOID),
            P(c.c_ulong),
        )
        self.DuplicateHandle = declare(
            k32,
            "DuplicateHandle",
            BOOL,
            HANDLE,
            HANDLE,
            HANDLE,
            P(HANDLE),
            DWORD,
            BOOL,
            DWORD,
        )
        self.ReadFile = declare(
            k32, "ReadFile", BOOL, HANDLE, LPVOID, DWORD, P(DWORD), LPVOID
        )
        self.SetFilePointerEx = declare(
            k32, "SetFilePointerEx", BOOL, HANDLE, c.c_int64, P(c.c_int64), DWORD
        )
        self.CreateProcessAsUserW = declare(
            adv,
            "CreateProcessAsUserW",
            BOOL,
            HANDLE,
            LPCWSTR,
            LPWSTR,
            P(SECURITY_ATTRIBUTES),
            P(SECURITY_ATTRIBUTES),
            BOOL,
            DWORD,
            LPVOID,
            LPCWSTR,
            P(STARTUPINFOEXW),
            P(PROCESS_INFORMATION),
        )
        self.SetKernelObjectSecurity = declare(
            adv, "SetKernelObjectSecurity", BOOL, HANDLE, DWORD, LPVOID
        )
        self.GetKernelObjectSecurity = declare(
            adv, "GetKernelObjectSecurity", BOOL, HANDLE, DWORD, LPVOID, DWORD, P(DWORD)
        )
        self.GetSecurityDescriptorDacl = declare(
            adv, "GetSecurityDescriptorDacl", BOOL, LPVOID, P(BOOL), P(LPVOID), P(BOOL)
        )
        self.GetSecurityDescriptorControl = declare(
            adv, "GetSecurityDescriptorControl", BOOL, LPVOID, P(c.c_uint16), P(DWORD)
        )
        self._user32_dll = (
            user32  # loaded lazily: only the c2 private desktop needs user32
        )

    # ------------------------------------------------------------- helpers
    def _fail(self, what: str):
        code = getattr(self.c, "get_last_error", lambda: 0)()
        raise OSError(code, f"{what} failed (Win32 error {code})")

    def _check(self, result, what: str):
        if not result:
            self._fail(what)
        return result

    def _handle(self, handle, what: str) -> int:
        value = handle if isinstance(handle, int) else getattr(handle, "value", handle)
        if value in (None, 0, self.INVALID_HANDLE_VALUE):
            self._fail(what)
        return value

    def _sid(self, text: str):
        sid = self.c.c_void_p()
        self._check(
            self.ConvertStringSidToSidW(text, self.c.byref(sid)),
            f"ConvertStringSidToSidW({text})",
        )
        return sid

    # ------------------------------------------------------------- ports
    def user_sid(self) -> str:
        c = self.c
        token = c.c_void_p()
        self._check(
            self.OpenProcessToken(
                self.GetCurrentProcess(), self.TOKEN_QUERY, c.byref(token)
            ),
            "OpenProcessToken",
        )
        try:
            size = c.c_uint32()
            self.GetTokenInformation(token, self.TOKEN_USER, None, 0, c.byref(size))
            buffer = c.create_string_buffer(size.value)
            self._check(
                self.GetTokenInformation(
                    token, self.TOKEN_USER, buffer, size, c.byref(size)
                ),
                "GetTokenInformation",
            )
            user = c.cast(buffer, c.POINTER(self.S.SID_AND_ATTRIBUTES)).contents
            text = c.c_wchar_p()
            self._check(
                self.ConvertSidToStringSidW(user.Sid, c.byref(text)),
                "ConvertSidToStringSidW",
            )
            try:
                return text.value
            finally:
                self.LocalFree(c.cast(text, c.c_void_p))
        finally:
            self.CloseHandle(token)

    def logon_sid(self) -> str:
        """The logon SID of this process's token (the TOKEN_GROUPS entry
        carrying SE_GROUP_LOGON_ID); exactly one is required."""
        c = self.c
        token = c.c_void_p()
        self._check(
            self.OpenProcessToken(
                self.GetCurrentProcess(), self.TOKEN_QUERY, c.byref(token)
            ),
            "OpenProcessToken",
        )
        try:
            size = c.c_uint32()
            self.GetTokenInformation(token, self.TOKEN_GROUPS, None, 0, c.byref(size))
            buffer = c.create_string_buffer(size.value)
            self._check(
                self.GetTokenInformation(
                    token, self.TOKEN_GROUPS, buffer, size, c.byref(size)
                ),
                "GetTokenInformation(groups)",
            )
            count = c.c_uint32.from_buffer(buffer).value
            offset = c.sizeof(
                c.c_void_p
            )  # TOKEN_GROUPS.Groups follows GroupCount at pointer alignment
            entry = c.sizeof(self.S.SID_AND_ATTRIBUTES)
            if offset + count * entry > len(buffer):
                raise OSError(122, "TOKEN_GROUPS larger than its buffer")
            found = []
            for index in range(count):
                group = self.S.SID_AND_ATTRIBUTES.from_buffer(
                    buffer, offset + index * entry
                )
                if group.Attributes & SE_GROUP_LOGON_ID == SE_GROUP_LOGON_ID:
                    text = c.c_wchar_p()
                    self._check(
                        self.ConvertSidToStringSidW(group.Sid, c.byref(text)),
                        "ConvertSidToStringSidW",
                    )
                    try:
                        found.append(text.value)
                    finally:
                        self.LocalFree(c.cast(text, c.c_void_p))
            if len(found) != 1:
                raise OSError(
                    1312, f"expected exactly one logon SID, found {len(found)}"
                )
            return found[0]
        finally:
            self.CloseHandle(token)

    def grant_restricted(self, path: str, expected) -> None:
        """Add ONE non-inherited ACE granting RESTRICTED (S-1-5-12) read on
        ONE held input file, by handle. The node is opened by path with
        READ_CONTROL|WRITE_DAC only (no data access, so the broker's share-READ
        hold is not disturbed), reparse points are not followed, and it must be
        the HELD input (same file id) or the grant refuses before any change."""
        c = self.c
        handle = self._handle(
            self.CreateFileW(
                path,
                self.READ_CONTROL | self.WRITE_DAC,
                FILE_SHARE_READ,
                None,
                self.OPEN_EXISTING,
                self.FILE_FLAG_OPEN_REPARSE_POINT,
                None,
            ),
            f"CreateFileW(WRITE_DAC {path})",
        )
        sid = descriptor = acl = None
        try:
            if self.file_id(handle) != expected:
                raise OSError(1, f"the ACE target is not the held input: {path}")
            sid = self._sid(RESTRICTED_SID)
            old, descriptor = c.c_void_p(), c.c_void_p()
            status = self.GetSecurityInfo(
                handle,
                self.SE_FILE_OBJECT,
                self.DACL_SECURITY_INFORMATION,
                None,
                None,
                c.byref(old),
                None,
                c.byref(descriptor),
            )
            if status:
                raise OSError(status, f"GetSecurityInfo({path})")
            access = self.S.EXPLICIT_ACCESS_W()
            access.grfAccessPermissions = FILE_GENERIC_READ
            access.grfAccessMode = self.GRANT_ACCESS
            access.grfInheritance = self.NO_INHERITANCE
            access.Trustee.TrusteeForm, access.Trustee.TrusteeType = (
                self.TRUSTEE_IS_SID,
                self.TRUSTEE_IS_WELL_KNOWN_GROUP,
            )
            access.Trustee.ptstrName = sid.value
            acl = c.c_void_p()
            status = self.SetEntriesInAclW(1, c.byref(access), old, c.byref(acl))
            if status:
                raise OSError(status, f"SetEntriesInAclW({path})")
            status = self.SetSecurityInfo(
                handle,
                self.SE_FILE_OBJECT,
                self.DACL_SECURITY_INFORMATION,
                None,
                None,
                acl,
                None,
            )
            if status:
                raise OSError(status, f"SetSecurityInfo({path})")
        finally:
            for pointer in (acl, descriptor, sid):
                if pointer is not None and pointer.value:
                    self.LocalFree(pointer)
            self.CloseHandle(handle)

    # ------------------------------------------- bundle custody (NEVER EXECUTED)
    FILE_CREATE = 2
    FILE_DIRECTORY_FILE = 0x1
    FILE_NON_DIRECTORY_FILE = 0x40
    FILE_SYNCHRONOUS_IO_NONALERT = 0x20
    FILE_OPEN_REPARSE_POINT_OPTION = 0x00200000
    OBJ_CASE_INSENSITIVE = 0x40
    FILE_LIST_DIRECTORY = 0x1
    FILE_TRAVERSE = 0x20
    FILE_READ_ATTRIBUTES = 0x80
    SYNCHRONIZE_ACCESS = 0x00100000
    FILE_ATTRIBUTE_TAG_INFO = 9
    FILE_ID_EXTD_DIRECTORY_INFO = 19
    FILE_ID_EXTD_DIRECTORY_RESTART_INFO = 20
    ERROR_NO_MORE_FILES = 18
    REVOKE_ACCESS = 4

    def _nt(self):
        """ntdll is loaded lazily (fake-DLL unit tests never reach it)."""
        if getattr(self, "_ntdll", None) is None:
            c = self.c
            nt = c.WinDLL("ntdll")
            self.NtCreateFile = nt.NtCreateFile
            self.NtCreateFile.restype = c.c_int32
            self.NtCreateFile.argtypes = [
                c.POINTER(c.c_void_p),
                c.c_uint32,
                c.c_void_p,
                c.c_void_p,
                c.c_void_p,
                c.c_uint32,
                c.c_uint32,
                c.c_uint32,
                c.c_uint32,
                c.c_void_p,
                c.c_uint32,
            ]
            self.RtlNtStatusToDosError = nt.RtlNtStatusToDosError
            self.RtlNtStatusToDosError.restype, self.RtlNtStatusToDosError.argtypes = (
                c.c_uint32,
                [c.c_int32],
            )
            k32 = c.WinDLL("kernel32", use_last_error=True)
            self.WriteFile = k32.WriteFile
            self.WriteFile.restype = c.c_int32
            self.WriteFile.argtypes = [
                c.c_void_p,
                c.c_void_p,
                c.c_uint32,
                c.POINTER(c.c_uint32),
                c.c_void_p,
            ]
            self._ntdll = nt
        return self._ntdll

    def _nt_create(
        self,
        root,
        name: str,
        *,
        directory: bool,
        sddl: str,
        access=None,
        share=FILE_SHARE_READ,
    ) -> int:
        """CREATE_NEW one node RELATIVE to ``root`` (or an absolute NT path when
        ``root`` is None), reparse points never followed, share READ only (no
        DELETE sharing: the held node cannot be renamed or deleted), with a
        protected DACL, and WRITE_DAC on the creating handle."""
        c = self.c
        self._nt()

        class UNICODE_STRING(c.Structure):
            _fields_ = [
                ("Length", c.c_uint16),
                ("MaximumLength", c.c_uint16),
                ("Buffer", c.c_wchar_p),
            ]

        class OBJECT_ATTRIBUTES(c.Structure):
            _fields_ = [
                ("Length", c.c_uint32),
                ("RootDirectory", c.c_void_p),
                ("ObjectName", c.POINTER(UNICODE_STRING)),
                ("Attributes", c.c_uint32),
                ("SecurityDescriptor", c.c_void_p),
                ("SecurityQualityOfService", c.c_void_p),
            ]

        class IO_STATUS_BLOCK(c.Structure):
            _fields_ = [("Status", c.c_void_p), ("Information", c.c_size_t)]

        buffer = c.create_unicode_buffer(name)
        text = UNICODE_STRING(
            len(name) * 2, len(name) * 2 + 2, c.cast(buffer, c.c_wchar_p)
        )
        descriptor = c.c_void_p()
        self._check(
            self.ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl, self.SDDL_REVISION_1, c.byref(descriptor), None
            ),
            "ConvertStringSecurityDescriptorToSecurityDescriptorW",
        )
        try:
            attributes = OBJECT_ATTRIBUTES(
                c.sizeof(OBJECT_ATTRIBUTES),
                root,
                c.pointer(text),
                self.OBJ_CASE_INSENSITIVE,
                descriptor,
                None,
            )
            if access is None:
                access = (
                    self.READ_CONTROL
                    | self.WRITE_DAC
                    | self.SYNCHRONIZE_ACCESS
                    | self.FILE_READ_ATTRIBUTES
                )
                access |= (
                    (self.FILE_LIST_DIRECTORY | self.FILE_TRAVERSE)
                    if directory
                    else (self.GENERIC_READ | 0x40000000)
                )
            options = (
                self.FILE_SYNCHRONOUS_IO_NONALERT | self.FILE_OPEN_REPARSE_POINT_OPTION
            )
            options |= (
                self.FILE_DIRECTORY_FILE if directory else self.FILE_NON_DIRECTORY_FILE
            )
            handle, status_block = c.c_void_p(), IO_STATUS_BLOCK()
            status = self.NtCreateFile(
                c.byref(handle),
                access,
                c.byref(attributes),
                c.byref(status_block),
                None,
                0,
                share,
                self.FILE_CREATE,
                options,
                None,
                0,
            )
            if status < 0:
                code = self.RtlNtStatusToDosError(status)
                raise OSError(
                    code, f"NtCreateFile({name}) NTSTATUS {status & 0xFFFFFFFF:#x}"
                )
            return self._handle(handle, f"NtCreateFile({name})")
        finally:
            self.LocalFree(descriptor)

    def _created(self, handle: int) -> tuple[int, tuple]:
        try:
            identity, attributes = self.entry_info(handle)
            if attributes & FILE_ATTRIBUTE_REPARSE_POINT:
                raise OSError(4390, "a created bundle node is a reparse point")
            return handle, identity
        except BaseException:
            self.CloseHandle(handle)
            raise

    def create_stage_directory(self, parent: str, name: str, sddl: str):
        path = "\\??\\" + os.path.join(os.path.abspath(parent), name)
        return self._created(self._nt_create(None, path, directory=True, sddl=sddl))

    def create_directory_at(self, parent: int, name: str, sddl: str):
        return self._created(self._nt_create(parent, name, directory=True, sddl=sddl))

    def create_file_at(self, parent: int, name: str, data: bytes, sddl: str):
        """FILE_CREATE the file holding ONLY its SECURITY hold
        (``BUNDLE_FILE_SECURITY``: no data
                access, so no share record), then open the WRITER relative to
                the held parent with share
                READ only (``BUNDLE_FILE_WRITER``: success proves no other
                writer exists at that moment),
                bound to the created id; write every byte, set EOF to the
                exact length, read back and
                compare. The writer is kept until ``seal_file``. Returns the
                security hold. NEVER EXECUTED.
                Residual (stated): between the create and the writer's open,
                ``sddl`` lets the user write,
                so a peer could write the default stream (fully overwritten,
                EOF set and read back) or a
                named stream (2c refuses every stream path); a native control
                is owed."""
        import hashlib

        c = self.c
        security, identity = self._created(
            self._nt_create(
                parent,
                name,
                directory=False,
                sddl=sddl,
                access=BUNDLE_FILE_SECURITY[0],
                share=BUNDLE_FILE_SECURITY[1],
            )
        )
        writer = None
        try:
            writer = self._nt_open(
                parent,
                name,
                BUNDLE_FILE_WRITER[0],
                BUNDLE_FILE_WRITER[1],
                directory=False,
            )
            if self.file_id(writer) != identity:
                raise OSError(1, f"the bundle writer is not the created file: {name}")
            view, written = memoryview(data), c.c_uint32()
            while view:
                chunk = bytes(view[: 1 << 20])
                self._check(
                    self.WriteFile(writer, chunk, len(chunk), c.byref(written), None),
                    "WriteFile",
                )
                if written.value == 0:
                    raise OSError(29, "WriteFile wrote nothing")
                view = view[written.value :]
            end = c.c_int64(len(data))
            self._check(
                self._set_information_by_handle()(writer, 6, c.byref(end), 8),
                "SetFileInformationByHandle(EOF)",
            )
            if (
                hashlib.sha256(self.read_held(writer, len(data) + 1)).digest()
                != hashlib.sha256(data).digest()
            ):
                raise OSError(1, f"the bundle file did not read back exactly: {name}")
            self.__dict__.setdefault("_writers", {})[security] = writer
            return security, identity
        except BaseException:
            if writer is not None:
                self.CloseHandle(writer)
            self.CloseHandle(security)
            raise

    def entry_info(self, handle: int):
        c = self.c
        tag = (c.c_uint32 * 2)()  # FILE_ATTRIBUTE_TAG_INFO: FileAttributes, ReparseTag
        self._check(
            self.GetFileInformationByHandleEx(
                handle, self.FILE_ATTRIBUTE_TAG_INFO, tag, c.sizeof(tag)
            ),
            "GetFileInformationByHandleEx(tag)",
        )
        return self.file_id(handle), tag[0]

    DIRECTORY_BUFFER_BYTES = 64 * 1024

    def _native_directory_batch(self, directory: int, restart: bool):
        """ONE native FILE_ID_EXTD_DIR_INFO call into a bounded byte buffer; the
        native API takes a byte length, not a row count, so it may return more
        rows than any policy batch. Returns parsed rows, or None at the end."""
        c = self.c
        volume = self.file_id(directory)[0]
        buffer = c.create_string_buffer(self.DIRECTORY_BUFFER_BYTES)
        kind = (
            self.FILE_ID_EXTD_DIRECTORY_RESTART_INFO
            if restart
            else self.FILE_ID_EXTD_DIRECTORY_INFO
        )
        if not self.GetFileInformationByHandleEx(directory, kind, buffer, len(buffer)):
            code = c.get_last_error()
            if code == self.ERROR_NO_MORE_FILES:
                return None
            raise OSError(code, "GetFileInformationByHandleEx(directory)")
        return parse_id_extd_directory_info(buffer.raw, volume)

    def enumerate_batch(self, directory: int, restart: bool, limit: int):
        """At most ``limit`` rows of a HELD directory handle: (name, (volume
        serial, 128-bit file id), attributes). Rows a native call returned
        beyond ``limit`` are KEPT for the next call (never dropped, and the
        native cursor is never restarted to recover them)."""
        if limit <= 0:
            raise ValueError("the enumeration batch must be positive")
        queues = self.__dict__.setdefault("_directory_queues", {})
        if restart:
            queues[directory] = {"rows": [], "native_restart": True, "end": False}
        state = queues.get(directory)
        if state is None:
            raise OSError(22, "enumeration continued without a restart")
        if not state["rows"] and not state["end"]:
            rows = self._native_directory_batch(directory, state["native_restart"])
            state["native_restart"] = False
            if rows is None:
                state["end"] = True
            else:
                state["rows"].extend(rows)
        taken, state["rows"] = state["rows"][:limit], state["rows"][limit:]
        return taken

    def _restricted_ace(self, handle: int, expected, mode: int) -> None:
        c = self.c
        if self.file_id(handle) != expected:
            raise OSError(1, "the ACE target is not the held bundle entry")
        sid = self._sid(RESTRICTED_SID)
        old, descriptor, acl = c.c_void_p(), c.c_void_p(), c.c_void_p()
        try:
            status = self.GetSecurityInfo(
                handle,
                self.SE_FILE_OBJECT,
                self.DACL_SECURITY_INFORMATION,
                None,
                None,
                c.byref(old),
                None,
                c.byref(descriptor),
            )
            if status:
                raise OSError(status, "GetSecurityInfo(bundle)")
            access = self.S.EXPLICIT_ACCESS_W()
            access.grfAccessPermissions = FILE_GENERIC_READ | (
                self.FILE_TRAVERSE if mode == self.GRANT_ACCESS else 0
            )
            access.grfAccessMode = mode
            access.grfInheritance = self.NO_INHERITANCE
            access.Trustee.TrusteeForm, access.Trustee.TrusteeType = (
                self.TRUSTEE_IS_SID,
                self.TRUSTEE_IS_WELL_KNOWN_GROUP,
            )
            access.Trustee.ptstrName = sid.value
            status = self.SetEntriesInAclW(1, c.byref(access), old, c.byref(acl))
            if status:
                raise OSError(status, "SetEntriesInAclW(bundle)")
            status = self.SetSecurityInfo(
                handle,
                self.SE_FILE_OBJECT,
                self.DACL_SECURITY_INFORMATION,
                None,
                None,
                acl,
                None,
            )
            if status:
                raise OSError(status, "SetSecurityInfo(bundle)")
        finally:
            for pointer in (acl, descriptor, sid):
                if pointer is not None and pointer.value:
                    self.LocalFree(pointer)

    def grant_restricted_by_handle(self, handle: int, expected) -> None:
        """ONE non-inherited RESTRICTED read ACE on a broker-CREATED entry, by
        its creating handle (opened with WRITE_DAC at creation); no path."""
        self._restricted_ace(handle, expected, self.GRANT_ACCESS)

    def revoke_restricted_by_handle(self, handle: int, expected) -> None:
        self._restricted_ace(handle, expected, self.REVOKE_ACCESS)

    FILE_OPEN = 1

    def seal_file(
        self, parent: int, name: str, security: int, expected, sddl: str
    ) -> int:
        """1. set the SEALED DACL (``sddl``: no user write) through the SECURITY
        hold; 2. open the
                READ-ONLY data hold (``BUNDLE_FILE_HOLD``: GENERIC_READ, share
                READ|WRITE, NO DELETE)
                relative to the held parent WHILE THE WRITER IS STILL OPEN,
                bound to ``expected``;
                3. only then close the writer. Custody is continuous and no
                handle asks for DELETE.
                NEVER EXECUTED."""
        c = self.c
        writer = self.__dict__.get("_writers", {}).get(security)
        if writer is None:
            raise OSError(1, f"no writer is held for the bundle file: {name}")
        descriptor, present, dacl, defaulted = (
            c.c_void_p(),
            c.c_int32(),
            c.c_void_p(),
            c.c_int32(),
        )
        self._check(
            self.ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl, self.SDDL_REVISION_1, c.byref(descriptor), None
            ),
            "ConvertStringSecurityDescriptorToSecurityDescriptorW",
        )
        try:
            self._check(
                self._get_dacl()(
                    descriptor, c.byref(present), c.byref(dacl), c.byref(defaulted)
                ),
                "GetSecurityDescriptorDacl",
            )
            status = self.SetSecurityInfo(
                security,
                self.SE_FILE_OBJECT,
                self.DACL_SECURITY_INFORMATION | 0x80000000,  # PROTECTED_DACL
                None,
                None,
                dacl,
                None,
            )
            if status:
                raise OSError(status, f"SetSecurityInfo(seal {name})")
        finally:
            self.LocalFree(descriptor)
        hold = self._nt_open(
            parent, name, BUNDLE_FILE_HOLD[0], BUNDLE_FILE_HOLD[1], directory=False
        )
        try:
            if self.file_id(hold) != expected:
                raise OSError(
                    1, f"the sealed bundle file is not the created one: {name}"
                )
        except BaseException:
            self.CloseHandle(hold)
            raise
        del self._writers[security]
        self.CloseHandle(writer)
        return hold

    def _get_dacl(self):
        if getattr(self, "_GetSecurityDescriptorDacl", None) is None:
            c = self.c
            adv = c.WinDLL("advapi32", use_last_error=True)
            function = adv.GetSecurityDescriptorDacl
            function.restype = c.c_int32
            function.argtypes = [
                c.c_void_p,
                c.POINTER(c.c_int32),
                c.POINTER(c.c_void_p),
                c.POINTER(c.c_int32),
            ]
            self._GetSecurityDescriptorDacl = function
        return self._GetSecurityDescriptorDacl

    def _set_information_by_handle(self):
        if getattr(self, "_SetFileInformationByHandle", None) is None:
            c = self.c
            k32 = c.WinDLL("kernel32", use_last_error=True)
            function = k32.SetFileInformationByHandle
            function.restype, function.argtypes = (
                c.c_int32,
                [c.c_void_p, c.c_int, c.c_void_p, c.c_uint32],
            )
            self._SetFileInformationByHandle = function
        return self._SetFileInformationByHandle

    def _nt_open(
        self, root, name: str, access: int, share: int, *, directory: bool
    ) -> int:
        """FILE_OPEN one existing node RELATIVE to ``root``; reparse points never
        followed."""
        c = self.c
        self._nt()

        class UNICODE_STRING(c.Structure):
            _fields_ = [
                ("Length", c.c_uint16),
                ("MaximumLength", c.c_uint16),
                ("Buffer", c.c_wchar_p),
            ]

        class OBJECT_ATTRIBUTES(c.Structure):
            _fields_ = [
                ("Length", c.c_uint32),
                ("RootDirectory", c.c_void_p),
                ("ObjectName", c.POINTER(UNICODE_STRING)),
                ("Attributes", c.c_uint32),
                ("SecurityDescriptor", c.c_void_p),
                ("SecurityQualityOfService", c.c_void_p),
            ]

        class IO_STATUS_BLOCK(c.Structure):
            _fields_ = [("Status", c.c_void_p), ("Information", c.c_size_t)]

        buffer = c.create_unicode_buffer(name)
        text = UNICODE_STRING(
            len(name) * 2, len(name) * 2 + 2, c.cast(buffer, c.c_wchar_p)
        )
        attributes = OBJECT_ATTRIBUTES(
            c.sizeof(OBJECT_ATTRIBUTES),
            root,
            c.pointer(text),
            self.OBJ_CASE_INSENSITIVE,
            None,
            None,
        )
        options = (
            self.FILE_SYNCHRONOUS_IO_NONALERT | self.FILE_OPEN_REPARSE_POINT_OPTION
        )
        options |= (
            self.FILE_DIRECTORY_FILE if directory else self.FILE_NON_DIRECTORY_FILE
        )
        handle, status_block = c.c_void_p(), IO_STATUS_BLOCK()
        status = self.NtCreateFile(
            c.byref(handle),
            access,
            c.byref(attributes),
            c.byref(status_block),
            None,
            0,
            share,
            self.FILE_OPEN,
            options,
            None,
            0,
        )
        if status < 0:
            code = self.RtlNtStatusToDosError(status)
            raise OSError(
                code, f"NtCreateFile(open {name}) NTSTATUS {status & 0xFFFFFFFF:#x}"
            )
        return self._handle(handle, f"NtCreateFile(open {name})")

    def lstat(self, path: str):
        return os.lstat(path)

    def open_held(self, path: str, share: int):
        # NOT inheritable here: inheritance is granted to exactly the allowlist
        # only around CreateProcessAsUserW (create_suspended), then cleared.
        handle = self.CreateFileW(
            path,
            self.GENERIC_READ,
            share,
            None,
            self.OPEN_EXISTING,
            self.FILE_FLAG_OPEN_REPARSE_POINT,
            None,
        )
        handle = self._handle(handle, f"CreateFileW({path})")
        try:
            return handle, self.file_id(handle)
        except BaseException:
            self.CloseHandle(handle)
            raise

    def file_id(self, handle: int) -> tuple:
        info = self.S.FILE_ID_INFO()
        self._check(
            self.GetFileInformationByHandleEx(
                handle, self.FILE_ID_INFO, self.c.byref(info), self.c.sizeof(info)
            ),
            "GetFileInformationByHandleEx",
        )
        return (info.VolumeSerialNumber, bytes(info.FileId).hex())

    def create_job(self, limits: int, ui_limits: int, active: int):
        c = self.c
        job = self._handle(self.CreateJobObjectW(None, None), "CreateJobObjectW")
        port = None
        try:
            info = self.S.JOBOBJECT_EXTENDED_LIMIT_INFORMATION()
            info.BasicLimitInformation.LimitFlags = limits
            info.BasicLimitInformation.ActiveProcessLimit = active
            self._check(
                self.SetInformationJobObject(
                    job, self.JOB_EXTENDED_LIMITS, c.byref(info), c.sizeof(info)
                ),
                "SetInformationJobObject(limits)",
            )
            ui = self.S.JOBOBJECT_BASIC_UI_RESTRICTIONS(ui_limits)
            self._check(
                self.SetInformationJobObject(
                    job, self.JOB_UI_RESTRICTIONS, c.byref(ui), c.sizeof(ui)
                ),
                "SetInformationJobObject(ui)",
            )
            port = self._handle(
                self.CreateIoCompletionPort(self.INVALID_HANDLE_VALUE, None, 0, 1),
                "CreateIoCompletionPort",
            )
            association = self.S.JOBOBJECT_ASSOCIATE_COMPLETION_PORT(job, port)
            self._check(
                self.SetInformationJobObject(
                    job,
                    self.JOB_COMPLETION_PORT,
                    c.byref(association),
                    c.sizeof(association),
                ),
                "SetInformationJobObject(port)",
            )
            return job, port
        except BaseException:
            if port is not None:
                self.CloseHandle(port)
            self.CloseHandle(job)
            raise

    def job_limits(self, job: int) -> dict:
        """Read back the job's ACTUAL limits (qualification evidence)."""
        c = self.c
        info = self.S.JOBOBJECT_EXTENDED_LIMIT_INFORMATION()
        self._check(
            self.QueryInformationJobObject(
                job, self.JOB_EXTENDED_LIMITS, c.byref(info), c.sizeof(info), None
            ),
            "QueryInformationJobObject(limits)",
        )
        ui = self.S.JOBOBJECT_BASIC_UI_RESTRICTIONS()
        self._check(
            self.QueryInformationJobObject(
                job, self.JOB_UI_RESTRICTIONS, c.byref(ui), c.sizeof(ui), None
            ),
            "QueryInformationJobObject(ui)",
        )
        accounting = self.S.JOBOBJECT_BASIC_ACCOUNTING_INFORMATION()
        self._check(
            self.QueryInformationJobObject(
                job,
                self.JOB_BASIC_ACCOUNTING,
                c.byref(accounting),
                c.sizeof(accounting),
                None,
            ),
            "QueryInformationJobObject(accounting)",
        )
        basic = info.BasicLimitInformation
        return {
            "limit_flags": basic.LimitFlags,
            "active_process_limit": basic.ActiveProcessLimit,
            "ui_restrictions": ui.UIRestrictionsClass,
            "active_processes": accounting.ActiveProcesses,
            "total_processes": accounting.TotalProcesses,
        }

    def restricted_token(self, spec: dict) -> int:
        c = self.c
        own = c.c_void_p()
        self._check(
            self.OpenProcessToken(
                self.GetCurrentProcess(), self.TOKEN_ALL_ACCESS, c.byref(own)
            ),
            "OpenProcessToken",
        )
        sids, restricted = [], c.c_void_p()
        try:
            for text in spec["deny_only"]:
                sids.append(self._sid(text))
            denied = len(sids)
            deny = (self.S.SID_AND_ATTRIBUTES * max(1, denied))()
            for index, sid in enumerate(sids):
                deny[index].Sid, deny[index].Attributes = sid, 0
            restricting = list(
                spec["restricting"]
            )  # REQUIRED: the exact restricting set (2a)
            for text in restricting:
                sids.append(self._sid(text))
            limit = (self.S.SID_AND_ATTRIBUTES * max(1, len(restricting)))()
            for index, sid in enumerate(sids[denied:]):
                limit[index].Sid, limit[index].Attributes = sid, 0
            self._check(
                self.CreateRestrictedToken(
                    own,
                    spec["flags"],
                    denied,
                    deny if denied else None,
                    0,
                    None,
                    len(restricting),
                    limit if restricting else None,
                    c.byref(restricted),
                ),
                "CreateRestrictedToken",
            )
            level = self._sid(spec["integrity"])
            sids.append(level)
            label = self.S.TOKEN_MANDATORY_LABEL()
            label.Label.Sid, label.Label.Attributes = level, self.SE_GROUP_INTEGRITY
            self._check(
                self.SetTokenInformation(
                    restricted,
                    self.TOKEN_INTEGRITY_LEVEL,
                    c.byref(label),
                    c.sizeof(label) + self.GetLengthSid(level),
                ),
                "SetTokenInformation(integrity)",
            )
            if (
                "default_dacl" in spec or "token_object_sddl" in spec
            ):  # the c2 token policy
                if not ("default_dacl" in spec and "token_object_sddl" in spec):
                    raise OSError(
                        87,
                        "the c2 token policy needs BOTH default_dacl and to"
                        "ken_object_sddl",
                    )
                self.apply_token_policy(restricted.value, spec)
                readback = self.token_policy_readback(restricted.value)
                expected = {
                    "default_dacl": self._expected_acl(spec["default_dacl"]),
                    "object_dacl": self._expected_acl(spec["token_object_sddl"]),
                    "object_protected": True,
                }
                self.last_token_readback = readback
                if readback != expected:
                    raise OSError(
                        1,
                        "the restricted token's default DACL or object desc"
                        "riptor did not read back",
                    )
            value, restricted = restricted.value, None
            return value
        finally:
            if restricted is not None and restricted.value:
                self.CloseHandle(restricted)
            for sid in sids:
                self.LocalFree(sid)
            self.CloseHandle(own)

    # ------------------------------------------------ c2 token policy and private
    # desktop (NEVER EXECUTED)
    TOKEN_DEFAULT_DACL = 6
    PROTECTED_DACL_SECURITY_INFORMATION = 0x80000000
    SE_DACL_PROTECTED = 0x1000
    SE_WINDOW_OBJECT = 7
    UOI_NAME = 2
    CWF_CREATE_ONLY = 0x1  # never attach to an existing (possibly peer-created) station
    # The broker's OWN handle rights, exactly what its later calls need (Codex
    # access-mask counter:
    # WINSTA_ALL_ACCESS 0x37F has no standard rights, and GetSecurityInfo needs
    # READ_CONTROL on the
    # handle). Station: READ_CONTROL (GetSecurityInfo DACL read-back),
    # WINSTA_READATTRIBUTES 0x2
    # (GetUserObjectInformationW UOI_NAME), WINSTA_CREATEDESKTOP 0x8 (CreateDesktopW in
    # it).
    # Desktop (CreateDesktopW's OWN documented prerequisites, Codex):
    # DESKTOP_CREATEWINDOW 0x2 is
    # required, and requesting READ_CONTROL (as the DACL read-back must) requires BOTH
    # DESKTOP_READOBJECTS 0x1 and DESKTOP_WRITEOBJECTS 0x80; READOBJECTS also serves
    # UOI_NAME.
    # No WRITE_DAC: the broker never rewrites either DACL after creation (the descriptor
    # is set at
    # creation). CreateWindowStationW documents no mandatory right beyond what its
    # consumers need.
    # These are the BROKER's own handles; the PEER DACLs (candidate_c2_desktop) are
    # unchanged.
    READ_CONTROL_RIGHT = 0x00020000
    STATION_ACCESS = READ_CONTROL_RIGHT | 0x0002 | 0x0008
    DESKTOP_ACCESS = READ_CONTROL_RIGHT | 0x0002 | 0x0001 | 0x0080

    def _sd_from_sddl(self, sddl: str):
        c = self.c
        pointer = c.c_void_p()
        self._check(
            self.ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl, self.SDDL_REVISION_1, c.byref(pointer), None
            ),
            "ConvertStringSecurityDescriptorToSecurityDescriptorW",
        )
        return pointer

    def _dacl_of(self, descriptor) -> int:
        c = self.c
        present, acl, defaulted = c.c_int32(), c.c_void_p(), c.c_int32()
        self._check(
            self.GetSecurityDescriptorDacl(
                descriptor, c.byref(present), c.byref(acl), c.byref(defaulted)
            ),
            "GetSecurityDescriptorDacl",
        )
        if not present.value or not acl.value:
            raise OSError(
                1, "a descriptor without a DACL (a NULL DACL grants everyone)"
            )
        return acl.value

    def _acl_bytes(self, acl: int) -> bytes:
        size = struct.unpack_from("<H", self.c.string_at(acl, 8), 2)[0]
        if size < 8:
            raise OSError(1, "a malformed ACL")
        return self.c.string_at(acl, size)

    def _expected_acl(self, sddl: str) -> bytes:
        descriptor = self._sd_from_sddl(sddl)
        try:
            return self._acl_bytes(self._dacl_of(descriptor))
        finally:
            self.LocalFree(descriptor)

    def _is_protected(self, descriptor) -> bool:
        c = self.c
        control, revision = c.c_uint16(), c.c_uint32()
        self._check(
            self.GetSecurityDescriptorControl(
                descriptor, c.byref(control), c.byref(revision)
            ),
            "GetSecurityDescriptorControl",
        )
        return bool(control.value & self.SE_DACL_PROTECTED)

    def apply_token_policy(self, token: int, spec: dict) -> None:
        """Set the token's DEFAULT DACL (TokenDefaultDacl) and the token OBJECT's
        protected DACL
                (SetKernelObjectSecurity) BEFORE any process uses the token."""
        c = self.c
        descriptor = self._sd_from_sddl(spec["default_dacl"])
        try:
            default = c.c_void_p(
                self._dacl_of(descriptor)
            )  # TOKEN_DEFAULT_DACL { PACL DefaultDacl; }
            self._check(
                self.SetTokenInformation(
                    token, self.TOKEN_DEFAULT_DACL, c.byref(default), c.sizeof(default)
                ),
                "SetTokenInformation(TokenDefaultDacl)",
            )
        finally:
            self.LocalFree(descriptor)
        descriptor = self._sd_from_sddl(spec["token_object_sddl"])
        try:
            self._check(
                self.SetKernelObjectSecurity(
                    token,
                    self.DACL_SECURITY_INFORMATION
                    | self.PROTECTED_DACL_SECURITY_INFORMATION,
                    descriptor,
                ),
                "SetKernelObjectSecurity(token)",
            )
        finally:
            self.LocalFree(descriptor)

    def token_policy_readback(self, token: int) -> dict:
        """Read BACK the token's default DACL and its object DACL (exact ACL
        bytes) and the
                object descriptor's protected flag."""
        c = self.c
        size = c.c_uint32()
        self.GetTokenInformation(token, self.TOKEN_DEFAULT_DACL, None, 0, c.byref(size))
        buffer = c.create_string_buffer(max(size.value, 8))
        self._check(
            self.GetTokenInformation(
                token, self.TOKEN_DEFAULT_DACL, buffer, len(buffer), c.byref(size)
            ),
            "GetTokenInformation(TokenDefaultDacl)",
        )
        default_acl = struct.unpack_from("<Q", buffer.raw, 0)[0]
        if not default_acl:
            raise OSError(1, "the token has no default DACL")
        needed = c.c_uint32()
        self.GetKernelObjectSecurity(
            token, self.DACL_SECURITY_INFORMATION, None, 0, c.byref(needed)
        )
        descriptor = c.create_string_buffer(max(needed.value, 20))
        self._check(
            self.GetKernelObjectSecurity(
                token,
                self.DACL_SECURITY_INFORMATION,
                descriptor,
                len(descriptor),
                c.byref(needed),
            ),
            "GetKernelObjectSecurity(token)",
        )
        return {
            "default_dacl": self._acl_bytes(default_acl),
            "object_dacl": self._acl_bytes(self._dacl_of(descriptor)),
            "object_protected": self._is_protected(descriptor),
        }

    def _user32(self):
        if getattr(self, "_u32", None) is None:
            c = self.c
            u = (
                self._user32_dll
                if self._user32_dll is not None
                else c.WinDLL("user32", use_last_error=True)
            )
            H, B, D, P = c.c_void_p, c.c_int32, c.c_uint32, c.c_void_p
            SA = c.POINTER(self.S.SECURITY_ATTRIBUTES)
            ns = type("User32", (), {})()
            for name, restype, argtypes in (
                ("CreateWindowStationW", H, [c.c_wchar_p, D, D, SA]),
                ("CreateDesktopW", H, [c.c_wchar_p, P, P, D, D, SA]),
                ("GetProcessWindowStation", H, []),
                ("SetProcessWindowStation", B, [H]),
                ("CloseWindowStation", B, [H]),
                ("CloseDesktop", B, [H]),
                ("GetUserObjectInformationW", B, [H, c.c_int, P, D, c.POINTER(D)]),
            ):
                function = getattr(u, name)
                function.restype, function.argtypes = restype, argtypes
                setattr(ns, name, function)
            self._u32 = ns
        return self._u32

    def _object_name(self, handle: int) -> str:
        c, u = self.c, self._user32()
        needed = c.c_uint32()
        u.GetUserObjectInformationW(handle, self.UOI_NAME, None, 0, c.byref(needed))
        buffer = c.create_string_buffer(max(needed.value, 2))
        self._check(
            u.GetUserObjectInformationW(
                handle, self.UOI_NAME, buffer, len(buffer), c.byref(needed)
            ),
            "GetUserObjectInformationW(UOI_NAME)",
        )
        return buffer.raw.decode("utf-16-le").split("\0", 1)[0]

    def _window_object_dacl(self, handle: int) -> tuple[bytes, bool]:
        c = self.c
        dacl, descriptor = c.c_void_p(), c.c_void_p()
        status = self.GetSecurityInfo(
            handle,
            self.SE_WINDOW_OBJECT,
            self.DACL_SECURITY_INFORMATION,
            None,
            None,
            c.byref(dacl),
            None,
            c.byref(descriptor),
        )
        if status:
            raise OSError(status, "GetSecurityInfo(window object)")
        try:
            if not dacl.value:
                raise OSError(1, "a window object without a DACL")
            return self._acl_bytes(dacl.value), self._is_protected(descriptor)
        finally:
            self.LocalFree(descriptor)

    def create_private_desktop(self, spec: dict) -> PrivateDesktop:
        """CREATE (never open) the per-run window station and its desktop with
        the c2 protected
                descriptors, then WITNESS them. NEVER EXECUTED.

                - The station NAME is NULL (``spec["window_station"] is
                None``): the system forms it from
                  the caller's logon session. A named spec is REFUSED before
                  any call while
                  ``NAMED_STATION_QUALIFIED`` is False (Administrators-only
                  per the documentation).
                - ``CWF_CREATE_ONLY`` is kept: if the same-session station
                already exists (a concurrent
                  run or a peer's), creation FAILS (denial of service only);
                  it is never attached.
                - The one-run-per-logon-session slot is CLAIMED atomically
                (under a lock) BEFORE the first
                  Win32 call; a second or re-entrant run is refused before any
                  call, and the slot is
                  released on every failure path and at close.
                - CreateDesktopW creates in the CALLER's station, so the
                process station is switched only
                  around that call and always restored.
                - Witness by handle: the assigned station name (UOI_NAME,
                ``system_station_name_ok``),
                  the desktop name, exact DACL bytes and the protected flag of
                  both. ``lp_desktop`` is
                  formed ONLY from the witnessed name. Any mismatch closes
                  both and raises."""
        if spec.get("window_station") is not None and not NAMED_STATION_QUALIFIED:
            raise OSError(
                5,
                "a NAMED window station is Administrators-only and not nati"
                "vely qualified unelevated",
            )
        reservation = _claim_station_slot()  # BEFORE the first Win32 call
        try:
            u = self._user32()
            station_sa, station_sd = self._attributes(spec["window_station_sddl"])
        except BaseException:
            _release_station_slot(reservation)
            raise
        try:
            desktop_sa, desktop_sd = self._attributes(spec["desktop_sddl"])
        except BaseException:
            self.LocalFree(station_sd)
            _release_station_slot(reservation)
            raise
        station = desktop = None
        try:
            original = u.GetProcessWindowStation()
            if not original:
                self._fail("GetProcessWindowStation")
            station = self._handle(
                u.CreateWindowStationW(
                    spec.get("window_station"),
                    self.CWF_CREATE_ONLY,
                    self.STATION_ACCESS,
                    self.c.byref(station_sa),
                ),
                "CreateWindowStationW(NULL name, CWF_CREATE_ONLY)",
            )
            self._check(
                u.SetProcessWindowStation(station), "SetProcessWindowStation(private)"
            )
            try:
                desktop = self._handle(
                    u.CreateDesktopW(
                        spec["desktop"],
                        None,
                        None,
                        0,
                        self.DESKTOP_ACCESS,
                        self.c.byref(desktop_sa),
                    ),
                    "CreateDesktopW",
                )
            finally:
                self._check(
                    u.SetProcessWindowStation(original),
                    "SetProcessWindowStation(restore)",
                )
            station_name = self._object_name(station)
            station_acl, station_protected = self._window_object_dacl(station)
            desktop_acl, desktop_protected = self._window_object_dacl(desktop)
            witness = {
                "station_name": system_station_name_ok(station_name)
                and (
                    spec.get("window_station") is None
                    or station_name == spec["window_station"]
                ),
                "desktop_name": self._object_name(desktop) == spec["desktop"],
                "station_dacl": station_acl
                == self._expected_acl(spec["window_station_sddl"]),
                "desktop_dacl": desktop_acl == self._expected_acl(spec["desktop_sddl"]),
                "station_protected": station_protected,
                "desktop_protected": desktop_protected,
            }
            if not all(witness.values()):
                raise OSError(1, f"the private desktop did not read back: {witness}")
            return PrivateDesktop(
                f"{station_name}\\{spec['desktop']}",
                station,
                desktop,
                witness,
                station_name,
                reservation,
            )
        except BaseException:
            try:
                if desktop is not None:
                    u.CloseDesktop(desktop)
                if station is not None:
                    u.CloseWindowStation(station)
            finally:
                _release_station_slot(reservation)
            raise
        finally:
            self.LocalFree(station_sd)
            self.LocalFree(desktop_sd)

    def close_private_desktop(self, desktop: PrivateDesktop) -> None:
        u = self._user32()
        try:
            u.CloseDesktop(desktop.desktop)
            u.CloseWindowStation(desktop.station)
        finally:
            _release_station_slot(desktop.reservation)

    CREATE_NEW = 1
    FILE_ATTRIBUTE_NORMAL = 0x80
    GENERIC_WRITE = 0x40000000

    def create_output(self, path: str, share: int, sddl):
        c = self.c
        attributes = descriptor = None
        if sddl is not None:
            attributes, descriptor = self._attributes(sddl)
        try:
            handle = self.CreateFileW(
                path,
                self.GENERIC_READ | self.GENERIC_WRITE,
                share,
                c.byref(attributes) if attributes is not None else None,
                self.CREATE_NEW,
                self.FILE_ATTRIBUTE_NORMAL,
                None,
            )
            handle = self._handle(handle, f"CreateFileW(CREATE_NEW {path})")
        finally:
            if descriptor is not None:
                self.LocalFree(descriptor)
        try:
            return handle, self.file_id(handle)
        except BaseException:
            self.CloseHandle(handle)
            raise

    def duplicate_into(self, process: int, handle: int, access: int) -> int:
        target = self.c.c_void_p()
        self._check(
            self.DuplicateHandle(
                self.GetCurrentProcess(),
                handle,
                process,
                self.c.byref(target),
                access,
                False,
                0,
            ),
            "DuplicateHandle(output)",
        )
        return self._handle(target, "DuplicateHandle(output)")

    def read_held(self, handle: int, limit: int) -> bytes:
        c = self.c
        self._check(self.SetFilePointerEx(handle, 0, None, 0), "SetFilePointerEx")
        chunks, total = [], 0
        while total < limit:
            buffer = c.create_string_buffer(min(1 << 20, limit - total))
            got = c.c_uint32()
            self._check(
                self.ReadFile(handle, buffer, len(buffer), c.byref(got), None),
                "ReadFile(output)",
            )
            if not got.value:
                break
            chunks.append(buffer.raw[: got.value])
            total += got.value
        return b"".join(chunks)

    def _attributes(self, sddl: str):
        c = self.c
        pointer = c.c_void_p()
        self._check(
            self.ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl, self.SDDL_REVISION_1, c.byref(pointer), None
            ),
            "ConvertStringSecurityDescriptorToSecurityDescriptorW",
        )
        attributes = self.S.SECURITY_ATTRIBUTES(
            c.sizeof(self.S.SECURITY_ATTRIBUTES), pointer, False
        )
        return attributes, pointer

    def create_suspended(self, plan, token: int):
        import subprocess

        c = self.c
        size = c.c_size_t()
        self.InitializeProcThreadAttributeList(None, 1, 0, c.byref(size))
        attribute_list = c.create_string_buffer(size.value)
        self._check(
            self.InitializeProcThreadAttributeList(attribute_list, 1, 0, c.byref(size)),
            "InitializeProcThreadAttributeList",
        )
        made_inheritable, descriptors = [], []
        try:
            # HANDLE_LIST rejects duplicates (ERROR_INVALID_PARAMETER, found
            # natively: stdout and stderr may share one pipe handle).
            unique = tuple(dict.fromkeys(plan.inherited))
            handles = (c.c_void_p * len(unique))(*unique)
            self._check(
                self.UpdateProcThreadAttribute(
                    attribute_list,
                    0,
                    self.HANDLE_LIST,
                    handles,
                    c.sizeof(handles),
                    None,
                    None,
                ),
                "UpdateProcThreadAttribute(HANDLE_LIST)",
            )
            process_sa, process_sd = self._attributes(plan.process_sddl)
            descriptors.append(process_sd)
            thread_sa, thread_sd = self._attributes(plan.thread_sddl)
            descriptors.append(thread_sd)
            startup = self.S.STARTUPINFOEXW()
            startup.StartupInfo.cb = c.sizeof(startup)
            startup.StartupInfo.dwFlags = self.STARTF_USESTDHANDLES
            if plan.desktop is not None:
                startup.StartupInfo.lpDesktop = (
                    plan.desktop
                )  # the witnessed private desktop (c2)
            (
                startup.StartupInfo.hStdInput,
                startup.StartupInfo.hStdOutput,
                startup.StartupInfo.hStdError,
            ) = plan.inherited[:3]
            startup.lpAttributeList = c.cast(attribute_list, c.c_void_p)
            environment = c.create_unicode_buffer(
                "".join(f"{k}={v}\0" for k, v in plan.environment) + "\0"
            )
            command = c.create_unicode_buffer(subprocess.list2cmdline(plan.argv))
            information = self.S.PROCESS_INFORMATION()
            # PROC_THREAD_ATTRIBUTE_HANDLE_LIST requires INHERITABLE handles:
            # grant inheritance to exactly the allowlist, only for this call.
            for handle in unique:
                self._check(
                    self.SetHandleInformation(
                        handle, self.HANDLE_FLAG_INHERIT, self.HANDLE_FLAG_INHERIT
                    ),
                    "SetHandleInformation(inherit)",
                )
                made_inheritable.append(handle)
            self._check(
                self.CreateProcessAsUserW(
                    token,
                    None,
                    command,
                    c.byref(process_sa),
                    c.byref(thread_sa),
                    True,
                    CREATE_SUSPENDED
                    | EXTENDED_STARTUPINFO_PRESENT
                    | self.CREATE_UNICODE_ENVIRONMENT
                    | (plan.creation_flags & MEDIATED_CREATION_FLAGS),
                    environment,
                    None,
                    c.byref(startup),
                    c.byref(information),
                ),
                "CreateProcessAsUserW",
            )
            return information.hProcess, information.hThread
        finally:
            for handle in made_inheritable:
                self.SetHandleInformation(handle, self.HANDLE_FLAG_INHERIT, 0)
            self.DeleteProcThreadAttributeList(attribute_list)
            for pointer in descriptors:
                self.LocalFree(pointer)

    def assign(self, job: int, process: int) -> None:
        self._check(
            self.AssignProcessToJobObject(job, process), "AssignProcessToJobObject"
        )

    def resume(self, thread: int) -> None:
        if self.ResumeThread(thread) == 0xFFFFFFFF:
            self._fail("ResumeThread")

    def wait_job_message(self, port: int, timeout_ms: int):
        c = self.c
        message, key, overlapped = c.c_uint32(), c.c_size_t(), c.c_void_p()
        if not self.GetQueuedCompletionStatus(
            port,
            c.byref(message),
            c.byref(key),
            c.byref(overlapped),
            max(0, min(int(timeout_ms), 0xFFFFFFFE)),
        ):
            return None
        return message.value

    def terminate_job(self, job: int) -> None:
        self._check(self.TerminateJobObject(job, 1), "TerminateJobObject")

    def terminate_process(self, process: int) -> None:
        self._check(self.TerminateProcess(process, 1), "TerminateProcess")

    def wait_process(self, process: int, timeout_ms: int) -> bool:
        result = self.WaitForSingleObject(
            process, max(0, min(int(timeout_ms), 0xFFFFFFFE))
        )
        if result == self.WAIT_FAILED:
            self._fail("WaitForSingleObject")
        return result == self.WAIT_OBJECT_0

    def close(self, handle: int) -> None:
        """Close a handle; a bundle file's SECURITY hold also closes its
        still-held writer (a
                failure between create and seal)."""
        writer = self.__dict__.get("_writers", {}).pop(handle, None)
        if writer is not None:
            self.CloseHandle(writer)
        self.CloseHandle(handle)


def require_windows_support(deadline) -> None:
    """The production entry on Windows: typed refusal before ANY custody."""
    deadline.require("support probe")
    _refuse(
        UNAVAILABLE,
        "the Windows closed provider broker is an UNQUALIFIED design with m"
        "ocked orchestration "
        "and unexecuted Win32 ports "
        f"({STATUS['unqualified_reason']}; blocked: {STATUS['blocked']}); "
        "an open release blocker, not completion",
    )


def is_windows() -> bool:
    return sys.platform.startswith("win")


__all__ = [
    "STATUS",
    "WindowsBroker",
    "WindowsLaunchPlan",
    "WindowsPorts",
    "Win32Ports",
    "win32_structures",
    "plan_launch",
    "hold_outputs",
    "grant_outputs",
    "read_output",
    "output_object_sddl",
    "protected_object_sddl",
    "require_no_reparse",
    "require_windows_support",
]

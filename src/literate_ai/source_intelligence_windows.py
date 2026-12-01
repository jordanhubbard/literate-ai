"""Windows closed provider broker: DESIGN + mocked orchestration + unexecuted Win32 ports (ADR 0082 §12).

Status words, exactly: the orchestration is unit-tested with MOCK ports; the
real Win32 ports (``Win32Ports``, ctypes) are written but have NEVER EXECUTED
(no Windows run yet); output authenticity is BLOCKED; production refuses
typed. NOTHING here has executed on Windows. Every production entry refuses typed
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
mechanism, with P3/P8-style same-user peer counters, before any claim.
"""

from __future__ import annotations

import os
import stat
import sys
from dataclasses import dataclass, field
from typing import Iterable, Protocol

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
LOW_INTEGRITY_SID = "S-1-16-4096"
ADMINISTRATORS_SID = "S-1-5-32-544"
# Restricting SIDs (2a, UNQUALIFIED): CreateRestrictedToken's SidsToRestrict. With a
# restricting list the kernel runs a SECOND access check against ONLY these SIDs, so the
# provider reaches an object only when BOTH its normal SIDs and one of these are granted.
# RESTRICTED (S-1-5-12) is the dedicated well-known SID the broker grants on exactly its
# staged inputs and bundle; Users (S-1-5-32-545) covers system binaries/DLLs; the logon
# SID covers the session's window station/desktop. The user's profile and other user-only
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
FILE_GENERIC_EXECUTE = 0x001200A0
PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
THREAD_QUERY_LIMITED_INFORMATION = 0x0800

JOB_LIMITS = (
    JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
    | JOB_OBJECT_LIMIT_ACTIVE_PROCESS
    | JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION
)
FORBIDDEN_JOB_LIMITS = JOB_OBJECT_LIMIT_BREAKAWAY_OK | JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK


def protected_object_sddl(user_sid: str, *, thread: bool = False) -> str:
    """The process (or thread) object descriptor: a PROTECTED DACL; ``OW``
    (OWNER RIGHTS) and the user SID get only synchronize + limited query, so
    the owner's implicit ``READ_CONTROL|WRITE_DAC`` is removed."""
    query = THREAD_QUERY_LIMITED_INFORMATION if thread else PROCESS_QUERY_LIMITED_INFORMATION
    mask = f"0x{SYNCHRONIZE | query:x}"
    return f"O:{user_sid}D:P(A;;{mask};;;OW)(A;;{mask};;;{user_sid})"


STATUS = {
    "platform": "windows",
    "design": "job object, restricted low-IL token, OWNER RIGHTS process/thread DACL, held share-read "
    "inputs bound by file id, exact inherited-handle allowlist, reparse refusal, suspended launch "
    "assigned before resume, completion-port active-zero witness",
    "orchestration": "unit-tested with mock ports only",
    "win32_ports": "Win32Ports (ctypes, typed SDK structures, declared argtypes/restype, allowlist-only "
    "inheritance, full unwinding) repaired after Codex's buffer/cleanup counter; native runs are "
    "qualification evidence only",
    "qualified": False,
    "unqualified_reason": "never executed on Windows; native qualification not yet run",
    "blocked": "same-user by-path output authenticity: broker-owned share-exclusive output objects are "
    "implemented (UNQUALIFIED), the NT-debugger mediation of the provider's by-path opens is NOT; "
    "network confinement and a broker protected from birth are also open; input confinement by "
    "restricting SIDs {RESTRICTED, Users, logon} with a RESTRICTED ACE on the staged inputs and bundle "
    "is implemented UNQUALIFIED (mock/unit only, never executed natively)",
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


class WindowsPorts(Protocol):
    """The Win32 boundary (replaceable in unit tests). Every method either
    succeeds or raises ``OSError``."""

    def user_sid(self) -> str: ...
    def logon_sid(self) -> str: ...
    def grant_restricted(self, path: str, expected: tuple | None, *, tree: bool) -> None: ...
    def lstat(self, path: str) -> os.stat_result: ...
    def open_held(self, path: str, share: int) -> tuple[int, tuple]: ...
    def file_id(self, handle: int) -> tuple: ...
    def create_job(self, limits: int, ui_limits: int, active: int) -> tuple[int, int]: ...
    def restricted_token(self, spec: dict) -> int: ...
    def create_suspended(self, plan: WindowsLaunchPlan, token: int) -> tuple[int, int]: ...
    def assign(self, job: int, process: int) -> None: ...
    def resume(self, thread: int) -> None: ...
    def wait_job_message(self, port: int, timeout_ms: int) -> int | None: ...
    def terminate_job(self, job: int) -> None: ...
    def terminate_process(self, process: int) -> None: ...
    def wait_process(self, process: int, timeout_ms: int) -> bool: ...
    def close(self, handle: int) -> None: ...
    # Broker-owned output objects (ADR 0082 §12 Windows authenticity design; UNQUALIFIED).
    def create_output(self, path: str, share: int, sddl: str | None) -> tuple[int, tuple]: ...
    def duplicate_into(self, process: int, handle: int, access: int) -> int: ...
    def read_held(self, handle: int, limit: int) -> bytes: ...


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
            _refuse(UNAVAILABLE, f"a Windows broker input is unavailable: {component} ({exc})")
        if stat_is_link_or_reparse(metadata):
            _refuse(UNAVAILABLE, f"a Windows broker input crosses a reparse point: {component}")
    if not stat.S_ISREG(ports.lstat(path).st_mode):
        _refuse(UNAVAILABLE, f"a Windows broker input is not a regular file: {path}")


def _logon_sid(text) -> str:
    """The session's logon SID is exactly ``S-1-5-5-X-Y``; anything else refuses."""
    parts = text.split("-") if isinstance(text, str) else []
    if len(parts) != 6 or parts[:4] != ["S", "1", "5", "5"] or not all(p.isdigit() for p in parts[4:]):
        _refuse(UNAVAILABLE, f"the Windows logon SID is not one logon session SID: {text!r}")
    return text


def restricting_sids(logon: str) -> tuple[str, str, str]:
    """The EXACT restricting set (2a): RESTRICTED, Users, the logon SID."""
    return (RESTRICTED_SID, USERS_SID, _logon_sid(logon))


def require_bundle_directory(ports: WindowsPorts, path: str) -> None:
    """Every component of the provider bundle root is a plain directory."""
    for component in _components(path):
        try:
            metadata = ports.lstat(component)
        except OSError as exc:
            _refuse(UNAVAILABLE, f"the Windows provider bundle is unavailable: {component} ({exc})")
        if stat_is_link_or_reparse(metadata) or not stat.S_ISDIR(metadata.st_mode):
            _refuse(UNAVAILABLE, f"the Windows provider bundle is not a plain directory: {component}")


def plan_launch(
    ports: WindowsPorts,
    argv: list[str],
    environment: dict[str, str],
    inputs: dict[str, str],
    stdio: tuple[int, int, int],
    bundle: str | None = None,
) -> WindowsLaunchPlan:
    """Hold every input (reparse-free, share-read only, file-id bound) and
    build the exact launch plan. The restricted token gets the EXACT
    restricting set (``restricting_sids``), so the broker grants RESTRICTED
    read on each HELD staged input (bound to its held file id) and
    read/execute on the provider bundle tree (``bundle``); nothing else gains
    an ACE. UNQUALIFIED: mock/unit only."""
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
            ports.grant_restricted(item.path, item.file_id, tree=False)
        if bundle is not None:
            require_bundle_directory(ports, bundle)
            ports.grant_restricted(bundle, None, tree=True)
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

OUTPUT_NAMES = ("codegraph.db", "codegraph.db-wal", "codegraph.db-shm", "codegraph.db-journal")
OUTPUT_SHARE = FILE_SHARE_READ  # writers excluded by the share mode, not only the DACL
FILE_GENERIC_READ = 0x00120089
FILE_GENERIC_WRITE = 0x00120116
OUTPUT_ACCESS = FILE_GENERIC_READ | FILE_GENERIC_WRITE  # no DELETE, no WRITE_DAC/WRITE_OWNER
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
    ports: WindowsPorts, directory: str, names: Iterable[str], user_sid: str, *,
    share: int = OUTPUT_SHARE, sddl=_DEFAULT_SDDL,
) -> tuple[HeldOutput, ...]:
    """Create and hold every output name (reparse-free directory, CREATE_NEW,
    file-id bound). Any failure releases every object already held. ``share``
    and ``sddl`` are parameters ONLY so a native control can widen them; the
    defaults are the design."""
    for component in _components(directory):  # every component a plain directory, never a reparse point
        try:
            metadata = ports.lstat(component)
        except OSError as exc:
            _refuse(UNAVAILABLE, f"a Windows broker output directory is unavailable: {component} ({exc})")
        if stat_is_link_or_reparse(metadata) or not stat.S_ISDIR(metadata.st_mode):
            _refuse(UNAVAILABLE, f"a Windows broker output directory is not a plain directory: {component}")
    descriptor = output_object_sddl(user_sid) if sddl is _DEFAULT_SDDL else sddl
    held: list[HeldOutput] = []
    try:
        for name in names:
            if os.sep in name or (os.altsep and os.altsep in name) or name in ("", ".", ".."):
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


def grant_outputs(ports: WindowsPorts, process: int, outputs: Iterable[HeldOutput]) -> dict[str, int]:
    """Duplicate each held object into the (suspended) provider with
    ``OUTPUT_ACCESS`` only: the provider's handles are exactly these."""
    return {item.key: ports.duplicate_into(process, item.handle, OUTPUT_ACCESS) for item in outputs}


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
        if plan.job_limits & FORBIDDEN_JOB_LIMITS or not plan.job_limits & JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE:
            _refuse(UNAVAILABLE, "the Windows job plan permits breakaway or survives its owner")
        if set(plan.inherited) != set(plan.inherited[:3]) | {item.handle for item in plan.inputs}:
            _refuse(UNAVAILABLE, "the Windows inherited-handle list is not the exact allowlist")
        restricting = plan.token.get("restricting") or []
        if len(restricting) != 3 or tuple(restricting) != restricting_sids(restricting[-1]):
            _refuse(UNAVAILABLE, "the Windows token plan lacks the exact restricting SID set")
        self.deadline.require("windows launch")
        job, port = ports.create_job(plan.job_limits, plan.ui_limits, plan.active_process_limit)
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
                if not ports.wait_process(process, max(1, self.deadline.remaining_ms())):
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
                    _refuse(DEADLINE_EXPIRED, "the Windows provider outlived the original deadline")
                message = ports.wait_job_message(port, self.deadline.remaining_ms())
                witnessed = message == JOB_OBJECT_MSG_ACTIVE_PROCESS_ZERO
            self.events.append("active-zero")
            for item in plan.inputs:  # custody held through the whole run
                if ports.file_id(item.handle) != item.file_id:
                    _refuse(UNAVAILABLE, f"a held Windows input changed identity: {item.key}")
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
    DWORD, BOOL, WORD, LPVOID, HANDLE = c.c_uint32, c.c_int32, c.c_uint16, c.c_void_p, c.c_void_p
    LARGE_INTEGER, LPWSTR = c.c_int64, c.c_wchar_p

    class SECURITY_ATTRIBUTES(c.Structure):
        _fields_ = [("nLength", DWORD), ("lpSecurityDescriptor", LPVOID), ("bInheritHandle", BOOL)]

    class JOBOBJECT_BASIC_LIMIT_INFORMATION(c.Structure):
        _fields_ = [
            ("PerProcessUserTimeLimit", LARGE_INTEGER), ("PerJobUserTimeLimit", LARGE_INTEGER),
            ("LimitFlags", DWORD), ("MinimumWorkingSetSize", c.c_size_t),
            ("MaximumWorkingSetSize", c.c_size_t), ("ActiveProcessLimit", DWORD),
            ("Affinity", c.c_size_t), ("PriorityClass", DWORD), ("SchedulingClass", DWORD),
        ]

    class IO_COUNTERS(c.Structure):
        _fields_ = [(name, c.c_ulonglong) for name in (
            "ReadOperationCount", "WriteOperationCount", "OtherOperationCount",
            "ReadTransferCount", "WriteTransferCount", "OtherTransferCount")]

    class JOBOBJECT_EXTENDED_LIMIT_INFORMATION(c.Structure):
        _fields_ = [
            ("BasicLimitInformation", JOBOBJECT_BASIC_LIMIT_INFORMATION), ("IoInfo", IO_COUNTERS),
            ("ProcessMemoryLimit", c.c_size_t), ("JobMemoryLimit", c.c_size_t),
            ("PeakProcessMemoryUsed", c.c_size_t), ("PeakJobMemoryUsed", c.c_size_t),
        ]

    class JOBOBJECT_BASIC_UI_RESTRICTIONS(c.Structure):
        _fields_ = [("UIRestrictionsClass", DWORD)]

    class JOBOBJECT_ASSOCIATE_COMPLETION_PORT(c.Structure):
        _fields_ = [("CompletionKey", LPVOID), ("CompletionPort", HANDLE)]

    class JOBOBJECT_BASIC_ACCOUNTING_INFORMATION(c.Structure):
        _fields_ = [
            ("TotalUserTime", LARGE_INTEGER), ("TotalKernelTime", LARGE_INTEGER),
            ("ThisPeriodTotalUserTime", LARGE_INTEGER), ("ThisPeriodTotalKernelTime", LARGE_INTEGER),
            ("TotalPageFaultCount", DWORD), ("TotalProcesses", DWORD), ("ActiveProcesses", DWORD),
            ("TotalTerminatedProcesses", DWORD),
        ]

    class SID_AND_ATTRIBUTES(c.Structure):
        _fields_ = [("Sid", LPVOID), ("Attributes", DWORD)]

    class TOKEN_MANDATORY_LABEL(c.Structure):
        _fields_ = [("Label", SID_AND_ATTRIBUTES)]

    class STARTUPINFOW(c.Structure):
        _fields_ = [
            ("cb", DWORD), ("lpReserved", LPWSTR), ("lpDesktop", LPWSTR), ("lpTitle", LPWSTR),
            ("dwX", DWORD), ("dwY", DWORD), ("dwXSize", DWORD), ("dwYSize", DWORD),
            ("dwXCountChars", DWORD), ("dwYCountChars", DWORD), ("dwFillAttribute", DWORD),
            ("dwFlags", DWORD), ("wShowWindow", WORD), ("cbReserved2", WORD),
            ("lpReserved2", LPVOID), ("hStdInput", HANDLE), ("hStdOutput", HANDLE), ("hStdError", HANDLE),
        ]

    class STARTUPINFOEXW(c.Structure):
        _fields_ = [("StartupInfo", STARTUPINFOW), ("lpAttributeList", LPVOID)]

    class PROCESS_INFORMATION(c.Structure):
        _fields_ = [("hProcess", HANDLE), ("hThread", HANDLE), ("dwProcessId", DWORD), ("dwThreadId", DWORD)]

    class FILE_ID_INFO(c.Structure):
        _fields_ = [("VolumeSerialNumber", c.c_ulonglong), ("FileId", c.c_ubyte * 16)]

    class TRUSTEE_W(c.Structure):
        _fields_ = [("pMultipleTrustee", LPVOID), ("MultipleTrusteeOperation", c.c_int), ("TrusteeForm", c.c_int),
                    ("TrusteeType", c.c_int), ("ptstrName", LPVOID)]

    class EXPLICIT_ACCESS_W(c.Structure):
        _fields_ = [("grfAccessPermissions", DWORD), ("grfAccessMode", c.c_int), ("grfInheritance", DWORD),
                    ("Trustee", TRUSTEE_W)]


    return type("SDK", (), {k: v for k, v in locals().items() if isinstance(v, type) and issubclass(v, c.Structure)})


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
    FILE_FLAG_BACKUP_SEMANTICS = 0x02000000
    SE_FILE_OBJECT = 1
    DACL_SECURITY_INFORMATION = 0x4
    GRANT_ACCESS = 1
    NO_INHERITANCE = 0
    SUB_CONTAINERS_AND_OBJECTS_INHERIT = 0x3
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

    def __init__(self, kernel32=None, advapi32=None):
        import ctypes

        c = self.c = ctypes
        HANDLE, BOOL, DWORD, LPVOID = c.c_void_p, c.c_int32, c.c_uint32, c.c_void_p
        LPCWSTR = LPWSTR = c.c_wchar_p
        self.INVALID_HANDLE_VALUE = c.c_void_p(-1).value  # pointer-sized -1
        self.S = win32_structures(c)
        S = self.S
        (SECURITY_ATTRIBUTES, SID_AND_ATTRIBUTES, STARTUPINFOEXW, PROCESS_INFORMATION) = (
            S.SECURITY_ATTRIBUTES, S.SID_AND_ATTRIBUTES, S.STARTUPINFOEXW, S.PROCESS_INFORMATION)
        k32 = kernel32 if kernel32 is not None else c.WinDLL("kernel32", use_last_error=True)
        adv = advapi32 if advapi32 is not None else c.WinDLL("advapi32", use_last_error=True)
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
        self.CreateFileW = declare(k32, "CreateFileW", HANDLE, LPCWSTR, DWORD, DWORD, P(SECURITY_ATTRIBUTES), DWORD, DWORD, HANDLE)
        self.GetFileInformationByHandleEx = declare(k32, "GetFileInformationByHandleEx", BOOL, HANDLE, c.c_int, LPVOID, DWORD)
        self.SetHandleInformation = declare(k32, "SetHandleInformation", BOOL, HANDLE, DWORD, DWORD)
        self.CreateJobObjectW = declare(k32, "CreateJobObjectW", HANDLE, P(SECURITY_ATTRIBUTES), LPCWSTR)
        self.SetInformationJobObject = declare(k32, "SetInformationJobObject", BOOL, HANDLE, c.c_int, LPVOID, DWORD)
        self.QueryInformationJobObject = declare(k32, "QueryInformationJobObject", BOOL, HANDLE, c.c_int, LPVOID, DWORD, P(DWORD))
        self.CreateIoCompletionPort = declare(k32, "CreateIoCompletionPort", HANDLE, HANDLE, HANDLE, c.c_size_t, DWORD)
        self.GetQueuedCompletionStatus = declare(k32, "GetQueuedCompletionStatus", BOOL, HANDLE, P(DWORD), P(c.c_size_t), P(LPVOID), DWORD)
        self.AssignProcessToJobObject = declare(k32, "AssignProcessToJobObject", BOOL, HANDLE, HANDLE)
        self.TerminateJobObject = declare(k32, "TerminateJobObject", BOOL, HANDLE, c.c_uint32)
        self.TerminateProcess = declare(k32, "TerminateProcess", BOOL, HANDLE, c.c_uint32)
        self.WaitForSingleObject = declare(k32, "WaitForSingleObject", DWORD, HANDLE, DWORD)
        self.GetExitCodeProcess = declare(k32, "GetExitCodeProcess", BOOL, HANDLE, P(DWORD))
        self.ResumeThread = declare(k32, "ResumeThread", DWORD, HANDLE)
        self.InitializeProcThreadAttributeList = declare(k32, "InitializeProcThreadAttributeList", BOOL, LPVOID, DWORD, DWORD, P(c.c_size_t))
        self.UpdateProcThreadAttribute = declare(k32, "UpdateProcThreadAttribute", BOOL, LPVOID, DWORD, c.c_size_t, LPVOID, c.c_size_t, LPVOID, P(c.c_size_t))
        self.DeleteProcThreadAttributeList = declare(k32, "DeleteProcThreadAttributeList", None, LPVOID)
        self.OpenProcessToken = declare(adv, "OpenProcessToken", BOOL, HANDLE, DWORD, P(HANDLE))
        self.GetTokenInformation = declare(adv, "GetTokenInformation", BOOL, HANDLE, c.c_int, LPVOID, DWORD, P(DWORD))
        self.SetTokenInformation = declare(adv, "SetTokenInformation", BOOL, HANDLE, c.c_int, LPVOID, DWORD)
        self.ConvertSidToStringSidW = declare(adv, "ConvertSidToStringSidW", BOOL, LPVOID, P(LPWSTR))
        self.ConvertStringSidToSidW = declare(adv, "ConvertStringSidToSidW", BOOL, LPCWSTR, P(LPVOID))
        self.GetLengthSid = declare(adv, "GetLengthSid", DWORD, LPVOID)
        self.GetSecurityInfo = declare(
            adv, "GetSecurityInfo", DWORD, HANDLE, c.c_int, DWORD, P(LPVOID), P(LPVOID), P(LPVOID), P(LPVOID), P(LPVOID))
        self.SetSecurityInfo = declare(
            adv, "SetSecurityInfo", DWORD, HANDLE, c.c_int, DWORD, LPVOID, LPVOID, LPVOID, LPVOID)
        self.SetNamedSecurityInfoW = declare(
            adv, "SetNamedSecurityInfoW", DWORD, LPWSTR, c.c_int, DWORD, LPVOID, LPVOID, LPVOID, LPVOID)
        self.SetEntriesInAclW = declare(adv, "SetEntriesInAclW", DWORD, c.c_ulong, P(S.EXPLICIT_ACCESS_W), LPVOID, P(LPVOID))
        self.CreateRestrictedToken = declare(
            adv, "CreateRestrictedToken", BOOL, HANDLE, DWORD, DWORD, P(SID_AND_ATTRIBUTES), DWORD, LPVOID, DWORD,
            P(SID_AND_ATTRIBUTES), P(HANDLE))
        self.ConvertStringSecurityDescriptorToSecurityDescriptorW = declare(
            adv, "ConvertStringSecurityDescriptorToSecurityDescriptorW", BOOL, LPCWSTR, DWORD, P(LPVOID), P(c.c_ulong))
        self.DuplicateHandle = declare(k32, "DuplicateHandle", BOOL, HANDLE, HANDLE, HANDLE, P(HANDLE), DWORD, BOOL, DWORD)
        self.ReadFile = declare(k32, "ReadFile", BOOL, HANDLE, LPVOID, DWORD, P(DWORD), LPVOID)
        self.SetFilePointerEx = declare(k32, "SetFilePointerEx", BOOL, HANDLE, c.c_int64, P(c.c_int64), DWORD)
        self.CreateProcessAsUserW = declare(
            adv, "CreateProcessAsUserW", BOOL, HANDLE, LPCWSTR, LPWSTR, P(SECURITY_ATTRIBUTES),
            P(SECURITY_ATTRIBUTES), BOOL, DWORD, LPVOID, LPCWSTR, P(STARTUPINFOEXW), P(PROCESS_INFORMATION))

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
        self._check(self.ConvertStringSidToSidW(text, self.c.byref(sid)), f"ConvertStringSidToSidW({text})")
        return sid

    # ------------------------------------------------------------- ports
    def user_sid(self) -> str:
        c = self.c
        token = c.c_void_p()
        self._check(self.OpenProcessToken(self.GetCurrentProcess(), self.TOKEN_QUERY, c.byref(token)), "OpenProcessToken")
        try:
            size = c.c_uint32()
            self.GetTokenInformation(token, self.TOKEN_USER, None, 0, c.byref(size))
            buffer = c.create_string_buffer(size.value)
            self._check(self.GetTokenInformation(token, self.TOKEN_USER, buffer, size, c.byref(size)), "GetTokenInformation")
            user = c.cast(buffer, c.POINTER(self.S.SID_AND_ATTRIBUTES)).contents
            text = c.c_wchar_p()
            self._check(self.ConvertSidToStringSidW(user.Sid, c.byref(text)), "ConvertSidToStringSidW")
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
        self._check(self.OpenProcessToken(self.GetCurrentProcess(), self.TOKEN_QUERY, c.byref(token)), "OpenProcessToken")
        try:
            size = c.c_uint32()
            self.GetTokenInformation(token, self.TOKEN_GROUPS, None, 0, c.byref(size))
            buffer = c.create_string_buffer(size.value)
            self._check(self.GetTokenInformation(token, self.TOKEN_GROUPS, buffer, size, c.byref(size)), "GetTokenInformation(groups)")
            count = c.c_uint32.from_buffer(buffer).value
            offset = c.sizeof(c.c_void_p)  # TOKEN_GROUPS.Groups follows GroupCount at pointer alignment
            entry = c.sizeof(self.S.SID_AND_ATTRIBUTES)
            if offset + count * entry > len(buffer):
                raise OSError(122, "TOKEN_GROUPS larger than its buffer")
            found = []
            for index in range(count):
                group = self.S.SID_AND_ATTRIBUTES.from_buffer(buffer, offset + index * entry)
                if group.Attributes & SE_GROUP_LOGON_ID == SE_GROUP_LOGON_ID:
                    text = c.c_wchar_p()
                    self._check(self.ConvertSidToStringSidW(group.Sid, c.byref(text)), "ConvertSidToStringSidW")
                    try:
                        found.append(text.value)
                    finally:
                        self.LocalFree(c.cast(text, c.c_void_p))
            if len(found) != 1:
                raise OSError(1312, f"expected exactly one logon SID, found {len(found)}")
            return found[0]
        finally:
            self.CloseHandle(token)

    def grant_restricted(self, path: str, expected, *, tree: bool) -> None:
        """Add ONE ACE granting RESTRICTED (S-1-5-12) read (file) or
        read/execute inherited to the whole tree (bundle directory). The node is
        opened by path with READ_CONTROL|WRITE_DAC only (no data access, so the
        broker's share-READ hold is not disturbed), reparse points are not
        followed, and a file must be the HELD input (same file id). The tree
        form uses SetNamedSecurityInfoW so Windows propagates the inheritable
        ACE to the existing children."""
        c = self.c
        flags = self.FILE_FLAG_OPEN_REPARSE_POINT | (self.FILE_FLAG_BACKUP_SEMANTICS if tree else 0)
        handle = self._handle(self.CreateFileW(path, self.READ_CONTROL | self.WRITE_DAC, FILE_SHARE_READ, None,
                                               self.OPEN_EXISTING, flags, None), f"CreateFileW(WRITE_DAC {path})")
        sid = descriptor = acl = None
        try:
            if expected is not None and self.file_id(handle) != expected:
                raise OSError(1, f"the ACE target is not the held input: {path}")
            sid = self._sid(RESTRICTED_SID)
            old, descriptor = c.c_void_p(), c.c_void_p()
            status = self.GetSecurityInfo(handle, self.SE_FILE_OBJECT, self.DACL_SECURITY_INFORMATION, None, None,
                                          c.byref(old), None, c.byref(descriptor))
            if status:
                raise OSError(status, f"GetSecurityInfo({path})")
            access = self.S.EXPLICIT_ACCESS_W()
            access.grfAccessPermissions = FILE_GENERIC_READ | (FILE_GENERIC_EXECUTE if tree else 0)
            access.grfAccessMode = self.GRANT_ACCESS
            access.grfInheritance = self.SUB_CONTAINERS_AND_OBJECTS_INHERIT if tree else self.NO_INHERITANCE
            access.Trustee.TrusteeForm, access.Trustee.TrusteeType = self.TRUSTEE_IS_SID, self.TRUSTEE_IS_WELL_KNOWN_GROUP
            access.Trustee.ptstrName = sid.value
            acl = c.c_void_p()
            status = self.SetEntriesInAclW(1, c.byref(access), old, c.byref(acl))
            if status:
                raise OSError(status, f"SetEntriesInAclW({path})")
            if tree:
                status = self.SetNamedSecurityInfoW(path, self.SE_FILE_OBJECT, self.DACL_SECURITY_INFORMATION,
                                                    None, None, acl, None)
            else:
                status = self.SetSecurityInfo(handle, self.SE_FILE_OBJECT, self.DACL_SECURITY_INFORMATION,
                                              None, None, acl, None)
            if status:
                raise OSError(status, f"Set*SecurityInfo({path})")
        finally:
            for pointer in (acl, descriptor, sid):
                if pointer is not None and pointer.value:
                    self.LocalFree(pointer)
            self.CloseHandle(handle)

    def lstat(self, path: str):
        return os.lstat(path)

    def open_held(self, path: str, share: int):
        # NOT inheritable here: inheritance is granted to exactly the allowlist
        # only around CreateProcessAsUserW (create_suspended), then cleared.
        handle = self.CreateFileW(path, self.GENERIC_READ, share, None, self.OPEN_EXISTING,
                                  self.FILE_FLAG_OPEN_REPARSE_POINT, None)
        handle = self._handle(handle, f"CreateFileW({path})")
        try:
            return handle, self.file_id(handle)
        except BaseException:
            self.CloseHandle(handle)
            raise

    def file_id(self, handle: int) -> tuple:
        info = self.S.FILE_ID_INFO()
        self._check(self.GetFileInformationByHandleEx(handle, self.FILE_ID_INFO, self.c.byref(info),
                                                      self.c.sizeof(info)), "GetFileInformationByHandleEx")
        return (info.VolumeSerialNumber, bytes(info.FileId).hex())

    def create_job(self, limits: int, ui_limits: int, active: int):
        c = self.c
        job = self._handle(self.CreateJobObjectW(None, None), "CreateJobObjectW")
        port = None
        try:
            info = self.S.JOBOBJECT_EXTENDED_LIMIT_INFORMATION()
            info.BasicLimitInformation.LimitFlags = limits
            info.BasicLimitInformation.ActiveProcessLimit = active
            self._check(self.SetInformationJobObject(job, self.JOB_EXTENDED_LIMITS, c.byref(info), c.sizeof(info)),
                        "SetInformationJobObject(limits)")
            ui = self.S.JOBOBJECT_BASIC_UI_RESTRICTIONS(ui_limits)
            self._check(self.SetInformationJobObject(job, self.JOB_UI_RESTRICTIONS, c.byref(ui), c.sizeof(ui)),
                        "SetInformationJobObject(ui)")
            port = self._handle(self.CreateIoCompletionPort(self.INVALID_HANDLE_VALUE, None, 0, 1), "CreateIoCompletionPort")
            association = self.S.JOBOBJECT_ASSOCIATE_COMPLETION_PORT(job, port)
            self._check(self.SetInformationJobObject(job, self.JOB_COMPLETION_PORT, c.byref(association),
                                                     c.sizeof(association)), "SetInformationJobObject(port)")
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
        self._check(self.QueryInformationJobObject(job, self.JOB_EXTENDED_LIMITS, c.byref(info), c.sizeof(info), None),
                    "QueryInformationJobObject(limits)")
        ui = self.S.JOBOBJECT_BASIC_UI_RESTRICTIONS()
        self._check(self.QueryInformationJobObject(job, self.JOB_UI_RESTRICTIONS, c.byref(ui), c.sizeof(ui), None),
                    "QueryInformationJobObject(ui)")
        accounting = self.S.JOBOBJECT_BASIC_ACCOUNTING_INFORMATION()
        self._check(self.QueryInformationJobObject(job, self.JOB_BASIC_ACCOUNTING, c.byref(accounting),
                                                   c.sizeof(accounting), None), "QueryInformationJobObject(accounting)")
        basic = info.BasicLimitInformation
        return {"limit_flags": basic.LimitFlags, "active_process_limit": basic.ActiveProcessLimit,
                "ui_restrictions": ui.UIRestrictionsClass, "active_processes": accounting.ActiveProcesses,
                "total_processes": accounting.TotalProcesses}

    def restricted_token(self, spec: dict) -> int:
        c = self.c
        own = c.c_void_p()
        self._check(self.OpenProcessToken(self.GetCurrentProcess(), self.TOKEN_ALL_ACCESS, c.byref(own)), "OpenProcessToken")
        sids, restricted = [], c.c_void_p()
        try:
            for text in spec["deny_only"]:
                sids.append(self._sid(text))
            denied = len(sids)
            deny = (self.S.SID_AND_ATTRIBUTES * max(1, denied))()
            for index, sid in enumerate(sids):
                deny[index].Sid, deny[index].Attributes = sid, 0
            restricting = list(spec["restricting"])  # REQUIRED: the exact restricting set (2a)
            for text in restricting:
                sids.append(self._sid(text))
            limit = (self.S.SID_AND_ATTRIBUTES * max(1, len(restricting)))()
            for index, sid in enumerate(sids[denied:]):
                limit[index].Sid, limit[index].Attributes = sid, 0
            self._check(self.CreateRestrictedToken(own, spec["flags"], denied, deny if denied else None, 0, None,
                                                   len(restricting), limit if restricting else None,
                                                   c.byref(restricted)), "CreateRestrictedToken")
            level = self._sid(spec["integrity"])
            sids.append(level)
            label = self.S.TOKEN_MANDATORY_LABEL()
            label.Label.Sid, label.Label.Attributes = level, self.SE_GROUP_INTEGRITY
            self._check(self.SetTokenInformation(restricted, self.TOKEN_INTEGRITY_LEVEL, c.byref(label),
                                                 c.sizeof(label) + self.GetLengthSid(level)), "SetTokenInformation(integrity)")
            value, restricted = restricted.value, None
            return value
        finally:
            if restricted is not None and restricted.value:
                self.CloseHandle(restricted)
            for sid in sids:
                self.LocalFree(sid)
            self.CloseHandle(own)

    CREATE_NEW = 1
    FILE_ATTRIBUTE_NORMAL = 0x80
    GENERIC_WRITE = 0x40000000

    def create_output(self, path: str, share: int, sddl):
        c = self.c
        attributes = descriptor = None
        if sddl is not None:
            attributes, descriptor = self._attributes(sddl)
        try:
            handle = self.CreateFileW(path, self.GENERIC_READ | self.GENERIC_WRITE, share,
                                      c.byref(attributes) if attributes is not None else None,
                                      self.CREATE_NEW, self.FILE_ATTRIBUTE_NORMAL, None)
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
        self._check(self.DuplicateHandle(self.GetCurrentProcess(), handle, process, self.c.byref(target), access, False, 0),
                    "DuplicateHandle(output)")
        return self._handle(target, "DuplicateHandle(output)")

    def read_held(self, handle: int, limit: int) -> bytes:
        c = self.c
        self._check(self.SetFilePointerEx(handle, 0, None, 0), "SetFilePointerEx")
        chunks, total = [], 0
        while total < limit:
            buffer = c.create_string_buffer(min(1 << 20, limit - total))
            got = c.c_uint32()
            self._check(self.ReadFile(handle, buffer, len(buffer), c.byref(got), None), "ReadFile(output)")
            if not got.value:
                break
            chunks.append(buffer.raw[:got.value]); total += got.value
        return b"".join(chunks)

    def _attributes(self, sddl: str):
        c = self.c
        pointer = c.c_void_p()
        self._check(self.ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, self.SDDL_REVISION_1, c.byref(pointer), None),
                    "ConvertStringSecurityDescriptorToSecurityDescriptorW")
        attributes = self.S.SECURITY_ATTRIBUTES(c.sizeof(self.S.SECURITY_ATTRIBUTES), pointer, False)
        return attributes, pointer

    def create_suspended(self, plan, token: int):
        import subprocess

        c = self.c
        size = c.c_size_t()
        self.InitializeProcThreadAttributeList(None, 1, 0, c.byref(size))
        attribute_list = c.create_string_buffer(size.value)
        self._check(self.InitializeProcThreadAttributeList(attribute_list, 1, 0, c.byref(size)), "InitializeProcThreadAttributeList")
        made_inheritable, descriptors = [], []
        try:
            # HANDLE_LIST rejects duplicates (ERROR_INVALID_PARAMETER, found
            # natively: stdout and stderr may share one pipe handle).
            unique = tuple(dict.fromkeys(plan.inherited))
            handles = (c.c_void_p * len(unique))(*unique)
            self._check(self.UpdateProcThreadAttribute(attribute_list, 0, self.HANDLE_LIST, handles, c.sizeof(handles),
                                                       None, None), "UpdateProcThreadAttribute(HANDLE_LIST)")
            process_sa, process_sd = self._attributes(plan.process_sddl)
            descriptors.append(process_sd)
            thread_sa, thread_sd = self._attributes(plan.thread_sddl)
            descriptors.append(thread_sd)
            startup = self.S.STARTUPINFOEXW()
            startup.StartupInfo.cb = c.sizeof(startup)
            startup.StartupInfo.dwFlags = self.STARTF_USESTDHANDLES
            startup.StartupInfo.hStdInput, startup.StartupInfo.hStdOutput, startup.StartupInfo.hStdError = plan.inherited[:3]
            startup.lpAttributeList = c.cast(attribute_list, c.c_void_p)
            environment = c.create_unicode_buffer("".join(f"{k}={v}\0" for k, v in plan.environment) + "\0")
            command = c.create_unicode_buffer(subprocess.list2cmdline(plan.argv))
            information = self.S.PROCESS_INFORMATION()
            # PROC_THREAD_ATTRIBUTE_HANDLE_LIST requires INHERITABLE handles:
            # grant inheritance to exactly the allowlist, only for this call.
            for handle in unique:
                self._check(self.SetHandleInformation(handle, self.HANDLE_FLAG_INHERIT, self.HANDLE_FLAG_INHERIT),
                            "SetHandleInformation(inherit)")
                made_inheritable.append(handle)
            self._check(self.CreateProcessAsUserW(
                token, None, command, c.byref(process_sa), c.byref(thread_sa), True,
                CREATE_SUSPENDED | EXTENDED_STARTUPINFO_PRESENT | self.CREATE_UNICODE_ENVIRONMENT,
                environment, None, c.byref(startup), c.byref(information),
            ), "CreateProcessAsUserW")
            return information.hProcess, information.hThread
        finally:
            for handle in made_inheritable:
                self.SetHandleInformation(handle, self.HANDLE_FLAG_INHERIT, 0)
            self.DeleteProcThreadAttributeList(attribute_list)
            for pointer in descriptors:
                self.LocalFree(pointer)

    def assign(self, job: int, process: int) -> None:
        self._check(self.AssignProcessToJobObject(job, process), "AssignProcessToJobObject")

    def resume(self, thread: int) -> None:
        if self.ResumeThread(thread) == 0xFFFFFFFF:
            self._fail("ResumeThread")

    def wait_job_message(self, port: int, timeout_ms: int):
        c = self.c
        message, key, overlapped = c.c_uint32(), c.c_size_t(), c.c_void_p()
        if not self.GetQueuedCompletionStatus(port, c.byref(message), c.byref(key), c.byref(overlapped),
                                              max(0, min(int(timeout_ms), 0xFFFFFFFE))):
            return None
        return message.value

    def terminate_job(self, job: int) -> None:
        self._check(self.TerminateJobObject(job, 1), "TerminateJobObject")

    def terminate_process(self, process: int) -> None:
        self._check(self.TerminateProcess(process, 1), "TerminateProcess")

    def wait_process(self, process: int, timeout_ms: int) -> bool:
        result = self.WaitForSingleObject(process, max(0, min(int(timeout_ms), 0xFFFFFFFE)))
        if result == self.WAIT_FAILED:
            self._fail("WaitForSingleObject")
        return result == self.WAIT_OBJECT_0

    def close(self, handle: int) -> None:
        self.CloseHandle(handle)


def require_windows_support(deadline) -> None:
    """The production entry on Windows: typed refusal before ANY custody."""
    deadline.require("support probe")
    _refuse(
        UNAVAILABLE,
        "the Windows closed provider broker is an UNQUALIFIED design with mocked orchestration "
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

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
    "win32_ports": "Win32Ports written (ctypes) but NEVER EXECUTED; not reviewed",
    "qualified": False,
    "unqualified_reason": "never executed on Windows; native qualification not yet run",
    "blocked": "same-user by-path output authenticity (no unprivileged mechanism; proposals only)",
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
    def close(self, handle: int) -> None: ...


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


def plan_launch(
    ports: WindowsPorts,
    argv: list[str],
    environment: dict[str, str],
    inputs: dict[str, str],
    stdio: tuple[int, int, int],
) -> WindowsLaunchPlan:
    """Hold every input (reparse-free, share-read only, file-id bound) and
    build the exact launch plan. Pure policy apart from the held opens."""
    held: list[HeldInput] = []
    try:
        for key, path in sorted(inputs.items()):
            require_no_reparse(ports, path)
            handle, identity = ports.open_held(path, FILE_SHARE_READ)
            held.append(HeldInput(key, path, handle, identity))
            if ports.file_id(handle) != identity:
                _refuse(UNAVAILABLE, f"a Windows broker input was substituted: {path}")
    except BaseException:
        for item in held:
            ports.close(item.handle)
        raise
    user = ports.user_sid()
    return WindowsLaunchPlan(
        argv=tuple(argv),
        environment=tuple(sorted(environment.items())),
        job_limits=JOB_LIMITS,
        ui_limits=JOB_OBJECT_UILIMIT_ALL,
        active_process_limit=1,
        token={
            "flags": DISABLE_MAX_PRIVILEGE,
            "deny_only": [ADMINISTRATORS_SID],
            "integrity": LOW_INTEGRITY_SID,
            "app_container": None,  # PROPOSAL only (new SID; joinable by peers)
        },
        process_sddl=protected_object_sddl(user),
        thread_sddl=protected_object_sddl(user, thread=True),
        inherited=tuple(stdio) + tuple(item.handle for item in held),
        inputs=tuple(held),
    )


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
        self.deadline.require("windows launch")
        job, port = ports.create_job(plan.job_limits, plan.ui_limits, plan.active_process_limit)
        self.events.append("job")
        process = thread = token = None
        try:
            token = ports.restricted_token(plan.token)
            self.events.append("token")
            process, thread = ports.create_suspended(plan, token)
            self.events.append("suspended")
            ports.assign(job, process)  # BEFORE the first instruction runs
            self.events.append("assigned")
            ports.resume(thread)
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


class Win32Ports:  # pragma: no cover - Windows only; NEVER EXECUTED (unreviewed)
    """The real Win32 boundary for ``WindowsBroker`` (ctypes, loaded lazily so
    this module imports everywhere). UNEXECUTED: no Windows run has happened;
    it must pass native qualification before any claim."""

    GENERIC_READ = 0x80000000
    OPEN_EXISTING = 3
    FILE_FLAG_OPEN_REPARSE_POINT = 0x00200000
    FILE_FLAG_BACKUP_SEMANTICS = 0x02000000
    TOKEN_ALL_ACCESS = 0xF01FF
    TOKEN_USER = 1
    TOKEN_INTEGRITY_LEVEL = 25
    SE_GROUP_INTEGRITY = 0x20
    JOB_EXTENDED_LIMITS = 9
    JOB_UI_RESTRICTIONS = 4
    JOB_COMPLETION_PORT = 7
    FILE_ID_INFO = 18
    HANDLE_LIST = 0x00020002
    CREATE_UNICODE_ENVIRONMENT = 0x00000400
    INFINITE = 0xFFFFFFFF

    def __init__(self):
        import ctypes
        from ctypes import wintypes

        self.ctypes, self.wt = ctypes, wintypes
        self.k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        self.adv = ctypes.WinDLL("advapi32", use_last_error=True)

    def _check(self, result):
        if not result:
            code = self.ctypes.get_last_error()
            raise OSError(code, f"Win32 error {code}")
        return result

    def user_sid(self) -> str:
        c, wt = self.ctypes, self.wt
        token = wt.HANDLE()
        self._check(self.adv.OpenProcessToken(self.k32.GetCurrentProcess(), 0x0008, c.byref(token)))
        try:
            size = wt.DWORD()
            self.adv.GetTokenInformation(token, self.TOKEN_USER, None, 0, c.byref(size))
            buffer = c.create_string_buffer(size.value)
            self._check(self.adv.GetTokenInformation(token, self.TOKEN_USER, buffer, size, c.byref(size)))
            sid = c.cast(buffer, c.POINTER(c.c_void_p))[0]
            text = wt.LPWSTR()
            self._check(self.adv.ConvertSidToStringSidW(c.c_void_p(sid), c.byref(text)))
            try:
                return text.value
            finally:
                self.k32.LocalFree(text)
        finally:
            self.k32.CloseHandle(token)

    def lstat(self, path: str):
        return os.lstat(path)

    def open_held(self, path: str, share: int):
        handle = self.k32.CreateFileW(
            self.ctypes.c_wchar_p(path), self.GENERIC_READ, share, None, self.OPEN_EXISTING,
            self.FILE_FLAG_OPEN_REPARSE_POINT, None,
        )
        if handle in (None, 0, self.ctypes.c_void_p(-1).value):
            code = self.ctypes.get_last_error()
            raise OSError(code, f"CreateFileW failed ({code}): {path}")
        return handle, self.file_id(handle)

    def file_id(self, handle: int) -> tuple:
        buffer = self.ctypes.create_string_buffer(24)  # FILE_ID_INFO: u64 volume + 16-byte id
        self._check(self.k32.GetFileInformationByHandleEx(handle, self.FILE_ID_INFO, buffer, 24))
        return (int.from_bytes(buffer.raw[:8], "little"), buffer.raw[8:24].hex())

    def create_job(self, limits: int, ui_limits: int, active: int):
        c = self.ctypes
        job = self._check(self.k32.CreateJobObjectW(None, None))
        # JOBOBJECT_EXTENDED_LIMIT_INFORMATION (x64 layout): basic limit info
        # (LimitFlags at offset 16, ActiveProcessLimit at 24) + io + sizes.
        info = c.create_string_buffer(144)
        c.memmove(c.addressof(info) + 16, int(limits).to_bytes(4, "little"), 4)
        c.memmove(c.addressof(info) + 24, int(active).to_bytes(4, "little"), 4)
        self._check(self.k32.SetInformationJobObject(job, self.JOB_EXTENDED_LIMITS, info, 144))
        ui = c.c_uint32(ui_limits)
        self._check(self.k32.SetInformationJobObject(job, self.JOB_UI_RESTRICTIONS, c.byref(ui), 4))
        port = self._check(self.k32.CreateIoCompletionPort(c.c_void_p(-1), None, 0, 1))
        association = (c.c_void_p * 2)(job, port)  # CompletionKey, CompletionPort
        self._check(self.k32.SetInformationJobObject(job, self.JOB_COMPLETION_PORT, association, 16))
        return job, port

    def restricted_token(self, spec: dict) -> int:
        c, wt = self.ctypes, self.wt
        own = wt.HANDLE()
        self._check(self.adv.OpenProcessToken(self.k32.GetCurrentProcess(), self.TOKEN_ALL_ACCESS, c.byref(own)))
        try:
            deny = []
            for text in spec["deny_only"]:
                sid = c.c_void_p()
                self._check(self.adv.ConvertStringSidToSidW(c.c_wchar_p(text), c.byref(sid)))
                deny.append(sid)
            attributes = (c.c_void_p * (2 * len(deny)))(*[v for sid in deny for v in (sid.value, 0)])
            restricted = wt.HANDLE()
            self._check(self.adv.CreateRestrictedToken(
                own, spec["flags"], len(deny), attributes, 0, None, 0, None, c.byref(restricted)
            ))
            level = c.c_void_p()
            self._check(self.adv.ConvertStringSidToSidW(c.c_wchar_p(spec["integrity"]), c.byref(level)))
            label = (c.c_void_p * 2)(level.value, self.SE_GROUP_INTEGRITY)  # TOKEN_MANDATORY_LABEL
            self._check(self.adv.SetTokenInformation(
                restricted, self.TOKEN_INTEGRITY_LEVEL, label, c.sizeof(label) + self.adv.GetLengthSid(level)
            ))
            return restricted.value
        finally:
            self.k32.CloseHandle(own)

    def _descriptor(self, sddl: str):
        c = self.ctypes
        pointer = c.c_void_p()
        self._check(self.adv.ConvertStringSecurityDescriptorToSecurityDescriptorW(
            c.c_wchar_p(sddl), 1, c.byref(pointer), None
        ))
        attributes = (c.c_uint32 * 6)()  # SECURITY_ATTRIBUTES: nLength, pad, lpSD, bInherit
        c.memmove(c.addressof(attributes), (24).to_bytes(4, "little"), 4)
        c.memmove(c.addressof(attributes) + 8, pointer.value.to_bytes(8, "little"), 8)
        return attributes, pointer

    def create_suspended(self, plan, token: int):
        import subprocess

        c = self.ctypes
        size = c.c_size_t()
        self.k32.InitializeProcThreadAttributeList(None, 1, 0, c.byref(size))
        attributes = c.create_string_buffer(size.value)
        self._check(self.k32.InitializeProcThreadAttributeList(attributes, 1, 0, c.byref(size)))
        handles = (c.c_void_p * len(plan.inherited))(*plan.inherited)
        self._check(self.k32.UpdateProcThreadAttribute(
            attributes, 0, self.HANDLE_LIST, handles, c.sizeof(handles), None, None
        ))
        process_sa, process_sd = self._descriptor(plan.process_sddl)
        thread_sa, thread_sd = self._descriptor(plan.thread_sddl)
        # STARTUPINFOEXW (x64): cb, ..., hStdInput/Output/Error, lpAttributeList.
        startup = c.create_string_buffer(112)
        c.memmove(c.addressof(startup), (112).to_bytes(4, "little"), 4)
        c.memmove(c.addressof(startup) + 60, (0x100).to_bytes(4, "little"), 4)  # STARTF_USESTDHANDLES
        for index, handle in enumerate(plan.inherited[:3]):
            c.memmove(c.addressof(startup) + 80 + 8 * index, int(handle).to_bytes(8, "little"), 8)
        c.memmove(c.addressof(startup) + 104, c.addressof(attributes).to_bytes(8, "little"), 8)
        environment = "".join(f"{k}={v}\0" for k, v in plan.environment) + "\0"
        information = (c.c_void_p * 3)()  # hProcess, hThread, ids
        command = c.create_unicode_buffer(subprocess.list2cmdline(plan.argv))
        try:
            self._check(self.adv.CreateProcessAsUserW(
                token, None, command, process_sa, thread_sa, True,
                CREATE_SUSPENDED | EXTENDED_STARTUPINFO_PRESENT | self.CREATE_UNICODE_ENVIRONMENT,
                c.c_wchar_p(environment), None, startup, information,
            ))
        finally:
            self.k32.DeleteProcThreadAttributeList(attributes)
            self.k32.LocalFree(process_sd)
            self.k32.LocalFree(thread_sd)
        return information[0], information[1]

    def assign(self, job: int, process: int) -> None:
        self._check(self.k32.AssignProcessToJobObject(job, process))

    def resume(self, thread: int) -> None:
        if self.k32.ResumeThread(thread) == 0xFFFFFFFF:
            self._check(0)

    def wait_job_message(self, port: int, timeout_ms: int):
        c, wt = self.ctypes, self.wt
        message, key, overlapped = wt.DWORD(), c.c_void_p(), c.c_void_p()
        if not self.k32.GetQueuedCompletionStatus(
            port, c.byref(message), c.byref(key), c.byref(overlapped), max(0, int(timeout_ms))
        ):
            return None
        return message.value

    def terminate_job(self, job: int) -> None:
        self.k32.TerminateJobObject(job, 1)

    def close(self, handle: int) -> None:
        self.k32.CloseHandle(handle)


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
    "plan_launch",
    "protected_object_sddl",
    "require_no_reparse",
    "require_windows_support",
]

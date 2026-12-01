"""Windows closed provider broker: positive mechanism DESIGN, UNQUALIFIED (ADR 0082 §12).

NOTHING here has executed on Windows. Every production entry refuses typed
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
    "implemented": [
        "typed launch plan (job limits, restricted low-integrity token, protected process/thread descriptors)",
        "exact inherited-handle allowlist",
        "reparse/junction refusal of every input (stat_is_link_or_reparse)",
        "held FILE_SHARE_READ input custody bound by file id",
        "suspended launch, job assignment before resume",
        "job completion-port shutdown witness within the original deadline",
    ],
    "qualified": False,
    "unqualified_reason": "never executed on Windows; no native Windows run is authorized here",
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


def require_windows_support(deadline) -> None:
    """The production entry on Windows: typed refusal before ANY custody."""
    deadline.require("support probe")
    _refuse(
        UNAVAILABLE,
        "the Windows closed provider broker is implemented as an UNQUALIFIED design "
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
    "plan_launch",
    "protected_object_sddl",
    "require_no_reparse",
    "require_windows_support",
]

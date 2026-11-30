"""The per-mint runner launcher: it owns the runner's whole process tree (D79).

Inactive source. A failing job-started hook does not stop a GitHub runner from
executing later steps: ``StepsRunner`` (runner v2.338.2) marks the hook step
failed and still evaluates every later step's condition, so ``if: always()``
steps run. Admission refusal must therefore stop the runner itself, through the
custodian, before the hook returns.

**Tree ownership** (the existing owner, ``_processes.create_process_tree_ownership``):

* POSIX: the runner leads its own session and process group; a stop is
  ``killpg(SIGKILL)`` and the group is observed empty. (A process can leave a
  process group with ``setsid``; on Linux hosts the activation plan runs the
  launcher inside a systemd unit with ``KillMode=control-group`` as the
  cgroup-level boundary.)
* Windows: the custodian Job Object is created BEFORE the runner starts (no
  Job, no runner; never a taskkill fallback); the runner starts SUSPENDED, its
  assignment to the Job is confirmed, and only then is it resumed
  (:func:`start_in_job`). A stop is ``TerminateJobObject`` and the Job's
  active-process count is observed zero before the handle is released. (Native
  proof pending; it runs once on the Windows host.)

EVERY completion path drains the whole tree within a bound: a requested stop, the
runner's own exit (its descendants are still killed), an admission deadline and
any exception. The stop deadline starts before the kill and every wait is
bounded; a tree that does not end raises ``runner.stop_failed`` and no
acknowledgement is written.

**Channel**: the wire format and its custody are
:mod:`literate_ai.adapters.release_runner_channel` (standard library only, shared
with the root hook wrapper): a hook-writable request directory, a custodian-only
ACK directory, exclusive no-follow writes, and an acknowledgement whose authority
is its custodian-only location plus the exact mint identity.

Readers use bounded regular-file reads. Nothing here is installed or run today.
"""

from __future__ import annotations

import os
import signal
import subprocess
import time
from collections.abc import Mapping, Sequence
from pathlib import Path

from literate_ai.application.receipt_evidence_pipeline import (
    ReceiptEvidencePipelineError,
)

from . import release_runner_channel as channel
from .release_runner_channel import (
    ADMITTED,
    MINT_ENVIRONMENT,
    STOP_REQUEST,
    STOP_SCHEMA,
    STOPPED,
    read_bounded,
    read_stopped,
    record_admitted,
    request_stop,
    wait_for_stopped,
    write_exclusive,
)

STOP_DEADLINE_SECONDS = 30.0
_CREATE_SUSPENDED = 0x00000004


def _error(code: str, message: str) -> None:
    raise ReceiptEvidencePipelineError(code, message)


def require_ack_directory(directory: Path) -> None:
    try:
        channel.require_ack_directory(directory)
    except OSError as exc:
        _error(
            "runner.launcher_invalid", f"the ACK directory is not custodian-only: {exc}"
        )


def _group_alive(group: int) -> bool:
    try:
        os.killpg(group, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def _resume_process(process: subprocess.Popen) -> bool:  # pragma: no cover - NT
    import ctypes

    ntdll = ctypes.WinDLL("ntdll")
    return ntdll.NtResumeProcess(ctypes.c_void_p(int(process._handle))) == 0


def start_in_job(process, job, resume) -> None:
    """NT: the suspended runner joins the custodian Job BEFORE it may run.

    Assignment is confirmed first; only then is the process resumed. Any
    failure kills the still-suspended process and refuses.
    """

    if job is None or not job.assign(process.pid):
        process.kill()
        process.wait(timeout=STOP_DEADLINE_SECONDS)
        _error("runner.launcher_unsupported", "the runner could not join the Job")
    if not resume(process):
        job.terminate()
        process.wait(timeout=STOP_DEADLINE_SECONDS)
        _error("runner.launcher_unsupported", "the runner could not be resumed")


def _drain(process: subprocess.Popen, ownership, deadline: float) -> str | None:
    """Kill and reap the WHOLE tree before ``deadline``; a failure, or None."""

    def remaining() -> float:
        return max(0.0, deadline - time.monotonic())

    failure = None
    if os.name == "posix":
        group = process.pid
        try:
            os.killpg(group, signal.SIGKILL)
        except ProcessLookupError:
            pass
        except OSError as exc:
            failure = f"group {group} kill failed ({exc.errno})"
        try:
            process.wait(timeout=remaining())
        except subprocess.TimeoutExpired:
            failure = failure or f"runner {group} was not reaped in time"
        while _group_alive(group):
            if time.monotonic() >= deadline:
                return failure or f"group {group} did not end in time"
            time.sleep(0.02)
        return failure
    job = ownership.job
    if job is None:
        # Never assigned to the Job: no kernel-owned tree to prove empty.
        try:
            process.kill()
        except OSError:
            pass
        return "the runner was not bound to the custodian Job Object"
    from ._processes import read_original_job_accounting

    if not job.terminate():
        failure = "TerminateJobObject failed"
    try:
        process.wait(timeout=remaining())
    except subprocess.TimeoutExpired:
        failure = failure or "runner was not reaped in time"
    while True:
        try:
            active = read_original_job_accounting(job._kernel32, job._handle)
            if active.active_processes == 0:
                break
        except Exception:  # noqa: BLE001 - unprovable is a failure, never success
            failure = failure or "the Job's active processes are unobservable"
            break
        if time.monotonic() >= deadline:
            failure = failure or "the Job still has active processes"
            break
        time.sleep(0.02)
    if failure is None:
        ownership.release()
    return failure


def run_runner(
    argv: Sequence[str],
    *,
    request_dir: Path,
    ack_dir: Path,
    mint_id: str,
    environment: Mapping[str, str] | None = None,
    poll_seconds: float = 0.05,
    stop_deadline_seconds: float = STOP_DEADLINE_SECONDS,
    admission_deadline_seconds: float | None = None,
) -> dict:
    """Run one JIT runner as the custodian-owned tree; every end drains it.

    Returns ``exited`` (the runner ended on its own; the rest of its tree was
    still killed and reaped), ``stopped`` (a stop request: the tree is gone and
    ``stopped.json`` acknowledges it) or ``admission_timeout`` (no admission and
    no stop request within ``admission_deadline_seconds``: the tree is gone).
    A tree that cannot be proven gone raises ``runner.stop_failed`` and writes
    no acknowledgement, so a waiting hook keeps blocking.
    """

    from ._processes import create_process_tree_ownership

    request_dir, ack_dir = Path(request_dir), Path(ack_dir)
    if not request_dir.is_dir() or request_dir.is_symlink():
        _error("runner.launcher_invalid", "the request directory must exist")
    require_ack_directory(ack_dir)
    if request_dir.resolve() == ack_dir.resolve():
        _error("runner.launcher_invalid", "request and ACK need separate custody")
    for directory, name in (
        (request_dir, STOP_REQUEST),
        (request_dir, ADMITTED),
        (ack_dir, STOPPED),
    ):
        if channel.present(directory, name):
            _error("runner.launcher_invalid", f"stale {name} in the channel")
    ownership = create_process_tree_ownership()
    if os.name == "nt" and ownership.job is None:
        # Custody first: no Job Object, no runner (never a taskkill fallback).
        _error("runner.launcher_unsupported", "the custodian Job Object is unavailable")
    child_environment = dict(os.environ if environment is None else environment)
    child_environment[MINT_ENVIRONMENT] = mint_id
    options = dict(ownership.popen_options)
    if os.name == "nt":
        options["creationflags"] = options.get("creationflags", 0) | _CREATE_SUSPENDED
    process = None
    try:
        process = subprocess.Popen(
            list(argv), env=child_environment, stdin=subprocess.DEVNULL, **options
        )
        if os.name == "nt":
            start_in_job(process, ownership.job, _resume_process)
        started = time.monotonic()
        while True:
            if channel.present(request_dir, STOP_REQUEST):
                request, _ = read_bounded(request_dir, STOP_REQUEST)
                outcome = {"state": "stopped", "request": request or {}}
                break
            if (
                admission_deadline_seconds is not None
                and not channel.present(request_dir, ADMITTED)
                and time.monotonic() - started > admission_deadline_seconds
            ):
                outcome = {"state": "admission_timeout"}
                break
            returncode = process.poll()
            if returncode is not None:
                outcome = {"state": "exited", "returncode": returncode}
                break
            time.sleep(poll_seconds)
    except BaseException as original:
        if process is not None:
            failure = _drain(
                process, ownership, time.monotonic() + stop_deadline_seconds
            )
            if failure is not None:
                original.add_note(f"release runner stop failed: {failure}")
        else:
            ownership.release()
        raise
    # The deadline starts before the kill, for every completion path.
    failure = _drain(process, ownership, time.monotonic() + stop_deadline_seconds)
    if failure is not None:
        _error("runner.stop_failed", failure)
    result = {**outcome, "tree": process.pid, "drained": True}
    if outcome["state"] == "stopped":
        request = outcome.pop("request")
        acknowledgement = {
            "schema": STOP_SCHEMA,
            "kind": "stopped",
            "mint_id": mint_id,
            # Diagnostic only; the authority is the ACK's location + mint id.
            "request_nonce": request.get("nonce"),
            "launcher_pid": os.getpid(),
            "tree": process.pid,
            "reason": request.get("reason"),
        }
        write_exclusive(ack_dir, STOPPED, acknowledgement, 0o644)
        result = {**acknowledgement, "state": "stopped", "drained": True}
    return result


__all__ = [
    "ADMITTED",
    "MINT_ENVIRONMENT",
    "STOPPED",
    "STOP_REQUEST",
    "STOP_SCHEMA",
    "read_stopped",
    "record_admitted",
    "request_stop",
    "require_ack_directory",
    "run_runner",
    "start_in_job",
    "wait_for_stopped",
    "write_exclusive",
]

"""Run ONE REQUIRED source-intelligence test case inside its OWN protected owner.

The production entry (``literate_ai.protected_owner.reexec_protected``)
re-executes this interpreter invocation from a sealed execute-only loader
memfd; the first package import in the new process takes the entry witness
(exact descriptor table, sealed original inputs, fresh mm) BEFORE anything
else. No plan identity is known at entry, so the witness binds the FIRST
applied plan identity once (``require_protected_owner``): one case, one
original owner, one plan. The witness is never reset or recaptured.
"""

from __future__ import annotations

import ctypes
import os
import signal
import subprocess
import sys
import unittest

from literate_ai import protected_owner as po

PR_SET_PDEATHSIG = 1


def _die_with_parent(expected: int):
    """Child side, between fork and exec. ``expected`` is the CALLER's pid
    captured BEFORE the spawn (Codex counter
    codex-c2-pdeath-subreeper-race-counter): if the caller already died and
    the child was adopted (by PID 1 OR any subreaper), the death signal
    would bind to the wrong parent, so the child exits instead."""

    def apply():
        if (
            ctypes.CDLL(None, use_errno=True).prctl(
                PR_SET_PDEATHSIG, signal.SIGKILL, 0, 0, 0
            )
            != 0
        ):
            os._exit(125)
        if os.getppid() != expected:
            os._exit(125)

    return apply


def run_bound_to_parent(argv, *, timeout: float):
    """Start a protected case BOUND to its caller: PR_SET_PDEATHSIG(SIGKILL)
    survives the protected re-exec, so stopping the caller kills the runner,
    and the runner's traced provider dies with its tracer
    (PTRACE_O_EXITKILL). Nothing is reparented and left running."""
    return subprocess.run(
        argv,
        capture_output=True,
        text=True,
        timeout=timeout,
        preexec_fn=_die_with_parent(os.getpid()),
        env={k: v for k, v in os.environ.items() if k != po.ENVIRONMENT},
    )


def main(names: list[str]) -> int:
    if len(names) != 1:
        print("exactly one test case per protected owner")
        return 2
    if po.protected_owner() is None:
        po.reexec_protected([])
        print(f"PROTECTED-WITNESS false {po._ENTRY_FAILURE}")
        return 3
    print("PROTECTED-WITNESS true", flush=True)
    suite = unittest.defaultTestLoader.loadTestsFromNames(names)
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    print(
        f"CASE {names[0]} RAN {result.testsRun} FAILURES {len(result.failures)} "
        f"ERRORS {len(result.errors)} SKIPPED {len(result.skipped)}",
        flush=True,
    )
    if result.skipped:
        return 4
    return 0 if result.wasSuccessful() and result.testsRun == 1 else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

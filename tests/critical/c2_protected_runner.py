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

import sys
import unittest

from literate_ai import protected_owner as po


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

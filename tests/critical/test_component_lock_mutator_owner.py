"""Direct Component lock and audit mutation requires the live lifecycle owner.

The public commands already hold the lock; these controls bypass them. A
separate process constructs the real stores for a project-bound Component and
calls every mutator directly: update and restore, for locks and for audits.
"""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

from tests.support.fixtures_current_component_locks import (
    initialize_current_component_lock_fixture,
)

_BYPASS = r"""
import json, sys
from pathlib import Path
from literate_ai.adapters.component_lock_application import current_component_lock
from literate_ai.adapters.component_locks import (
    ComponentLockStore, ComponentLockStoreError,
)
from literate_ai.adapters.component_resolution_audits import (
    ComponentResolutionAuditStore, ComponentResolutionAuditStoreError,
)
from literate_ai.adapters.lifecycle_lock import project_lifecycle_lock
from literate_ai.projects import discover_project
from contextlib import nullcontext

component, owned = Path(sys.argv[1]), sys.argv[2] == "owned"
project = discover_project(component)
lock = current_component_lock(component)
lock_store = ComponentLockStore(component)
audit_store = ComponentResolutionAuditStore(component, "host")
audit = audit_store.read()
lock_snapshot, audit_snapshot = lock_store.snapshot(), audit_store.snapshot()
calls = {
    "audit.update": lambda: audit_store.update(audit),
    "lock.update": lambda: lock_store.update(lock),
    "lock.restore": lambda: lock_store.restore_if_current(
        lock_snapshot, expected_current=lock),
    "audit.restore": lambda: audit_store.restore_if_current(
        audit_snapshot, expected_current=audit),
}
result = {}
scope = (
    project_lifecycle_lock(project.root, operation="direct") if owned else nullcontext()
)
with scope:
    for name, call in calls.items():
        try:
            result[name] = {"returned": call()}
        except (ComponentLockStoreError, ComponentResolutionAuditStoreError) as exc:
            result[name] = {"refused": exc.code}
print(json.dumps(result))
"""

_HOLDER = r"""
import sys, time
from pathlib import Path
from literate_ai.adapters.lifecycle_lock import project_lifecycle_lock
root, control = Path(sys.argv[1]), Path(sys.argv[2])
with project_lifecycle_lock(root, operation="rebuild"):
    (control / "held").write_text("1")
    deadline = time.monotonic() + 120
    while not (control / "release").exists() and time.monotonic() < deadline:
        time.sleep(0.02)
"""

MUTATORS = ("audit.update", "lock.update", "lock.restore", "audit.restore")


def _wait_for(path: Path, seconds: float = 120) -> None:
    deadline = time.monotonic() + seconds
    while not path.exists():
        if time.monotonic() > deadline:
            raise AssertionError(f"timed out waiting for {path}")
        time.sleep(0.02)


class ComponentLockMutatorOwnerTests(unittest.TestCase):
    def setUp(self):
        initialize_current_component_lock_fixture(self)
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.control = Path(temporary.name)

    def bypass(self, mode: str) -> dict:
        completed = subprocess.run(
            [sys.executable, "-c", _BYPASS, str(self.component), mode],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=300,
            check=False,
        )
        self.assertEqual(completed.returncode, 0, completed.stderr)
        return json.loads(completed.stdout)

    def evidence(self) -> dict[str, bytes]:
        return {
            path.name: path.read_bytes()
            for path in sorted(self.component.glob("component.*.json"))
        }

    def test_unowned_direct_mutators_refuse_before_any_write(self):
        before = self.evidence()
        result = self.bypass("unowned")
        self.assertEqual(
            result, {name: {"refused": "lifecycle.owner_required"} for name in MUTATORS}
        )
        self.assertEqual(self.evidence(), before)

    def test_direct_mutators_refuse_while_another_process_holds_the_project(self):
        holder = subprocess.Popen(
            [sys.executable, "-c", _HOLDER, str(self.root), str(self.control)],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        try:
            _wait_for(self.control / "held")
            before = self.evidence()
            result = self.bypass("unowned")
        finally:
            (self.control / "release").write_text("1")
            holder.wait(timeout=120)
        self.assertEqual(
            result, {name: {"refused": "lifecycle.owner_required"} for name in MUTATORS}
        )
        self.assertEqual(self.evidence(), before)

    def test_owned_direct_mutators_are_admitted(self):
        before = self.evidence()
        result = self.bypass("owned")
        # Same-byte updates and current restores change nothing, but they pass
        # the ownership requirement and reach the store's own decision.
        self.assertEqual(
            result, {name: {"returned": False} for name in MUTATORS}, result
        )
        self.assertEqual(self.evidence(), before)


if __name__ == "__main__":
    unittest.main()

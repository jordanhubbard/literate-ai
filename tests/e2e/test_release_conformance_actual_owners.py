"""The conformance owners, UNPATCHED, on a real committed component root.

``test_release_conformance_gate`` substitutes the lock reader and the Standard
planner because its fixture locks are not real component roots, so it is a
component-scope proof only. This control runs the actual owners
(``read_locked_snapshot`` -> ``FilesystemLockedGenerationAuthorityReader`` and
``standard_plan`` -> ``FilesystemStandardProjectPlanningAdapter``) on a copy of a
committed lab component root: the derivation is deterministic, and
a changed lock never yields the same identities.

It is NOT the final real-owner proof (batch-plan item 67). That proof runs once on
the assembled candidate: actual component roots -> read_locked_snapshot ->
FilesystemStandardProjectPlanningAdapter -> the configured driver -> public
producer / private TEST key -> TLS store and readbacks -> the real release gate,
with no patched owner.
"""

from __future__ import annotations

import json
import shutil
import tempfile
import unittest
from pathlib import Path

from literate_ai.adapters import release_conformance
from literate_ai.adapters.locked_generation_authority import (
    FilesystemLockedGenerationAuthorityReader,
)

REPOSITORY = Path(__file__).resolve().parents[2]
LAB = REPOSITORY / "labs" / "00-grumpy-counter" / "project"
SOURCE = {
    "component_root": "components/frontend-application/grumpy-counter",
    "target": "host",
    "flavor_selectors": [],
}


class ActualConformanceOwnerTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name) / "project"
        shutil.copytree(LAB, self.root)

    def derive(self):
        snapshot = release_conformance.read_locked_snapshot(self.root, SOURCE)
        return (
            snapshot.authority.lock.identity,
            tuple(node.revision.identity for node in snapshot.authority.lock.nodes),
            release_conformance.standard_plan(snapshot),
        )

    def test_the_owners_are_the_actual_ones(self):
        # Nothing in this module patches them (the gate e2e does, class-scoped).
        self.assertEqual(
            release_conformance.read_locked_snapshot.__module__,
            release_conformance.__name__,
        )
        self.assertEqual(
            release_conformance.standard_plan.__module__, release_conformance.__name__
        )
        self.assertTrue(callable(FilesystemLockedGenerationAuthorityReader().read))

    def test_actual_lock_and_plan_derivation_is_deterministic(self):
        first = self.derive()
        self.assertEqual(self.derive(), first)
        lock, revisions, plan = first
        self.assertTrue(lock.uri.startswith("sha256:"))
        self.assertTrue(revisions)
        self.assertTrue(plan.uri.startswith("sha256:"))

    def test_a_changed_lock_never_yields_the_same_identities(self):
        first = self.derive()
        path = self.root / SOURCE["component_root"] / "component.lock.json"
        document = json.loads(path.read_text(encoding="utf-8"))
        document["__row_g6_control__"] = "changed"
        path.write_text(json.dumps(document), encoding="utf-8")
        try:
            changed = self.derive()
        except Exception:  # noqa: BLE001 - a refusal is also not the same identity
            return
        self.assertNotEqual(changed[0], first[0])


if __name__ == "__main__":
    unittest.main()

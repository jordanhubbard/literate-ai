"""Controls for the shared-template lock-coordinate normalization.

The normalization is a fixture step for one initialized template reused as other
roots. These controls show it removes only the template's own init-time
coordinate, and that a copied stale coordinate and foreign entries stay ordinary,
detected and budgeted data for the retained forest.
"""

from __future__ import annotations

import hashlib
import os
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

from literate_ai.adapters.lifecycle_lock import project_lifecycle_lock_path
from literate_ai.adapters.project_initialization import initialize_project
from literate_ai.contracts import RepositoryParentSelection
from tests.support.init_lock_coordinate import normalize_initialized_template_lock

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


def _wait_for(path: Path, seconds: float = 120) -> None:
    deadline = time.monotonic() + seconds
    while not path.exists():
        if time.monotonic() > deadline:
            raise AssertionError(f"timed out waiting for {path}")
        time.sleep(0.02)


class TemplateLockNormalizationTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.base = Path(temporary.name).resolve()
        self.project = self.base / "project"
        initialize_project(
            self.project,
            parent_selection=RepositoryParentSelection.root(),
            source_intelligence_provider="none",
            flavor_selectors=("+python", "+bazel", "+macos"),
        )
        self.coordinate = project_lifecycle_lock_path(self.project)
        self.locks = self.coordinate.parent.parent

    def test_fresh_init_leaves_exactly_the_known_coordinate_which_is_removed(self):
        entries = sorted(p.relative_to(self.locks) for p in self.locks.rglob("*"))
        self.assertEqual(
            entries,
            [
                Path(self.coordinate.parent.name),
                Path(self.coordinate.parent.name, "lifecycle.lock"),
            ],
        )
        self.assertEqual(self.coordinate.read_bytes(), b"\0")
        self.assertEqual(
            normalize_initialized_template_lock(self.project), self.coordinate
        )
        self.assertFalse(self.locks.exists())

    def test_foreign_entries_under_litai_locks_are_never_removed(self):
        foreign_dir = self.locks / ("f" * 64)
        foreign_dir.mkdir()
        (foreign_dir / "lifecycle.lock").write_bytes(b"\0")
        neighbour = self.coordinate.parent / "foreign.txt"
        neighbour.write_bytes(b"foreign\n")
        normalize_initialized_template_lock(self.project)
        self.assertFalse(self.coordinate.exists())
        self.assertEqual(neighbour.read_bytes(), b"foreign\n")
        self.assertEqual((foreign_dir / "lifecycle.lock").read_bytes(), b"\0")

    def test_unexpected_coordinate_content_is_refused_and_preserved(self):
        self.coordinate.write_bytes(b"not a lock byte")
        with self.assertRaises(AssertionError):
            normalize_initialized_template_lock(self.project)
        self.assertEqual(self.coordinate.read_bytes(), b"not a lock byte")

    def test_held_coordinate_is_refused_and_preserved(self):
        control = self.base / "control"
        control.mkdir()
        holder = subprocess.Popen(
            [sys.executable, "-c", _HOLDER, str(self.project), str(control)],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        try:
            _wait_for(control / "held")
            before = self.coordinate.stat().st_ino
            with self.assertRaises(AssertionError):
                normalize_initialized_template_lock(self.project)
            self.assertEqual(self.coordinate.stat().st_ino, before)
        finally:
            (control / "release").write_text("1")
            holder.wait(timeout=120)


@unittest.skipUnless(os.name == "posix", "native retained forest custody is POSIX-only")
class CopiedStaleCoordinateForestTests(unittest.TestCase):
    """A copied stale coordinate stays data: budgeted, preserved, exactly refused."""

    def test_stale_copied_coordinate_is_budgeted_data_with_exact_refusal(self):
        from tests.critical import test_retained_layout_forest_control_projection as m

        case = m.ForestControlProjectionTests(
            "test_actual_partial_finalization_preserves_old_and_new_control_nodes"
        )
        m.ForestControlProjectionTests.setUpClass()
        self.addCleanup(m.ForestControlProjectionTests.doClassCleanups)
        case.setUp()
        self.addCleanup(case.doCleanups)
        # As if this project had been copied from another root after a lifecycle
        # operation there: a coordinate for a different root, not this one.
        other = hashlib.sha256(b"/elsewhere/project").hexdigest()
        stale = project_lifecycle_lock_path(case.project).parent.parent / other
        stale.mkdir(parents=True)
        (stale / "lifecycle.lock").write_bytes(b"\0")
        inode = (stale / "lifecycle.lock").stat().st_ino
        with self.assertRaisesRegex(
            ValueError,
            "immutable journal policy cannot hold the complete native program",
        ):
            case.test_actual_partial_finalization_preserves_old_and_new_control_nodes()
        self.assertEqual((stale / "lifecycle.lock").read_bytes(), b"\0")
        self.assertEqual((stale / "lifecycle.lock").stat().st_ino, inode)


if __name__ == "__main__":
    unittest.main()

"""§7.3 historical compatibility: the full protected V on Windows.

Through the modelled Windows custody and lock handoff.

Split from ``test_layout_historical_recovery`` (which keeps the shared
fixtures and the fast cases) so the module-level parallel runner schedules
each slow full-V concern as its own module; the cases are unchanged. Unit
tests use SYNTHETIC trees under the process temporary root (TMPDIR must
point at the volume)."""

from __future__ import annotations

import os
import unittest
from pathlib import Path

from tests.critical.test_layout_historical_recovery import (
    _census,
    _ModelledWindowsKernel,
    _ProtectedRootFixture,
)

# A slow full-V module: scheduled before the fast modules.
LITAI_TEST_PRIORITY = 10


class WindowsModelledProtectedUpdateTests(_ProtectedRootFixture):
    """Item 3 + item 6 (focused, MODELLED Windows): the whole fixture (U's
    anchors, attempt, transfers into H) and the FULL protected V run with
    the anchors and every held primitive through the native Windows seam,
    and the member-wise placement inside the Windows LOCK HANDOFF
    (``_member_handoff``: native lock IDs recorded, framework + root L3/L4
    released, units moved, the same lock files re-acquired level by level
    and re-proved). Lock identity is modelled as (st_dev, st_ino)."""

    def setUp(self):
        from unittest import mock

        from literate_ai.adapters import project_layout_historical_native as native
        from literate_ai.adapters import project_layout_migration as migration

        self.kernel = _ModelledWindowsKernel()
        # The state root (created private by the fixture) is the one
        # provably private parent; everything else is modelled foreign.
        self.kernel.is_private_root = lambda path: (
            hasattr(self, "base")
            and (os.path.realpath(path) == os.path.realpath(self.base / "state"))
        )
        context = native.modelled(self.kernel)
        context.__enter__()
        self.addCleanup(context.__exit__, None, None, None)
        for name, value in (
            ("_windows_lock_handoff", lambda: True),
            (
                "_lock_file_identity",
                lambda path: (os.lstat(path).st_dev, os.lstat(path).st_ino),
            ),
        ):
            patcher = mock.patch.object(migration, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)
        super().setUp()

    def test_protected_v_applies_through_native_custody_and_lock_handoff(self):
        from unittest import mock

        from literate_ai.adapters import project_layout_migration as migration

        moves = []
        original = migration._Reservation.moving

        def moving(reservation, source, target):
            moves.append((Path(source).name, Path(target).name))
            return original(reservation, source, target)

        opened = self.kernel.opened
        with mock.patch.object(migration._Reservation, "moving", moving):
            self.first_v()
        self.assertIn(("future", "litai"), moves)
        self.assertGreater(self.kernel.opened, opened)

    def test_lock_replaced_during_the_handoff_refuses(self):
        from unittest import mock

        from literate_ai.adapters import project_layout_migration as migration

        original = migration._move_unit
        swapped = []

        def move(source, target, row, *, namespace=None):
            original(source, target, row, namespace=namespace)
            if swapped or not Path(target).is_relative_to(self.root / "litai"):
                return
            for lock in migration._known_locks(self.root, self.root / "litai"):
                if lock.exists() and lock.is_relative_to(target):
                    # A peer replaces a released lock file (same bytes) with a
                    # GENUINELY NEW node inside the handoff window: the new
                    # file is created while the old one still exists (so
                    # its identity cannot be the old one's), then renamed
                    # over it. The modelled identities must differ.
                    old = migration._lock_file_identity(lock)
                    peer = lock.with_name(lock.name + ".peer")
                    peer.write_bytes(lock.read_bytes())
                    os.replace(peer, lock)
                    new = migration._lock_file_identity(lock)
                    self.assertNotEqual(old, new)
                    swapped.append((lock, old, new))
                    return

        with mock.patch.object(migration, "_move_unit", move):
            _state, plan, result = self.update()
        self.assertTrue(swapped, "no lock unit moved inside the handoff")
        self.assertIsNotNone(result, plan)
        self.assertNotEqual(result.get("status"), "applied", result)
        self.assertEqual(_census(self.journal), self.retained)


if __name__ == "__main__":
    unittest.main()

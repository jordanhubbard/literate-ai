"""§7.3 historical compatibility: in-place residue drift.

It refuses before any relocation move.

Split from ``test_layout_historical_recovery`` (which keeps the shared
fixtures and the fast cases) so the module-level parallel runner schedules
each slow full-V concern as its own module; the cases are unchanged. Unit
tests use SYNTHETIC trees under the process temporary root (TMPDIR must
point at the volume)."""

from __future__ import annotations

import json
import os
import stat
import unittest
from pathlib import Path

from literate_ai.adapters.project_layout_planning import ProjectLayoutPlanError
from tests.critical.test_layout_historical_recovery import (
    _census,
    _Crash,
    _nodes,
    _ProtectedRootFixture,
)

# A slow full-V module: scheduled before the fast modules.
LITAI_TEST_PRIORITY = 10


class ResidueDriftTests(_ProtectedRootFixture):
    """Item 1 (focused): a crash right after ``successor-residue.json`` (before
    the first move), then drift IN PLACE in a recorded residue unit. Resume
    re-proves the unit with its original owner's decoder before the move and
    refuses typed: nothing moves, the record and the drifted node stay."""

    def _crash_after_record(self):
        from unittest import mock

        from literate_ai.adapters import project_layout_migration as migration

        plan = self.plan_only()
        self.assertTrue(plan["applicable"], plan.get("blockers"))
        original = migration._move_unit

        def crashing(source, target, row, *, namespace=None):
            if Path(source).is_relative_to(self.root / "litai") and "/future/" in str(
                target
            ):
                raise _Crash(row["path"])
            return original(source, target, row, namespace=namespace)

        def boom(owner):
            if owner == "output/config":
                raise ValueError("injected after the successors placed")

        with mock.patch.object(migration, "_move_unit", crashing):
            with self.assertRaises(_Crash):
                self._apply(plan, boom)
        record = self._residue_record(plan)
        self.assertTrue(record.is_file())
        units = json.loads(record.read_bytes())["units"]
        self.assertTrue(units)
        return plan, record, units

    def _member(self, units, *, regular=True):
        """A member of the FIRST unit in relocation order (non-journal units
        first, then by path), so no unit may legitimately move before the
        drifted one is reached: a regular file inside it, or (``regular``
        False and no file) the unit itself."""
        first = sorted(
            units,
            key=lambda row: (
                (self.root / row["path"] / "intent.json").exists(),
                row["path"],
            ),
        )[0]
        unit = self.root / first["path"]
        if unit.is_file():
            return unit
        for current, _dirs, files in os.walk(unit):
            for name in sorted(files):
                return Path(current) / name
        if regular:
            self.fail(f"no regular member in the first residue unit {first}")
        return unit

    def _resume_refuses(self, plan, record, units, member):
        from literate_ai.adapters import project_layout_update as composer
        from tests.critical.test_update_layout_framework_predecessor import (
            modeled_origin,
        )

        record_bytes = record.read_bytes()
        litai = _nodes(self.root / "litai")
        future = record.parent / "future"
        moved = _nodes(future) if future.exists() else {}
        with modeled_origin():
            try:
                result = composer.recover_update_layout(
                    self.root, plan["update_plan_identity"], steps=self.default_steps()
                )
            except ProjectLayoutPlanError as exc:
                code = exc.code
            else:
                # The typed recovery contract (``_compensate``): an owner that
                # cannot compensate is a ``recovery_required`` ROW carrying
                # its typed code; the result has no top-level error.
                self.assertNotEqual(result.get("status"), "compensated", result)
                self.assertEqual(
                    (result.get("status"), result.get("exit_status")),
                    ("recovery_required", 1),
                    result,
                )
                rows = [
                    row
                    for row in result.get("compensation", ())
                    if row.get("status") == "recovery_required"
                ]
                self.assertEqual(len(rows), 1, result)
                # The FIRST owner (reverse order) whose own re-proof covers
                # the drifted residue refuses: the framework owner re-proves
                # its rolled-back residue during its re-compensation, or the
                # metadata owner's relocation re-proves it before the move.
                owner, code = rows[0].get("owner"), rows[0].get("error")
                self.assertIn(
                    (owner, code),
                    {
                        ("framework", "project.layout.framework_transaction_conflict"),
                        ("metadata", "project.layout.recovery_conflict"),
                        ("metadata", "project.layout.recovery_pending"),
                    },
                    result,
                )
                # Every owner before it re-compensated or never wrote.
                before = result["compensation"][: result["compensation"].index(rows[0])]
                self.assertTrue(
                    all(
                        row["status"] in ("compensated", "refused_before_write")
                        for row in before
                    ),
                    result,
                )
        # Both branches: exactly the governing typed refusals. The metadata
        # relocation's own codes, or the framework owner's when its
        # re-compensation re-proves its own drifted rolled-back residue.
        self.assertIsInstance(code, str)
        self.assertIn(
            code,
            {
                "project.layout.recovery_conflict",
                "project.layout.recovery_pending",
                "project.layout.framework_transaction_conflict",
            },
            code,
        )
        # No move: litai and future are exactly as the crash left them
        # (plus the drift), and the record is unchanged.
        self.assertEqual(_nodes(self.root / "litai"), litai)
        self.assertEqual(_nodes(future) if future.exists() else {}, moved)
        self.assertEqual(record.read_bytes(), record_bytes)
        self.assertTrue(member.exists())
        self.assertEqual(_census(self.journal), self.retained)

    @unittest.skipUnless(os.name == "posix", "member-wise placement is POSIX-only")
    def test_in_place_content_drift_refuses_with_no_move(self):
        plan, record, units = self._crash_after_record()
        member = self._member(units)
        before = os.lstat(member)
        with open(member, "r+b") as handle:  # same node, new bytes
            content = handle.read()
            handle.seek(0)
            handle.write(bytes([content[0] ^ 1]) if content else b"x")
        self.assertEqual(os.lstat(member).st_ino, before.st_ino)
        self._resume_refuses(plan, record, units, member)

    @unittest.skipUnless(os.name == "posix", "member-wise placement is POSIX-only")
    def test_in_place_mode_drift_refuses_with_no_move(self):
        plan, record, units = self._crash_after_record()
        member = self._member(units, regular=False)
        mode = stat.S_IMODE(os.lstat(member).st_mode)
        os.chmod(member, mode ^ 0o004)
        self._resume_refuses(plan, record, units, member)

    @unittest.skipUnless(hasattr(os, "setxattr"), "POSIX ACL xattrs")
    def test_in_place_acl_drift_refuses_with_no_move(self):
        import errno
        import struct

        plan, record, units = self._crash_after_record()
        member = self._member(units)
        mode = stat.S_IMODE(os.lstat(member).st_mode)
        # A POSIX ACL (version 2) granting a NAMED user read: USER_OBJ,
        # USER(uid), GROUP_OBJ, MASK, OTHER.
        entries = [
            (0x01, (mode >> 6) & 7, 0xFFFFFFFF),
            (0x02, 4, os.getuid()),
            (0x04, (mode >> 3) & 7, 0xFFFFFFFF),
            (0x10, 4, 0xFFFFFFFF),
            (0x20, mode & 7, 0xFFFFFFFF),
        ]
        raw = struct.pack("<I", 2) + b"".join(struct.pack("<HHI", *e) for e in entries)
        try:
            os.setxattr(member, "system.posix_acl_access", raw)
        except OSError as exc:
            if exc.errno in (errno.ENOTSUP, errno.EOPNOTSUPP, errno.EPERM):
                self.skipTest(f"the volume does not model POSIX ACLs ({exc})")
            raise
        self._resume_refuses(plan, record, units, member)

    @unittest.skipUnless(
        os.name == "posix" and os.geteuid() == 0,
        "owner drift needs a second uid (root only)",
    )
    def test_in_place_owner_drift_refuses_with_no_move(self):
        plan, record, units = self._crash_after_record()
        member = self._member(units)
        os.chown(member, 65534, -1)
        self._resume_refuses(plan, record, units, member)


if __name__ == "__main__":
    unittest.main()

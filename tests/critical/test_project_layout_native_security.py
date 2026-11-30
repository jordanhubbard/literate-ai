"""Access-control identity across layout moves (PROJECT-LAYOUT-001 S4, rows 10/33).

POSIX rows and the Windows DACL model (an injected advapi32 reader) run on every
host. The native class reads a real DACL and renames on Windows only.
"""

from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path

from literate_ai.adapters.project_layout_native_security import (
    native_security_identity,
    require_security_preserved,
)
from literate_ai.adapters.project_layout_planning import ProjectLayoutPlanError

_PRIVATE = ("S-1-5-21-1-2-3-1001", [(0, 0x1F01FF, "S-1-5-21-1-2-3-1001")])
_WIDENED = (
    "S-1-5-21-1-2-3-1001",
    [(0, 0x1F01FF, "S-1-5-21-1-2-3-1001"), (0, 0x120089, "S-1-5-32-545")],
)


class NativeSecurityModelTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.config = self.root / "literate.workers.json"
        self.config.write_text("{}")

    @unittest.skipIf(os.name == "nt", "POSIX mode/owner identity")
    def test_posix_rename_preserves_mode_owner_group(self):
        os.chmod(self.config, 0o600)
        before = native_security_identity(self.config)
        self.assertEqual(before["mode"], 0o600)
        (self.root / "litai").mkdir()
        moved = self.root / "litai" / self.config.name
        self.config.rename(moved)
        require_security_preserved(
            before, native_security_identity(moved), path="litai/x"
        )
        os.chmod(moved, 0o644)
        with self.assertRaises(ProjectLayoutPlanError) as raised:
            require_security_preserved(
                before, native_security_identity(moved), path="litai/x"
            )
        self.assertEqual(raised.exception.code, "project.layout.foreign_state")

    def test_windows_dacl_model_binds_owner_and_aces(self):
        before = native_security_identity(self.config, security=lambda _p: _PRIVATE)
        self.assertEqual(before["kind"], "nt")
        same = native_security_identity(self.config, security=lambda _p: _PRIVATE)
        require_security_preserved(before, same, path="litai/x")
        for changed in (_WIDENED, ("S-1-5-32-544", _PRIVATE[1]), (_PRIVATE[0], None)):
            with self.subTest(changed=changed):
                after = native_security_identity(
                    self.config, security=lambda _p, c=changed: c
                )
                with self.assertRaises(ProjectLayoutPlanError):
                    require_security_preserved(before, after, path="litai/x")

    @unittest.skipIf(os.name == "nt", "symlink creation is a POSIX model detail")
    def test_links_are_refused(self):
        link = self.root / "link.json"
        link.symlink_to(self.config)
        with self.assertRaises(ProjectLayoutPlanError) as raised:
            native_security_identity(link)
        self.assertEqual(raised.exception.code, "project.layout.path_unsafe")


@unittest.skipUnless(os.name == "nt", "native advapi32 DACL read and NTFS rename")
class NativeSecurityWindowsTests(unittest.TestCase):
    def test_same_volume_rename_keeps_the_dacl(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            config = root / "literate.workers.json"
            config.write_text("{}")
            before = native_security_identity(config)
            self.assertEqual(before["kind"], "nt")
            (root / "litai").mkdir()
            moved = root / "litai" / config.name
            os.rename(config, moved)
            require_security_preserved(
                before, native_security_identity(moved), path="litai/x"
            )


if __name__ == "__main__":
    unittest.main()

"""Complete access-control identity across layout moves (PROJECT-LAYOUT-001 S4).

Matrix rows 10 and 33 (P8 private ACL preservation). POSIX rows and the Windows
descriptor model (an injected GetSecurityInfo reader returning owner, group,
control and RAW DACL bytes) run on every host. Counters prove that a change ONLY
to inheritance/protection, ONLY to an object/callback ACE body, or ONLY to the
group cannot pass as unchanged. The native class reads a real descriptor and
renames on Windows only.
"""

from __future__ import annotations

import os
import struct
import tempfile
import unittest
from pathlib import Path

from literate_ai.adapters.project_layout_native_security import (
    decode_acl,
    native_security_identity,
    require_security_preserved,
)
from literate_ai.adapters.project_layout_planning import ProjectLayoutPlanError

_USER = "S-1-5-21-1-2-3-1001"
_GROUP = "S-1-5-21-1-2-3-513"
# SE_DACL_PRESENT | SE_DACL_AUTO_INHERITED | SE_SELF_RELATIVE
_CONTROL = 0x0004 | 0x0400 | 0x8000
_SE_DACL_PROTECTED = 0x1000
_INHERITED_ACE = 0x10
_SID = bytes.fromhex("010500000000000515000000010000000200000003000000e9030000")


def _ace(kind, flags, mask, body):
    size = 8 + len(body)
    return struct.pack("<BBHI", kind, flags, size, mask) + body


def _acl(*aces):
    payload = b"".join(aces)
    return struct.pack("<BBHHH", 2, 0, 8 + len(payload), len(aces), 0) + payload


def _object_ace(guid):
    # ACCESS_ALLOWED_OBJECT_ACE: mask, Flags(ACE_OBJECT_TYPE_PRESENT), GUID, SID.
    return _ace(5, 0, 0x1F01FF, struct.pack("<I", 1) + guid + _SID)


_PRIVATE = _acl(_ace(0, 0, 0x1F01FF, _SID))


def _identity(path, owner=_USER, group=_GROUP, control=_CONTROL, raw=_PRIVATE):
    return native_security_identity(
        path, descriptor=lambda _p: (owner, group, control, raw)
    )


class NativeSecurityModelTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.config = self.root / "literate.workers.json"
        self.config.write_text("{}")

    def refused(self, before, after):
        with self.assertRaises(ProjectLayoutPlanError) as raised:
            require_security_preserved(before, after, path="litai/x")
        self.assertEqual(raised.exception.code, "project.layout.foreign_state")
        return raised.exception.message

    @unittest.skipIf(os.name == "nt", "POSIX mode/owner/ACL-xattr identity")
    def test_posix_rename_preserves_mode_owner_group_and_acl_attributes(self):
        os.chmod(self.config, 0o600)
        before = native_security_identity(self.config)
        self.assertEqual(before["mode"], 0o600)
        self.assertEqual(
            set(before["acl"]), {"system.posix_acl_access", "system.posix_acl_default"}
        )
        (self.root / "litai").mkdir()
        moved = self.root / "litai" / self.config.name
        self.config.rename(moved)
        require_security_preserved(
            before, native_security_identity(moved), path="litai/x"
        )
        os.chmod(moved, 0o644)
        self.assertIn("mode", self.refused(before, native_security_identity(moved)))

    def test_windows_identity_is_complete_and_masks_only_self_relative(self):
        identity = _identity(self.config)
        self.assertEqual(set(identity), {"kind", "owner", "group", "control", "dacl"})
        self.assertEqual(identity["control"], _CONTROL & ~0x8000)
        self.assertEqual(identity["dacl"], _PRIVATE.hex())
        require_security_preserved(
            identity, _identity(self.config, control=_CONTROL & ~0x8000), path="x"
        )

    def test_counter_only_inheritance_flag_differs(self):
        inherited = _acl(_ace(0, _INHERITED_ACE, 0x1F01FF, _SID))
        self.assertEqual(
            [row["flags"] for row in decode_acl(inherited)], [_INHERITED_ACE]
        )
        message = self.refused(
            _identity(self.config), _identity(self.config, raw=inherited)
        )
        self.assertIn("dacl", message)

    def test_counter_only_protection_control_differs(self):
        message = self.refused(
            _identity(self.config),
            _identity(self.config, control=_CONTROL | _SE_DACL_PROTECTED),
        )
        self.assertIn("control", message)

    def test_counter_only_object_ace_body_differs(self):
        first = _acl(_object_ace(b"\x11" * 16))
        second = _acl(_object_ace(b"\x22" * 16))
        decoded = [decode_acl(raw)[0] for raw in (first, second)]
        self.assertEqual(
            [(row["type"], row["flags"], row["mask"]) for row in decoded][0],
            (decoded[1]["type"], decoded[1]["flags"], decoded[1]["mask"]),
        )
        self.assertIn(
            "dacl",
            self.refused(
                _identity(self.config, raw=first), _identity(self.config, raw=second)
            ),
        )

    def test_counter_only_callback_ace_data_differs(self):
        first = _acl(_ace(9, 0, 0x1F01FF, _SID + b"\x01\x00\x00\x00"))
        second = _acl(_ace(9, 0, 0x1F01FF, _SID + b"\x02\x00\x00\x00"))
        self.assertIn(
            "dacl",
            self.refused(
                _identity(self.config, raw=first), _identity(self.config, raw=second)
            ),
        )

    def test_counter_only_group_differs(self):
        self.assertIn(
            "group",
            self.refused(
                _identity(self.config), _identity(self.config, group="S-1-5-32-545")
            ),
        )

    def test_owner_ace_order_and_null_dacl_differences_refuse(self):
        reader = _acl(_ace(0, 0, 0x120089, _SID))
        for changed in (
            _identity(self.config, owner="S-1-5-32-544"),
            _identity(self.config, raw=None),
            _identity(self.config, raw=_acl(_ace(0, 0, 0x1F01FF, _SID), reader)),
        ):
            with self.subTest(changed=changed):
                self.refused(_identity(self.config), changed)
        self.refused(
            _identity(self.config, raw=_acl(_ace(0, 0, 0x1F01FF, _SID), reader)),
            _identity(self.config, raw=_acl(reader, _ace(0, 0, 0x1F01FF, _SID))),
        )

    def test_malformed_dacl_framing_refuses(self):
        for raw in (b"\x02\x00", _PRIVATE[:-1], _PRIVATE[:2] + b"\xff" + _PRIVATE[3:]):
            with self.subTest(raw=raw.hex()):
                with self.assertRaises(ProjectLayoutPlanError):
                    _identity(self.config, raw=raw)

    @unittest.skipIf(os.name == "nt", "symlink creation is a POSIX model detail")
    def test_links_are_refused(self):
        link = self.root / "link.json"
        link.symlink_to(self.config)
        with self.assertRaises(ProjectLayoutPlanError) as raised:
            native_security_identity(link)
        self.assertEqual(raised.exception.code, "project.layout.path_unsafe")


@unittest.skipUnless(
    os.name == "nt", "native GetSecurityInfo descriptor read and NTFS rename"
)
class NativeSecurityWindowsTests(unittest.TestCase):
    def test_same_volume_rename_keeps_the_complete_descriptor(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            config = root / "literate.workers.json"
            config.write_text("{}")
            before = native_security_identity(config)
            self.assertEqual(before["kind"], "nt")
            self.assertIsNotNone(before["group"])
            (root / "litai").mkdir()
            moved = root / "litai" / config.name
            os.rename(config, moved)
            require_security_preserved(
                before, native_security_identity(moved), path="litai/x"
            )


if __name__ == "__main__":
    unittest.main()

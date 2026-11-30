"""Constraint 4 for renewal publication (PROJECT-LAYOUT-001 S6).

The REAL renewal security helpers both renewal owners invoke, on private
POSIX fixtures under TMPDIR: the rewrite policy (the predecessor's owner,
group and ACL at the normal producer's ordinary replacement mode 0o600,
applied through the creating descriptor, or a typed refusal), its decoder
binding, and the held-parent staging directories with their substitution
counters. CURRENT source; NOT the published 1.3.1
fixtures and NOT native-platform qualification. The published security of
REAL renewals is asserted in ``test_update_layout_renewal_step``.
"""

from __future__ import annotations

import os
import shutil
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from literate_ai.adapters import project_layout_framework_renewal as framework
from literate_ai.adapters import project_layout_renewal_security as security
from literate_ai.adapters import project_layout_renewal_step as step_module
from literate_ai.adapters.project_layout_native_security import (
    native_security_identity,
)
from literate_ai.adapters.project_layout_planning import ProjectLayoutPlanError

_CODE = "project.layout.framework_producer_renewal_conflict"


def _acl_supported(directory: Path) -> bool:
    if shutil.which("setfacl") is None:
        return False
    probe = directory / "acl-probe"
    probe.write_bytes(b"")
    try:
        return (
            subprocess.run(
                ["setfacl", "-m", f"u:{os.getuid()}:r", str(probe)],
                capture_output=True,
            ).returncode
            == 0
        )
    finally:
        probe.unlink()


def _supplementary_gid():
    for gid in os.getgroups():
        if gid != os.getegid():
            return gid
    return None


@unittest.skipUnless(os.name == "posix", "POSIX owner/group/ACL policy")
class RewriteSecurityTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.base = Path(temporary.name).resolve()
        self.parent = self.base / "literate"
        self.parent.mkdir()

    def staging(self):
        path, parent, held = security.create_owned_staging(
            self.parent, ".renewal-test-", ("before", "after"), framework._fail
        )
        return path, parent, held

    def predecessor(self, *, mode=0o640, acl=False, gid=None):
        path = self.base / "component.lock.json"
        path.write_bytes(b"placed\n")
        path.chmod(mode)
        if gid is not None:
            os.chown(path, -1, gid)
        if acl:
            # ``True``: a named-user entry whose mask grants the group class
            # r-- (conflicts with 0o600); a string: that exact ACL spec.
            spec = f"u:{os.getuid()}:r" if acl is True else acl
            subprocess.run(["setfacl", "-m", spec, str(path)], check=True)
        return native_security_identity(path)

    def test_after_image_keeps_predecessor_owner_group_acl_at_0600(self):
        acl = _acl_supported(self.base)
        gid = _supplementary_gid()
        # A real named-user ACL compatible with 0o600 (mask ---).
        before = self.predecessor(acl=acl and f"u:{os.getuid()}:rw-,m::---", gid=gid)
        if acl:
            self.assertIsNotNone(before["acl"]["system.posix_acl_access"])
        staging, _parent, _held = self.staging()
        staged = staging / "after" / "00000"
        node, witness = security.stage_after_image(
            staged, b"renewed\n", before, framework._fail
        )
        live = native_security_identity(staged)
        wanted = security.rewrite_policy(before, 0o600)
        # The published security IS the policy: the predecessor's owner,
        # group and ACL at the ordinary replacement mode; the witness is the
        # creating node's.
        self.assertEqual(witness, wanted)
        self.assertEqual(live, wanted)
        self.assertEqual(stat.S_IMODE(staged.stat().st_mode), 0o600)
        self.assertEqual((live["uid"], live["gid"]), (before["uid"], before["gid"]))
        self.assertEqual(live["acl"], before["acl"])
        self.assertEqual(node[:2], [staged.stat().st_dev, staged.stat().st_ino])
        if gid is not None:
            self.assertNotEqual(live["gid"], os.getegid())

    def test_acl_conflicting_with_0600_refuses_typed_preserving_inputs(self):
        # A named-user ACL whose mask grants the group class r-- cannot exist
        # at mode 0o600 (setting it rewrites the group bits): the normal
        # producer's mode contract is kept and the after-image is REFUSED.
        if not _acl_supported(self.base):
            self.skipTest("POSIX ACLs are unsupported on this filesystem")
        before = self.predecessor(acl=True)
        self.assertIsNotNone(before["acl"]["system.posix_acl_access"])
        placed = self.base / "component.lock.json"
        placed_node = placed.stat().st_ino
        staging, _parent, _held = self.staging()
        staged = staging / "after" / "00000"
        with self.assertRaises(ProjectLayoutPlanError) as raised:
            security.stage_after_image(staged, b"renewed\n", before, framework._fail)
        self.assertEqual(raised.exception.code, _CODE)
        self.assertIn("refused before publication", str(raised.exception))
        # Inputs preserved: the placed predecessor is untouched; the refused
        # after-image stays only in unpublished private staging.
        self.assertEqual(placed.read_bytes(), b"placed\n")
        self.assertEqual(placed.stat().st_ino, placed_node)
        self.assertEqual(native_security_identity(placed), before)
        self.assertEqual(sorted(os.listdir(self.parent)), [staging.name])

    def test_unreproducible_predecessor_security_refuses_before_publication(self):
        before = self.predecessor()
        foreign = dict(before, gid=0 if os.getegid() != 0 else 1)
        if foreign["gid"] in os.getgroups() or os.geteuid() == 0:
            self.skipTest("the fixture needs a group this process cannot take")
        staging, _parent, _held = self.staging()
        with self.assertRaises(ProjectLayoutPlanError) as raised:
            security.stage_after_image(
                staging / "after" / "00000",
                b"renewed\n",
                foreign,
                framework._fail,
            )
        self.assertEqual(raised.exception.code, _CODE)
        self.assertIn("refused before publication", str(raised.exception))

    def test_decoder_binds_after_security_to_the_rewrite_policy(self):
        before = self.predecessor()
        row = {
            "before_mode": 0o640,
            "after_mode": 0o600,
            "before_security": before,
            "after_security": security.rewrite_policy(before, 0o600),
        }
        security.require_rewrite_policy(row, framework._fail)
        for changed in (
            {"after_security": dict(row["after_security"], gid=before["gid"] + 1)},
            {"after_security": dict(row["after_security"], mode=0o640)},
            {
                "after_security": dict(
                    row["after_security"],
                    acl={name: "00" for name in before["acl"]},
                )
            },
            # Preserving the predecessor's mode is NOT the producer action.
            {"after_mode": 0o640, "after_security": dict(before, mode=0o640)},
        ):
            with self.assertRaises(ProjectLayoutPlanError) as raised:
                security.require_rewrite_policy({**row, **changed}, framework._fail)
            self.assertEqual(raised.exception.code, _CODE)

    def test_staging_directories_are_private_and_witnessed_from_held_descriptors(
        self,
    ):
        if _acl_supported(self.base):
            # An inherited default ACL is removed through the held descriptor.
            subprocess.run(
                ["setfacl", "-d", "-m", f"u:{os.getuid()}:rwx", str(self.parent)],
                check=True,
            )
        path, parent, held = self.staging()
        self.assertEqual(path.parent, self.parent)
        self.assertEqual(
            parent[:2], [self.parent.stat().st_dev, self.parent.stat().st_ino]
        )
        self.assertEqual(sorted(os.listdir(path)), ["after", "before"])
        for name, member in (
            (".", path),
            *((n, path / n) for n in ("before", "after")),
        ):
            node, witness = held[name]
            live = member.lstat()
            self.assertEqual(node, [live.st_dev, live.st_ino, live.st_mode])
            self.assertEqual(witness, native_security_identity(member))
            self.assertEqual(witness["mode"], 0o700)
            self.assertTrue(all(value is None for value in witness["acl"].values()))

    def _swap(self, replace):
        real = os.mkdir
        seen = {}

        def mkdir(name, mode=0o777, *, dir_fd=None):
            real(name, mode, dir_fd=dir_fd)
            if "original" not in seen:
                seen["original"] = os.stat(name, dir_fd=dir_fd).st_ino
                replace(name, mode, dir_fd, real)
                seen["foreign"] = os.stat(name, dir_fd=dir_fd).st_ino

        with patch.object(os, "mkdir", mkdir):
            with self.assertRaises(ProjectLayoutPlanError) as raised:
                self.staging()
        self.assertEqual(raised.exception.code, _CODE)
        self.assertIn("substituted", str(raised.exception))
        self.assertNotEqual(seen["original"], seen["foreign"])
        return seen

    def test_same_parent_same_mode_directory_swap_refuses_preserving_both(self):
        # Codex's counter shape: after the REAL mkdir returns and before the
        # helper opens the name, the created directory is renamed aside in
        # the same parent and a SAME-MODE directory is made at its name.
        def replace(name, mode, dir_fd, real):
            os.rename(name, "original", src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
            real(name, mode, dir_fd=dir_fd)

        seen = self._swap(replace)
        names = {
            entry.name: entry.inode()
            for entry in os.scandir(self.parent)
            if not entry.name.startswith("acl-")
        }
        self.assertEqual(names.pop("original"), seen["original"])
        (foreign,) = names.values()
        self.assertEqual(foreign, seen["foreign"])

    def test_prepopulated_replacement_from_outside_refuses_preserving_both(self):
        elsewhere = self.base / "elsewhere"
        elsewhere.mkdir()

        def replace(name, mode, dir_fd, real):
            os.rename(name, elsewhere / "original", src_dir_fd=dir_fd)
            real(name, mode, dir_fd=dir_fd)
            planted = os.open(name, os.O_RDONLY | os.O_DIRECTORY, dir_fd=dir_fd)
            try:
                real("planted", 0o700, dir_fd=planted)
            finally:
                os.close(planted)

        seen = self._swap(replace)
        self.assertEqual((elsewhere / "original").stat().st_ino, seen["original"])
        (foreign,) = [entry for entry in os.scandir(self.parent)]
        self.assertEqual(foreign.inode(), seen["foreign"])
        self.assertTrue((Path(foreign.path) / "planted").is_dir())

    def test_group_accessible_replacement_refuses_before_any_chmod(self):
        def replace(name, _mode, dir_fd, real):
            os.rename(name, "original", src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
            real(name, 0o750, dir_fd=dir_fd)
            os.chmod(name, 0o750, dir_fd=dir_fd)

        seen = self._swap(replace)
        (foreign,) = [
            entry for entry in os.scandir(self.parent) if entry.name != "original"
        ]
        self.assertEqual(foreign.inode(), seen["foreign"])
        # No chmod happened before custody was proved.
        self.assertEqual(stat.S_IMODE(foreign.stat().st_mode), 0o750)

    def test_substituted_security_helpers_are_refused_and_change_the_producer(self):
        before = step_module.producer_identity()

        def other(path, content, before_security, fail):
            return security.secured_filesystem.write_secured_copy(path, content, 0o644)

        with patch.object(security, "stage_after_image", other):
            with self.assertRaises(ProjectLayoutPlanError) as raised:
                framework._bindings()
            self.assertEqual(raised.exception.code, _CODE)
            self.assertNotEqual(step_module.producer_identity(), before)
        with patch.object(framework, "_AFTER_IMAGE", other):
            with self.assertRaises(ProjectLayoutPlanError):
                framework._bindings()
        self.assertEqual(step_module.producer_identity(), before)
        framework._bindings()

    def test_changed_policy_values_and_private_helpers_change_identity_or_refuse(
        self,
    ):
        # Mirrors Codex's producer-mode identity counter: patching ONLY a
        # policy global (bytecode unchanged) or a private helper must change
        # the producer identity AND be refused by both owners and the helper.
        from literate_ai.adapters import project_layout_catalog_renewal as catalog

        before = step_module.producer_identity()
        staged = self.predecessor(mode=0o600)
        for name, value in (
            ("ORDINARY_REPLACEMENT_MODE", 0o640),
            ("STAGING_MODE", 0o755),
            ("_FLAGS", security._FLAGS & ~os.O_NOFOLLOW),
            ("_node", lambda value: [0, 0, 0]),
            ("_create_windows", lambda *args: None),
        ):
            with self.subTest(name=name), patch.object(security, name, value):
                self.assertNotEqual(step_module.producer_identity(), before)
                for owner in (framework, catalog):
                    with self.assertRaises(ProjectLayoutPlanError):
                        owner._bindings()
                with self.assertRaises(ProjectLayoutPlanError) as raised:
                    security.stage_after_image(
                        self.base / ("after-" + name),
                        b"renewed\n",
                        staged,
                        framework._fail,
                    )
                self.assertIn("closure changed", str(raised.exception))
                self.assertFalse((self.base / ("after-" + name)).exists())
        # A delegate's private helper or its pinned value, likewise.
        for module, name, value in (
            (security.secured_filesystem, "_windows", lambda: False),
            (security.native_security, "_POSIX_ACL_ATTRIBUTES", ()),
        ):
            with self.subTest(name=name), patch.object(module, name, value):
                self.assertNotEqual(step_module.producer_identity(), before)
                with self.assertRaises(ProjectLayoutPlanError):
                    framework._bindings()
        self.assertEqual(step_module.producer_identity(), before)
        framework._bindings()
        catalog._bindings()


if __name__ == "__main__":
    unittest.main()

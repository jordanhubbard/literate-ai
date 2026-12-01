"""Directory creation custody: replay of the Codex same-mode swap counter
(codex-directory-creating-witness-counter.json) against the ACTUAL helper.

The fixture patches only ``mkdir`` so that, after the real ``mkdirat``
returns and BEFORE the helper acquires the name, the created directory is
swapped for a foreign same-mode directory. The helper must refuse typed,
never chmod the foreign node, and both nodes must be preserved.
"""

from __future__ import annotations

import os
import stat
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from literate_ai.adapters import project_layout_filesystem as filesystem

_POSIX = os.name != "nt"


_LINUX = sys.platform.startswith("linux")


@unittest.skipUnless(_LINUX, "kernel creation custody (Linux inotify)")
class DirectoryCreationCustodyTests(unittest.TestCase):
    def setUp(self):
        self.base = Path(tempfile.mkdtemp())
        self.addCleanup(self._remove, self.base)
        self.staging = self.base / "directories"
        self.staging.mkdir(mode=0o700)
        self.outside = self.base / "outside"
        self.outside.mkdir(mode=0o700)
        self.target = self.staging / "00000"

    @staticmethod
    def _remove(path):
        import shutil

        shutil.rmtree(path, ignore_errors=True)

    def _swapping_mkdir(self, aside):
        real, nodes = os.mkdir, {}

        def mkdir(name, mode=0o777, *, dir_fd=None):
            real(name, mode, dir_fd=dir_fd)
            if name != self.target.name or "created" in nodes:
                return
            created = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
            nodes["created"] = (created.st_dev, created.st_ino)
            nodes["created_mode"] = stat.S_IMODE(created.st_mode)
            aside(name, dir_fd)
            real(name, nodes["created_mode"], dir_fd=dir_fd)
            foreign = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
            nodes["foreign"] = (foreign.st_dev, foreign.st_ino)

        return mkdir, nodes

    def _assert_refused_preserving(self, aside, original_path):
        mkdir, nodes = self._swapping_mkdir(aside)
        with mock.patch.object(filesystem.os, "mkdir", mkdir):
            with self.assertRaises(filesystem.DirectoryCreationCustodyError) as raised:
                filesystem.create_witnessed_directory(self.target, 0o755)
        self.assertEqual(
            raised.exception.code, "project.layout.directory_creation_unproved"
        )
        self.assertIsInstance(raised.exception, ValueError)
        self.assertNotEqual(nodes["created"], nodes["foreign"])
        original = original_path.lstat()
        foreign = self.target.lstat()
        self.assertEqual((original.st_dev, original.st_ino), nodes["created"])
        self.assertEqual((foreign.st_dev, foreign.st_ino), nodes["foreign"])
        self.assertTrue(stat.S_ISDIR(original.st_mode))
        self.assertTrue(stat.S_ISDIR(foreign.st_mode))
        # No chmod before ownership was proved: neither node got 0755.
        self.assertEqual(stat.S_IMODE(foreign.st_mode), nodes["created_mode"])
        self.assertEqual(stat.S_IMODE(original.st_mode), nodes["created_mode"])

    def test_codex_counter_rename_aside_swap_is_refused_with_both_nodes(self):
        def aside(name, dir_fd):
            os.rename(name, "original", src_dir_fd=dir_fd, dst_dir_fd=dir_fd)

        self._assert_refused_preserving(aside, self.staging / "original")

    def test_move_out_swap_is_refused_with_both_nodes(self):
        moved = self.outside / "original"

        def aside(name, dir_fd):
            os.rename(name, moved, src_dir_fd=dir_fd)

        self._assert_refused_preserving(aside, moved)

    def test_non_private_parent_refuses_before_creation(self):
        os.chmod(self.staging, 0o755)
        with self.assertRaises(filesystem.DirectoryCreationCustodyError):
            filesystem.create_witnessed_directory(self.target, 0o700)
        self.assertFalse(os.path.lexists(self.target))

    def test_existing_name_is_never_adopted(self):
        self.target.mkdir(mode=0o700)
        before = self.target.lstat()
        with self.assertRaises(FileExistsError):
            filesystem.create_witnessed_directory(self.target, 0o755)
        after = self.target.lstat()
        self.assertEqual((before.st_ino, before.st_mode), (after.st_ino, after.st_mode))

    def test_owner_creation_returns_its_own_witness_at_the_planned_mode(self):
        node, security = filesystem.create_witnessed_directory(self.target, 0o751)
        live = self.target.lstat()
        self.assertEqual(node, [live.st_dev, live.st_ino, live.st_mode])
        self.assertEqual(stat.S_IMODE(live.st_mode), 0o751)
        self.assertEqual(security["kind"], "posix")
        self.assertEqual(sorted(os.listdir(self.staging)), ["00000"])


@unittest.skipUnless(_POSIX, "POSIX platform gate")
class NoKernelCreationProofTests(unittest.TestCase):
    """Darwin (and any non-Linux POSIX): no sound creation proof exists, so the
    helper refuses typed BEFORE mkdirat. Modelled by the platform gate on this
    host (CURRENT-source; NOT native Darwin evidence)."""

    def test_darwin_refuses_typed_before_creating_anything(self):
        base = Path(tempfile.mkdtemp())
        self.addCleanup(DirectoryCreationCustodyTests._remove, base)
        staging = base / "directories"
        staging.mkdir(mode=0o700)
        calls = []
        with (
            mock.patch.object(filesystem.sys, "platform", "darwin"),
            mock.patch.object(filesystem.os, "mkdir", lambda *a, **k: calls.append(a)),
        ):
            with self.assertRaises(filesystem.DirectoryCreationCustodyError) as raised:
                filesystem.create_witnessed_directory(staging / "00000", 0o755)
        self.assertEqual(
            raised.exception.code, "project.layout.directory_creation_unproved"
        )
        self.assertIn("darwin", str(raised.exception))
        self.assertEqual(calls, [])
        self.assertEqual(os.listdir(staging), [])


class _FakeKernel:
    """Mocked kernel: CONSTRUCTION evidence only, never native Windows proof."""

    def __init__(self):
        self.calls = []

    def open_reparse_aware(self, path, **sharing):
        self.calls.append(("open", path, tuple(sorted(sharing.items()))))
        return 111 if len(self.calls) == 1 else 333

    def file_identity(self, handle):
        return (1, 0, {111: 7, 222: 9, 333: 9}[handle])

    def close(self, handle):
        self.calls.append(("close", handle))


class WindowsCreatingHandleConstructionTests(unittest.TestCase):
    """Mirrors Codex's codex-windows-directory-unicode-source-counter: the
    Windows helper's ctypes structures and NtCreateFile call are built with a
    mocked kernel on any host. Not native qualification."""

    def setUp(self):
        self.base = Path(tempfile.mkdtemp())
        self.addCleanup(os.rmdir, self.base)
        self.target = self.base / "00000"
        self.kernel = _FakeKernel()
        self.seen = {}

    def _create(self, status):
        def nt_create_file(*arguments):
            created, access, attributes, _io, size, flags, share = arguments[:7]
            disposition, options, ea, ea_length = arguments[7:]
            value = attributes._obj
            self.seen.update(
                name=value.name.contents.buffer,
                length=value.name.contents.length,
                root=value.root,
                access=access,
                share=share,
                disposition=disposition,
                options=options,
            )
            if status == 0:
                os.mkdir(self.target)
                self.addCleanup(os.rmdir, self.target)
                created._obj.value = 222
            return status

        security = {"kind": "windows"}
        with (
            mock.patch(
                "literate_ai.adapters.project_layout_held_controls._kernel",
                lambda: self.kernel,
            ),
            mock.patch.object(filesystem, "_nt_create_file", lambda: nt_create_file),
            mock.patch(
                "literate_ai.adapters.project_layout_native_security."
                "native_security_identity_of_handle",
                lambda handle: security if handle == 222 else None,
            ),
        ):
            return filesystem._create_witnessed_directory_windows(self.target, 0o700)

    def test_creating_handle_call_is_constructed_relative_to_the_held_parent(self):
        node, security = self._create(0)
        self.assertEqual(security, {"kind": "windows"})
        live = self.target.lstat()
        self.assertEqual(node, [live.st_dev, live.st_ino, live.st_mode])
        self.assertEqual(self.seen["name"], "00000")
        import ctypes

        # Bytes without terminator; wchar_t is 2 bytes on Windows.
        self.assertEqual(self.seen["length"], 5 * ctypes.sizeof(ctypes.c_wchar))
        self.assertEqual(self.seen["root"], 111)
        self.assertEqual(self.seen["disposition"], filesystem._FILE_CREATE)
        self.assertTrue(self.seen["options"] & filesystem._FILE_DIRECTORY_FILE)
        self.assertTrue(self.seen["options"] & filesystem._FILE_OPEN_REPARSE_POINT)
        self.assertFalse(self.seen["share"] & 0x4)  # never FILE_SHARE_DELETE
        self.assertEqual(
            self.kernel.calls[0], ("open", str(self.base), (("share_delete", False),))
        )
        self.assertEqual(
            [call for call in self.kernel.calls if call[0] == "close"],
            [("close", 333), ("close", 222), ("close", 111)],
        )

    def test_name_collision_status_refuses_typed_and_closes_only_the_parent(self):
        with self.assertRaises(filesystem.DirectoryCreationCustodyError) as raised:
            self._create(-1073741771)  # STATUS_OBJECT_NAME_COLLISION
        self.assertIn("0xc0000035", str(raised.exception))
        self.assertFalse(os.path.lexists(self.target))
        self.assertEqual(
            [call for call in self.kernel.calls if call[0] == "close"],
            [("close", 111)],
        )


_STAGE_PREFIX = ".framework-placement-"


@unittest.skipUnless(_LINUX, "kernel creation custody (Linux inotify)")
class SharedParentStageTests(unittest.TestCase):
    """REAL Linux counters for the name-filtered shared-parent creating
    witness (``create_witnessed_stage``). The fixture patches only ``mkdir``:
    after the real ``mkdirat`` of the owner's random name returns and BEFORE
    the helper opens it, an adversary action runs against the real kernel.
    CURRENT-source helper evidence; not a public journey, not native Darwin
    or Windows."""

    def setUp(self):
        self.base = Path(tempfile.mkdtemp())
        self.addCleanup(DirectoryCreationCustodyTests._remove, self.base)
        # A SHARED parent: group/other bits, not the owner's private staging.
        self.shared = self.base / "shared"
        self.shared.mkdir()
        os.chmod(self.shared, 0o755)
        self.outside = self.base / "outside"
        self.outside.mkdir(mode=0o700)

    def _hooked(self, action):
        real, nodes = os.mkdir, {}
        self._last = nodes

        def mkdir(name, mode=0o777, *, dir_fd=None):
            real(name, mode, dir_fd=dir_fd)
            if not str(name).startswith(_STAGE_PREFIX) or "created" in nodes:
                return
            created = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
            nodes.update(
                name=name,
                created=(created.st_dev, created.st_ino),
                created_mode=stat.S_IMODE(created.st_mode),
            )
            action(name, dir_fd, nodes)

        return mkdir, nodes

    def _create(self, action, **keywords):
        mkdir, nodes = self._hooked(action)
        with mock.patch.object(filesystem.os, "mkdir", mkdir):
            # 0o500 is private but differs from the creation mode, so any
            # chmod of an unproved node would be visible.
            stage = filesystem.create_witnessed_stage(
                self.shared, _STAGE_PREFIX, mode=0o500, **keywords
            )
        return stage, nodes

    def _refused(self, action, **keywords):
        with self.assertRaises(filesystem.DirectoryCreationCustodyError) as raised:
            self._create(action, **keywords)
        self.assertEqual(
            raised.exception.code, "project.layout.directory_creation_unproved"
        )
        return raised.exception

    def _foreign_mkdir(self, name, dir_fd, nodes):
        os.mkdir(name, nodes["created_mode"], dir_fd=dir_fd)
        foreign = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
        nodes["foreign"] = (foreign.st_dev, foreign.st_ino)

    def _assert_unchanged(self, path, identity, mode):
        live = path.lstat()
        self.assertTrue(stat.S_ISDIR(live.st_mode))
        self.assertEqual((live.st_dev, live.st_ino), identity)
        self.assertEqual(stat.S_IMODE(live.st_mode), mode)  # never chmod'd

    def test_owner_stage_is_created_private_and_witnessed(self):
        stage = filesystem.create_witnessed_stage(self.shared, _STAGE_PREFIX)
        name = stage.path.name
        self.assertEqual(stage.path.parent, self.shared)
        self.assertTrue(name.startswith(_STAGE_PREFIX))
        self.assertRegex(name[len(_STAGE_PREFIX) :], r"^[0-9a-f]{32}$")
        live, parent = stage.path.lstat(), self.shared.lstat()
        self.assertEqual(stage.node, [live.st_dev, live.st_ino, live.st_mode])
        self.assertEqual(stat.S_IMODE(live.st_mode), 0o700)
        self.assertEqual(
            stage.parent_node, [parent.st_dev, parent.st_ino, parent.st_mode]
        )
        self.assertEqual(stage.security["mode"], 0o700)
        self.assertEqual(set(stage.security["acl"].values()), {None})
        self.assertEqual(stage.parent_security["mode"], 0o755)
        # The stage is a valid PRIVATE parent for the strict helper.
        node, _security = filesystem.create_witnessed_directory(
            stage.path / "after", 0o700
        )
        self.assertEqual(node[1], (stage.path / "after").lstat().st_ino)

    def test_private_parent_predicate_is_not_waived_for_shared_parents(self):
        with self.assertRaises(filesystem.DirectoryCreationCustodyError):
            filesystem.create_witnessed_directory(self.shared / "00000", 0o700)
        self.assertEqual(os.listdir(self.shared), [])

    def test_same_mode_swap_of_the_target_is_refused_with_both_nodes(self):
        def action(name, dir_fd, nodes):
            os.rename(name, "original", src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
            self._foreign_mkdir(name, dir_fd, nodes)

        self._refused(action)
        nodes = self._last
        self._assert_unchanged(
            self.shared / "original", nodes["created"], nodes["created_mode"]
        )
        self._assert_unchanged(
            self.shared / nodes["name"], nodes["foreign"], nodes["created_mode"]
        )

    def test_rename_away_and_replace_is_refused_with_both_nodes(self):
        def action(name, dir_fd, nodes):
            os.rename(name, self.outside / "original", src_dir_fd=dir_fd)
            self._foreign_mkdir(name, dir_fd, nodes)

        self._refused(action)
        nodes = self._last
        self._assert_unchanged(
            self.outside / "original", nodes["created"], nodes["created_mode"]
        )
        self._assert_unchanged(
            self.shared / nodes["name"], nodes["foreign"], nodes["created_mode"]
        )

    def test_foreign_directory_renamed_onto_the_target_is_refused(self):
        def action(name, dir_fd, nodes):
            foreign = self.outside / "foreign"
            foreign.mkdir(mode=nodes["created_mode"])
            nodes["foreign"] = (foreign.lstat().st_dev, foreign.lstat().st_ino)
            os.rename(foreign, name, dst_dir_fd=dir_fd)  # replaces the empty dir

        self._refused(action)
        nodes = self._last
        self._assert_unchanged(
            self.shared / nodes["name"], nodes["foreign"], nodes["created_mode"]
        )

    def test_delete_and_recreate_is_refused_preserving_the_substitute(self):
        def action(name, dir_fd, nodes):
            os.rmdir(name, dir_fd=dir_fd)
            self._foreign_mkdir(name, dir_fd, nodes)  # the inode may be reused

        self._refused(action)
        nodes = self._last
        self._assert_unchanged(
            self.shared / nodes["name"], nodes["foreign"], nodes["created_mode"]
        )

    def test_unrelated_sibling_traffic_is_ignored(self):
        def action(name, dir_fd, nodes):
            os.mkdir("sibling", dir_fd=dir_fd)
            os.rename("sibling", "sibling-moved", src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
            os.rename("sibling-moved", self.outside / "sibling", src_dir_fd=dir_fd)
            descriptor = os.open("file", os.O_CREAT | os.O_WRONLY, 0o600, dir_fd=dir_fd)
            os.close(descriptor)
            os.unlink("file", dir_fd=dir_fd)
            os.mkdir(name + "-lookalike", dir_fd=dir_fd)

        stage, nodes = self._create(action)
        live = stage.path.lstat()
        self.assertEqual((live.st_dev, live.st_ino), nodes["created"])
        self.assertEqual(stat.S_IMODE(live.st_mode), 0o500)
        self.assertEqual(
            sorted(os.listdir(self.shared)),
            sorted([nodes["name"], nodes["name"] + "-lookalike"]),
        )

    def test_queue_overflow_is_refused_preserving_the_node(self):
        with open("/proc/sys/fs/inotify/max_queued_events", encoding="ascii") as f:
            limit = int(f.read())

        def action(name, dir_fd, nodes):
            for index in range(limit // 2 + 8):
                sibling = f"s{index}"
                os.close(
                    os.open(sibling, os.O_CREAT | os.O_WRONLY, 0o600, dir_fd=dir_fd)
                )
                os.unlink(sibling, dir_fd=dir_fd)

        error = self._refused(action)
        self.assertIn("overflow", str(error))
        nodes = self._last
        self._assert_unchanged(
            self.shared / nodes["name"], nodes["created"], nodes["created_mode"]
        )

    def test_parent_substitution_during_creation_is_refused_with_both_parents(self):
        held_away = self.base / "shared-held"

        def action(name, dir_fd, nodes):
            os.rename(self.shared, held_away)
            self.shared.mkdir(mode=0o755)  # a substitute at the parent path
            nodes["substitute"] = self.shared.lstat().st_ino

        error = self._refused(action)
        self.assertIn("parent", str(error))
        nodes = self._last
        self._assert_unchanged(
            held_away / nodes["name"], nodes["created"], nodes["created_mode"]
        )
        self.assertEqual(self.shared.lstat().st_ino, nodes["substitute"])
        self.assertEqual(os.listdir(self.shared), [])

    def test_recorded_parent_mismatch_refuses_before_creation(self):
        from literate_ai.adapters.project_layout_native_security import (
            native_security_identity,
        )

        recorded = self.shared.lstat()
        expected = {
            "node": [recorded.st_dev, recorded.st_ino],
            "security": native_security_identity(self.shared),
        }
        # Substituted parent (new node at the same path).
        os.rename(self.shared, self.base / "shared-original")
        self.shared.mkdir(mode=0o755)
        calls = []
        with mock.patch.object(filesystem.os, "mkdir", lambda *a, **k: calls.append(a)):
            with self.assertRaises(filesystem.DirectoryCreationCustodyError):
                filesystem.create_witnessed_stage(
                    self.shared, _STAGE_PREFIX, expected_parent=expected
                )
        self.assertEqual(calls, [])
        # Same node, changed security.
        os.rmdir(self.shared)
        os.rename(self.base / "shared-original", self.shared)
        os.chmod(self.shared, 0o775)
        with self.assertRaises(filesystem.DirectoryCreationCustodyError):
            filesystem.create_witnessed_stage(
                self.shared, _STAGE_PREFIX, expected_parent=expected
            )
        self.assertEqual(os.listdir(self.shared), [])
        # Matching record: created.
        os.chmod(self.shared, 0o755)
        stage = filesystem.create_witnessed_stage(
            self.shared, _STAGE_PREFIX, expected_parent=expected
        )
        self.assertEqual(stage.parent_security, expected["security"])

    def test_inherited_default_acl_is_validated_then_removed(self):
        import shutil
        import subprocess

        if shutil.which("setfacl") is None:
            self.skipTest("setfacl unavailable")
        result = subprocess.run(
            ["setfacl", "-d", "-m", "u::rwx,g::rx,o::-", str(self.shared)],
            capture_output=True,
            check=False,
        )
        if result.returncode != 0:
            self.skipTest("filesystem without POSIX ACLs")
        stage = filesystem.create_witnessed_stage(self.shared, _STAGE_PREFIX)
        self.assertIsNotNone(stage.parent_security["acl"]["system.posix_acl_default"])
        self.assertEqual(set(stage.security["acl"].values()), {None})
        self.assertEqual(stage.security["mode"], 0o700)

    def test_non_private_stage_mode_is_rejected_before_anything(self):
        with self.assertRaises(ValueError):
            filesystem.create_witnessed_stage(self.shared, _STAGE_PREFIX, mode=0o750)
        self.assertEqual(os.listdir(self.shared), [])

    def test_renewal_adapter_returns_create_owned_staging_shape(self):
        path, parent_node, witnesses = filesystem.create_witnessed_staging(
            self.shared, ".catalog-renewal-", ("after", "directories")
        )
        parent = self.shared.lstat()
        self.assertEqual(parent_node, [parent.st_dev, parent.st_ino, parent.st_mode])
        self.assertEqual(set(witnesses), {".", "after", "directories"})
        for key, (node, security) in witnesses.items():
            live = (path / key).lstat() if key != "." else path.lstat()
            self.assertEqual(node, [live.st_dev, live.st_ino, live.st_mode])
            self.assertEqual(
                security,
                {
                    "kind": "posix",
                    "mode": 0o700,
                    "uid": live.st_uid,
                    "gid": live.st_gid,
                    "acl": {name: None for name in security["acl"]},
                },
            )
        self.assertEqual(sorted(os.listdir(path)), ["after", "directories"])

    def _swap_stage(self, stage, original):
        nodes = {"original": stage.lstat().st_ino}
        os.rename(stage, original)
        stage.mkdir(mode=0o700)
        nodes["foreign"] = stage.lstat().st_ino
        return nodes

    def _assert_swap_refused(self, nodes, stage, original, members=("after", "before")):
        self.assertEqual(stage.lstat().st_ino, nodes["foreign"])
        self.assertEqual(os.listdir(stage), [])  # the foreign node is untouched
        self.assertEqual(stat.S_IMODE(stage.lstat().st_mode), 0o700)
        self.assertEqual(original.lstat().st_ino, nodes["original"])
        self.assertEqual(sorted(os.listdir(original)), sorted(members))

    def test_codex_counter_stage_swapped_at_parent_close_is_never_written(self):
        # Codex core15-stage-parent-counter.py, verbatim injection: a REAL
        # substitution of the stage when the shared parent's descriptor is
        # closed. No product function is patched.
        parent, close, swapped = self.shared.lstat(), os.close, {}
        original = self.base / "original"

        def swap_at_close(fd):
            try:
                current = os.fstat(fd)
                mine = (current.st_dev, current.st_ino) == (
                    parent.st_dev,
                    parent.st_ino,
                )
            except OSError:
                mine = False
            close(fd)
            stages = list(self.shared.glob(".stage-*"))
            if mine and not swapped and len(stages) == 1:
                swapped.update(self._swap_stage(stages[0], original), path=stages[0])

        with mock.patch.object(os, "close", swap_at_close):
            try:
                path, _parent, witnesses = filesystem.create_witnessed_staging(
                    self.shared, ".stage-", ("before", "after")
                )
            except filesystem.DirectoryCreationCustodyError:
                path = witnesses = None
        self.assertTrue(swapped)
        self._assert_swap_refused(swapped, swapped["path"], original)
        if witnesses is not None:
            # The swap came after the helper's last use of its descriptors:
            # the caller's binding refuses before any path-based use.
            with self.assertRaises(filesystem.DirectoryCreationCustodyError) as raised:
                filesystem.require_stage_bound(path, witnesses)
            self.assertEqual(
                raised.exception.code, "project.layout.directory_creation_unproved"
            )
        self._assert_swap_refused(swapped, swapped["path"], original)

    def test_stage_swapped_before_the_first_child_keeps_children_in_the_original(
        self,
    ):
        real, swapped = os.mkdir, {}
        original = self.base / "original"

        def mkdir(name, mode=0o777, *, dir_fd=None):
            if name == "before" and not swapped:
                stages = list(self.shared.glob(".stage-*"))
                swapped.update(self._swap_stage(stages[0], original), path=stages[0])
            real(name, mode, dir_fd=dir_fd)

        with mock.patch.object(filesystem.os, "mkdir", mkdir):
            with self.assertRaises(filesystem.DirectoryCreationCustodyError) as raised:
                filesystem.create_witnessed_staging(
                    self.shared, ".stage-", ("before", "after")
                )
        self.assertEqual(
            raised.exception.code, "project.layout.directory_creation_unproved"
        )
        # The child witness on the HELD stage sees the stage moved
        # (IN_MOVE_SELF) and refuses at the first child, which was created
        # in the ORIGINAL and is retained there; the foreign node is empty.
        self._assert_swap_refused(
            swapped, swapped["path"], original, members=("before",)
        )

    def test_darwin_refuses_typed_before_creating_the_stage(self):
        calls = []
        with (
            mock.patch.object(filesystem.sys, "platform", "darwin"),
            mock.patch.object(filesystem.os, "mkdir", lambda *a, **k: calls.append(a)),
        ):
            with self.assertRaises(filesystem.DirectoryCreationCustodyError) as raised:
                filesystem.create_witnessed_stage(self.shared, _STAGE_PREFIX)
        self.assertIn("darwin", str(raised.exception))
        self.assertEqual(calls, [])
        self.assertEqual(os.listdir(self.shared), [])


class WindowsSharedStageConstructionTests(unittest.TestCase):
    """MOCKED KERNEL (construction evidence only, NOT native Windows proof):
    the shared-parent top stage on Windows is one ``NtCreateFile``
    ``FILE_CREATE|FILE_DIRECTORY_FILE`` relative to the held parent handle,
    bound to the recorded parent identity and security."""

    def setUp(self):
        self.base = Path(tempfile.mkdtemp())
        self.addCleanup(DirectoryCreationCustodyTests._remove, self.base)
        self.kernel = _FakeKernel()
        self.seen = {}

    def _run(self, call, parent_security=("parent-acl",)):
        def nt_create_file(*arguments):
            created, _access, attributes = arguments[:3]
            value = attributes._obj
            self.seen.update(
                name=value.name.contents.buffer,
                root=value.root,
                disposition=arguments[7],
            )
            os.mkdir(self.base / self.seen["name"])
            created._obj.value = 222
            return 0

        def security(handle):
            return {111: {"kind": "nt", "dacl": parent_security}, 222: {"kind": "nt"}}[
                handle
            ]

        with (
            mock.patch.object(filesystem, "_windows", lambda: True),
            mock.patch(
                "literate_ai.adapters.project_layout_held_controls._kernel",
                lambda: self.kernel,
            ),
            mock.patch.object(filesystem, "_nt_create_file", lambda: nt_create_file),
            mock.patch(
                "literate_ai.adapters.project_layout_native_security."
                "native_security_identity_of_handle",
                security,
            ),
        ):
            return call()

    def test_stage_is_created_relative_to_the_held_bound_parent(self):
        expected = {
            "node": [1, 0, 7],
            "security": {"kind": "nt", "dacl": ("parent-acl",)},
        }
        stage = self._run(
            lambda: filesystem.create_witnessed_stage(
                self.base, _STAGE_PREFIX, expected_parent=expected
            )
        )
        self.assertTrue(self.seen["name"].startswith(_STAGE_PREFIX))
        self.assertEqual(self.seen["root"], 111)
        self.assertEqual(self.seen["disposition"], filesystem._FILE_CREATE)
        self.assertEqual(stage.path, self.base / self.seen["name"])
        self.assertEqual(stage.parent_node, [1, 0, 7])
        self.assertEqual(stage.parent_security, expected["security"])
        self.assertEqual(stage.security, {"kind": "nt"})

    def test_recorded_parent_mismatch_refuses_before_nt_create_file(self):
        expected = {"node": [1, 0, 7], "security": {"kind": "nt", "dacl": ("other",)}}
        with self.assertRaises(filesystem.DirectoryCreationCustodyError):
            self._run(
                lambda: filesystem.create_witnessed_stage(
                    self.base, _STAGE_PREFIX, expected_parent=expected
                )
            )
        self.assertEqual(self.seen, {})
        self.assertEqual(os.listdir(self.base), [])
        self.assertEqual(
            [call for call in self.kernel.calls if call[0] == "close"],
            [("close", 111)],
        )


class _StagingKernel:
    """Mocked kernel for the Windows staging adapter: handles are allocated
    per open/create; identities are distinct. CONSTRUCTION evidence only."""

    def __init__(self):
        self.next, self.identity, self.calls = 100, {}, []

    def handle(self, identity):
        self.next += 1
        self.identity[self.next] = identity
        return self.next

    def open_reparse_aware(self, path, **sharing):
        self.calls.append(("open", path))
        return self.handle(("path", str(path)))

    def file_identity(self, handle):
        return self.identity[handle]

    def close(self, handle):
        self.calls.append(("close", handle))


class WindowsStagingAdapterConstructionTests(unittest.TestCase):
    """MOCKED KERNEL (NOT native Windows proof): the staging adapter creates
    every child by ``NtCreateFile`` RELATIVE TO THE HELD STAGE HANDLE."""

    def test_children_are_created_relative_to_the_held_stage_handle(self):
        base = Path(tempfile.mkdtemp())
        self.addCleanup(DirectoryCreationCustodyTests._remove, base)
        kernel, created = _StagingKernel(), []

        def nt_create_file(*arguments):
            handle_out, _access, attributes = arguments[:3]
            value = attributes._obj
            name, root = value.name.contents.buffer, value.root
            parent = base if not created else base / created[0][0]
            if created:
                self.assertEqual(root, created[0][1])  # the held stage handle
            os.mkdir(parent / name)
            handle = kernel.handle(("path", str(parent / name)))
            created.append((name, handle))
            handle_out._obj.value = handle
            return 0

        with (
            mock.patch.object(filesystem, "_windows", lambda: True),
            mock.patch(
                "literate_ai.adapters.project_layout_held_controls._kernel",
                lambda: kernel,
            ),
            mock.patch.object(filesystem, "_nt_create_file", lambda: nt_create_file),
            mock.patch(
                "literate_ai.adapters.project_layout_native_security."
                "native_security_identity_of_handle",
                lambda handle: {
                    "kind": "nt",
                    "handle_identity": kernel.identity[handle],
                },
            ),
        ):
            path, parent_node, witnesses = filesystem.create_witnessed_staging(
                base, ".stage-", ("before", "after")
            )
        self.assertEqual([name for name, _h in created][1:], ["before", "after"])
        self.assertEqual(path, base / created[0][0])
        self.assertEqual(parent_node, ["path", str(base)])
        self.assertEqual(set(witnesses), {".", "before", "after"})
        stage_handle = created[0][1]
        # The stage handle is closed only after every child was created.
        closes = [call[1] for call in kernel.calls if call[0] == "close"]
        self.assertLess(
            max(closes.index(handle) for _n, handle in created[1:]),
            closes.index(stage_handle),
        )


if __name__ == "__main__":
    unittest.main()

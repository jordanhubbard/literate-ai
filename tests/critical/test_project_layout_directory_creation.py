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
            mock.patch.object(
                filesystem.os, "mkdir", lambda *a, **k: calls.append(a)
            ),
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


if __name__ == "__main__":
    unittest.main()

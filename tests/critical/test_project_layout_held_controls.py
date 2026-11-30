"""Held layout coordination custody (PROJECT-LAYOUT-001 S4).

The model classes run on every host: they select the Windows branches through
module indirections and a fake ``_Kernel32Windows`` whose file identity is the
POSIX (dev, ino), so registry, identity binding, read-through-holder and lock
handoff logic are exercised here. They do NOT prove Win32 semantics (mandatory
byte-range locks, FILE_SHARE_DELETE renames); the native class does, on Windows.
"""

from __future__ import annotations

import os
import sys
import tempfile
import types
import unittest
from contextlib import ExitStack, contextmanager
from pathlib import Path
from unittest.mock import patch

from literate_ai._cache_lock import CacheLockError, _acquire, exclusive_cache_lock
from literate_ai.adapters import component_namespace_closing as physical
from literate_ai.adapters import project_layout_continuation as continuation
from literate_ai.adapters import project_layout_held_controls as held
from literate_ai.adapters import project_layout_migration as migration
from literate_ai.adapters import project_layout_planning as planning
from literate_ai.adapters.project_layout_planning import ProjectLayoutPlanError


class _FakeKernel:
    def __init__(self):
        self.opens = []

    def open_reparse_aware(self, path, *, share_delete=True, share_write=True):
        self.opens.append((Path(path).name, share_delete, share_write))
        return os.open(path, os.O_RDONLY)

    def file_identity(self, handle):
        node = os.fstat(handle)
        return node.st_dev, 0, node.st_ino

    def close(self, handle):
        os.close(handle)


class _WindowsOS:
    """Only ``name`` differs; pathlib keeps using the real module."""

    name = "nt"

    def __getattr__(self, attribute):
        return getattr(os, attribute)


@contextmanager
def _windows_model(kernel):
    fake_msvcrt = types.SimpleNamespace(
        open_osfhandle=lambda handle, _flags: handle,
        get_osfhandle=lambda descriptor: descriptor,
    )
    # Select the Windows branches WITHOUT substituting any sealed delegate of
    # project_layout_held_controls: only its ``os`` module view, the native
    # kernel class it instantiates, and the msvcrt module are modeled.
    with (
        patch.object(held, "os", _WindowsOS()),
        patch("literate_ai._cache_lock._Kernel32Windows", lambda: kernel),
        patch.dict(sys.modules, {"msvcrt": fake_msvcrt}),
    ):
        yield


class HeldControlPosixDefaultTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.lock = self.root / ".component.operation.write.lock"
        self.lock.write_bytes(b"\0")

    @unittest.skipIf(os.name == "nt", "POSIX default branch only")
    def test_posix_registry_is_inert_and_directory_uses_descriptors(self):
        with ExitStack() as stack:
            directory = held.hold_directory(self.root, stack)
            fd = directory.open_control(self.lock.name, Path("/unused"))
            stack.callback(os.close, fd)
            node = self.root.lstat()
            self.assertEqual(
                directory.node(Path("/unused")),
                [node.st_dev, node.st_ino, node.st_mode],
            )
            with held.registered([fd]):
                self.assertIsNone(held.held_view(self.lock))
            self.assertEqual(held.descriptor_native(fd)[0], "posix")
            # The original reader path is unchanged.
            self.assertEqual(
                continuation._coordination_view(self.lock)["native_kind"], "posix"
            )


class HeldControlWindowsModelTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.lock = self.root / ".component.operation.write.lock"
        self.lock.write_bytes(b"\0")
        self.kernel = _FakeKernel()

    def test_unregistered_or_foreign_file_falls_back_to_original_reader(self):
        with _windows_model(self.kernel):
            self.assertIsNone(held.held_view(self.lock))
            other = self.root / "other.lock"
            other.write_bytes(b"\0")
            fd = os.open(other, os.O_RDONLY)
            self.addCleanup(os.close, fd)
            with held.registered([fd]):
                self.assertIsNone(held.held_view(self.lock))

    def test_view_through_holder_matches_original_reader_bytes_and_node(self):
        original = continuation._coordination_view(self.lock)
        fd = os.open(self.lock, os.O_RDONLY)
        self.addCleanup(os.close, fd)
        os.lseek(fd, 1, os.SEEK_SET)
        with _windows_model(self.kernel), held.registered([fd]):
            view = continuation._coordination_view(self.lock)
        self.assertEqual(view["native_kind"], "nt")
        self.assertEqual(view["native_node"], list(self.kernel.file_identity(fd)))
        for key in ("node", "mode", "identity", "size"):
            self.assertEqual(view[key], original[key])
        self.assertEqual(os.lseek(fd, 0, os.SEEK_CUR), 1)  # holder position kept

    def test_replaced_name_is_not_read_through_stale_holder(self):
        fd = os.open(self.lock, os.O_RDONLY)
        self.addCleanup(os.close, fd)
        self.lock.rename(self.root / "moved.lock")
        self.lock.write_bytes(b"\0")
        with _windows_model(self.kernel), held.registered([fd]):
            self.assertIsNone(held.held_view(self.lock))

    def test_registration_is_scoped(self):
        fd = os.open(self.lock, os.O_RDONLY)
        self.addCleanup(os.close, fd)
        with _windows_model(self.kernel):
            with held.registered([fd]):
                self.assertIsNotNone(held.held_view(self.lock))
            self.assertIsNone(held.held_view(self.lock))

    def test_capture_reads_held_locks_through_holder(self):
        (self.root / "data.txt").write_bytes(b"payload")
        expected, _ = planning._capture(self.root)
        fd = os.open(self.lock, os.O_RDONLY)
        self.addCleanup(os.close, fd)
        calls = []
        original = planning.held_read

        def spy(path):
            result = original(path)
            calls.append((Path(path).name, result is not None))
            return result

        with (
            _windows_model(self.kernel),
            held.registered([fd]),
            patch.object(planning, "os", _WindowsOS()),
            patch.object(planning, "held_read", spy),
        ):
            observed, contents = planning._capture(self.root)
        self.assertEqual(observed, expected)
        self.assertEqual(contents[self.lock.name], b"\0")
        self.assertIn((self.lock.name, True), calls)
        self.assertIn(("data.txt", False), calls)

    def test_unread_census_never_opens_the_named_file(self):
        observed, contents = planning._capture(
            self.root, unread=frozenset({self.lock.name})
        )
        self.assertIsNone(observed[self.lock.name]["identity"])
        self.assertEqual(observed[self.lock.name]["size"], 1)
        self.assertNotIn(self.lock.name, contents)

    def test_directory_hold_uses_delete_sharing_and_follows_its_rename(self):
        source = self.root / "component"
        source.mkdir()
        control = source / self.lock.name
        control.write_bytes(b"\0")
        with _windows_model(self.kernel), ExitStack() as stack:
            directory = held.hold_directory(source, stack)
            fd = directory.open_control(control.name, source)
            stack.callback(os.close, fd)
            self.assertIn(("component", True, True), self.kernel.opens)
            self.assertIn((control.name, True, True), self.kernel.opens)
            archive = self.root / "archive"
            source.rename(archive)
            node = archive.lstat()
            self.assertEqual(
                directory.node(archive), [node.st_dev, node.st_ino, node.st_mode]
            )
            source.mkdir()  # a different directory at the old name
            self.assertIsNone(directory.node(source))
            with self.assertRaises(ProjectLayoutPlanError):
                # A same-named control in the substituted directory refuses.
                (source / control.name).write_bytes(b"\0")
                directory.open_control(control.name, source)

    @unittest.skipIf(os.name == "nt", "symlink creation is a POSIX model detail")
    def test_directory_hold_refuses_redirected_control(self):
        source = self.root / "component"
        source.mkdir()
        (source / "link.lock").symlink_to(self.lock)
        with _windows_model(self.kernel), ExitStack() as stack:
            directory = held.hold_directory(source, stack)
            with self.assertRaises(ProjectLayoutPlanError):
                directory.open_control("link.lock", source)


class HeldControlDelegateSealTests(unittest.TestCase):
    """A borrowed callback that substitutes a held-control delegate is refused.

    Each owner that depends on ``project_layout_held_controls`` keeps its
    existing original-delegate check; these counters substitute one attribute
    from inside a callback (as a hostile in-process hook would) and require the
    owner's next use to refuse before the substitute is called.
    """

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.lock = self.root / ".component.operation.write.lock"
        self.lock.write_bytes(b"\0")
        self.called = []

    def borrowed(self, module, name):
        """Return a callback that substitutes ``module.name`` when invoked."""
        original = vars(module)[name]
        self.addCleanup(setattr, module, name, original)

        def substitute(*args, **kwargs):
            self.called.append(name)
            return original(*args, **kwargs)

        def callback():
            setattr(module, name, substitute)

        return callback

    def refused(self, code, operation):
        with self.assertRaises(ProjectLayoutPlanError) as raised:
            operation()
        self.assertEqual(raised.exception.code, code)
        self.assertIn("held-control delegate", raised.exception.message)
        self.assertEqual(self.called, [])

    def test_continuation_refuses_substituted_holder_reader(self):
        continuation._coordination_view(self.lock)  # original path is admitted
        self.borrowed(held, "held_read")()
        self.refused(
            "project.layout.recovery_conflict",
            lambda: continuation._coordination_view(self.lock),
        )

    def test_continuation_refuses_substituted_imported_name(self):
        self.borrowed(continuation, "registered")()
        self.refused(
            "project.layout.recovery_conflict",
            lambda: continuation._coordination_view(self.lock),
        )

    def test_closing_refuses_substituted_native_key_dependency(self):
        fd = os.open(self.lock, os.O_RDONLY)
        self.addCleanup(os.close, fd)
        physical._file_record(fd)
        self.borrowed(held, "_windows")()
        self.refused(
            "project.layout.source_namespace_closure",
            lambda: physical._file_record(fd),
        )

    def test_closing_refuses_substituted_directory_holder(self):
        self.borrowed(physical, "hold_directory")()
        self.refused("project.layout.source_namespace_closure", physical._held_current)

    def test_closing_refuses_a_replaced_check(self):
        physical_check = physical._held_current
        self.addCleanup(setattr, physical, "_held_current", physical_check)
        physical._held_current = lambda: None
        self.refused("project.layout.source_namespace_closure", physical_check)

    def test_finalization_refuses_substituted_held_delegates(self):
        from literate_ai.adapters import project_layout_catalog_finalization as final

        final._bindings()
        for module, name in (
            (held, "hold_directory"),
            (held, "_kernel"),
            (held, "_open_osfhandle"),
            (final, "registered"),
        ):
            with self.subTest(name=name):
                original = vars(module)[name]
                self.borrowed(module, name)()
                try:
                    with self.assertRaises(ProjectLayoutPlanError) as raised:
                        final._bindings()
                    self.assertEqual(
                        raised.exception.code,
                        "project.layout.catalog_finalization_conflict",
                    )
                finally:
                    setattr(module, name, original)
                final._bindings()

    def test_metadata_refuses_substituted_planner_holder_reader(self):
        migration._held_current()
        self.borrowed(planning, "held_read")()
        self.refused("project.layout.recovery_conflict", migration._held_current)
        self.refused(
            "project.layout.recovery_conflict",
            lambda: migration._inspect(self.root, self.root, {}),
        )

    def test_metadata_refuses_code_swap_without_rebinding(self):
        code = held.held_read.__code__
        self.addCleanup(setattr, held.held_read, "__code__", code)
        held.held_read.__code__ = (lambda path: None).__code__
        self.refused("project.layout.recovery_conflict", migration._held_current)


class ClosingRecordNativeKindTests(unittest.TestCase):
    def row(self, kind, native):
        return {"node": [1, 2, 0o100600], "native_kind": kind, "native_node": native}

    def test_posix_accepts_only_posix_dev_ino(self):
        with patch.object(physical, "os", types.SimpleNamespace(name="posix")):
            self.assertTrue(physical._native_key(self.row("posix", [1, 2])))
            self.assertFalse(physical._native_key(self.row("nt", [1, 0, 2])))
            self.assertFalse(physical._native_key(self.row("posix", [1, 3])))

    def test_windows_accepts_only_nt_volume_file_index(self):
        with patch.object(physical, "os", types.SimpleNamespace(name="nt")):
            self.assertTrue(physical._native_key(self.row("nt", [7, 0, 9])))
            self.assertFalse(physical._native_key(self.row("posix", [1, 2])))
            self.assertFalse(physical._native_key(self.row("nt", [7, 9])))
            self.assertFalse(physical._native_key(self.row("nt", [7, -1, 9])))


class MetadataLockHandoffModelTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve() / "project"
        self.future = self.root / ".git" / "journal" / "future"
        self.future.mkdir(parents=True)
        self.target = self.root / "litai"

    def held_elsewhere(self, path):
        try:
            with exclusive_cache_lock(path, timeout_seconds=0, existing_only=True):
                return False
        except CacheLockError:
            return True

    def test_posix_holds_continuously_across_rename(self):
        with ExitStack() as stack:
            reservation = migration._Reservation(self.root, stack, self.future)
            names = [
                path.relative_to(self.future)
                for path in migration._known_locks(self.root, self.future)
            ]
            with patch.object(migration, "os", types.SimpleNamespace(name="posix")):
                with reservation.moving(self.future, self.target):
                    for name in names:
                        self.assertTrue(self.held_elsewhere(self.future / name))
                    self.future.rename(self.target)
            for name in names:
                self.assertTrue(self.held_elsewhere(self.target / name))

    def test_windows_handoff_reacquires_the_same_native_files(self):
        with (
            ExitStack() as stack,
            patch("literate_ai._cache_lock._Kernel32Windows", _FakeKernel),
        ):
            reservation = migration._Reservation(self.root, stack, self.future)
            names = [
                path.relative_to(self.future)
                for path in migration._known_locks(self.root, self.future)
            ]
            before = {name: (self.future / name).stat().st_ino for name in names}
            with patch.object(migration, "os", _WindowsOS()):
                with reservation.moving(self.future, self.target):
                    for name in names:  # released only for the rename
                        self.assertFalse(self.held_elsewhere(self.future / name))
                    self.future.rename(self.target)
            for name in names:
                self.assertEqual((self.target / name).stat().st_ino, before[name])
                self.assertTrue(self.held_elsewhere(self.target / name))

    def test_windows_handoff_refuses_a_replaced_lock_file(self):
        with (
            ExitStack() as stack,
            patch("literate_ai._cache_lock._Kernel32Windows", _FakeKernel),
        ):
            reservation = migration._Reservation(self.root, stack, self.future)
            victim = migration._known_locks(self.root, self.future)[-1]
            name = victim.relative_to(self.future)
            with patch.object(migration, "os", _WindowsOS()):
                with self.assertRaises(ProjectLayoutPlanError) as raised:
                    with reservation.moving(self.future, self.target):
                        self.future.rename(self.target)
                        replacement = self.root / "replacement.lock"
                        replacement.write_bytes(b"\0")
                        os.replace(replacement, self.target / name)
            self.assertEqual(raised.exception.code, "project.layout.recovery_conflict")


@unittest.skipUnless(
    os.name == "nt",
    "native Win32 byte-range lock and FILE_SHARE_DELETE rename semantics",
)
class HeldControlNativeWindowsTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.source = self.root / "component"
        self.source.mkdir()
        self.lock = self.source / ".component.operation.write.lock"
        self.lock.write_bytes(b"\0")

    def test_second_handle_cannot_read_a_held_byte_but_holder_view_can(self):
        with ExitStack() as stack:
            directory = held.hold_directory(self.source, stack)
            fd = directory.open_control(self.lock.name, self.source)
            stack.callback(os.close, fd)
            _acquire(fd, self.lock, timeout_seconds=0)
            from literate_ai._cache_lock import _release

            stack.callback(_release, fd)
            with self.assertRaises(PermissionError):
                self.lock.read_bytes()
            with held.registered([fd]):
                view = continuation._coordination_view(self.lock)
            self.assertEqual(view["native_kind"], "nt")
            self.assertEqual(view["size"], 1)

    def test_held_directory_and_control_survive_exclusive_rename(self):
        from literate_ai._cache_lock import _release
        from literate_ai.adapters.exclusive_directory import (
            directory_node,
            publish_directory_between_owned_parents_exclusive,
        )

        archive_parent = self.root / "retired"
        archive_parent.mkdir()
        archive = archive_parent / "slot"
        with ExitStack() as stack:
            directory = held.hold_directory(self.source, stack)
            fd = directory.open_control(self.lock.name, self.source)
            stack.callback(os.close, fd)
            _acquire(fd, self.lock, timeout_seconds=0)
            stack.callback(_release, fd)
            node = directory_node(self.source)
            publish_directory_between_owned_parents_exclusive(
                self.source,
                archive,
                expected_source=node,
                expected_source_parent=directory_node(self.root),
                expected_destination_parent=directory_node(archive_parent),
            )
            self.assertEqual(directory.node(archive), list(node))
            with held.registered([fd]):
                self.assertIsNotNone(held.held_view(archive / self.lock.name))

    def test_crt_handle_without_delete_sharing_blocks_directory_rename(self):
        """Documents WHY held controls use delete sharing (expected refusal)."""
        fd = os.open(self.lock, os.O_RDONLY | os.O_BINARY)
        try:
            with self.assertRaises(PermissionError):
                os.rename(self.source, self.root / "renamed")
        finally:
            os.close(fd)


if __name__ == "__main__":
    unittest.main()

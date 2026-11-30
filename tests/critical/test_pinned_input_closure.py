from __future__ import annotations

import contextlib
import errno
import hashlib
import os
import stat
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from literate_ai import projects
from literate_ai.contracts.identity import canonical_identity
from literate_ai.projects import PinnedInputClosure, PinnedInputClosureError


class _NonPosixOs:
    """Delegate to the real os module while reporting a Windows os.name."""

    name = "nt"

    def __getattr__(self, attribute):
        return getattr(os, attribute)


class PinnedInputClosureTests(unittest.TestCase):
    def test_bounded_reads_preserve_large_file_capability(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            authority = root / "authority.bin"
            content = b"x" * 1024
            authority.write_bytes(content)
            closure = PinnedInputClosure(
                maximum_files=1,
                maximum_file_bytes=1024**3,
                maximum_total_bytes=1024**3,
            )
            original_open = Path.open
            requests = []
            test = self

            class BudgetedReader:
                def __init__(self, stream):
                    self.stream = stream

                def __enter__(self):
                    return self

                def __exit__(self, *args):
                    return self.stream.__exit__(*args)

                def read(self, size=-1):
                    requests.append(size)
                    test.assertGreaterEqual(size, 0)
                    test.assertLessEqual(size, 1024**2)
                    return self.stream.read(size)

            def open_with_budget(path, mode="r", *args, **kwargs):
                stream = original_open(path, mode, *args, **kwargs)
                if path == authority and mode == "rb":
                    return BudgetedReader(stream)
                return stream

            with patch.object(Path, "open", open_with_budget):
                self.assertEqual(
                    closure.pin(authority, boundary=root, label="authority"), content
                )
                identity = closure.identity
                closure.require_unchanged()
                self.assertEqual(closure.identity, identity)
            self.assertTrue(requests)
            self.assertEqual(closure.file_count, 1)
            self.assertEqual(closure.total_bytes, len(content))

    def test_empty_exact_limit_and_oversized_inputs(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            authority = root / "authority.bin"
            for size in (0, 7, 8, 9):
                with self.subTest(size=size):
                    content = b"x" * size
                    authority.write_bytes(content)
                    closure = PinnedInputClosure(
                        maximum_files=1,
                        maximum_file_bytes=8,
                        maximum_total_bytes=16,
                    )
                    if size > 8:
                        with self.assertRaises(PinnedInputClosureError) as caught:
                            closure.pin(authority, boundary=root, label="authority")
                        self.assertEqual(
                            caught.exception.code, "inputs.closure_file_size_limit"
                        )
                    else:
                        self.assertEqual(
                            closure.pin(authority, boundary=root, label="authority"),
                            content,
                        )
                        closure.require_unchanged()
                        self.assertEqual(closure.total_bytes, size)

    def test_input_growing_during_read_cannot_hide_excess_bytes(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            authority = root / "authority.bin"
            authority.write_bytes(b"x" * (64 * 1024))
            maximum_bytes = 128 * 1024
            closure = PinnedInputClosure(
                maximum_files=1,
                maximum_file_bytes=maximum_bytes,
                maximum_total_bytes=2 * maximum_bytes,
            )
            original_open = Path.open

            class GrowingReader:
                def __init__(self, stream):
                    self.stream = stream
                    self.grown = False

                def __enter__(self):
                    return self

                def __exit__(self, *args):
                    return self.stream.__exit__(*args)

                def read(self, size=-1):
                    block = self.stream.read(size)
                    if not self.grown:
                        self.grown = True
                        with original_open(authority, "ab") as writer:
                            writer.write(b"y" * (maximum_bytes + 1))
                    return block

            def open_growing_file(path, mode="r", *args, **kwargs):
                stream = original_open(path, mode, *args, **kwargs)
                if path == authority and mode == "rb":
                    return GrowingReader(stream)
                return stream

            with patch.object(Path, "open", open_growing_file):
                with self.assertRaises(PinnedInputClosureError) as caught:
                    closure.pin(authority, boundary=root, label="authority")
            self.assertEqual(caught.exception.code, "inputs.closure_file_size_limit")

    def test_expected_identity_is_detached_before_ordinary_read(self):
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw).resolve()
            path = root / "authority"
            content = b"actual pinned input"
            path.write_bytes(content)
            expected = canonical_identity("different original expectation")
            correct = hashlib.sha256(content).hexdigest()
            closure = PinnedInputClosure()
            read = closure._read

            def changed(*args, **kwargs):
                result = read(*args, **kwargs)
                object.__setattr__(expected, "digest", correct)
                return result

            closure._read = changed
            with self.assertRaises(PinnedInputClosureError) as caught:
                closure.pin(
                    path, boundary=root, label="original", expected_identity=expected
                )
            self.assertEqual(caught.exception.code, "inputs.closure_identity_changed")
            self.assertEqual(expected.digest, correct)
            self.assertEqual(closure.file_count, 0)

    def test_mutation_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            authority = root / "skill.json"
            authority.write_bytes(b"before")
            closure = PinnedInputClosure()
            closure.pin(authority, boundary=root, label="skill:portable")
            authority.write_bytes(b"after")

            with self.assertRaisesRegex(PinnedInputClosureError, "changed"):
                closure.require_unchanged()

    @unittest.skipIf(os.name == "nt", "symbolic-link creation needs Windows privilege")
    def test_symlink_capture_and_replacement_are_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            target = root / "target.json"
            link = root / "authority.json"
            target.write_bytes(b"exact")
            link.symlink_to(target)
            closure = PinnedInputClosure()
            with self.assertRaisesRegex(PinnedInputClosureError, "symbolic link"):
                closure.pin(link, boundary=root, label="authority")

            link.unlink()
            link.write_bytes(b"exact")
            closure.pin(link, boundary=root, label="authority")
            link.unlink()
            link.symlink_to(target)
            with self.assertRaisesRegex(PinnedInputClosureError, "symbolic link"):
                closure.require_unchanged()

    @unittest.skipUnless(os.name == "posix", "requires POSIX change timestamps")
    def test_original_stamps_close_without_reads_and_allow_unrelated_siblings(self):
        from unittest import mock

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            authority = root / "skill.json"
            authority.write_bytes(b"exact")
            closure = PinnedInputClosure()
            closure.pin(authority, boundary=root, label="skill")
            guard = closure.capture_current_stamps()
            (root / "unrelated").write_text("unrelated")
            with mock.patch.object(
                closure, "_read", side_effect=AssertionError("reread")
            ):
                guard()
                before = authority.stat()
                authority.write_bytes(b"exact")
                os.utime(authority, ns=(before.st_atime_ns, before.st_mtime_ns))
                with self.assertRaisesRegex(PinnedInputClosureError, "changed"):
                    guard()

    @unittest.skipUnless(os.name == "posix", "requires original entry observation")
    def test_original_stamps_reject_in_place_entry_value_changes(self):
        for field, value in (
            ("content", b"foreign"),
            ("labels", ("foreign",)),
            ("path", "different"),
            ("boundary", "different"),
        ):
            with self.subTest(field=field), tempfile.TemporaryDirectory() as raw:
                root = Path(raw).resolve()
                path = root / "authority"
                path.write_bytes(b"original")
                closure = PinnedInputClosure()
                closure.pin(path, boundary=root, label="authority")
                guard = closure.capture_current_stamps()
                # Value-equivalent idempotent admission is still ordinary DATA.
                closure.pin(path, boundary=root, label="authority")
                guard()
                # Bind this guard to the actual current entry, rather than the
                # old equal-value entry replaced by idempotent admission above.
                guard = closure.capture_current_stamps()
                entry = next(iter(closure._entries.values()))
                replacement = root / value if field in {"path", "boundary"} else value
                object.__setattr__(entry, field, replacement)
                with self.assertRaisesRegex(PinnedInputClosureError, "changed"):
                    guard()

    @unittest.skipUnless(os.name == "posix", "requires POSIX change timestamps")
    def test_original_stamps_reject_extended_closure(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            authority = root / "skill.json"
            authority.write_bytes(b"exact")
            closure = PinnedInputClosure()
            closure.pin(authority, boundary=root, label="skill")
            guard = closure.capture_current_stamps()
            closure.pin(authority, boundary=root, label="new label")
            with self.assertRaisesRegex(PinnedInputClosureError, "changed"):
                guard()


class PinnedAbsenceTests(unittest.TestCase):
    """Absence custody: only ENOENT below direct directories is recorded."""

    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name).resolve()

    def refuses(self, code, function, *arguments, **keywords):
        with self.assertRaises(PinnedInputClosureError) as caught:
            function(*arguments, **keywords)
        self.assertEqual(caught.exception.code, code)
        return caught.exception

    def test_absent_path_that_appears_is_rejected(self):
        closure = PinnedInputClosure()
        closure.pin_absent(self.root / "policy.json", boundary=self.root, label="p")
        closure.require_unchanged()
        self.assertEqual(closure.absence_count, 1)
        self.assertEqual(closure.file_count, 0)
        (self.root / "policy.json").write_bytes(b"{}")
        error = self.refuses("inputs.closure_changed", closure.require_unchanged)
        self.assertIn("appeared: p", error.message)

    def test_missing_ancestor_that_appears_is_rejected(self):
        closure = PinnedInputClosure()
        closure.pin_absent(
            self.root / "docs" / "roadmap" / "goals.json",
            boundary=self.root,
            label="goals",
        )
        (self.root / "docs").mkdir()
        self.refuses("inputs.closure_changed", closure.require_unchanged)

    def test_absence_replaced_by_a_directory_is_rejected(self):
        closure = PinnedInputClosure()
        closure.pin_absent(self.root / "module", boundary=self.root, label="module")
        (self.root / "module").mkdir()
        self.refuses("inputs.closure_changed", closure.require_unchanged)

    def test_present_paths_refuse_and_removal_is_never_absence(self):
        authority = self.root / "policy.json"
        authority.write_bytes(b"{}")
        closure = PinnedInputClosure()
        self.refuses(
            "inputs.closure_absence_present",
            closure.pin_absent,
            authority,
            boundary=self.root,
            label="p",
        )
        self.assertEqual(closure.absence_count, 0)
        closure.pin(authority, boundary=self.root, label="p")
        authority.unlink()
        with self.assertRaises(PinnedInputClosureError):
            closure.require_unchanged()
        # A pinned present path cannot also be recorded absent, and vice versa.
        self.refuses(
            "inputs.closure_capture_drift",
            closure.pin_absent,
            authority,
            boundary=self.root,
            label="q",
        )
        other = PinnedInputClosure()
        other.pin_absent(self.root / "late.json", boundary=self.root, label="late")
        (self.root / "late.json").write_bytes(b"late")
        self.refuses(
            "inputs.closure_capture_drift",
            other.pin,
            self.root / "late.json",
            boundary=self.root,
            label="late-file",
        )

    def test_non_regular_paths_and_ancestors_refuse(self):
        (self.root / "directory").mkdir()
        (self.root / "file").write_bytes(b"x")
        closure = PinnedInputClosure()
        self.refuses(
            "inputs.closure_not_regular",
            closure.pin_absent,
            self.root / "directory",
            boundary=self.root,
            label="d",
        )
        self.refuses(
            "inputs.closure_absence_unsupported",
            closure.pin_absent,
            self.root / "file" / "child",
            boundary=self.root,
            label="c",
        )
        if hasattr(os, "mkfifo"):
            os.mkfifo(self.root / "fifo")
            self.refuses(
                "inputs.closure_not_regular",
                closure.pin_absent,
                self.root / "fifo",
                boundary=self.root,
                label="f",
            )
        self.refuses(
            "inputs.closure_path_escape",
            closure.pin_absent,
            self.root.parent / "outside",
            boundary=self.root,
            label="o",
        )
        self.refuses(
            "inputs.closure_path_escape",
            closure.pin_absent,
            self.root,
            boundary=self.root,
            label="o",
        )
        self.assertEqual(closure.absence_count, 0)

    @unittest.skipIf(os.name == "nt", "symbolic-link creation needs Windows privilege")
    def test_symlinked_parent_refuses_and_later_link_is_rejected(self):
        real = self.root / "real"
        real.mkdir()
        (self.root / "link").symlink_to(real, target_is_directory=True)
        closure = PinnedInputClosure()
        self.refuses(
            "inputs.closure_symlink",
            closure.pin_absent,
            self.root / "link" / "absent.json",
            boundary=self.root,
            label="a",
        )
        (self.root / "dangling").symlink_to(self.root / "nowhere")
        self.refuses(
            "inputs.closure_symlink",
            closure.pin_absent,
            self.root / "dangling",
            boundary=self.root,
            label="a",
        )
        self.assertEqual(closure.absence_count, 0)

        parent = self.root / "parent"
        parent.mkdir()
        closure.pin_absent(parent / "absent.json", boundary=self.root, label="a")
        parent.rename(self.root / "moved")
        (self.root / "parent").symlink_to(self.root / "moved")
        self.refuses("inputs.closure_changed", closure.require_unchanged)

    def test_replaced_ancestor_directory_is_rejected_even_if_still_absent(self):
        parent = self.root / "parent"
        parent.mkdir()
        closure = PinnedInputClosure()
        closure.pin_absent(parent / "absent.json", boundary=self.root, label="a")
        # Keep the original directory alive so its inode cannot be reused.
        parent.rename(self.root / "original")
        parent.mkdir()
        self.assertFalse((parent / "absent.json").exists())
        self.refuses("inputs.closure_changed", closure.require_unchanged)

    @unittest.skipUnless(
        os.name == "posix" and hasattr(os, "geteuid") and os.geteuid() != 0,
        "requires POSIX search-permission enforcement",
    )
    def test_permission_denied_parent_refuses_instead_of_absence(self):
        locked = self.root / "locked"
        locked.mkdir()
        self.addCleanup(locked.chmod, stat.S_IRWXU)
        locked.chmod(0)
        closure = PinnedInputClosure()
        self.refuses(
            "inputs.closure_permission_denied",
            closure.pin_absent,
            locked / "absent.json",
            boundary=self.root,
            label="a",
        )
        self.assertEqual(closure.absence_count, 0)

        locked.chmod(stat.S_IRWXU)
        closure.pin_absent(locked / "absent.json", boundary=self.root, label="a")
        locked.chmod(0)
        # The parent's mode belongs to its bound ancestry identity, so losing
        # search permission is a change, never a still-absent result.
        self.refuses("inputs.closure_changed", closure.require_unchanged)
        locked.chmod(stat.S_IRWXU)
        closure.require_unchanged()
        # A denial below unchanged ancestry is unavailable, never absent.
        nested = locked / "nested"
        nested.mkdir()
        deeper = PinnedInputClosure()
        deeper.pin_absent(nested / "absent.json", boundary=self.root, label="b")
        original = os.lstat

        def denied(path, *arguments, **keywords):
            if Path(path) == nested / "absent.json":
                raise PermissionError(errno.EACCES, "Permission denied", str(path))
            return original(path, *arguments, **keywords)

        with patch("os.lstat", side_effect=denied):
            self.refuses("inputs.closure_permission_denied", deeper.require_unchanged)

    def test_only_enoent_is_absence(self):
        target = self.root / "absent.json"
        original = os.lstat

        def failing(path, *arguments, **keywords):
            if Path(path) == target:
                raise OSError(errno.EIO, "I/O error", str(path))
            return original(path, *arguments, **keywords)

        closure = PinnedInputClosure()
        with patch("os.lstat", side_effect=failing):
            self.refuses(
                "inputs.closure_unavailable",
                closure.pin_absent,
                target,
                boundary=self.root,
                label="a",
            )
        self.assertEqual(closure.absence_count, 0)
        closure.pin_absent(target, boundary=self.root, label="a")
        with patch("os.lstat", side_effect=failing):
            self.refuses("inputs.closure_unavailable", closure.require_unchanged)

    def test_each_errno_keeps_its_own_refusal(self):
        target = self.root / "parent" / "absent.json"
        (self.root / "parent").mkdir()
        original = os.lstat
        cases = (
            (errno.ENOTDIR, NotADirectoryError, "inputs.closure_absence_unsupported"),
            (errno.EACCES, PermissionError, "inputs.closure_permission_denied"),
            (errno.EPERM, PermissionError, "inputs.closure_permission_denied"),
            (errno.ELOOP, OSError, "inputs.closure_unavailable"),
            (errno.EIO, OSError, "inputs.closure_unavailable"),
        )
        for number, kind, code in cases:
            with self.subTest(errno=errno.errorcode[number]):

                def failing(path, *arguments, number=number, kind=kind, **keywords):
                    if Path(path) == target:
                        raise kind(number, os.strerror(number), str(path))
                    return original(path, *arguments, **keywords)

                closure = PinnedInputClosure()
                with patch("os.lstat", side_effect=failing):
                    self.refuses(
                        code,
                        closure.pin_absent,
                        target,
                        boundary=self.root,
                        label="a",
                    )
                self.assertEqual(closure.absence_count, 0)
                closure.pin_absent(target, boundary=self.root, label="a")
                with patch("os.lstat", side_effect=failing):
                    self.refuses(code, closure.require_unchanged)

    def test_missing_parent_is_enoent_and_file_ancestor_is_not(self):
        closure = PinnedInputClosure()
        closure.pin_absent(
            self.root / "missing" / "absent.json", boundary=self.root, label="m"
        )
        self.assertEqual(closure.to_dict()["absences"][0]["missing_components"], 2)
        (self.root / "file").write_bytes(b"x")
        self.refuses(
            "inputs.closure_absence_unsupported",
            closure.pin_absent,
            self.root / "file" / "absent.json",
            boundary=self.root,
            label="f",
        )
        # A recorded missing parent later replaced by a file is a change.
        (self.root / "missing").write_bytes(b"x")
        self.refuses("inputs.closure_changed", closure.require_unchanged)

    def test_identity_binds_absences_and_keeps_the_original_document(self):
        authority = self.root / "skill.json"
        authority.write_bytes(b"exact")
        closure = PinnedInputClosure()
        closure.pin(authority, boundary=self.root, label="skill")
        legacy = canonical_identity(
            {
                "schema": "literate-ai/pinned-input-closure@1",
                "inputs": [
                    {
                        "labels": ["skill"],
                        "content_identity": "sha256:"
                        + hashlib.sha256(b"exact").hexdigest(),
                        "bytes": 5,
                    }
                ],
            }
        ).uri
        self.assertEqual(closure.identity, legacy)
        self.assertNotIn("absences", closure.to_dict())

        leaf = closure.fork()
        leaf.pin_absent(self.root / "policy.json", boundary=self.root, label="p")
        nested = closure.fork()
        nested.pin_absent(
            self.root / "missing" / "policy.json", boundary=self.root, label="p"
        )
        relabelled = closure.fork()
        relabelled.pin_absent(self.root / "policy.json", boundary=self.root, label="q")
        identities = {
            closure.identity,
            leaf.identity,
            nested.identity,
            relabelled.identity,
        }
        self.assertEqual(len(identities), 4)
        self.assertEqual(
            leaf.to_dict()["absences"], [{"labels": ["p"], "missing_components": 1}]
        )
        self.assertEqual(
            nested.to_dict()["absences"],
            [{"labels": ["p"], "missing_components": 2}],
        )
        again = closure.fork()
        again.pin_absent(self.root / "policy.json", boundary=self.root, label="p")
        self.assertEqual(again.identity, leaf.identity)

    def absence_closures(self):
        authority = self.root / "skill.json"
        authority.write_bytes(b"exact")
        source = PinnedInputClosure()
        source.pin(authority, boundary=self.root, label="skill")
        source.pin_absent(self.root / "policy.json", boundary=self.root, label="p")
        copied = source.fork()
        merged = PinnedInputClosure()
        merged.include(source)
        self.assertEqual(copied.identity, source.identity)
        self.assertEqual(merged.identity, source.identity)
        return source, copied, merged

    def test_fork_and_include_carry_absences(self):
        # Portable on every platform: no change timestamps are involved.
        source, copied, merged = self.absence_closures()
        for check in (
            source.require_unchanged,
            copied.require_unchanged,
            merged.require_unchanged,
        ):
            check()
        (self.root / "policy.json").write_bytes(b"{}")
        for check in (
            source.require_unchanged,
            copied.require_unchanged,
            merged.require_unchanged,
        ):
            self.refuses("inputs.closure_changed", check)
        self.refuses("inputs.closure_changed", PinnedInputClosure().include, source)

    @unittest.skipUnless(os.name == "posix", "requires POSIX change timestamps")
    def test_stamps_carry_absences(self):
        source, _copied, _merged = self.absence_closures()
        guard = source.capture_current_stamps()
        guard()
        (self.root / "policy.json").write_bytes(b"{}")
        self.refuses("inputs.closure_changed", guard)

    def test_stamps_refuse_explicitly_without_posix_change_timestamps(self):
        source, _copied, _merged = self.absence_closures()
        if os.name == "posix":
            # Linux/macOS simulation of the Windows contract: only the owner
            # module sees a non-POSIX os.name, for the capture call alone.
            platform = patch.object(projects, "os", _NonPosixOs())
        else:
            # Real Windows behaviour, asserted rather than skipped.
            platform = contextlib.nullcontext()
        with platform, self.assertRaises(ValueError) as caught:
            source.capture_current_stamps()
        self.assertEqual(
            str(caught.exception),
            "live pinned files require POSIX change timestamps",
        )
        # The refusal is not a stamp guard and leaves byte custody intact.
        source.require_unchanged()
        (self.root / "policy.json").write_bytes(b"{}")
        self.refuses("inputs.closure_changed", source.require_unchanged)

    @unittest.skipUnless(os.name == "posix", "requires POSIX change timestamps")
    def test_stamps_reject_absences_added_after_capture(self):
        closure = PinnedInputClosure()
        closure.pin_absent(self.root / "a", boundary=self.root, label="a")
        guard = closure.capture_current_stamps()
        closure.pin_absent(self.root / "b", boundary=self.root, label="b")
        self.refuses("inputs.closure_changed", guard)

    def test_labels_and_limits_cover_absences(self):
        authority = self.root / "skill.json"
        authority.write_bytes(b"exact")
        closure = PinnedInputClosure(
            maximum_files=2, maximum_file_bytes=16, maximum_total_bytes=16
        )
        closure.pin(authority, boundary=self.root, label="skill")
        self.refuses(
            "inputs.closure_label_conflict",
            closure.pin_absent,
            self.root / "policy.json",
            boundary=self.root,
            label="skill",
        )
        self.refuses(
            "inputs.closure_label_invalid",
            closure.pin_absent,
            self.root / "policy.json",
            boundary=self.root,
            label="",
        )
        closure.pin_absent(self.root / "a", boundary=self.root, label="a")
        closure.pin_absent(self.root / "a", boundary=self.root, label="a")
        self.refuses(
            "inputs.closure_file_limit",
            closure.pin_absent,
            self.root / "b",
            boundary=self.root,
            label="b",
        )
        self.assertEqual(closure.absence_count, 1)


if __name__ == "__main__":
    unittest.main()

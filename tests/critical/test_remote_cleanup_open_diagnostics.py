"""Failure notes preserve the original native cleanup refusal and observations."""

import errno
import os
import tempfile
import unittest
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from literate_ai import _filesystem
from literate_ai.adapters import evidence_staging as staging
from literate_ai.adapters import remote_cleanup as cleanup
from literate_ai.contracts import canonical_json_bytes


class CleanupOpenDiagnosticTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.path = Path(temporary.name).resolve() / "control.json"
        self.data = canonical_json_bytes({"original": "preserve"})
        self.path.write_bytes(self.data)
        self.before = self.path.stat()

    def exercise(self, *, native_transform=None, signature_transform=None):
        original_native = cleanup._descriptor_identity
        original_signature = cleanup._signature
        original_fail = cleanup._fail
        descriptors, signatures, failures = [], [], []

        def native(access, descriptor):
            observed = original_native(access, descriptor)
            descriptors.append(descriptor)
            return native_transform(observed) if native_transform else observed

        def signature(node):
            observed = original_signature(node)
            signatures.append(observed)
            if signature_transform and len(signatures) == 1:
                return signature_transform(observed)
            return observed

        def fail(message):
            try:
                original_fail(message)
            except BaseException as exc:
                failures.append(exc)
                raise

        with (
            patch.object(
                cleanup, "_descriptor_identity", side_effect=native
            ) as identities,
            patch.object(
                cleanup, "_signature", side_effect=signature
            ) as signature_calls,
            patch.object(cleanup, "_fail", side_effect=fail),
            patch.object(cleanup.os, "read", wraps=os.read) as reads,
        ):
            yielded = False
            try:
                with cleanup._control(self.path) as (value, _facts, _guard):
                    yielded = True
                    self.assertEqual(value, {"original": "preserve"})
            except cleanup.RemoteCleanupError as exc:
                error = exc
            else:
                error = None
            counts = (
                identities.call_count,
                signature_calls.call_count,
                reads.call_count,
            )
        self.assertEqual(len(descriptors), 1)
        with self.assertRaises(OSError) as closed:
            os.fstat(descriptors[0])
        self.assertEqual(closed.exception.errno, errno.EBADF)
        after = self.path.stat()
        self.assertEqual(
            (after.st_dev, after.st_ino), (self.before.st_dev, self.before.st_ino)
        )
        self.assertEqual(self.path.read_bytes(), self.data)
        if error is not None:
            self.assertFalse(yielded)
            self.assertEqual(len(failures), 1)
            self.assertIs(error, failures[0])
            self.assertEqual(str(error), "remote cleanup: control changed during open")
        return error, counts, signatures

    @staticmethod
    def changed_native(row):
        return (*row[:-1], row[-1] + 1)

    @staticmethod
    def changed_ctime(row):
        return (*row[:5], row[5] + 1, row[6])

    def notes(self, error):
        notes = error.__notes__
        self.assertEqual(len(notes), 1)
        self.assertLessEqual(len(notes[0]), 2048)
        self.assertNotIn(str(self.path), notes[0])
        self.assertNotIn("preserve", notes[0])
        return notes[0]

    def test_original_success_observation_counts_and_closed_descriptor(self):
        error, counts, _ = self.exercise()
        self.assertIsNone(error)
        self.assertEqual(counts, (1, 10, 2))

    def test_native_mismatch_preserves_short_circuit_and_original_error(self):
        error, counts, _ = self.exercise(native_transform=self.changed_native)
        self.assertEqual(counts, (1, 0, 0))
        note = self.notes(error)
        self.assertIn("branch=native-identity", note)
        self.assertNotIn("signature=", note)

    def test_signature_mismatch_uses_original_opened_then_named_observations(self):
        error, counts, observed = self.exercise(signature_transform=self.changed_ctime)
        self.assertEqual(counts, (1, 2, 0))
        self.assertEqual(observed[0], observed[1])
        note = self.notes(error)
        self.assertIn("branch=named/fd-signature", note)
        self.assertIn("fields=('ctime_ns',)", note)
        self.assertIn(f"named_signature={observed[1]}", note)
        self.assertIn(f"opened_signature={self.changed_ctime(observed[0])}", note)

    def test_foreign_tuple_cannot_dispatch_formatting_from_native_note(self):
        callbacks = []

        class ForeignTuple(tuple):
            def __repr__(self):
                callbacks.append("repr")
                raise AssertionError("foreign formatter must not run")

        error, counts, _ = self.exercise(
            native_transform=lambda row: ForeignTuple(self.changed_native(row))
        )
        self.assertEqual(counts, (1, 0, 0))
        self.assertFalse(hasattr(error, "__notes__"))
        self.assertEqual(callbacks, [])

    def test_foreign_signature_cannot_dispatch_formatting_from_note(self):
        callbacks = []

        class ForeignTuple(tuple):
            def __repr__(self):
                callbacks.append("repr")
                raise AssertionError("foreign formatter must not run")

        error, counts, _ = self.exercise(
            signature_transform=lambda row: ForeignTuple(self.changed_ctime(row))
        )
        self.assertEqual(counts, (1, 2, 0))
        self.assertFalse(hasattr(error, "__notes__"))
        self.assertEqual(callbacks, [])

    def test_foreign_metaclass_equality_is_not_invoked_by_note_validation(self):
        callbacks = []

        class ForeignType(type):
            def __eq__(cls, other):
                callbacks.append("type equality")
                return False

        class ForeignTuple(tuple, metaclass=ForeignType):
            pass

        error, counts, _ = self.exercise(
            native_transform=lambda row: ForeignTuple(self.changed_native(row))
        )
        self.assertEqual(counts, (1, 0, 0))
        self.assertFalse(hasattr(error, "__notes__"))
        self.assertEqual(callbacks, [])

    def test_supported_wide_native_integer_is_preserved_exactly_in_note(self):
        for value in ((1 << 128) - 1, -((1 << 128) - 1)):
            with self.subTest(value=value):
                error, counts, _ = self.exercise(
                    native_transform=lambda row, observed=value: (*row[:-1], observed)
                )
                self.assertEqual(counts, (1, 0, 0))
                self.assertIn(str(value), self.notes(error))

    def test_oversized_native_integer_omits_note_without_changing_refusal(self):
        error, counts, _ = self.exercise(
            native_transform=lambda row: (*row[:-1], 1 << 128)
        )
        self.assertEqual(counts, (1, 0, 0))
        self.assertFalse(hasattr(error, "__notes__"))

    def test_oversized_signature_integer_omits_note_without_changing_refusal(self):
        error, counts, _ = self.exercise(
            signature_transform=lambda row: (*row[:5], -(1 << 128), row[6])
        )
        self.assertEqual(counts, (1, 2, 0))
        self.assertFalse(hasattr(error, "__notes__"))

    def _stat_view(
        self,
        base,
        *,
        st_mode=None,
        st_ctime_ns=None,
        st_birthtime_ns=None,
    ):
        return SimpleNamespace(
            st_mode=base.st_mode if st_mode is None else st_mode,
            st_uid=base.st_uid,
            st_gid=base.st_gid,
            st_size=base.st_size,
            st_mtime_ns=base.st_mtime_ns,
            st_ctime_ns=base.st_ctime_ns if st_ctime_ns is None else st_ctime_ns,
            st_birthtime_ns=(
                base.st_ctime_ns if st_birthtime_ns is None else st_birthtime_ns
            ),
            st_nlink=base.st_nlink,
            st_file_attributes=0,
        )

    def test_windows_distinct_clocks_open_and_preserve_within_api_continuity(self):
        real_stat = self.path.lstat()
        birth = real_stat.st_mtime_ns - 5_000_000_000
        change = real_stat.st_mtime_ns + 7_000_000_000
        named_before = self._stat_view(
            real_stat, st_mode=0o100777, st_ctime_ns=birth, st_birthtime_ns=birth
        )
        opened_fd = self._stat_view(
            real_stat, st_mode=0o100666, st_ctime_ns=change, st_birthtime_ns=birth
        )
        native_key = (77, 1, 2)

        def run_case(*, named_after=None, fd_after=None, fd_open=None):
            named_calls = 0
            fd_calls = 0

            class StubAccess:
                def metadata(self, parts):
                    nonlocal named_calls
                    named_calls += 1
                    if named_calls == 1 or named_after is None:
                        return named_before, native_key
                    return named_after, native_key

                def open(self, parts, flags):
                    return os.open(self.path, flags)

                def current(self):
                    return None

            stub = StubAccess()
            stub.path = self.path

            @contextmanager
            def fake_access(_parent):
                yield stub

            def fake_fstat(_descriptor):
                nonlocal fd_calls
                fd_calls += 1
                if fd_calls == 1:
                    return opened_fd if fd_open is None else fd_open
                return opened_fd if fd_after is None else fd_after

            nt_os = SimpleNamespace(name="nt")
            with (
                patch.object(_filesystem, "os", nt_os),
                patch.object(cleanup, "_access", side_effect=fake_access),
                patch.object(cleanup, "_descriptor_identity", return_value=native_key),
                patch.object(cleanup.os, "fstat", side_effect=fake_fstat),
            ):
                with cleanup._control(self.path) as (value, facts, guard):
                    self.assertEqual(value, {"original": "preserve"})
                    self.assertEqual(facts["mode"], str(0o100666))
                    guard()
                return facts

        # Unchanged Windows CPython 3.12 distinct clocks + .exe mode pass cleanly.
        facts = run_case()
        self.assertEqual(facts["native"], ["77", "1", "2"])

        # Within-descriptor NTFS ChangeTime drift after open must still refuse.
        fd_change_drift = self._stat_view(
            real_stat,
            st_mode=0o100666,
            st_ctime_ns=change + 100,
            st_birthtime_ns=birth,
        )
        with self.assertRaisesRegex(
            cleanup.RemoteCleanupError, "original control inode changed; preserved"
        ):
            run_case(fd_after=fd_change_drift)

        # Within-named raw st_ctime_ns or st_mode drift after open must refuse.
        for label, drifted in (
            (
                "named-ctime",
                self._stat_view(
                    real_stat,
                    st_mode=0o100777,
                    st_ctime_ns=birth + 100,
                    st_birthtime_ns=birth,
                ),
            ),
            (
                "named-mode",
                self._stat_view(
                    real_stat,
                    st_mode=0o100666,
                    st_ctime_ns=birth,
                    st_birthtime_ns=birth,
                ),
            ),
        ):
            with self.subTest(drift=label):
                with self.assertRaisesRegex(
                    cleanup.RemoteCleanupError,
                    "original control inode changed; preserved",
                ):
                    run_case(named_after=drifted)

        # Cross-API birth-clock mismatch at open must refuse with bounded note.
        fd_birth_mismatch = self._stat_view(
            real_stat,
            st_mode=0o100666,
            st_ctime_ns=change,
            st_birthtime_ns=birth + 100,
        )
        with self.assertRaisesRegex(
            cleanup.RemoteCleanupError, "control changed during open"
        ) as raised:
            run_case(fd_open=fd_birth_mismatch)
        note = self.notes(raised.exception)
        self.assertIn("branch=named/fd-signature", note)
        self.assertIn("fields=('ctime_ns',)", note)

    def test_facts_match_staging_mode_across_windows_named_and_fd_observations(self):
        real_stat = self.path.lstat()
        birth = real_stat.st_mtime_ns - 1_000_000
        named_exe = self._stat_view(
            real_stat, st_mode=0o100777, st_ctime_ns=birth, st_birthtime_ns=birth
        )
        fd_exe = self._stat_view(
            real_stat,
            st_mode=0o100666,
            st_ctime_ns=birth + 9_000_000,
            st_birthtime_ns=birth,
        )
        native = (9, 10, 11)
        with patch.object(_filesystem, "os", SimpleNamespace(name="nt")):
            staged = staging._facts(staging._value(named_exe, native))
            self.assertEqual(cleanup._facts(named_exe, native), staged)
            self.assertEqual(cleanup._facts(fd_exe, native), staged)
            self.assertEqual(staged["mode"], str(0o100666))

        with patch.object(_filesystem, "os", SimpleNamespace(name="posix")):
            self.assertEqual(cleanup._facts(named_exe, native)["mode"], str(0o100777))
            self.assertEqual(cleanup._facts(fd_exe, native)["mode"], str(0o100666))

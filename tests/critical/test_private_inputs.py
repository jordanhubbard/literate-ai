"""The shared private-input guard, and the telemetry reader's unchanged refusal."""

from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path

from literate_ai.adapters import worker_telemetry_configuration
from literate_ai.adapters.private_inputs import (
    PrivateInputUnsafeError,
    private_input_guard,
)
from literate_ai.adapters.worker_telemetry_wire_v2 import WorkerTelemetryWireError


@unittest.skipUnless(os.name == "posix", "POSIX mode-bit custody")
class PrivateInputGuardTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.parent = Path(temporary.name) / "private"
        self.parent.mkdir(mode=0o700)
        self.path = self.parent / "input.json"
        self.path.write_bytes(b"{}")
        self.path.chmod(0o600)

    def test_private_file_returns_file_and_parent_identity(self):
        guard = private_input_guard(self.path, private=True)
        node, parent = self.path.lstat(), self.parent.lstat()
        self.assertEqual(guard[:2], (node.st_dev, node.st_ino))
        self.assertEqual(guard[6:8], (parent.st_dev, parent.st_ino))
        self.assertEqual(guard, private_input_guard(self.path, private=True))

    def test_group_or_other_access_refuses_private_but_not_public_reads(self):
        self.path.chmod(0o644)
        with self.assertRaises(PrivateInputUnsafeError):
            private_input_guard(self.path, private=True)
        private_input_guard(self.path, private=False)
        self.path.chmod(0o664)
        with self.assertRaises(PrivateInputUnsafeError):
            private_input_guard(self.path, private=False)

    def test_parent_access_hard_links_and_non_regular_files_refuse(self):
        self.parent.chmod(0o750)
        with self.assertRaises(PrivateInputUnsafeError):
            private_input_guard(self.path, private=True)
        self.parent.chmod(0o700)
        os.link(self.path, self.parent / "alias")
        with self.assertRaises(PrivateInputUnsafeError):
            private_input_guard(self.path, private=True)
        os.unlink(self.parent / "alias")
        directory = self.parent / "directory"
        directory.mkdir(mode=0o700)
        with self.assertRaises(PrivateInputUnsafeError):
            private_input_guard(directory, private=True)
        link = self.parent / "link"
        link.symlink_to(self.path)
        with self.assertRaises(PrivateInputUnsafeError):
            private_input_guard(link, private=True)

    def test_missing_file_is_an_operating_system_error(self):
        with self.assertRaises(FileNotFoundError):
            private_input_guard(self.parent / "missing", private=True)

    def test_telemetry_reader_keeps_its_stable_refusal_code(self):
        guard = worker_telemetry_configuration._file_guard
        self.assertEqual(
            guard(self.path, private=True),
            private_input_guard(self.path, private=True),
        )
        self.path.chmod(0o640)
        with self.assertRaises(WorkerTelemetryWireError) as raised:
            guard(self.path, private=True)
        self.assertEqual(raised.exception.code, "worker_telemetry.private_input_unsafe")
        with self.assertRaises(FileNotFoundError):
            guard(self.parent / "missing", private=True)


if __name__ == "__main__":
    unittest.main()

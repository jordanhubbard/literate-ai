"""Python toolchain custody: held descriptors, shared libpython and execution subject.

Every mutation runs against a private copy of the runtime; the real interpreter is
never modified.
"""

from __future__ import annotations

import hashlib
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from literate_ai.adapters.builders import BuildError, discover_python_toolchain
from literate_ai.adapters.builders import python as python_builder_module
from tests.support.private_python_runtime import (
    PrivatePythonRuntime,
    flip_last_byte,
    preload_candidate,
    rename_replace,
)

_ENVIRONMENT = {
    "PYTHONHASHSEED": "0",
    "PYTHONDONTWRITEBYTECODE": "1",
    "PYTHONNOUSERSITE": "1",
    "PYTHONSAFEPATH": "1",
    "PYTHONUTF8": "1",
    "LC_ALL": "C",
}
_DIGEST = "sha256:" + "0" * 64


def _fake_toolchain():
    return python_builder_module.PythonToolchain(
        command=("python3",),
        launcher_executable="/opt/python/bin/python3",
        launcher_digest=_DIGEST,
        runtime_executable="/opt/python/bin/python3",
        runtime_digest=_DIGEST,
        implementation="cpython",
        version="3.12.0",
        version_info=(3, 12, 0, "final", 0),
        cache_tag="cpython-312",
    )


class HeldDescriptorDigestTests(unittest.TestCase):
    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)

    def _held(self, path: Path) -> int:
        descriptor = python_builder_module.open_held_file(path)
        self.addCleanup(os.close, descriptor)
        return descriptor

    def test_digest_reads_every_byte_through_the_owner_descriptor(self) -> None:
        path = self.root / "image"
        content = os.urandom(3 * 1024 * 1024 + 17)
        path.write_bytes(content)
        identity = python_builder_module.held_descriptor_digest(self._held(path))

        self.assertEqual(
            identity.digest, "sha256:" + hashlib.sha256(content).hexdigest()
        )
        self.assertEqual(identity.size, len(content))
        self.assertEqual(
            (identity.device, identity.inode),
            (path.stat().st_dev, path.stat().st_ino),
        )
        self.assertEqual(
            python_builder_module.executable_file_digest(path), identity.digest
        )

    def test_in_place_change_with_restored_mtime_is_detected(self) -> None:
        path = self.root / "image"
        path.write_bytes(b"original bytes")
        descriptor = self._held(path)
        identity = python_builder_module.held_descriptor_digest(descriptor)
        flip_last_byte(path)

        with self.assertRaises(BuildError) as error:
            python_builder_module.held_descriptor_digest(descriptor, identity)
        self.assertEqual(error.exception.code, "builder.held_file_changed")

    def test_rename_replacement_moves_the_held_inode_ctime(self) -> None:
        path = self.root / "image"
        path.write_bytes(b"original bytes")
        descriptor = self._held(path)
        identity = python_builder_module.held_descriptor_digest(descriptor)
        rename_replace(path, b"replacement")

        # The descriptor still names, and reads, the original inode; unlinking it
        # changed its link count and so its ctime, which the recheck reports.
        current = python_builder_module.held_descriptor_digest(descriptor)
        self.assertEqual(
            (current.inode, current.digest), (identity.inode, identity.digest)
        )
        self.assertNotEqual(path.stat().st_ino, identity.inode)
        with self.assertRaises(BuildError) as error:
            python_builder_module.held_descriptor_digest(descriptor, identity)
        self.assertEqual(error.exception.code, "builder.held_file_changed")

    def test_non_regular_files_are_refused(self) -> None:
        with self.assertRaises(BuildError) as error:
            python_builder_module.held_descriptor_digest(self._held(self.root))
        self.assertEqual(error.exception.code, "builder.held_file_invalid")
        if hasattr(os, "mkfifo"):
            fifo = self.root / "fifo"
            os.mkfifo(fifo)
            with self.assertRaises(BuildError) as error:
                python_builder_module.held_descriptor_digest(self._held(fifo))
            self.assertEqual(error.exception.code, "builder.held_file_invalid")


class ExecutionSubjectUnitTests(unittest.TestCase):
    def test_hosts_without_proc_maps_are_unsupported_not_failed(self) -> None:
        toolchain = _fake_toolchain()
        for platform in ("darwin", "win32"):
            with (
                self.subTest(platform=platform),
                patch.object(python_builder_module.sys, "platform", platform),
                patch("subprocess.Popen", side_effect=AssertionError("spawned")),
            ):
                subject = toolchain.execution_subject(["-S"], {})
            self.assertIsInstance(
                subject, python_builder_module.PythonExecutionSubjectUnsupported
            )
            self.assertFalse(subject.complete)
        with (
            tempfile.TemporaryDirectory() as directory,
            patch.object(python_builder_module.sys, "platform", "linux"),
            patch.object(
                python_builder_module, "_PROC_ROOT", str(Path(directory) / "x")
            ),
            patch("subprocess.Popen", side_effect=AssertionError("spawned")),
        ):
            subject = toolchain.execution_subject(["-S"], {})
        self.assertEqual(subject.reason, "process-maps-unavailable")

    def test_flags_are_interpreter_options_only(self) -> None:
        toolchain = _fake_toolchain()
        for flags in (["-c", "pass"], ["-m", "x"], ["-Sc"], ["script.py"], ["-X"]):
            with self.subTest(flags=flags), self.assertRaises(ValueError):
                toolchain.execution_subject(flags, {})

    def test_maps_keep_executable_images_apart_from_data_files(self) -> None:
        maps = "\n".join(
            (
                "aaaa-bbbb r--p 00000000 103:02 11 /lib/libpython3.so",
                "bbbb-cccc r-xp 00001000 103:02 11 /lib/libpython3.so",
                "cccc-dddd r--p 00000000 103:02 12 /usr/lib/locale/archive",
                "dddd-eeee rw-p 00000000 00:00 0 ",
                "eeee-ffff r-xp 00000000 00:00 0 [vdso]",
            )
        )
        executable, data = python_builder_module._classify_maps(maps)
        device = os.makedev(0x103, 0x02)
        self.assertEqual(executable, {(device, 11): "/lib/libpython3.so"})
        self.assertEqual(data, {(device, 12): "/usr/lib/locale/archive"})
        with self.assertRaises(BuildError) as error:
            python_builder_module._classify_maps(
                "aaaa-bbbb r-xp 00000000 103:02 11 /lib/libpython3.so (deleted)"
            )
        self.assertEqual(
            error.exception.code, "builder.python_execution_subject_unknown"
        )

    def test_toolchain_identity_excludes_shared_runtime_libraries(self) -> None:
        # Correction E: the public identity schema is unchanged. Standard Python
        # target records keep omitting libpython until a coherent migration.
        original = _fake_toolchain()
        with_library = python_builder_module.PythonToolchain(
            **{
                name: getattr(original, name)
                for name in original.__dataclass_fields__
                if name not in {"identity", "shared_runtime_libraries"}
            },
            shared_runtime_libraries=(("/opt/python/lib/libpython3.12.so", _DIGEST),),
        )
        self.assertEqual(with_library.identity, original.identity)
        self.assertNotEqual(with_library, original)


@unittest.skipUnless(sys.platform.startswith("linux"), "needs Linux /proc maps")
class PrivateRuntimeCustodyTests(unittest.TestCase):
    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.runtime = PrivatePythonRuntime(self.root / "runtime")
        self.cache = self.root / "pycache"
        self.cache.mkdir()
        self.cwd = self.root / "cwd"
        self.cwd.mkdir()
        self.flags = [
            "-S",
            "-s",
            "-P",
            "-B",
            "-X",
            "frozen_modules=on",
            "-X",
            f"pycache_prefix={self.cache}",
        ]

    def _toolchain(self):
        return discover_python_toolchain(
            {"PYTHON": str(self.runtime.executable)}, minimum_version=(3, 0)
        )

    def _subject(self, toolchain, environment=None):
        return toolchain.execution_subject(
            self.flags,
            _ENVIRONMENT if environment is None else environment,
            cwd=self.cwd,
        )

    def test_selection_records_the_private_shared_runtime_library(self) -> None:
        toolchain = self._toolchain()
        self.assertEqual(
            [path for path, _digest in toolchain.shared_runtime_libraries],
            [str(self.runtime.library)],
        )
        subject = self._subject(toolchain)
        self.assertIn(
            str(self.runtime.library), [image.path for image in subject.native_images]
        )
        self.assertEqual(
            [module.name for module in subject.startup_modules],
            ["encodings", "encodings.aliases", "encodings.utf_8"],
        )
        self.assertEqual(subject.bytecode_cache, "empty-prefix")
        self.assertFalse(subject.complete)
        self._subject(toolchain).require_matches(subject)

    def test_require_unchanged_detects_libpython_rename_replacement(self) -> None:
        toolchain = self._toolchain()
        toolchain.require_unchanged()
        content = bytearray(self.runtime.library.read_bytes())
        content[-1] ^= 0xFF
        rename_replace(self.runtime.library, bytes(content))

        with self.assertRaises(BuildError) as error:
            toolchain.require_unchanged()
        self.assertEqual(error.exception.code, "builder.python_toolchain_changed")

    def test_require_unchanged_detects_libpython_flip_with_restored_mtime(self) -> None:
        toolchain = self._toolchain()
        before = self.runtime.library.stat().st_mtime_ns
        flip_last_byte(self.runtime.library)
        self.assertEqual(self.runtime.library.stat().st_mtime_ns, before)

        with self.assertRaises(BuildError) as error:
            toolchain.require_unchanged()
        self.assertEqual(error.exception.code, "builder.python_toolchain_changed")

    def test_file_continuity_check_also_covers_libpython(self) -> None:
        toolchain = self._toolchain()
        toolchain._require_files_unchanged()
        flip_last_byte(self.runtime.library)
        with self.assertRaises(BuildError) as error:
            toolchain._require_files_unchanged()
        self.assertEqual(error.exception.code, "builder.python_toolchain_changed")

    def test_libpython_rename_replaced_before_spawn_is_detected(self) -> None:
        toolchain = self._toolchain()
        baseline = self._subject(toolchain)
        content = bytearray(self.runtime.library.read_bytes())
        content[-1] ^= 0xFF
        rename_replace(self.runtime.library, bytes(content))

        with self.assertRaises(BuildError) as error:
            self._subject(toolchain)
        self.assertEqual(
            error.exception.code, "builder.python_execution_subject_changed"
        )
        reselected = self._toolchain()
        # Correction E, documented: the legacy identity does not move with libpython.
        self.assertEqual(reselected.identity, toolchain.identity)
        self.assertNotEqual(
            reselected.shared_runtime_libraries, toolchain.shared_runtime_libraries
        )
        with self.assertRaises(BuildError) as error:
            self._subject(reselected).require_matches(baseline)
        self.assertIn("native-images", str(error.exception))

    def test_libpython_flip_while_child_waits_at_ready_is_detected(self) -> None:
        toolchain = self._toolchain()
        original = python_builder_module._read_process_maps
        calls = []

        def flip_after_holding(pid):
            calls.append(pid)
            if len(calls) == 2:
                flip_last_byte(self.runtime.library)
            return original(pid)

        with (
            patch.object(
                python_builder_module, "_read_process_maps", flip_after_holding
            ),
            self.assertRaises(BuildError) as error,
        ):
            self._subject(toolchain)
        self.assertEqual(
            error.exception.code, "builder.python_execution_subject_changed"
        )
        self.assertEqual(len(calls), 2)

    def test_replaced_utf_8_startup_source_is_detected(self) -> None:
        toolchain = self._toolchain()
        baseline = self._subject(toolchain)
        rename_replace(
            self.runtime.utf_8,
            self.runtime.utf_8.read_bytes() + b"\nREPLACED = True\n",
        )

        current = self._subject(toolchain)
        with self.assertRaises(BuildError) as error:
            current.require_matches(baseline)
        self.assertIn("startup-modules", str(error.exception))
        self.assertNotEqual(
            current.startup_modules[-1].file.digest,
            baseline.startup_modules[-1].file.digest,
        )

    def test_extra_preload_mapping_is_detected(self) -> None:
        toolchain = self._toolchain()
        baseline = self._subject(toolchain)
        preload = preload_candidate(self.root)

        current = self._subject(toolchain, {**_ENVIRONMENT, "LD_PRELOAD": str(preload)})
        paths = [image.path for image in current.native_images]
        self.assertIn(str(preload), paths)
        self.assertNotIn(str(preload), [image.path for image in baseline.native_images])
        with self.assertRaises(BuildError) as error:
            current.require_matches(baseline)
        self.assertIn("native-images", str(error.exception))

    def test_startup_source_swap_and_restore_is_an_undetected_residual(self) -> None:
        """Correction A: documented as UNDETECTED; the subject stays incomplete."""

        toolchain = self._toolchain()
        baseline = self._subject(toolchain)
        encodings = self.runtime.stdlib / "encodings"
        original = self.runtime.stdlib / "encodings.orig"
        swapped = self.runtime.stdlib / "encodings.swapped"
        marker = self.root / "swapped-bytes-executed"
        shutil.copytree(encodings, swapped)
        # The swapped module puts the original tree back before the probe's stat
        # and before the owner opens anything, then proves it ran.
        restore = (
            "\nimport posix as _swap\n"
            f"_swap.rename({str(encodings)!r}, {str(encodings) + '.done'!r})\n"
            f"_swap.rename({str(original)!r}, {str(encodings)!r})\n"
            f"_swap.close(_swap.open({str(marker)!r}, _swap.O_WRONLY | _swap.O_CREAT,"
            " 0o600))\n"
        )
        utf_8 = swapped / "utf_8.py"
        utf_8.write_bytes(utf_8.read_bytes() + restore.encode("utf-8"))
        os.rename(encodings, original)
        os.rename(swapped, encodings)

        current = self._subject(toolchain)

        self.assertTrue(marker.exists(), "the swapped startup bytes did not run")
        current.require_matches(baseline)  # undetected: the known residual
        self.assertFalse(current.complete)
        self.assertIn("startup-source-swap-restore", current.residuals)
        self.assertIn("transient-loader-activity-between-snapshots", current.residuals)
        self.assertEqual(current.observation_identity, baseline.observation_identity)

    def test_host_without_proc_maps_keeps_existing_toolchain_behavior(self) -> None:
        # The probe path a macOS or Windows host takes: /proc/self/maps cannot be
        # opened, so no shared library is recorded and revalidation is unchanged.
        script = python_builder_module._PYTHON_PROBE_SCRIPT.replace(
            "/proc/self/maps", str(self.root / "no-proc" / "maps")
        )
        with patch.object(python_builder_module, "_PYTHON_PROBE_SCRIPT", script):
            toolchain = self._toolchain()
            self.assertEqual(toolchain.shared_runtime_libraries, ())
            toolchain.require_unchanged()
            toolchain._require_files_unchanged()
        # Fail closed if a later probe sees a library the selection did not record.
        with self.assertRaises(BuildError) as error:
            toolchain.require_unchanged()
        self.assertEqual(error.exception.code, "builder.python_toolchain_changed")


if __name__ == "__main__":
    unittest.main()

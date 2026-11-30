"""Python toolchain custody: held descriptors, shared libpython and execution subject.

Every mutation runs against a private copy of the runtime; the real interpreter is
never modified.
"""

from __future__ import annotations

import ast
import contextlib
import errno
import hashlib
import io
import os
import shutil
import sys
import tempfile
import threading
import time
import types
import unittest
import zipfile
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


def _linux_makedev(major: int, minor: int) -> int:
    """Linux (glibc) dev_t encoding, computed without os.makedev.

    /proc/<pid>/maps device fields only exist on Linux; Windows has no
    os.makedev, so the maps fixture builds the same encoding portably.
    """

    return (
        ((major & 0xFFFFF000) << 32)
        | ((major & 0x00000FFF) << 8)
        | ((minor & 0xFFFFFF00) << 12)
        | (minor & 0x000000FF)
    )


def _linux_device_encoding():
    """Use the native os.makedev when present, else supply the Linux encoding."""

    if hasattr(python_builder_module.os, "makedev"):
        return contextlib.nullcontext()
    return patch.object(
        python_builder_module.os, "makedev", _linux_makedev, create=True
    )


_REAP_BOUND_SECONDS = getattr(python_builder_module, "_SUBJECT_REAP_SECONDS", 5.0)
# Startup modules every supported runtime loads, by private-stdlib source path.
_REQUIRED_STARTUP_MODULES = {
    "encodings": "encodings/__init__.py",
    "encodings.aliases": "encodings/aliases.py",
    "encodings.utf_8": "encodings/utf_8.py",
}
# Every other startup module must be accounted for here:
# name -> (private-stdlib source path, Python versions, reason).
_ACCOUNTED_STARTUP_EXTRAS = {
    "linecache": (
        "linecache.py",
        ((3, 13), (3, 14)),
        "the probe runs under -c, whose source is registered with linecache "
        "(observed on 3.13.15 and 3.14.7; not loaded on 3.11, 3.12 or 3.15)",
    ),
}


def _accounted_startup_extras() -> dict[str, str]:
    return {
        name: path
        for name, (path, versions, _reason) in _ACCOUNTED_STARTUP_EXTRAS.items()
        if sys.version_info[:2] in versions
    }


def _alive(pid: int) -> bool:
    try:
        with open(f"/proc/{pid}/stat", encoding="ascii") as stream:
            state = stream.read().rsplit(")", 1)[1].split()[0]
    except (OSError, IndexError):
        return False
    return state != "Z"


def _kill_quietly(pid: int) -> None:
    if _alive(pid):
        try:
            os.kill(pid, 9)
        except OSError:
            pass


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

    def _assert_held_rename_refused(self, path, descriptor, identity) -> None:
        # Windows: CPython opens the held descriptor without FILE_SHARE_DELETE,
        # so renaming over the held image is refused with a sharing violation
        # (WinError 5, EACCES). The original stays at the path and unchanged.
        with self.assertRaises(PermissionError) as refused:
            rename_replace(path, b"replacement")
        self.assertEqual(refused.exception.errno, errno.EACCES)
        self.assertEqual(path.read_bytes(), b"original bytes")
        # Both observations come through descriptors, never a path stat.
        current = python_builder_module.held_descriptor_digest(descriptor, identity)
        self.assertEqual(current, identity)
        reopened = python_builder_module.held_descriptor_digest(self._held(path))
        self.assertEqual(reopened, identity)

    def test_simulated_windows_sharing_refusal_keeps_held_original(self) -> None:
        # SIMULATED WINDOWS BEHAVIOUR on any host: os.replace over the held
        # image raises the Windows sharing refusal (PermissionError, EACCES).
        path = self.root / "image"
        path.write_bytes(b"original bytes")
        descriptor = self._held(path)
        identity = python_builder_module.held_descriptor_digest(descriptor)
        refusal = PermissionError(errno.EACCES, "Access is denied")
        with patch.object(os, "replace", side_effect=refusal):
            self._assert_held_rename_refused(path, descriptor, identity)

    def test_rename_replacement_moves_the_held_inode_ctime(self) -> None:
        path = self.root / "image"
        path.write_bytes(b"original bytes")
        descriptor = self._held(path)
        identity = python_builder_module.held_descriptor_digest(descriptor)
        if os.name == "nt":
            # Real Windows contract, asserted rather than skipped.
            self._assert_held_rename_refused(path, descriptor, identity)
            return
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

    def test_growing_file_is_refused_within_its_original_size(self) -> None:
        path = self.root / "growing"
        path.write_bytes(b"x" * 64)
        descriptor = self._held(path)
        original = python_builder_module._read_at
        read = []

        def append_then_read(fd, size, offset):
            if len(read) >= 32:
                raise AssertionError("digest kept reading a growing file")
            with path.open("ab") as stream:
                stream.write(b"y" * 64)
            chunk = original(fd, size, offset)
            read.append(len(chunk))
            return chunk

        with (
            patch.object(python_builder_module, "_read_at", append_then_read),
            self.assertRaises(BuildError) as error,
        ):
            # The default budget; the bound is the size observed before reading.
            python_builder_module.held_descriptor_digest(descriptor)
        self.assertEqual(error.exception.code, "builder.held_file_changed")
        self.assertLessEqual(sum(read), 64)
        self.assertEqual(len(read), 1)

    _GROWING_SIZE = 4 * 1024 * 1024
    _SCHEDULE_SECONDS = 5.0

    def _digest_with_writer_during_read(self, *, grow: bool):
        """Run the real digest with a real writer appending DURING the read.

        The schedule is deterministic: the writer thread waits until the digest
        has taken its initial ``fstat`` and requested its first chunk, appends
        one real block, and only then is that first real ``pread`` performed.
        The writer keeps appending until the digest returns. With ``grow``
        False it appends nothing (the unchanged-file control). Returns
        ``(result_or_error, elapsed, appended_before_first_read)``.
        """

        path = self.root / "growing"
        path.write_bytes(b"x" * self._GROWING_SIZE)
        descriptor = self._held(path)
        original = python_builder_module._read_at
        first_read = threading.Event()
        appended = threading.Event()
        stop = threading.Event()
        failures: list[BaseException] = []

        def writer():
            try:
                if not first_read.wait(self._SCHEDULE_SECONDS):
                    raise AssertionError("digest never reached its first read")
                if grow:
                    with path.open("ab", buffering=0) as stream:
                        stream.write(b"y" * 4096)
                        appended.set()
                        while not stop.is_set():
                            stream.write(b"y" * 4096)
                            stop.wait(0.001)
                else:
                    appended.set()
            except BaseException as exc:  # reported on the test thread
                failures.append(exc)
                appended.set()

        calls = []

        def read_after_writer(fd, size, offset):
            calls.append(size)
            if len(calls) == 1:
                # Initial fstat is done; release the writer, then read for real.
                first_read.set()
                if not appended.wait(self._SCHEDULE_SECONDS):
                    raise AssertionError("writer never ran during the read")
            return original(fd, size, offset)

        thread = threading.Thread(target=writer)
        thread.start()
        started = time.monotonic()
        try:
            with patch.object(python_builder_module, "_read_at", read_after_writer):
                try:
                    result = python_builder_module.held_descriptor_digest(descriptor)
                except BuildError as error:
                    result = error
            elapsed = time.monotonic() - started
        finally:
            stop.set()
            first_read.set()
            thread.join(self._SCHEDULE_SECONDS)
        self.assertFalse(thread.is_alive())
        self.assertEqual(failures, [])
        self.assertTrue(appended.is_set())
        # The full original size was requested in bounded chunks, nothing more.
        self.assertEqual(sum(calls), self._GROWING_SIZE)
        return result, elapsed, path

    def _assert_growth_refused(self) -> None:
        result, elapsed, path = self._digest_with_writer_during_read(grow=True)
        self.assertGreater(path.stat().st_size, self._GROWING_SIZE)
        self.assertIsInstance(result, BuildError, "BuildError not raised")
        self.assertIn(
            result.code, {"builder.held_file_changed", "builder.held_file_timeout"}
        )
        self.assertLess(elapsed, 10)

    def test_concurrently_growing_file_is_refused_promptly(self) -> None:
        self._assert_growth_refused()

    def test_unchanged_file_under_the_same_schedule_is_digested(self) -> None:
        result, elapsed, path = self._digest_with_writer_during_read(grow=False)
        self.assertNotIsInstance(result, BuildError)
        self.assertEqual(path.stat().st_size, self._GROWING_SIZE)
        self.assertEqual(result.size, self._GROWING_SIZE)
        self.assertEqual(
            result.digest,
            "sha256:" + hashlib.sha256(b"x" * self._GROWING_SIZE).hexdigest(),
        )
        self.assertLess(elapsed, 10)

    def test_growth_check_mutant_is_caught(self) -> None:
        """Mutant: a digest that never re-observes the file after reading.

        It reuses the initial ``fstat`` for the final one, so growth during the
        read goes unseen; the growing-file assertion must then fail.
        """

        real_fstat = os.fstat
        seen: dict[int, os.stat_result] = {}

        def stale_fstat(descriptor):
            if descriptor not in seen:
                seen[descriptor] = real_fstat(descriptor)
            return seen[descriptor]

        with (
            patch.object(python_builder_module.os, "fstat", stale_fstat),
            self.assertRaises(self.failureException) as failure,
        ):
            self._assert_growth_refused()
        self.assertIn("BuildError not raised", str(failure.exception))

    def test_size_budget_deadline_and_cancellation_bound_the_read(self) -> None:
        path = self.root / "image"
        path.write_bytes(b"z" * (3 * 1024 * 1024))
        descriptor = self._held(path)
        with (
            patch.object(
                python_builder_module,
                "_read_at",
                side_effect=AssertionError("read before the size check"),
            ),
            self.assertRaises(BuildError) as error,
        ):
            python_builder_module.held_descriptor_digest(descriptor, maximum_bytes=1024)
        self.assertEqual(error.exception.code, "builder.held_file_too_large")
        with self.assertRaises(BuildError) as error:
            python_builder_module.held_descriptor_digest(
                descriptor, deadline=time.monotonic() - 1
            )
        self.assertEqual(error.exception.code, "builder.held_file_timeout")
        calls = []

        def cancel_after_first_chunk():
            calls.append(None)
            return len(calls) > 1

        with self.assertRaises(BuildError) as error:
            python_builder_module.held_descriptor_digest(
                descriptor, cancelled=cancel_after_first_chunk
            )
        self.assertEqual(error.exception.code, "builder.held_file_cancelled")
        self.assertEqual(len(calls), 2)

    def test_non_regular_files_are_refused(self) -> None:
        # A character device opens on every platform (os.devnull is NUL on
        # Windows), so the invalid-kind refusal is covered everywhere.
        with self.assertRaises(BuildError) as error:
            python_builder_module.held_descriptor_digest(self._held(Path(os.devnull)))
        self.assertEqual(error.exception.code, "builder.held_file_invalid")
        if os.name == "nt":
            # Windows refuses to open a directory as a file at all: a distinct,
            # earlier refusal, asserted explicitly.
            with self.assertRaises(BuildError) as error:
                python_builder_module.open_held_file(self.root)
            self.assertEqual(error.exception.code, "builder.held_file_unavailable")
        else:
            with self.assertRaises(BuildError) as error:
                python_builder_module.held_descriptor_digest(self._held(self.root))
            self.assertEqual(error.exception.code, "builder.held_file_invalid")
        if hasattr(os, "mkfifo"):
            fifo = self.root / "fifo"
            os.mkfifo(fifo)
            with self.assertRaises(BuildError) as error:
                python_builder_module.held_descriptor_digest(self._held(fifo))
            self.assertEqual(error.exception.code, "builder.held_file_invalid")

    def test_simulated_windows_directory_open_is_unavailable(self) -> None:
        # SIMULATED WINDOWS BEHAVIOUR on any host: opening a directory as a
        # file is refused by the OS before any descriptor exists.
        directory = str(self.root)
        original_open = os.open

        def refuse_directory(path, *arguments, **keywords):
            if os.fspath(path) == directory:
                raise PermissionError(errno.EACCES, "Access is denied", directory)
            return original_open(path, *arguments, **keywords)

        with (
            patch.object(os, "open", side_effect=refuse_directory),
            self.assertRaises(BuildError) as error,
        ):
            python_builder_module.open_held_file(self.root)
        self.assertEqual(error.exception.code, "builder.held_file_unavailable")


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
        with _linux_device_encoding():
            # The encoding the owner itself uses on this host (native where it
            # exists, e.g. macOS differs from Linux; the fixture on Windows).
            device = python_builder_module.os.makedev(0x103, 0x02)
            executable, data = python_builder_module._classify_maps(maps)
            with self.assertRaises(BuildError) as error:
                python_builder_module._classify_maps(
                    "aaaa-bbbb r-xp 00000000 103:02 11 /lib/libpython3.so (deleted)"
                )
        self.assertEqual(executable, {(device, 11): "/lib/libpython3.so"})
        self.assertEqual(data, {(device, 12): "/usr/lib/locale/archive"})
        self.assertEqual(
            error.exception.code, "builder.python_execution_subject_unknown"
        )

    def test_maps_classify_with_the_portable_device_encoding(self) -> None:
        # SIMULATED NON-LINUX HOST on any platform: the owner's os.makedev is
        # replaced by the fixture encoding, as on Windows where it is absent.
        maps = "bbbb-cccc r-xp 00001000 fd:01 7 /lib/libpython3.so"
        with patch.object(
            python_builder_module.os, "makedev", _linux_makedev, create=True
        ):
            executable, data = python_builder_module._classify_maps(maps)
        self.assertEqual(
            executable, {(_linux_makedev(0xFD, 0x01), 7): "/lib/libpython3.so"}
        )
        self.assertEqual(data, {})

    @unittest.skipUnless(sys.platform == "linux", "native Linux device numbers")
    def test_portable_device_encoding_matches_native_linux(self) -> None:
        # The fixture is grounded against the native encoding where it exists.
        for major, minor in ((0, 0), (0x103, 0x02), (0xFD, 0x01), (0x1234, 0x56789)):
            with self.subTest(major=major, minor=minor):
                self.assertEqual(_linux_makedev(major, minor), os.makedev(major, minor))

    def test_toolchain_identity_v2_folds_shared_runtime_library_coverage(self) -> None:
        # Correction E: identity v2 binds each held libpython and the coverage.
        original = _fake_toolchain()
        fields = {
            name: getattr(original, name)
            for name in original.__dataclass_fields__
            if name
            not in {
                "identity",
                "shared_runtime_libraries",
                "shared_runtime_library_coverage",
                "shared_runtime_library_files",
            }
        }
        library = "/opt/python/lib/libpython3.12.so"
        with_library = python_builder_module.PythonToolchain(
            **fields,
            shared_runtime_libraries=((library, _DIGEST),),
            shared_runtime_library_coverage="proc-self-maps",
            shared_runtime_library_files=((library, 7, 11, 13),),
        )
        static = python_builder_module.PythonToolchain(
            **fields, shared_runtime_library_coverage="proc-self-maps"
        )
        self.assertEqual(
            original.identity_document()["schema"],
            python_builder_module.PYTHON_TOOLCHAIN_IDENTITY_V2,
        )
        self.assertEqual(
            original.identity_document()["shared_runtime_libraries"],
            {"coverage": "unobserved", "files": []},
        )
        self.assertEqual(
            with_library.identity_document()["shared_runtime_libraries"],
            {
                "coverage": "proc-self-maps",
                "files": [
                    {
                        "device": 7,
                        "digest": _DIGEST,
                        "inode": 11,
                        "path": library,
                        "size": 13,
                    }
                ],
            },
        )
        # Unobserved, observed-static and observed-shared are three identities.
        self.assertEqual(
            len({original.identity, static.identity, with_library.identity}), 3
        )
        for changed in (
            ((library, 8, 11, 13),),
            ((library, 7, 12, 13),),
            ((library, 7, 11, 14),),
        ):
            with self.subTest(files=changed):
                self.assertNotEqual(
                    python_builder_module.PythonToolchain(
                        **fields,
                        shared_runtime_libraries=((library, _DIGEST),),
                        shared_runtime_library_coverage="proc-self-maps",
                        shared_runtime_library_files=changed,
                    ).identity,
                    with_library.identity,
                )

    def test_identity_v1_never_equals_v2(self) -> None:
        """A v1 digest of the very same facts is never a v2 identity."""

        for toolchain in (_fake_toolchain(), discover_python_toolchain()):
            with self.subTest(command=toolchain.command):
                legacy = python_builder_module._python_toolchain_identity_v1(
                    command=toolchain.command,
                    launcher_executable=toolchain.launcher_executable,
                    launcher_digest=toolchain.launcher_digest,
                    runtime_executable=toolchain.runtime_executable,
                    runtime_digest=toolchain.runtime_digest,
                    implementation=toolchain.implementation,
                    version=toolchain.version,
                    version_info=toolchain.version_info,
                    cache_tag=toolchain.cache_tag,
                )
                self.assertNotEqual(legacy, toolchain.identity)

    def test_shared_runtime_library_records_must_be_coherent(self) -> None:
        original = _fake_toolchain()
        fields = {
            name: getattr(original, name)
            for name in original.__dataclass_fields__
            if name
            not in {
                "identity",
                "shared_runtime_libraries",
                "shared_runtime_library_coverage",
                "shared_runtime_library_files",
            }
        }
        library = "/opt/python/lib/libpython3.12.so"
        for invalid in (
            # Libraries cannot be recorded without coverage.
            {
                "shared_runtime_libraries": ((library, _DIGEST),),
                "shared_runtime_library_files": ((library, 1, 2, 3),),
            },
            # A library needs its held file facts, at the same path.
            {
                "shared_runtime_libraries": ((library, _DIGEST),),
                "shared_runtime_library_coverage": "proc-self-maps",
            },
            {
                "shared_runtime_libraries": ((library, _DIGEST),),
                "shared_runtime_library_coverage": "proc-self-maps",
                "shared_runtime_library_files": (("/elsewhere", 1, 2, 3),),
            },
            {
                "shared_runtime_libraries": ((library, _DIGEST),),
                "shared_runtime_library_coverage": "proc-self-maps",
                "shared_runtime_library_files": ((library, -1, 2, 3),),
            },
            {"shared_runtime_library_coverage": "assumed"},
        ):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                python_builder_module.PythonToolchain(**fields, **invalid)
        with self.assertRaises(BuildError):
            python_builder_module._probe_shared_runtime_libraries(
                [library], "unobserved"
            )

    def test_running_process_maps_use_the_probe_rule(self) -> None:
        maps = "\n".join(
            (
                "aaaa-bbbb r-xp 00000000 103:02 10 /usr/bin/python3.12",
                "bbbb-cccc r--p 00000000 103:02 11 /lib/libpython3.12.so.1.0",
                "cccc-dddd r-xp 00001000 103:02 11 /lib/libpython3.12.so.1.0",
                "dddd-eeee r-xp 00000000 00:00 0 [vdso]",
            )
        )
        self.assertEqual(
            python_builder_module._shared_runtime_library_paths(maps),
            ("proc-self-maps", ("/lib/libpython3.12.so.1.0",)),
        )
        self.assertEqual(
            python_builder_module._shared_runtime_library_paths(
                "dddd-eeee r-xp 00000000 00:00 0 [vdso]"
            ),
            ("unobserved", ()),
        )
        self.assertEqual(
            python_builder_module._shared_runtime_library_paths(""),
            ("unobserved", ()),
        )


class MediatedSubjectResidualTests(unittest.TestCase):
    """S4d item 2: which S1 residuals a mediated subject closes, and when."""

    CLOSED = {
        "bytecode-cache-unobserved",
        "mapped-image-temporal",
        "non-executable-data-mappings",
        "transient-loader-activity-between-snapshots",
        "unmapped-native-file-reads",
    }

    def subject(self, *, data=(), bytecode="namespace-excluded", mediated=True):
        mediation = (
            python_builder_module.PythonMediation(
                policy="p",
                namespace="n",
                launch="l",
                kernel_inputs="k",
                loader="/ld",
                images=(("/ld", "sha256:" + "0" * 64, 1),),
                history=("/ld",),
                data=data,
            )
            if mediated
            else None
        )
        return python_builder_module.PythonExecutionSubject(
            toolchain_identity="t",
            flags=("-S",),
            environment_identity="e",
            native_images=(),
            data_mappings=(),
            startup_modules=(),
            import_system_modules=(),
            interpreter_configuration=(),
            runtime_facts=(),
            bytecode_cache=bytecode,
            mediation=mediation,
        )

    def test_a_mediated_subject_closes_exactly_the_policy_table(self) -> None:
        from literate_ai.contracts import native_mediation as policy

        self.assertEqual(
            {name for name, _mechanism in policy.MEDIATED_SUBJECT_CLOSURES},
            self.CLOSED,
        )
        subject = self.subject()
        self.assertEqual(set(subject.residuals) & self.CLOSED, set())
        self.assertFalse(subject.complete)

    def test_closure_needs_mediation_no_data_mapping_and_the_exclusion(self) -> None:
        unmediated = self.subject(bytecode="unobserved", mediated=False)
        self.assertLessEqual(self.CLOSED, set(unmediated.residuals))
        mapped = self.subject(data=("/etc/x",))
        self.assertIn("non-executable-data-mappings", mapped.residuals)
        self.assertIn("unmapped-native-file-reads", mapped.residuals)
        unobserved = self.subject(bytecode="unobserved")
        self.assertIn("bytecode-cache-unobserved", unobserved.residuals)
        with self.assertRaises(ValueError):
            self.subject(mediated=False)

    def test_a_bytecode_cache_key_or_member_is_unknown(self) -> None:
        exclusion = python_builder_module._mediated_bytecode_exclusion

        class Entry:
            def __init__(self, readable):
                self.is_file = readable

        class Namespace:
            def __init__(self, *keys, readable=True):
                self.entries = {key: Entry(readable) for key in keys}

        class Archive:
            members = (("encodings/__init__.py", "sha256:" + "0" * 64),)

        self.assertEqual(
            exclusion(Namespace("/usr/lib/python3/os.py", "/lib"), Archive()),
            "namespace-excluded",
        )
        # A bound absence (getpath's landmark probe) or a directory holds no
        # bytecode bytes.
        self.assertEqual(
            exclusion(
                Namespace("/usr/lib/os.pyc", "/a/__pycache__", readable=False),
                Archive(),
            ),
            "namespace-excluded",
        )
        for key in (
            "/usr/lib/python3/__pycache__",
            "/usr/lib/python3/__pycache__/os.cpython-315.pyc",
            "/srv/module.pyc",
            "/srv/module.pyo",
        ):
            with self.subTest(key=key), self.assertRaises(BuildError):
                exclusion(Namespace(key), Archive())

        class Compiled:
            members = (("encodings/__pycache__/x.pyc", "sha256:" + "0" * 64),)

        with self.assertRaises(BuildError):
            exclusion(Namespace("/lib"), Compiled())


class RunningSharedRuntimeLibraryBoundTests(unittest.TestCase):
    """The no-child maps reader stays inside the caller's metadata budget.

    A private proc root stands in for ``/proc``; a spy on ``os.read`` shows
    that no read asks past the budget and that every descriptor is closed.
    """

    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        (self.root / "proc" / "self").mkdir(parents=True)
        self.maps = self.root / "proc" / "self" / "maps"
        self.library = self.root / "lib" / "libpython3.99.so.1.0"
        self.library.parent.mkdir()
        self.library.write_bytes(b"\x7fELF private library bytes")
        patcher = patch.object(
            python_builder_module, "_PROC_ROOT", str(self.root / "proc")
        )
        patcher.start()
        self.addCleanup(patcher.stop)

    def _write_maps(self, *paths: str, padding: int = 0) -> bytes:
        lines = ["aaaa-bbbb r-xp 00000000 103:02 10 /usr/bin/python3.99"]
        lines += [f"bbbb-cccc r-xp 00001000 103:02 11 {path}" for path in paths]
        lines += ["cccc-dddd rw-p 00000000 00:00 0 " + "x" * padding] if padding else []
        content = ("\n".join(lines) + "\n").encode()
        self.maps.write_bytes(content)
        return content

    def _observe(self, maximum_maps_bytes: int, *, hashing_allowed: bool):
        opened, reads, closed = [], [], []
        active: set[int] = set()
        real_open, real_read, real_close = os.open, os.read, os.close

        def spy_open(path, *args, **kwargs):
            descriptor = real_open(path, *args, **kwargs)
            if str(path) == str(self.maps):
                opened.append(descriptor)
                active.add(descriptor)
            return descriptor

        def spy_read(descriptor, size):
            data = real_read(descriptor, size)
            if descriptor in active:
                reads.append((size, len(data)))
            return data

        def spy_close(descriptor):
            if descriptor in active:
                active.discard(descriptor)
                closed.append(descriptor)
            return real_close(descriptor)

        hashing = (
            contextlib.nullcontext()
            if hashing_allowed
            else patch.object(
                python_builder_module,
                "_held_path_identity",
                side_effect=AssertionError("library hashed before maps were bounded"),
            )
        )
        with (
            patch.object(os, "open", spy_open),
            patch.object(os, "read", spy_read),
            patch.object(os, "close", spy_close),
            hashing,
        ):
            try:
                result = python_builder_module._running_shared_runtime_libraries(
                    maximum_bytes=1024, maximum_maps_bytes=maximum_maps_bytes
                )
            except BuildError as error:
                result = error
        return result, (opened, reads, closed)

    def _assert_bounded(self, budget: int, spies) -> None:
        opened, reads, closed = spies
        self.assertEqual(len(opened), 1)
        self.assertEqual(closed, opened)
        self.assertTrue(reads)
        consumed = 0
        for requested, received in reads:
            # Each request asks only for what is left before budget + 1.
            self.assertGreater(requested, 0)
            self.assertLessEqual(requested, budget + 1 - consumed)
            consumed += received
        self.assertLessEqual(consumed, budget + 1)

    def test_maps_within_budget_hold_the_library(self) -> None:
        content = self._write_maps(str(self.library))
        result, spies = self._observe(len(content), hashing_allowed=True)
        coverage, libraries, files = result
        facts = self.library.stat()
        self.assertEqual(coverage, "proc-self-maps")
        self.assertEqual(
            libraries,
            (
                (
                    str(self.library),
                    "sha256:" + hashlib.sha256(self.library.read_bytes()).hexdigest(),
                ),
            ),
        )
        self.assertEqual(
            files, ((str(self.library), facts.st_dev, facts.st_ino, facts.st_size),)
        )
        self._assert_bounded(len(content), spies)

    def test_over_budget_maps_are_refused_before_any_library_is_hashed(self) -> None:
        content = self._write_maps(str(self.library), padding=200_000)
        for budget in (len(content) - 1, 4096, 0):
            with self.subTest(budget=budget):
                error, spies = self._observe(budget, hashing_allowed=False)
                self.assertIsInstance(error, BuildError)
                self.assertEqual(error.code, "builder.python_maps_too_large")
                self._assert_bounded(budget, spies)

    def test_too_many_or_oversized_libraries_are_refused_before_hashing(self) -> None:
        for paths in (
            [f"/lib/libpython3.{index}.so" for index in range(5)],
            ["/" + "d" * 4100 + "/libpython3.99.so"],
        ):
            with self.subTest(count=len(paths)):
                content = self._write_maps(*paths)
                error, spies = self._observe(len(content), hashing_allowed=False)
                self.assertIsInstance(error, BuildError)
                self.assertEqual(error.code, "builder.python_version_failed")
                self._assert_bounded(len(content), spies)

    def test_missing_maps_are_unobserved_without_hashing(self) -> None:
        result, (opened, reads, closed) = self._observe(1024, hashing_allowed=False)
        self.assertEqual(result, ("unobserved", (), ()))
        self.assertEqual((opened, reads, closed), ([], [], []))

    def test_budget_must_be_explicit_and_non_negative(self) -> None:
        for arguments in (
            {"maximum_bytes": 1, "maximum_maps_bytes": -1},
            {"maximum_bytes": -1, "maximum_maps_bytes": 1},
            {"maximum_bytes": 1, "maximum_maps_bytes": True},
        ):
            with self.subTest(arguments=arguments), self.assertRaises(ValueError):
                python_builder_module._running_shared_runtime_libraries(**arguments)
        with self.assertRaises(TypeError):
            python_builder_module._running_shared_runtime_libraries(maximum_bytes=1)


@unittest.skipUnless(sys.platform.startswith("linux"), "needs Linux /proc maps")
class PrivateRuntimeCustodyTests(unittest.TestCase):
    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.runtime = PrivatePythonRuntime(self.root / "runtime")
        # One explicit environment for selection and every revalidation. The
        # ambient environment may carry a loader path (setup-python exports
        # LD_LIBRARY_PATH) that would redirect a RUNPATH copy to the real
        # libpython, so no toolchain call here may inherit it.
        self.environment = {**_ENVIRONMENT, "PYTHON": str(self.runtime.executable)}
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
        return discover_python_toolchain(self.environment, minimum_version=(3, 0))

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
        self._assert_startup_inventory(subject)
        self.assertEqual(subject.bytecode_cache, "empty-prefix")
        self.assertFalse(subject.complete)
        self._subject(toolchain).require_matches(subject)

    # Identity v2 diagnostic controls (correction E). Every mutation is on the
    # private copy; the real interpreter and libpython are only ever read.

    def _held_file(self, path: Path) -> tuple[str, int, int, int]:
        facts = path.stat()
        return (str(path), facts.st_dev, facts.st_ino, facts.st_size)

    def test_identity_v2_is_identical_for_an_unchanged_runtime(self) -> None:
        first = self._toolchain()
        second = self._toolchain()
        self.assertEqual(first.shared_runtime_library_coverage, "proc-self-maps")
        self.assertEqual(
            first.shared_runtime_library_files,
            (self._held_file(self.runtime.library),),
        )
        self.assertEqual(second.identity_document(), first.identity_document())
        self.assertEqual(second.identity, first.identity)
        first.require_unchanged(self.environment)

    def test_identity_v2_changes_with_libpython_flip_with_restored_mtime(self) -> None:
        toolchain = self._toolchain()
        before = self.runtime.library.stat()
        flip_last_byte(self.runtime.library)
        after = self.runtime.library.stat()
        self.assertEqual(
            (after.st_mtime_ns, after.st_ino, after.st_size),
            (before.st_mtime_ns, before.st_ino, before.st_size),
        )
        reselected = self._toolchain()
        # Same path, inode and size: only the held bytes moved the identity.
        self.assertEqual(
            reselected.shared_runtime_library_files,
            toolchain.shared_runtime_library_files,
        )
        self.assertNotEqual(
            reselected.shared_runtime_libraries, toolchain.shared_runtime_libraries
        )
        self.assertNotEqual(reselected.identity, toolchain.identity)

    def test_identity_v2_changes_with_libpython_rename_replacement(self) -> None:
        toolchain = self._toolchain()
        content = bytearray(self.runtime.library.read_bytes())
        content[-1] ^= 0xFF
        rename_replace(self.runtime.library, bytes(content))
        reselected = self._toolchain()
        self.assertNotEqual(reselected.identity, toolchain.identity)

    def test_identical_libpython_bytes_on_a_new_inode_change_identity(self) -> None:
        """Design: identity v2 binds custody (device/inode), not bytes alone."""

        toolchain = self._toolchain()
        rename_replace(self.runtime.library, self.runtime.library.read_bytes())
        reselected = self._toolchain()
        self.assertEqual(
            reselected.shared_runtime_libraries, toolchain.shared_runtime_libraries
        )
        self.assertNotEqual(
            reselected.shared_runtime_library_files,
            toolchain.shared_runtime_library_files,
        )
        self.assertNotEqual(reselected.identity, toolchain.identity)
        for check in (
            lambda: toolchain.require_unchanged(self.environment),
            toolchain._require_files_unchanged,
        ):
            with self.assertRaises(BuildError) as error:
                check()
            self.assertEqual(error.exception.code, "builder.python_toolchain_changed")
        reselected.require_unchanged(self.environment)

    def test_identical_libpython_at_another_custody_path_changes_identity(
        self,
    ) -> None:
        """Design: the same libpython bytes at another path are another identity.

        The private copy gets a RUNPATH so a loader path can move its libpython
        without changing the executable: launcher, runtime and digest stay equal.
        """

        self.runtime.use_runpath()
        toolchain = self._toolchain()
        moved = self.root / "moved-lib"
        moved.mkdir()
        shutil.copyfile(self.runtime.library, moved / self.runtime.library.name)
        environment = {**self.environment, "LD_LIBRARY_PATH": str(moved)}
        relocated = discover_python_toolchain(environment, minimum_version=(3, 0))
        self.assertEqual(
            [path for path, _digest in relocated.shared_runtime_libraries],
            [str(moved / self.runtime.library.name)],
        )
        self.assertEqual(
            [digest for _path, digest in relocated.shared_runtime_libraries],
            [digest for _path, digest in toolchain.shared_runtime_libraries],
        )
        self.assertEqual(
            (
                relocated.launcher_digest,
                relocated.runtime_executable,
                relocated.runtime_digest,
            ),
            (
                toolchain.launcher_digest,
                toolchain.runtime_executable,
                toolchain.runtime_digest,
            ),
        )
        self.assertNotEqual(relocated.identity, toolchain.identity)
        with self.assertRaises(BuildError) as error:
            toolchain.require_unchanged(environment)
        self.assertEqual(error.exception.code, "builder.python_toolchain_changed")

    def _assert_startup_inventory(self, subject, accounted=None) -> None:
        """Require every startup module to be required or accounted, privately.

        The required modules must all be present; any other module must be an
        accounted extra for this Python version. Each origin must be the exact
        private-runtime path. Failures print the full observed inventory.
        """

        accounted = _accounted_startup_extras() if accounted is None else accounted
        expected = {**_REQUIRED_STARTUP_MODULES, **accounted}
        observed = [(module.name, module.origin) for module in subject.startup_modules]
        inventory = (
            f"accounted extras for {sys.version_info[:2]}: {sorted(accounted)}\n"
            "observed startup modules:\n"
            + "\n".join(
                f"  {module.name} origin={module.origin} digest={module.file.digest}"
                for module in subject.startup_modules
            )
        )
        names = [name for name, _origin in observed]
        self.assertEqual(
            len(names), len(set(names)), "duplicate startup modules\n" + inventory
        )
        missing = sorted(set(_REQUIRED_STARTUP_MODULES) - set(names))
        self.assertEqual(
            missing, [], f"required startup modules missing: {missing}\n{inventory}"
        )
        unaccounted = sorted(set(names) - set(expected))
        self.assertEqual(
            unaccounted,
            [],
            f"unaccounted startup modules: {unaccounted}\n{inventory}",
        )
        for name, origin in observed:
            self.assertEqual(
                origin,
                str(self.runtime.stdlib / expected[name]),
                f"startup module {name} origin is not its private path\n{inventory}",
            )

    def test_unaccounted_startup_module_fails_the_inventory(self) -> None:
        """Control: a real extra startup module fails until it is accounted."""

        extra = "zz_litai_unaccounted_startup"
        (self.runtime.stdlib / f"{extra}.py").write_bytes(b"VALUE = 1\n")
        utf_8 = self.runtime.utf_8
        utf_8.write_bytes(utf_8.read_bytes() + f"\nimport {extra}\n".encode())
        subject = self._subject(self._toolchain())
        self.assertIn(extra, [module.name for module in subject.startup_modules])

        with self.assertRaises(self.failureException) as failure:
            self._assert_startup_inventory(subject)
        message = str(failure.exception)
        self.assertIn(f"unaccounted startup modules: ['{extra}']", message)
        for module in subject.startup_modules:
            self.assertIn(
                f"{module.name} origin={module.origin} digest={module.file.digest}",
                message,
            )
        # Accounted at the wrong path, it still fails on its origin.
        with self.assertRaises(self.failureException) as failure:
            self._assert_startup_inventory(
                subject, {**_accounted_startup_extras(), extra: "elsewhere.py"}
            )
        self.assertIn(
            f"startup module {extra} origin is not its private path",
            str(failure.exception),
        )
        # Accounted at its exact private path, the same observation passes.
        self._assert_startup_inventory(
            subject, {**_accounted_startup_extras(), extra: f"{extra}.py"}
        )

    def test_require_unchanged_detects_libpython_rename_replacement(self) -> None:
        toolchain = self._toolchain()
        toolchain.require_unchanged(self.environment)
        content = bytearray(self.runtime.library.read_bytes())
        content[-1] ^= 0xFF
        rename_replace(self.runtime.library, bytes(content))

        with self.assertRaises(BuildError) as error:
            toolchain.require_unchanged(self.environment)
        self.assertEqual(error.exception.code, "builder.python_toolchain_changed")

    def test_ambient_loader_path_does_not_move_private_custody(self) -> None:
        """Regression for the setup-python shape: RUNPATH copy, ambient loader path.

        CI exported LD_LIBRARY_PATH at the real runtime's lib directory. With the
        explicit environment, selection and revalidation both keep the private
        libpython, and a replacement of it is still detected.
        """

        self.runtime.use_runpath()
        loader = str(self.runtime.original_library.parent)
        with patch.dict(os.environ, {"LD_LIBRARY_PATH": loader}):
            toolchain = self._toolchain()
            self.assertEqual(
                [path for path, _digest in toolchain.shared_runtime_libraries],
                [str(self.runtime.library)],
            )
            toolchain.require_unchanged(self.environment)
            toolchain._require_files_unchanged()
            # The former ambient recheck reproduces the CI diagnostic here.
            with self.assertRaises(BuildError) as ambient:
                toolchain.require_unchanged()
            self.assertEqual(
                str(ambient.exception),
                "Python runtime identity changed after toolchain selection",
            )
            content = bytearray(self.runtime.library.read_bytes())
            content[-1] ^= 0xFF
            rename_replace(self.runtime.library, bytes(content))
            with self.assertRaises(BuildError) as error:
                toolchain.require_unchanged(self.environment)
        self.assertEqual(error.exception.code, "builder.python_toolchain_changed")

    def test_loader_path_redirecting_libpython_is_refused(self) -> None:
        """Hostile control: a recheck that maps another libpython is refused.

        The redirected library has the same bytes; only its custody path moved.
        """

        self.runtime.use_runpath()
        toolchain = self._toolchain()
        self.assertEqual(
            [path for path, _digest in toolchain.shared_runtime_libraries],
            [str(self.runtime.library)],
        )
        hostile = {
            **self.environment,
            "LD_LIBRARY_PATH": str(self.runtime.original_library.parent),
        }
        redirected = discover_python_toolchain(hostile, minimum_version=(3, 0))
        self.assertEqual(
            [path for path, _digest in redirected.shared_runtime_libraries],
            [str(self.runtime.original_library)],
        )
        self.assertEqual(
            [digest for _path, digest in redirected.shared_runtime_libraries],
            [digest for _path, digest in toolchain.shared_runtime_libraries],
        )
        # Same bytes, another custody path: identity v2 differs.
        self.assertNotEqual(redirected.identity, toolchain.identity)
        with self.assertRaises(BuildError) as error:
            toolchain.require_unchanged(hostile)
        self.assertEqual(error.exception.code, "builder.python_toolchain_changed")
        self.assertEqual(
            str(error.exception),
            "Python runtime identity changed after toolchain selection",
        )
        toolchain.require_unchanged(self.environment)

    def test_require_unchanged_detects_libpython_flip_with_restored_mtime(self) -> None:
        toolchain = self._toolchain()
        before = self.runtime.library.stat().st_mtime_ns
        flip_last_byte(self.runtime.library)
        self.assertEqual(self.runtime.library.stat().st_mtime_ns, before)

        with self.assertRaises(BuildError) as error:
            toolchain.require_unchanged(self.environment)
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
        # Correction E: identity v2 moves with the replaced libpython.
        self.assertNotEqual(reselected.identity, toolchain.identity)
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
        self._assert_utf_8_source_replaced(baseline, current)

    def _utf_8_record(self, subject, inventory: str):
        """The ``encodings.utf_8`` record, selected by name and private origin.

        Startup modules are ordered by name, so its position is not stable: on
        Python 3.13 and 3.14 ``-c`` also loads ``linecache``, which sorts after it.
        """

        records = [
            module
            for module in subject.startup_modules
            if module.name == "encodings.utf_8"
        ]
        self.assertEqual(len(records), 1, inventory)
        self.assertEqual(records[0].origin, str(self.runtime.utf_8), inventory)
        return records[0]

    def _assert_utf_8_source_replaced(self, baseline, current) -> None:
        inventory = "\n".join(
            [
                f"{label} startup modules:\n"
                + "\n".join(
                    f"  {module.name} origin={module.origin} "
                    f"digest={module.file.digest}"
                    for module in subject.startup_modules
                )
                for label, subject in (("baseline", baseline), ("current", current))
            ]
        )
        before = self._utf_8_record(baseline, inventory)
        after = self._utf_8_record(current, inventory)
        self.assertNotEqual(
            after.file.digest,
            before.file.digest,
            "encodings.utf_8 digest did not change\n" + inventory,
        )
        # Every replacement here is a rename, so the inode always moves.
        self.assertNotEqual(
            (after.file.device, after.file.inode),
            (before.file.device, before.file.inode),
            "encodings.utf_8 inode did not change\n" + inventory,
        )

    def test_utf_8_record_is_selected_when_a_later_module_sorts_last(self) -> None:
        """Control: a real startup module sorting after utf_8 keeps detection."""

        later = "zz_litai_sorts_after_utf_8"
        (self.runtime.stdlib / f"{later}.py").write_bytes(b"VALUE = 1\n")
        utf_8 = self.runtime.utf_8
        utf_8.write_bytes(utf_8.read_bytes() + f"\nimport {later}\n".encode())
        toolchain = self._toolchain()
        baseline = self._subject(toolchain)
        rename_replace(utf_8, utf_8.read_bytes() + b"\nREPLACED = True\n")

        current = self._subject(toolchain)
        with self.assertRaises(BuildError) as error:
            current.require_matches(baseline)
        self.assertIn("startup-modules", str(error.exception))
        self.assertEqual(baseline.startup_modules[-1].name, later)
        self.assertEqual(current.startup_modules[-1].name, later)
        # The former positional check picks the unchanged later module and fails.
        with self.assertRaises(self.failureException):
            self.assertNotEqual(
                current.startup_modules[-1].file.digest,
                baseline.startup_modules[-1].file.digest,
            )
        self._assert_utf_8_source_replaced(baseline, current)

    def test_utf_8_replacement_with_identical_bytes_fails_the_digest_check(
        self,
    ) -> None:
        """Negative control: the named digest check is not satisfied vacuously."""

        toolchain = self._toolchain()
        baseline = self._subject(toolchain)
        rename_replace(self.runtime.utf_8, self.runtime.utf_8.read_bytes())

        current = self._subject(toolchain)
        # A new inode still differs from the baseline observation.
        with self.assertRaises(BuildError) as error:
            current.require_matches(baseline)
        self.assertIn("startup-modules", str(error.exception))
        with self.assertRaises(self.failureException) as failure:
            self._assert_utf_8_source_replaced(baseline, current)
        message = str(failure.exception)
        self.assertIn("encodings.utf_8 digest did not change", message)
        for label, subject in (("baseline", baseline), ("current", current)):
            self.assertIn(f"{label} startup modules:", message)
            for module in subject.startup_modules:
                self.assertIn(
                    f"{module.name} origin={module.origin} digest={module.file.digest}",
                    message,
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

    def _spawn_descendant_at_startup(self, *, then_sleep: bool) -> Path:
        """Make utf_8 (a startup module) spawn a real long-lived descendant."""

        record = self.root / "descendant.pid"
        code = (
            "\nimport posix as _tree\n"
            "if b'LITAI_TEST_DESCENDANT' not in _tree.environ:\n"
            f"    _pid = _tree.posix_spawn({str(self.runtime.executable)!r},"
            " ['python', '-S', '-c', 'import time; time.sleep(120)'],"
            " {b'LITAI_TEST_DESCENDANT': b'1'})\n"
            f"    _fd = _tree.open({str(record)!r}, _tree.O_WRONLY | _tree.O_CREAT,"
            " 0o600)\n"
            "    _tree.write(_fd, str(_pid).encode())\n"
            "    _tree.close(_fd)\n"
            + ("    import time as _time\n    _time.sleep(120)\n" if then_sleep else "")
        )
        utf_8 = self.runtime.utf_8
        utf_8.write_bytes(utf_8.read_bytes() + code.encode("utf-8"))
        return record

    def _assert_reaped(self, record: Path) -> None:
        pid = int(record.read_text())
        self.addCleanup(_kill_quietly, pid)
        deadline = time.monotonic() + 5
        while _alive(pid):
            self.assertLess(time.monotonic(), deadline, f"descendant {pid} survived")
            time.sleep(0.05)

    def test_descendant_is_reaped_when_ready_times_out(self) -> None:
        toolchain = self._toolchain()
        record = self._spawn_descendant_at_startup(then_sleep=True)
        started = time.monotonic()
        with self.assertRaises(BuildError) as error:
            toolchain.execution_subject(
                self.flags, _ENVIRONMENT, cwd=self.cwd, timeout_seconds=2
            )
        elapsed = time.monotonic() - started
        self.assertEqual(
            error.exception.code, "builder.python_execution_subject_unknown"
        )
        # Original timeout, plus the owner's bounded reap; never unbounded.
        self.assertLess(elapsed, 2 + 2 * _REAP_BOUND_SECONDS)
        self._assert_reaped(record)

    def test_descendant_is_reaped_when_the_observation_refuses(self) -> None:
        toolchain = self._toolchain()
        record = self._spawn_descendant_at_startup(then_sleep=False)
        original = python_builder_module._read_process_maps
        calls = []

        def flip_after_holding(pid):
            calls.append(pid)
            if len(calls) == 2:
                flip_last_byte(self.runtime.library)
            return original(pid)

        started = time.monotonic()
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
        self.assertLess(
            time.monotonic() - started,
            15 + 2 * _REAP_BOUND_SECONDS,
        )
        self._assert_reaped(record)

    def test_descendant_is_reaped_after_a_successful_observation(self) -> None:
        toolchain = self._toolchain()
        record = self._spawn_descendant_at_startup(then_sleep=False)
        subject = self._subject(toolchain)
        self.assertFalse(subject.complete)
        self._assert_reaped(record)

    def test_host_without_proc_maps_keeps_existing_toolchain_behavior(self) -> None:
        # The probe path a macOS or Windows host takes: /proc/self/maps cannot be
        # opened, so no shared library is recorded and revalidation is unchanged.
        script = python_builder_module._PYTHON_PROBE_SCRIPT.replace(
            "/proc/self/maps", str(self.root / "no-proc" / "maps")
        )
        with patch.object(python_builder_module, "_PYTHON_PROBE_SCRIPT", script):
            toolchain = self._toolchain()
            self.assertEqual(toolchain.shared_runtime_libraries, ())
            toolchain.require_unchanged(self.environment)
            toolchain._require_files_unchanged()
        # Fail closed if a later probe sees a library the selection did not record.
        with self.assertRaises(BuildError) as error:
            toolchain.require_unchanged(self.environment)
        self.assertEqual(error.exception.code, "builder.python_toolchain_changed")


_STARTUP_MEMBERS = (
    "encodings/__init__.py",
    "encodings/aliases.py",
    "encodings/utf_8.py",
)
_UNIT_FLAGS = ["-S", "-s", "-B", "-P"]
_SUBJECT_UNKNOWN = "builder.python_execution_subject_unknown"


def _sealing_available() -> bool:
    return python_builder_module._startup_archive_sealing() is not None


def _baseline_startup_sources(toolchain) -> dict[str, bytes]:
    """The startup sources an archive-free child of ``toolchain`` loads."""

    subject = toolchain.execution_subject(_UNIT_FLAGS, _ENVIRONMENT)
    stdlib = Path(ast.literal_eval(dict(subject.runtime_facts)["stdlib_dir"]))
    sources = {
        Path(module.origin).relative_to(stdlib).as_posix(): Path(
            module.origin
        ).read_bytes()
        for module in subject.startup_modules
    }
    if tuple(sorted(sources)) != _STARTUP_MEMBERS:
        raise unittest.SkipTest(f"runtime startup set differs: {sorted(sources)}")
    return sources


class SealedStartupArchiveTests(unittest.TestCase):
    _SOURCES = {
        "encodings/__init__.py": b"VALUE = 1\n",
        "encodings/utf_8.py": b"VALUE = 2\n",
    }

    def _archive(self, sources=None):
        archive = python_builder_module.sealed_startup_archive(
            self._SOURCES if sources is None else sources
        )
        if isinstance(archive, python_builder_module.PythonExecutionSubjectUnsupported):
            self.skipTest(f"sealed memfd unavailable: {archive.reason}")
        self.addCleanup(archive.close)
        return archive

    def test_sealed_archive_refuses_writes_and_holds_a_stored_zip(self) -> None:
        archive = self._archive()
        for change in (
            lambda: os.pwrite(archive.descriptor, b"x", 0),
            lambda: os.write(archive.descriptor, b"x"),
            lambda: os.ftruncate(archive.descriptor, 0),
            lambda: os.ftruncate(archive.descriptor, archive.size + 1),
        ):
            with self.assertRaises(PermissionError):
                change()
        fcntl, mask = python_builder_module._startup_archive_sealing()
        self.assertEqual(
            fcntl.fcntl(archive.descriptor, fcntl.F_GET_SEALS) & mask, mask
        )
        with self.assertRaises(PermissionError):
            fcntl.fcntl(archive.descriptor, fcntl.F_ADD_SEALS, 0)
        content = os.pread(archive.descriptor, archive.size + 1, 0)
        self.assertEqual(
            archive.digest, "sha256:" + hashlib.sha256(content).hexdigest()
        )
        with zipfile.ZipFile(io.BytesIO(content)) as stored:
            self.assertEqual(
                {info.filename: info.compress_type for info in stored.infolist()},
                dict.fromkeys(self._SOURCES, zipfile.ZIP_STORED),
            )
            for member, source in self._SOURCES.items():
                self.assertEqual(stored.read(member), source)

    def test_archive_bytes_are_deterministic(self) -> None:
        first = self._archive()
        second = self._archive(dict(reversed(list(self._SOURCES.items()))))
        self.assertNotEqual(first.descriptor, second.descriptor)
        self.assertEqual(
            (first.digest, first.size, first.members),
            (second.digest, second.size, second.members),
        )

    def test_members_must_be_relative_python_sources(self) -> None:
        for member in ("/abs.py", "../x.py", "a//b.py", "a/./b.py", "x.pyc", "a\\b.py"):
            with self.subTest(member=member), self.assertRaises(ValueError):
                python_builder_module.sealed_startup_archive({member: b""})
        with self.assertRaises(ValueError):
            python_builder_module.sealed_startup_archive({"x.py": "text"})
        with self.assertRaises(ValueError):
            python_builder_module.sealed_startup_archive({})

    def test_close_inside_the_context_then_exit_is_a_no_op(self) -> None:
        archive = self._archive()
        with archive as owned:
            owned.close()
            self.assertTrue(owned.closed)
            spare = os.open(os.devnull, os.O_RDONLY)
            self.addCleanup(os.close, spare)
        # Context exit after the explicit close touched no descriptor.
        os.fstat(spare)

    def test_second_close_never_closes_a_recycled_descriptor(self) -> None:
        archive = self._archive()
        number = archive.descriptor
        archive.close()
        reused = os.open(os.devnull, os.O_RDONLY)
        self.addCleanup(os.close, reused)
        self.assertEqual(reused, number, "the kernel did not recycle the number")
        archive.close()
        with archive:
            pass
        # The unrelated /dev/null descriptor is still open and still /dev/null.
        self.assertEqual(
            (os.fstat(reused).st_rdev, os.fstat(reused).st_ino),
            (os.stat(os.devnull).st_rdev, os.stat(os.devnull).st_ino),
        )
        self.assertEqual(os.read(reused, 1), b"")

    def test_a_closed_archive_refuses_every_use(self) -> None:
        archive = self._archive()
        archive.close()
        reused = os.open(os.devnull, os.O_RDONLY)
        self.addCleanup(os.close, reused)
        for use in (
            lambda: archive.descriptor,
            lambda: archive.path,
            lambda: python_builder_module._require_startup_archive(archive),
            lambda: python_builder_module._require_startup_archive(
                archive, os.getpid()
            ),
        ):
            with self.assertRaises(BuildError) as error:
                use()
            self.assertEqual(error.exception.code, _SUBJECT_UNKNOWN)
            self.assertIn("closed", str(error.exception))
        os.fstat(reused)

    def test_hosts_without_sealed_memfds_are_unsupported(self) -> None:
        unsupported = python_builder_module.PythonExecutionSubjectUnsupported
        with patch.object(python_builder_module.sys, "platform", "darwin"):
            archive = python_builder_module.sealed_startup_archive(self._SOURCES)
        self.assertIsInstance(archive, unsupported)
        with patch.dict(sys.modules, {"fcntl": types.ModuleType("fcntl")}):
            archive = python_builder_module.sealed_startup_archive(self._SOURCES)
        self.assertIsInstance(archive, unsupported)
        with patch.object(
            os, "memfd_create", create=True, side_effect=OSError(errno.ENOSYS, "no")
        ):
            archive = python_builder_module.sealed_startup_archive(self._SOURCES)
        self.assertIsInstance(archive, unsupported)
        self.assertEqual(archive.reason, "startup-archive-sealing-unavailable")
        self.assertFalse(archive.complete)


@unittest.skipUnless(sys.platform.startswith("linux"), "needs Linux /proc maps")
class StartupArchiveSubjectTests(unittest.TestCase):
    """Startup sources from a sealed memfd archive, on the real runtime."""

    @classmethod
    def setUpClass(cls) -> None:
        if not _sealing_available():
            raise unittest.SkipTest("this runtime cannot seal a memfd")
        cls.toolchain = discover_python_toolchain({}, pinned_command=(sys.executable,))
        cls.sources = _baseline_startup_sources(cls.toolchain)

    def _archive(self, sources=None):
        archive = python_builder_module.sealed_startup_archive(
            self.sources if sources is None else sources
        )
        self.addCleanup(archive.close)
        return archive

    def _subject(self, archive, toolchain=None):
        return (toolchain or self.toolchain).execution_subject(
            _UNIT_FLAGS, _ENVIRONMENT, startup_archive=archive
        )

    def test_startup_modules_come_only_from_the_sealed_archive(self) -> None:
        first_archive = self._archive()
        first = self._subject(first_archive)
        self.assertEqual(first.startup_modules, ())
        self.assertEqual(
            first.startup_archive.modules,
            (
                ("encodings", "encodings/__init__.py"),
                ("encodings.aliases", "encodings/aliases.py"),
                ("encodings.utf_8", "encodings/utf_8.py"),
            ),
        )
        self.assertFalse(first.complete)
        self.assertIn("transient-loader-activity-between-snapshots", first.residuals)
        self.assertIn("unmapped-native-file-reads", first.residuals)
        self.assertNotIn("startup-source-swap-restore", first.residuals)
        self.assertIn("'<startup-archive>'", dict(first.runtime_facts)["path"])
        # Another descriptor number for the same archive is the same subject.
        spacer = os.open(os.devnull, os.O_RDONLY)
        self.addCleanup(os.close, spacer)
        second_archive = self._archive()
        second = self._subject(second_archive)
        self.assertNotEqual(second_archive.descriptor, first_archive.descriptor)
        second.require_matches(first)
        self.assertEqual(second.observation_identity, first.observation_identity)
        # Without an archive the subject differs (startup sources come from files).
        plain = self.toolchain.execution_subject(_UNIT_FLAGS, _ENVIRONMENT)
        with self.assertRaises(BuildError):
            plain.require_matches(first)

    def test_unsealed_descriptor_is_unknown_before_any_child(self) -> None:
        sealed = self._archive()
        content = os.pread(sealed.descriptor, sealed.size + 1, 0)
        descriptor = os.memfd_create("unsealed", os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
        self.addCleanup(os.close, descriptor)
        os.write(descriptor, content)
        unsealed = python_builder_module.SealedStartupArchive(
            descriptor, sealed.size, sealed.digest, sealed.members
        )
        with (
            patch("subprocess.Popen", side_effect=AssertionError("spawned")),
            self.assertRaises(BuildError) as error,
        ):
            self._subject(unsealed)
        self.assertEqual(error.exception.code, _SUBJECT_UNKNOWN)
        self.assertIn("not sealed", str(error.exception))

    def test_descriptor_replaced_in_the_child_is_unknown(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        replacement = Path(directory.name) / "same-bytes.zip"
        marker = Path(directory.name) / "replaced"
        # utf_8 puts a regular file holding the very same archive bytes onto the
        # inherited descriptor number, then proves it ran.
        code = (
            "\nimport posix as _swap\n"
            "_n = int(_swap.environ[b'PYTHONPATH'].rsplit(b'/', 1)[1])\n"
            f"_swap.dup2(_swap.open({str(replacement)!r}, _swap.O_RDONLY), _n)\n"
            f"_swap.close(_swap.open({str(marker)!r}, _swap.O_WRONLY | _swap.O_CREAT,"
            " 0o600))\n"
        )
        sources = dict(self.sources)
        sources["encodings/utf_8.py"] += code.encode("utf-8")
        archive = self._archive(sources)
        replacement.write_bytes(os.pread(archive.descriptor, archive.size + 1, 0))
        with self.assertRaises(BuildError) as error:
            self._subject(archive)
        self.assertTrue(marker.exists(), "the replacement code did not run")
        self.assertEqual(error.exception.code, _SUBJECT_UNKNOWN)
        self.assertIn("replaced", str(error.exception))

    def test_startup_module_loaded_from_a_file_is_unknown(self) -> None:
        # The archive is on PYTHONPATH but holds no encodings: they load from files.
        with self.assertRaises(BuildError) as error:
            self._subject(self._archive({"litai_unrelated.py": b""}))
        self.assertEqual(error.exception.code, _SUBJECT_UNKNOWN)
        self.assertIn("is not from the sealed startup archive", str(error.exception))
        # An archive missing one startup member never reaches ready at all.
        partial = {
            member: content
            for member, content in self.sources.items()
            if member != "encodings/utf_8.py"
        }
        with self.assertRaises(BuildError) as error:
            self._subject(self._archive(partial))
        self.assertEqual(error.exception.code, _SUBJECT_UNKNOWN)

    def test_closed_archive_is_refused_before_any_child(self) -> None:
        archive = self._archive()
        archive.close()
        reused = os.open(os.devnull, os.O_RDONLY)
        self.addCleanup(os.close, reused)
        with (
            patch("subprocess.Popen", side_effect=AssertionError("spawned")),
            self.assertRaises(BuildError) as error,
        ):
            self._subject(archive)
        self.assertEqual(error.exception.code, _SUBJECT_UNKNOWN)
        self.assertIn("closed", str(error.exception))
        os.fstat(reused)

    def test_environment_cannot_also_set_pythonpath(self) -> None:
        with self.assertRaises(ValueError):
            self.toolchain.execution_subject(
                _UNIT_FLAGS,
                {**_ENVIRONMENT, "PYTHONPATH": "/elsewhere"},
                startup_archive=self._archive(),
            )


@unittest.skipUnless(sys.platform.startswith("linux"), "needs Linux /proc maps")
class PrivateRuntimeStartupArchiveTests(unittest.TestCase):
    def setUp(self) -> None:
        if not _sealing_available():
            self.skipTest("this runtime cannot seal a memfd")
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.runtime = PrivatePythonRuntime(Path(directory.name) / "runtime")
        self.toolchain = discover_python_toolchain(
            {"PYTHON": str(self.runtime.executable)}, minimum_version=(3, 0)
        )

    def test_pth_file_that_disables_pythonpath_is_unknown(self) -> None:
        sources = _baseline_startup_sources(self.toolchain)
        archive = python_builder_module.sealed_startup_archive(sources)
        self.addCleanup(archive.close)
        baseline = self.toolchain.execution_subject(
            _UNIT_FLAGS, _ENVIRONMENT, startup_archive=archive
        )
        self.assertEqual(baseline.startup_modules, ())
        pth = self.runtime.executable.with_name(self.runtime.executable.name + "._pth")
        pth.write_text(str(self.runtime.stdlib) + "\n", encoding="utf-8")
        with self.assertRaises(BuildError) as error:
            self.toolchain.execution_subject(
                _UNIT_FLAGS, _ENVIRONMENT, startup_archive=archive
            )
        self.assertEqual(error.exception.code, _SUBJECT_UNKNOWN)
        self.assertIn("not from the sealed startup archive", str(error.exception))


_RESULT = b"literate-ai-test-result:"
# Reads one payload line, reports it, waits for the release line, then exits.
_ECHO = (
    "\nimport sys as _x\n"
    "_d = _x.stdin.buffer.readline()\n"
    "_x.stdout.write('literate-ai-test-result:' + _d.decode() )\n"
    "_x.stdout.flush()\n"
    "_x.stdin.buffer.readline()\n"
)


def _extension_module() -> str | None:
    """A stdlib extension module this runtime loads from a file, if any."""

    import importlib.machinery
    import importlib.util

    for name in ("_json", "_bisect", "_random", "_struct", "math", "_heapq"):
        spec = importlib.util.find_spec(name)
        if spec is not None and isinstance(
            spec.loader, importlib.machinery.ExtensionFileLoader
        ):
            return name
    return None


@unittest.skipUnless(sys.platform.startswith("linux"), "needs Linux /proc maps")
class ObservedExecutionTests(unittest.TestCase):
    """Two handshakes on the SAME child: ready (subject) and result."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.toolchain = discover_python_toolchain({}, pinned_command=(sys.executable,))

    def _observe(self, code=_ECHO, payload=b"payload\n", **keywords):
        keywords.setdefault("deadline_seconds", 30)
        return self.toolchain.observed_execution(
            _UNIT_FLAGS,
            _ENVIRONMENT,
            code,
            payload,
            cwd=None,
            result_prefix=_RESULT,
            direct_runtime=True,
            **keywords,
        )

    def _refused(self, code, payload=b"payload\n", **keywords):
        with self.assertRaises(BuildError) as error:
            self._observe(code, payload, **keywords)
        return error.exception

    def test_result_comes_from_the_child_observed_at_ready(self) -> None:
        execution = self._observe(payload=b"exact bytes\n")
        self.assertEqual(execution.result, b"exact bytes")
        ready, result = execution.journal
        self.assertTrue(ready.startswith(b"literate-ai-python-execution-subject-v1:"))
        self.assertEqual(result, _RESULT + b"exact bytes")
        self.assertFalse(execution.subject.complete)
        # The ready observation is the same subject a separate probe observes.
        probe = self.toolchain.execution_subject(
            _UNIT_FLAGS, _ENVIRONMENT, direct_runtime=True
        )
        execution.subject.require_matches(probe)

    def test_existing_probe_behaviour_is_unchanged(self) -> None:
        self.assertEqual(
            python_builder_module._EXECUTION_SUBJECT_PROBE,
            python_builder_module._EXECUTION_SUBJECT_REPORT + "_s.stdin.readline()\n",
        )
        first = self.toolchain.execution_subject(_UNIT_FLAGS, _ENVIRONMENT)
        self.toolchain.execution_subject(_UNIT_FLAGS, _ENVIRONMENT).require_matches(
            first
        )

    def test_a_mapping_added_after_ready_is_detected_at_result(self) -> None:
        name = _extension_module()
        if name is None:
            self.skipTest("this runtime loads no stdlib extension from a file")
        code = (
            "\nimport sys as _x\n"
            "_x.stdin.buffer.readline()\n"
            f"import {name}\n"
            "_x.stdout.write('literate-ai-test-result:mapped\\n')\n"
            "_x.stdout.flush()\n"
            "_x.stdin.buffer.readline()\n"
        )
        error = self._refused(code)
        self.assertEqual(error.code, "builder.python_execution_subject_changed")
        self.assertIn("mappings changed", str(error))

    def test_stderr_extra_output_exit_and_prefix_are_unknown(self) -> None:
        cases = {
            "stderr": _ECHO + "_x.stderr.write('noise')\n",
            "extra stdout": _ECHO + "_x.stdout.write('more\\n')\n",
            "exit status": _ECHO + "raise SystemExit(4)\n",
            "prefix": _ECHO.replace("literate-ai-test-result:", "other:"),
            "no result": "\nimport sys as _x\n_x.stdin.buffer.readline()\n",
        }
        for label, code in cases.items():
            with self.subTest(case=label):
                error = self._refused(code)
                self.assertEqual(error.code, _SUBJECT_UNKNOWN)

    def test_the_deadline_bounds_the_whole_exchange(self) -> None:
        code = "\nimport time as _t\n_t.sleep(60)\n"
        started = time.monotonic()
        error = self._refused(
            _ECHO.replace("_d = ", code + "_d = "), deadline_seconds=2
        )
        self.assertEqual(error.code, _SUBJECT_UNKNOWN)
        self.assertLess(time.monotonic() - started, 2 + 2 * _REAP_BOUND_SECONDS)
        with (
            patch("subprocess.Popen", side_effect=AssertionError("spawned")),
            self.assertRaises(BuildError),
        ):
            self._observe(deadline_seconds=0)

    def test_a_descendant_is_reaped_after_the_result(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        record = Path(directory.name) / "descendant.pid"
        code = (
            "\nimport posix as _tree\n"
            f"_pid = _tree.posix_spawn({self.toolchain.runtime_executable!r},"
            " ['python', '-S', '-c', 'import time; time.sleep(120)'], {},"
            " file_actions=[(_tree.POSIX_SPAWN_OPEN, 2, '/dev/null',"
            " _tree.O_WRONLY, 0)])\n"
            f"_fd = _tree.open({str(record)!r},"
            " _tree.O_WRONLY | _tree.O_CREAT, 0o600)\n"
            "_tree.write(_fd, str(_pid).encode())\n"
            "_tree.close(_fd)\n"
        ) + _ECHO
        self._observe(code)
        pid = int(record.read_text())
        self.addCleanup(_kill_quietly, pid)
        deadline = time.monotonic() + 5
        while _alive(pid):
            self.assertLess(time.monotonic(), deadline, f"descendant {pid} survived")
            time.sleep(0.05)

    def test_closed_archive_is_refused_before_any_child(self) -> None:
        if not _sealing_available():
            self.skipTest("this runtime cannot seal a memfd")
        archive = python_builder_module.sealed_startup_archive({"x.py": b""})
        archive.close()
        with (
            patch("subprocess.Popen", side_effect=AssertionError("spawned")),
            self.assertRaises(BuildError) as error,
        ):
            self._observe(startup_archive=archive)
        self.assertIn("closed", str(error.exception))


@unittest.skipUnless(sys.platform.startswith("linux"), "needs Linux /proc maps")
class PrivateRuntimeObservedExecutionTests(unittest.TestCase):
    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.runtime = PrivatePythonRuntime(Path(directory.name) / "runtime")
        self.toolchain = discover_python_toolchain(
            {"PYTHON": str(self.runtime.executable)}, minimum_version=(3, 0)
        )

    def test_libpython_flip_between_ready_and_result_is_detected(self) -> None:
        original = python_builder_module._read_process_maps
        calls = []

        def flip_before_result_check(pid):
            calls.append(pid)
            if len(calls) == 3:
                flip_last_byte(self.runtime.library)
            return original(pid)

        with (
            patch.object(
                python_builder_module, "_read_process_maps", flip_before_result_check
            ),
            self.assertRaises(BuildError) as error,
        ):
            self.toolchain.observed_execution(
                _UNIT_FLAGS,
                _ENVIRONMENT,
                _ECHO,
                b"payload\n",
                cwd=None,
                deadline_seconds=30,
                result_prefix=_RESULT,
            )
        self.assertEqual(
            error.exception.code, "builder.python_execution_subject_changed"
        )
        self.assertEqual(len(calls), 3)


if __name__ == "__main__":
    unittest.main()

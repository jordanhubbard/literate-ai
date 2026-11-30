"""Python toolchain discovery follows exact pins and ordered host preferences."""

from __future__ import annotations

import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from literate_ai.adapters.builders import BuildError, discover_python_toolchain
from literate_ai.adapters.builders import python as python_builder_module
from tests.support.symlinks import symlinks_followable


def _install_python_alias(directory: Path, name: str) -> Path:
    suffix = ".exe" if os.name == "nt" else ""
    alias = directory / f"{name}{suffix}"
    runtime = Path(
        getattr(sys, "_base_executable", sys.executable)
        if os.name == "nt"
        else sys.executable
    )
    if os.name == "nt":
        # A relocated CPython launcher needs its versioned runtime DLL before it
        # can read pyvenv.cfg and find the installed standard library.  Windows
        # symlink resolution does not make the original launch directory the DLL
        # search root, so build a minimal disposable venv-shaped fixture instead.
        shutil.copy2(runtime, alias)
        runtime_dll = runtime.with_name(
            f"python{sys.version_info.major}{sys.version_info.minor}.dll"
        )
        shutil.copy2(runtime_dll, directory / runtime_dll.name)
        (directory / "pyvenv.cfg").write_text(
            f"home = {runtime.parent}\n", encoding="utf-8"
        )
    elif symlinks_followable(directory):
        alias.symlink_to(runtime)
    else:
        # Copy where links cannot be created or followed (WinError 1463 over
        # Windows OpenSSH), so discovery still sees a real interpreter.
        shutil.copy2(runtime, alias)
        alias.chmod(alias.stat().st_mode | 0o111)
    return alias


class PythonToolchainDiscoveryTests(unittest.TestCase):
    def test_versioned_only_runtime_is_probed_and_revalidated(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            command = _install_python_alias(root, "python3.12")
            environment = {"PATH": str(root)}
            selected = discover_python_toolchain(environment, minimum_version=(3, 0))

            self.assertEqual(selected.command, (str(command),))
            selected.require_unchanged(environment)

    def test_path_directory_precedes_unversioned_name_in_later_directory(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            first, second = root / "first", root / "second"
            first.mkdir()
            second.mkdir()
            command = _install_python_alias(first, "python3.12")
            _install_python_alias(second, "python3")

            selected = discover_python_toolchain(
                {"PATH": os.pathsep.join((str(first), str(second)))},
                minimum_version=(3, 0),
            )

            self.assertEqual(selected.command, (str(command),))

    def test_aliases_precede_numerically_ordered_versioned_commands(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            _install_python_alias(root, "python3.9")
            newer = _install_python_alias(root, "python3.12")
            self.assertEqual(
                discover_python_toolchain(
                    {"PATH": str(root)}, minimum_version=(3, 0)
                ).command,
                (str(newer),),
            )
            alias = _install_python_alias(root, "python")
            selected = discover_python_toolchain(
                {"PATH": str(root)}, minimum_version=(3, 0)
            )
            self.assertEqual(selected.command[1:], ())
            self.assertEqual(
                os.path.normcase(selected.command[0]), os.path.normcase(str(alias))
            )

    def test_versioned_discovery_does_not_admit_config_tools(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            _install_python_alias(root, "python3.12-config")
            with patch.object(python_builder_module, "_probe_python_command") as probe:
                with self.assertRaises(BuildError) as error:
                    discover_python_toolchain({"PATH": str(root)})

            self.assertEqual(
                error.exception.code, "builder.python_toolchain_unavailable"
            )
            probe.assert_not_called()

    def test_versioned_name_cannot_substitute_for_actual_runtime_version(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            _install_python_alias(root, "python3.999")
            with self.assertRaises(BuildError) as error:
                discover_python_toolchain(
                    {"PATH": str(root)}, required_version=(3, 999)
                )

            self.assertEqual(
                error.exception.__cause__.code, "builder.python_version_unsupported"
            )

    def test_selected_runtime_revalidates_without_drift(self) -> None:
        environment = dict(os.environ)
        selected = discover_python_toolchain(
            environment,
            pinned_command=(sys.executable,),
            minimum_version=(3, 0),
        )

        selected.require_unchanged(environment)

    def test_explicit_python_pin_fails_without_path_fallback(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            pinned = _install_python_alias(root, "python3")
            _install_python_alias(root, "python")
            _install_python_alias(root, "python3.12")
            environment = {"PATH": str(root), "PYTHON": str(pinned)}
            with patch.object(
                python_builder_module,
                "_probe_python_command",
                side_effect=BuildError(
                    "builder.python_version_failed", "configured command is invalid"
                ),
            ) as probe:
                with self.assertRaises(BuildError) as error:
                    discover_python_toolchain(environment, minimum_version=(3, 0))

            self.assertEqual(error.exception.code, "builder.python_version_failed")
            self.assertEqual(probe.call_count, 1)


class PythonToolchainSharedLibraryCoverageTests(unittest.TestCase):
    """Identity v2 records whether the shared runtime library was observable."""

    def _selected(self) -> python_builder_module.PythonToolchain:
        environment = dict(os.environ)
        selected = discover_python_toolchain(
            environment, pinned_command=(sys.executable,), minimum_version=(3, 0)
        )
        selected.require_unchanged(environment)
        selected._require_files_unchanged()
        return selected

    @unittest.skipIf(
        sys.platform.startswith("linux"), "Linux reads the probe's /proc/self/maps"
    )
    def test_hosts_without_proc_maps_record_unobserved_coverage(self) -> None:
        # macOS and Windows: no libpython is claimed and builds keep working.
        selected = self._selected()
        self.assertEqual(selected.shared_runtime_library_coverage, "unobserved")
        self.assertEqual(selected.shared_runtime_libraries, ())
        self.assertEqual(selected.shared_runtime_library_files, ())
        self.assertEqual(
            selected.identity_document()["shared_runtime_libraries"],
            {"coverage": "unobserved", "files": []},
        )

    @unittest.skipUnless(sys.platform.startswith("linux"), "needs Linux /proc maps")
    def test_linux_records_observed_coverage(self) -> None:
        selected = self._selected()
        self.assertEqual(selected.shared_runtime_library_coverage, "proc-self-maps")
        for (path, digest), (held, device, inode, size) in zip(
            selected.shared_runtime_libraries,
            selected.shared_runtime_library_files,
            strict=True,
        ):
            facts = os.stat(path)
            self.assertEqual(held, path)
            self.assertEqual(
                (device, inode, size), (facts.st_dev, facts.st_ino, facts.st_size)
            )
            self.assertEqual(digest, python_builder_module._held_path_digest(path))

    @unittest.skipUnless(os.name == "posix", "replaces the probe's maps path")
    def test_unobservable_maps_are_recorded_and_never_break_selection(self) -> None:
        """A real probe child whose maps view is missing, as without /proc."""

        observed = self._selected()
        script = python_builder_module._PYTHON_PROBE_SCRIPT.replace(
            "/proc/self/maps", "/nonexistent-litai-proc/self/maps"
        )
        self.assertNotEqual(script, python_builder_module._PYTHON_PROBE_SCRIPT)
        with patch.object(python_builder_module, "_PYTHON_PROBE_SCRIPT", script):
            unobserved = self._selected()
        self.assertEqual(unobserved.shared_runtime_library_coverage, "unobserved")
        self.assertEqual(unobserved.shared_runtime_libraries, ())
        self.assertEqual(
            (unobserved.runtime_executable, unobserved.runtime_digest),
            (observed.runtime_executable, observed.runtime_digest),
        )
        if observed.shared_runtime_library_coverage == "unobserved":
            self.assertEqual(unobserved.identity, observed.identity)
        else:
            # Never the same identity as an observation that had coverage.
            self.assertNotEqual(unobserved.identity, observed.identity)
            # A selection made without coverage does not revalidate as one that
            # had it, and vice versa: the coverage is part of the record.
            with self.assertRaises(BuildError) as error:
                unobserved.require_unchanged(dict(os.environ))
            self.assertEqual(error.exception.code, "builder.python_toolchain_changed")


if __name__ == "__main__":
    unittest.main()

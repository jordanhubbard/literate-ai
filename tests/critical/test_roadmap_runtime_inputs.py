"""Supported-runtime input binding for the roadmap unit (S4b): always Unknown.

Controls run against a synthetic runtime placed below an injected path root, so
they never create, change or remove anything in the host's real ``/etc`` or
interpreter. One host test binds the real listed runtime read-only when the
discovered interpreter is that runtime; elsewhere it must be ``runtime_unlisted``.
"""

from __future__ import annotations

import dataclasses
import hashlib
import itertools
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path
from types import SimpleNamespace

from literate_ai.adapters.roadmap_runtime import (
    RuntimeInputsUnknown,
    bind_runtime_inputs,
    loaded_modules_reason,
    native_image_fold,
    observe_runtime_inputs,
    select_supported_runtime,
)
from literate_ai.contracts.roadmap_unit import (
    CLOSED_BY_CONTRACT,
    LOADER_INPUT_BINDINGS,
    REQUIRED_OPEN_RESIDUALS,
    RUNTIME_SUBJECT_RESIDUALS,
    SUPPORTED_RUNTIMES,
    ApprovedRuntimeFile,
    RuntimeLoaderInput,
    SupportedRuntime,
    open_residuals,
    runtime_loader_inputs,
    runtime_stdlib_files,
    supported_runtime_document,
    supported_runtime_identity,
)

_PREFIX = "/opt/rt"
_BIN = _PREFIX + "/bin"
_LIB = _PREFIX + "/lib"
_STDLIB = _LIB + "/python3.99"
_SUFFIXES = (".cpython-399-x.so", ".so")


def _digest(content: bytes) -> str:
    return f"sha256:{hashlib.sha256(content).hexdigest()}"


class _Tree:
    """A synthetic runtime below ``root``; contract paths stay absolute."""

    FILES = {
        _BIN + "/python3.99": b"\x7fELF runtime",
        _LIB + "/libpython3.99.so.1": b"\x7fELF libpython",
        "/etc/ld.so.cache": b"ld.so-1.7.0 cache",
        _STDLIB + "/os.py": b"# landmark\n",
        _STDLIB + "/encodings/__init__.py": b"# encodings\n",
        _STDLIB + "/json/__init__.py": b"# json\n",
        _STDLIB + "/json/decoder.py": b"# decoder\n",
        _STDLIB + "/__pycache__/os.cpython-399.pyc": b"pyc os",
        _STDLIB + "/encodings/__pycache__/__init__.cpython-399.pyc": b"pyc enc",
        _STDLIB + "/json/__pycache__/__init__.cpython-399.pyc": b"pyc json",
        _STDLIB + "/json/__pycache__/decoder.cpython-399.pyc": b"pyc dec",
        "/usr/lib/host/libc.so.6": b"\x7fELF libc",
    }

    def __init__(self, root: Path) -> None:
        self.root = root
        for path, content in self.FILES.items():
            self.write(path, content)
        for directory in ("/etc", _STDLIB + "/lib-dynload", "/opt/deps/v1/lib"):
            self.path(directory).mkdir(parents=True, exist_ok=True)
        # A symlinked RPATH directory, like Homebrew's opt/<formula> links.
        self.path("/opt/dep").symlink_to("deps/v1")

    def path(self, value: str) -> Path:
        return Path(self.root, value.lstrip("/"))

    def write(self, value: str, content: bytes) -> None:
        target = self.path(value)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(content)

    def runtime(self, **changes) -> SupportedRuntime:
        files = self.FILES

        def approved(module, relative):
            return ApprovedRuntimeFile(
                module, relative, _digest(files[f"{_STDLIB}/{relative}"])
            )

        runtime = SupportedRuntime(
            name="synthetic",
            platform="linux",
            machine="test-machine",
            runtime_executable=_BIN + "/python3.99",
            runtime_digest=_digest(files[_BIN + "/python3.99"]),
            shared_runtime_libraries=(
                (
                    _LIB + "/libpython3.99.so.1",
                    _digest(files[_LIB + "/libpython3.99.so.1"]),
                ),
            ),
            version="3.99.0 synthetic",
            cache_tag="cpython-399",
            stdlib_dir=_STDLIB,
            startup_modules=(approved("encodings", "encodings/__init__.py"),),
            stdlib_closure=(
                approved("json", "json/__init__.py"),
                approved("json.decoder", "json/decoder.py"),
            ),
            bytecode=(
                approved("encodings", "encodings/__pycache__/__init__.cpython-399.pyc"),
                approved("json", "json/__pycache__/__init__.cpython-399.pyc"),
                approved("json.decoder", "json/__pycache__/decoder.cpython-399.pyc"),
            ),
            native_images=("libc.so.6", "libpython3.99.so.1", "python3.99"),
            extension_suffixes=_SUFFIXES,
            loader_inputs=(
                RuntimeLoaderInput(
                    "ld.so.preload", "/etc/ld.so.preload", "/etc", "pin_absent"
                ),
                RuntimeLoaderInput("ld.so.cache", "/etc/ld.so.cache", "/etc", "held"),
                RuntimeLoaderInput(
                    "executable",
                    _BIN + "/python3.99",
                    _BIN,
                    "held",
                    _digest(files[_BIN + "/python3.99"]),
                ),
                RuntimeLoaderInput(
                    "soname", "/usr/lib/host/libc.so.6", "/usr/lib/host", "held"
                ),
                RuntimeLoaderInput(
                    "rpath-candidate",
                    "/opt/dep/lib/libc.so.6",
                    "/opt/dep/lib",
                    "pin_absent",
                ),
                RuntimeLoaderInput(
                    "pth", _BIN + "/python3.99._pth", _BIN, "pin_absent"
                ),
                RuntimeLoaderInput("zip", _LIB + "/python399.zip", _LIB, "pin_absent"),
                RuntimeLoaderInput("pyvenv", _BIN + "/pyvenv.cfg", _BIN, "pin_absent"),
                RuntimeLoaderInput(
                    "landmark",
                    _STDLIB + "/os.py",
                    _STDLIB,
                    "pin",
                    _digest(files[_STDLIB + "/os.py"]),
                ),
                RuntimeLoaderInput(
                    "landmark", _STDLIB + "/lib-dynload", _STDLIB, "held", None, True
                ),
            ),
            unbound_reads=("/proc/self/maps",),
        )
        return dataclasses.replace(runtime, **changes)

    def toolchain(self, runtime: SupportedRuntime, **changes):
        values = {
            "runtime_executable": runtime.runtime_executable,
            "runtime_digest": runtime.runtime_digest,
            "shared_runtime_libraries": runtime.shared_runtime_libraries,
            "version": runtime.version,
            "cache_tag": runtime.cache_tag,
        }
        values.update(changes)
        return SimpleNamespace(**values)


def _inventory(runtime: SupportedRuntime, *extra):
    rows = [("builtins", "built-in", None), ("posix", "frozen", None)]
    rows.extend(
        (item.module, "SourceFileLoader", f"{runtime.stdlib_dir}/{item.relative_path}")
        for item in runtime.startup_modules + runtime.stdlib_closure
    )
    rows.append(("literate_ai.application.roadmap_unit", "served", None))
    rows.extend(extra)
    return tuple(rows)


def _subject(
    runtime: SupportedRuntime, *, residuals=RUNTIME_SUBJECT_RESIDUALS, **values
):
    images = [(runtime.runtime_executable, runtime.runtime_digest)]
    images.extend(runtime.shared_runtime_libraries)
    images.append(("/usr/lib/host/libc.so.6", _digest(b"\x7fELF libc")))
    fields = {
        "native_images": tuple(
            SimpleNamespace(path=path, file=SimpleNamespace(digest=digest))
            for path, digest in images
        ),
        "data_mappings": (),
        "interpreter_configuration": (
            SimpleNamespace(path=_BIN + "/pyvenv.cfg", content=None),
        ),
        "residuals": tuple(residuals),
    }
    fields.update(values)
    return SimpleNamespace(**fields)


class RuntimeInputControls(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.tree = _Tree(Path(temporary.name).resolve())
        self.runtime = self.tree.runtime()

    def observe(self, runtime=None, *, inventory=None, subject="default", **kwargs):
        runtime = runtime or self.runtime
        return observe_runtime_inputs(
            self.tree.toolchain(runtime),
            _inventory(runtime) if inventory is None else inventory,
            subject=_subject(runtime) if subject == "default" else subject,
            runtimes=(runtime,),
            path_root=self.tree.root,
            system="linux",
            machine="test-machine",
            **kwargs,
        )

    def bound(self):
        binding = bind_runtime_inputs(self.runtime, path_root=self.tree.root)
        self.addCleanup(binding.close)
        return binding

    def assertChanged(self, binding, prefix):
        with self.assertRaises(RuntimeInputsUnknown) as raised:
            binding.require_unchanged()
        self.assertTrue(
            raised.exception.reason.startswith(prefix), raised.exception.reason
        )

    # -- the baseline binds, yet the result stays Unknown ----------------------

    def test_listed_runtime_binds_and_stays_unknown_with_open_residuals(self):
        observation = self.observe()
        self.assertTrue(observation.unknown)
        self.assertEqual(observation.reason, "residuals_open")
        self.assertIsNotNone(observation.binding_identity)
        self.assertIsNotNone(observation.native_fold_identity)
        for residual in REQUIRED_OPEN_RESIDUALS:
            self.assertIn(residual, observation.open_residuals)
        self.assertEqual(observation.to_dict()["state"], "unknown")

    def test_binding_identity_is_deterministic_and_holds_every_kind(self):
        first = self.bound()
        second = self.bound()
        self.assertEqual(first.identity, second.identity)
        document = first.closure.to_dict()
        # Pins: os.py landmark plus 3 sources and 3 bytecode files.
        self.assertEqual(document["file_count"], 7)
        # Absences: 5 listed plus derived shadows (2 suffixes for each of the 3
        # approved sources, +1 package directory for the module json.decoder).
        self.assertEqual(first.closure.absence_count, 5 + 2 * 3 + 1)
        first.require_unchanged()

    def test_without_a_subject_every_residual_stays_open(self):
        observation = self.observe(subject=None)
        self.assertEqual(observation.reason, "subject_unavailable")
        self.assertEqual(
            observation.open_residuals, tuple(sorted(RUNTIME_SUBJECT_RESIDUALS))
        )

    # -- stdlib bytes ----------------------------------------------------------

    def test_changed_stdlib_byte_is_unknown(self):
        self.tree.write(_STDLIB + "/json/decoder.py", b"# decoder!\n")
        observation = self.observe()
        self.assertEqual(observation.reason, "stdlib_unapproved:json.decoder")
        self.assertIsNone(observation.binding_identity)

    def test_changed_bytecode_byte_is_unknown(self):
        self.tree.write(
            _STDLIB + "/json/__pycache__/decoder.cpython-399.pyc", b"pyc dez"
        )
        self.assertEqual(self.observe().reason, "bytecode_unapproved:json.decoder")

    def test_changed_startup_byte_is_unknown(self):
        self.tree.write(_STDLIB + "/encodings/__init__.py", b"# encodingz\n")
        self.assertEqual(self.observe().reason, "startup_unapproved:encodings")

    def test_stdlib_byte_changed_after_binding_is_unknown(self):
        binding = self.bound()
        self.tree.write(_STDLIB + "/json/__init__.py", b"# jsoN\n")
        self.assertChanged(binding, "runtime_input_changed:")

    # -- loader inputs appearing ----------------------------------------------

    def test_created_ld_so_preload_below_the_injected_root_is_unknown(self):
        self.tree.write("/etc/ld.so.preload", b"/tmp/evil.so\n")
        self.assertTrue(
            self.observe().reason.startswith("loader_input_present:/etc/ld.so.preload")
        )

    def test_ld_so_preload_created_after_binding_is_unknown(self):
        binding = self.bound()
        self.tree.write("/etc/ld.so.preload", b"/tmp/evil.so\n")
        self.assertChanged(binding, "runtime_input_changed:")

    def test_missing_turned_present_pth_is_unknown(self):
        binding = self.bound()
        self.tree.write(_BIN + "/python3.99._pth", b"python399.zip\n")
        self.assertChanged(binding, "runtime_input_changed:")
        self.assertTrue(
            self.observe().reason.startswith("loader_input_present:" + _BIN)
        )

    def test_rpath_candidate_appearing_is_unknown(self):
        self.tree.write("/opt/deps/v1/lib/libc.so.6", b"\x7fELF shadow libc")
        self.assertTrue(
            self.observe().reason.startswith("loader_input_present:/opt/dep/lib/")
        )

    def test_zip_candidate_and_extension_shadow_appearing_are_unknown(self):
        for path in (
            _LIB + "/python399.zip",
            _STDLIB + "/json/decoder.so",
            _STDLIB + "/json/__init__.cpython-399-x.so",
            _STDLIB + "/json/decoder/__init__.py",
        ):
            with self.subTest(path=path):
                self.tree.write(path, b"shadow")
                self.assertTrue(
                    self.observe().reason.startswith("loader_input_present:")
                )
                target = self.tree.path(path)
                target.unlink()
                if target.parent.name == "decoder":
                    target.parent.rmdir()
        self.assertEqual(self.observe().reason, "residuals_open")

    def test_symlinked_boundary_retargeted_after_binding_is_unknown(self):
        binding = self.bound()
        self.tree.path("/opt/deps/v2/lib").mkdir(parents=True)
        link = self.tree.path("/opt/dep")
        link.unlink()
        link.symlink_to("deps/v2")
        self.assertChanged(binding, "loader_boundary_changed:/opt/dep/lib")

    def test_held_cache_changed_or_replaced_after_binding_is_unknown(self):
        binding = self.bound()
        self.tree.write("/etc/ld.so.cache", b"ld.so-1.7.0 cachE")
        self.assertChanged(binding, "runtime_input_changed:runtime-ld.so.cache")
        binding = self.bound()
        replacement = self.tree.path("/etc/ld.so.cache.new")
        replacement.write_bytes(self.tree.path("/etc/ld.so.cache").read_bytes())
        os.replace(replacement, self.tree.path("/etc/ld.so.cache"))
        self.assertChanged(binding, "runtime_input_changed:runtime-ld.so.cache")

    def test_held_directory_landmark_replaced_is_unknown(self):
        binding = self.bound()
        landmark = self.tree.path(_STDLIB + "/lib-dynload")
        # Keep the original alive so the new directory gets a new inode.
        landmark.rename(landmark.with_name("lib-dynload.old"))
        landmark.mkdir()
        self.assertChanged(binding, "runtime_input_changed:runtime-landmark:")

    def test_unapproved_held_executable_is_unknown(self):
        runtime = self.tree.runtime()
        self.tree.write(_BIN + "/python3.99", b"\x7fELF other runtime")
        with self.assertRaises(RuntimeInputsUnknown) as raised:
            bind_runtime_inputs(runtime, path_root=self.tree.root)
        self.assertEqual(
            raised.exception.reason, "loader_input_unapproved:" + _BIN + "/python3.99"
        )

    # -- unlisted runtime, modules and shape ----------------------------------

    def test_unlisted_runtime_is_unknown(self):
        cases = {
            "digest": {"runtime_digest": _digest(b"another runtime")},
            "library": {"shared_runtime_libraries": ()},
            "version": {"version": "3.99.1 synthetic"},
            "cache_tag": {"cache_tag": "cpython-3100"},
            "executable": {"runtime_executable": "/elsewhere/python3.99"},
        }
        for name, change in cases.items():
            with self.subTest(name):
                observation = observe_runtime_inputs(
                    self.tree.toolchain(self.runtime, **change),
                    _inventory(self.runtime),
                    subject=_subject(self.runtime),
                    runtimes=(self.runtime,),
                    path_root=self.tree.root,
                    system="linux",
                    machine="test-machine",
                )
                self.assertEqual(observation.reason, "runtime_unlisted")
                self.assertIsNone(observation.binding_identity)
        toolchain = self.tree.toolchain(self.runtime)
        self.assertIsNone(
            select_supported_runtime(
                toolchain, (self.runtime,), system="linux", machine="x86_64"
            )
        )
        self.assertIsNone(
            select_supported_runtime(
                toolchain, (self.runtime,), system="darwin", machine="test-machine"
            )
        )
        self.assertIsNone(
            select_supported_runtime(
                toolchain, (), system="linux", machine="test-machine"
            )
        )

    def test_module_inventory_must_equal_the_approved_closure(self):
        runtime = self.runtime
        extra = ("enum", "SourceFileLoader", _STDLIB + "/enum.py")
        self.assertEqual(
            loaded_modules_reason(runtime, _inventory(runtime, extra)),
            "stdlib_module_unlisted:enum",
        )
        extension = ("_json", "extension", _STDLIB + "/lib-dynload/_json.so")
        self.assertEqual(
            loaded_modules_reason(runtime, _inventory(runtime, extension)),
            "module_loader_unlisted:_json",
        )
        missing = tuple(row for row in _inventory(runtime) if row[0] != "json.decoder")
        self.assertEqual(
            loaded_modules_reason(runtime, missing),
            "stdlib_module_missing:json.decoder",
        )
        moved = tuple(
            (name, kind, "/elsewhere/json/__init__.py" if name == "json" else origin)
            for name, kind, origin in _inventory(runtime)
        )
        self.assertEqual(
            loaded_modules_reason(runtime, moved), "stdlib_origin_mismatch:json"
        )
        self.assertEqual(
            self.observe(inventory=_inventory(runtime, extra)).reason,
            "stdlib_module_unlisted:enum",
        )

    def test_native_image_shape_is_by_soname_and_host_digests_are_folded(self):
        subject = _subject(self.runtime)
        images = [(image.path, image.file.digest) for image in subject.native_images]
        fold, reason = native_image_fold(self.runtime, images)
        self.assertIsNone(reason)
        updated = [
            (path, _digest(b"libc update") if path.endswith("libc.so.6") else digest)
            for path, digest in images
        ]
        other, reason = native_image_fold(self.runtime, updated)
        self.assertIsNone(reason)
        self.assertNotEqual(fold, other)
        extra = [*images, ("/usr/lib/host/libpreload.so", _digest(b"x"))]
        self.assertEqual(
            native_image_fold(self.runtime, extra),
            (None, "native_image_shape_unlisted"),
        )
        wrong = [
            (path, _digest(b"other") if "libpython" in path else digest)
            for path, digest in images
        ]
        self.assertEqual(
            native_image_fold(self.runtime, wrong), (None, "native_image_unapproved")
        )
        moved = [
            ("/elsewhere/libpython3.99.so.1" if "libpython" in path else path, digest)
            for path, digest in images
        ]
        self.assertEqual(
            native_image_fold(self.runtime, moved), (None, "native_image_unapproved")
        )

    def test_unlisted_data_mapping_or_interpreter_configuration_is_unknown(self):
        mapped = _subject(
            self.runtime,
            data_mappings=(SimpleNamespace(path="/usr/lib/locale/locale-archive"),),
        )
        self.assertEqual(self.observe(subject=mapped).reason, "data_mapping_unlisted")
        for configuration in (
            SimpleNamespace(path=_BIN + "/pyvenv.cfg", content=b"home = /x\n"),
            SimpleNamespace(path="/venv/pyvenv.cfg", content=None),
        ):
            subject = _subject(self.runtime, interpreter_configuration=(configuration,))
            self.assertEqual(
                self.observe(subject=subject).reason,
                "interpreter_configuration_unlisted",
            )

    def test_deadline_passing_during_the_final_checks_is_unknown(self):
        # The clock is a real monotonic one until the LAST directory-ancestry
        # check has run, then past the deadline: success must not be returned.
        late = []
        deadline = time.monotonic() + 600.0

        def clock():
            return deadline + 1.0 if late else time.monotonic()

        binding = bind_runtime_inputs(
            self.runtime, path_root=self.tree.root, deadline=deadline, clock=clock
        )
        self.addCleanup(binding.close)
        binding.require_unchanged()
        label, close = binding._directories[-1]

        def close_then_expire():
            close()
            late.append(True)

        binding._directories[-1] = (label, close_then_expire)
        with self.assertRaises(RuntimeInputsUnknown) as raised:
            binding.require_unchanged()
        self.assertEqual(raised.exception.reason, "deadline_expired")

    def test_deadline_passing_at_the_end_of_binding_is_unknown(self):
        # One liveness check per input, then one after all inputs and one at
        # the bind-return boundary; expire the clock at each of the last two.
        checks = len(runtime_loader_inputs(self.runtime)) + len(
            runtime_stdlib_files(self.runtime)
        )
        deadline = time.monotonic() + 600.0
        for allowed in (checks, checks + 1):
            with self.subTest(allowed=allowed):
                calls = itertools.count(1)

                def clock(calls=calls, allowed=allowed):
                    if next(calls) > allowed:
                        return deadline + 1.0
                    return time.monotonic()

                with self.assertRaises(RuntimeInputsUnknown) as raised:
                    bind_runtime_inputs(
                        self.runtime,
                        path_root=self.tree.root,
                        deadline=deadline,
                        clock=clock,
                    )
                self.assertEqual(raised.exception.reason, "deadline_expired")
        calls = itertools.count(1)
        binding = bind_runtime_inputs(
            self.runtime,
            path_root=self.tree.root,
            deadline=deadline,
            clock=lambda: deadline + 1.0 if next(calls) > checks + 2 else 0.0,
        )
        binding.close()

    def test_deadline_passing_during_observation_rechecks_is_unknown(self):
        # Every bind check passes; the clock expires on the recheck's first read.
        checks = len(runtime_loader_inputs(self.runtime)) + len(
            runtime_stdlib_files(self.runtime)
        )
        deadline = time.monotonic() + 600.0
        calls = itertools.count(1)
        observation = self.observe(
            deadline=deadline,
            clock=lambda: deadline + 1.0 if next(calls) > checks + 2 else 0.0,
        )
        self.assertEqual(observation.reason, "deadline_expired")
        self.assertIsNone(observation.binding_identity)

    def test_deadline_expired_is_unknown(self):
        self.assertEqual(self.observe(deadline=0.0).reason, "deadline_expired")


class ResidualGateTests(unittest.TestCase):
    def test_residual_gate_stays_non_empty(self):
        self.assertEqual(CLOSED_BY_CONTRACT, frozenset())
        self.assertFalse(set(REQUIRED_OPEN_RESIDUALS) & CLOSED_BY_CONTRACT)
        self.assertEqual(
            open_residuals(RUNTIME_SUBJECT_RESIDUALS),
            tuple(sorted(RUNTIME_SUBJECT_RESIDUALS)),
        )
        for residual in REQUIRED_OPEN_RESIDUALS:
            self.assertIn(residual, open_residuals([residual]))
        # An unknown residual name is never closed by accident.
        self.assertEqual(open_residuals(["future-residual"]), ("future-residual",))

    def test_residual_names_are_the_s1_subject_residuals(self):
        from literate_ai.adapters.builders import python as builder

        names = {
            *builder._ALWAYS_INCOMPLETE,
            builder._STARTUP_SOURCE_SWAP_RESTORE,
            builder._BYTECODE_CACHE_UNOBSERVED,
        }
        self.assertEqual(set(RUNTIME_SUBJECT_RESIDUALS), names)

    def test_contract_entries_are_well_formed(self):
        for runtime in SUPPORTED_RUNTIMES:
            inputs = runtime_loader_inputs(runtime)
            self.assertEqual(len({item.path for item in inputs}), len(inputs))
            self.assertTrue(
                all(item.binding in LOADER_INPUT_BINDINGS for item in inputs)
            )
            roles = {item.role for item in inputs}
            for role in (
                "ld.so.preload",
                "ld.so.cache",
                "rpath-candidate",
                "pth",
                "zip",
                "landmark",
                "pyvenv",
                "shadow",
            ):
                self.assertIn(role, roles)
            preload = [item for item in inputs if item.role == "ld.so.preload"]
            self.assertEqual([item.binding for item in preload], ["pin_absent"])
            modules = [
                item.module for item in runtime.startup_modules + runtime.stdlib_closure
            ]
            self.assertEqual(len(set(modules)), len(modules))
            self.assertEqual(
                sorted(modules), sorted(item.module for item in runtime.bytecode)
            )
            self.assertEqual(
                [item.module for item in runtime.startup_modules],
                ["encodings", "encodings.aliases", "encodings.utf_8"],
            )
            document = supported_runtime_document(runtime)
            self.assertEqual(document["closed_by_contract"], [])
            self.assertTrue(supported_runtime_identity(runtime).startswith("sha256:"))

    def test_loader_input_rejects_unsupported_shapes(self):
        with self.assertRaises(ValueError):
            RuntimeLoaderInput("x", "/etc/a", "/etc", "trusted")
        with self.assertRaises(ValueError):
            RuntimeLoaderInput("x", "/etc/a", "/usr", "pin_absent")
        with self.assertRaises(ValueError):
            RuntimeLoaderInput("x", "/etc/a", "/etc", "pin")
        with self.assertRaises(ValueError):
            RuntimeLoaderInput(
                "x", "/etc/a", "/etc", "pin_absent", "sha256:" + "0" * 64
            )
        with self.assertRaises(ValueError):
            RuntimeLoaderInput("x", "etc/a", "etc", "pin_absent")


@unittest.skipUnless(sys.platform == "linux", "the unit form is Linux only")
class HostRuntimeTests(unittest.TestCase):
    """Read-only: binds the real listed runtime when this host runs it."""

    def test_host_runtime_binds_real_inputs_and_stays_unknown(self):
        from literate_ai.adapters.builders.python import discover_python_toolchain
        from literate_ai.adapters.roadmap_unit import observe_project_roadmap_unit
        from literate_ai.contracts.roadmap_unit import (
            CONSTRUCTED_ENVIRONMENT,
            INTERPRETER_FLAGS,
        )

        toolchain = discover_python_toolchain({}, pinned_command=(sys.executable,))
        root = Path(__file__).resolve().parents[2]
        observation, _data = observe_project_roadmap_unit(root, toolchain=toolchain)
        self.assertFalse(observation.unknown, observation.reason)
        runtime = select_supported_runtime(toolchain)
        result = observe_runtime_inputs(toolchain, observation.loaded_modules)
        if runtime is None:
            self.assertEqual(result.reason, "runtime_unlisted")
            self.assertIsNone(result.binding_identity)
            return
        self.assertEqual(result.reason, "subject_unavailable")
        # The unit child runs the runtime executable itself, not a venv launcher.
        unit = dataclasses.replace(toolchain, command=(toolchain.runtime_executable,))
        subject = unit.execution_subject(
            INTERPRETER_FLAGS, dict(CONSTRUCTED_ENVIRONMENT)
        )
        result = observe_runtime_inputs(
            toolchain, observation.loaded_modules, subject=subject
        )
        self.assertTrue(result.unknown)
        self.assertEqual(result.reason, "residuals_open", result.to_dict())
        self.assertIsNotNone(result.binding_identity)
        self.assertIsNotNone(result.native_fold_identity)
        for residual in REQUIRED_OPEN_RESIDUALS:
            self.assertIn(residual, result.open_residuals)


if __name__ == "__main__":
    unittest.main()

"""Cargo outputs passed to link.exe must stay within 259 characters.

Windows MAX_PATH is 260, including the terminating NUL. link.exe is not
long-path aware, and a longer output fails with LNK1104 before the file
exists. Hosted CI reported 261 and 263 characters for the two Cargo tests
under the default pytest temporary root:

    C:\\Users\\runneradmin\\AppData\\Local\\Temp\\pytest-of-runneradmin\\pytest-0
    \\popen-gw0\\tmp\\tmpzn9e17ud\\objects\\cargo-work\\<64 hex>\\objects
    \\cargo-target\\debug\\build\\fixture\\0f9d071a562ec1b7\\out\\litai_artifact.exe

These budgets rebuild that root for the longest Windows account name (SAM
names are at most 20 characters) and append the directories this repository
adds, taken from the production constants and the workspace claim itself.
"""

from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path, PureWindowsPath

from literate_ai.adapters.harness_inventory import (
    CONVERT_BASELINE_PREFIX,
    CONVERT_SOURCE_DIRECTORY,
    CONVERT_WRAPPER_PREFIX,
)
from literate_ai.adapters.lifecycle.standard_cargo import (
    CARGO_STAGING_DIRECTORY,
    CARGO_TARGET_DIRECTORY,
    CARGO_WORKSPACE_DIRECTORY,
    CARGO_WORKSPACE_PREFIX_LENGTHS,
    claim_cargo_workspace,
)
from literate_ai.adapters.lifecycle.standard_cargo import (
    CARGO_WORKSPACE_PREFIX_LENGTHS as CARGO_WORKSPACE_ID_LENGTHS,
)
from tests.support.fixtures_rust_harness_boundaries import (
    BOUNDARY_EVIDENCE_DIRECTORY,
    BOUNDARY_TEMP_PREFIX,
)
from tests.support.fixtures_rust_own_graph import (
    OWN_GRAPH_EVIDENCE_DIRECTORY,
    OWN_GRAPH_TEMP_PREFIX,
)

_LINKER_PATH_MAX = 259
_UNIT = "0848bbd86b368700"
# tempfile.mkdtemp appends eight random characters to the prefix.
_RANDOM = "x" * 8
_LONGEST_ACCOUNT = "u" * 20
_HOSTED_ACCOUNT = "runneradmin"
_REPOSITORY = Path(__file__).resolve().parents[2]


def _temporary_parent(username: str) -> str:
    """The per-worker directory tempfile uses under default pytest settings."""

    return (
        f"C:\\Users\\{username}\\AppData\\Local\\Temp"
        f"\\pytest-of-{username}\\pytest-0\\popen-gw0\\tmp"
    )


def _linker_outputs(target: str, package: str) -> tuple[str, ...]:
    """The two shapes Cargo hands to link.exe below a target directory."""

    crate = package.replace("-", "_")
    return (
        f"{target}\\debug\\build\\{package}\\{_UNIT}\\out\\{crate}-{_UNIT}.exe",
        f"{target}\\debug\\deps\\{crate}-{_UNIT}.exe",
    )


def _cargo_target_relative() -> str:
    """Claim a real workspace and return the target directory below object_root."""

    with tempfile.TemporaryDirectory() as directory:
        object_root = Path(directory) / "objects"
        workspace = claim_cargo_workspace(object_root, "a" * 64)
        relative = workspace.relative_to(object_root)
    return str(
        PureWindowsPath(
            *relative.parts, CARGO_STAGING_DIRECTORY, CARGO_TARGET_DIRECTORY
        )
    )


def _pytest_xdist_root(username: str) -> str:
    return (
        f"C:\\Users\\{username}\\AppData\\Local\\Temp"
        f"\\pytest-of-{username}\\pytest-0\\popen-gw0\\tmp\\tmp{_RANDOM}"
    )


def _linker_output(target: str, package: str, artifact: str) -> str:
    return f"{target}\\debug\\build\\{package}\\{_UNIT}\\out\\{artifact}"


def _workspace_and_key(root, digest):
    workspace = claim_cargo_workspace(root, digest)
    return workspace, workspace.with_name(workspace.name + ".key")


class WindowsLinkerPathTests(unittest.TestCase):
    @unittest.skipUnless(hasattr(os, "mkfifo"), "POSIX FIFO exchange control")
    def test_key_replaced_by_fifo_after_lstat_refuses_without_waiting(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            parent = root / CARGO_WORKSPACE_DIRECTORY
            parent.mkdir()
            digest = "a" * 64
            key = parent / f"{digest[: CARGO_WORKSPACE_PREFIX_LENGTHS[0]]}.key"
            key.write_text(digest, encoding="ascii")
            program = """
import os
import sys
from pathlib import Path
from unittest.mock import patch
from literate_ai.adapters.lifecycle.standard_cargo import claim_cargo_workspace
from literate_ai.adapters.lifecycle.standard_local import LocalStandardLifecycleError
root, digest, key = Path(sys.argv[1]), sys.argv[2], Path(sys.argv[3])
original = Path.lstat
exchanged = False
def exchange(path, *args, **kwargs):
    global exchanged
    witness = original(path, *args, **kwargs)
    if path == key and not exchanged:
        exchanged = True
        path.unlink()
        os.mkfifo(path)
    return witness
with patch.object(Path, 'lstat', exchange):
    try:
        claim_cargo_workspace(root, digest)
    except LocalStandardLifecycleError as error:
        assert str(error) == 'Cargo workspace claim is unsafe', error
    else:
        raise AssertionError('exchanged FIFO claim was admitted')
assert exchanged and key.is_fifo()
"""
            result = subprocess.run(
                [sys.executable, "-B", "-c", program, str(root), digest, str(key)],
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertTrue(key.is_fifo())
            self.assertEqual(list(parent.iterdir()), [key])

    def test_reported_lifecycle_output_now_fits(self) -> None:
        # The lifecycle test's object root is `<tmp>\objects` (StandardCargo
        # smoke fixture). The workspace name is the claimed 16-character prefix.
        relative = _cargo_target_relative()
        self.assertEqual(
            relative.split("\\")[1], "a" * CARGO_WORKSPACE_PREFIX_LENGTHS[0]
        )
        for username in (_HOSTED_ACCOUNT, _LONGEST_ACCOUNT):
            target = f"{_temporary_parent(username)}\\tmp{_RANDOM}\\objects\\{relative}"
            for path in (
                *_linker_outputs(target, "fixture"),
                f"{target}\\debug\\build\\fixture\\{_UNIT}\\out\\litai_artifact.exe",
            ):
                self.assertLessEqual(len(path), _LINKER_PATH_MAX, path)

    def test_prefix_collision_fallback_still_fits(self) -> None:
        # The first fallback is a 32-character prefix. Reaching the complete
        # 64-character identity needs two identities with one 128-bit prefix.
        relative = _cargo_target_relative().replace(
            "a" * CARGO_WORKSPACE_PREFIX_LENGTHS[0],
            "a" * CARGO_WORKSPACE_PREFIX_LENGTHS[1],
        )
        target = (
            f"{_temporary_parent(_LONGEST_ACCOUNT)}\\tmp{_RANDOM}\\objects\\{relative}"
        )
        for path in _linker_outputs(target, "fixture"):
            self.assertLessEqual(len(path), _LINKER_PATH_MAX, path)

    def test_reported_adoption_output_now_fits(self) -> None:
        self.assertEqual(len(CONVERT_BASELINE_PREFIX), len(CONVERT_WRAPPER_PREFIX))
        for username in (_HOSTED_ACCOUNT, _LONGEST_ACCOUNT):
            project = f"{_temporary_parent(username)}\\tmp{_RANDOM}\\proj"
            # Placed adoption keeps the baseline copy below `litai\.literate`;
            # wrapper parity runs below the wrapper's parent, `litai`.
            baseline = (
                f"{project}\\litai\\.literate\\{CONVERT_BASELINE_PREFIX}{_RANDOM}"
                f"\\{CONVERT_SOURCE_DIRECTORY}\\target"
            )
            parity = (
                f"{project}\\litai\\{CONVERT_WRAPPER_PREFIX}{_RANDOM}"
                f"\\{CONVERT_SOURCE_DIRECTORY}\\target"
            )
            for target in (baseline, parity):
                for path in _linker_outputs(target, "adoption"):
                    self.assertLessEqual(len(path), _LINKER_PATH_MAX, path)

    def test_rust_library_fixture_outputs_fit(self) -> None:
        sources = {
            "driver": "src/literate_ai/adapters/standard_project.py",
            "library_test": "tests/e2e/test_rust_library_test_driver.py",
            "seed": "tests/support/fixtures_rust_library_harness.py",
            "execution": "src/literate_ai/adapters/rust_library_harness_execution.py",
        }
        text = {
            name: (_REPOSITORY / path).read_text(encoding="utf-8")
            for name, path in sources.items()
        }
        # Tripwires: the modelled names are the ones the code uses.
        self.assertIn('mkdtemp(prefix="litai-library-test-")', text["driver"])
        self.assertIn('prefix="native Rust verifier "', text["library_test"])
        self.assertIn('name="fixture-library"', text["library_test"])
        self.assertIn('prefix="native Rust verifier seed "', text["seed"])
        self.assertIn('name="litai-library-acceptance"', text["execution"])
        parent = _temporary_parent(_LONGEST_ACCOUNT)
        acceptance = "litai-library-acceptance"
        targets = {
            "fixture-library": (f"{parent}\\litai-library-test-{_RANDOM}\\target",),
            acceptance: (
                f"{parent}\\native Rust verifier seed {_RANDOM}\\target",
                f"{parent}\\native Rust verifier {_RANDOM}\\stage\\target",
                f"{parent}\\{OWN_GRAPH_TEMP_PREFIX}{_RANDOM}"
                f"\\{OWN_GRAPH_EVIDENCE_DIRECTORY}\\target",
                f"{parent}\\{BOUNDARY_TEMP_PREFIX}{_RANDOM}"
                f"\\{BOUNDARY_EVIDENCE_DIRECTORY}\\target",
            ),
        }
        for package, roots in targets.items():
            for target in roots:
                for path in _linker_outputs(target, package):
                    self.assertLessEqual(len(path), _LINKER_PATH_MAX, path)

    @unittest.skipUnless(hasattr(os, "mkfifo"), "POSIX FIFO refusal control")
    def test_fifo_workspace_key_refuses_without_waiting_for_a_writer(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            parent = root / CARGO_WORKSPACE_DIRECTORY
            parent.mkdir()
            digest = "a" * 64
            key = parent / f"{digest[: CARGO_WORKSPACE_ID_LENGTHS[0]]}.key"
            os.mkfifo(key)
            program = """
import sys
from pathlib import Path
from literate_ai.adapters.lifecycle.standard_cargo import claim_cargo_workspace
from literate_ai.adapters.lifecycle.standard_local import LocalStandardLifecycleError
try:
    claim_cargo_workspace(Path(sys.argv[1]), sys.argv[2])
except LocalStandardLifecycleError as error:
    assert str(error) == 'Cargo workspace claim is unsafe', error
else:
    raise AssertionError('FIFO workspace key was admitted')
"""
            result = subprocess.run(
                [sys.executable, "-B", "-c", program, str(root), digest],
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertTrue(key.is_fifo())
            self.assertEqual(list(parent.iterdir()), [key])

    def test_convert_baseline_and_cargo_workspace_fit_a_long_windows_user(self) -> None:
        self.assertEqual(len(CONVERT_BASELINE_PREFIX), len(CONVERT_WRAPPER_PREFIX))
        username = "u" * 30
        root = _pytest_xdist_root(username)
        baseline = (
            f"{root}\\proj\\{CONVERT_BASELINE_PREFIX}{_RANDOM}"
            f"\\{CONVERT_SOURCE_DIRECTORY}\\target"
        )
        adoption = _linker_output(
            baseline,
            "adoption",
            f"adoption-{_UNIT}.exe",
        )
        short = "f" * CARGO_WORKSPACE_ID_LENGTHS[0]
        cargo_target = (
            f"{root}\\objects\\{CARGO_WORKSPACE_DIRECTORY}\\{short}"
            f"\\{CARGO_STAGING_DIRECTORY}\\{CARGO_TARGET_DIRECTORY}"
        )
        lifecycle = _linker_output(cargo_target, "fixture", "litai_artifact.exe")
        self.assertLessEqual(len(adoption), _LINKER_PATH_MAX, adoption)
        self.assertLessEqual(len(lifecycle), _LINKER_PATH_MAX, lifecycle)
        self.assertGreater(_LINKER_PATH_MAX - len(adoption), 20)
        self.assertGreater(_LINKER_PATH_MAX - len(lifecycle), 20)

    def test_short_workspace_ids_keep_distinct_digests_apart(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            shared = "a" * CARGO_WORKSPACE_ID_LENGTHS[0]
            first_digest = shared + "b" * (64 - len(shared))
            second_digest = shared + "c" * (64 - len(shared))
            first, first_key = _workspace_and_key(root, first_digest)
            self.assertEqual(first_key.read_text(encoding="utf-8"), first_digest)
            second, second_key = _workspace_and_key(root, second_digest)
            self.assertNotEqual(first, second)
            self.assertEqual(first.name, shared)
            self.assertEqual(
                second.name, second_digest[: CARGO_WORKSPACE_ID_LENGTHS[1]]
            )
            self.assertEqual(second_key.read_text(encoding="utf-8"), second_digest)

    def test_concurrent_prefix_claims_receive_distinct_directories(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            shared = "d" * CARGO_WORKSPACE_ID_LENGTHS[0]
            digests = (
                shared + "e" * (64 - len(shared)),
                shared + "f" * (64 - len(shared)),
            )
            barrier = threading.Barrier(2)
            claimed: dict[str, Path] = {}
            errors: list[BaseException] = []

            def claim(digest: str) -> None:
                try:
                    barrier.wait(timeout=5)
                    workspace, key = _workspace_and_key(root, digest)
                    if key.read_text(encoding="utf-8") != digest:
                        raise AssertionError(key.read_text(encoding="utf-8"))
                    claimed[digest] = workspace
                except BaseException as exc:
                    errors.append(exc)

            threads = [
                threading.Thread(target=claim, args=(digest,)) for digest in digests
            ]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join(timeout=10)
                self.assertFalse(thread.is_alive())
            self.assertEqual(errors, [])
            self.assertEqual(len({path for path in claimed.values()}), 2)
            self.assertEqual(set(claimed), set(digests))

    def test_rust_library_targets_fit_a_long_windows_user(self) -> None:
        repository = Path(__file__).resolve().parents[2]
        driver = (
            repository / "src/literate_ai/adapters/standard_project.py"
        ).read_text(encoding="utf-8")
        library_test = (
            repository / "tests/e2e/test_rust_library_test_driver.py"
        ).read_text(encoding="utf-8")
        harness = (
            repository / "tests/support/fixtures_rust_library_harness.py"
        ).read_text(encoding="utf-8")
        execution = (
            repository / "src/literate_ai/adapters/rust_library_harness_execution.py"
        ).read_text(encoding="utf-8")
        self.assertIn('mkdtemp(prefix="litai-library-test-")', driver)
        self.assertIn('prefix="rust library targets "', library_test)
        self.assertIn('prefix="native Rust verifier "', library_test)
        self.assertIn('prefix="native Rust verifier seed "', library_test)
        self.assertIn('name="fixture-library"', library_test)
        self.assertIn('name="litai-library-acceptance"', harness)
        self.assertIn('name="litai-library-acceptance"', execution)
        username = "u" * 30
        # mkdtemp's parent. The directory it creates is the next segment.
        parent = (
            f"C:\\Users\\{username}\\AppData\\Local\\Temp"
            f"\\pytest-of-{username}\\pytest-0\\popen-gw0\\tmp"
        )
        library = _linker_output(
            f"{parent}\\litai-library-test-{_RANDOM}\\target",
            "fixture-library",
            f"fixture_library-{_UNIT}.exe",
        )
        seed = _linker_output(
            f"{parent}\\native Rust verifier seed {_RANDOM}\\target",
            "litai-library-acceptance",
            "litai-library-acceptance.exe",
        )
        stage = _linker_output(
            f"{parent}\\native Rust verifier {_RANDOM}\\stage\\target",
            "litai-library-acceptance",
            "litai-library-acceptance.exe",
        )
        own_graph = _linker_output(
            f"{parent}\\{OWN_GRAPH_TEMP_PREFIX}{_RANDOM}"
            f"\\{OWN_GRAPH_EVIDENCE_DIRECTORY}\\target",
            "litai-library-acceptance",
            "litai-library-acceptance.exe",
        )
        boundary = _linker_output(
            f"{parent}\\{BOUNDARY_TEMP_PREFIX}{_RANDOM}"
            f"\\{BOUNDARY_EVIDENCE_DIRECTORY}\\target",
            "litai-library-acceptance",
            "litai-library-acceptance.exe",
        )
        for path in (library, seed, stage, own_graph, boundary):
            self.assertLessEqual(len(path), _LINKER_PATH_MAX, path)
        # The library driver and the seed already fit. The own-graph and
        # boundary evidence directories are the ones that used to exceed 259.
        self.assertGreater(_LINKER_PATH_MAX - len(own_graph), 20)
        self.assertGreater(_LINKER_PATH_MAX - len(boundary), 20)


if __name__ == "__main__":
    unittest.main()

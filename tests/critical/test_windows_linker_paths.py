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

import tempfile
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
    CARGO_WORKSPACE_PREFIX_LENGTHS,
    claim_cargo_workspace,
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


class WindowsLinkerPathTests(unittest.TestCase):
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


if __name__ == "__main__":
    unittest.main()

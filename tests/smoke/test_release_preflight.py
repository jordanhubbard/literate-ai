"""Exercise the real Make entry point with inert gate bodies."""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


@unittest.skipUnless(shutil.which("make"), "requires the native Make entry point")
class ReleasePreflightTests(unittest.TestCase):
    def _validate(self, *, failing: str | None, jobs: int, managed: bool = False):
        root = Path(__file__).resolve().parents[2]
        gates = (
            "repository-layout-check",
            "python-check",
            "lint",
            "format-check",
            "openspec-check",
            "documentation-check",
            "driver-review",
            "runner-review",
            "skills-check",
            "installed-e2e",
        )
        reviews = ("driver-review", "runner-review", "documentation-review")
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            override = directory / "gates.mk"
            trace = directory / "trace"
            bodies = []
            for gate in dict.fromkeys((*reviews, *gates)):
                code = (
                    "import pathlib,sys;"
                    f"p=pathlib.Path(bytes.fromhex('{str(trace).encode().hex()}').decode());"
                    f"p.open('a').write('{gate}|$(LITAI_SESSION_KEY)\\n');"
                    f"sys.exit({7 if gate == failing else 0})"
                )
                bodies.append(f'{gate}:\n\t$(PYTHON_COMMAND) -c "{code}"\n')
            override.write_text("\n".join(bodies), encoding="utf-8")
            make = shutil.which("make")
            environment = os.environ.copy()
            for name in (
                "MAKEFLAGS",
                "MFLAGS",
                "MAKEOVERRIDES",
                "LITAI_SESSION_ID",
                "PYTHON",
            ):
                environment.pop(name, None)
            result = subprocess.run(
                [
                    make,
                    "-j",
                    str(jobs),
                    "-f",
                    str(root / "Makefile"),
                    "-f",
                    str(override),
                    "validate",
                    *([] if managed else [f'PYTHON="{sys.executable}"']),
                    f"OBJ_DIR={directory}",
                    "RUNTIME_PREREQUISITE=",
                    "DEV_PREREQUISITE=",
                    "OPENSPEC_TOOL_STAMP=",
                    f'MAKE="{make}" -f "{root / "Makefile"}" -f "{override}"',
                ],
                cwd=root,
                env=environment,
                capture_output=True,
                text=True,
                timeout=20,
            )
            rows = trace.read_text().splitlines() if trace.exists() else []
            observed = [row.split("|", 1)[0] for row in rows]
            keys = {row.split("|", 1)[1] for row in rows}
            return result, observed, gates, reviews, keys

    def test_stale_authority_refuses_before_validate_expensive_gates(self):
        for jobs in (1, 4):
            for failing in ("driver-review", "runner-review", "documentation-review"):
                with self.subTest(jobs=jobs, failing=failing):
                    result, observed, gates, reviews, _ = self._validate(
                        failing=failing, jobs=jobs
                    )
                    self.assertNotEqual(result.returncode, 0, result.stdout)
                    self.assertIn(failing, observed, result.stderr)
                    self.assertFalse(
                        set(observed) & (set(gates) - set(reviews)), observed
                    )

    def test_validate_after_preflight_retains_every_original_gate(self):
        for jobs in (1, 4):
            with self.subTest(jobs=jobs):
                result, observed, gates, reviews, _ = self._validate(
                    failing=None, jobs=jobs
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(set(observed), set(gates) | set(reviews))
                expensive_start = next(
                    i for i, gate in enumerate(observed) if gate not in reviews
                )
                self.assertEqual(set(observed[:expensive_start]), set(reviews))
                self.assertEqual(observed.count("driver-review"), 2)
                self.assertEqual(observed.count("runner-review"), 2)

    def test_validate_reuses_managed_environment_identity(self):
        result, _, _, _, keys = self._validate(failing=None, jobs=4, managed=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(len(keys), 1, keys)
        self.assertNotIn("", keys)

    def test_stale_authority_refuses_before_release_gate_runner(self):
        root = Path(__file__).resolve().parents[2]
        for failing in ("driver-review", "runner-review", "documentation-review"):
            with (
                self.subTest(failing=failing),
                tempfile.TemporaryDirectory() as temporary,
            ):
                directory = Path(temporary)
                override = directory / "gates.mk"
                bodies = []
                for gate in ("driver-review", "runner-review", "documentation-review"):
                    marker = str(directory / gate).encode("utf-8").hex()
                    code = (
                        "import pathlib,sys;"
                        f"pathlib.Path(bytes.fromhex('{marker}').decode()).write_text('ran');"
                        f"sys.exit({7 if gate == failing else 0})"
                    )
                    bodies.append(f'{gate}:\n\t$(PYTHON) -c "{code}"\n')
                override.write_text("\n".join(bodies), encoding="utf-8")
                checkpoint = directory / "release-checkpoint.json"
                result = subprocess.run(
                    [
                        shutil.which("make"),
                        "-f",
                        str(root / "Makefile"),
                        "-f",
                        str(override),
                        "release-check",
                        f'PYTHON="{sys.executable}"',
                        f"OBJ_DIR={directory}",
                        f"RELEASE_CHECKPOINT={checkpoint}",
                        "RUNTIME_PREREQUISITE=",
                        "RELEASE_GATES=must-not-run",
                    ],
                    cwd=root,
                    capture_output=True,
                    text=True,
                    timeout=20,
                )
                self.assertNotEqual(result.returncode, 0, result.stdout)
                self.assertTrue((directory / failing).is_file(), result.stderr)
                self.assertFalse(checkpoint.exists())
                self.assertNotIn("run_checkpointed_gates.py", result.stdout)
                if failing == "driver-review":
                    self.assertFalse((directory / "runner-review").exists())

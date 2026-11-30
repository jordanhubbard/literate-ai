"""E3/E4/E5 over evidence-ledger runs written by the real step and gate owners."""

from __future__ import annotations

import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from literate_ai.application.receipt_evidence_steps import (
    ReceiptEvidenceStepError,
    command_step_result,
    release_gate_result,
    wheel_smoke_result,
)
from literate_ai.evidence_ledger import open_run
from literate_ai.step_harness import run_step
from literate_ai.test_checkpointing import run_gates

WHEEL = "sha256:" + "7" * 64


def _collect(run_root: Path) -> tuple[bytes, dict[str, bytes]]:
    index = (run_root / "index.json").read_bytes()
    files = {
        path.relative_to(run_root).as_posix(): path.read_bytes()
        for path in run_root.rglob("*")
        if path.is_file()
    }
    return index, files


def _step(argv, name):
    """Run ``argv`` through the real step harness in a scratch project."""

    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary).resolve()
        with mock.patch.dict(os.environ, {"OBJ_DIR": str(root / "obj")}):
            previous = Path.cwd()
            os.chdir(root)
            try:
                status = run_step(argv, name=name)
            finally:
                os.chdir(previous)
        runs = sorted(
            path
            for path in (root / "obj" / "evidence").glob("*/index.json")
            if not path.parent.is_symlink()
        )
        if len(runs) != 1:
            raise AssertionError("one evidence run expected")
        return status, *_collect(runs[0].parent)


class CommandResultTests(unittest.TestCase):
    def test_real_passed_step_is_admitted_with_verified_outputs(self):
        status, index, files = _step(
            [sys.executable, "-c", "print('layout clean')"], "repository-layout-check"
        )
        self.assertEqual(status, 0)
        outputs = command_step_result(
            index,
            files,
            step="repository-layout-check",
            argv_tail=["-c", "print('layout clean')"],
        )
        self.assertIn(b"layout clean", outputs["stdout"])

    def test_failed_foreign_or_altered_steps_refuse(self):
        status, index, files = _step(
            [sys.executable, "-c", "raise SystemExit(3)"], "repository-layout-check"
        )
        self.assertEqual(status, 3)
        with self.assertRaises(ReceiptEvidenceStepError) as caught:
            command_step_result(index, files, step="repository-layout-check")
        self.assertEqual(caught.exception.code, "step.not_passed")
        _, index, files = _step([sys.executable, "-c", "print(1)"], "lint")
        with self.assertRaises(ReceiptEvidenceStepError) as caught:
            command_step_result(index, files, step="repository-layout-check")
        self.assertEqual(caught.exception.code, "step.node_mismatch")
        with self.assertRaises(ReceiptEvidenceStepError) as caught:
            command_step_result(index, files, step="lint", argv_tail=["-c", "print(2)"])
        self.assertEqual(caught.exception.code, "step.invocation_mismatch")
        stdout = next(path for path in files if path.endswith("stdout.log"))
        altered = {**files, stdout: files[stdout] + b"x"}
        with self.assertRaises(ReceiptEvidenceStepError) as caught:
            command_step_result(index, altered, step="lint")
        self.assertEqual(caught.exception.code, "step.output_mismatch")
        missing = {k: v for k, v in files.items() if k != stdout}
        with self.assertRaises(ReceiptEvidenceStepError) as caught:
            command_step_result(index, missing, step="lint")
        self.assertEqual(caught.exception.code, "step.output_missing")
        # A bare success claim is not a ledger.
        with self.assertRaises(ReceiptEvidenceStepError):
            command_step_result(b'{"ok": true}', {}, step="lint")


# The smoke script's final stdout line, in the shape scripts/wheel_smoke.py prints;
# a real wheel smoke run belongs to the hosted cells.
_SMOKE = (
    "import json; print('progress'); print(json.dumps({'ok': %s, 'version': "
    "'1.4.0', 'wheel': 'literate_ai-1.4.0-py3-none-any.whl', "
    "'wheel_identity': %r, 'retained_manifest': '_build/q/manifest.json'}))"
)


class WheelSmokeTests(unittest.TestCase):
    def test_wheel_result_is_the_exact_wheel_and_ok(self):
        _, index, files = _step(
            [sys.executable, "-c", _SMOKE % ("True", WHEEL)], "wheel-check"
        )
        self.assertTrue(wheel_smoke_result(index, files, wheel_identity=WHEEL)["ok"])
        cases = {
            "wheel.identity_mismatch": (_SMOKE % ("True", WHEEL), "sha256:" + "8" * 64),
            "wheel.not_passing": (_SMOKE % ("False", WHEEL), WHEEL),
            "wheel.result_missing": ("print('no json')", WHEEL),
        }
        for code, (program, identity) in cases.items():
            with self.subTest(code=code):
                _, index, files = _step([sys.executable, "-c", program], "wheel-check")
                with self.assertRaises(ReceiptEvidenceStepError) as caught:
                    wheel_smoke_result(index, files, wheel_identity=identity)
                self.assertEqual(caught.exception.code, code)


class ReleaseGateTests(unittest.TestCase):
    def gate_run(self, gates, failing=()):
        """The real gate runner writing a real evidence run."""

        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            with mock.patch.dict(os.environ, {"OBJ_DIR": str(root / "obj")}):
                run = open_run(root, operation="release-check")
                status = run_gates(
                    suite="release-check",
                    gates=gates,
                    state_path=root / "obj" / "state.json",
                    runner=lambda gate: 1 if gate in failing else 0,
                    evidence_run=run,
                    project_root=root,
                )
                run.close("passed" if status == 0 else "failed")
            return status, (run.root / "index.json").read_bytes()

    def test_every_reviewed_gate_in_order_passes(self):
        gates = ("repository-layout-check", "lint", "python-check")
        status, index = self.gate_run(gates)
        self.assertEqual(status, 0)
        self.assertEqual(
            release_gate_result(index, suite="release-check", gates=gates), gates
        )

    def test_missing_reordered_extra_or_failed_gates_refuse(self):
        gates = ("repository-layout-check", "lint", "python-check")
        _, index = self.gate_run(gates)
        for code, expected in (
            ("gate.set_mismatch", gates[:2]),
            ("gate.set_mismatch", (gates[1], gates[0], gates[2])),
            ("gate.set_mismatch", (*gates, "samples")),
        ):
            with self.subTest(expected=expected):
                with self.assertRaises(ReceiptEvidenceStepError) as caught:
                    release_gate_result(index, suite="release-check", gates=expected)
                self.assertEqual(caught.exception.code, code)
        status, failed = self.gate_run(gates, failing=("lint",))
        self.assertNotEqual(status, 0)
        with self.assertRaises(ReceiptEvidenceStepError) as caught:
            release_gate_result(failed, suite="release-check", gates=gates)
        self.assertEqual(caught.exception.code, "step.not_passed")


if __name__ == "__main__":
    unittest.main()

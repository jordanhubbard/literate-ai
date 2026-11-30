"""The Windows release gate is a real E4 producer with its own reviewed contract."""

from __future__ import annotations

import importlib.util
import os
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

from literate_ai.application.receipt_evidence_pipeline import (
    collect_job,
    job_requirement,
    release_action_job,
)
from literate_ai.application.receipt_evidence_steps import (
    WINDOWS_GATE_SUITE,
    WINDOWS_RELEASE_GATES,
    ReceiptEvidenceStepError,
    release_gate_result,
)

ROOT = Path(__file__).resolve().parents[2]


def _script():
    spec = importlib.util.spec_from_file_location(
        "g56_windows_release_gate", ROOT / "scripts" / "windows_release_gate.py"
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class WindowsReleaseGateEvidenceTests(unittest.TestCase):
    def gate(self, failing=None, *, enabled=True):
        """Run the real gate flow with every external command stubbed."""

        module = _script()
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        base = Path(temporary.name)
        environment = base / "venv"
        python = environment / (
            "Scripts/python.exe" if os.name == "nt" else "bin/python"
        )
        python.parent.mkdir(parents=True)
        python.write_text("")
        calls = []

        def run(argv, _environment, *, step):
            calls.append(step)
            if step == failing:
                raise module.GateFailure(f"{step} failed")

        def parallel(commands, _environment, _temporary):
            calls.extend(step for step, _ in commands)
            if failing in {step for step, _ in commands}:
                raise module.GateFailure("parallel failed")

        variables = {"OBJ_DIR": str(base / "obj")}
        if enabled:
            variables["LITAI_RECEIPT_EVIDENCE"] = "enabled"
        else:
            # An inherited flag (the signing E4 job sets it) must not leak in.
            variables["LITAI_RECEIPT_EVIDENCE"] = ""
        with (
            mock.patch.dict(os.environ, variables),
            mock.patch.object(module, "_run", run),
            mock.patch.object(module, "_run_parallel_checks", parallel),
            mock.patch.object(module, "_template_commands", lambda: []),
            mock.patch.object(module.shutil, "which", lambda *a, **k: "npm"),
        ):
            status = module.main(["--environment", str(environment)])
        return status, base / "obj", calls

    def collected(self, obj):
        coordinates = types.SimpleNamespace(
            repository="https://github.com/jordanhubbard/literate-ai",
            run_id="1",
            run_attempt="1",
            head_sha="a" * 40,
            workflow_sha="a" * 40,
        )
        planned = release_action_job("release-gate", "windows")
        archive = collect_job(
            planned, manifest=coordinates, workspace=ROOT, obj_dir=obj, discovery=obj
        )
        import io
        import zipfile

        with zipfile.ZipFile(io.BytesIO(archive)) as bundle:
            index = bundle.read("typed/e4-0/index.json")
        requirement = job_requirement(
            planned, root=ROOT, workspace=str(ROOT), selections={}
        )
        (typed,) = requirement.typed
        return index, typed

    def test_a_complete_gate_is_admitted_under_the_windows_contract(self):
        status, obj, calls = self.gate()
        self.assertEqual(status, 0)
        index, typed = self.collected(obj)
        self.assertEqual(typed.gate_suite, WINDOWS_GATE_SUITE)
        self.assertEqual(tuple(gate for gate, _ in typed.gates), WINDOWS_RELEASE_GATES)
        self.assertEqual(
            release_gate_result(
                index,
                suite=typed.gate_suite,
                gates=[gate for gate, _ in typed.gates],
                pins=dict(typed.gates),
            ),
            WINDOWS_RELEASE_GATES,
        )
        # The actual assertions still run: every original step was invoked.
        for step in ("environment", "compile", "lint", "openspec", "wheel", "tests"):
            self.assertIn(step, calls)

    def test_a_failing_gate_fails_its_node_and_the_run(self):
        status, obj, _ = self.gate(failing="lint")
        self.assertEqual(status, 1)
        index, typed = self.collected(obj)
        with self.assertRaises(ReceiptEvidenceStepError) as caught:
            release_gate_result(
                index,
                suite=typed.gate_suite,
                gates=[gate for gate, _ in typed.gates],
                pins=dict(typed.gates),
            )
        self.assertIn(caught.exception.code, {"step.not_passed", "gate.set_mismatch"})

    def test_without_the_flag_nothing_is_recorded(self):
        status, obj, _ = self.gate(enabled=False)
        self.assertEqual(status, 0)
        self.assertFalse((obj / "evidence").exists())


if __name__ == "__main__":
    unittest.main()

"""Every required job instance of the head's own workflow is bound to evidence."""

from __future__ import annotations

import copy
import importlib.util
import json
import shutil
import tempfile
import unittest
from pathlib import Path

import yaml

from literate_ai.adapters.github_run_provenance import expected_names
from literate_ai.application.receipt_evidence_inventory import (
    E3_WHEEL,
    E5_COMMAND,
    derive_release_inventory,
)
from literate_ai.application.receipt_evidence_pipeline import (
    E6_STEP,
    REVIEWED_STEPS,
    ReceiptEvidencePipelineError,
    job_instances,
    plan_job,
    plan_run,
)
from literate_ai.application.receipt_evidence_typed import (
    ReceiptEvidenceTypedError,
    ReceiptEvidenceTypedStep,
    admit_typed_step,
)

ROOT = Path(__file__).resolve().parents[2]
WORKFLOW = yaml.safe_load((ROOT / ".github/workflows/ci.yml").read_text())
RELEASE = json.loads((ROOT / "literate.release.json").read_text())


def _rows():
    spec = importlib.util.spec_from_file_location(
        "g56_plan_selector", ROOT / "scripts" / "select_ci_profile.py"
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.select_matrix("push", "refs/tags/v9.9.9")["include"]


class PlanTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rows = _rows()
        cls.planned = plan_run(
            WORKFLOW,
            cls.rows,
            release_platforms=RELEASE["qualification"]["ci"]["platforms"],
            release_actions=RELEASE["qualification"]["actions"],
            full_qualification=True,
            root=ROOT,
        )

    def test_every_job_instance_and_release_action_is_bound(self):
        instances = job_instances(WORKFLOW, self.rows, full_qualification=True)
        platforms = RELEASE["qualification"]["ci"]["platforms"]
        self.assertEqual(
            len(self.planned),
            len(instances) + len(platforms) * len(RELEASE["qualification"]["actions"]),
        )
        # Every release action has a workflow job of its rendered name.
        names = expected_names(WORKFLOW, self.rows, self.planned)
        self.assertEqual(
            sorted(
                item.job_name
                for item in names
                if item.planned.cell and item.planned.name.startswith("release-action/")
            ),
            sorted(f"release-gate / {platform}" for platform in platforms),
        )

    def test_windows_wheel_smoke_is_bound_to_its_step_harness_run(self):
        windows = next(
            job for job in self.planned if job.name.startswith("checks/windows-gates/")
        )
        (wheel,) = [step for step in windows.steps if step.evidence == E3_WHEEL]
        self.assertEqual(wheel.ledger_step, "wheel-check")
        self.assertEqual(
            wheel.direct_argv,
            ("python", "scripts/wheel_smoke.py", "--require-cache-continuation"),
        )

    def test_an_edited_reviewed_step_is_unbound_again(self):
        registry = json.loads((ROOT / REVIEWED_STEPS).read_text())
        entry = next(e for e in registry["steps"] if e["kind"] == "provisioning")
        workflow = copy.deepcopy(WORKFLOW)
        step = next(
            s
            for s in workflow["jobs"][entry["job"]]["steps"]
            if s.get("name") == entry["name"]
        )
        step["run"] = str(step.get("run", "")) + "\necho edited"
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / ".github").mkdir()
            shutil.copy(ROOT / REVIEWED_STEPS, root / REVIEWED_STEPS)
            shutil.copy(ROOT / "Makefile", root / "Makefile")
            with self.assertRaises(ReceiptEvidencePipelineError) as caught:
                for key, row, spec in job_instances(
                    workflow, self.rows, full_qualification=True
                ):
                    if key == entry["job"]:
                        plan_job(key, row, spec, root=root)
        self.assertEqual(caught.exception.code, "pipeline.step_unbindable")

    def test_tests_only_rows_never_require_make_validate(self):
        inventory = derive_release_inventory(
            WORKFLOW,
            self.rows,
            release_platforms=RELEASE["qualification"]["ci"]["platforms"],
            release_actions=RELEASE["qualification"]["actions"],
            full_qualification=True,
        )
        for _, steps in inventory.cells:
            for step in steps:
                if step.evidence == E5_COMMAND and "make validate" in step.selector:
                    row = next(
                        row
                        for key, row, _ in job_instances(
                            WORKFLOW, self.rows, full_qualification=True
                        )
                        if step.job.startswith(key)
                        and step.job.endswith(f"/g{row.get('group', 0)}")
                        and str(row.get("python")) in step.job
                        and str(row.get("task", "")) in step.job
                    )
                    self.assertNotEqual(row.get("gates"), "tests", step.job)


def _ledger(argv, name, stdout_program=None):
    """A real step-harness run, as archive members under no prefix."""

    import os
    import sys
    from unittest import mock

    from literate_ai.step_harness import run_step

    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary).resolve()
        with mock.patch.dict(os.environ, {"OBJ_DIR": str(root / "obj")}):
            previous = Path.cwd()
            os.chdir(root)
            try:
                status = run_step([sys.executable, *argv], name=name)
            finally:
                os.chdir(previous)
        (run,) = [
            p.parent
            for p in (root / "obj" / "evidence").glob("*/index.json")
            if not p.parent.is_symlink()
        ]
        members = {"index.json": (run / "index.json").read_bytes()}
        for path in run.rglob("*"):
            if path.is_file() and path.name != "index.json":
                members["files/" + path.relative_to(run).as_posix()] = path.read_bytes()
        return status, members


class GateWrappingTests(unittest.TestCase):
    """Codex E6 counter: a masked multi-command gate failure must refuse."""

    def lint_step(self, run, shell="pwsh"):
        return {
            "name": "Run strict lint and format checks",
            "if": "matrix.task == 'windows-gates'",
            "shell": shell,
            "run": run,
        }

    def plan_with(self, step):
        workflow = copy.deepcopy(WORKFLOW)
        steps = workflow["jobs"]["checks"]["steps"]
        index = next(i for i, s in enumerate(steps) if s.get("name") == step["name"])
        steps[index] = step
        row = next(r for r in _rows() if r.get("task") == "windows-gates")
        return plan_job("checks", row, workflow["jobs"]["checks"], root=ROOT)

    def test_the_unwrapped_masked_shape_is_unbindable(self):
        # The exact Codex shape: two commands, no per-command exit propagation.
        with self.assertRaises(ReceiptEvidencePipelineError) as caught:
            self.plan_with(
                self.lint_step(
                    "ruff check src tests scripts\n"
                    "ruff format --check src tests scripts\n"
                )
            )
        self.assertEqual(caught.exception.code, "pipeline.step_unbindable")

    def test_wrapped_commands_must_each_propagate_failure(self):
        wrapped = (
            "python scripts/litai_step.py --name lint -- ruff check src tests scripts\n"
            "python scripts/litai_step.py --name format-check -- "
            "ruff format --check src tests scripts\n"
        )
        with self.assertRaises(ReceiptEvidencePipelineError):
            self.plan_with(self.lint_step(wrapped))
        checked = wrapped.replace(
            "scripts\n", "scripts\nif ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }\n"
        )
        planned = self.plan_with(self.lint_step(checked))
        self.assertEqual(
            [
                (s.ledger_step, s.evidence)
                for s in planned.steps
                if s.ledger_step in ("lint", "format-check")
            ],
            [("lint", E5_COMMAND), ("format-check", E5_COMMAND)],
        )

    def test_a_failed_wrapped_command_refuses_even_when_the_job_succeeded(self):
        from literate_ai.application.receipt_evidence_steps import (
            ReceiptEvidenceStepError,
            command_step_result,
        )

        status, members = _ledger(["-c", "raise SystemExit(1)"], "lint")
        self.assertEqual(status, 1)
        files = {
            name.removeprefix("files/"): content
            for name, content in members.items()
            if name.startswith("files/")
        }
        with self.assertRaises(ReceiptEvidenceStepError) as caught:
            command_step_result(
                members["index.json"],
                files,
                step="lint",
                argv=[__import__("sys").executable, "-c", "raise SystemExit(1)"],
            )
        self.assertEqual(caught.exception.code, "step.not_passed")

    def test_a_gate_never_binds_as_provisioning(self):
        registry = json.loads((ROOT / REVIEWED_STEPS).read_text())
        self.assertFalse(
            [
                e
                for e in registry["steps"]
                if e["kind"] not in ("provisioning", "conditional")
            ]
        )
        workflow = copy.deepcopy(WORKFLOW)
        step = next(
            s
            for s in workflow["jobs"]["checks"]["steps"]
            if s.get("name") == "Validate the canonical project"
        )
        step["run"] = "python -m literate_ai.cli project validate ."
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / ".github").mkdir()
            shutil.copy(ROOT / "Makefile", root / "Makefile")
            registry["steps"].append(
                {
                    "job": "checks",
                    "name": step["name"],
                    "sha256": __import__(
                        "literate_ai.application.receipt_evidence_pipeline",
                        fromlist=["step_digest"],
                    ).step_digest(step),
                    "kind": "provisioning",
                    "reason": "an attempt to bind a gate as provisioning",
                }
            )
            (root / REVIEWED_STEPS).write_text(json.dumps(registry))
            row = next(r for r in _rows() if r.get("task") == "sample-composition")
            with self.assertRaises(ReceiptEvidencePipelineError) as caught:
                plan_job("checks", row, workflow["jobs"]["checks"], root=root)
        self.assertEqual(caught.exception.code, "pipeline.step_unbindable")


class RequiredLadderEvidenceTests(unittest.TestCase):
    """D21: the reviewed real-Bazel ladder evidence cannot be dropped."""

    def plan(self, workflow):
        return plan_run(
            workflow,
            _rows(),
            release_platforms=RELEASE["qualification"]["ci"]["platforms"],
            release_actions=RELEASE["qualification"]["actions"],
            full_qualification=True,
            root=ROOT,
        )

    def test_the_ladder_requires_its_two_real_bazel_cases(self):
        native = next(
            job
            for job in self.plan(WORKFLOW)
            if job.name.startswith("checks/cpp-native/ubuntu-latest")
        )
        (ladder,) = [s for s in native.steps if s.pattern == "test_sample_ladder.py"]
        self.assertEqual(
            ladder.required_passed,
            (
                "test_service_stack_uses_standard_three_node_lifecycle_with_real_bazel",
                "test_service_stack_bazel_target_produces_bytecode_and_hits_cache",
            ),
        )

    def test_removing_the_ladder_or_its_guard_is_refused(self):
        for name in (
            "Run the real-Bazel sample ladder",
            "Require the real-Bazel ladder cases to have passed",
        ):
            with self.subTest(removed=name):
                workflow = copy.deepcopy(WORKFLOW)
                steps = workflow["jobs"]["checks"]["steps"]
                steps[:] = [s for s in steps if s.get("name") != name]
                with self.assertRaises(ReceiptEvidencePipelineError) as caught:
                    self.plan(workflow)
                # Without the run the guard has no report to bind; without the
                # guard the reviewed cases are missing. Either refuses.
                self.assertIn(
                    caught.exception.code,
                    {"pipeline.required_evidence_missing", "pipeline.step_unbindable"},
                )


class StepConclusionTests(unittest.TestCase):
    STEP = ReceiptEvidenceTypedStep("e6-0", E6_STEP, step_name="Preflight tools")
    CONDITIONAL = ReceiptEvidenceTypedStep(
        "e6-1",
        E6_STEP,
        step_name="Install evaluator",
        allow_skipped=True,
        proof_step="changed-skills",
        proof_argv_prefix=(__import__("sys").executable, "-c"),
    )

    def admit(self, step, conclusions, members=None):
        return admit_typed_step(
            step,
            members or {},
            run_id="1",
            run_attempt="1",
            head_sha="a" * 40,
            target="checks/linux",
            job_id="2",
            executing_artifact_ids=frozenset(),
            pytest_selection=None,
            step_conclusions=conclusions,
        )

    def proof(self, listed):
        _, members = _ledger(["-c", f"print({listed!r}, end='')"], "changed-skills")
        return {f"proof/{name}": content for name, content in members.items()}

    def test_provisioning_needs_exactly_one_successful_api_step(self):
        self.assertEqual(
            self.admit(self.STEP, (("Preflight tools", "success"),))["conclusion"],
            "success",
        )
        for conclusions in (
            (),
            (("Preflight tools", "failure"),),
            (("Preflight tools", "skipped"),),
            (("Preflight tools", "success"), ("Preflight tools", "success")),
        ):
            with self.subTest(conclusions=conclusions):
                with self.assertRaises(ReceiptEvidenceTypedError) as caught:
                    self.admit(self.STEP, conclusions)
                self.assertEqual(caught.exception.code, "typed.step_not_successful")
        with self.assertRaises(ReceiptEvidenceTypedError):
            self.admit(self.STEP, (("Preflight tools", "success"),), {"x": b"1"})

    def test_a_skip_needs_the_retained_condition_false_proof(self):
        skipped = (("Install evaluator", "skipped"),)
        with self.assertRaises(ReceiptEvidenceTypedError) as caught:
            self.admit(self.CONDITIONAL, skipped)
        self.assertEqual(caught.exception.code, "typed.condition_unproven")
        self.assertFalse(
            self.admit(self.CONDITIONAL, skipped, self.proof(""))["selected"]
        )
        with self.assertRaises(ReceiptEvidenceTypedError) as caught:
            self.admit(self.CONDITIONAL, skipped, self.proof("skills/a"))
        self.assertEqual(caught.exception.code, "typed.step_not_successful")
        with self.assertRaises(ReceiptEvidenceTypedError) as caught:
            self.admit(
                self.CONDITIONAL, (("Install evaluator", "success"),), self.proof("")
            )
        self.assertEqual(caught.exception.code, "typed.condition_mismatch")
        self.assertTrue(
            self.admit(
                self.CONDITIONAL,
                (("Install evaluator", "success"),),
                self.proof("skills/a"),
            )["selected"]
        )
        with self.assertRaises(ReceiptEvidenceTypedError):
            ReceiptEvidenceTypedStep("e6-2", E6_STEP, step_name="x", allow_skipped=True)


class RequiredCaseAdmissionTests(unittest.TestCase):
    """A required case must have passed exactly once in the signed report."""

    def sign(self, required):
        from dataclasses import replace

        from tests.support.standard_tested_pin_fixtures import (
            REQUIRED_JOBS,
            bound_root,
            evidence_manifest,
            signed_chain,
        )

        cell, requirements = REQUIRED_JOBS[0]
        first = replace(
            requirements[0],
            steps=(
                replace(requirements[0].steps[0], required_passed=required),
                *requirements[0].steps[1:],
            ),
        )
        shape = ((cell, (first, *requirements[1:])), *REQUIRED_JOBS[1:])
        candidate, binding = bound_root()
        return signed_chain(
            candidate, binding, manifest=evidence_manifest(required=shape)
        )

    def test_required_cases_pass_or_refuse(self):
        from literate_ai.application.receipt_evidence_matrix import (
            ReceiptEvidenceError,
        )

        self.assertTrue(self.sign(("case_passed_0",)).objects)
        for required in (("no_such_case",), ("case_skipped_0",)):
            with self.subTest(required=required):
                with self.assertRaises(ReceiptEvidenceError) as caught:
                    self.sign(required)
                self.assertEqual(
                    caught.exception.code, "receipt_evidence.required_case_missing"
                )


if __name__ == "__main__":
    unittest.main()

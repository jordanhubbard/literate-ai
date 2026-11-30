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


class StepConclusionTests(unittest.TestCase):
    STEP = ReceiptEvidenceTypedStep("e6-0", E6_STEP, step_name="Preflight tools")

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

    def test_only_one_successful_api_step_is_admitted(self):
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
        conditional = ReceiptEvidenceTypedStep(
            "e6-1", E6_STEP, step_name="Preflight tools", allow_skipped=True
        )
        self.assertEqual(
            self.admit(conditional, (("Preflight tools", "skipped"),))["conclusion"],
            "skipped",
        )
        with self.assertRaises(ReceiptEvidenceTypedError):
            self.admit(self.STEP, (("Preflight tools", "success"),), {"x": b"1"})


if __name__ == "__main__":
    unittest.main()

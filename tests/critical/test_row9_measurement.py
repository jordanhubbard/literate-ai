"""Row 9 full-scope measurement: recorded intervals and honest unknowns only."""

from __future__ import annotations

import copy
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from literate_ai.evidence_ledger import EVIDENCE_RUN_ENVIRONMENT, open_run
from literate_ai.project_releases import load_release_policy
from literate_ai.release_qualification import plan_qualification
from literate_ai.row9_measurement import (
    DEFAULT_INTERVENTION_POINTS,
    ESTIMATE,
    InterventionLog,
    QualificationObserver,
    compare_runs,
    external_module_timing,
    job_leases,
    measure_run,
    node_accounting,
    process_slot_seconds,
)
from literate_ai.step_harness import run_step
from tests.smoke.test_evidence_timing import module_records

ROOT = Path(__file__).resolve().parents[2]


def _recorded_ledger(*programs: str) -> dict:
    """Bounded real subprocess intervals recorded by the step harness."""

    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary).resolve()
        with mock.patch.dict(os.environ, {"OBJ_DIR": str(root / "obj")}):
            run = open_run(root, operation="row9-fixture")
            previous = Path.cwd()
            os.chdir(root)
            try:
                # The ambient run, as the release orchestration exports it.
                with mock.patch.dict(
                    os.environ, {EVIDENCE_RUN_ENVIRONMENT: str(run.root)}
                ):
                    for number, program in enumerate(programs):
                        run_step([sys.executable, "-c", program], name=f"slot-{number}")
            finally:
                os.chdir(previous)
            run.close("passed")
            return json.loads((run.root / "index.json").read_bytes())


def _slots(ledger):
    return [node for node in ledger["nodes"] if node.get("operation") == "release.step"]


class RecordedIntervalTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.ledger = _recorded_ledger(
            "import time; time.sleep(0.05)", "import time; time.sleep(0.05)"
        )

    def test_slot_seconds_come_from_the_recorded_ledger_nodes(self):
        slots = _slots(self.ledger)
        self.assertEqual(len(slots), 2, "the step harness recorded both processes")
        accounting = node_accounting(self.ledger)
        expected = sum(
            item["seconds"]
            for item in accounting["completed"]
            if item["operation"] == "release.step"
        )
        self.assertEqual(process_slot_seconds(self.ledger), expected)
        self.assertGreaterEqual(expected, 0.1)

    def test_missing_runner_identity_leaves_occupancy_unknown(self):
        # The ledger records no runner identity, so the owner refuses to infer it.
        measured = measure_run("cold", self.ledger)
        self.assertIsNone(measured["runner_occupancy_seconds"])
        identified = copy.deepcopy(self.ledger)
        for node in identified["nodes"]:
            node["runner_id"] = "runner-a"
        self.assertIsNotNone(
            measure_run("cold", identified)["runner_occupancy_seconds"]
        )

    def test_a_start_without_a_recorded_exit_is_right_censored(self):
        censored = copy.deepcopy(self.ledger)
        slot = next(n for n in censored["nodes"] if n["operation"] == "release.step")
        slot["ended_at"] = None
        slot["state"] = "running"
        for node in censored["nodes"]:
            node["runner_id"] = "runner-a"
        measured = measure_run("warm", censored)
        self.assertEqual(measured["right_censored"]["count"], 1)
        self.assertIsNone(measured["right_censored"]["unresolved_seconds"])
        self.assertIsNone(measured["process_slot_seconds"])
        self.assertIsNone(measured["runner_occupancy_seconds"])
        self.assertEqual(
            measured["right_censored"]["nodes"][0]["duration_status"],
            "right-censored; no recorded end",
        )
        # Missing start: unknown, never zero.
        unknown = copy.deepcopy(self.ledger)
        next(n for n in unknown["nodes"] if n["operation"] == "release.step")[
            "started_at"
        ] = None
        self.assertEqual(len(measure_run("warm", unknown)["unknown_nodes"]), 1)
        self.assertIsNone(process_slot_seconds(unknown))


class LeaseTests(unittest.TestCase):
    JOBS = [
        {
            "id": 1,
            "name": "checks / linux",
            "runner_name": "GitHub Actions 1",
            "started_at": "2026-11-30T10:00:00Z",
            "completed_at": "2026-11-30T10:20:00Z",
        }
    ]

    def test_the_job_lease_and_the_slot_sum_are_distinct_fields(self):
        ledger = _recorded_ledger("pass")
        measured = measure_run("cold", ledger, jobs=self.JOBS)
        self.assertEqual(measured["ci_job_lease"]["lease_seconds"], 1200.0)
        self.assertLess(measured["process_slot_seconds"], 1200.0)
        self.assertNotEqual(
            measured["ci_job_lease"]["lease_seconds"], measured["process_slot_seconds"]
        )

    def test_an_unfinished_job_lease_is_censored_not_closed(self):
        running = [{**self.JOBS[0], "completed_at": None, "status": "in_progress"}]
        leases = job_leases(running)
        self.assertIsNone(leases["lease_seconds"])
        self.assertEqual(len(leases["censored"]), 1)
        self.assertEqual(leases["completed_lease_seconds"], 0)


class InterventionTests(unittest.TestCase):
    def test_unwired_points_report_unknown_coverage(self):
        log = InterventionLog(DEFAULT_INTERVENTION_POINTS)
        coverage = log.coverage()
        self.assertIsNone(coverage["total_observed"])
        self.assertEqual(
            set(coverage["unknown_points"]), set(DEFAULT_INTERVENTION_POINTS)
        )
        with self.assertRaises(ValueError):
            log.record(
                "operator.manual-repair", at="2026-11-30T10:00:00Z", kind="manual"
            )

    def test_only_fully_wired_points_can_report_an_observed_zero(self):
        log = InterventionLog(("a", "b"), wired=frozenset({"a", "b"}))
        self.assertEqual(log.coverage()["total_observed"], 0)
        log.record("a", at="2026-11-30T10:00:00Z", kind="rerun")
        self.assertEqual(log.coverage()["total_observed"], 1)
        partial = InterventionLog(("a", "b"), wired=frozenset({"a"}))
        self.assertIsNone(partial.coverage()["total_observed"])


class ExternalSourceTests(unittest.TestCase):
    def test_retained_module_timing_keeps_censoring(self):
        complete = external_module_timing(
            module_records(), invocation="abcdef123456", source="fixture"
        )
        self.assertEqual(complete["right_censored_modules"], [])
        interrupted = external_module_timing(
            module_records()[:5],
            invocation="abcdef123456",
            source="fixture",
            cutoff_bounds={"test_example": 3.0},
        )
        self.assertEqual(interrupted["coverage"], "incomplete")
        self.assertTrue(interrupted["right_censored_modules"])
        for entry in interrupted["right_censored_modules"]:
            self.assertNotIn("seconds", entry)
            bound = entry.get("lower_bound_seconds")
            if bound is not None:
                self.assertEqual(bound["label"], ESTIMATE)


class FreshReleaseConsumerTests(unittest.TestCase):
    def real_plan(self):
        _, policy = load_release_policy(ROOT)
        return plan_qualification(
            policy.qualification, host=("linux", "aarch64"), workers=()
        )

    def test_the_observer_receives_the_real_matrix_plan(self):
        plan = self.real_plan()
        observer = QualificationObserver()
        observer.on_plan(plan)
        self.assertEqual(observer.plan, plan.to_dict())
        self.assertIn("linux", observer.plan["local"])
        with self.assertRaises(TypeError):
            QualificationObserver().on_plan({"local": ["linux"]})

    def test_a_fresh_release_is_measured_only_through_the_orchestration(self):
        ledger = _recorded_ledger("pass")
        with self.assertRaises(ValueError):
            measure_run("fresh-release", ledger)
        observer = QualificationObserver()
        observer.on_plan(self.real_plan())
        measured = measure_run("fresh-release", ledger, observer=observer)
        self.assertEqual(measured["qualification"]["plan"], observer.plan)
        self.assertEqual(measured["acceptance"], "open")

    def test_comparison_stays_open_while_anything_is_unknown(self):
        ledger = _recorded_ledger("pass")
        cold = measure_run("cold", ledger)
        warm = measure_run("warm", ledger)
        compared = compare_runs(cold, warm)
        self.assertIsNone(compared["reductions"]["warm_vs_cold_runner_occupancy"])
        self.assertEqual(compared["acceptance"], "open")
        self.assertTrue(compared["open_reasons"])


if __name__ == "__main__":
    unittest.main()

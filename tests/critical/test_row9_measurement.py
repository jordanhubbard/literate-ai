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

from literate_ai.evidence_ledger import (
    EVIDENCE_PARENT_ENVIRONMENT,
    EVIDENCE_RUN_ENVIRONMENT,
    open_run,
)
from literate_ai.project_releases import load_release_policy
from literate_ai.release_qualification import plan_qualification
from literate_ai.row9_measurement import (
    DEFAULT_INTERVENTION_POINTS,
    ESTIMATE,
    InterventionLog,
    QualificationObserver,
    RunIdentity,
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
                    # This is a fresh isolated run, so a parent from the outer
                    # maintained test workflow cannot name one of its nodes.
                    os.environ.pop(EVIDENCE_PARENT_ENVIRONMENT, None)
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

    def test_fresh_fixture_does_not_inherit_another_runs_parent(self):
        for parent in ("n0001", "n9999"):
            with (
                self.subTest(parent=parent),
                mock.patch.dict(os.environ, {EVIDENCE_PARENT_ENVIRONMENT: parent}),
            ):
                ledger = _recorded_ledger("pass")
                self.assertTrue(ledger["nodes"])
                self.assertTrue(
                    all(node["parent_id"] is None for node in ledger["nodes"])
                )
                self.assertEqual(measure_run("cold", ledger)["timing_issues"], [])
                self.assertEqual(os.environ[EVIDENCE_PARENT_ENVIRONMENT], parent)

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
        # A ledger without a runner identity on every node (the owner records it
        # only when known): the owner refuses to infer occupancy.
        anonymous = copy.deepcopy(self.ledger)
        for node in anonymous["nodes"]:
            node.pop("runner_id", None)
        self.assertIsNone(measure_run("cold", anonymous)["runner_occupancy_seconds"])
        partial = copy.deepcopy(self.ledger)
        for node in partial["nodes"]:
            node["runner_id"] = "runner-a"
        partial["nodes"][-1].pop("runner_id")
        self.assertIsNone(measure_run("cold", partial)["runner_occupancy_seconds"])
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

    def gate(self, observer, **changes):
        values = dict(
            tier="local",
            action="test",
            platform=None,
            node_id="n0001",
            started_at="2026-11-30T10:00:00+00:00",
            finished_at="2026-11-30T10:01:00+00:00",
            outcome="passed",
            interval_kind="gate-call",
        )
        values.update(changes)
        observer.on_gate(**values)

    def test_the_published_protocol_is_recorded_exactly(self):
        observer = QualificationObserver()
        observer.on_plan(self.real_plan())
        self.gate(observer)
        self.gate(
            observer,
            tier="ci",
            action="ci",
            platform="linux",
            node_id=None,
            interval_kind="ci-wait",
        )
        observer.on_complete(outcome="passed", observer_errors=())
        report = observer.report()
        self.assertEqual(report["status"], "observed", report)
        self.assertEqual([gate["status"] for gate in report["gates"]], ["observed"] * 2)
        # The CI wait is reported as a wait, never as a job lease.
        self.assertEqual(len(report["ci_wait_intervals"]), 1)
        measured = measure_run(
            "fresh-release", _recorded_ledger("pass"), observer=observer
        )
        self.assertEqual(measured["qualification"], report)
        self.assertEqual(measured["ci_job_lease"]["leases"], [])

    def test_every_observer_error_or_gap_is_unknown(self):
        def observed(errors=(), complete=True, **gate):
            observer = QualificationObserver()
            observer.on_plan(self.real_plan())
            self.gate(observer, **gate)
            observer.qualification_observer_errors = tuple(errors)
            if complete:
                observer.on_complete(outcome="passed", observer_errors=tuple(errors))
            return observer.report()

        gate_error = {
            "method": "on_gate",
            "tier": "worker",
            "action": "test",
            "platform": "freebsd",
            "error": "TypeError",
        }
        report = observed([gate_error])
        self.assertEqual(report["status"], "unknown")
        self.assertEqual(report["gates"][-1]["status"], "unknown")
        self.assertEqual(report["gates"][0]["status"], "observed")
        matched = observed([{**gate_error, "tier": "local", "platform": None}])
        self.assertEqual(matched["gates"][0]["status"], "unknown")
        run_error = observed([{"method": "on_plan", "error": "TypeError"}])
        self.assertIn("observer_error:on_plan", run_error["reasons"])
        self.assertIn("completion_not_observed", observed(complete=False)["reasons"])
        self.assertEqual(observed(interval_kind="ci-wait")["status"], "unknown")
        self.assertEqual(observed(outcome="maybe")["status"], "unknown")

    def test_signature_matches_the_owners_published_protocol(self):
        import inspect

        from literate_ai import project_releases

        owner = getattr(project_releases, "QualificationObserver", None)
        if owner is None:
            self.skipTest("Unsupported: owner route 1 is not on this base")
        for name in ("on_plan", "on_gate", "on_complete"):
            self.assertEqual(
                [
                    (item.name, item.kind)
                    for item in inspect.signature(
                        getattr(owner, name)
                    ).parameters.values()
                ],
                [
                    (item.name, item.kind)
                    for item in inspect.signature(
                        getattr(QualificationObserver, name)
                    ).parameters.values()
                ],
                name,
            )

    def test_comparison_stays_open_while_anything_is_unknown(self):
        ledger = _recorded_ledger("pass")
        compared = compare_runs(
            measure_run("baseline", ledger),
            measure_run("cold", ledger),
            measure_run("warm", ledger),
        )
        result = compared["reductions"]["warm_vs_baseline_runner_occupancy"]
        self.assertEqual((result["status"], result["value"]), ("unknown", None))
        self.assertIn("first.missing_identity", result["reasons"])
        self.assertEqual(compared["acceptance"], "open")
        self.assertEqual(compared["integration"], "open")


def _identity(role, **changes):
    values = dict(
        role=role,
        candidate_head="a" * 40,
        pipeline_identity="sha256:" + "1" * 64,
        test_policy_identity="sha256:" + "2" * 64,
        scope_identity="sha256:" + "3" * 64,
        cells=("linux/conformance/g0", "macos/qualification/g1"),
        plan_identity="sha256:" + "4" * 64,
    )
    values.update(changes)
    return RunIdentity(**values)


def _wired():
    log = InterventionLog(("a",), wired=frozenset({"a"}))
    return log


def _identified(ledger):
    identified = copy.deepcopy(ledger)
    for node in identified["nodes"]:
        node["runner_id"] = "runner-a"
    return identified


class ComparabilityTests(unittest.TestCase):
    """Codex: never compare a full-matrix run with a smaller, unrelated one."""

    @classmethod
    def setUpClass(cls):
        cls.baseline_ledger = _identified(
            _recorded_ledger("import time; time.sleep(0.2)")
        )
        cls.cold_ledger = _identified(_recorded_ledger("import time; time.sleep(0.3)"))
        cls.warm_ledger = _identified(_recorded_ledger("import time; time.sleep(0.02)"))

    def compare(self, baseline_identity, warm_identity, *, warm_ledger=None):
        baseline = measure_run(
            "baseline",
            self.baseline_ledger,
            interventions=_wired(),
            identity=baseline_identity,
        )
        cold = measure_run(
            "cold", self.cold_ledger, interventions=_wired(), identity=_identity("cold")
        )
        warm = measure_run(
            "warm",
            warm_ledger or self.warm_ledger,
            interventions=_wired(),
            identity=warm_identity,
        )
        return compare_runs(baseline, cold, warm)["reductions"]

    def run_pair(self, baseline_identity, warm_identity, *, warm_ledger=None):
        return self.compare(baseline_identity, warm_identity, warm_ledger=warm_ledger)[
            "warm_vs_baseline_runner_occupancy"
        ]

    def test_both_qualified_runs_are_compared_with_the_canonical_baseline(self):
        reductions = self.compare(_identity("baseline"), _identity("warm"))
        cold = reductions["cold_vs_baseline_runner_occupancy"]
        warm = reductions["warm_vs_baseline_runner_occupancy"]
        self.assertEqual(
            (cold["status"], warm["status"]), ("measured", "measured"), reductions
        )
        # A costlier mediated cold path is a negative reduction against the
        # uncached baseline, never a benefit; warm is never compared to cold.
        self.assertLess(cold["value"], 0)
        self.assertGreater(warm["value"], 0)
        self.assertNotIn("warm_vs_cold_runner_occupancy", reductions)
        # The reductions are against the baseline's own measured occupancy.
        base = measure_run("baseline", self.baseline_ledger)["runner_occupancy_seconds"]
        warm_seconds = measure_run("warm", self.warm_ledger)["runner_occupancy_seconds"]
        cold_seconds = measure_run("cold", self.cold_ledger)["runner_occupancy_seconds"]
        self.assertAlmostEqual(warm["value"], 1 - warm_seconds / base)
        self.assertAlmostEqual(cold["value"], 1 - cold_seconds / base)

    def fresh(self, observer):
        from literate_ai.release_qualification import plan_qualification

        _, policy = load_release_policy(ROOT)
        observer.on_plan(
            plan_qualification(
                policy.qualification, host=("linux", "aarch64"), workers=()
            )
        )
        fields = dict(
            tier="local",
            action="test",
            platform=None,
            node_id="n0001",
            started_at="2026-11-30T10:00:00+00:00",
            finished_at="2026-11-30T10:01:00+00:00",
            outcome="passed",
            interval_kind="gate-call",
        )
        observer.on_gate(**fields)
        return measure_run(
            "fresh-release",
            self.cold_ledger,
            interventions=_wired(),
            identity=_identity("fresh-release"),
            observer=observer,
        )

    def test_observer_errors_make_the_fresh_comparison_itself_unknown(self):
        """Codex counterexample: a failed on_gate left fresh_release measured."""
        baseline = measure_run(
            "baseline",
            self.baseline_ledger,
            interventions=_wired(),
            identity=_identity("baseline"),
        )
        cold = measure_run(
            "cold", self.cold_ledger, interventions=_wired(), identity=_identity("cold")
        )
        warm = measure_run(
            "warm", self.warm_ledger, interventions=_wired(), identity=_identity("warm")
        )
        complete = QualificationObserver()
        fresh = self.fresh(complete)
        complete.on_complete(outcome="passed", observer_errors=())
        fresh = {**fresh, "qualification": complete.report()}
        result = compare_runs(baseline, cold, warm, fresh)["fresh_release"]
        self.assertEqual((result["status"], result["reasons"]), ("measured", []))
        errors = (
            {
                "method": "on_gate",
                "tier": "worker",
                "action": "test",
                "platform": "freebsd",
                "error": "TypeError",
            },
        )
        failing = QualificationObserver()
        fresh = self.fresh(failing)
        failing.qualification_observer_errors = errors
        failing.on_complete(outcome="passed", observer_errors=errors)
        fresh = {**fresh, "qualification": failing.report()}
        result = compare_runs(baseline, cold, warm, fresh)["fresh_release"]
        self.assertEqual(result["status"], "unknown")
        self.assertIn("fresh.qualification_unknown", result["reasons"])
        self.assertIn(
            "fresh.qualification.gate_unknown:worker/test/freebsd", result["reasons"]
        )
        self.assertEqual(
            result["diagnostics"]["qualification"]["gates"][0]["status"], "observed"
        )
        incomplete = QualificationObserver()
        fresh = self.fresh(incomplete)
        result = compare_runs(
            baseline, cold, warm, {**fresh, "qualification": incomplete.report()}
        )["fresh_release"]
        self.assertIn("fresh.qualification.completion_not_observed", result["reasons"])

    def test_the_baseline_slot_takes_only_a_baseline_run(self):
        cold_as_baseline = measure_run(
            "cold", self.cold_ledger, interventions=_wired(), identity=_identity("cold")
        )
        warm = measure_run(
            "warm", self.warm_ledger, interventions=_wired(), identity=_identity("warm")
        )
        result = compare_runs(cold_as_baseline, cold_as_baseline, warm)["reductions"][
            "warm_vs_baseline_runner_occupancy"
        ]
        self.assertEqual(result["status"], "unknown")
        self.assertIn("first.role_mismatch", result["reasons"])

    def test_a_compatible_pair_yields_a_number(self):
        result = self.run_pair(_identity("baseline"), _identity("warm"))
        self.assertEqual(result["status"], "measured", result["reasons"])
        self.assertGreater(result["value"], 0)

    def test_mismatched_identities_are_unknown_with_reasons(self):
        for field, value in (
            ("candidate_head", "b" * 40),
            ("pipeline_identity", "sha256:" + "9" * 64),
            ("test_policy_identity", "sha256:" + "9" * 64),
            ("scope_identity", "sha256:" + "9" * 64),
            ("cells", ("linux/conformance/g0",)),
            ("plan_identity", "sha256:" + "9" * 64),
        ):
            with self.subTest(field=field):
                result = self.run_pair(
                    _identity("baseline"), _identity("warm", **{field: value})
                )
                self.assertEqual((result["status"], result["value"]), ("unknown", None))
                self.assertIn(f"identity_mismatch.{field}", result["reasons"])
        # A run of another role in the warm slot.
        result = self.run_pair(_identity("baseline"), _identity("cold"))
        self.assertIn("second.identity_role_mismatch", result["reasons"])

    def test_missing_identity_is_unknown(self):
        result = self.run_pair(_identity("baseline"), None)
        self.assertIn("second.missing_identity", result["reasons"])
        result = self.run_pair(
            _identity("baseline"), _identity("warm", plan_identity="")
        )
        self.assertIn("second.missing_plan_identity", result["reasons"])
        self.assertIsNone(result["value"])

    def test_ambiguous_timing_is_unknown(self):
        ambiguous = copy.deepcopy(self.warm_ledger)
        ambiguous["nodes"].append(copy.deepcopy(ambiguous["nodes"][0]))
        result = self.run_pair(
            _identity("baseline"), _identity("warm"), warm_ledger=ambiguous
        )
        self.assertEqual(result["status"], "unknown")
        self.assertIn("second.timing_ambiguous", result["reasons"])


if __name__ == "__main__":
    unittest.main()


class OwnerRouteDriveTests(unittest.TestCase):
    """This observer through the owner's REAL hook (route 1), where it exists.

    Uses the owner's own bounded harness: the real planner and the real local
    gate subprocess of a fixture project, labelled worker and CI doubles. Nothing
    dispatches to a real host worker or CI. Skips where route 1 is absent.
    """

    @classmethod
    def setUpClass(cls):
        try:
            from tests.critical import test_row9_owner_routes as routes
        except ImportError:
            raise unittest.SkipTest(
                "Unsupported: owner route 1 is not on this base"
            ) from None
        cls.routes = routes

    def harness(self):
        harness = self.routes.QualificationObserverTests(
            "test_observer_receives_the_real_plan_and_every_gate"
        )
        harness.setUp()
        self.addCleanup(harness.doCleanups)
        return harness

    def drive(self, observer, *, worker_outcome="pass", ci=False):
        harness = self.harness()
        with tempfile.TemporaryDirectory() as temporary:
            root = harness.project(temporary, worker_outcome=worker_outcome)
            if ci:
                path = root / "literate.release.json"
                policy = json.loads(path.read_text())
                policy["qualification"]["ci"] = {"platforms": ["linux"]}
                harness.write_record(path, policy)
                harness.git(root, "commit", "-am", "CI platform")
            try:
                harness.qualify(root, observer=observer)
            except self.routes.ProjectReleaseError as exc:
                return exc
        return None

    def test_every_gate_is_observed_through_the_real_hook(self):
        observer = QualificationObserver()
        self.assertIsNone(self.drive(observer))
        report = observer.report()
        self.assertEqual(report["status"], "observed", report)
        self.assertEqual(report["observer_errors"], [])
        self.assertEqual(report["outcome"], "passed")
        self.assertEqual(
            sorted((g["tier"], g["action"], g["platform"]) for g in report["gates"]),
            [
                ("local", "build", None),
                ("local", "test", None),
                ("worker", "build", "linux"),
                ("worker", "test", "linux"),
            ],
        )
        self.assertEqual(report["ci_wait_intervals"], [])

    def test_ci_wait_is_reported_as_a_wait(self):
        observer = QualificationObserver()
        self.drive(observer, worker_outcome="release.worker_unreachable", ci=True)
        report = observer.report()
        self.assertEqual(len(report["ci_wait_intervals"]), 1)
        ci = [g for g in report["gates"] if g["tier"] == "ci"]
        self.assertEqual([g["interval_kind"] for g in ci], ["ci-wait"])
        self.assertIn("unavailable", {g["outcome"] for g in report["gates"]})

    def test_a_failing_callback_makes_its_gates_unknown(self):
        class Failing(QualificationObserver):
            def on_gate(self, **fields):
                if fields["tier"] == "worker":
                    raise RuntimeError("row9 control")
                super().on_gate(**fields)

        observer = Failing()
        self.drive(observer)
        report = observer.report()
        self.assertEqual(report["status"], "unknown")
        statuses = {(g["tier"], g["action"]): g["status"] for g in report["gates"]}
        self.assertEqual(statuses[("local", "build")], "observed")
        self.assertEqual(statuses[("worker", "build")], "unknown")
        self.assertEqual(statuses[("worker", "test")], "unknown")
        self.assertEqual(len(observer.qualification_observer_errors), 2)

    def test_a_failed_qualification_is_observed_as_failed(self):
        observer = QualificationObserver()
        raised = self.drive(observer, worker_outcome="release.gate_failed")
        self.assertEqual(raised.code, "release.gate_failed")
        self.assertEqual(observer.report()["outcome"], "failed")

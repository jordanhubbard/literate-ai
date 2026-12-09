"""Row 9 owner routes 1-3: the qualification observer, ledger runner_id, interventions.

Bounded controls only. The qualification controls run the REAL planner and the
real local gate subprocess of a fixture project; the worker and CI tiers are the
same labelled doubles the release tests use. Nothing dispatches to a real host
worker or CI.
"""

from __future__ import annotations

import contextvars
import json
import subprocess
import sys
import tempfile
import threading
import unittest
from datetime import datetime
from pathlib import Path
from types import SimpleNamespace
from unittest import mock
from unittest.mock import patch

import literate_ai.project_releases as project_releases
from literate_ai import intervention_points as interventions
from literate_ai.evidence_ledger import open_run, record_subprocess
from literate_ai.evidence_timing import summarize_timing
from literate_ai.project_releases import ProjectReleaseError, qualify_release
from literate_ai.release_qualification import QualificationPlan
from tests.e2e import test_project_releases as _releases

GREEN_CI = ({"argv": ["ci"], "exit_status": 0}, {"kind": "github", "run_id": 7})
WORKERS = (
    SimpleNamespace(
        worker_id="linux-worker",
        requirements=SimpleNamespace(os_family="linux", cpu_architecture=None),
    ),
)


class RecordingObserver:
    def __init__(self, *, fail: bool = False) -> None:
        self.fail = fail
        self.plans: list[object] = []
        self.gates: list[dict[str, object]] = []
        self.complete: list[dict[str, object]] = []

    def on_plan(self, plan) -> None:
        self.plans.append(plan)
        if self.fail:
            raise RuntimeError("observer plan failure")

    def on_gate(self, **fields) -> None:
        self.gates.append(fields)
        if self.fail:
            raise RuntimeError("observer gate failure")

    def on_complete(self, **fields) -> None:
        self.complete.append(fields)


class QualificationObserverTests(unittest.TestCase):
    """Route 1: ``qualify_release(..., observer=...)`` records and never steers."""

    setUp = _releases.ProjectReleaseTests.setUp
    git = _releases.ProjectReleaseTests.git
    write_policy = _releases.ProjectReleaseTests.write_policy
    initialize = _releases.ProjectReleaseTests.initialize
    write_record = staticmethod(
        _releases.ProjectReleaseTests.__dict__["write_record"].__func__
    )

    def project(self, temporary: str, worker_outcome: str = "pass") -> Path:
        root, _ = self.initialize(Path(temporary))
        policy = json.loads((root / "literate.release.json").read_text())
        gate = policy["gate"]["argv"]
        policy["qualification"] = {
            "platforms": ["macos", "linux"],
            "actions": [
                {"name": "build", "argv": gate},
                {"name": "test", "argv": gate},
            ],
            "ci": {},
        }
        self.write_record(root / "literate.release.json", policy)
        self.git(root, "commit", "-am", "Declare qualification")
        self.worker_outcome = worker_outcome
        return root

    def worker_gate(self, _root, _policy, _snapshot, selected, **options):
        if self.worker_outcome != "pass":
            raise ProjectReleaseError(self.worker_outcome, "worker outcome")
        return {
            "worker_id": selected.worker_id,
            "evidence_node_id": "worker-node",
            "gate": {
                "argv": list(options["argv"]),
                "exit_status": 0,
                "stdout_digest": "sha256:" + "0" * 64,
                "stderr_digest": "sha256:" + "0" * 64,
            },
        }

    def qualify(self, root: Path, **observer):
        return self.with_doubles(
            root,
            lambda: qualify_release(root, output=root / "_build/q.json", **observer),
        )

    # The ONLY fields excluded from equivalence, by name: an observed run
    # records its gates in a real ledger, so its evidence node identities (and
    # the digest over them, and the record identity derived from both) differ
    # from an unobserved run's. The CLI's JSON envelope also names its
    # evidence root and timing.
    NONDETERMINISTIC = (
        "identity",
        "gate.stderr_digest",
        "runs[].evidence_node_id",
    )

    @classmethod
    def normalized(cls, record: dict[str, object]) -> dict[str, object]:
        record = json.loads(json.dumps(record))
        record.pop("identity", None)
        record["gate"].pop("stderr_digest", None)
        for item in record.get("runs", []):
            item.pop("evidence_node_id", None)
        return record

    @staticmethod
    def cli_stdout(result: dict[str, object]) -> str:
        """The CLI's exact ``--json`` stdout for ``release qualify``.

        The front door validates a literate project manifest before dispatch,
        which this release fixture is not, so the result is rendered through
        the CLI's own success-envelope renderer (``dispatch._json_text``).
        """
        from literate_ai.cli.dispatch import _json_text
        from literate_ai.cli.errors import CLI_RESULT_SCHEMA

        return _json_text(
            {
                "schema": CLI_RESULT_SCHEMA,
                "ok": True,
                "command": "release.qualify",
                "result": result,
            }
        )

    def with_doubles(self, root: Path, action):
        with (
            patch(
                "literate_ai.project_releases.discover_project",
                return_value=SimpleNamespace(
                    root=root, definition=SimpleNamespace(framework_directory=None)
                ),
            ),
            patch.object(
                project_releases, "_host_platform", return_value=("macos", "arm64")
            ),
            patch.object(
                project_releases, "_qualification_workers", return_value=(WORKERS, ())
            ),
            patch.object(
                project_releases, "_run_release_gate_on_one_worker", self.worker_gate
            ),
            patch.object(
                project_releases,
                "_run_release_gate_via_github",
                mock.Mock(return_value=GREEN_CI),
            ),
        ):
            return action()

    def test_observer_receives_the_real_plan_and_every_gate(self) -> None:
        from literate_ai.evidence_ledger import latest_run

        with tempfile.TemporaryDirectory() as temporary:
            root = self.project(temporary)
            observer = RecordingObserver()
            record = self.qualify(root, observer=observer)
            ledger = {
                node["node_id"]: node for node in latest_run(root).reduced()["nodes"]
            }
        (plan,) = observer.plans
        self.assertIs(type(plan), QualificationPlan)
        self.assertEqual(plan.local, ("macos",))
        self.assertEqual(dict(plan.workers), {"linux": ("linux-worker",)})
        gates = sorted(
            (item["tier"], item["action"], item["platform"], item["outcome"])
            for item in observer.gates
        )
        self.assertEqual(
            gates,
            [
                ("local", "build", None, "passed"),
                ("local", "test", None, "passed"),
                ("worker", "build", "linux", "passed"),
                ("worker", "test", "linux", "passed"),
            ],
        )
        for item in observer.gates:
            self.assertEqual(item["interval_kind"], "gate-call")
            for name in ("started_at", "finished_at"):
                self.assertIsNotNone(datetime.fromisoformat(item[name]).tzinfo)
            self.assertLessEqual(item["started_at"], item["finished_at"])
        # Every LOCAL gate's node is a real, non-None node of the recorded
        # ledger: the gate's own path, passed, with a runner identity, and
        # the same node the qualification record names.
        for item in observer.gates:
            if item["tier"] != "local":
                continue
            self.assertIsNotNone(item["node_id"])
            node = ledger[item["node_id"]]
            self.assertEqual(
                node["path"], f"release/qualification/local/{item['action']}"
            )
            self.assertEqual(node["state"], "passed")
            self.assertIn("runner_id", node)
            self.assertIn(
                item["node_id"],
                {run["evidence_node_id"] for run in record["runs"]},
            )
        self.assertEqual(
            observer.complete, [{"outcome": "passed", "observer_errors": ()}]
        )
        self.assertEqual(observer.qualification_observer_errors, ())

    def test_ci_reports_a_wait_interval_not_a_lease(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = self.project(temporary, worker_outcome="release.worker_unreachable")
            policy = json.loads((root / "literate.release.json").read_text())
            policy["qualification"]["ci"] = {"platforms": ["linux"]}
            self.write_record(root / "literate.release.json", policy)
            self.git(root, "commit", "-am", "CI platform")
            observer = RecordingObserver()
            self.qualify(root, observer=observer)
        ci = [item for item in observer.gates if item["tier"] == "ci"]
        self.assertEqual([item["platform"] for item in ci], ["linux"])
        self.assertEqual(ci[0]["interval_kind"], "ci-wait")
        self.assertIsNone(ci[0]["node_id"])
        self.assertIn(
            ("worker", "unavailable"),
            {(item["tier"], item["outcome"]) for item in observer.gates},
        )

    def test_no_passing_or_failing_observer_changes_the_result_or_cli_output(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = self.project(temporary)
            records, outputs, stdouts = {}, {}, {}
            for name, observer in (
                ("none", None),
                ("passing", RecordingObserver()),
                ("failing", RecordingObserver(fail=True)),
            ):
                extra = {} if observer is None else {"observer": observer}
                records[name] = self.normalized(self.qualify(root, **extra))
                outputs[name] = self.normalized(
                    json.loads((root / "_build/q.json").read_text())
                )
                stdouts[name] = self.cli_stdout(
                    self.normalized(self.qualify(root, **extra))
                )
                if observer is not None:
                    self.assertTrue(observer.complete)
        for name in ("passing", "failing"):
            with self.subTest(observer=name):
                self.assertEqual(records[name], records["none"])
                self.assertEqual(outputs[name], outputs["none"])
                self.assertEqual(stdouts[name], stdouts["none"])
        # The failing observer's errors were recorded, never raised: one plan
        # and four gate callbacks per qualification.
        self.assertEqual(len(observer.qualification_observer_errors), 5)

    def test_an_observer_error_never_masks_a_failed_gate(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = self.project(temporary, worker_outcome="release.gate_failed")
            observer = RecordingObserver(fail=True)
            with self.assertRaises(ProjectReleaseError) as raised:
                self.qualify(root, observer=observer)
        self.assertEqual(raised.exception.code, "release.gate_failed")
        self.assertTrue(
            any("observer errors" in note for note in raised.exception.__notes__)
        )
        self.assertEqual(observer.complete[0]["outcome"], "failed")
        self.assertTrue(observer.complete[0]["observer_errors"])
        self.assertIn(
            ("worker", "error"),
            {(item["tier"], item["outcome"]) for item in observer.gates},
        )

    def test_an_observer_without_on_complete_still_receives_its_errors(self) -> None:
        class Minimal:
            def on_plan(self, plan):
                raise ValueError("plan")

        with tempfile.TemporaryDirectory() as temporary:
            root = self.project(temporary)
            observer = Minimal()
            self.qualify(root, observer=observer)
        methods = [item["method"] for item in observer.qualification_observer_errors]
        self.assertEqual(methods.count("on_plan"), 1)
        self.assertEqual(methods.count("on_gate"), 4)


class LedgerRunnerIdentityTests(unittest.TestCase):
    """Route 2: ``runner_id`` on ledger nodes, present only when known."""

    def run_root(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        with patch.dict("os.environ", {"OBJ_DIR": "", "LITAI_EVIDENCE_RUN": ""}):
            run = open_run(Path(temporary.name), operation="row9-control")
        self.assertIsNotNone(run)
        return run

    def node(self, run, path, **options):
        with run.node(path, operation="control", **options):
            pass

    def nodes(self, run):
        return {node["path"]: node for node in run.reduced()["nodes"]}

    def test_runner_identity_comes_from_known_facts_only(self) -> None:
        run = self.run_root()
        clean = {"GITHUB_ACTIONS": "", "RUNNER_NAME": ""}
        with patch.dict("os.environ", clean):
            self.node(run, "worker", host={"kind": "ssh", "worker_id": "w1"})
            self.node(run, "explicit", runner_id="runner-7")
            self.node(run, "local")
            with patch("socket.gethostname", return_value=""):
                self.node(run, "unknown")
        with patch.dict("os.environ", {"GITHUB_ACTIONS": "true", "RUNNER_NAME": "r-1"}):
            self.node(run, "ci")
        nodes = self.nodes(run)
        self.assertEqual(nodes["worker"]["runner_id"], "worker:w1")
        self.assertEqual(nodes["explicit"]["runner_id"], "runner-7")
        self.assertEqual(nodes["ci"]["runner_id"], "ci:r-1")
        self.assertRegex(nodes["local"]["runner_id"], r"^host:sha256:[0-9a-f]{16}$")
        self.assertNotIn("runner_id", nodes["unknown"])

    def test_runner_seconds_stay_unknown_without_every_identity(self) -> None:
        run = self.run_root()
        record_subprocess(
            (sys.executable, "-c", "pass"),
            cwd=None,
            run=run,
            parent=None,
            path="steps/known",
            operation="release.step",
            tee=False,
        )
        run.close("passed")
        self.assertIsNotNone(summarize_timing(run.reduced())["runner_seconds"])
        with patch("socket.gethostname", return_value=""):
            self.node(run, "unknown")
        self.assertIsNone(summarize_timing(run.reduced())["runner_seconds"])


class _Log:
    """The row 9 InterventionLog coverage contract (labelled stand-in).

    ``row9_measurement`` lives on the G owner's branch; this reproduces its
    documented ``record``/``coverage`` shape so the owner route is exercised.
    """

    def __init__(self, *, fail: bool = False) -> None:
        self.events: list[dict[str, object]] = []
        self.fail = fail

    def record(self, point, *, at, kind, detail=""):
        if self.fail:
            raise OSError("sink unavailable")
        self.events.append({"point": point, "at": at, "kind": kind})

    def coverage(self):
        points = {}
        for point in interventions.INTERVENTION_POINTS:
            if point in interventions.WIRED_INTERVENTION_POINTS:
                count = sum(1 for event in self.events if event["point"] == point)
                points[point] = {"coverage": "wired", "count": count}
            else:
                points[point] = {"coverage": "unknown", "count": None}
        return {"points": points, "events": list(self.events)}


class InterventionPointTests(unittest.TestCase):
    """Route 3: wired points record; everything else is UNKNOWN, never zero."""

    def auth_required(self):
        from literate_ai.adapters.models.coding_cli import CodingCliError

        return CodingCliError("coding_cli.authentication_required", "log in")

    def test_wired_points_record_and_unwired_points_stay_unknown(self) -> None:
        from literate_ai.cli.release import _record_operator_approval

        log = _Log()
        with interventions.recording_interventions(log) as recording:
            self.auth_required()
            _record_operator_approval(
                SimpleNamespace(
                    release_command="publish",
                    authorize_external_write=True,
                    break_glass_reason=None,
                )
            )
        self.assertEqual(
            [(item["point"], item["kind"]) for item in log.events],
            [
                ("provider.coding-cli-auth", "authentication-required"),
                ("operator.release-approval", "authorize-external-write"),
            ],
        )
        for event in log.events:
            self.assertIsNotNone(datetime.fromisoformat(event["at"]).tzinfo)
        coverage = recording.coverage(log.coverage())
        for point in (
            "provider.ci-dispatch",
            "operator.rerun-or-retry",
            "operator.manual-repair",
        ):
            self.assertEqual(coverage["points"][point]["count"], None)
        self.assertEqual(coverage["points"]["provider.coding-cli-auth"]["count"], 1)
        self.assertIsNone(coverage["total_observed"])
        with self.assertRaises(ValueError):
            interventions.record_intervention("operator.manual-repair", kind="x")

    def test_an_empty_log_is_never_an_observed_zero(self) -> None:
        log = _Log()
        with interventions.recording_interventions(log) as recording:
            pass
        coverage = recording.coverage(log.coverage())
        self.assertIsNone(coverage["total_observed"])
        self.assertEqual(coverage["points"]["provider.coding-cli-auth"]["count"], 0)

    def test_a_sink_error_makes_its_point_unknown(self) -> None:
        log = _Log(fail=True)
        with interventions.recording_interventions(log) as recording:
            error = self.auth_required()
        self.assertEqual(error.code, "coding_cli.authentication_required")
        coverage = recording.coverage(log.coverage())
        point = coverage["points"]["provider.coding-cli-auth"]
        self.assertEqual((point["coverage"], point["count"]), ("unknown", None))
        self.assertIn("sink failed", point["reason"])
        self.assertTrue(coverage["sink_errors"])

    def test_activity_outside_the_recording_scope_is_unknown(self) -> None:
        # A plain thread does not see the recording: its point becomes UNKNOWN.
        log = _Log()
        with interventions.recording_interventions(log) as recording:
            thread = threading.Thread(target=self.auth_required)
            thread.start()
            thread.join()
        point = recording.coverage(log.coverage())["points"]["provider.coding-cli-auth"]
        self.assertEqual(point["count"], None)
        self.assertEqual(log.events, [])
        # A thread entered through copy_context is inside the scope: counted.
        log = _Log()
        with interventions.recording_interventions(log) as recording:
            thread = threading.Thread(
                target=contextvars.copy_context().run, args=(self.auth_required,)
            )
            thread.start()
            thread.join()
        point = recording.coverage(log.coverage())["points"]["provider.coding-cli-auth"]
        self.assertEqual(point["count"], 1)
        # Any child process during the recording: every point UNKNOWN.
        log = _Log()
        with interventions.recording_interventions(log) as recording:
            subprocess.run((sys.executable, "-c", "pass"), check=True)
        coverage = recording.coverage(log.coverage())
        self.assertEqual(
            coverage["unknown_points"], list(interventions.INTERVENTION_POINTS)
        )
        self.assertIsNone(coverage["total_observed"])

    def test_no_recording_changes_nothing(self) -> None:
        error = self.auth_required()
        self.assertEqual(error.code, "coding_cli.authentication_required")

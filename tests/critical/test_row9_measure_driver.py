"""Bounded controls for the row 9 measurement driver's metadata and reports.

No workload runs: every control uses a fixture git repository, the
repository's real CI profile classifier, recorded run fixtures, or the
driver's refusals. The driver lives in ``scripts/`` (outside ``src/``).
"""

from __future__ import annotations

import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

REPOSITORY = Path(__file__).resolve().parents[2]
_SPEC = importlib.util.spec_from_file_location(
    "litai_row9_measure", REPOSITORY / "scripts" / "row9_measure.py"
)
driver = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(driver)

from literate_ai.row9_measurement import (  # noqa: E402
    InterventionLog,
    QualificationObserver,
    RunIdentity,
    compare_runs,
    measure_run,
)

_FIXTURE_FILES = (
    ".gitignore",
    ".github/workflows/ci.yml",
    ".github/ci-matrix.json",
    "scripts/select_ci_profile.py",
    "Makefile",
    "scripts/litai_step.py",
    "scripts/run_checkpointed_gates.py",
    "scripts/run_checkpointed_unittests.py",
)


def _git(repo: Path, *args: str) -> str:
    return subprocess.run(
        ("git", "-C", str(repo), *args),
        check=True,
        capture_output=True,
        text=True,
        env={
            **os.environ,
            "GIT_AUTHOR_NAME": "fixture",
            "GIT_AUTHOR_EMAIL": "fixture@example.invalid",
            "GIT_COMMITTER_NAME": "fixture",
            "GIT_COMMITTER_EMAIL": "fixture@example.invalid",
        },
    ).stdout.strip()


class _FixtureRepository(unittest.TestCase):
    """A git repository holding the real pipeline sources: base, then a docs PR."""

    def setUp(self) -> None:
        self.repo = Path(tempfile.mkdtemp(prefix="litai-row9-driver-"))
        self.addCleanup(shutil.rmtree, self.repo, True)
        _git(self.repo, "init", "-q", "-b", "main")
        for relative in _FIXTURE_FILES:
            target = self.repo / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(REPOSITORY / relative, target)
        (self.repo / "tests").mkdir()
        (self.repo / "tests" / "test_example.py").write_text("pass\n")
        (self.repo / "docs").mkdir()
        (self.repo / "docs" / "README.md").write_text("base\n")
        _git(self.repo, "add", "-A")
        _git(self.repo, "commit", "-q", "-m", "base")
        self.base = _git(self.repo, "rev-parse", "HEAD")
        (self.repo / "docs" / "README.md").write_text("changed\n")
        _git(self.repo, "commit", "-q", "-am", "docs change")
        self.head = _git(self.repo, "rev-parse", "HEAD")
        _git(self.repo, "tag", "frozen", self.head)

    def plan(self, **changes):
        values = {
            "candidate": self.head,
            "frozen_ref": "frozen",
            "event": "pull_request",
            "base_ref": "main",
            "base_sha": self.base,
            "variables": {"LITAI_RECEIPT_EVIDENCE": "disabled"},
            **changes,
        }
        with patch.dict(os.environ, {}, clear=False):
            os.environ.pop("PYTHON", None)
            return driver.build_plan(self.repo, **values)


class RefusalTests(_FixtureRepository):
    def refused(self, code: str, call) -> None:
        with self.assertRaises(driver.DriverRefusal) as refusal:
            call()
        self.assertEqual(refusal.exception.code, code)

    def test_frozen_clean_candidate_refusals(self) -> None:
        self.refused("candidate_invalid", lambda: self.plan(candidate="abc"))
        self.refused("head_mismatch", lambda: self.plan(candidate=self.base))
        _git(self.repo, "tag", "-f", "frozen", self.base)
        self.refused("not_frozen", lambda: self.plan())
        _git(self.repo, "tag", "-f", "frozen", self.head)
        (self.repo / "untracked.txt").write_text("x")
        self.refused("dirty_tree", lambda: self.plan())

    def test_python_must_stay_unset(self) -> None:
        with patch.dict(os.environ, {"PYTHON": "python3"}):
            self.refused(
                "python_set",
                lambda: driver.build_plan(
                    self.repo,
                    candidate=self.head,
                    frozen_ref="frozen",
                    event="pull_request",
                    base_ref="main",
                    base_sha=self.base,
                ),
            )

    def test_run_refuses_before_any_workload(self) -> None:
        root = Path(tempfile.mkdtemp(prefix="litai-row9-run-"))
        self.addCleanup(shutil.rmtree, root, True)
        fresh = root / "obj-new"
        base = {
            "role": "baseline",
            "budget_seconds": 60.0,
            "obj_dir": fresh,
            "evidence_config": None,
            "isolated_root": None,
            "environment": {},
        }
        cases = (
            ("role_unknown", {"role": "lukewarm"}),
            ("python_set", {"environment": {"PYTHON": "python3"}}),
            ("budget_missing", {"budget_seconds": None}),
            ("budget_missing", {"budget_seconds": 0}),
            ("obj_dir_exists", {"obj_dir": root}),
            (
                "baseline_configured",
                {"evidence_config": root / "isolated" / "development-evidence.json"},
            ),
            (
                "foreign_evidence_config",
                {
                    "role": "cold",
                    "evidence_config": Path.home() / ".config" / "x.json",
                    "isolated_root": root / "isolated",
                },
            ),
            (
                "fresh-release_configured",
                {
                    "role": "fresh-release",
                    "evidence_config": root / "isolated" / "development-evidence.json",
                },
            ),
        )
        for code, changes in cases:
            with self.subTest(code=code, changes=sorted(changes)):
                self.refused(
                    code,
                    lambda changes=changes: driver.require_run_preconditions(
                        **{**base, **changes}
                    ),
                )
        self.assertFalse(fresh.exists())
        # No permanent refusal remains: a valid baseline passes the checks.
        driver.require_run_preconditions(**base)

    def test_run_cli_records_a_refusal_and_exits_2(self) -> None:
        out = Path(tempfile.mkdtemp(prefix="litai-row9-out-"))
        self.addCleanup(shutil.rmtree, out, True)
        code = driver.main(
            [
                "run",
                "--repo",
                str(self.repo),
                "--candidate",
                self.head,
                "--out",
                str(out),
                "--role",
                "baseline",
                "--scratch",
                str(out / "scratch"),
            ]
        )
        self.assertEqual(code, 2)
        report = json.loads((out / "run-baseline.json").read_text())
        self.assertEqual(report["schema"], driver.SCHEMA)
        self.assertIsNotNone(report["refusal"])
        self.assertIsNone(report["measurement"])


_STUB_RELEASE = """
import json, time
from pathlib import Path

class Plan:
    def to_dict(self):
        return {"local": ["unit"], "workers": {"windows": ["unit"]}}

def qualify(project, *, output, observer=None):
    mode = (Path(project) / "release-mode.txt").read_text().strip()
    observer.on_plan(Plan())
    if mode == "hang":
        time.sleep(600)
    observer.on_gate(tier="local", action="unit", platform=None, node_id=None,
                     started_at="2026-11-30T00:00:00+00:00",
                     finished_at="2026-11-30T00:00:01+00:00",
                     outcome="passed", interval_kind="gate-call")
    outcome = "unavailable" if mode == "unavailable" else "passed"
    observer.on_gate(tier="worker", action="unit", platform="windows", node_id=None,
                     started_at="2026-11-30T00:00:01+00:00",
                     finished_at="2026-11-30T00:00:02+00:00",
                     outcome=outcome, interval_kind="gate-call")
    observer.on_complete(outcome="passed", observer_errors=())
    return {}
"""


class RunExecutionTests(_FixtureRepository):
    """Fixture-only execution of the real run path: tiny commands, an owned
    stub orchestrator. No real gate, release or CI dispatch."""

    CELLS = ("cell-a", "cell-b")

    def setUp(self) -> None:
        super().setUp()
        self.scratch = Path(tempfile.mkdtemp(prefix="litai-row9-scratch-"))
        self.addCleanup(shutil.rmtree, self.scratch, True)
        self.addCleanup(
            lambda: subprocess.run(
                ("git", "-C", str(self.repo), "worktree", "prune"), check=False
            )
        )
        self.out = self.scratch / "out"
        self.plan_document = {
            "schema": driver.SCHEMA,
            "candidate": self.head,
            "frozen_ref": "frozen",
            "cells": list(self.CELLS),
            "release": {"plan_identity": None},
            "identities": {
                "pipeline_identity": "sha256:" + "1" * 64,
                "test_policy_identity": "sha256:" + "2" * 64,
                "scope_identity": "sha256:" + "3" * 64,
                "plan_identity": "sha256:" + "4" * 64,
            },
        }

    def commands(self, *, sleep_b: float = 0.0, fail_b: bool = False):
        code_b = f"import time; time.sleep({sleep_b}); raise SystemExit({int(fail_b)})"
        return [
            {"cell": "cell-a", "argv": [sys.executable, "-c", "print('a')"],
             "timeout_seconds": 30},
            {"cell": "cell-b", "argv": [sys.executable, "-c", code_b],
             "timeout_seconds": 30},
        ]

    def builder(self, *, config_root, state_root):
        path = config_root / "development-evidence.json"
        path.write_text(json.dumps({"enabled": True, "store_root": str(state_root)}))
        return path

    def role(self, role, **changes):
        values = dict(
            repo=self.repo,
            plan=self.plan_document,
            role=role,
            scratch=self.scratch,
            out=self.out,
            budget_seconds=60.0,
            commands=self.commands(),
            treatment_builder=self.builder,
        )
        values.update(changes)
        return driver.run_role(**values)

    def test_a_local_role_runs_owned_commands_into_one_ledger(self) -> None:
        report = self.role("baseline", commands=self.commands(fail_b=True))
        self.assertIsNone(report["treatment"])
        self.assertEqual([e["exit"] for e in report["exits"]], [0, 1])
        self.assertEqual(report["completeness"]["status"], "COMPLETE")
        measurement = report["measurement"]
        self.assertEqual(measurement["identity"]["role"], "baseline")
        nodes = [n for c in [measurement] for n in ()]
        del nodes
        self.assertIsNotNone(measurement["process_slot_seconds"])
        self.assertEqual(measurement["right_censored"]["count"], 0)
        # Every reaped child makes the intervention points UNKNOWN (route 3).
        self.assertIsNone(measurement["interventions"]["total_observed"])
        self.assertTrue((self.out / "run-baseline.json").is_file())
        tree = Path(report["tree"])
        self.assertEqual(_git(tree, "rev-parse", "HEAD"), self.head)

    def test_cold_and_warm_share_tree_and_treatment_with_fresh_obj_dirs(self) -> None:
        cold = self.role("cold")
        warm = self.role("warm")
        self.assertEqual(cold["tree"], warm["tree"])
        self.assertEqual(cold["treatment"], warm["treatment"])
        self.assertEqual(cold["treatment"]["kind"], "test-development-evidence")
        self.assertNotEqual(cold["obj_dir"], warm["obj_dir"])
        self.assertTrue(
            Path(cold["treatment"]["config_path"]).is_relative_to(self.scratch)
        )
        # A second cold, or a warm whose treatment changed, refuses.
        with self.assertRaises(driver.DriverRefusal) as again:
            self.role("cold")
        self.assertEqual(again.exception.code, "tree_exists")
        Path(cold["treatment"]["config_path"]).write_text("{}")
        with self.assertRaises(driver.DriverRefusal) as changed:
            self.role("warm")
        self.assertEqual(changed.exception.code, "treatment_changed")

    def test_warm_needs_colds_tree_and_cold_needs_a_builder(self) -> None:
        with self.assertRaises(driver.DriverRefusal) as missing:
            self.role("warm")
        self.assertEqual(missing.exception.code, "tree_missing")
        with self.assertRaises(driver.DriverRefusal) as builder:
            self.role("cold", treatment_builder=None)
        self.assertEqual(builder.exception.code, "treatment_builder_missing")

    def test_budget_kills_the_group_and_keeps_the_node_censored(self) -> None:
        marker = self.scratch / "grandchild.pid"
        hang = (
            "import subprocess, sys, time\n"
            "child = subprocess.Popen([sys.executable, '-c', "
            "'import time; time.sleep(600)'])\n"
            f"open({str(marker)!r}, 'w').write(str(child.pid))\n"
            "time.sleep(600)\n"
        )
        commands = [
            {"cell": "cell-a", "argv": [sys.executable, "-c", "print('a')"],
             "timeout_seconds": 30},
            {"cell": "cell-b", "argv": [sys.executable, "-c", hang],
             "timeout_seconds": 600},
        ]
        report = self.role("baseline", commands=commands, budget_seconds=3.0)
        self.assertTrue(report["budget_exceeded"])
        self.assertTrue(report["exits"][-1]["timed_out"])
        self.assertLess(report["exits"][-1]["exit"], 0)  # the real signal exit
        self.assertEqual(report["completeness"]["status"], "INCOMPLETE")
        self.assertIn("cell-b", report["completeness"]["missing"])
        self.assertEqual(report["measurement"]["right_censored"]["count"], 1)
        grandchild = int(marker.read_text())
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            try:
                os.kill(grandchild, 0)
            except ProcessLookupError:
                break
            time.sleep(0.1)
        else:
            self.fail("the owned process group survived the budget")

    def test_ci_jobs_must_belong_to_this_roles_own_run(self) -> None:
        old = [{"name": "Windows", "cell": "cell-b", "head_sha": self.head,
                "started_at": "2020-01-01T00:00:00+00:00",
                "completed_at": "2020-01-01T00:10:00+00:00", "id": 1,
                "conclusion": "success"}]
        with self.assertRaises(driver.DriverRefusal) as stale:
            self.role("baseline", commands=self.commands()[:1], ci_jobs=old)
        self.assertEqual(stale.exception.code, "ci_job_predates_role")

    def _stub(self, mode: str) -> list[str]:
        directory = self.scratch / "stub"
        directory.mkdir(exist_ok=True)
        (directory / "row9_stub_release.py").write_text(_STUB_RELEASE)
        self.mode = mode
        return [str(directory)]

    def release(self, mode: str, **changes):
        path = self._stub(mode)
        original = driver.prepare_tree

        def prepare(repo, tree, candidate, frozen_ref, *, create):
            original(repo, tree, candidate, frozen_ref, create=create)
            # The stub reads its mode from outside the tree's tracked files.
            (tree / "release-mode.txt").write_text(mode)
            info = tree / ".git"
            del info

        with patch.object(driver, "prepare_tree", prepare):
            return self.role(
                "fresh-release",
                commands=(),
                release_entry="row9_stub_release:qualify",
                release_pythonpath=path,
                **changes,
            )

    def test_fresh_release_runs_the_observed_orchestration_in_a_child(self) -> None:
        report = self.release("pass")
        self.assertEqual(report["completeness"]["status"], "COMPLETE")
        identity = report["measurement"]["identity"]
        self.assertEqual(
            identity["cells"], ["local:unit:local", "worker:unit:windows"]
        )
        self.assertEqual(
            identity["plan_identity"],
            driver.canonical_identity(
                {"local": ["unit"], "workers": {"windows": ["unit"]}}
            ).uri,
        )
        self.assertEqual(report["release"]["gates"][1]["interval_kind"], "gate-call")
        self.assertEqual(report["measurement"]["qualification"]["plan"]["local"], ["unit"])

    def test_fresh_release_incomplete_and_budget(self) -> None:
        unavailable = self.release("unavailable")
        self.assertEqual(unavailable["completeness"]["status"], "INCOMPLETE")
        self.assertIn(
            "gate_unavailable:worker:unit", unavailable["completeness"]["reasons"]
        )
        shutil.rmtree(self.scratch / "tree-fresh")
        subprocess.run(("git", "-C", str(self.repo), "worktree", "prune"), check=True)
        shutil.rmtree(self.scratch / "config-fresh-release")
        hung = self.release("hang", budget_seconds=3.0)
        self.assertTrue(hung["budget_exceeded"])
        self.assertEqual(hung["completeness"]["status"], "INCOMPLETE")
        self.assertIn("no_completion", hung["completeness"]["reasons"])


class PlanTests(_FixtureRepository):
    def test_plan_binds_the_real_classifier_and_every_required_cell(self) -> None:
        plan = self.plan()
        profile = plan["profile"]
        self.assertEqual(
            profile["inputs"],
            {
                "CI_EVENT": "pull_request",
                "CI_BASE_REF": "main",
                "CI_BASE_SHA": self.base,
                "CI_HEAD_SHA": self.head,
            },
        )
        self.assertEqual(set(profile["outputs"]), set(driver.CLASSIFIER_OUTPUTS))
        rows = profile["outputs"]["matrix"]["include"]
        self.assertTrue(rows)
        self.assertIn("ci.yml/profile", plan["cells"])
        for row in rows:
            self.assertIn(f"ci.yml/checks:{row['name']}", plan["cells"])
        self.assertEqual(plan["changed_paths"], ["docs/README.md"])
        self.assertTrue(plan["activation"]["ci.yml"]["active"])
        self.assertEqual(plan["release"], {"plan_identity": None, "status": "unbound"})
        identities = plan["identities"]
        self.assertEqual(identities["label"], "owner-derived")
        for key in (
            "pipeline_identity",
            "test_policy_identity",
            "scope_identity",
            "plan_identity",
        ):
            self.assertTrue(identities[key].startswith("sha256:"), key)
        self.assertEqual(plan["candidate"], self.head)
        self.assertTrue(plan["pending"])

    def test_identities_are_stable_and_follow_their_sources(self) -> None:
        first = self.plan()
        self.assertEqual(first, self.plan())
        matrix = self.repo / ".github" / "ci-matrix.json"
        matrix.write_text(matrix.read_text() + "\n")
        _git(self.repo, "commit", "-q", "-am", "matrix bytes")
        head = _git(self.repo, "rev-parse", "HEAD")
        _git(self.repo, "tag", "-f", "frozen", head)
        second = self.plan(candidate=head)
        self.assertNotEqual(
            first["identities"]["pipeline_identity"],
            second["identities"]["pipeline_identity"],
        )
        identity = driver.run_identity(second, "cold")
        self.assertEqual(identity.missing(), [])
        self.assertEqual(identity.candidate_head, head)
        self.assertEqual(list(identity.cells), second["cells"])

    FACTS = {
        "event": "pull_request",
        "same_repository": True,
        "run_cancelled": False,
        "needs_results": {"profile": "success"},
        "vars": {"LITAI_RECEIPT_EVIDENCE": "disabled"},
    }

    def cells(self, outputs, changed=("docs/README.md",), base="main", **facts):
        return driver.required_cells(
            self.repo,
            outputs,
            changed_paths=changed,
            base_branch=base,
            facts={**self.FACTS, **facts},
        )

    def _outputs(self, **changes) -> dict:
        outputs = {
            "matrix": {"include": [{"name": "Ubuntu"}, {"name": "Windows"}]},
            "freebsd_acl": True,
            "freebsd_sdk": False,
            "full_qualification": True,
            "schema_preflight": False,
        }
        outputs.update(changes)
        return {"outputs": outputs}

    def test_every_job_and_matrix_row_is_its_own_cell(self) -> None:
        """B: the static macOS matrix expands to every row, not one macro cell."""

        import yaml

        selected = driver.required_cells(
            self.repo,
            self._outputs(),
            changed_paths=("docs/README.md",),
            base_branch="main",
        )
        cells = selected["cells"]
        workflow = yaml.safe_load((self.repo / ".github/workflows/ci.yml").read_text())
        macos = workflow["jobs"]["macos-qualification"]["strategy"]["matrix"]
        names = [row["name"] for row in macos["include"]]
        self.assertGreater(len(names), 1)
        for name in names:
            self.assertIn(f"ci.yml/macos-qualification:{name}", cells)
        self.assertNotIn("ci.yml/macos-qualification", cells)
        self.assertIn("ci.yml/checks:Ubuntu", cells)
        self.assertIn("ci.yml/checks:Windows", cells)
        self.assertIn("ci.yml/freebsd-posix-acl", cells)
        self.assertNotIn("ci.yml/freebsd-native-sdk", cells)
        self.assertFalse(selected["activation"]["ci.yml"]["jobs"]["freebsd-native-sdk"])
        ordinary = driver.required_cells(
            self.repo,
            self._outputs(full_qualification=False),
            changed_paths=("docs/README.md",),
            base_branch="main",
        )["cells"]
        self.assertFalse(any("macos-qualification" in cell for cell in ordinary))

    def test_other_pull_request_workflows_follow_their_filters(self) -> None:
        pilot = self.repo / ".github/workflows/pilot.yml"
        pilot.write_text(
            "on:\n  pull_request:\n    branches: [main]\n"
            "    paths: ['src/literate_ai/release_ci_coverage.py', 'cov/**']\n"
            "jobs:\n"
            "  linux:\n"
            "    if: github.event.pull_request.head.repo.full_name"
            " == github.repository\n    runs-on: ubuntu-latest\n"
            "  publish:\n"
            "    if: github.event_name != 'pull_request' && github.ref"
            " == 'refs/heads/main'\n    runs-on: ubuntu-latest\n"
        )
        quiet = driver.required_cells(
            self.repo,
            self._outputs(),
            changed_paths=("docs/README.md",),
            base_branch="main",
        )
        self.assertFalse(quiet["activation"]["pilot.yml"]["active"])
        self.assertFalse(any(c.startswith("pilot.yml/") for c in quiet["cells"]))
        hit = driver.required_cells(
            self.repo,
            self._outputs(),
            changed_paths=("cov/a/b.json",),
            base_branch="main",
        )
        self.assertIn("pilot.yml/linux", hit["cells"])
        self.assertNotIn("pilot.yml/publish", hit["cells"])
        fork = driver.required_cells(
            self.repo,
            self._outputs(),
            changed_paths=("cov/x",),
            base_branch="main",
            same_repository=False,
        )
        self.assertNotIn("pilot.yml/linux", fork["cells"])
        other_base = driver.required_cells(
            self.repo,
            self._outputs(),
            changed_paths=("cov/x",),
            base_branch="release/1.4",
        )
        self.assertFalse(other_base["activation"]["pilot.yml"]["active"])

    def test_unsupported_conditions_and_matrices_are_refused(self) -> None:
        pilot = self.repo / ".github/workflows/pilot.yml"
        for code, body in (
            (
                "job_condition_unsupported",
                "jobs:\n  a:\n    if: always()\n    runs-on: x\n",
            ),
            (
                "matrix_shape_unsupported",
                "jobs:\n  a:\n    runs-on: x\n    strategy:\n"
                "      matrix:\n        os: [a, b]\n        include:\n"
                "          - os: c\n",
            ),
            (
                "matrix_row_unnamed",
                "jobs:\n  a:\n    runs-on: x\n    strategy:\n"
                "      matrix:\n        include:\n          - os: a\n",
            ),
        ):
            pilot.write_text("on: pull_request\n" + body)
            with (
                self.subTest(code=code),
                self.assertRaises(driver.DriverRefusal) as refusal,
            ):
                self.cells(self._outputs(), changed=())
            self.assertEqual(refusal.exception.code, code)


class CompletenessAndCompareTests(unittest.TestCase):
    CANDIDATE = "a" * 40
    CELLS = ("checks:Ubuntu", "checks:Windows", "profile")

    def test_every_cell_needs_this_roles_own_result(self) -> None:
        local = {"checks:Ubuntu": {"exit": 0}, "profile": {"exit": 0}}
        own = [
            {
                "name": "Windows",
                "cell": "checks:Windows",
                "head_sha": self.CANDIDATE,
                "conclusion": "success",
            }
        ]
        done = driver.completeness(self.CELLS, local, own, candidate=self.CANDIDATE)
        self.assertEqual(done["status"], "COMPLETE")
        missing = driver.completeness(self.CELLS, local, [], candidate=self.CANDIDATE)
        self.assertEqual(missing["missing"], ["checks:Windows"])
        self.assertEqual(missing["status"], "INCOMPLETE")
        historical = [dict(own[0], head_sha="b" * 40)]
        foreign = driver.completeness(
            self.CELLS, local, historical, candidate=self.CANDIDATE
        )
        self.assertEqual(foreign["status"], "INCOMPLETE")
        self.assertIn("ci_job_foreign_head:Windows", foreign["reasons"])
        running = [dict(own[0], conclusion=None)]
        self.assertEqual(
            driver.completeness(self.CELLS, local, running, candidate=self.CANDIDATE)[
                "status"
            ],
            "INCOMPLETE",
        )

    def _plan(self, release: str | None = None) -> dict:
        return {
            "candidate": self.CANDIDATE,
            "cells": list(self.CELLS),
            "release": {"plan_identity": release},
            "identities": {
                "pipeline_identity": "sha256:" + "1" * 64,
                "test_policy_identity": "sha256:" + "2" * 64,
                "scope_identity": "sha256:" + "3" * 64,
                "plan_identity": "sha256:" + "4" * 64,
            },
        }

    RELEASE_PLAN = "sha256:" + "5" * 64

    def _run(self, role: str, seconds: float, *, complete: bool = True) -> dict:
        ledger = {
            "run_id": f"run-{role}",
            "created_at": "2026-11-30T00:00:00+00:00",
            "closed_at": f"2026-11-30T00:00:{int(seconds):02d}+00:00",
            "nodes": [
                {
                    "node_id": "n1",
                    "path": "gate",
                    "operation": "release.step",
                    "runner_id": "host-a",
                    "started_at": "2026-11-30T00:00:00+00:00",
                    "ended_at": f"2026-11-30T00:00:{int(seconds):02d}+00:00",
                    "state": "passed",
                }
            ],
        }
        identity = driver.run_identity(self._plan(), role)
        observer = None
        if role == "fresh-release":
            # Its OWN release plan and cells, the same candidate (finding C).
            identity = RunIdentity(
                role=role,
                candidate_head=self.CANDIDATE,
                pipeline_identity=identity.pipeline_identity,
                test_policy_identity=identity.test_policy_identity,
                scope_identity="sha256:" + "6" * 64,
                cells=("linux:release", "windows:release"),
                plan_identity=self.RELEASE_PLAN,
            )
            observer = QualificationObserver()

            class _Plan:
                def to_dict(self):
                    return {"cells": ["linux:release", "windows:release"]}

            observer.on_plan(_Plan())
        measurement = measure_run(
            role,
            ledger,
            interventions=InterventionLog(()),
            identity=identity,
            observer=observer,
        )
        return {
            "schema": driver.SCHEMA,
            "document": "run",
            "role": role,
            "candidate": self.CANDIDATE,
            "measurement": measurement,
            "completeness": {
                "status": "COMPLETE" if complete else "INCOMPLETE",
                "missing": [] if complete else ["checks:Windows"],
            },
            "refusal": None,
        }

    def test_compare_embeds_compare_runs_verbatim(self) -> None:
        runs = {
            "baseline": self._run("baseline", 40),
            "cold": self._run("cold", 30),
            "warm": self._run("warm", 10),
        }
        report = driver.compare(self._plan(), runs)
        expected = compare_runs(
            runs["baseline"]["measurement"],
            runs["cold"]["measurement"],
            runs["warm"]["measurement"],
            None,
        )
        self.assertEqual(report["compare"], expected)
        self.assertEqual(
            report["compare"]["reductions"]["warm_vs_baseline_runner_occupancy"][
                "status"
            ],
            "measured",
        )
        self.assertEqual(report["diagnostics"], {})

    def test_an_incomplete_run_yields_no_number(self) -> None:
        """A (Codex's counterexample): incomplete scope must suppress the
        reduction itself, not only set an adjacent label."""

        runs = {
            "baseline": self._run("baseline", 40),
            "cold": self._run("cold", 30, complete=False),
            "warm": self._run("warm", 4, complete=False),
        }
        report = driver.compare(self._plan(), runs)
        reductions = report["compare"]["reductions"]
        for name in (
            "cold_vs_baseline_runner_occupancy",
            "warm_vs_baseline_runner_occupancy",
        ):
            self.assertEqual(reductions[name]["status"], "unknown", name)
            self.assertIsNone(reductions[name]["value"], name)
        self.assertIn("incomplete_scope", report["eligibility"]["warm"]["reasons"])
        # The raw intervals survive, as diagnostics only.
        self.assertEqual(
            report["diagnostics"]["warm"]["label"], "diagnostic only; not compared"
        )
        self.assertNotIn("baseline", report["diagnostics"])

    def test_foreign_candidate_or_pr_plan_is_never_compared(self) -> None:
        warm = dict(self._run("warm", 10), candidate="b" * 40)
        cold = self._run("cold", 30)
        cold["measurement"]["identity"]["cells"] = ["ci.yml/profile"]
        report = driver.compare(
            self._plan(),
            {"baseline": self._run("baseline", 40), "cold": cold, "warm": warm},
        )
        self.assertIn("candidate_mismatch", report["eligibility"]["warm"]["reasons"])
        self.assertIn("pr_plan_mismatch", report["eligibility"]["cold"]["reasons"])
        for reduction in report["compare"]["reductions"].values():
            self.assertIsNone(reduction["value"])

    def test_fresh_release_is_bound_to_its_own_release_plan(self) -> None:
        """C: the release keeps its own plan and cells; only the candidate and
        the bound release plan are required, never the PR cells."""

        runs = {
            "baseline": self._run("baseline", 40),
            "cold": self._run("cold", 30),
            "warm": self._run("warm", 10),
            "fresh-release": self._run("fresh-release", 50),
        }
        bound = driver.compare(self._plan(self.RELEASE_PLAN), runs)
        self.assertTrue(bound["eligibility"]["fresh-release"]["eligible"])
        self.assertEqual(bound["compare"]["fresh_release"]["status"], "measured")
        unbound = driver.compare(self._plan(None), runs)
        self.assertIn(
            "release_plan_unbound",
            unbound["eligibility"]["fresh-release"]["reasons"],
        )
        self.assertEqual(unbound["compare"]["fresh_release"]["status"], "unknown")
        other = driver.compare(self._plan("sha256:" + "7" * 64), runs)
        self.assertIn(
            "release_plan_mismatch",
            other["eligibility"]["fresh-release"]["reasons"],
        )
        # The PR roles are unaffected by the release binding.
        self.assertEqual(
            bound["compare"]["reductions"], unbound["compare"]["reductions"]
        )
        refused = driver.refusal_report(
            "fresh-release",
            self.CANDIDATE,
            driver.DriverRefusal("observer_hook_unavailable"),
        )
        report = driver.compare(
            self._plan(self.RELEASE_PLAN), {**runs, "fresh-release": refused}
        )
        self.assertEqual(report["compare"]["fresh_release"]["status"], "unknown")


class BoundaryTests(unittest.TestCase):
    def test_driver_loads_no_owner_module_and_lives_outside_src(self) -> None:
        script = str(REPOSITORY / "scripts" / "row9_measure.py")
        owners = ("development_evidence", "mediated_", "roadmap_unit", "native_med")
        code = (
            "import importlib.util, sys\n"
            f"spec = importlib.util.spec_from_file_location('d', {script!r})\n"
            "module = importlib.util.module_from_spec(spec)\n"
            "spec.loader.exec_module(module)\n"
            f"owners = {owners!r}\n"
            "print([m for m in sys.modules if any(t in m for t in owners)])\n"
        )
        result = subprocess.run(
            (sys.executable, "-c", code), capture_output=True, text=True, check=True
        )
        self.assertEqual(result.stdout.strip(), "[]")
        import re

        driver_name = re.compile(r"row9_measure(?!ment)")
        source = (REPOSITORY / "src").resolve()
        for path in source.rglob("*.py"):
            self.assertIsNone(
                driver_name.search(path.read_text(encoding="utf-8")), path
            )


if __name__ == "__main__":
    unittest.main()

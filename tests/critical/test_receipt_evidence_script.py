"""The inactive receipt-evidence script and its workflow wiring."""

from __future__ import annotations

import contextlib
import copy
import importlib.util
import io
import json
import shlex
import tempfile
import unittest
import zipfile
from pathlib import Path

import yaml

from literate_ai.application.receipt_evidence_matrix import (
    RECEIPT_EVIDENCE_COLLECTOR,
    _report_counts,
    _selection,
)

ROOT = Path(__file__).resolve().parents[2]
PATTERN = "test_receipt_evidence_steps.py"
ENABLED = {
    "LITAI_RECEIPT_EVIDENCE": "enabled",
    "GITHUB_REPOSITORY": "example/literate-ai",
    "GITHUB_RUN_ID": "901",
    "GITHUB_RUN_ATTEMPT": "1",
    "GITHUB_SHA": "a" * 40,
    "GITHUB_WORKFLOW_REF": "example/literate-ai/.github/workflows/ci.yml@refs/tags/v9",
    "GITHUB_WORKFLOW_SHA": "a" * 40,
}


def _script():
    spec = importlib.util.spec_from_file_location(
        "g56_receipt_evidence_script", ROOT / "scripts" / "receipt_evidence.py"
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


SCRIPT = _script()
WORKFLOW = yaml.safe_load(
    (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
)


def _run(argv, environ):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        status = SCRIPT.main(argv, environ)
    return status, out.getvalue(), err.getvalue()


def _one_row_workflow(root: Path, python="3.11", group=2, patterns=PATTERN) -> Path:
    workflow = copy.deepcopy(WORKFLOW)
    workflow["jobs"]["macos-qualification"]["strategy"]["matrix"]["include"] = [
        {
            "name": f"macos-latest / Python {python} (one)",
            "python": python,
            "group": group,
            "gates": "tests",
            "test_patterns": patterns,
        }
    ]
    path = root / "ci.yml"
    path.write_text(yaml.safe_dump(workflow), encoding="utf-8")
    return path


class InactiveTests(unittest.TestCase):
    def test_every_writing_subcommand_refuses_unless_enabled(self):
        with tempfile.TemporaryDirectory() as temporary:
            out = Path(temporary) / "out"
            for argv in (
                ["discover", "--python", "3.11", "--out", str(out)],
                ["discover-pytest", "--junit", "x.xml", "--out", str(out)],
                [
                    "collect",
                    *("--python", "3.11", "--group", "1", "--job", "j"),
                    *("--obj-dir", temporary, "--out", str(out / "job.zip")),
                ],
                ["sign"],
            ):
                for environ in ({}, {"LITAI_RECEIPT_EVIDENCE": "true"}):
                    with self.subTest(argv=argv[0], environ=environ):
                        status, _, err = _run(argv, environ)
                        self.assertEqual(status, 2)
                        self.assertIn("inactive", err)
            self.assertFalse(out.exists())

    def test_sign_refuses_even_when_enabled(self):
        status, _, err = _run(["sign"], ENABLED)
        self.assertEqual(status, 2)
        self.assertIn("no reviewed signer", err)

    def test_workflow_gates_every_receipt_evidence_step_on_the_unset_variable(self):
        jobs = WORKFLOW["jobs"]
        discovery = jobs["receipt-evidence-discovery-macos"]
        self.assertIn("vars.LITAI_RECEIPT_EVIDENCE == 'enabled'", discovery["if"])
        steps = jobs["macos-qualification"]["steps"]
        gated = [s for s in steps if "receipt" in str(s.get("name", "")).lower()]
        self.assertEqual(len(gated), 2)
        for step in gated:
            self.assertEqual(step["if"], "vars.LITAI_RECEIPT_EVIDENCE == 'enabled'")
        partition = next(
            s for s in steps if s.get("name") == "Run full macOS conformance partition"
        )
        self.assertEqual(
            partition["env"]["PYTHON_TEST_RELEASE_EVIDENCE"],
            "${{ vars.LITAI_RECEIPT_EVIDENCE == 'enabled' && '1' || '0' }}",
        )


class DerivationTests(unittest.TestCase):
    def test_steps_come_from_every_workflow_row_and_pattern(self):
        include = WORKFLOW["jobs"]["macos-qualification"]["strategy"]["matrix"][
            "include"
        ]
        for python in sorted({str(row["python"]) for row in include}):
            for row in SCRIPT.macos_rows(WORKFLOW, python):
                steps = SCRIPT.partition_steps(row)
                self.assertEqual(
                    [step["pattern"] for step in steps],
                    shlex.split(row["test_patterns"]),
                )
                for step in steps:
                    self.assertIn("PYTHON_TEST_RELEASE_EVIDENCE=1", step["invocation"])
        # Report paths are exactly what the partition step writes.
        partition = next(
            s
            for s in WORKFLOW["jobs"]["macos-qualification"]["steps"]
            if s.get("name") == "Run full macOS conformance partition"
        )
        self.assertIn(
            'PYTHON_TEST_REPORT="$PWD/_build/python-test-report-$index.json"',
            partition["run"],
        )

    def test_repeated_groups_or_missing_rows_refuse(self):
        workflow = copy.deepcopy(WORKFLOW)
        include = workflow["jobs"]["macos-qualification"]["strategy"]["matrix"][
            "include"
        ]
        include.append(dict(include[0]))
        with self.assertRaises(SCRIPT.ReceiptEvidenceScriptError):
            SCRIPT.macos_rows(workflow, str(include[0]["python"]))
        with self.assertRaises(SCRIPT.ReceiptEvidenceScriptError):
            SCRIPT.macos_rows(WORKFLOW, "2.7")


class DiscoverAndCollectTests(unittest.TestCase):
    def test_discovered_and_collected_step_is_the_runners_own(self):
        from literate_ai.application.receipt_evidence_matrix import (
            ReceiptEvidenceStepRequirement,
        )
        from literate_ai.contracts.identity import ContentIdentity
        from literate_ai.test_checkpointing import discover_and_run_unittests

        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            workflow = _one_row_workflow(base)
            status, _, err = _run(
                [
                    "discover",
                    *("--workflow", str(workflow), "--python", "3.11"),
                    *("--out", str(base / "discovery")),
                ],
                ENABLED,
            )
            self.assertEqual(status, 0, err)
            discovered = (base / "discovery" / "selections" / "g2-p0.json").read_bytes()
            obj = base / "obj"
            obj.mkdir()
            self.assertEqual(
                discover_and_run_unittests(
                    state_path=obj / "state.json",
                    start_directory=str(ROOT / "tests"),
                    pattern=PATTERN,
                    top_level_directory=ROOT,
                    stream=io.StringIO(),
                    release_evidence=True,
                    report_path=obj / "python-test-report.json",
                ),
                0,
            )
            status, _, err = _run(
                [
                    "collect",
                    *("--workflow", str(workflow), "--python", "3.11"),
                    *("--group", "2", "--job", "macos-one", "--obj-dir", str(obj)),
                    *("--out", str(base / "job.zip")),
                ],
                ENABLED,
            )
            self.assertEqual(status, 0, err)
            with zipfile.ZipFile(base / "job.zip") as archive:
                entries = {name: archive.read(name) for name in archive.namelist()}
        self.assertEqual(
            set(entries),
            {
                RECEIPT_EVIDENCE_COLLECTOR,
                "reports/g2-p0.json",
                "selections/g2-p0.json",
            },
        )
        self.assertEqual(entries["selections/g2-p0.json"], discovered)
        collector = json.loads(entries[RECEIPT_EVIDENCE_COLLECTOR])
        self.assertEqual(collector["run_id"], "901")
        step = collector["steps"]["g2-p0"]
        requirement = ReceiptEvidenceStepRequirement(
            step="g2-p0",
            invocation=step["invocation"],
            suite="python-unittest",
            start_directory="tests",
            pattern=PATTERN,
            authority_identity=ContentIdentity.parse_uri(
                json.loads(discovered)["authority"]
            ),
        )
        counts = _report_counts(
            entries["reports/g2-p0.json"],
            requirement,
            _selection(discovered, requirement),
        )
        self.assertGreater(counts["passed"], 0)


if __name__ == "__main__":
    unittest.main()

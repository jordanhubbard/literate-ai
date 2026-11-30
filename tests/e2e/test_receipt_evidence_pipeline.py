"""The receipt-evidence pipeline end to end with a private test key.

A scratch checkout with its own Makefile and workflow is planned, discovered in an
independent discovery step, executed by the real runners (unittest runner, pytest,
step harness, gate runner), collected from the downloaded discovery artifact,
listed, signed with a private test key and self-verified. Nothing here holds real
trust: the key, repository and run are fixtures.
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import subprocess
import sys
import tempfile
import types
import unittest
import zipfile
from pathlib import Path
from unittest import mock

from literate_ai.application.receipt_evidence_matrix import (
    ReceiptEvidenceError,
    verify_prepared_receipt_evidence,
)
from literate_ai.application.receipt_evidence_pipeline import (
    RUN_LISTING_SCHEMA,
    ReceiptEvidencePipelineError,
    collect_job,
    discover_job,
    plan_run,
    release_action_job,
    sign_run,
)
from literate_ai.evidence_ledger import open_run
from literate_ai.step_harness import run_step
from literate_ai.test_checkpointing import run_gates
from tests.critical.test_receipt_evidence_junit import _CASES
from tests.support.standard_tested_pin_fixtures import (
    RECEIPT_POLICY,
    REPOSITORY,
    STORE_ID,
    VALIDATED,
    bound_root,
    private_signer,
    trust_policy,
    verification_state,
)

ROOT = Path(__file__).resolve().parents[2]
WHEEL = "sha256:" + "7" * 64
RUN = {"run_id": "777", "run_attempt": "1", "head_sha": "a" * 40}
PYTEST = "python -m pytest -q -o addopts= -p no:randomly -p no:cacheprovider"
MAKEFILE = """STEP := python scripts/litai_step.py --name
RELEASE_GATES := repository-layout-check lint

repository-layout-check:
\t$(STEP) repository-layout-check -- python -c "print('layout clean')"

wheel-check:
\t$(STEP) wheel-check -- python scripts/wheel_smoke.py
"""
SMOKE = (
    "import json\n"
    "print(json.dumps({'ok': True, 'version': '1.4.0', 'wheel': 'w.whl', "
    f"'wheel_identity': {WHEEL!r}, 'retained_manifest': 'm.json'}}))\n"
)
UNITTESTS = """import unittest


class Alpha(unittest.TestCase):
    def test_one(self):
        self.assertTrue(True)

    def test_two(self):
        self.assertTrue(True)
"""
ROW = {
    "name": "conformance / ubuntu-latest / 3.11",
    "task": "conformance",
    "os": "ubuntu-latest",
    "python": "3.11",
    "group": 0,
    "gates": "tests",
    "test_patterns": "test_g_*.py",
}


def workflow(extra=()):
    return {
        "jobs": {
            "checks": {
                "steps": [
                    {"uses": "actions/checkout@" + "0" * 40},
                    {
                        "name": "Run conformance gates",
                        "env": {"TEST_PATTERNS": "${{ matrix.test_patterns }}"},
                        "run": (
                            "set -euo pipefail\n"
                            'read -r -a patterns <<< "$TEST_PATTERNS"\n'
                            "make python-check PYTHON=python "
                            'PYTHON_TEST_PATTERN="${patterns[0]}"\n'
                        ),
                    },
                    {
                        "name": "Native pytest",
                        "run": f"{PYTEST} --junitxml=out.xml tests/test_native.py",
                    },
                    {
                        "name": "Verify the installed wheel outside the checkout",
                        "run": "make wheel-check PYTHON=python",
                    },
                    {
                        "name": "Check layout",
                        "run": "make repository-layout-check PYTHON=python",
                    },
                    *extra,
                ]
            }
        }
    }


ACTIONS = ({"name": "release-gate", "argv": ["make", "release-check"]},)


def _zip_directory(directory: Path) -> bytes:
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, "w") as bundle:
        for path in sorted(directory.rglob("*")):
            if path.is_file():
                bundle.writestr(
                    path.relative_to(directory).as_posix(), path.read_bytes()
                )
    return stream.getvalue()


def _sha(content: bytes) -> str:
    return "sha256:" + hashlib.sha256(content).hexdigest()


class PipelineEndToEndTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temporary = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.temporary.cleanup)
        base = Path(cls.temporary.name).resolve()
        cls.root = root = base / "checkout"
        (root / "tests").mkdir(parents=True)
        (root / "scripts").mkdir()
        (root / "Makefile").write_text(MAKEFILE)
        (root / "scripts" / "wheel_smoke.py").write_text(SMOKE)
        (root / "scripts" / "litai_step.py").write_text("")
        (root / "tests" / "__init__.py").write_text("")
        (root / "tests" / "test_g_alpha.py").write_text(UNITTESTS)
        (root / "tests" / "test_native.py").write_text(_CASES)
        cls.environment = mock.patch.dict(
            os.environ,
            {
                "PYTHONPATH": str(ROOT / "src"),
                "PATH": os.path.dirname(sys.executable)
                + os.pathsep
                + os.environ["PATH"],
            },
        )
        cls.environment.start()
        cls.addClassCleanup(cls.environment.stop)
        cls.coordinates = types.SimpleNamespace(
            repository=REPOSITORY, workflow_sha="b" * 40, **RUN
        )
        cls.planned = plan_run(
            workflow(),
            [ROW],
            release_platforms=("linux",),
            release_actions=ACTIONS,
            full_qualification=False,
            root=root,
        )
        cls.checks, cls.release = cls.planned
        # 1. The independent discovery job.
        cls.discovery = base / "discovery"
        discover_job(cls.checks, root=root, out=cls.discovery, python=sys.executable)
        # 2. The executing job, through the real owners.
        cls.obj = base / "obj"
        cls.obj.mkdir()
        runner = subprocess.run(
            [
                sys.executable,
                str(ROOT / "scripts" / "run_checkpointed_unittests.py"),
                *("--state", str(cls.obj / "state.json")),
                *("--start-directory", "tests", "--pattern", "test_g_*.py"),
                *("--report", str(cls.obj / "python-test-report.json")),
                "--release-evidence",
            ],
            cwd=root,
            capture_output=True,
            check=False,
        )
        if runner.returncode:
            raise AssertionError(runner.stderr.decode()[-2000:])
        subprocess.run(
            [*PYTEST.split(), "--junitxml=out.xml", "tests/test_native.py"],
            cwd=root,
            capture_output=True,
            check=False,
        )
        with mock.patch.dict(os.environ, {"OBJ_DIR": str(cls.obj)}):
            previous = Path.cwd()
            os.chdir(root)
            try:
                for argv, name in (
                    (["python", "scripts/wheel_smoke.py"], "wheel-check"),
                    (
                        ["python", "-c", "print('layout clean')"],
                        "repository-layout-check",
                    ),
                ):
                    if run_step(argv, name=name):
                        raise AssertionError(f"{name} must pass")
            finally:
                os.chdir(previous)
        # 3. The release action's gate run on the platform.
        cls.gate_obj = base / "gate-obj"
        with mock.patch.dict(os.environ, {"OBJ_DIR": str(cls.gate_obj)}):
            run = open_run(root, operation="release-check")
            run_gates(
                suite="release-check",
                gates=("repository-layout-check", "lint"),
                state_path=cls.gate_obj / "state.json",
                runner=lambda gate: 0,
                evidence_run=run,
                project_root=root,
            )
            run.close("passed")
        cls.candidate, cls.binding = bound_root()

    def collected(self, discovery=None):
        return collect_job(
            self.checks,
            manifest=self.coordinates,
            workspace=self.root,
            obj_dir=self.obj,
            discovery=discovery or self.discovery,
        )

    def listing(self, artifacts: Path, *, discovery_bytes=None, **discovery_edits):
        checks = self.collected()
        release = collect_job(
            release_action_job("release-gate", "linux"),
            manifest=self.coordinates,
            workspace=self.root,
            obj_dir=self.gate_obj,
            discovery=self.gate_obj,
        )
        discovery = (
            _zip_directory(self.discovery)
            if discovery_bytes is None
            else discovery_bytes
        )
        artifacts.mkdir(exist_ok=True)
        for name, content in (
            ("checks.zip", checks),
            ("release.zip", release),
            ("discovery.zip", discovery),
        ):
            (artifacts / name).write_bytes(content)
        entry = {
            "workspace": str(self.root),
            "conclusion": "success",
            "wheel_identity": WHEEL,
        }
        return {
            "schema": RUN_LISTING_SCHEMA,
            "repository": REPOSITORY,
            "ref": "refs/tags/v9.9.9",
            "workflow_ref": "example/.github/workflows/ci.yml@refs/tags/v9.9.9",
            "workflow_sha": "b" * 40,
            "started_at": 1000,
            "finished_at": 2000,
            **RUN,
            "jobs": [
                {
                    **entry,
                    "job": self.checks.name,
                    "job_id": "501",
                    "artifact_id": "601",
                    "artifact_name": "receipt-evidence-checks-0",
                    "artifact_digest": _sha(checks),
                    "file": "checks.zip",
                },
                {
                    **entry,
                    "job": self.release.name,
                    "job_id": "502",
                    "artifact_id": "602",
                    "artifact_name": "receipt-evidence-release-linux",
                    "artifact_digest": _sha(release),
                    "file": "release.zip",
                },
            ],
            "discovery": [
                {
                    "job": self.checks.name,
                    "discovery_job_id": "401",
                    "discovery_job_name": "receipt-evidence discovery / conformance",
                    "target": self.checks.target,
                    "artifact_id": "701",
                    "artifact_name": "receipt-evidence-discovery-checks-0",
                    "artifact_digest": _sha(discovery),
                    "file": "discovery.zip",
                    **discovery_edits,
                }
            ],
        }

    def sign(self, listing, artifacts):
        return sign_run(
            root=self.root,
            listing=listing,
            artifacts=artifacts,
            planned=self.planned,
            candidate=self.candidate,
            binding=self.binding,
            project_authority=VALIDATED,
            receipt_policy=RECEIPT_POLICY,
            signer=private_signer(),
            store_id=STORE_ID,
            retained_until=10_000,
        )

    def test_plan_covers_every_report_type(self):
        self.assertEqual(
            [(step.name, step.evidence) for step in self.checks.steps],
            [
                ("e1-0", "unittest-report"),
                ("e2-0", "junit-xml"),
                ("e3-0", "wheel-smoke"),
                ("e5-0", "command-result"),
            ],
        )
        self.assertEqual(self.release.steps[0].evidence, "release-gate")

    def test_discover_collect_sign_and_verify_with_a_private_test_key(self):
        with tempfile.TemporaryDirectory() as temporary:
            artifacts = Path(temporary)
            prepared = self.sign(self.listing(artifacts), artifacts)
        verify_prepared_receipt_evidence(
            prepared,
            policy=trust_policy(private_signer()),
            current_state=verification_state,
        )
        with self.assertRaises(ValueError):
            verify_prepared_receipt_evidence(
                prepared,
                policy=trust_policy(private_signer(seed=9)),
                current_state=verification_state,
            )

    def test_collect_takes_selections_only_from_discovery(self):
        with tempfile.TemporaryDirectory() as temporary:
            empty = Path(temporary)
            with self.assertRaises(ReceiptEvidencePipelineError) as caught:
                self.collected(discovery=empty)
        self.assertEqual(caught.exception.code, "pipeline.discovery_missing")

    def test_foreign_dependent_or_altered_discovery_refuses_at_signing(self):
        cases = {
            "pipeline.artifact_mismatch": {"artifact_digest": _sha(b"other")},
            "receipt_evidence.selection_not_independent": {"discovery_job_id": "501"},
            "receipt_evidence.selection_target_mismatch": {"target": "checks/macos"},
        }
        for code, edits in cases.items():
            with self.subTest(code=code), tempfile.TemporaryDirectory() as temporary:
                artifacts = Path(temporary)
                listing = self.listing(artifacts, **edits)
                with self.assertRaises((ReceiptEvidenceError, ValueError)) as caught:
                    self.sign(listing, artifacts)
                self.assertEqual(caught.exception.code, code)
        # A discovery artifact whose selection differs from what the job ran.
        altered = self.discovery.parent / "altered"
        if not altered.exists():
            discover_job(
                self.checks, root=self.root, out=altered, python=sys.executable
            )
            path = altered / "selections" / "e1-0.json"
            value = json.loads(path.read_bytes())
            value["keys"] = value["keys"][:1]
            value["members"] = value["members"][:1]
            path.write_text(json.dumps(value))
        with tempfile.TemporaryDirectory() as temporary:
            artifacts = Path(temporary)
            listing = self.listing(artifacts, discovery_bytes=_zip_directory(altered))
            with self.assertRaises(ReceiptEvidenceError) as caught:
                self.sign(listing, artifacts)
        self.assertEqual(caught.exception.code, "receipt_evidence.selection_mismatch")

    def test_unbindable_steps_refuse_planning(self):
        with self.assertRaises(ReceiptEvidencePipelineError) as caught:
            plan_run(
                workflow(({"name": "Free-form", "run": "echo hi"},)),
                [ROW],
                release_platforms=("linux",),
                release_actions=ACTIONS,
                full_qualification=False,
                root=self.root,
            )
        self.assertEqual(caught.exception.code, "pipeline.step_unbindable")


if __name__ == "__main__":
    unittest.main()

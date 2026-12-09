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
from dataclasses import replace
from pathlib import Path
from unittest import mock

from literate_ai.adapters.github_run_provenance import (
    GitHubRunProvenance,
    expected_names,
)
from literate_ai.application.receipt_evidence_matrix import (
    ReceiptEvidenceError,
    verify_prepared_receipt_evidence,
)
from literate_ai.application.receipt_evidence_pipeline import (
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
from tests.support.fake_github_api import FakeGitHub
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
WHEEL_BYTES = b"qualified wheel bytes"
WHEEL = "sha256:" + hashlib.sha256(WHEEL_BYTES).hexdigest()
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
                        "name": "Upload the smoke-tested wheel",
                        "uses": "actions/upload-artifact@" + "0" * 40,
                        "with": {
                            "name": "qualified-wheel-${{ matrix.os }}",
                            "path": "_build/ci-wheels",
                        },
                    },
                    {
                        "name": "Check layout",
                        "run": "make repository-layout-check PYTHON=python",
                    },
                    *extra,
                ],
                "name": "${{ matrix.name }}",
            },
            "receipt-evidence-discovery": {
                "name": "receipt-evidence discovery / ${{ matrix.name }}",
                "steps": [],
            },
            "release-gate-linux": {"name": "release-gate / linux", "steps": []},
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
            repository=REPOSITORY, workflow_sha=RUN["head_sha"], **RUN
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
        cls.api = FakeGitHub()
        cls.addClassCleanup(cls.api.close)

    def collected(self, discovery=None):
        return collect_job(
            self.checks,
            manifest=self.coordinates,
            workspace=self.root,
            obj_dir=self.obj,
            discovery=discovery or self.discovery,
        )

    def api_state(self, *, discovery_bytes=None, job_edits=(), discovery_edits=()):
        """What the authoritative API reports for this run attempt."""

        def outer(name, content):
            stream = io.BytesIO()
            with zipfile.ZipFile(stream, "w") as bundle:
                bundle.writestr(name, content)
            return stream.getvalue()

        checks = outer("job.zip", self.collected())
        release = outer(
            "job.zip",
            collect_job(
                release_action_job("release-gate", "linux"),
                manifest=self.coordinates,
                workspace=self.root,
                obj_dir=self.gate_obj,
                discovery=self.gate_obj,
            ),
        )
        discovery = (
            _zip_directory(self.discovery)
            if discovery_bytes is None
            else discovery_bytes
        )
        wheel = outer("w-1.4.0-py3-none-any.whl", WHEEL_BYTES)
        blobs = {
            "601": checks,
            "602": release,
            "701": discovery,
            "801": wheel,
        }
        names = {
            "601": "receipt-evidence-checks-0",
            "602": "receipt-evidence-release-gate-linux",
            "701": "receipt-evidence-discovery-checks-0",
            "801": "qualified-wheel-ubuntu-latest",
        }
        run = {"id": int(RUN["run_id"]), "head_sha": RUN["head_sha"]}
        job = {
            "run_attempt": 1,
            "head_sha": RUN["head_sha"],
            "conclusion": "success",
            "labels": ["ubuntu-latest"],
        }
        jobs = [
            {
                **job,
                "id": 501,
                "name": ROW["name"],
                "started_at": "2026-11-29T10:10:00Z",
                **dict(job_edits),
            },
            {
                **job,
                "id": 502,
                "name": "release-gate / linux",
                "started_at": "2026-11-29T10:10:00Z",
            },
            {
                **job,
                "id": 401,
                "name": f"receipt-evidence discovery / {ROW['name']}",
                "completed_at": "2026-11-29T10:05:00Z",
                **dict(discovery_edits),
            },
        ]
        return {
            "run": {
                **run,
                "run_attempt": 1,
                "path": ".github/workflows/ci.yml",
                "status": "completed",
                "head_branch": "v9.9.9",
                "run_started_at": "1970-01-01T00:16:40Z",
                "updated_at": "1970-01-01T00:33:20Z",
            },
            "jobs": jobs,
            "artifacts": [
                {
                    "id": int(key),
                    "name": names[key],
                    "digest": _sha(content),
                    "expired": False,
                    "workflow_run": run,
                }
                for key, content in blobs.items()
            ],
            "blobs": blobs,
            "objects": {},
            "requests": [],
        }

    def verified(self, **changes):
        self.api.state = self.api_state(**changes)
        owner = GitHubRunProvenance(
            "example/standard-project",
            token="test-token",
            api=self.api.origin,
            tls_context=self.api.client_context,
            download_host_suffixes=("127.0.0.1",),
            workspace=lambda platform: str(self.root),
        )
        return owner.verified_listing(
            run_id=RUN["run_id"],
            run_attempt=RUN["run_attempt"],
            head_sha=RUN["head_sha"],
            workflow_path=".github/workflows/ci.yml",
            expected=expected_names(workflow(), [ROW], self.planned),
        )

    def sign(self, listing, **extra):
        return sign_run(
            root=self.root,
            listing=listing,
            planned=self.planned,
            candidate=self.candidate,
            binding=self.binding,
            project_authority=VALIDATED,
            receipt_policy=RECEIPT_POLICY,
            signer=private_signer(),
            store_id=STORE_ID,
            retained_until=10_000,
            **extra,
        )

    def test_a_floor_policy_needs_the_producer_signed_floor(self):
        import dataclasses

        from literate_ai.security.evidence.records import (
            REVOCATION_FLOOR_VERSION,
            RevocationFloor,
        )

        policy = dataclasses.replace(
            trust_policy(private_signer()),
            revocation_floor=REVOCATION_FLOOR_VERSION,
        )
        listing = self.verified()
        # The real producer path without a floor: fails closed.
        with self.assertRaisesRegex(ValueError, "revocation-floor-missing"):
            verify_prepared_receipt_evidence(
                self.sign(listing),
                policy=policy,
                current_state=verification_state,
            )
        # With the observed floor, signed inside the matrix: accepted.
        floor = RevocationFloor("github:example/standard-project#rev", 1, "a" * 64)
        verify_prepared_receipt_evidence(
            self.sign(listing, revocation_floor=floor),
            policy=policy,
            current_state=verification_state,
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
        prepared = self.sign(self.verified())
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

    def test_a_caller_authored_listing_is_not_provenance(self):
        listing = self.verified()
        jobs = {name: dict(entry) for name, entry in listing.jobs.items()}
        jobs[self.checks.name] = {**jobs[self.checks.name], "job_id": "99999999"}
        # Codex D28: a replace() copy with foreign metadata is not issued.
        with self.assertRaises(TypeError):
            self.sign(replace(listing, jobs=jobs))
        with self.assertRaises(TypeError):
            self.sign(replace(listing))
        # Codex D28: the issued object's metadata cannot be changed in place.
        with self.assertRaises(TypeError):
            listing.jobs[self.checks.name]["job_id"] = "88888888"
        with self.assertRaises(TypeError):
            listing.jobs[self.checks.name] = {}
        self.assertEqual(listing.jobs[self.checks.name]["job_id"], "501")
        # The untouched original still signs.
        self.assertTrue(self.sign(listing).objects)

    def test_collect_takes_selections_only_from_discovery(self):
        with tempfile.TemporaryDirectory() as temporary:
            empty = Path(temporary)
            with self.assertRaises(ReceiptEvidencePipelineError) as caught:
                self.collected(discovery=empty)
        self.assertEqual(caught.exception.code, "pipeline.discovery_missing")

    def test_api_membership_order_and_target_are_enforced(self):
        cases = {
            "provenance.discovery_order": {
                "discovery_edits": {"completed_at": "2026-11-29T10:20:00Z"}
            },
            "provenance.discovery_target": {
                "discovery_edits": {"labels": ["windows-latest"]}
            },
            "provenance.discovery_failed": {
                "discovery_edits": {"conclusion": "failure"}
            },
            "provenance.membership": {"job_edits": {"head_sha": "c" * 40}},
        }
        for code, changes in cases.items():
            with self.subTest(code=code):
                with self.assertRaises(ReceiptEvidencePipelineError) as caught:
                    self.verified(**changes)
                self.assertEqual(caught.exception.code, code)
        # A served artifact whose bytes are not the API digest.
        self.api.state = self.api_state()
        self.api.state["blobs"]["701"] += b"x"
        with self.assertRaises(ReceiptEvidencePipelineError) as caught:
            GitHubRunProvenance(
                "example/standard-project",
                token="test-token",
                api=self.api.origin,
                tls_context=self.api.client_context,
                download_host_suffixes=("127.0.0.1",),
            )._download(next(a for a in self.api.state["artifacts"] if a["id"] == 701))
        self.assertEqual(caught.exception.code, "provenance.digest_mismatch")
        # A failed executing job is not a platform pass.
        with self.assertRaises(ReceiptEvidenceError) as caught:
            self.sign(self.verified(job_edits={"conclusion": "failure"}))
        self.assertEqual(caught.exception.code, "receipt_evidence.job_not_successful")

    def test_wheel_identity_comes_from_the_verified_wheel_artifact(self):
        listing = self.verified()
        self.assertEqual(listing.jobs[self.checks.name]["wheel_identity"], WHEEL)

    def test_altered_discovery_selection_refuses_at_signing(self):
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
        listing = self.verified(discovery_bytes=_zip_directory(altered))
        with self.assertRaises(ReceiptEvidenceError) as caught:
            self.sign(listing)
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

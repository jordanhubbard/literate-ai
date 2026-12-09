"""E2-E5 steps admitted inside the signed receipt-evidence matrix.

Every typed member is produced by the real owner: the step harness, the gate
runner, pytest's JUnit writer and the structured collection plugin.
"""

from __future__ import annotations

import hashlib
import io
import os
import sys
import tempfile
import unittest
import zipfile
from dataclasses import replace
from pathlib import Path
from unittest import mock

from literate_ai.application.receipt_evidence_inventory import (
    E2_JUNIT,
    E3_WHEEL,
    E4_RELEASE_GATE,
    E5_COMMAND,
)
from literate_ai.application.receipt_evidence_junit import (
    JUnitRequirement,
    PytestDiscoverySelection,
)
from literate_ai.application.receipt_evidence_matrix import (
    ReceiptEvidenceError,
    receipt_evidence_job_archive,
)
from literate_ai.application.receipt_evidence_steps import reviewed_gate_pins
from literate_ai.application.receipt_evidence_typed import ReceiptEvidenceTypedStep
from literate_ai.evidence_ledger import open_run
from literate_ai.step_harness import run_step
from literate_ai.test_checkpointing import run_gates
from tests.critical.test_receipt_evidence_junit import _CASES, _collect_record, _pytest
from tests.support.standard_tested_pin_fixtures import (
    REQUIRED_JOBS,
    _keys_of,
    bound_root,
    evidence_job,
    evidence_jobs,
    evidence_manifest,
    independent_selections,
    signed_chain,
    step_reports,
    step_selection,
    trust_policy,
)

WHEEL = "sha256:" + "7" * 64
SMOKE = (
    "import json; print(json.dumps({'ok': True, 'version': '1.4.0', "
    f"'wheel': 'w.whl', 'wheel_identity': {WHEEL!r}, "
    "'retained_manifest': 'm.json'}))"
)
SMOKE_ARGV = (sys.executable, "scripts/wheel_smoke.py")
LAYOUT_ARGV = (sys.executable, "-c", "print('layout clean')")
GATES = ("repository-layout-check", "lint")


def _members(run_root: Path) -> dict[str, bytes]:
    members = {"index.json": (run_root / "index.json").read_bytes()}
    for path in run_root.rglob("*"):
        if path.is_file() and path.name != "index.json":
            members["files/" + path.relative_to(run_root).as_posix()] = (
                path.read_bytes()
            )
    return members


def _only_run(root: Path) -> Path:
    runs = [
        path.parent
        for path in (root / "obj" / "evidence").glob("*/index.json")
        if not path.parent.is_symlink()
    ]
    if len(runs) != 1:
        raise AssertionError("one run expected")
    return runs[0]


def real_step(argv, name, files=None) -> dict[str, bytes]:
    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary).resolve()
        for relative, text in (files or {}).items():
            (root / relative).parent.mkdir(parents=True, exist_ok=True)
            (root / relative).write_text(text, encoding="utf-8")
        with mock.patch.dict(os.environ, {"OBJ_DIR": str(root / "obj")}):
            previous = Path.cwd()
            os.chdir(root)
            try:
                if run_step(list(argv), name=name) != 0:
                    raise AssertionError("fixture step must pass")
            finally:
                os.chdir(previous)
        return _members(_only_run(root))


def real_gates(gates):
    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary).resolve()
        with mock.patch.dict(os.environ, {"OBJ_DIR": str(root / "obj")}):
            run = open_run(root, operation="release-check")
            status = run_gates(
                suite="release-check",
                gates=gates,
                state_path=root / "obj" / "state.json",
                runner=lambda gate: 0,
                evidence_run=run,
                project_root=root,
            )
            run.close("passed" if status == 0 else "failed")
        return _members(run.root), reviewed_gate_pins(root, "release-check", gates)


def _sha(content: bytes) -> str:
    return "sha256:" + hashlib.sha256(content).hexdigest()


class TypedMatrixTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.candidate, cls.binding = bound_root()
        gate_members, pins = real_gates(GATES)
        cls.typed_members = {
            "e2-junit": {"junit.xml": _pytest(_CASES, "tests/test_native.py")},
            "e3-wheel": real_step(
                SMOKE_ARGV, "wheel-check", {"scripts/wheel_smoke.py": SMOKE}
            ),
            "e4-gates": gate_members,
            "e5-layout": real_step(LAYOUT_ARGV, "repository-layout-check"),
        }
        cls.collection = _collect_record(_CASES, "tests/test_native.py")
        cls.pins = pins

    def typed(self, **changes):
        steps = {
            "e2-junit": ReceiptEvidenceTypedStep(
                "e2-junit",
                E2_JUNIT,
                junit=JUnitRequirement("out.xml", ("tests/test_native.py",)),
            ),
            "e3-wheel": ReceiptEvidenceTypedStep(
                "e3-wheel",
                E3_WHEEL,
                ledger_step="wheel-check",
                argv=SMOKE_ARGV,
                wheel_identity=WHEEL,
            ),
            "e4-gates": ReceiptEvidenceTypedStep(
                "e4-gates",
                E4_RELEASE_GATE,
                gate_suite="release-check",
                gates=tuple((gate, self.pins[gate]) for gate in GATES),
            ),
            "e5-layout": ReceiptEvidenceTypedStep(
                "e5-layout",
                E5_COMMAND,
                ledger_step="repository-layout-check",
                argv=LAYOUT_ARGV,
            ),
        }
        steps.update(changes)
        return tuple(step for _, step in sorted(steps.items()))

    def chain_inputs(self, *, typed=None, members=None, collection=None, **edits):
        """Manifest, jobs and selections with typed steps on the Windows job."""

        typed = typed or self.typed()
        required = tuple(
            (
                cell,
                tuple(
                    replace(item, typed=typed) if cell == "windows" else item
                    for item in requirements
                ),
            )
            for cell, requirements in REQUIRED_JOBS
        )
        manifest = evidence_manifest(required=required)
        jobs = list(evidence_jobs(required=required, manifest=manifest))
        index = next(i for i, job in enumerate(jobs) if job.cell == "windows")
        requirement = required[-1][1][0]
        reports = step_reports(requirement)
        selections = {
            step.step: step_selection(
                step, _keys_of(reports[step.step]), job=requirement.name
            )
            for step in requirement.steps
        }
        archive = receipt_evidence_job_archive(
            manifest,
            requirement,
            reports,
            selections,
            members or self.typed_members,
        )
        jobs[index] = evidence_job(
            "windows",
            requirement,
            int(jobs[index].job_id),
            manifest=manifest,
            reports=reports,
            archive=archive,
        )
        jobs = tuple(jobs)
        record = self.collection if collection is None else collection
        discovery = io.BytesIO()
        with zipfile.ZipFile(discovery, "w") as bundle:
            bundle.writestr("pytest-collections/out.xml.json", record)
        discovery_bytes = discovery.getvalue()
        pytest = PytestDiscoverySelection(
            **{
                "job": requirement.name,
                "step": "e2-junit",
                "junit_file": "out.xml",
                "discovery_job_id": "9001",
                "discovery_job_name": "receipt-evidence discovery / windows",
                "run_id": manifest.run_id,
                "run_attempt": manifest.run_attempt,
                "head_sha": manifest.head_sha,
                "target": requirement.target,
                "artifact_id": "9002",
                "artifact_name": "receipt-evidence-discovery-windows",
                "artifact_digest": _sha(discovery_bytes),
                "member_digest": _sha(record),
                "archive": discovery_bytes,
                **edits,
            }
        )
        return manifest, jobs, (pytest,)

    def sign(self, **changes):
        manifest, jobs, pytest = self.chain_inputs(**changes)
        return signed_chain(
            self.candidate,
            self.binding,
            manifest=manifest,
            jobs=jobs,
            selections=independent_selections(manifest, jobs),
            pytest_selections=pytest,
        )

    def refuse(self, code, **changes):
        with self.assertRaises(ReceiptEvidenceError) as caught:
            self.sign(**changes)
        self.assertEqual(caught.exception.code, code)

    def test_every_typed_step_is_admitted_and_signed(self):
        from literate_ai.application.receipt_evidence_matrix import (
            verify_prepared_receipt_evidence,
        )
        from tests.support.standard_tested_pin_fixtures import (
            private_signer,
            verification_state,
        )

        prepared = self.sign()
        verify_prepared_receipt_evidence(
            prepared,
            policy=trust_policy(private_signer()),
            current_state=verification_state,
        )

    def test_typed_requirements_are_enforced_inside_the_matrix(self):
        foreign = {**self.pins, "lint": "sha256:" + "9" * 64}
        self.refuse(
            "gate.pin_mismatch",
            typed=self.typed(
                **{
                    "e4-gates": ReceiptEvidenceTypedStep(
                        "e4-gates",
                        E4_RELEASE_GATE,
                        gate_suite="release-check",
                        gates=tuple((gate, foreign[gate]) for gate in GATES),
                    )
                }
            ),
        )
        self.refuse(
            "step.invocation_mismatch",
            typed=self.typed(
                **{
                    "e5-layout": ReceiptEvidenceTypedStep(
                        "e5-layout",
                        E5_COMMAND,
                        ledger_step="repository-layout-check",
                        argv=("/foreign/executable", *LAYOUT_ARGV[1:]),
                    )
                }
            ),
        )
        synthetic = real_step((sys.executable, "-c", SMOKE), "wheel-check")
        self.refuse(
            "step.invocation_mismatch",
            members={**self.typed_members, "e3-wheel": synthetic},
        )

    def test_missing_or_altered_typed_members_refuse(self):
        without = {k: v for k, v in self.typed_members.items() if k != "e5-layout"}
        self.refuse("receipt_evidence.step_set_mismatch", members=without)
        altered = dict(self.typed_members["e3-wheel"])
        stdout = next(name for name in altered if name.endswith("stdout.log"))
        altered[stdout] += b"x"
        self.refuse(
            "step.output_mismatch",
            members={**self.typed_members, "e3-wheel": altered},
        )

    def test_junit_selection_must_be_independent_and_exact(self):
        _, jobs, _ = self.chain_inputs()
        windows = next(job for job in jobs if job.cell == "windows")
        self.refuse("junit.selection_not_independent", discovery_job_id=windows.job_id)
        self.refuse(
            "receipt_evidence.selection_not_independent",
            artifact_id=windows.artifact_id,
        )
        self.refuse("junit.selection_foreign", run_id="9")
        self.refuse("junit.selection_digest_mismatch", member_digest=_sha(b"x"))
        other = _collect_record(_CASES, "tests/test_native.py::Native")
        self.refuse("junit.membership_mismatch", collection=other)

    def test_pytest_collections_must_be_exactly_the_junit_steps(self):
        manifest, jobs, _ = self.chain_inputs()
        with self.assertRaises(ReceiptEvidenceError) as caught:
            signed_chain(
                self.candidate,
                self.binding,
                manifest=manifest,
                jobs=jobs,
                selections=independent_selections(manifest, jobs),
            )
        self.assertEqual(
            caught.exception.code, "receipt_evidence.selection_set_mismatch"
        )


if __name__ == "__main__":
    unittest.main()

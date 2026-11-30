"""The trusted owner admits only the minted job onto a release runner."""

from __future__ import annotations

import json
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path

from literate_ai.adapters.release_runner_admission import (
    MintedRunner,
    admit_assigned_job,
    main,
)
from literate_ai.application.receipt_evidence_pipeline import (
    ReceiptEvidencePipelineError,
)
from tests.support.fake_github_api import FakeGitHub

HEAD = "a" * 40
BLOB = "b" * 40
MINTED = MintedRunner(
    repository="jordanhubbard/literate-ai",
    runner_id="4242",
    runner_name="litai-e4-901-linux-jit",
    run_id="901",
    run_attempt="1",
    head_sha=HEAD,
    ref="refs/heads/main",
    event="push",
    workflow_path=".github/workflows/ci.yml",
    workflow_blob=BLOB,
    job_name="release-gate / linux",
)


class RunnerAdmissionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.api = FakeGitHub()
        cls.addClassCleanup(cls.api.close)

    def serve(self, *, jobs=None, run=None, blob=BLOB):
        job = {
            "id": 77,
            "run_id": 901,
            "head_sha": HEAD,
            "name": "release-gate / linux",
            "runner_id": 4242,
            "runner_name": MINTED.runner_name,
            "status": "in_progress",
            "conclusion": None,
            "run_attempt": 1,
        }
        self.api.state.update(
            public=True,
            run={
                "id": 901,
                "run_attempt": 1,
                "head_sha": HEAD,
                "event": "push",
                "path": ".github/workflows/ci.yml",
                "head_branch": "main",
                **(run or {}),
            },
            jobs=[job] if jobs is None else jobs(job),
            contents={(".github/workflows/ci.yml", HEAD): {"sha": blob}},
        )

    def admit(self, minted=MINTED):
        return admit_assigned_job(
            minted, api=self.api.origin, tls_context=self.api.client_context
        )

    def refuse(self, code, **serve):
        self.serve(**serve)
        with self.assertRaises(ReceiptEvidencePipelineError) as caught:
            self.admit()
        self.assertEqual(caught.exception.code, code)

    def test_the_minted_job_is_admitted(self):
        self.serve()
        before = len(self.api.state["requests"])
        self.assertEqual(self.admit()["id"], 77)
        # Admission holds no credential: public reads only.
        for request in self.api.state["requests"][before:]:
            headers = request[2] if len(request) > 2 else {}
            self.assertNotIn("Authorization", headers)

    def test_an_alternate_job_claiming_the_public_label_is_refused(self):
        # Another workflow's job, routed to the same public label, lands on the
        # minted runner: it is not the minted run, job or workflow.
        self.refuse(
            "runner.job_mismatch",
            jobs=lambda job: [{**job, "name": "attacker / linux"}],
        )
        self.refuse("runner.run_mismatch", run={"path": ".github/workflows/evil.yml"})
        self.refuse("runner.run_mismatch", run={"head_sha": "c" * 40})
        self.refuse("runner.run_mismatch", run={"event": "pull_request"})
        self.refuse("runner.workflow_mismatch", blob="d" * 40)
        self.refuse(
            "runner.job_mismatch",
            jobs=lambda job: [job, {**job, "id": 78}],
        )
        self.refuse("runner.job_mismatch", jobs=lambda job: [])

    def test_historical_mismatched_or_reissued_assignments_are_refused(self):
        # Codex counter: the run's only job is a finished historical job on
        # another runner id under the same name.
        self.refuse(
            "runner.job_mismatch",
            jobs=lambda job: [
                {
                    **job,
                    "runner_id": 999,
                    "status": "completed",
                    "conclusion": "success",
                }
            ],
        )
        self.refuse(
            "runner.job_mismatch",
            jobs=lambda job: [{**job, "status": "completed", "conclusion": "success"}],
        )
        self.refuse("runner.job_mismatch", jobs=lambda job: [{**job, "runner_id": 999}])
        self.refuse(
            "runner.job_mismatch",
            jobs=lambda job: [{**job, "runner_name": "reissued-name"}],
        )
        self.refuse("runner.job_mismatch", jobs=lambda job: [{**job, "run_attempt": 2}])
        self.refuse(
            "runner.job_mismatch",
            jobs=lambda job: [
                job,
                {**job, "id": 78, "status": "completed", "conclusion": "success"},
            ],
        )

    def test_the_hook_admits_or_refuses_over_the_same_owner(self):
        with tempfile.TemporaryDirectory() as temporary:
            record = Path(temporary) / "minted.json"
            record.write_text(json.dumps(replace(MINTED).to_dict()))
            arguments = {"api": self.api.origin, "tls_context": self.api.client_context}
            self.serve()
            self.assertEqual(main(["--minted", str(record)], **arguments), 0)
            self.serve(jobs=lambda job: [{**job, "name": "attacker / linux"}])
            self.assertEqual(main(["--minted", str(record)], **arguments), 1)
            record.write_text("{}")
            self.serve()
            self.assertEqual(main(["--minted", str(record)], **arguments), 1)

    def test_the_installed_hook_command_runs_main(self):
        import runpy
        from unittest import mock

        with mock.patch("sys.argv", ["hook", "--minted", "/nonexistent/minted.json"]):
            with self.assertRaises(SystemExit) as caught:
                runpy.run_module(
                    "literate_ai.adapters.release_runner_admission", run_name="__main__"
                )
        self.assertEqual(caught.exception.code, 1)


if __name__ == "__main__":
    unittest.main()

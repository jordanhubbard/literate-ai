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

    def test_the_hook_admits_or_fail_stops_over_the_same_owner(self):
        with tempfile.TemporaryDirectory() as temporary:
            record = Path(temporary) / "minted.json"
            channel = Path(temporary) / "channel"
            channel.mkdir()
            acks = Path(temporary) / "acks"
            acks.mkdir()
            record.write_text(json.dumps(replace(MINTED).to_dict()))
            waited = []
            arguments = {
                "api": self.api.origin,
                "tls_context": self.api.client_context,
                "wait": lambda ack_dir, mint_id: waited.append((ack_dir, mint_id)),
                # The launcher always provides the mint identity.
                "environ": {"LITAI_RUNNER_MINT_ID": MINTED.runner_name},
            }
            argv = [
                "--minted",
                str(record),
                "--request-dir",
                str(channel),
                "--ack-dir",
                str(acks),
            ]
            self.serve()
            self.assertEqual(main(argv, **arguments), 0)
            self.assertEqual(waited, [])
            self.assertFalse((channel / "stop-request.json").exists())
            self.assertTrue((channel / "admitted.json").is_file())
            for refuse in ("job", "record"):
                with self.subTest(refuse):
                    (channel / "stop-request.json").unlink(missing_ok=True)
                    if refuse == "job":
                        self.serve(
                            jobs=lambda job: [{**job, "name": "attacker / linux"}]
                        )
                    else:
                        record.write_text("{}")
                        self.serve()
                    # Returns only after waiting for the launcher's confirmation.
                    self.assertEqual(main(argv, **arguments), 1)
                    self.assertEqual(waited[-1], (acks, MINTED.runner_name))
                    request = json.loads((channel / "stop-request.json").read_text())
                    self.assertEqual(request["kind"], "request")

    def test_a_refusal_without_any_mint_identity_never_returns(self):
        class Blocked(BaseException):
            pass

        def never():
            raise Blocked

        with tempfile.TemporaryDirectory() as temporary:
            record = Path(temporary) / "minted.json"
            record.write_text("{}")
            argv = ["--minted", str(record), "--request-dir", temporary]
            with self.assertRaises(Blocked):
                main([*argv, "--ack-dir", temporary], never=never, environ={})

    def test_help_returns_without_a_fail_stop(self):
        import contextlib
        import io

        class Blocked(BaseException):
            pass

        def never():
            raise Blocked

        out = io.StringIO()
        with contextlib.redirect_stdout(out), self.assertRaises(SystemExit) as caught:
            main(["--help"], never=never)
        self.assertEqual(caught.exception.code, 0)
        self.assertIn("--ack-dir", out.getvalue())
        # A real admission failure still blocks (see the never-returns controls).
        with self.assertRaises(Blocked):
            main(["--minted", "m"], never=never)

    def test_a_hook_without_a_usable_channel_never_returns(self):
        class Blocked(BaseException):
            pass

        def never():
            raise Blocked

        for argv in (
            ["--minted", "/nonexistent/minted.json"],
            ["--minted", "m", "--request-dir", "r"],
            ["--bogus"],
            [],
        ):
            with self.subTest(argv=argv), self.assertRaises(Blocked):
                main(argv, never=never)

    def test_every_non_admission_path_fail_stops(self):
        from unittest import mock

        from literate_ai.adapters import release_runner_admission as admission

        for failure in (
            RuntimeError("unexpected"),
            KeyboardInterrupt(),
            TypeError("shape"),
        ):
            with self.subTest(failure=type(failure).__name__):
                with tempfile.TemporaryDirectory() as temporary:
                    record = Path(temporary) / "minted.json"
                    channel = Path(temporary) / "channel"
                    channel.mkdir()
                    record.write_text(json.dumps(MINTED.to_dict()))
                    waited = []
                    with mock.patch.object(
                        admission, "admit_assigned_job", side_effect=failure
                    ):
                        status = main(
                            [
                                "--minted",
                                str(record),
                                "--request-dir",
                                str(channel),
                                "--ack-dir",
                                str(Path(temporary)),
                            ],
                            wait=lambda ack_dir, mint_id, seen=waited: seen.append(
                                mint_id
                            ),
                            environ={},
                        )
                    self.assertEqual((status, waited), (1, [MINTED.runner_name]))
                    request = json.loads((channel / "stop-request.json").read_text())
                    self.assertIn(type(failure).__name__, request["reason"])

    def test_the_installed_hook_command_runs_main(self):
        import os
        import runpy
        from unittest import mock

        from literate_ai.adapters.release_runner_launcher import (
            MINT_ENVIRONMENT,
            STOP_SCHEMA,
        )

        with tempfile.TemporaryDirectory() as temporary:
            requests, acks = Path(temporary) / "r", Path(temporary) / "a"
            requests.mkdir()
            acks.mkdir()
            os.chmod(acks, 0o755)
            # The launcher's acknowledgement for this mint is already present.
            (acks / "stopped.json").write_text(
                json.dumps({"schema": STOP_SCHEMA, "kind": "stopped", "mint_id": "m"})
            )
            os.chmod(acks / "stopped.json", 0o644)
            argv = [
                "hook",
                "--minted",
                "/nonexistent/minted.json",
                "--request-dir",
                str(requests),
                "--ack-dir",
                str(acks),
            ]
            with (
                mock.patch("sys.argv", argv),
                mock.patch.dict(os.environ, {MINT_ENVIRONMENT: "m"}),
            ):
                with self.assertRaises(SystemExit) as caught:
                    runpy.run_module(
                        "literate_ai.adapters.release_runner_admission",
                        run_name="__main__",
                    )
            self.assertEqual(caught.exception.code, 1)
            self.assertTrue((requests / "stop-request.json").is_file())


if __name__ == "__main__":
    unittest.main()

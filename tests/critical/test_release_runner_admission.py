"""The trusted owner admits only the minted job onto a release runner."""

from __future__ import annotations

import json
import os
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path

from literate_ai.adapters.release_runner_admission import (
    MINTED_SCHEMA,
    MintedRunner,
    admit_assigned_job,
    expected_job_environment,
    main,
    read_minted_record,
)
from literate_ai.application.receipt_evidence_pipeline import (
    ReceiptEvidencePipelineError,
)
from tests.support.fake_github_api import FakeGitHub

HEAD = "a" * 40
BLOB = "b" * 40
REPOSITORY = "jordanhubbard/literate-ai"
MINTED = MintedRunner(
    repository=REPOSITORY,
    runner_id="4242",
    runner_name="litai-e4-901-linux-jit",
    run_id="901",
    run_attempt="1",
    api_head_sha=HEAD,
    api_head_ref="refs/heads/main",
    execution_sha=HEAD,
    execution_ref="refs/heads/main",
    event="push",
    workflow_path=".github/workflows/ci.yml",
    workflow_blob=BLOB,
    job_name="release-gate / linux",
)
# A pull_request run: the API reports the PR head A; the job executes the merge
# commit M (parents [B, A]) on refs/pull/N/merge.
PR_HEAD, PR_BASE, PR_MERGE = "1" * 40, "2" * 40, "3" * 40
MINTED_PR = replace(
    MINTED,
    api_head_sha=PR_HEAD,
    api_head_ref="refs/heads/feature/x",
    execution_sha=PR_MERGE,
    execution_ref="refs/pull/497/merge",
    event="pull_request",
    pull_request={
        "number": "497",
        "base_ref": "refs/heads/release/1.4",
        "base_sha": PR_BASE,
    },
)


def pr_state(*, run=None, pull=None, commit=None, blob=BLOB):
    """The fake API state of the PR run MINTED_PR was minted for."""

    repository = {"full_name": REPOSITORY}
    return {
        "run": {
            "id": 901,
            "run_attempt": 1,
            "head_sha": PR_HEAD,
            "event": "pull_request",
            "path": ".github/workflows/ci.yml",
            "head_branch": "feature/x",
            "status": "queued",
            "repository": repository,
            "head_repository": repository,
            "pull_requests": [
                {
                    "number": 497,
                    "head": {"ref": "feature/x", "sha": PR_HEAD},
                    "base": {"ref": "release/1.4", "sha": PR_BASE},
                }
            ],
            **(run or {}),
        },
        "pulls": {
            "497": {
                "number": 497,
                "state": "open",
                "head": {"ref": "feature/x", "sha": PR_HEAD, "repo": repository},
                "base": {"ref": "release/1.4", "sha": PR_BASE, "repo": repository},
                "merge_commit_sha": PR_MERGE,
                **(pull or {}),
            }
        },
        "commits": {
            PR_MERGE: {
                "sha": PR_MERGE,
                "parents": [{"sha": PR_BASE}, {"sha": PR_HEAD}],
                **(commit or {}),
            }
        },
        # Only the merge commit's workflow blob is the reviewed one.
        "contents": {(".github/workflows/ci.yml", PR_MERGE): {"sha": blob}},
    }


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

    def serve_pr(self, *, job=None, **state):
        self.serve()
        self.api.state.update(pr_state(**state))
        self.api.state["jobs"] = [
            {**self.api.state["jobs"][0], "head_sha": PR_HEAD, **(job or {})}
        ]

    def refuse_pr(self, code, minted=MINTED_PR, **state):
        self.serve_pr(**state)
        with self.assertRaises(ReceiptEvidencePipelineError) as caught:
            self.admit(minted)
        self.assertEqual(caught.exception.code, code, caught.exception.message)

    def test_a_pull_request_job_is_admitted_on_the_merge_commit_workflow(self):
        self.serve_pr()
        before = len(self.api.state["requests"])
        self.assertEqual(self.admit(MINTED_PR)["id"], 77)
        paths = [r[1] for r in self.api.state["requests"][before:]]
        # Everything is re-read: the PR, M's parents and the blob AT M.
        self.assertTrue(any(p.endswith("/pulls/497") for p in paths))
        self.assertTrue(any(p.endswith(f"/git/commits/{PR_MERGE}") for p in paths))
        self.assertTrue(any(p.endswith(f"?ref={PR_MERGE}") for p in paths))
        self.assertFalse(any(p.endswith(f"?ref={PR_HEAD}") for p in paths))

    def test_a_pull_request_that_moved_after_the_mint_is_refused(self):
        stale = "runner.pull_request_stale"
        # The reviewed blob only at A (the workflow M executes differs).
        self.serve_pr()
        self.api.state["contents"] = {
            (".github/workflows/ci.yml", PR_HEAD): {"sha": BLOB},
            (".github/workflows/ci.yml", PR_MERGE): {"sha": "d" * 40},
        }
        with self.assertRaises(ReceiptEvidencePipelineError) as caught:
            self.admit(MINTED_PR)
        self.assertEqual(caught.exception.code, "runner.workflow_mismatch")
        for name, code, state in (
            (
                "head pushed",
                stale,
                {
                    "pull": {
                        "head": {
                            "ref": "feature/x",
                            "sha": "4" * 40,
                            "repo": {"full_name": REPOSITORY},
                        }
                    }
                },
            ),
            ("merge recomputed", stale, {"pull": {"merge_commit_sha": "5" * 40}}),
            (
                "base moved",
                stale,
                {
                    "pull": {
                        "base": {
                            "ref": "release/1.4",
                            "sha": "6" * 40,
                            "repo": {"full_name": REPOSITORY},
                        }
                    }
                },
            ),
            (
                "retargeted",
                stale,
                {
                    "pull": {
                        "base": {
                            "ref": "main",
                            "sha": PR_BASE,
                            "repo": {"full_name": REPOSITORY},
                        }
                    }
                },
            ),
            ("closed", stale, {"pull": {"state": "closed"}}),
            (
                "parents swapped",
                stale,
                {"commit": {"parents": [{"sha": PR_HEAD}, {"sha": PR_BASE}]}},
            ),
            ("one parent", stale, {"commit": {"parents": [{"sha": PR_BASE}]}}),
            (
                "three parents",
                stale,
                {
                    "commit": {
                        "parents": [
                            {"sha": PR_BASE},
                            {"sha": PR_HEAD},
                            {"sha": "7" * 40},
                        ]
                    }
                },
            ),
            (
                "snapshot head",
                stale,
                {
                    "run": {
                        "pull_requests": [
                            {
                                "number": 497,
                                "head": {"ref": "feature/x", "sha": "4" * 40},
                                "base": {"ref": "release/1.4", "sha": PR_BASE},
                            }
                        ]
                    }
                },
            ),
            ("no snapshot", stale, {"run": {"pull_requests": []}}),
            (
                "fork head",
                "runner.fork_refused",
                {"run": {"head_repository": {"full_name": "fork/literate-ai"}}},
            ),
            (
                "fork pull",
                "runner.fork_refused",
                {
                    "pull": {
                        "head": {
                            "ref": "feature/x",
                            "sha": PR_HEAD,
                            "repo": {"full_name": "fork/literate-ai"},
                        }
                    }
                },
            ),
            ("run head", "runner.run_mismatch", {"run": {"head_sha": PR_MERGE}}),
            ("job on M", "runner.job_mismatch", {"job": {"head_sha": PR_MERGE}}),
        ):
            with self.subTest(name):
                self.refuse_pr(code, **state)
        # A push record presented for the pull_request run.
        self.serve_pr()
        with self.assertRaises(ReceiptEvidencePipelineError) as caught:
            self.admit(replace(MINTED, api_head_sha=PR_HEAD, execution_sha=PR_HEAD))
        self.assertEqual(caught.exception.code, "runner.run_mismatch")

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
        self.refuse("runner.run_mismatch", run={"event": "workflow_dispatch"})
        self.refuse("runner.run_mismatch", run={"head_branch": "other"})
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


class MintedRecordTests(unittest.TestCase):
    """The v2 record: the API head and the execution commit, never one name."""

    def test_push_dispatch_and_pull_request_records_round_trip(self):
        dispatch = replace(
            MINTED,
            event="workflow_dispatch",
            api_head_ref="refs/tags/v1.4.0",
            execution_ref="refs/tags/v1.4.0",
        )
        for minted in (MINTED, dispatch, MINTED_PR):
            with self.subTest(minted.event):
                value = json.loads(json.dumps(minted.to_dict()))
                self.assertEqual(value["schema"], MINTED_SCHEMA)
                self.assertEqual(MintedRunner.from_dict(value), minted)
        self.assertIsNone(MINTED.to_dict()["pull_request"])

    def test_a_v1_or_inconsistent_record_is_refused(self):
        v1 = {
            k: v
            for k, v in MINTED.to_dict().items()
            if k
            not in (
                "api_head_sha",
                "api_head_ref",
                "execution_sha",
                "execution_ref",
                "pull_request",
            )
        }
        v1 |= {
            "schema": "literate-ai/release-runner-minted@1",
            "head_sha": HEAD,
            "ref": "refs/heads/main",
        }
        pull = MINTED_PR.to_dict()
        cases = {
            "v1": v1,
            "v1 fields under v2": {**v1, "schema": MINTED_SCHEMA},
            "pr executes its head": {**pull, "execution_sha": PR_HEAD},
            "pr wrong number": {**pull, "execution_ref": "refs/pull/498/merge"},
            "pr head ref": {**pull, "execution_ref": "refs/heads/feature/x"},
            "pr tag head": {**pull, "api_head_ref": "refs/tags/v1"},
            "pr without pull_request": {**pull, "pull_request": None},
            "pr base not a branch": {
                **pull,
                "pull_request": {**pull["pull_request"], "base_ref": "main"},
            },
            "pr extra key": {
                **pull,
                "pull_request": {**pull["pull_request"], "head_sha": PR_HEAD},
            },
            "push with pull_request": {
                **MINTED.to_dict(),
                "pull_request": pull["pull_request"],
            },
            "push executes another": {**MINTED.to_dict(), "execution_sha": "c" * 40},
            "push refs/pull": {
                **MINTED.to_dict(),
                "execution_ref": "refs/pull/1/merge",
                "api_head_ref": "refs/pull/1/merge",
            },
            "bad charset": {
                **MINTED.to_dict(),
                "api_head_ref": "refs/heads/a b",
                "execution_ref": "refs/heads/a b",
            },
            "newline": {**MINTED.to_dict(), "job_name": "gate\nX=1"},
            "newline ref": {
                **MINTED.to_dict(),
                "api_head_ref": "refs/heads/m\n",
                "execution_ref": "refs/heads/m\n",
            },
            "equals ref": {
                **MINTED.to_dict(),
                "api_head_ref": "refs/heads/a=b",
                "execution_ref": "refs/heads/a=b",
            },
            "other event": {**MINTED.to_dict(), "event": "schedule"},
            "uppercase sha": {
                **MINTED.to_dict(),
                "api_head_sha": "A" * 40,
                "execution_sha": "A" * 40,
            },
            "missing field": {
                k: v for k, v in MINTED.to_dict().items() if k != "execution_ref"
            },
        }
        for name, value in cases.items():
            with (
                self.subTest(name),
                self.assertRaises(ReceiptEvidencePipelineError) as caught,
            ):
                MintedRunner.from_dict(value)
            self.assertEqual(caught.exception.code, "runner.minted_invalid")


class ExpectedJobEnvironmentTests(unittest.TestCase):
    """The single defence projection every host launcher delivers."""

    def test_push_dispatch_and_pull_request_sets_are_exact(self):
        common = {
            "LITAI_E4_EXPECTED_RUN_ID": "901",
            "LITAI_E4_EXPECTED_RUN_ATTEMPT": "1",
        }
        self.assertEqual(
            expected_job_environment(MINTED),
            common
            | {
                "LITAI_E4_EXPECTED_EVENT": "push",
                "LITAI_E4_EXPECTED_EXECUTION_SHA": HEAD,
                "LITAI_E4_EXPECTED_EXECUTION_REF": "refs/heads/main",
                "LITAI_E4_EXPECTED_HEAD_SHA": HEAD,
            },
        )
        dispatch = replace(MINTED, event="workflow_dispatch")
        self.assertEqual(
            expected_job_environment(dispatch)["LITAI_E4_EXPECTED_EVENT"],
            "workflow_dispatch",
        )
        self.assertNotIn(
            "LITAI_E4_EXPECTED_BASE_SHA", expected_job_environment(dispatch)
        )
        self.assertEqual(
            expected_job_environment(MINTED_PR),
            common
            | {
                "LITAI_E4_EXPECTED_EVENT": "pull_request",
                "LITAI_E4_EXPECTED_EXECUTION_SHA": PR_MERGE,
                "LITAI_E4_EXPECTED_EXECUTION_REF": "refs/pull/497/merge",
                "LITAI_E4_EXPECTED_HEAD_SHA": PR_HEAD,
                "LITAI_E4_EXPECTED_BASE_SHA": PR_BASE,
            },
        )
        for minted in (MINTED, MINTED_PR):
            for name, value in expected_job_environment(minted).items():
                self.assertRegex(name, r"\ALITAI_E4_EXPECTED_[A-Z_]+\Z")
                self.assertRegex(value, r"\A[A-Za-z0-9._/-]+\Z")

    def test_an_injected_value_is_refused(self):
        forged = replace(MINTED)
        object.__setattr__(forged, "execution_ref", "refs/heads/main\nPATH=/tmp")
        with self.assertRaises(ReceiptEvidencePipelineError) as caught:
            expected_job_environment(forged)
        self.assertEqual(caught.exception.code, "runner.minted_invalid")
        with self.assertRaises(ReceiptEvidencePipelineError):
            expected_job_environment(MINTED.to_dict())

    def test_the_launcher_reads_only_this_runners_private_record(self):
        with tempfile.TemporaryDirectory() as temporary:
            # The canonical temporary path (macOS /var and NT 8.3 names are
            # aliases; the installed record directory is canonical).
            directory = Path(os.path.realpath(temporary))
            record = directory / "current.json"
            record.write_text(json.dumps(MINTED_PR.to_dict()))
            os.chmod(record, 0o600)
            minted = read_minted_record(record, runner_name=MINTED_PR.runner_name)
            self.assertEqual(minted, MINTED_PR)
            refusals = {"foreign": (record, "litai-e4-901-linux-other")}
            # A linked record and a linked record directory. On NT these are
            # junctions: no symlink privilege and no Developer Mode needed.
            elsewhere = directory / "elsewhere"
            elsewhere.mkdir()
            (elsewhere / "current.json").write_text(json.dumps(MINTED_PR.to_dict()))
            os.chmod(elsewhere / "current.json", 0o600)
            linked_record = directory / "linked-record"
            linked_record.mkdir()
            linked_dir = directory / "linked-dir"
            if os.name == "nt":
                from tests.support.fixtures_test_component_resolution_audit_store import (  # noqa: E501
                    create_windows_junction,
                )

                # The slot itself is a reparse point (a junction named like
                # the record) ...
                create_windows_junction(linked_record / "current.json", elsewhere)
                # ... or the record is reached through a junctioned directory.
                create_windows_junction(linked_dir, elsewhere)
            else:
                (linked_record / "current.json").symlink_to(elsewhere / "current.json")
                linked_dir.symlink_to(elsewhere, target_is_directory=True)
            refusals["linked record"] = (
                linked_record / "current.json",
                MINTED_PR.runner_name,
            )
            refusals["linked directory"] = (
                linked_dir / "current.json",
                MINTED_PR.runner_name,
            )
            # The same record through its real directory is accepted.
            self.assertEqual(
                read_minted_record(
                    elsewhere / "current.json", runner_name=MINTED_PR.runner_name
                ),
                MINTED_PR,
            )
            refusals["missing"] = (directory / "absent.json", MINTED_PR.runner_name)
            v1 = directory / "v1.json"
            v1.write_text(
                json.dumps(
                    {
                        **MINTED.to_dict(),
                        "schema": "literate-ai/release-runner-minted@1",
                    }
                )
            )
            os.chmod(v1, 0o600)
            refusals["v1"] = (v1, MINTED.runner_name)
            if os.name == "posix":
                # The mode check is POSIX-only in production (NT custody is
                # the SYSTEM/Administrators ACL of the record directory).
                shared = directory / "shared.json"
                shared.write_text(json.dumps(MINTED.to_dict()))
                os.chmod(shared, 0o644)
                refusals["shared"] = (shared, MINTED.runner_name)
            big = directory / "big.json"
            big.write_text(" " * 9000 + json.dumps(MINTED.to_dict()))
            os.chmod(big, 0o600)
            refusals["oversized"] = (big, MINTED.runner_name)
            for name, (path, runner) in refusals.items():
                with (
                    self.subTest(name),
                    self.assertRaises(ReceiptEvidencePipelineError) as caught,
                ):
                    read_minted_record(path, runner_name=runner)
                self.assertEqual(caught.exception.code, "runner.minted_invalid")


if __name__ == "__main__":
    unittest.main()

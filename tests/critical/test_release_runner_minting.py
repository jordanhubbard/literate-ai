"""The coordinator mints, confirms and retires exactly one JIT release runner.

Every control runs against the local TLS stand-in (no real API, no runner, no
host). Credentials (the API token and the JIT config) must never reach stdout,
stderr, an error message, the minted record or a request path.
"""

from __future__ import annotations

import io
import json
import os
import stat
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from dataclasses import replace
from pathlib import Path
from unittest import mock

from literate_ai.adapters.release_runner_admission import (
    admit_assigned_job,
    expected_job_environment,
)
from literate_ai.adapters.release_runner_minting import (
    JitConfig,
    MintRequest,
    confirm_minted_job,
    minted_runner,
    runner_api,
    unique_runner_name,
)
from literate_ai.application.receipt_evidence_pipeline import (
    ReceiptEvidencePipelineError,
)
from tests.critical.test_release_runner_admission import (
    MINTED_PR,
    PR_BASE,
    PR_HEAD,
    PR_MERGE,
    pr_state,
)
from tests.support.fake_github_api import FakeGitHub

TOKEN = "test-token"
CONFIG = "JIT-SECRET-CONFIG"
HEAD = "a" * 40
BLOB = "b" * 40
REQUEST = MintRequest(
    repository="jordanhubbard/literate-ai",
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
    platform="linux",
)
PR_REQUEST = replace(
    REQUEST,
    api_head_sha=PR_HEAD,
    api_head_ref="refs/heads/feature/x",
    execution_sha=PR_MERGE,
    execution_ref="refs/pull/497/merge",
    event="pull_request",
    pull_request=dict(MINTED_PR.pull_request),
)
DISPATCH_REQUEST = replace(REQUEST, event="workflow_dispatch")


class _Interrupted(BaseException):
    """Stands in for KeyboardInterrupt without disturbing the test runner."""


class MintingTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.api = FakeGitHub()
        cls.addClassCleanup(cls.api.close)

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.directory = Path(directory.name)
        os.chmod(self.directory, 0o700)
        self.record = self.directory / "minted.json"
        for key in (
            "jit_status",
            "jit_runner_name",
            "delete_status",
            "jit_config",
            "jit_omit",
            "jit_drop_connection",
            "pulls",
            "commits",
        ):
            self.api.state.pop(key, None)
        self.api.state.update(
            public=True,
            run={
                "id": 901,
                "run_attempt": 1,
                "head_sha": HEAD,
                "event": "push",
                "path": ".github/workflows/ci.yml",
                "head_branch": "main",
                "status": "queued",
            },
            jobs=[],
            runners={},
            jit_requests=[],
            requests=[],
            contents={(".github/workflows/ci.yml", HEAD): {"sha": BLOB}},
        )
        self.delivered: list[JitConfig] = []
        self.out, self.err = io.StringIO(), io.StringIO()
        self.enterContext(redirect_stdout(self.out))
        self.enterContext(redirect_stderr(self.err))
        self.addCleanup(self.assert_no_credential_leak)

    def client(self):
        return runner_api(
            REQUEST.repository,
            token=TOKEN,
            api=self.api.origin,
            tls_context=self.api.client_context,
        )

    def job(self, minted, **fields):
        job = {
            "id": 77,
            "run_id": 901,
            "run_attempt": 1,
            "head_sha": HEAD,
            "name": minted.job_name,
            "runner_id": int(minted.runner_id),
            "runner_name": minted.runner_name,
            "status": "in_progress",
            "conclusion": None,
        }
        job.update(fields)
        return job

    def mint(self, request=REQUEST):
        return minted_runner(
            self.client(),
            request,
            record_path=self.record,
            deliver=self.delivered.append,
        )

    def assert_no_credential_leak(self):
        texts = [self.out.getvalue(), self.err.getvalue()]
        texts += [repr(item) for item in self.delivered]
        texts += [repr(r) for r in self.api.state["requests"]]
        texts += [str(e) for e in getattr(self, "errors", [])]
        if self.record.exists():
            texts.append(self.record.read_text())
        for text in texts:
            self.assertNotIn(CONFIG, text)
            self.assertNotIn(TOKEN, text.replace("Bearer test-token", ""))

    def refused(self, code, body):
        with self.assertRaises(ReceiptEvidencePipelineError) as caught:
            body()
        self.errors = [*getattr(self, "errors", []), caught.exception]
        self.assertEqual(caught.exception.code, code)
        self.assertNotIn(CONFIG, str(caught.exception))
        self.assertNotIn("leak", str(caught.exception))
        return caught.exception

    def assert_retired(self):
        self.assertEqual(self.api.state["runners"], {})
        self.assertFalse(self.record.exists())

    def test_mint_admit_confirm_and_retire(self):
        with self.mint() as minted:
            # The protected record: exactly the minted runner, private, outside the job.
            mode = stat.S_IMODE(self.record.stat().st_mode)
            if os.name == "posix":
                self.assertEqual(mode, 0o600)
            self.assertEqual(json.loads(self.record.read_text()), minted.to_dict())
            self.assertEqual(minted.runner_id, "4242")
            self.assertEqual(list(self.api.state["runners"]), [4242])
            (request,) = self.api.state["jit_requests"]
            self.assertEqual(request["labels"], ["self-hosted", "litai-e4-901-linux"])
            self.assertEqual(request["runner_group_id"], 1)
            (config,) = self.delivered
            self.assertEqual(config.reveal(), CONFIG)
            self.assertEqual(repr(config), "JitConfig(<redacted>)")
            # The worker's hook admits exactly this job while it runs ...
            self.api.state["jobs"] = [self.job(minted)]
            self.assertEqual(
                admit_assigned_job(
                    minted,
                    api=self.api.origin,
                    tls_context=self.api.client_context,
                )["id"],
                77,
            )
            # ... and the coordinator confirms it after it concluded.
            self.api.state["jobs"] = [
                self.job(minted, status="completed", conclusion="success")
            ]
            self.assertEqual(confirm_minted_job(self.client(), minted)["id"], 77)
        self.assert_retired()

    def test_every_mint_has_a_fresh_name(self):
        names = {unique_runner_name(REQUEST) for _ in range(64)}
        self.assertEqual(len(names), 64)
        self.assertTrue(all(n.startswith("litai-e4-901-linux-") for n in names))

    def test_a_second_job_on_the_runner_is_not_confirmed_and_still_retired(self):
        def body():
            with self.mint() as minted:
                self.api.state["jobs"] = [
                    self.job(minted, status="completed", conclusion="success"),
                    self.job(
                        minted,
                        id=78,
                        name="release-gate / other",
                        status="completed",
                        conclusion="success",
                    ),
                ]
                confirm_minted_job(self.client(), minted)

        self.refused("runner.confirm_failed", body)
        self.assert_retired()

    def test_an_unfinished_or_foreign_job_is_not_confirmed(self):
        for name, fields in (
            ("in progress", {}),
            ("not completed", {"status": "in_progress", "conclusion": "success"}),
            ("no conclusion", {"status": "completed"}),
            ("other name", {"name": "x", "status": "completed", "conclusion": "y"}),
            ("other head", {"head_sha": "c" * 40, "status": "completed"}),
        ):
            with self.subTest(name), self.mint() as minted:
                self.api.state["jobs"] = [self.job(minted, **fields)]
                self.refused(
                    "runner.confirm_failed",
                    lambda m=minted: confirm_minted_job(self.client(), m),
                )
            self.assert_retired()

    def test_a_refused_mint_leaves_nothing_and_echoes_no_body(self):
        self.api.state["jit_status"] = 403

        def body():
            with self.mint():
                self.fail("the body must not run")

        self.refused("runner.mint_refused", body)
        self.assertEqual(self.delivered, [])
        self.assert_retired()

    def test_another_run_is_refused_before_any_mint(self):
        for name, request in (
            ("head", replace(REQUEST, api_head_sha="c" * 40, execution_sha="c" * 40)),
            ("event", DISPATCH_REQUEST),
            ("path", replace(REQUEST, workflow_path=".github/workflows/x.yml")),
            (
                "ref",
                replace(
                    REQUEST,
                    api_head_ref="refs/heads/other",
                    execution_ref="refs/heads/other",
                ),
            ),
        ):
            with self.subTest(name):

                def body(r=request):
                    with self.mint(r):
                        self.fail("the body must not run")

                self.refused("runner.run_mismatch", body)
                self.assertEqual(self.api.state["jit_requests"], [])
        self.api.state["run"]["status"] = "completed"
        self.refused("runner.run_mismatch", lambda: self.mint().__enter__())
        self.assertEqual(self.api.state["jit_requests"], [])

    def test_requests_split_the_api_head_from_the_execution_commit(self):
        tag = replace(
            DISPATCH_REQUEST,
            api_head_ref="refs/tags/v1.4.0",
            execution_ref="refs/tags/v1.4.0",
        )
        for request in (REQUEST, DISPATCH_REQUEST, tag, PR_REQUEST):
            self.assertIsInstance(request, MintRequest)
        for name, fields in (
            (
                "refs/pull on a push",
                {
                    "api_head_ref": "refs/pull/1/merge",
                    "execution_ref": "refs/pull/1/merge",
                },
            ),
            ("push executes another commit", {"execution_sha": "c" * 40}),
            ("push executes another ref", {"execution_ref": "refs/heads/x"}),
            ("push with a pull request", {"pull_request": PR_REQUEST.pull_request}),
            (
                "dispatch refs/pull",
                {
                    "event": "workflow_dispatch",
                    "api_head_ref": "refs/pull/1/merge",
                    "execution_ref": "refs/pull/1/merge",
                },
            ),
            (
                "dispatch executes another commit",
                {"event": "workflow_dispatch", "execution_sha": "c" * 40},
            ),
            ("unsupported event", {"event": "schedule"}),
            ("unsupported event 2", {"event": "pull_request_target"}),
            ("a bare ref", {"api_head_ref": "main", "execution_ref": "main"}),
        ):
            with self.subTest(name):
                self.refused(
                    "runner.mint_invalid", lambda f=fields: replace(REQUEST, **f)
                )
        for name, fields in (
            ("PR on refs/heads", {"execution_ref": "refs/heads/feature/x"}),
            ("PR wrong number", {"execution_ref": "refs/pull/498/merge"}),
            ("PR executes its head", {"execution_sha": PR_HEAD}),
            ("PR executes its base", {"execution_sha": PR_BASE}),
            ("PR without binding", {"pull_request": None}),
            ("PR tag head", {"api_head_ref": "refs/tags/v1"}),
        ):
            with self.subTest(name):
                self.refused(
                    "runner.mint_invalid", lambda f=fields: replace(PR_REQUEST, **f)
                )

    def test_a_dispatch_run_is_minted_like_a_push(self):
        self.api.state["run"]["event"] = "workflow_dispatch"
        with self.mint(DISPATCH_REQUEST) as minted:
            self.assertEqual(minted.event, "workflow_dispatch")
            self.assertEqual(minted.execution_sha, minted.api_head_sha)
            self.assertIsNone(minted.pull_request)
            self.assertEqual(
                expected_job_environment(minted)["LITAI_E4_EXPECTED_EVENT"],
                "workflow_dispatch",
            )
        self.assert_retired()
        # A dispatch record against a push run (event mismatch).
        self.api.state["run"]["event"] = "push"
        self.api.state["jit_requests"] = []

        def body():
            with self.mint(DISPATCH_REQUEST):
                self.fail("the body must not run")

        self.refused("runner.run_mismatch", body)
        self.assertEqual(self.api.state["jit_requests"], [])

    def serve_pr(self, **state):
        self.api.state.update(pr_state(**state))

    def test_a_pull_request_is_minted_admitted_and_confirmed_on_its_head(self):
        self.serve_pr()
        with self.mint(PR_REQUEST) as minted:
            self.assertEqual(json.loads(self.record.read_text()), minted.to_dict())
            self.assertEqual(
                (minted.api_head_sha, minted.execution_sha, minted.pull_request),
                (PR_HEAD, PR_MERGE, PR_REQUEST.pull_request),
            )
            # The API job head is A, never the merge commit.
            self.api.state["jobs"] = [self.job(minted, head_sha=PR_HEAD)]
            admit_assigned_job(
                minted, api=self.api.origin, tls_context=self.api.client_context
            )
            self.api.state["jobs"] = [
                self.job(
                    minted, head_sha=PR_MERGE, status="completed", conclusion="success"
                )
            ]
            self.refused(
                "runner.confirm_failed",
                lambda m=minted: confirm_minted_job(self.client(), m),
            )
            self.api.state["jobs"] = [
                self.job(
                    minted, head_sha=PR_HEAD, status="completed", conclusion="success"
                )
            ]
            self.assertEqual(confirm_minted_job(self.client(), minted)["id"], 77)
        self.assert_retired()

    def test_a_pull_request_that_is_not_the_bound_one_is_never_minted(self):
        stale, fork = "runner.pull_request_stale", "runner.fork_refused"
        repo = {"full_name": REQUEST.repository}
        entry = {
            "number": 497,
            "head": {"ref": "feature/x", "sha": PR_HEAD},
            "base": {"ref": "release/1.4", "sha": PR_BASE},
        }
        for name, code, state, request in (
            (
                "fork head_repository",
                fork,
                {"run": {"head_repository": {"full_name": "fork/r"}}},
                PR_REQUEST,
            ),
            (
                "fork pull head",
                fork,
                {
                    "pull": {
                        "head": {
                            "ref": "feature/x",
                            "sha": PR_HEAD,
                            "repo": {"full_name": "f/r"},
                        }
                    }
                },
                PR_REQUEST,
            ),
            ("zero pull_requests", stale, {"run": {"pull_requests": []}}, PR_REQUEST),
            (
                "two pull_requests",
                stale,
                {"run": {"pull_requests": [entry, {**entry, "number": 498}]}},
                PR_REQUEST,
            ),
            (
                "wrong N",
                stale,
                {},
                replace(
                    PR_REQUEST,
                    execution_ref="refs/pull/498/merge",
                    pull_request={**PR_REQUEST.pull_request, "number": "498"},
                ),
            ),
            (
                "head.sha is not A",
                stale,
                {"pull": {"head": {"ref": "feature/x", "sha": "4" * 40, "repo": repo}}},
                PR_REQUEST,
            ),
            (
                "merge_commit_sha is not M",
                stale,
                {"pull": {"merge_commit_sha": "5" * 40}},
                PR_REQUEST,
            ),
            (
                "no merge commit",
                stale,
                {"pull": {"merge_commit_sha": None}},
                PR_REQUEST,
            ),
            (
                "parents [A, B]",
                stale,
                {"commit": {"parents": [{"sha": PR_HEAD}, {"sha": PR_BASE}]}},
                PR_REQUEST,
            ),
            (
                "single parent",
                stale,
                {"commit": {"parents": [{"sha": PR_BASE}]}},
                PR_REQUEST,
            ),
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
                PR_REQUEST,
            ),
            (
                "base.ref is not the reviewed base",
                stale,
                {"pull": {"base": {"ref": "main", "sha": PR_BASE, "repo": repo}}},
                PR_REQUEST,
            ),
            (
                "base moved",
                stale,
                {
                    "pull": {
                        "base": {"ref": "release/1.4", "sha": "6" * 40, "repo": repo}
                    }
                },
                PR_REQUEST,
            ),
            ("closed", stale, {"pull": {"state": "closed"}}, PR_REQUEST),
            (
                "a push request for the PR run",
                "runner.run_mismatch",
                {},
                replace(REQUEST, api_head_sha=PR_HEAD, execution_sha=PR_HEAD),
            ),
        ):
            with self.subTest(name):
                self.serve_pr(**state)

                def body(r=request):
                    with self.mint(r):
                        self.fail("the body must not run")

                self.refused(code, body)
                self.assertEqual(self.api.state["jit_requests"], [])
                self.assertFalse(self.record.exists())

    def test_a_misnamed_minted_runner_is_still_retired(self):
        self.api.state["jit_runner_name"] = "someone-else"

        def body():
            with self.mint():
                self.fail("the body must not run")

        self.refused("runner.mint_invalid", body)
        self.assertEqual(self.delivered, [])
        self.assert_retired()

    def test_an_existing_record_is_never_overwritten_and_the_runner_retired(self):
        self.record.write_text("held")

        def body():
            with self.mint():
                self.fail("the body must not run")

        self.refused("runner.record_exists", body)
        self.assertEqual(self.record.read_text(), "held")
        self.assertEqual(self.api.state["runners"], {})
        self.assertEqual(self.delivered, [])
        self.record.unlink()

    def test_a_shared_record_directory_is_refused(self):
        if os.name != "posix":
            self.skipTest("POSIX permission bits only")
        os.chmod(self.directory, 0o755)
        self.addCleanup(os.chmod, self.directory, 0o700)

        def body():
            with self.mint():
                self.fail("the body must not run")

        self.refused("runner.record_invalid", body)
        self.assert_retired()

    def test_every_exit_retires_and_preserves_the_original_failure(self):
        for name, failure in (
            ("error", RuntimeError("body failed")),
            ("interrupt", _Interrupted()),
        ):
            with self.subTest(name):
                with self.assertRaises(type(failure)) as caught:
                    with self.mint():
                        raise failure
                self.assertIs(caught.exception, failure)
                self.assert_retired()

        def failing_delivery(_config):
            raise RuntimeError("launcher failed")

        with self.assertRaisesRegex(RuntimeError, "launcher failed"):
            with minted_runner(
                self.client(),
                REQUEST,
                record_path=self.record,
                deliver=failing_delivery,
            ):
                self.fail("the body must not run")
        self.assert_retired()

    def test_a_teardown_failure_is_reported_but_never_hides_a_body_failure(self):
        self.api.state["delete_status"] = 500

        def ok():
            with self.mint():
                pass

        self.refused("runner.retire_failed", ok)
        self.assertFalse(self.record.exists())
        with self.assertRaisesRegex(RuntimeError, "body failed"):
            with self.mint():
                raise RuntimeError("body failed")
        self.assertFalse(self.record.exists())
        self.api.state["delete_status"] = None
        self.api.state["runners"] = {}

    def test_a_registered_runner_with_an_empty_config_is_retired(self):
        # Codex counter (1): the id must stay reachable for cleanup.
        self.api.state["jit_config"] = ""

        def body():
            with self.mint():
                self.fail("the body must not run")

        self.refused("runner.mint_invalid", body)
        self.assertEqual(self.delivered, [])
        self.assert_retired()

    def test_a_partial_record_write_is_removed_and_the_runner_retired(self):
        # Codex counter (2): the exclusive creator owns its partial record.
        def partial(value, stream, **_options):
            stream.write('{"schema": ')
            raise OSError("disk full")

        with mock.patch(
            "literate_ai.adapters.release_runner_minting.json.dump", partial
        ):
            with self.assertRaisesRegex(OSError, "disk full"):
                with self.mint():
                    self.fail("the body must not run")
        self.assertEqual(self.delivered, [])
        self.assert_retired()

    def test_an_orphaned_runner_is_named_never_silent(self):
        # Codex counter (3): the original failure stays first and carries a
        # sanitized note naming the runner id that could not be deleted.
        self.api.state["delete_status"] = 500
        failure = RuntimeError("body failed")
        with self.assertRaises(RuntimeError) as caught:
            with self.mint():
                raise failure
        self.assertIs(caught.exception, failure)
        notes = " ".join(getattr(caught.exception, "__notes__", []))
        self.assertIn("runner 4242 may still be registered", notes)
        self.assertNotIn("leak", notes)
        self.assertNotIn(CONFIG, notes)
        self.assertFalse(self.record.exists())

        def succeeded():
            with self.mint():
                pass

        error = self.refused("runner.retire_failed", succeeded)
        self.assertIn("runner 4243 may still be registered", str(error))
        self.api.state["delete_status"] = None
        self.api.state["runners"] = {}

    def test_a_known_id_is_retired_whatever_else_is_invalid(self):
        # Codex residual (36fe33328): a 201 with a valid id but no name.
        self.api.state["jit_omit"] = ("name",)

        def body():
            with self.mint():
                self.fail("the body must not run")

        self.refused("runner.mint_invalid", body)
        self.assertEqual(self.delivered, [])
        self.assert_retired()

    def test_an_unknown_registration_is_reported_by_name_not_retired(self):
        # No id in the answer, or no answer at all after the POST: retirement
        # cannot be claimed; the unique name is reported for reconciliation.
        for name, state in (
            ("no id", {"jit_omit": ("id",)}),
            ("dropped", {"jit_drop_connection": True}),
        ):
            with self.subTest(name):
                self.api.state.update(state)
                with self.assertRaises(ReceiptEvidencePipelineError) as caught:
                    with self.mint():
                        self.fail("the body must not run")
                self.errors = [*getattr(self, "errors", []), caught.exception]
                (registered,) = self.api.state["runners"].values()
                text = " ".join(
                    [str(caught.exception), *getattr(caught.exception, "__notes__", [])]
                )
                self.assertIn("registration unknown", text)
                self.assertIn(registered["name"], text)
                self.assertNotIn("retired", text)
                self.assertFalse(self.record.exists())
                self.assertEqual(self.delivered, [])
                for key in state:
                    self.api.state.pop(key)
                self.api.state["runners"] = {}

    def test_the_token_is_sent_only_as_an_authorization_header(self):
        with self.mint():
            pass
        for request in self.api.state["requests"]:
            self.assertNotIn(TOKEN, request[1])
        self.assert_retired()


if __name__ == "__main__":
    unittest.main()

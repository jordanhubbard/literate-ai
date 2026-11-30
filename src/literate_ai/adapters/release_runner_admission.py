"""Trusted admission for a just-in-time release-gate runner (inactive).

A runner label is public and a workflow controls its own steps, so neither can
prove which job a self-hosted runner is about to run. This owner sits outside
job-controlled code: the coordinator mints one single-use runner for one exact
release-gate job and records what it minted; the worker's runner runs
:func:`admit_assigned_job` as its job-started hook (``ACTIONS_RUNNER_HOOK_JOB_STARTED``,
configured on the host, not in the workflow) before any job step. It asks the
GitHub API which job is actually assigned to this runner and refuses unless that
job is exactly the minted one:

* the run id and attempt, head SHA, event and ref (from the run object);
* the workflow path, and the workflow file's blob at that head equal to the blob
  the reviewer computed from the reviewed checkout;
* exactly one job assigned to this runner name, with the minted job name.

A refusal exits non-zero (the runner fails the job before its steps) and the
coordinator tears the runner down. Public-repository reads need no credential,
so no token lives on the worker for admission.
"""

from __future__ import annotations

import json
import ssl
from dataclasses import dataclass
from urllib.parse import quote

from literate_ai.application.receipt_evidence_pipeline import (
    ReceiptEvidencePipelineError,
)

from .github_run_provenance import API, GitHubRunProvenance

MINTED_SCHEMA = "literate-ai/release-runner-minted@1"


def _error(code: str, message: str) -> None:
    raise ReceiptEvidencePipelineError(code, message)


@dataclass(frozen=True, slots=True)
class MintedRunner:
    """What the coordinator minted one runner for; written by the coordinator."""

    repository: str
    # The API-issued id of the runner the JIT endpoint created, and its name.
    runner_id: str
    runner_name: str
    run_id: str
    run_attempt: str
    head_sha: str
    ref: str
    event: str
    workflow_path: str
    workflow_blob: str
    job_name: str

    def to_dict(self) -> dict[str, str]:
        return {
            "schema": MINTED_SCHEMA,
            **{k: getattr(self, k) for k in self.__dataclass_fields__},
        }

    @classmethod
    def from_dict(cls, value) -> MintedRunner:
        if not isinstance(value, dict) or value.get("schema") != MINTED_SCHEMA:
            _error("runner.minted_invalid", "not a minted-runner record")
        fields = {k: v for k, v in value.items() if k != "schema"}
        if set(fields) != set(cls.__dataclass_fields__) or any(
            not isinstance(v, str) or not v for v in fields.values()
        ):
            _error("runner.minted_invalid", "minted-runner fields")
        return cls(**fields)


class _PublicReader(GitHubRunProvenance):
    """Unauthenticated public-repository reads through the provenance transport."""

    def __init__(self, repository: str, *, api: str, tls_context) -> None:
        super().__init__(
            repository, token="public-read", api=api, tls_context=tls_context
        )

    def _fetch(self, url, *, authorized, limit):
        return super()._fetch(url, authorized=False, limit=limit)


def admit_assigned_job(
    minted: MintedRunner,
    *,
    api: str = API,
    tls_context: ssl.SSLContext | None = None,
) -> dict:
    """The job assigned to this runner, only if it is exactly the minted job."""

    reader = _PublicReader(minted.repository, api=api, tls_context=tls_context)
    run = reader._json(f"/actions/runs/{minted.run_id}/attempts/{minted.run_attempt}")
    if (
        str(run.get("id")) != minted.run_id
        or str(run.get("run_attempt")) != minted.run_attempt
        or run.get("head_sha") != minted.head_sha
        or run.get("event") != minted.event
        or run.get("path") != minted.workflow_path
        or f"refs/tags/{run.get('head_branch')}" != minted.ref
        and f"refs/heads/{run.get('head_branch')}" != minted.ref
    ):
        _error("runner.run_mismatch", "the run is not the minted run")
    contents = reader._json(
        f"/contents/{quote(minted.workflow_path)}?ref={minted.head_sha}"
    )
    if contents.get("sha") != minted.workflow_blob:
        _error("runner.workflow_mismatch", "the workflow file is not the reviewed blob")
    jobs = reader._paged(
        f"/actions/runs/{minted.run_id}/attempts/{minted.run_attempt}/jobs", "jobs"
    )
    # The current assignment: this exact runner id (a name can be reissued or
    # remembered on a finished job), in progress, in the minted attempt.
    on_runner = [
        job
        for job in jobs
        if str(job.get("runner_id")) == minted.runner_id
        or job.get("runner_name") == minted.runner_name
    ]
    current = [
        job
        for job in on_runner
        if str(job.get("runner_id")) == minted.runner_id
        and job.get("runner_name") == minted.runner_name
        and job.get("status") == "in_progress"
        and job.get("conclusion") is None
        and str(job.get("run_attempt")) == minted.run_attempt
    ]
    if len(on_runner) != 1 or len(current) != 1:
        _error(
            "runner.job_mismatch",
            "this runner does not hold exactly one current in-progress job",
        )
    (job,) = current
    if (
        job.get("name") != minted.job_name
        or str(job.get("run_id")) != minted.run_id
        or job.get("head_sha") != minted.head_sha
        or not str(job.get("id", "")).isdecimal()
    ):
        _error("runner.job_mismatch", "the assigned job is not the minted job")
    return job


def main(arguments=None, *, api: str = API, tls_context=None) -> int:
    """The job-started hook: admit or refuse before any job step runs.

    The host installs it as ``ACTIONS_RUNNER_HOOK_JOB_STARTED`` running
    ``python -m literate_ai.adapters.release_runner_admission --minted <record>``.
    """

    import argparse
    import sys

    parser = argparse.ArgumentParser(description="release runner admission hook")
    parser.add_argument("--minted", required=True, help="host-owned minted record")
    args = parser.parse_args(arguments)
    try:
        with open(args.minted, encoding="utf-8") as stream:
            minted = MintedRunner.from_dict(json.load(stream))
        job = admit_assigned_job(minted, api=api, tls_context=tls_context)
    except (OSError, ValueError) as exc:
        print(f"release-runner admission refused: {exc}", file=sys.stderr)
        return 1
    print(f"release-runner admission: job {job.get('id')} admitted")
    return 0


__all__ = ["MINTED_SCHEMA", "MintedRunner", "admit_assigned_job", "main"]


if __name__ == "__main__":
    raise SystemExit(main())

"""Trusted admission for a just-in-time release-gate runner (inactive).

A runner label is public and a workflow controls its own steps, so neither can
prove which job a self-hosted runner is about to run. This owner sits outside
job-controlled code: the coordinator mints one single-use runner for one exact
release-gate job and records what it minted; the worker's runner runs
:func:`admit_assigned_job` as its job-started hook (``ACTIONS_RUNNER_HOOK_JOB_STARTED``,
configured on the host, not in the workflow) as the first pre-job step. It asks the
GitHub API which job is actually assigned to this runner and refuses unless that
job is exactly the minted one:

* the run id and attempt, head SHA, event and ref (from the run object);
* the workflow path, and the workflow file's blob at that head equal to the blob
  the reviewer computed from the reviewed checkout;
* exactly one job assigned to this runner name, with the minted job name.

A refusal is a FAIL-STOP, not an exit status (D79). The runner (v2.338.2,
``StepsRunner``) treats a failing job-started hook as a failed step and then still
evaluates every later step's condition, so a workflow step with ``if: always()``
would run after a hook that merely exited non-zero. On refusal the hook therefore
asks the per-mint launcher (:mod:`literate_ai.adapters.release_runner_launcher`),
through its job-writable request directory, to stop the runner, and waits for the
launcher's acknowledgement for this exact mint, read from the custodian-only ACK
directory, that the runner's WHOLE tree has been killed and reaped before it
returns (if the hook itself is in that tree it simply dies with it). Every
non-admission path does this: a refusal, a malformed record, an API, transport
or unexpected error, an interrupt. Without a confirmation, or
without a usable launcher channel, it never returns. What is guaranteed is
exactly that: no job step starts after a refusal, provided the launcher owns the
runner's tree (a POSIX process group or a systemd unit; on Windows the
custodian-owned Job Object, native proof pending) and the root-owned hook wrapper
(``release_runner_channel.py hook``, standard library only) runs this hook, so
a crash, timeout, startup or import failure of this module also stops the mint.
The coordinator then retires the runner. Public-repository reads need no
credential, so no token lives on the worker for admission.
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


def _never_return() -> None:
    """No launcher channel is known, so no stop can be confirmed: never return."""

    import time

    while True:
        time.sleep(3600)


def main(
    arguments=None,
    *,
    api: str = API,
    tls_context=None,
    wait=None,
    never=_never_return,
    environ=None,
) -> int:
    """The job-started hook: admit (exit 0) or FAIL-STOP.

    Installed behind the root-owned hook wrapper as ``python -I -m
    literate_ai.adapters.release_runner_admission --minted <record>
    --request-dir <job-writable request dir> --ack-dir <custodian-only ACK dir>``.
    EVERY path other than an explicit admission (a refusal, a malformed record,
    an API, transport or unexpected error, an interrupt) requests the stop and
    returns only after the launcher acknowledged, for this exact mint, that the
    runner's whole tree is gone. Without usable arguments or a mint identity it
    never returns. Returning a non-zero status earlier would let ``if: always()``
    steps run (D79).
    """

    import argparse
    import os
    import sys
    from pathlib import Path

    from .release_runner_channel import (
        MINT_ENVIRONMENT,
        record_admitted,
        request_stop,
        wait_for_stopped,
    )

    environ = os.environ if environ is None else environ
    parser = argparse.ArgumentParser(description="release runner admission hook")
    parser.add_argument("--minted", required=True, help="host-owned minted record")
    parser.add_argument("--request-dir", required=True, help="job-writable requests")
    parser.add_argument("--ack-dir", required=True, help="custodian-only ACKs")
    parser.add_argument(
        "--ack-owner-uid", type=int, default=None, help="the launcher's uid (POSIX)"
    )
    parser.add_argument(
        "--ack-custodian-sid", default=None, help="the custodian's SID (Windows)"
    )
    try:
        args = parser.parse_args(arguments)
        request_dir, ack_dir = Path(args.request_dir), Path(args.ack_dir)
        owner_uid = args.ack_owner_uid
        custodian_sid = args.ack_custodian_sid
    except SystemExit as exc:
        if exc.code == 0:
            # --help: administrative, before any admission; never a fail-stop.
            # The installed hook's fixed arguments never take this path.
            raise
        never()
        raise AssertionError("an unusable hook must not return") from None
    except BaseException:  # noqa: BLE001 - any other unusable invocation
        never()
        raise AssertionError("an unusable hook must not return") from None
    mint_id = environ.get(MINT_ENVIRONMENT)
    try:
        with open(args.minted, encoding="utf-8") as stream:
            minted = MintedRunner.from_dict(json.load(stream))
        mint_id = mint_id or minted.runner_name
        job = admit_assigned_job(minted, api=api, tls_context=tls_context)
        if not isinstance(job, dict) or job.get("id") is None:
            raise ValueError("admission returned no job")
    except BaseException as exc:  # noqa: BLE001 - every refusal path fail-stops
        reason = f"release-runner admission refused: {type(exc).__name__}: {exc}"
        try:
            print(reason[:500], file=sys.stderr, flush=True)
        except BaseException:  # noqa: BLE001 - a diagnostic never skips the stop
            pass
        if not mint_id:
            never()  # no mint identity: no acknowledgement can be matched
            raise AssertionError("an unidentified refusal must not return") from None
        try:
            request_stop(request_dir, mint_id=mint_id, reason=reason)
        except BaseException as failure:  # noqa: BLE001 - still wait below
            try:
                print(f"release-runner stop request failed: {failure}", file=sys.stderr)
            except BaseException:  # noqa: BLE001
                pass
        # Returns only once the launcher acknowledged this mint's tree is gone;
        # otherwise it never returns.
        if wait is not None:
            wait(ack_dir, mint_id)
        else:
            wait_for_stopped(
                ack_dir,
                mint_id=mint_id,
                owner_uid=owner_uid,
                custodian_sid=custodian_sid,
            )
        return 1
    try:
        record_admitted(request_dir, mint_id=mint_id)
    except OSError as exc:
        # Without the record the launcher's admission deadline stops the mint.
        print(f"release-runner admitted record failed: {exc}", file=sys.stderr)
    print(f"release-runner admission: job {job.get('id')} admitted")
    return 0


__all__ = ["MINTED_SCHEMA", "MintedRunner", "admit_assigned_job", "main"]


if __name__ == "__main__":
    raise SystemExit(main())

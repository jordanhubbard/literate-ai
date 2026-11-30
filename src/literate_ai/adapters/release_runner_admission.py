"""Trusted admission for a just-in-time release-gate runner (inactive).

A runner label is public and a workflow controls its own steps, so neither can
prove which job a self-hosted runner is about to run. This owner sits outside
job-controlled code: the coordinator mints one single-use runner for one exact
release-gate job and records what it minted; the worker's runner runs
:func:`admit_assigned_job` as its job-started hook (``ACTIONS_RUNNER_HOOK_JOB_STARTED``,
configured on the host, not in the workflow) as the first pre-job step. It asks the
GitHub API which job is actually assigned to this runner and refuses unless that
job is exactly the minted one:

* the run id and attempt, API head SHA, event and API head ref (from the run
  object);
* the workflow path, and the workflow file's blob at the EXECUTION commit equal to
  the blob the reviewer computed from the reviewed checkout;
* for a ``pull_request`` run, the same pull request, unchanged: same number, head
  A and base B in the run's ``pull_requests`` snapshot and in ``pulls/N``, the
  same-repository head (forks are refused), the open state, the pinned merge
  commit M as GitHub's current ``merge_commit_sha``, and M's parents exactly
  ``[B, A]``. Any drift is a refusal; nothing is substituted or recomputed;
* exactly one job assigned to this runner name, with the minted job name.

Two commits are bound separately (``literate-ai/release-runner-minted@2``). The
API head (``api_head_sha``/``api_head_ref``) is what the run and job objects
report: the pushed or dispatched commit, or a pull request's head A. The
execution commit (``execution_sha``/``execution_ref``) is what the job checks out
and runs (``github.sha``/``github.ref``): the same commit for ``push`` and
``workflow_dispatch``, and the merge commit M on ``refs/pull/N/merge`` for a
``pull_request``. A ``@1`` record is refused, never upgraded.
:func:`expected_job_environment` is the single projection of a record into the
job-visible defence variables the host launchers set; those steps are defence in
depth only, this hook is the trusted owner.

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
import os
import re
import ssl
from dataclasses import dataclass
from urllib.parse import quote

from literate_ai.application.receipt_evidence_pipeline import (
    ReceiptEvidencePipelineError,
)

from .github_run_provenance import API, GitHubRunProvenance

MINTED_SCHEMA = "literate-ai/release-runner-minted@2"
PUSH_EVENTS = ("push", "workflow_dispatch")
PULL_REQUEST = "pull_request"
EVENTS = (*PUSH_EVENTS, PULL_REQUEST)
MAX_MINTED_BYTES = 8192
_NUMBER = re.compile(r"[1-9][0-9]{0,19}\Z")
_SHA = re.compile(r"[0-9a-f]{40}\Z")
_API_REF = re.compile(r"refs/(?:heads|tags)/[A-Za-z0-9._/-]+\Z")
_BASE_REF = re.compile(r"refs/heads/[A-Za-z0-9._/-]+\Z")
_PULL_REF = re.compile(r"refs/pull/([1-9][0-9]{0,19})/merge\Z")
_EVENT = re.compile(r"(?:push|workflow_dispatch|pull_request)\Z")
_PULL_FIELDS = ("number", "base_ref", "base_sha")


def _error(code: str, message: str) -> None:
    raise ReceiptEvidencePipelineError(code, message)


def _matches(pattern: re.Pattern, value) -> bool:
    return isinstance(value, str) and pattern.fullmatch(value) is not None


def require_run_identity(
    *,
    event,
    api_head_sha,
    api_head_ref,
    execution_sha,
    execution_ref,
    pull_request,
    code: str,
) -> None:
    """The v2 head/execution split, for a request and for a minted record alike.

    ``push`` and ``workflow_dispatch``: a ``refs/heads``/``refs/tags`` ref whose
    head IS the execution commit, and no pull request. ``pull_request``: a
    same-repository head branch, the execution ref ``refs/pull/<N>/merge`` of the
    bound pull request N, an execution commit different from the head, and a
    ``refs/heads`` base. Every other event is refused.
    """

    if not _matches(_SHA, api_head_sha) or not _matches(_SHA, execution_sha):
        _error(code, "head and execution SHAs are 40-hex")
    if event in PUSH_EVENTS:
        if (
            not _matches(_API_REF, api_head_ref)
            or execution_ref != api_head_ref
            or execution_sha != api_head_sha
            or pull_request is not None
        ):
            _error(code, f"a {event} run executes exactly its API head and ref")
        return
    if event != PULL_REQUEST:
        _error(code, "the event is not push, workflow_dispatch or pull_request")
    if (
        not isinstance(pull_request, dict)
        or set(pull_request) != set(_PULL_FIELDS)
        or not _matches(_NUMBER, pull_request["number"])
        or not _matches(_BASE_REF, pull_request["base_ref"])
        or not _matches(_SHA, pull_request["base_sha"])
    ):
        _error(code, "a pull_request run binds its number, base ref and base SHA")
    if not _matches(_BASE_REF, api_head_ref):
        _error(code, "a pull request's API head ref is its head branch")
    if execution_ref != f"refs/pull/{pull_request['number']}/merge":
        _error(code, "a pull request executes refs/pull/<number>/merge")
    if execution_sha in (api_head_sha, pull_request["base_sha"]) or (
        api_head_sha == pull_request["base_sha"]
    ):
        _error(code, "a pull request's merge, head and base commits are distinct")


@dataclass(frozen=True, slots=True)
class MintedRunner:
    """What the coordinator minted one runner for; written by the coordinator."""

    repository: str
    # The API-issued id of the runner the JIT endpoint created, and its name.
    runner_id: str
    runner_name: str
    run_id: str
    run_attempt: str
    # What the run and job objects report (a pull request's head A) ...
    api_head_sha: str
    api_head_ref: str
    # ... and what the job checks out and runs (github.sha / github.ref; a pull
    # request's merge commit M on refs/pull/N/merge).
    execution_sha: str
    execution_ref: str
    event: str
    workflow_path: str
    workflow_blob: str
    job_name: str
    # None, or {"number", "base_ref", "base_sha"} for a pull_request run.
    pull_request: dict | None = None

    def __post_init__(self) -> None:
        strings = [
            getattr(self, name)
            for name in self.__dataclass_fields__
            if name != "pull_request"
        ]
        if any(not isinstance(value, str) or not value for value in strings) or any(
            any(ord(c) < 0x20 or ord(c) == 0x7F for c in value) for value in strings
        ):
            _error("runner.minted_invalid", "minted-runner fields")
        if (
            not _matches(_NUMBER, self.runner_id)
            or not _matches(_NUMBER, self.run_id)
            or not _matches(_NUMBER, self.run_attempt)
            or not _matches(_SHA, self.workflow_blob)
        ):
            _error("runner.minted_invalid", "minted-runner identifiers")
        require_run_identity(
            event=self.event,
            api_head_sha=self.api_head_sha,
            api_head_ref=self.api_head_ref,
            execution_sha=self.execution_sha,
            execution_ref=self.execution_ref,
            pull_request=self.pull_request,
            code="runner.minted_invalid",
        )
        if self.pull_request is not None:
            object.__setattr__(self, "pull_request", dict(self.pull_request))

    def to_dict(self) -> dict:
        value = {k: getattr(self, k) for k in self.__dataclass_fields__}
        if self.pull_request is not None:
            value["pull_request"] = dict(self.pull_request)
        return {"schema": MINTED_SCHEMA, **value}

    @classmethod
    def from_dict(cls, value) -> MintedRunner:
        # A @1 record (one head_sha/ref for both meanings) is refused, never
        # upgraded: it cannot say which commit the job executes.
        if not isinstance(value, dict) or value.get("schema") != MINTED_SCHEMA:
            _error("runner.minted_invalid", "not a minted-runner@2 record")
        fields = {k: v for k, v in value.items() if k != "schema"}
        if set(fields) != set(cls.__dataclass_fields__):
            _error("runner.minted_invalid", "minted-runner fields")
        return cls(**fields)


def expected_job_environment(minted: MintedRunner) -> dict[str, str]:
    """The job-visible defence projection of one protected minted record.

    The single producer every host launcher merges into the runner environment;
    ``.github/workflows/ci.yml`` (release-gate) compares it with ``github.*`` and
    the checkout. Defence in depth only: it is job-visible environment, never
    attestation. Each value is re-validated against its own pattern, so no value
    carries whitespace, ``=`` or a newline (the Windows ``.env`` line format).
    """

    if not isinstance(minted, MintedRunner):
        _error("runner.minted_invalid", "not a minted-runner record")
    environment = {
        "LITAI_E4_EXPECTED_RUN_ID": (minted.run_id, _NUMBER),
        "LITAI_E4_EXPECTED_RUN_ATTEMPT": (minted.run_attempt, _NUMBER),
        "LITAI_E4_EXPECTED_EVENT": (minted.event, _EVENT),
        "LITAI_E4_EXPECTED_EXECUTION_SHA": (minted.execution_sha, _SHA),
        "LITAI_E4_EXPECTED_EXECUTION_REF": (
            minted.execution_ref,
            _PULL_REF if minted.event == PULL_REQUEST else _API_REF,
        ),
        "LITAI_E4_EXPECTED_HEAD_SHA": (minted.api_head_sha, _SHA),
    }
    if minted.event == PULL_REQUEST:
        environment["LITAI_E4_EXPECTED_BASE_SHA"] = (
            minted.pull_request["base_sha"],
            _SHA,
        )
    projected = {}
    for name, (value, pattern) in environment.items():
        if not _matches(pattern, value):
            _error("runner.minted_invalid", f"{name} is not well formed")
        projected[name] = value
    return projected


def read_minted_record(path, *, runner_name: str) -> MintedRunner:
    """Read this host's protected record for exactly ``runner_name``.

    One bounded regular file, never through a link (the existing no-follow
    reader): neither the record nor its directory may be a symlink, junction or
    other reparse point (the directory must already be its own canonical
    path). On POSIX it must be owned by the reading custodian and private
    (0600). A missing, linked, shared, malformed, ``@1`` or foreign record is
    refused (``runner.minted_invalid``).
    """

    import stat
    from pathlib import Path

    from literate_ai.projects import ProjectError
    from literate_ai.test_receipts import _read_bounded

    path = Path(os.path.abspath(path))
    try:
        parent = os.path.normcase(str(path.parent))
        if os.path.normcase(os.path.realpath(path.parent)) != parent:
            _error("runner.minted_invalid", "the record directory is linked")
        status = os.lstat(path)
        if not stat.S_ISREG(status.st_mode) or getattr(
            status, "st_file_attributes", 0
        ) & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0):
            _error("runner.minted_invalid", "the minted record is not a plain file")
        if os.name == "posix" and (
            status.st_uid != os.geteuid() or status.st_mode & 0o077
        ):
            _error("runner.minted_invalid", "the minted record is not private")
        content = _read_bounded(
            path,
            code="runner.minted_invalid",
            label="minted record",
            maximum_bytes=MAX_MINTED_BYTES,
        )
        minted = MintedRunner.from_dict(json.loads(content))
    except ReceiptEvidencePipelineError:
        raise
    except (OSError, ValueError, ProjectError) as exc:
        raise ReceiptEvidencePipelineError(
            "runner.minted_invalid", "no readable minted record"
        ) from exc
    if minted.runner_name != runner_name:
        _error("runner.minted_invalid", "the minted record is for another runner")
    return minted


def require_run_binding(reader, minted, *, code: str) -> dict:
    """The run attempt, and for a pull request the same unchanged pull request.

    Shared by the coordinator (before minting) and the trusted admission hook
    (re-read). ``minted`` is a :class:`MintedRunner` or a mint request with the
    same fields. Returns the run object.
    """

    run = reader._json(f"/actions/runs/{minted.run_id}/attempts/{minted.run_attempt}")
    branch = run.get("head_branch")
    if (
        str(run.get("id")) != minted.run_id
        or str(run.get("run_attempt")) != minted.run_attempt
        or run.get("head_sha") != minted.api_head_sha
        or run.get("event") != minted.event
        or run.get("path") != minted.workflow_path
        or not isinstance(branch, str)
        or minted.api_head_ref
        not in (
            (f"refs/heads/{branch}",)
            if minted.event == PULL_REQUEST
            else (f"refs/heads/{branch}", f"refs/tags/{branch}")
        )
    ):
        _error(code, "the run is not the minted run")
    if minted.event == PULL_REQUEST:
        require_pull_request(reader, minted, run)
    return run


def _full_name(value) -> object:
    return value.get("full_name") if isinstance(value, dict) else None


def require_pull_request(reader, minted, run: dict) -> None:
    """The run's pull request is still exactly the bound A, B and M.

    The custodian JIT route serves same-repository pull requests only: a fork's
    head (or a foreign base) is refused (``runner.fork_refused``). Any drift of
    the head, the base or GitHub's current merge commit, a closed pull request,
    or a merge commit whose parents are not exactly ``[B, A]`` is stale
    (``runner.pull_request_stale``). No parent-only fallback: a recomputed merge
    commit is a refusal, never substituted.
    """

    pull = minted.pull_request
    number, base_ref, base_sha = pull["number"], pull["base_ref"], pull["base_sha"]
    head_a, merge_m = minted.api_head_sha, minted.execution_sha
    branch = minted.api_head_ref.removeprefix("refs/heads/")
    base_branch = base_ref.removeprefix("refs/heads/")
    if _full_name(run.get("head_repository")) != minted.repository or (
        _full_name(run.get("repository")) != minted.repository
    ):
        _error("runner.fork_refused", "only same-repository pull requests")
    snapshot = run.get("pull_requests")
    if not isinstance(snapshot, list) or len(snapshot) != 1:
        _error("runner.pull_request_stale", "the run is not for exactly one PR")
    (entry,) = snapshot
    entry = entry if isinstance(entry, dict) else {}
    head = entry.get("head") if isinstance(entry.get("head"), dict) else {}
    base = entry.get("base") if isinstance(entry.get("base"), dict) else {}
    if (
        str(entry.get("number")) != number
        or head.get("sha") != head_a
        or head.get("ref") != branch
        or base.get("sha") != base_sha
        or base.get("ref") != base_branch
    ):
        _error("runner.pull_request_stale", "the run's pull request moved")
    current = reader._json(f"/pulls/{number}")
    head = current.get("head") if isinstance(current.get("head"), dict) else {}
    base = current.get("base") if isinstance(current.get("base"), dict) else {}
    if _full_name(head.get("repo")) != minted.repository or (
        _full_name(base.get("repo")) != minted.repository
    ):
        _error("runner.fork_refused", "only same-repository pull requests")
    if (
        str(current.get("number")) != number
        or current.get("state") != "open"
        or head.get("sha") != head_a
        or head.get("ref") != branch
        or base.get("ref") != base_branch
        or base.get("sha") != base_sha
        or current.get("merge_commit_sha") != merge_m
    ):
        _error("runner.pull_request_stale", "the pull request is not as minted")
    commit = reader._json(f"/git/commits/{merge_m}")
    parents = commit.get("parents")
    if (
        commit.get("sha") != merge_m
        or not isinstance(parents, list)
        or [p.get("sha") if isinstance(p, dict) else None for p in parents]
        != [base_sha, head_a]
    ):
        _error("runner.pull_request_stale", "the merge commit is not [base, head]")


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
    require_run_binding(reader, minted, code="runner.run_mismatch")
    # The workflow file the job EXECUTES: the merge commit's for a pull request.
    contents = reader._json(
        f"/contents/{quote(minted.workflow_path)}?ref={minted.execution_sha}"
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
        or job.get("head_sha") != minted.api_head_sha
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


__all__ = [
    "EVENTS",
    "MINTED_SCHEMA",
    "MintedRunner",
    "admit_assigned_job",
    "expected_job_environment",
    "main",
    "read_minted_record",
    "require_pull_request",
    "require_run_binding",
    "require_run_identity",
]


if __name__ == "__main__":
    raise SystemExit(main())

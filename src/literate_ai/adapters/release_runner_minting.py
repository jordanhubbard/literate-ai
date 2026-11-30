"""Mint, confirm and retire one just-in-time release-gate runner (inactive).

The coordinator half of the trusted runner path; the worker half is
:mod:`literate_ai.adapters.release_runner_admission` (the job-started hook).
For one exact release-gate job of one exact run attempt, the coordinator:

1. reads the run attempt from the API and requires the reviewed API head, event
   and workflow path; for a ``pull_request`` run also the same unchanged pull
   request (number, head A, base B, same repository), GitHub's current merge
   commit equal to the pinned execution commit M, and M's parents exactly
   ``[B, A]`` (``release_runner_admission.require_run_binding``);
2. mints one single-use runner through the repository JIT endpoint
   (``POST /repos/{owner}/{repo}/actions/runners/generate-jitconfig``) under a
   unique name, with the public per-run routing label;
3. delivers the protected minted record (0600, created exclusively, never
   overwritten) to where the runner host's admission hook reads it, outside any
   job, through a record sink: :class:`LocalRecordSink` on this host, or the
   custodian receiver over SSH
   (:mod:`literate_ai.adapters.release_runner_record_delivery`);
4. hands the JIT config to the runner launcher through an injected callable;
5. after the job, confirms through the API that exactly the minted job ran on
   exactly the minted runner id and concluded;
6. on EVERY exit (success, refusal, error, interrupt) deletes the runner if it is
   still registered and removes its record by exact runner name.

Credentials: the API token and the JIT config are credentials. Minting needs a
repository-ADMIN caller: a classic token with the ``repo`` scope, or a
fine-grained token with Administration: write on this repository. The workflow
``GITHUB_TOKEN`` CANNOT mint runners, so this runs only on the coordinator, with
the coordinator's own credential passed in explicitly; no job and no runner host
ever holds it. The JIT config is held in :class:`JitConfig`,
whose ``repr``/``str`` are redacted, and leaves this module only through the
``deliver`` callable. Neither is printed, logged, put in an error message, a
record or a command line. Nothing here runs today: no runner is registered and no
host is configured until the activation review.
"""

from __future__ import annotations

import http.client
import json
import os
import re
import secrets
import ssl
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

from literate_ai.application.receipt_evidence_pipeline import (
    ReceiptEvidencePipelineError,
)

from .github_run_provenance import API, MAX_API_BYTES, GitHubRunProvenance
from .release_runner_admission import (
    MintedRunner,
    require_run_binding,
    require_run_identity,
)

PLATFORMS = ("linux", "macos", "windows")
DEFAULT_RUNNER_GROUP_ID = 1
_RUN_ID = re.compile(r"[1-9][0-9]{0,19}\Z")
_SHA = re.compile(r"[0-9a-f]{40}\Z")


def _error(code: str, message: str) -> None:
    raise ReceiptEvidencePipelineError(code, message)


class JitConfig:
    """An encoded JIT runner configuration: a credential, never displayed."""

    __slots__ = ("_value",)

    def __init__(self, value: str) -> None:
        if not isinstance(value, str) or not value:
            _error("runner.mint_invalid", "the JIT endpoint returned no config")
        self._value = value

    def reveal(self) -> str:
        return self._value

    def __repr__(self) -> str:
        return "JitConfig(<redacted>)"

    __str__ = __repr__


@dataclass(frozen=True, slots=True)
class MintRequest:
    """The one release-gate job a runner is minted for (reviewed inputs).

    ``api_head_sha``/``api_head_ref`` are what the run and job objects report;
    ``execution_sha``/``execution_ref`` are what the job checks out and runs.
    ``push`` and ``workflow_dispatch`` (a ``refs/heads`` or ``refs/tags`` ref)
    execute exactly their API head. A ``pull_request`` executes the merge commit
    M pinned here, on ``refs/pull/<N>/merge``, and binds ``pull_request``
    (``number``, ``base_ref``, ``base_sha``). Every other event is refused.
    """

    repository: str
    run_id: str
    run_attempt: str
    api_head_sha: str
    api_head_ref: str
    execution_sha: str
    execution_ref: str
    event: str
    workflow_path: str
    workflow_blob: str
    job_name: str
    platform: str
    pull_request: dict | None = None

    def __post_init__(self) -> None:
        if (
            not isinstance(self.run_id, str)
            or not _RUN_ID.fullmatch(self.run_id)
            or not isinstance(self.run_attempt, str)
            or not _RUN_ID.fullmatch(self.run_attempt)
            or not isinstance(self.workflow_blob, str)
            or not _SHA.fullmatch(self.workflow_blob)
            or self.platform not in PLATFORMS
            or not all(
                isinstance(value, str) and value
                for value in (
                    self.repository,
                    self.event,
                    self.workflow_path,
                    self.job_name,
                )
            )
        ):
            _error("runner.mint_invalid", "the mint request is not well formed")
        require_run_identity(
            event=self.event,
            api_head_sha=self.api_head_sha,
            api_head_ref=self.api_head_ref,
            execution_sha=self.execution_sha,
            execution_ref=self.execution_ref,
            pull_request=self.pull_request,
            code="runner.mint_invalid",
        )
        if self.pull_request is not None:
            object.__setattr__(self, "pull_request", dict(self.pull_request))

    @property
    def label(self) -> str:
        """The public routing label of the release-gate job (routes only)."""

        return f"litai-e4-{self.run_id}-{self.platform}"


class GitHubRunnerApi(GitHubRunProvenance):
    """Authenticated repository-runner calls over the provenance transport."""

    def _send(self, method: str, path: str, body: dict | None = None):
        url = f"{self._api}/repos/{self._repository}{path}"
        parsed = urlsplit(url)
        connection = http.client.HTTPSConnection(
            parsed.hostname,
            parsed.port,
            timeout=self._timeout,
            context=self._context,
        )
        payload = b"" if body is None else json.dumps(body).encode()
        headers = {
            "Accept": "application/vnd.github+json",
            "Accept-Encoding": "identity",
            "Authorization": f"Bearer {self._token}",
            "User-Agent": "literate-ai",
        }
        if body is not None:
            headers["Content-Type"] = "application/json"
        try:
            connection.request(method, parsed.path, body=payload, headers=headers)
            response = connection.getresponse()
            content = response.read(MAX_API_BYTES + 1)
        except (OSError, http.client.HTTPException) as exc:
            raise ReceiptEvidencePipelineError(
                "runner.transport", "runner API transport failed"
            ) from exc
        finally:
            connection.close()
        if len(content) > MAX_API_BYTES:
            _error("runner.transport", "runner API answer exceeds its bound")
        return response.status, content

    def generate_jitconfig(self, *, name: str, labels: list[str], group: int):
        status, content = self._send(
            "POST",
            "/actions/runners/generate-jitconfig",
            {
                "name": name,
                "runner_group_id": group,
                "labels": labels,
                "work_folder": "_work",
            },
        )
        if status != 201:
            # Never echo the body: it may carry a config or token material.
            _error("runner.mint_refused", f"JIT endpoint answered {status}")
        # Never raises on metadata: the id, the name and the config are each
        # parsed on their own, so a valid known id always reaches the caller
        # (and teardown) even when everything else in the answer is invalid.
        try:
            value = json.loads(content)
        except ValueError:
            value = None
        runner = value.get("runner") if isinstance(value, dict) else None
        runner = runner if isinstance(runner, dict) else {}
        identity = runner.get("id")
        runner_id = (
            str(identity)
            if isinstance(identity, int)
            and not isinstance(identity, bool)
            or isinstance(identity, str)
            and identity.isdecimal()
            else None
        )
        runner_name = runner.get("name")
        encoded = value.get("encoded_jit_config") if isinstance(value, dict) else None
        return runner_id, runner_name, encoded

    def runner_registered(self, runner_id: str) -> bool:
        status, _ = self._send("GET", f"/actions/runners/{runner_id}")
        if status not in (200, 404):
            _error("runner.retire_failed", f"runner lookup answered {status}")
        return status == 200

    def delete_runner(self, runner_id: str) -> None:
        status, _ = self._send("DELETE", f"/actions/runners/{runner_id}")
        if status not in (204, 404):
            _error("runner.retire_failed", f"runner deletion answered {status}")


def unique_runner_name(request: MintRequest) -> str:
    """One fresh name per mint: never reused, even for the same job."""

    return f"{request.label}-{secrets.token_hex(8)}"


MAX_RECORD_BYTES = 8192
SLOT_LOCK_SECONDS = 30.0


@contextmanager
def _slot_lock(path: Path) -> Iterator[None]:
    """Serialize every put and remove of one slot across processes.

    The existing same-host advisory lock owner (``exclusive_cache_lock``) holds
    ``<slot>.lock`` beside the slot, so a remove's compare and unlink are atomic
    with respect to every other put or remove of that slot.
    """

    from literate_ai._cache_lock import CacheLockError, exclusive_cache_lock

    lock = Path(path).absolute().with_name(Path(path).name + ".lock")
    try:
        with exclusive_cache_lock(lock, timeout_seconds=SLOT_LOCK_SECONDS):
            yield
    except CacheLockError as exc:
        raise ReceiptEvidencePipelineError(
            "runner.record_locked", "the minted-record slot lock is unavailable"
        ) from exc


def _require_record_directory(parent: Path) -> None:
    if not parent.is_dir() or parent.is_symlink():
        _error("runner.record_invalid", "the record directory must exist")
    if os.name == "posix":
        status = parent.stat()
        if status.st_mode & 0o077:
            _error("runner.record_invalid", "the record directory must be private")
        if status.st_uid != os.geteuid():
            _error("runner.record_invalid", "the record directory is not ours")


def write_minted_record(path: Path, minted: MintedRunner) -> None:
    """Create the protected record exclusively (0600); never overwrite one."""

    path = Path(path)
    _require_record_directory(path.parent)
    with _slot_lock(path):
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
        try:
            descriptor = os.open(path, flags, 0o600)
        except FileExistsError:
            _error("runner.record_exists", "a minted record already exists there")
        # This call created the file exclusively, so it alone owns (and on any
        # failure removes) the partial record; a pre-existing file is never
        # touched.
        try:
            with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
                json.dump(minted.to_dict(), stream, sort_keys=True)
                stream.flush()
                os.fsync(stream.fileno())
        except BaseException:
            path.unlink(missing_ok=True)
            raise


def remove_minted_record(path: Path, runner_name: str) -> str:
    """Remove the slot only if it is exactly ``runner_name``'s valid record.

    Under the slot lock, returns ``removed``, ``absent`` or ``foreign`` (a VALID
    record of another runner, which is preserved). A slot that cannot be read as
    one bounded regular file holding a valid record is an UNKNOWN state: it is
    never removed and raises ``runner.record_unknown``, so no caller can report
    it as cleaned up.
    """

    from literate_ai.projects import ProjectError
    from literate_ai.test_receipts import _read_bounded

    path = Path(path)
    _require_record_directory(path.parent)
    with _slot_lock(path):
        try:
            path.lstat()
        except FileNotFoundError:
            return "absent"
        try:
            # The existing bounded regular-file reader: O_NOFOLLOW|O_NONBLOCK,
            # fstat before any read, stable identity after it.
            content = _read_bounded(
                path,
                code="runner.record_unknown",
                label="minted record",
                maximum_bytes=MAX_RECORD_BYTES,
            )
            minted = MintedRunner.from_dict(json.loads(content))
        except (ProjectError, ValueError, ReceiptEvidencePipelineError) as exc:
            raise ReceiptEvidencePipelineError(
                "runner.record_unknown", "the slot holds no readable minted record"
            ) from exc
        if minted.runner_name != runner_name:
            return "foreign"
        path.unlink()
        return "removed"


class LocalRecordSink:
    """The minted record on THIS host's custodian directory (single slot)."""

    def __init__(self, path: Path) -> None:
        self.path = Path(path)

    def __str__(self) -> str:
        return f"local {self.path}"

    def put(self, minted: MintedRunner) -> None:
        write_minted_record(self.path, minted)

    def remove(self, runner_name: str) -> str:
        return remove_minted_record(self.path, runner_name)


def _require_run(api: GitHubRunnerApi, request: MintRequest) -> None:
    run = require_run_binding(api, request, code="runner.run_mismatch")
    if run.get("status") not in ("queued", "in_progress", "waiting", "pending"):
        _error("runner.run_mismatch", "the run is not waiting for a runner")


def confirm_minted_job(api: GitHubRunnerApi, minted: MintedRunner) -> dict:
    """The minted job, only if it alone ran on the minted runner and concluded."""

    jobs = api._paged(
        f"/actions/runs/{minted.run_id}/attempts/{minted.run_attempt}/jobs", "jobs"
    )
    on_runner = [
        job
        for job in jobs
        if str(job.get("runner_id")) == minted.runner_id
        or job.get("runner_name") == minted.runner_name
    ]
    if len(on_runner) != 1:
        _error("runner.confirm_failed", "not exactly one job ran on the runner")
    (job,) = on_runner
    if (
        str(job.get("runner_id")) != minted.runner_id
        or job.get("runner_name") != minted.runner_name
        or job.get("name") != minted.job_name
        # The API job head: a pull request's head A, never the merge commit.
        or job.get("head_sha") != minted.api_head_sha
        or str(job.get("run_id")) != minted.run_id
        or job.get("status") != "completed"
        or job.get("conclusion") is None
    ):
        _error("runner.confirm_failed", "the runner did not run the minted job")
    return job


@contextmanager
def minted_runner(
    api: GitHubRunnerApi,
    request: MintRequest,
    *,
    record_path: Path | None = None,
    record_sink=None,
    deliver: Callable[[JitConfig], None],
    runner_group_id: int = DEFAULT_RUNNER_GROUP_ID,
) -> Iterator[MintedRunner]:
    """Mint one runner for ``request``; retire it and its record on every exit.

    The body runs while the runner is registered (typically: wait for the job,
    then :func:`confirm_minted_job`). Teardown runs on success, refusal, error
    and interrupt alike; a teardown failure is raised only when the body itself
    succeeded, so it never hides the original failure.
    """

    if not isinstance(api, GitHubRunnerApi):
        _error("runner.mint_invalid", "an explicit runner API is required")
    if (record_path is None) == (record_sink is None):
        _error("runner.mint_invalid", "exactly one record path or record sink")
    sink = LocalRecordSink(record_path) if record_sink is None else record_sink
    _require_run(api, request)
    name = unique_runner_name(request)
    runner_id: str | None = None
    # Once delivery was attempted, teardown removes the record by exact name:
    # a remote put can fail after the write, and only this runner's record is
    # ever removed.
    record_attempted = False
    try:
        try:
            runner_id, minted_name, encoded = api.generate_jitconfig(
                name=name,
                labels=["self-hosted", request.label],
                group=runner_group_id,
            )
        except ReceiptEvidencePipelineError as exc:
            if exc.code == "runner.transport":
                # The POST may have registered a runner whose id we never saw:
                # no retirement can be claimed, only bounded reconciliation.
                exc.add_note(_unknown_registration(name))
            raise
        if runner_id is None:
            _error(
                "runner.mint_invalid",
                "JIT endpoint answer has no runner id; " + _unknown_registration(name),
            )
        config = JitConfig(encoded)
        del encoded
        if minted_name != name:
            # The id is known, so teardown still retires what was registered.
            _error("runner.mint_invalid", "JIT endpoint minted another runner")
        minted = MintedRunner(
            repository=request.repository,
            runner_id=runner_id,
            runner_name=name,
            run_id=request.run_id,
            run_attempt=request.run_attempt,
            api_head_sha=request.api_head_sha,
            api_head_ref=request.api_head_ref,
            execution_sha=request.execution_sha,
            execution_ref=request.execution_ref,
            event=request.event,
            workflow_path=request.workflow_path,
            workflow_blob=request.workflow_blob,
            job_name=request.job_name,
            pull_request=request.pull_request,
        )
        record_attempted = True
        try:
            sink.put(minted)
        except ReceiptEvidencePipelineError as exc:
            if exc.code == "runner.record_exists":
                # Definitely not written: the slot holds another mint.
                record_attempted = False
            raise
        deliver(config)
        del config
        yield minted
    except BaseException as original:
        failure = _retire(api, runner_id, sink if record_attempted else None, name)
        if failure is not None:
            original.add_note(failure)
        raise
    else:
        failure = _retire(api, runner_id, sink, name)
        if failure is not None:
            _error("runner.retire_failed", failure)


def _unknown_registration(name: str) -> str:
    return (
        f"release runner registration unknown: a runner named {name} may be "
        "registered; reconcile by listing the repository runners by that name"
    )


def _retire(
    api: GitHubRunnerApi, runner_id: str | None, sink, runner_name: str
) -> str | None:
    """Retire the runner and record; return a sanitized failure, or None.

    The failure names the known runner id (never a response body or credential),
    so an orphan is never silent and never loses its identity.
    """

    failures = []
    if runner_id is not None:
        try:
            if api.runner_registered(runner_id):
                api.delete_runner(runner_id)
        except Exception as exc:  # noqa: BLE001 - reported, never swallowed
            code = getattr(exc, "code", type(exc).__name__)
            failures.append(
                f"runner {runner_id} may still be registered ({code}); "
                "delete it through the repository runner API"
            )
    if sink is not None:
        try:
            outcome = sink.remove(runner_name)
            if outcome not in ("removed", "absent", "foreign"):
                _error("runner.record_unknown", "the slot removal is unconfirmed")
        except Exception as exc:  # noqa: BLE001 - reported, never swallowed
            code = getattr(exc, "code", None) or getattr(exc, "errno", None)
            failures.append(
                f"minted record of runner {runner_name} on {sink} not confirmed "
                f"removed ({code or type(exc).__name__}); reconcile that slot"
            )
    return "release runner cleanup failed: " + "; ".join(failures) if failures else None


def runner_api(
    repository: str,
    *,
    token: str,
    api: str = API,
    tls_context: ssl.SSLContext | None = None,
) -> GitHubRunnerApi:
    """The explicit API client; the caller supplies the token, nothing defaults."""

    return GitHubRunnerApi(repository, token=token, api=api, tls_context=tls_context)


__all__ = [
    "DEFAULT_RUNNER_GROUP_ID",
    "GitHubRunnerApi",
    "JitConfig",
    "LocalRecordSink",
    "MintRequest",
    "confirm_minted_job",
    "minted_runner",
    "remove_minted_record",
    "runner_api",
    "unique_runner_name",
    "write_minted_record",
]

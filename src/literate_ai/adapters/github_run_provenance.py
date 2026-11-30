"""Authoritative run provenance for receipt evidence, read from the GitHub API.

The signer never accepts caller-authored job or artifact metadata. This owner reads,
for one exact run attempt of the head's own workflow:

* the run (id, attempt, head SHA, workflow path, completed status);
* every job of that attempt (id, rendered name, conclusion, runner labels, times);
* every artifact of the run (id, name, API-reported digest, expiry, workflow run);

and downloads each needed artifact immutably: the bytes must hash to the API digest
before anything reads them. Job and artifact names are derived from the head's own
workflow and profile rows (see :func:`expected_names`), never from the listing.
Discovery jobs must have succeeded, run on the executing job's runner label, and
completed before their executing job started.

It is inactive: nothing in the workflow calls it, and it needs an explicitly
supplied token.
"""

from __future__ import annotations

import hashlib
import http.client
import json
import re
import ssl
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime
from urllib.parse import urlsplit

from literate_ai.application.receipt_evidence_inventory import (
    E1_UNITTEST,
    E2_JUNIT,
    E3_WHEEL,
)
from literate_ai.application.receipt_evidence_pipeline import (
    PlannedJob,
    ReceiptEvidencePipelineError,
    VerifiedRunListing,
    _issue_verified_listing,
    bounded_zip_members,
    hosted_workspace,
    matrix_text,
)

API = "https://api.github.com"
# Artifact downloads redirect once to GitHub's blob storage.
DOWNLOAD_HOST_SUFFIXES = (".blob.core.windows.net", ".actions.githubusercontent.com")
MAX_ARTIFACT_BYTES = 64 * 1024 * 1024
MAX_API_BYTES = 8 * 1024 * 1024
_REPOSITORY = re.compile(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+\Z")


def _error(code: str, message: str) -> None:
    raise ReceiptEvidencePipelineError(code, message)


def _time(value: object) -> datetime:
    try:
        return datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError as exc:
        raise ReceiptEvidencePipelineError(
            "provenance.invalid", "API timestamp is invalid"
        ) from exc


@dataclass(frozen=True, slots=True)
class ExpectedJob:
    """The GitHub job and artifact names one planned job must have."""

    planned: PlannedJob
    job_name: str
    artifact: str
    discovery_job_name: str = ""
    discovery_artifact: str = ""
    discovery_prefix: str = ""
    wheel_artifact: str = ""


def expected_names(
    workflow: Mapping[str, object],
    rows: Sequence[Mapping[str, object]],
    planned: Sequence[PlannedJob],
) -> tuple[ExpectedJob, ...]:
    """Rendered job names and artifact names, from the head's workflow and rows."""

    jobs = workflow["jobs"]
    expected = []
    for item in planned:
        key = item.name.split("/", 1)[0]
        needs_discovery = any(
            step.evidence in (E1_UNITTEST, E2_JUNIT) for step in item.steps
        )
        wheel = ""
        if any(step.evidence == E3_WHEEL for step in item.steps):
            wheel = _wheel_artifact(jobs[key], item.row)
        if key == "checks":
            index = next(
                (i for i, row in enumerate(rows) if dict(row) == dict(item.row)), None
            )
            if index is None:
                _error("provenance.invalid", "planned row is not a profile row")
            expected.append(
                ExpectedJob(
                    item,
                    matrix_text(str(jobs[key]["name"]), item.row),
                    f"receipt-evidence-checks-{index}",
                    matrix_text(
                        str(jobs["receipt-evidence-discovery"]["name"]), item.row
                    )
                    if needs_discovery
                    else "",
                    f"receipt-evidence-discovery-checks-{index}"
                    if needs_discovery
                    else "",
                    "",
                    wheel,
                )
            )
        elif key == "macos-qualification":
            python, group = item.row["python"], item.row["group"]
            discovery = jobs["receipt-evidence-discovery-macos"]
            expected.append(
                ExpectedJob(
                    item,
                    matrix_text(str(jobs[key]["name"]), item.row),
                    f"receipt-evidence-macos-{python}-{group}",
                    matrix_text(str(discovery["name"]), {"python": python})
                    if needs_discovery
                    else "",
                    f"receipt-evidence-discovery-macos-{python}"
                    if needs_discovery
                    else "",
                    f"g{group}/" if needs_discovery else "",
                    wheel,
                )
            )
        else:
            # A release action must run as a workflow job to have CI provenance.
            action, platform = item.row["action"], item.row["platform"]
            name = f"{action} / {platform}"
            if name not in _rendered_job_names(jobs):
                _error(
                    "provenance.job_unbound",
                    f"release action {name} is not a workflow job of this run",
                )
            expected.append(
                ExpectedJob(item, name, f"receipt-evidence-{action}-{platform}")
            )
    return tuple(expected)


def _rendered_job_names(jobs: Mapping[str, Mapping[str, object]]) -> set[str]:
    """Every job display name the workflow renders over its own include rows."""

    names = set()
    for spec in jobs.values():
        matrix = (spec.get("strategy") or {}).get("matrix")
        rows = (matrix.get("include") if isinstance(matrix, dict) else None) or [{}]
        for row in rows if isinstance(rows, list) else [{}]:
            try:
                names.add(matrix_text(str(spec.get("name", "")), row))
            except ReceiptEvidencePipelineError:
                continue
    return names


def _wheel_artifact(spec: Mapping[str, object], row: Mapping[str, object]) -> str:
    from literate_ai.application.receipt_evidence_inventory import (
        _context,
        _platform,
        evaluate_condition,
    )

    context = _context(row, _platform(row))
    names = [
        matrix_text(str(step["with"]["name"]), row)
        for step in spec.get("steps", [])
        if str(step.get("uses", "")).startswith("actions/upload-artifact@")
        and (step.get("with") or {}).get("path") == "_build/ci-wheels"
        and evaluate_condition(step.get("if"), context)
    ]
    if len(names) != 1:
        _error("provenance.job_unbound", "no single qualified-wheel artifact")
    return names[0]


class GitHubRunProvenance:
    """Read one run attempt's jobs and artifacts and download them immutably."""

    def __init__(
        self,
        repository: str,
        *,
        token: str,
        api: str = API,
        tls_context: ssl.SSLContext | None = None,
        download_host_suffixes: Sequence[str] = DOWNLOAD_HOST_SUFFIXES,
        timeout_seconds: float = 60,
        workspace: Callable[[str], str] | None = None,
    ) -> None:
        if not _REPOSITORY.fullmatch(repository):
            _error("provenance.invalid", "repository must be owner/name")
        if not isinstance(token, str) or not re.fullmatch(r"[A-Za-z0-9_.-]+", token):
            _error("provenance.invalid", "an explicit API token is required")
        parsed = urlsplit(api)
        if parsed.scheme != "https" or not parsed.hostname:
            _error("provenance.invalid", "the API must be HTTPS")
        context = tls_context or ssl.create_default_context()
        if context.verify_mode != ssl.CERT_REQUIRED or not context.check_hostname:
            _error("provenance.invalid", "TLS verification is required")
        self._repository = repository
        self._token = token
        self._api = api.rstrip("/")
        self._context = context
        self._suffixes = tuple(download_host_suffixes)
        self._timeout = timeout_seconds
        self._workspace = workspace or (
            lambda platform: hosted_workspace(platform, repository)
        )

    # -- transport -------------------------------------------------------------

    def _fetch(
        self, url: str, *, authorized: bool, limit: int
    ) -> tuple[int, Mapping[str, str], bytes]:
        parsed = urlsplit(url)
        if parsed.scheme != "https" or not parsed.hostname:
            _error("provenance.transport", "only HTTPS is followed")
        connection = http.client.HTTPSConnection(
            parsed.hostname,
            parsed.port,
            timeout=self._timeout,
            context=self._context,
        )
        path = parsed.path + (f"?{parsed.query}" if parsed.query else "")
        headers = {"Accept-Encoding": "identity", "User-Agent": "literate-ai"}
        if authorized:
            headers.update(
                Authorization=f"Bearer {self._token}",
                Accept="application/vnd.github+json",
            )
        try:
            connection.request("GET", path, headers=headers)
            response = connection.getresponse()
            content = response.read(limit + 1)
            if len(content) > limit:
                _error("provenance.transport", "response exceeds its bound")
            return response.status, dict(response.getheaders()), content
        except (OSError, http.client.HTTPException) as exc:
            raise ReceiptEvidencePipelineError(
                "provenance.transport", "API transport failed"
            ) from exc
        finally:
            connection.close()

    def _json(self, path: str) -> dict:
        status, _, content = self._fetch(
            f"{self._api}/repos/{self._repository}{path}",
            authorized=True,
            limit=MAX_API_BYTES,
        )
        if status != 200:
            _error("provenance.api_refused", f"API answered {status} for {path}")
        try:
            value = json.loads(content)
        except ValueError as exc:
            raise ReceiptEvidencePipelineError(
                "provenance.invalid", "API answer is not JSON"
            ) from exc
        if not isinstance(value, dict):
            _error("provenance.invalid", "API answer is not an object")
        return value

    def _paged(self, path: str, key: str) -> list[dict]:
        items: list[dict] = []
        page = 1
        while True:
            value = self._json(f"{path}?per_page=100&page={page}")
            batch = value.get(key)
            if not isinstance(batch, list):
                _error("provenance.invalid", f"API answer has no {key}")
            items.extend(batch)
            if len(items) >= int(value.get("total_count", 0)) or not batch:
                break
            page += 1
            if page > 100:
                _error("provenance.invalid", "too many pages")
        if len(items) != int(value.get("total_count", len(items))):
            _error("provenance.invalid", f"incomplete {key} listing")
        return items

    def _download(self, artifact: Mapping[str, object]) -> bytes:
        status, headers, _ = self._fetch(
            f"{self._api}/repos/{self._repository}/actions/artifacts/"
            f"{artifact['id']}/zip",
            authorized=True,
            limit=0,
        )
        location = headers.get("Location") or headers.get("location")
        if status != 302 or not location:
            _error("provenance.download_refused", "artifact download did not redirect")
        host = urlsplit(location).hostname or ""
        if not any(host == s.lstrip(".") or host.endswith(s) for s in self._suffixes):
            _error("provenance.download_refused", "redirect to an unexpected host")
        status, _, content = self._fetch(
            location, authorized=False, limit=MAX_ARTIFACT_BYTES
        )
        if status != 200:
            _error("provenance.download_refused", "artifact bytes unavailable")
        if "sha256:" + hashlib.sha256(content).hexdigest() != artifact.get("digest"):
            _error(
                "provenance.digest_mismatch",
                "downloaded artifact is not the API-reported digest",
            )
        return content

    # -- the listing -----------------------------------------------------------

    def verified_listing(
        self,
        *,
        run_id: str,
        run_attempt: str,
        head_sha: str,
        workflow_path: str,
        expected: Sequence[ExpectedJob],
    ) -> VerifiedRunListing:
        run = self._json(f"/actions/runs/{run_id}/attempts/{run_attempt}")
        if (
            str(run.get("id")) != str(run_id)
            or str(run.get("run_attempt")) != str(run_attempt)
            or run.get("head_sha") != head_sha
            or run.get("path") != workflow_path
            or run.get("status") != "completed"
        ):
            _error(
                "provenance.run_mismatch",
                "the run attempt is not this head's completed workflow run",
            )
        jobs = self._paged(
            f"/actions/runs/{run_id}/attempts/{run_attempt}/jobs", "jobs"
        )
        artifacts = self._paged(f"/actions/runs/{run_id}/artifacts", "artifacts")

        def one(items, name, label):
            found = [item for item in items if item.get("name") == name]
            if len(found) != 1:
                _error("provenance.membership", f"{label} {name!r} is not unique")
            return found[0]

        def artifact(name):
            item = one(artifacts, name, "artifact")
            workflow_run = item.get("workflow_run") or {}
            if (
                item.get("expired")
                or str(workflow_run.get("id")) != str(run_id)
                or workflow_run.get("head_sha") != head_sha
            ):
                _error("provenance.membership", f"artifact {name} is not this run's")
            return item, self._download(item)

        job_entries: dict[str, dict] = {}
        discovery_entries: dict[str, dict] = {}
        workspace: dict[str, str] = {}
        for item in expected:
            job = one(jobs, item.job_name, "job")
            if str(job.get("run_attempt")) != str(run_attempt) or (
                job.get("head_sha") != head_sha
            ):
                _error("provenance.membership", f"job {item.job_name} is foreign")
            archive_item, outer = artifact(item.artifact)
            entry = {
                "steps": tuple(
                    (str(item.get("name")), str(item.get("conclusion")))
                    for item in job.get("steps") or ()
                ),
                "job_id": str(job["id"]),
                "conclusion": str(job.get("conclusion")),
                "artifact_id": str(archive_item["id"]),
                "artifact_name": item.artifact,
                "outer_digest": archive_item["digest"],
                "archive": _single_member(outer, "job.zip"),
            }
            if item.wheel_artifact:
                _, wheel_zip = artifact(item.wheel_artifact)
                entry["wheel_identity"] = _wheel_identity(wheel_zip)
            job_entries[item.planned.name] = entry
            workspace[item.planned.name] = self._workspace(item.planned.cell)
            if item.discovery_job_name:
                discovery_job = one(jobs, item.discovery_job_name, "job")
                if discovery_job.get("conclusion") != "success":
                    _error("provenance.discovery_failed", "discovery did not succeed")
                if list(discovery_job.get("labels") or ()) != list(
                    job.get("labels") or ()
                ):
                    _error(
                        "provenance.discovery_target",
                        "discovery ran on another runner target",
                    )
                if _time(discovery_job.get("completed_at")) > _time(
                    job.get("started_at")
                ):
                    _error(
                        "provenance.discovery_order",
                        "discovery did not complete before the job started",
                    )
                discovery_item, discovery_bytes = artifact(item.discovery_artifact)
                discovery_entries[item.planned.name] = {
                    "discovery_job_id": str(discovery_job["id"]),
                    "discovery_job_name": item.discovery_job_name,
                    "target": item.planned.target,
                    "artifact_id": str(discovery_item["id"]),
                    "artifact_name": item.discovery_artifact,
                    "archive": discovery_bytes,
                    "prefix": item.discovery_prefix,
                }
        return _issue_verified_listing(
            repository=f"https://github.com/{self._repository}",
            run_id=str(run_id),
            run_attempt=str(run_attempt),
            head_sha=head_sha,
            workflow_ref=str(run.get("path")) + "@" + str(run.get("head_branch")),
            workflow_sha=head_sha,
            started_at=int(_time(run.get("run_started_at")).timestamp()),
            finished_at=int(_time(run.get("updated_at")).timestamp()),
            jobs=job_entries,
            discovery=discovery_entries,
            workspace=workspace,
        )


def _single_member(outer: bytes, name: str) -> bytes:
    members = bounded_zip_members(outer)
    if list(members) != [name]:
        _error("provenance.artifact_shape", f"artifact must hold only {name}")
    return members[name]


def _wheel_identity(outer: bytes) -> str:
    """The qualified wheel's file identity, from separately verified bytes."""

    wheels = {
        name: content
        for name, content in bounded_zip_members(outer).items()
        if name.endswith(".whl")
    }
    if len(wheels) != 1:
        _error("provenance.artifact_shape", "exactly one qualified wheel")
    (content,) = wheels.values()
    return "sha256:" + hashlib.sha256(content).hexdigest()


__all__ = [
    "ExpectedJob",
    "GitHubRunProvenance",
    "VerifiedRunListing",
    "expected_names",
]

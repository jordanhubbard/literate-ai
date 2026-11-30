"""The separate evidence store: content-addressed assets of one GitHub release.

The reviewed design (G5/G6 A.5) keeps release evidence in a dedicated prerelease,
``evidence-<tag>`` (for example ``evidence-v1.4.0``, named from the reviewed
version before the release tag exists), separate from the release itself. Every
immutable object is an asset named ``sha256-<digest>``; each exact head's
verification plan and current map are the named assets ``plan-<head>.json`` and
``current-<head>.json``. Reads go to the release
asset API and follow exactly one redirect to GitHub's asset hosts; every object
is checked against its reference (size and digest) before it is returned. An
asset, once uploaded, is never replaced: a second upload of different bytes under
the same name refuses.

Writes need an explicitly supplied token. Nothing here runs in CI today.
"""

from __future__ import annotations

import hashlib
import http.client
import json
import re
import ssl
from collections.abc import Sequence
from urllib.parse import quote, urlsplit

from literate_ai.security.evidence import EvidenceNotFoundError, EvidenceStorageError
from literate_ai.security.evidence.storage import verify_evidence_bytes

from .github_run_provenance import API

UPLOADS = "https://uploads.github.com"
ASSET_HOST_SUFFIXES = (
    ".githubusercontent.com",
    ".blob.core.windows.net",
)
MAX_ASSET_BYTES = 16 * 1024 * 1024
_REPOSITORY = re.compile(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+\Z")
_TAG = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z")
_NAMED = re.compile(
    r"(?:(?:plan|current)-[0-9a-f]{40}|revocations-[1-9][0-9]{0,5})\.json\Z"
)
_REVOCATIONS = re.compile(r"revocations-([1-9][0-9]{0,5})\.json\Z")


def asset_name(digest: str) -> str:
    return f"sha256-{digest}"


class GitHubReleaseEvidenceStore:
    """Read (and, with a token, write) one release's evidence assets."""

    def __init__(
        self,
        repository: str,
        release_tag: str,
        *,
        token: str | None = None,
        writable: bool = False,
        target_commitish: str | None = None,
        api: str = API,
        uploads: str = UPLOADS,
        tls_context: ssl.SSLContext | None = None,
        asset_host_suffixes: Sequence[str] = ASSET_HOST_SUFFIXES,
        timeout_seconds: float = 60,
    ) -> None:
        if not _REPOSITORY.fullmatch(repository) or not _TAG.fullmatch(release_tag):
            raise EvidenceStorageError("evidence.storage.endpoint-invalid")
        if writable and (not token or not target_commitish):
            raise EvidenceStorageError("evidence.storage.credentials-invalid")
        context = tls_context or ssl.create_default_context()
        if context.verify_mode != ssl.CERT_REQUIRED or not context.check_hostname:
            raise EvidenceStorageError("evidence.storage.tls-invalid")
        for origin in (api, uploads):
            if urlsplit(origin).scheme != "https":
                raise EvidenceStorageError("evidence.storage.endpoint-invalid")
        self._repository = repository
        self._tag = release_tag
        self._token = token
        self._writable = writable
        self._target = target_commitish
        self._api = api.rstrip("/")
        self._uploads = uploads.rstrip("/")
        self._context = context
        self._suffixes = tuple(asset_host_suffixes)
        self._timeout = timeout_seconds
        self._release: dict | None = None

    def __repr__(self) -> str:
        return f"GitHubReleaseEvidenceStore({self._repository!r}, {self._tag!r})"

    # -- transport -------------------------------------------------------------

    def _call(
        self,
        method: str,
        url: str,
        *,
        body: bytes | None = None,
        content_type: str | None = None,
        accept: str = "application/vnd.github+json",
        authorized: bool = True,
        limit: int = MAX_ASSET_BYTES,
    ) -> tuple[int, dict, bytes]:
        parsed = urlsplit(url)
        if parsed.scheme != "https" or not parsed.hostname:
            raise EvidenceStorageError("evidence.storage.endpoint-invalid")
        connection = http.client.HTTPSConnection(
            parsed.hostname, parsed.port, timeout=self._timeout, context=self._context
        )
        headers = {
            "Accept": accept,
            "Accept-Encoding": "identity",
            "User-Agent": "literate-ai",
        }
        if authorized and self._token:
            headers["Authorization"] = f"Bearer {self._token}"
        if content_type:
            headers["Content-Type"] = content_type
        try:
            connection.request(
                method,
                parsed.path + (f"?{parsed.query}" if parsed.query else ""),
                body=body,
                headers=headers,
            )
            response = connection.getresponse()
            content = response.read(limit + 1)
            if len(content) > limit:
                raise EvidenceStorageError("evidence.storage.size-mismatch")
            return response.status, dict(response.getheaders()), content
        except EvidenceStorageError:
            raise
        except (OSError, http.client.HTTPException) as exc:
            raise EvidenceStorageError("evidence.storage.transport-failed") from exc
        finally:
            connection.close()

    def _json(self, method: str, path: str, body: dict | None = None):
        status, _, content = self._call(
            method,
            f"{self._api}/repos/{self._repository}{path}",
            body=None if body is None else json.dumps(body).encode(),
            content_type=None if body is None else "application/json",
        )
        return status, (json.loads(content) if content else None)

    # -- the release -----------------------------------------------------------

    def _assets(self, *, create: bool) -> dict[str, dict]:
        if self._release is None:
            status, release = self._json("GET", f"/releases/tags/{quote(self._tag)}")
            if status == 404:
                if not create:
                    raise EvidenceNotFoundError()
                status, release = self._json(
                    "POST",
                    "/releases",
                    {
                        "tag_name": self._tag,
                        "target_commitish": self._target,
                        "name": self._tag,
                        "body": "Release evidence store; not a release.",
                        "prerelease": True,
                        "make_latest": "false",
                    },
                )
                if status != 201:
                    raise EvidenceStorageError("evidence.storage.publication-refused")
            elif status != 200:
                raise EvidenceStorageError("evidence.storage.response-refused")
            if not release.get("prerelease"):
                raise EvidenceStorageError("evidence.storage.release-not-prerelease")
            self._release = release
        assets: dict[str, dict] = {}
        page = 1
        while True:
            status, batch = self._json(
                "GET",
                f"/releases/{self._release['id']}/assets?per_page=100&page={page}",
            )
            if status != 200 or not isinstance(batch, list):
                raise EvidenceStorageError("evidence.storage.response-refused")
            for asset in batch:
                if asset.get("name") in assets:
                    raise EvidenceStorageError("evidence.storage.duplicate-asset")
                assets[str(asset.get("name"))] = asset
            if len(batch) < 100:
                return assets
            page += 1

    def _download(self, asset: dict, size: int) -> bytes:
        """The asset's exact bytes: a direct 200, or one 302 to an asset host.

        The API may answer either way. A redirect is followed once, only to an
        allowed asset host, without the token; a further redirect refuses. Both
        paths bound the body to the declared size and require exactly it.
        """

        status, headers, content = self._call(
            "GET",
            f"{self._api}/repos/{self._repository}/releases/assets/{asset['id']}",
            accept="application/octet-stream",
            limit=size,
        )
        if status == 302:
            location = headers.get("Location") or headers.get("location") or ""
            parsed = urlsplit(location)
            host = parsed.hostname or ""
            if parsed.scheme != "https" or not any(
                host == s.lstrip(".") or host.endswith(s) for s in self._suffixes
            ):
                raise EvidenceStorageError("evidence.storage.response-refused")
            status, _, content = self._call(
                "GET",
                location,
                accept="application/octet-stream",
                authorized=False,
                limit=size,
            )
        if status != 200:
            raise EvidenceStorageError("evidence.storage.response-refused")
        if len(content) != size:
            raise EvidenceStorageError("evidence.storage.size-mismatch")
        return content

    # -- the CAS ---------------------------------------------------------------

    def get_bytes(self, reference) -> bytes:
        asset = self._assets(create=False).get(asset_name(reference.digest))
        if asset is None:
            raise EvidenceNotFoundError()
        if int(asset.get("size", -1)) != reference.size:
            raise EvidenceStorageError("evidence.storage.size-mismatch")
        return verify_evidence_bytes(reference, self._download(asset, reference.size))

    def put_bytes(self, content: bytes, *, media_type: str):
        from literate_ai.contracts.blobs import BlobRef

        reference = BlobRef(
            hashlib.sha256(content).hexdigest(), len(content), media_type=media_type
        )
        self._upload(asset_name(reference.digest), content)
        verify_evidence_bytes(reference, self.get_bytes(reference))
        return reference

    def _upload(self, name: str, content: bytes) -> None:
        if not self._writable:
            raise EvidenceStorageError("evidence.storage.read-only")
        assets = self._assets(create=True)
        existing = assets.get(name)
        if existing is None:
            status, _, _ = self._call(
                "POST",
                f"{self._uploads}/repos/{self._repository}/releases/"
                f"{self._release['id']}/assets?name={quote(name)}",
                body=content,
                content_type="application/octet-stream",
            )
            if status != 201:
                raise EvidenceStorageError("evidence.storage.publication-refused")
            existing = self._assets(create=False).get(name)
            if existing is None:
                raise EvidenceStorageError("evidence.storage.publication-refused")
        # Never replace: whatever is there must be exactly these bytes.
        if self._download(existing, len(content)) != content:
            raise EvidenceStorageError("evidence.storage.publication-mismatch")

    # -- named documents -------------------------------------------------------

    def get_named(self, name: str, *, limit: int = 4 * 1024 * 1024) -> bytes:
        if not _NAMED.fullmatch(name):
            raise EvidenceStorageError("evidence.storage.name-invalid")
        asset = self._assets(create=False).get(name)
        if asset is None:
            raise EvidenceNotFoundError()
        size = int(asset.get("size", -1))
        if not 0 < size <= limit:
            raise EvidenceStorageError("evidence.storage.size-mismatch")
        content = self._download(asset, size)
        if len(content) != size:
            raise EvidenceStorageError("evidence.storage.size-mismatch")
        return content

    def put_named(self, name: str, content: bytes) -> None:
        if not _NAMED.fullmatch(name):
            raise EvidenceStorageError("evidence.storage.name-invalid")
        self._upload(name, content)

    def revocation_versions(self) -> list[int]:
        """The published revocation document versions, ascending."""

        try:
            assets = self._assets(create=False)
        except EvidenceNotFoundError:
            return []
        return sorted(
            int(match.group(1))
            for name in assets
            if (match := _REVOCATIONS.fullmatch(name)) is not None
        )


def current_revocations(store):
    """The current revocations: the newest of a contiguous, monotonic chain.

    Versions are immutable assets ``revocations-1.json`` … ``revocations-N.json``.
    Each version must be issued strictly later than the previous one and keep
    every key, issuer and invocation the previous one revoked; a gap, a
    regression or a dropped revocation refuses. A version being uploaded is
    either absent (the previous one stays current) or complete.

    Returns ``(current document, version, chain)`` where ``chain`` maps every
    version to the SHA-256 of its exact bytes, so a caller can hold the history
    it observed immutable.
    """

    import json

    from literate_ai.security.evidence.trust import EvidenceRevocations

    versions = store.revocation_versions()
    if not versions or versions != list(range(1, len(versions) + 1)):
        raise EvidenceStorageError("evidence.storage.revocations-invalid")
    previous = None
    chain: dict[int, str] = {}
    for version in versions:
        content = store.get_named(f"revocations-{version}.json")
        chain[version] = hashlib.sha256(content).hexdigest()
        current = EvidenceRevocations.from_dict(json.loads(content))
        if previous is not None and (
            current.issued_at <= previous.issued_at
            or not set(previous.key_identities) <= set(current.key_identities)
            or not set(previous.issuers) <= set(current.issuers)
            or not set(previous.invocation_ids) <= set(current.invocation_ids)
        ):
            raise EvidenceStorageError("evidence.storage.revocations-invalid")
        previous = current
    return previous, versions[-1], chain


__all__ = ["GitHubReleaseEvidenceStore", "asset_name", "current_revocations"]

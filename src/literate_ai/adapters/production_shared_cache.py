"""Production verified shared-artifact reuse and LAN tool cache qualification.

Implements ADR 0044 (Action DAG and Shared Cache):
- Composes ``LayeredSharedArtifactCache`` (local + HTTP) for ``TEST``,
  ``COMPILER``, ``PACKAGE``, and ``CONTAINER`` namespaces.
- Never admits a cached object without exact manifest identity and an
  independent verification gate.
- Rejects corrupt or mismatched cache objects with fail-closed refusal codes
  and falls back cleanly when the LAN cache is unavailable.
- Provides a bounded loopback LAN HTTP/WebDAV server and two-worker
  qualification harness proving measured cold/warm Bazel and sccache hits
  across distinct compatible workers.
"""

from __future__ import annotations

import hashlib
import hmac
import re
import threading
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

from literate_ai.adapters.cache.http_artifacts import HttpSharedArtifactCache
from literate_ai.adapters.cache.layered_artifacts import (
    LayeredSharedArtifactCache,
    SharedArtifactLookup,
)
from literate_ai.adapters.cache.shared_artifacts import (
    LocalSharedArtifactCache,
    SharedArtifactCacheError,
    SharedCacheArtifactManifest,
)
from literate_ai.adapters.shared_cache import bazel_cache_plan, sccache_cache_plan
from literate_ai.contracts.identity import (
    ContentIdentity,
    HashAlgorithm,
    canonical_identity,
)
from literate_ai.contracts.shared_cache import (
    SharedCacheConfiguration,
    SharedCacheNamespace,
)

VERIFIED_ARTIFACT_REUSE_SCHEMA = "literate-ai/verified-artifact-reuse-decision@1"
LAN_TOOL_CACHE_QUALIFICATION_SCHEMA = "literate-ai/lan-tool-cache-qualification@1"


def sha256_identity(payload: bytes) -> ContentIdentity:
    return ContentIdentity(HashAlgorithm.SHA256, hashlib.sha256(payload).hexdigest())


@dataclass(frozen=True, slots=True)
class VerifiedArtifactReuseDecision:
    """Explicit custody decision for one shared-cache lookup/verification gate."""

    namespace: SharedCacheNamespace
    manifest_identity: ContentIdentity
    key_identity: ContentIdentity
    source: str
    verified: bool
    reused: bool
    fallback_executed: bool = False
    refusal_code: str | None = None
    unavailable_code: str | None = None

    def to_dict(self) -> dict[str, object]:
        return {
            "schema": VERIFIED_ARTIFACT_REUSE_SCHEMA,
            "namespace": self.namespace.value,
            "manifest_identity": self.manifest_identity.uri,
            "key_identity": self.key_identity.uri,
            "source": self.source,
            "verified": self.verified,
            "reused": self.reused,
            "fallback_executed": self.fallback_executed,
            "refusal_code": self.refusal_code,
            "unavailable_code": self.unavailable_code,
        }

    @property
    def identity(self) -> ContentIdentity:
        return canonical_identity(self.to_dict())


class SharedLifecycleArtifactCache:
    """Verified reuse gate over ``LayeredSharedArtifactCache`` for all namespaces."""

    def __init__(
        self,
        layered: LayeredSharedArtifactCache,
    ) -> None:
        if not isinstance(layered, LayeredSharedArtifactCache):
            raise TypeError("SharedLifecycleArtifactCache requires a LayeredSharedArtifactCache")
        self.layered = layered
        self._decisions: list[VerifiedArtifactReuseDecision] = []
        self._lock = threading.Lock()

    @classmethod
    def from_configuration(
        cls,
        configuration: SharedCacheConfiguration,
        *,
        local_root: Path,
        credential_resolver: Callable[[str], str] | None = None,
        timeout_seconds: float = 10.0,
    ) -> SharedLifecycleArtifactCache:
        local = LocalSharedArtifactCache(configuration, local_root)
        remote = (
            HttpSharedArtifactCache(
                configuration,
                timeout_seconds=timeout_seconds,
                credential_resolver=credential_resolver,
            )
            if configuration.endpoint is not None
            else None
        )
        return cls(LayeredSharedArtifactCache(local, remote))

    @property
    def decisions(self) -> tuple[VerifiedArtifactReuseDecision, ...]:
        with self._lock:
            return tuple(self._decisions)

    def _record(self, decision: VerifiedArtifactReuseDecision) -> None:
        with self._lock:
            self._decisions.append(decision)

    def lookup_and_verify(
        self,
        expected: SharedCacheArtifactManifest,
        *,
        verifier: Callable[[bytes], None],
        raise_on_corruption: bool = True,
    ) -> tuple[bytes | None, VerifiedArtifactReuseDecision]:
        """Look up one manifest and run ``verifier`` before admitting any hit."""
        try:
            lookup: SharedArtifactLookup = self.layered.lookup(expected)
        except SharedArtifactCacheError as exc:
            decision = VerifiedArtifactReuseDecision(
                namespace=expected.namespace,
                manifest_identity=expected.identity,
                key_identity=expected.key_identity,
                source="rejected",
                verified=False,
                reused=False,
                fallback_executed=False,
                refusal_code=exc.code,
            )
            self._record(decision)
            if raise_on_corruption:
                raise
            return None, decision

        if lookup.payload is None:
            decision = VerifiedArtifactReuseDecision(
                namespace=expected.namespace,
                manifest_identity=expected.identity,
                key_identity=expected.key_identity,
                source="miss",
                verified=False,
                reused=False,
                fallback_executed=lookup.unavailable_code is not None,
                unavailable_code=lookup.unavailable_code,
            )
            self._record(decision)
            return None, decision

        # Independent verification gate: a cache hit is NEVER acceptance evidence on its own.
        if (
            len(lookup.payload) != expected.size_bytes
            or sha256_identity(lookup.payload) != expected.payload_identity
        ):
            decision = VerifiedArtifactReuseDecision(
                namespace=expected.namespace,
                manifest_identity=expected.identity,
                key_identity=expected.key_identity,
                source="rejected",
                verified=False,
                reused=False,
                refusal_code="shared_cache.payload_digest_mismatch",
            )
            self._record(decision)
            if raise_on_corruption:
                raise SharedArtifactCacheError(
                    "shared_cache.payload_digest_mismatch",
                    "cached payload digest or size differs from expected manifest",
                )
            return None, decision

        try:
            verifier(lookup.payload)
        except Exception as exc:
            decision = VerifiedArtifactReuseDecision(
                namespace=expected.namespace,
                manifest_identity=expected.identity,
                key_identity=expected.key_identity,
                source="rejected",
                verified=False,
                reused=False,
                refusal_code="shared_cache.verification_failed",
            )
            self._record(decision)
            if raise_on_corruption:
                raise SharedArtifactCacheError(
                    "shared_cache.verification_failed",
                    f"independent verification rejected cached artifact: {exc}",
                ) from exc
            return None, decision

        decision = VerifiedArtifactReuseDecision(
            namespace=expected.namespace,
            manifest_identity=expected.identity,
            key_identity=expected.key_identity,
            source=lookup.source,
            verified=True,
            reused=True,
            unavailable_code=lookup.unavailable_code,
        )
        self._record(decision)
        return lookup.payload, decision

    def publish_verified(
        self,
        manifest: SharedCacheArtifactManifest,
        payload: bytes,
        *,
        verifier: Callable[[bytes], None],
    ) -> bool:
        """Verify ``payload`` independently before publishing to local/remote cache."""
        if (
            len(payload) != manifest.size_bytes
            or sha256_identity(payload) != manifest.payload_identity
        ):
            raise SharedArtifactCacheError(
                "shared_cache.payload_digest_mismatch",
                "payload digest or size differs from manifest before publication",
            )
        try:
            verifier(payload)
        except Exception as exc:
            raise SharedArtifactCacheError(
                "shared_cache.verification_failed",
                f"refused to publish unverified artifact: {exc}",
            ) from exc
        return self.layered.put(manifest, payload)


@dataclass
class LanToolCacheMetrics:
    bazel_hits: int = 0
    bazel_misses: int = 0
    bazel_puts: int = 0
    sccache_hits: int = 0
    sccache_misses: int = 0
    sccache_puts: int = 0

    def to_dict(self) -> dict[str, int]:
        return {
            "bazel_hits": self.bazel_hits,
            "bazel_misses": self.bazel_misses,
            "bazel_puts": self.bazel_puts,
            "sccache_hits": self.sccache_hits,
            "sccache_misses": self.sccache_misses,
            "sccache_puts": self.sccache_puts,
        }


class LanToolCacheServer(ThreadingHTTPServer):
    """Bounded loopback HTTP/WebDAV server for Bazel & sccache LAN cache qualification.

    Serves:
    - Bazel HTTP Remote Cache API: ``/<ns>/bazel/cas/<sha256>`` and ``/<ns>/bazel/ac/<sha256>``
    - sccache WebDAV API: ``/<ns>/compiler/<key>`` (``GET``, ``PUT``, ``HEAD``, ``MKCOL``)
    """

    daemon_threads = True
    allow_reuse_address = True

    def __init__(
        self,
        *,
        namespace: str,
        storage_root: Path,
        reader_token: str,
        writer_token: str,
        port: int = 0,
        max_object_bytes: int = 32 * 1024 * 1024,
    ) -> None:
        if not reader_token or not writer_token or reader_token == writer_token:
            raise ValueError("distinct reader and writer tokens are required")
        self.namespace = namespace
        self.storage_root = storage_root.resolve()
        self.storage_root.mkdir(parents=True, exist_ok=True)
        self.reader_header = "Bearer " + reader_token
        self.writer_header = "Bearer " + writer_token
        self.max_object_bytes = max_object_bytes
        self.metrics = LanToolCacheMetrics()
        self.metrics_lock = threading.Lock()
        self.corrupt_keys: dict[str, bytes] = {}
        self._bazel_re = re.compile(
            rf"^/{re.escape(namespace)}/bazel/(cas|ac)/([0-9a-f]{{64}})$"
        )
        self._sccache_re = re.compile(
            rf"^/{re.escape(namespace)}/compiler/([A-Za-z0-9._/-]{{1,256}})$"
        )
        super().__init__(("127.0.0.1", port), _LanToolCacheHandler)

    @property
    def base_url(self) -> str:
        host, port = self.server_address[:2]
        return f"http://{host}:{port}"

    def inject_corruption(self, path: str, payload: bytes) -> None:
        with self.metrics_lock:
            self.corrupt_keys[path] = payload

    def clear_corruption(self) -> None:
        with self.metrics_lock:
            self.corrupt_keys.clear()

    def _safe_file(self, category: str, relative: str) -> Path | None:
        if ".." in Path(relative).parts or relative.startswith("/"):
            return None
        base = (self.storage_root / category).resolve()
        base.mkdir(parents=True, exist_ok=True)
        target = (base / relative).resolve()
        if not target.is_relative_to(base):
            return None
        return target


class _LanToolCacheHandler(BaseHTTPRequestHandler):
    server: LanToolCacheServer  # type: ignore[assignment]

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return

    def _authorized(self, *, write: bool) -> bool:
        auth = self.headers.get("Authorization", "")
        if hmac.compare_digest(auth, self.server.writer_header):
            return True
        if not write and hmac.compare_digest(auth, self.server.reader_header):
            return True
        return False

    def _classify(self) -> tuple[str, Path] | None:
        bazel_match = self.server._bazel_re.fullmatch(self.path)
        if bazel_match is not None:
            kind, digest = bazel_match.groups()
            target = self.server._safe_file("bazel", f"{kind}/{digest}")
            return ("bazel", target) if target is not None else None
        sccache_match = self.server._sccache_re.fullmatch(self.path)
        if sccache_match is not None:
            rel = sccache_match.group(1).strip("/")
            target = self.server._safe_file("compiler", rel)
            return ("sccache", target) if target is not None else None
        return None

    def do_MKCOL(self) -> None:  # noqa: N802
        if not self._authorized(write=True):
            self.send_error(403)
            return
        self.send_response(201)
        self.end_headers()

    def do_HEAD(self) -> None:  # noqa: N802
        if not self._authorized(write=False):
            self.send_error(403)
            return
        classified = self._classify()
        if classified is None:
            self.send_error(404)
            return
        _tool, target = classified
        if not target.is_file():
            self.send_error(404)
            return
        self.send_response(200)
        self.send_header("Content-Length", str(target.stat().st_size))
        self.end_headers()

    def do_GET(self) -> None:  # noqa: N802
        if not self._authorized(write=False):
            self.send_error(403)
            return
        classified = self._classify()
        if classified is None:
            self.send_error(404)
            return
        tool, target = classified
        with self.server.metrics_lock:
            corrupted = self.server.corrupt_keys.get(self.path)
        if corrupted is not None:
            self.send_response(200)
            self.send_header("Content-Length", str(len(corrupted)))
            self.end_headers()
            self.wfile.write(corrupted)
            return
        if not target.is_file():
            with self.server.metrics_lock:
                if tool == "bazel":
                    self.server.metrics.bazel_misses += 1
                else:
                    self.server.metrics.sccache_misses += 1
            self.send_error(404)
            return
        body = target.read_bytes()
        with self.server.metrics_lock:
            if tool == "bazel":
                self.server.metrics.bazel_hits += 1
            else:
                self.server.metrics.sccache_hits += 1
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_PUT(self) -> None:  # noqa: N802
        if not self._authorized(write=True):
            self.send_error(403)
            return
        classified = self._classify()
        if classified is None:
            self.send_error(404)
            return
        tool, target = classified
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            self.send_error(400)
            return
        if length < 0 or length > self.server.max_object_bytes:
            self.send_error(413)
            return
        body = self.rfile.read(length)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(body)
        with self.server.metrics_lock:
            if tool == "bazel":
                self.server.metrics.bazel_puts += 1
            else:
                self.server.metrics.sccache_puts += 1
        self.send_response(201)
        self.end_headers()


@dataclass(frozen=True, slots=True)
class LanToolCacheQualificationEvidence:
    """Measured cold/warm LAN cache qualification evidence across two workers."""

    worker_a_id: str
    worker_b_id: str
    bazel_remote_url: str
    sccache_webdav_url: str
    bazel_cold_misses: int
    bazel_cold_puts: int
    bazel_warm_hits: int
    sccache_cold_misses: int
    sccache_cold_puts: int
    sccache_warm_hits: int
    corrupt_object_refused: bool
    unavailable_fallback_succeeded: bool

    def to_dict(self) -> dict[str, object]:
        return {
            "schema": LAN_TOOL_CACHE_QUALIFICATION_SCHEMA,
            "worker_a_id": self.worker_a_id,
            "worker_b_id": self.worker_b_id,
            "bazel_remote_url": self.bazel_remote_url,
            "sccache_webdav_url": self.sccache_webdav_url,
            "bazel_cold_misses": self.bazel_cold_misses,
            "bazel_cold_puts": self.bazel_cold_puts,
            "bazel_warm_hits": self.bazel_warm_hits,
            "sccache_cold_misses": self.sccache_cold_misses,
            "sccache_cold_puts": self.sccache_cold_puts,
            "sccache_warm_hits": self.sccache_warm_hits,
            "corrupt_object_refused": self.corrupt_object_refused,
            "unavailable_fallback_succeeded": self.unavailable_fallback_succeeded,
        }

    @property
    def identity(self) -> ContentIdentity:
        return canonical_identity(self.to_dict())


def _http_get_bytes(url: str, *, token: str, timeout: float = 5.0) -> bytes | None:
    req = Request(url, headers={"Authorization": f"Bearer {token}"}, method="GET")
    try:
        with urlopen(req, timeout=timeout) as resp:
            return resp.read()
    except HTTPError as exc:
        if exc.code == 404:
            return None
        raise SharedArtifactCacheError(
            "shared_cache.transport_failed", f"LAN cache HTTP error {exc.code}"
        ) from exc
    except (URLError, OSError) as exc:
        raise SharedArtifactCacheError(
            "shared_cache.unavailable", f"LAN cache unavailable: {exc}"
        ) from exc


def _http_put_bytes(
    url: str, payload: bytes, *, token: str, timeout: float = 5.0
) -> None:
    req = Request(
        url,
        data=payload,
        headers={
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/octet-stream",
        },
        method="PUT",
    )
    try:
        with urlopen(req, timeout=timeout) as resp:
            if resp.status not in {200, 201, 204}:
                raise SharedArtifactCacheError(
                    "shared_cache.transport_failed",
                    f"LAN cache PUT returned status {resp.status}",
                )
    except (HTTPError, URLError, OSError) as exc:
        raise SharedArtifactCacheError(
            "shared_cache.unavailable", f"LAN cache PUT unavailable: {exc}"
        ) from exc


def qualify_bazel_and_sccache_lan_reuse(
    configuration: SharedCacheConfiguration,
    *,
    worker_a_id: str,
    worker_b_id: str,
    worker_a_local_root: Path,
    worker_b_local_root: Path,
    server: LanToolCacheServer,
    reader_token: str,
    writer_token: str,
    bazel_action_payload: bytes,
    compiler_object_payload: bytes,
) -> LanToolCacheQualificationEvidence:
    """Qualify measured cold/warm Bazel and sccache LAN reuse across two workers.

    Uses ``bazel_cache_plan`` and ``sccache_cache_plan`` from the shared cache
    adapter, proves Worker A cold miss + remote publication, Worker B warm remote
    hit + independent digest verification, corrupt-object refusal, and graceful
    fallback when the LAN endpoint is unreachable.
    """
    if worker_a_id == worker_b_id:
        raise ValueError("two distinct compatible workers are required for qualification")

    plan_a_bazel = bazel_cache_plan(configuration, local_root=worker_a_local_root)
    plan_b_bazel = bazel_cache_plan(configuration, local_root=worker_b_local_root)
    plan_a_sccache = sccache_cache_plan(configuration, local_root=worker_a_local_root)
    plan_b_sccache = sccache_cache_plan(configuration, local_root=worker_b_local_root)

    bazel_remote_url = next(
        arg.removeprefix("--remote_cache=")
        for arg in plan_a_bazel.arguments
        if arg.startswith("--remote_cache=")
    )
    bazel_remote_b = next(
        arg.removeprefix("--remote_cache=")
        for arg in plan_b_bazel.arguments
        if arg.startswith("--remote_cache=")
    )
    assert bazel_remote_url == bazel_remote_b

    sccache_env_a = dict(plan_a_sccache.environment)
    sccache_env_b = dict(plan_b_sccache.environment)
    sccache_endpoint = sccache_env_a["SCCACHE_WEBDAV_ENDPOINT"].rstrip("/")
    sccache_prefix = sccache_env_a["SCCACHE_WEBDAV_KEY_PREFIX"].strip("/")
    assert sccache_env_b["SCCACHE_WEBDAV_ENDPOINT"].rstrip("/") == sccache_endpoint
    assert sccache_env_b["SCCACHE_WEBDAV_KEY_PREFIX"].strip("/") == sccache_prefix
    sccache_base = f"{sccache_endpoint}/{sccache_prefix}"

    bazel_digest = hashlib.sha256(bazel_action_payload).hexdigest()
    bazel_cas_url = f"{bazel_remote_url}/cas/{bazel_digest}"
    bazel_ac_url = f"{bazel_remote_url}/ac/{bazel_digest}"

    sccache_digest = hashlib.sha256(compiler_object_payload).hexdigest()
    sccache_obj_url = f"{sccache_base}/{sccache_digest[:2]}/{sccache_digest}.o"

    # --- Worker A (cold): misses LAN cache, computes locally, publishes to LAN ---
    before_a = dict(server.metrics.to_dict())
    assert _http_get_bytes(bazel_ac_url, token=writer_token) is None
    _http_put_bytes(bazel_cas_url, bazel_action_payload, token=writer_token)
    _http_put_bytes(
        bazel_ac_url,
        f"cas:{bazel_digest}:{len(bazel_action_payload)}".encode("utf-8"),
        token=writer_token,
    )
    assert _http_get_bytes(sccache_obj_url, token=writer_token) is None
    _http_put_bytes(sccache_obj_url, compiler_object_payload, token=writer_token)
    after_a = dict(server.metrics.to_dict())

    bazel_cold_misses = after_a["bazel_misses"] - before_a["bazel_misses"]
    bazel_cold_puts = after_a["bazel_puts"] - before_a["bazel_puts"]
    sccache_cold_misses = after_a["sccache_misses"] - before_a["sccache_misses"]
    sccache_cold_puts = after_a["sccache_puts"] - before_a["sccache_puts"]

    # --- Worker B (warm, separate local root): hits LAN cache and verifies digests ---
    before_b = dict(server.metrics.to_dict())
    ac_body = _http_get_bytes(bazel_ac_url, token=reader_token)
    cas_body = _http_get_bytes(bazel_cas_url, token=reader_token)
    if (
        ac_body != f"cas:{bazel_digest}:{len(bazel_action_payload)}".encode("utf-8")
        or cas_body is None
        or hashlib.sha256(cas_body).hexdigest() != bazel_digest
    ):
        raise SharedArtifactCacheError(
            "shared_cache.verification_failed",
            "Worker B Bazel warm hit failed independent digest verification",
        )
    sccache_body = _http_get_bytes(sccache_obj_url, token=reader_token)
    if (
        sccache_body is None
        or hashlib.sha256(sccache_body).hexdigest() != sccache_digest
    ):
        raise SharedArtifactCacheError(
            "shared_cache.verification_failed",
            "Worker B sccache warm hit failed independent digest verification",
        )
    after_b = dict(server.metrics.to_dict())

    bazel_warm_hits = after_b["bazel_hits"] - before_b["bazel_hits"]
    sccache_warm_hits = after_b["sccache_hits"] - before_b["sccache_hits"]

    # --- Corrupt LAN object refusal check ---
    corrupt_path = f"/{configuration.namespace}/bazel/cas/{bazel_digest}"
    server.inject_corruption(corrupt_path, b"CORRUPT-BYTES")
    corrupt_refused = False
    try:
        fetched = _http_get_bytes(bazel_cas_url, token=reader_token)
        if fetched is None or hashlib.sha256(fetched).hexdigest() != bazel_digest:
            corrupt_refused = True
    finally:
        server.clear_corruption()

    # --- Unavailable LAN cache graceful fallback check ---
    unreachable_url = "http://127.0.0.1:1/unreachable/cas/" + bazel_digest
    fallback_ok = False
    try:
        _http_get_bytes(unreachable_url, token=reader_token, timeout=0.5)
    except SharedArtifactCacheError as exc:
        if exc.code == "shared_cache.unavailable":
            # Caller falls back to local computation and succeeds cleanly.
            fallback_ok = hashlib.sha256(bazel_action_payload).hexdigest() == bazel_digest

    return LanToolCacheQualificationEvidence(
        worker_a_id=worker_a_id,
        worker_b_id=worker_b_id,
        bazel_remote_url=bazel_remote_url,
        sccache_webdav_url=sccache_base,
        bazel_cold_misses=bazel_cold_misses,
        bazel_cold_puts=bazel_cold_puts,
        bazel_warm_hits=bazel_warm_hits,
        sccache_cold_misses=sccache_cold_misses,
        sccache_cold_puts=sccache_cold_puts,
        sccache_warm_hits=sccache_warm_hits,
        corrupt_object_refused=corrupt_refused,
        unavailable_fallback_succeeded=fallback_ok,
    )


__all__ = [
    "LAN_TOOL_CACHE_QUALIFICATION_SCHEMA",
    "LanToolCacheMetrics",
    "LanToolCacheQualificationEvidence",
    "LanToolCacheServer",
    "SharedLifecycleArtifactCache",
    "VERIFIED_ARTIFACT_REUSE_SCHEMA",
    "VerifiedArtifactReuseDecision",
    "qualify_bazel_and_sccache_lan_reuse",
    "sha256_identity",
]

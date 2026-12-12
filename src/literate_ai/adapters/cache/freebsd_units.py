"""Shared verified cache adapter for FreeBSD native build units (ADR 0044 / #236).

Composes LayeredSharedArtifactCache (local + HTTP) so compatible FreeBSD workers
share verified outputs of buildworld, buildkernel, port-origin, and retained
native units by exact cache key. Relayed manifests are strictly validated
against local target, ABI, toolchain, SBOM, and authority expectations before
any payload bytes are accepted, and every read full-rehashes the payload.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import stat
from dataclasses import dataclass
from pathlib import Path

from literate_ai._filesystem import (
    UnsafeFilesystemPathError,
    path_is_link_or_reparse,
    require_safe_directory,
    stat_is_link_or_reparse,
)
from literate_ai.adapters.cache.http_artifacts import HttpSharedArtifactCache
from literate_ai.adapters.cache.layered_artifacts import LayeredSharedArtifactCache
from literate_ai.adapters.cache.shared_artifacts import (
    LocalSharedArtifactCache,
    SharedArtifactCacheError,
    SharedCacheArtifactManifest,
    _bytes_identity,
)
from literate_ai.contracts.freebsd_unit_cache import (
    FreeBsdNativeUnitCacheInput,
    FreeBsdNativeUnitCacheKey,
)
from literate_ai.contracts.identity import (
    ContentIdentity,
    canonical_identity,
)
from literate_ai.contracts.shared_cache import (
    SharedCacheConfiguration,
    SharedCacheNamespace,
)

_MANIFEST_LIMIT = 1024 * 1024


class FreeBsdUnitCacheError(SharedArtifactCacheError):
    """Fail-closed error for FreeBSD native unit cache operations."""


@dataclass(frozen=True, slots=True)
class FreeBsdUnitCacheLookup:
    """Verified lookup result for one FreeBSD native unit cache key."""

    key: FreeBsdNativeUnitCacheKey
    payload: bytes | None
    manifest: SharedCacheArtifactManifest | None
    source: str
    unavailable_code: str | None = None

    @property
    def hit(self) -> bool:
        return self.payload is not None and self.manifest is not None


def observe_freebsd_unit_inputs(
    root: Path,
    *,
    max_files: int = 100_000,
    max_bytes: int = 512 * 1024 * 1024,
) -> ContentIdentity:
    """Hash a FreeBSD unit input tree deterministically without following symlinks.

    Checkout root path and file mtimes are excluded so compatible workers at
    different paths compute the exact same input identity.
    """
    if type(max_files) is not int or max_files <= 0:
        raise ValueError("max_files must be a positive integer")
    if type(max_bytes) is not int or max_bytes <= 0:
        raise ValueError("max_bytes must be a positive integer")
    try:
        safe_root = require_safe_directory(Path(root))
    except UnsafeFilesystemPathError as exc:
        raise FreeBsdUnitCacheError(
            "freebsd_unit_cache.input_root_unsafe", str(exc)
        ) from exc

    entries: list[dict[str, object]] = []
    file_count = 0
    total_bytes = 0
    pending: list[Path] = [safe_root]

    while pending:
        directory = pending.pop()
        try:
            with os.scandir(directory) as iterator:
                children = sorted(iterator, key=lambda entry: entry.name)
        except OSError as exc:
            raise FreeBsdUnitCacheError(
                "freebsd_unit_cache.input_unreadable",
                f"Cannot scan input directory {directory}: {exc}",
            ) from exc
        for child in children:
            child_path = Path(child.path)
            rel = child_path.relative_to(safe_root).as_posix()
            try:
                metadata = os.lstat(child_path)
            except OSError as exc:
                raise FreeBsdUnitCacheError(
                    "freebsd_unit_cache.input_unreadable",
                    f"Cannot lstat {rel}: {exc}",
                ) from exc
            if stat_is_link_or_reparse(metadata):
                file_count += 1
                if file_count > max_files:
                    raise FreeBsdUnitCacheError(
                        "freebsd_unit_cache.input_file_limit",
                        f"Input entries exceed max_files ({max_files})",
                    )
                target = os.readlink(child_path)
                entries.append(
                    {
                        "path": rel,
                        "kind": "symlink",
                        "target": target,
                    }
                )
            elif stat.S_ISDIR(metadata.st_mode):
                entries.append({"path": rel, "kind": "directory"})
                pending.append(child_path)
            elif stat.S_ISREG(metadata.st_mode):
                file_count += 1
                if file_count > max_files:
                    raise FreeBsdUnitCacheError(
                        "freebsd_unit_cache.input_file_limit",
                        f"Input entries exceed max_files ({max_files})",
                    )
                total_bytes += metadata.st_size
                if total_bytes > max_bytes:
                    raise FreeBsdUnitCacheError(
                        "freebsd_unit_cache.input_byte_limit",
                        f"Input bytes exceed max_bytes ({max_bytes})",
                    )
                hasher = hashlib.sha256()
                read_bytes = 0
                try:
                    with child_path.open("rb") as handle:
                        for chunk in iter(lambda: handle.read(65536), b""):
                            read_bytes += len(chunk)
                            if read_bytes > max_bytes:
                                raise FreeBsdUnitCacheError(
                                    "freebsd_unit_cache.input_byte_limit",
                                    f"Input bytes exceed max_bytes ({max_bytes})",
                                )
                            hasher.update(chunk)
                except OSError as exc:
                    raise FreeBsdUnitCacheError(
                        "freebsd_unit_cache.input_unreadable",
                        f"Cannot read {rel}: {exc}",
                    ) from exc
                entries.append(
                    {
                        "path": rel,
                        "kind": "file",
                        "size": read_bytes,
                        "mode": metadata.st_mode & 0o777,
                        "sha256": hasher.hexdigest(),
                    }
                )
            else:
                raise FreeBsdUnitCacheError(
                    "freebsd_unit_cache.input_kind_unsupported",
                    f"Unsupported non-regular input entry: {rel}",
                )

    entries.sort(key=lambda item: str(item["path"]))
    return canonical_identity(
        {
            "schema": "literate-ai/freebsd-unit-observed-inputs@1",
            "entries": entries,
        }
    )


class FreeBsdUnitSharedCache:
    """Verified layered local+HTTP cache for FreeBSD native build units."""

    def __init__(
        self,
        layered: LayeredSharedArtifactCache,
        *,
        namespace: SharedCacheNamespace = SharedCacheNamespace.PACKAGE,
    ) -> None:
        if not isinstance(layered, LayeredSharedArtifactCache):
            raise TypeError("layered cache must be a LayeredSharedArtifactCache")
        if not isinstance(namespace, SharedCacheNamespace):
            raise TypeError("namespace must be a SharedCacheNamespace")
        layered.local.configuration.policy(namespace)
        self.layered = layered
        self.namespace = namespace

    @property
    def configuration(self) -> SharedCacheConfiguration:
        return self.layered.local.configuration

    def build_manifest(
        self,
        key: FreeBsdNativeUnitCacheKey,
        *,
        payload: bytes,
        mode: int = 0o644,
    ) -> SharedCacheArtifactManifest:
        if not isinstance(key, FreeBsdNativeUnitCacheKey):
            raise TypeError("key must be a FreeBsdNativeUnitCacheKey")
        if not isinstance(payload, bytes):
            raise TypeError("payload must be bytes")
        return SharedCacheArtifactManifest(
            namespace=self.namespace,
            cache_configuration_identity=self.configuration.storage_identity,
            key_identity=key.key_identity,
            payload_identity=_bytes_identity(payload),
            size_bytes=len(payload),
            mode=mode,
            media_type=key.output_media_type,
            authority_identities=key.authority_identities,
            provider_identity=key.provider_identity,
            target_identity=key.target_identity,
            abi_identity=key.abi_identity,
            sbom_identity=key.sbom_identity,
        )

    def put(
        self,
        key: FreeBsdNativeUnitCacheKey,
        payload: bytes,
        *,
        mode: int = 0o644,
    ) -> tuple[SharedCacheArtifactManifest, bool]:
        manifest = self.build_manifest(key, payload=payload, mode=mode)
        remote_published = self.layered.put(manifest, payload)
        return manifest, remote_published

    def _validate_relayed_manifest(
        self,
        raw: bytes,
        *,
        key: FreeBsdNativeUnitCacheKey,
        expected_mode: int,
    ) -> SharedCacheArtifactManifest:
        try:
            observed = SharedCacheArtifactManifest.from_dict(json.loads(raw))
        except (ValueError, TypeError, SharedArtifactCacheError):
            raise FreeBsdUnitCacheError(
                "shared_cache.manifest_corrupt",
                "relayed FreeBSD unit cache manifest is malformed",
            ) from None
        if observed.cache_configuration_identity not in {
            self.configuration.storage_identity,
            self.configuration.identity,
        }:
            raise FreeBsdUnitCacheError(
                "shared_cache.configuration_mismatch",
                "relayed manifest binds another cache configuration",
            )
        if (
            observed.namespace is not self.namespace
            or observed.key_identity != key.key_identity
            or observed.mode != expected_mode
            or observed.media_type != key.output_media_type
            or observed.authority_identities != key.authority_identities
            or observed.provider_identity != key.provider_identity
            or observed.target_identity != key.target_identity
            or observed.abi_identity != key.abi_identity
            or observed.sbom_identity != key.sbom_identity
        ):
            raise FreeBsdUnitCacheError(
                "shared_cache.manifest_mismatch",
                "relayed FreeBSD unit manifest authority differs from local key",
            )
        if observed.size_bytes > self.configuration.maximum_bytes:
            raise FreeBsdUnitCacheError(
                "shared_cache.payload_oversized",
                "relayed FreeBSD unit artifact exceeds cache size policy",
            )
        return observed

    def _read_local_manifest(
        self,
        key: FreeBsdNativeUnitCacheKey,
        *,
        expected_mode: int,
    ) -> SharedCacheArtifactManifest | None:
        manifest_path = (
            self.layered.local.root
            / self.namespace.value
            / "manifests"
            / f"{key.key_identity.digest}.json"
        )
        if not manifest_path.exists():
            return None
        if path_is_link_or_reparse(manifest_path) or not manifest_path.is_file():
            raise FreeBsdUnitCacheError(
                "shared_cache.root_unsafe",
                "local manifest path is unsafe",
            )
        raw = manifest_path.read_bytes()
        if len(raw) > _MANIFEST_LIMIT:
            raise FreeBsdUnitCacheError(
                "shared_cache.manifest_oversized",
                "local manifest exceeds byte limit",
            )
        return self._validate_relayed_manifest(
            raw, key=key, expected_mode=expected_mode
        )

    def _fetch_remote_manifest(
        self,
        key: FreeBsdNativeUnitCacheKey,
        *,
        expected_mode: int,
    ) -> tuple[SharedCacheArtifactManifest | None, str | None]:
        remote = self.layered.remote
        if remote is None:
            return None, None
        assert self.configuration.endpoint is not None
        url = "/".join(
            (
                self.configuration.endpoint.rstrip("/"),
                self.configuration.namespace,
                self.namespace.value,
                f"manifests/{key.key_identity.digest}.json",
            )
        )
        try:
            raw = remote._request(url, limit=_MANIFEST_LIMIT)
        except SharedArtifactCacheError as exc:
            if exc.code not in {
                "shared_cache.unavailable",
                "shared_cache.transport_failed",
            }:
                raise
            return None, exc.code
        if raw is None:
            return None, None
        return (
            self._validate_relayed_manifest(raw, key=key, expected_mode=expected_mode),
            None,
        )

    def lookup(
        self,
        key: FreeBsdNativeUnitCacheKey,
        *,
        expected_mode: int = 0o644,
    ) -> FreeBsdUnitCacheLookup:
        if not isinstance(key, FreeBsdNativeUnitCacheKey):
            raise TypeError("key must be a FreeBsdNativeUnitCacheKey")
        local_manifest = self._read_local_manifest(key, expected_mode=expected_mode)
        if local_manifest is not None:
            payload = self.layered.local.get(local_manifest)
            if payload is not None:
                return FreeBsdUnitCacheLookup(key, payload, local_manifest, "local")

        remote_manifest, unavailable = self._fetch_remote_manifest(
            key, expected_mode=expected_mode
        )
        if remote_manifest is None:
            return FreeBsdUnitCacheLookup(key, None, None, "miss", unavailable)

        result = self.layered.lookup(remote_manifest)
        if result.payload is None:
            return FreeBsdUnitCacheLookup(
                key, None, None, "miss", result.unavailable_code
            )
        return FreeBsdUnitCacheLookup(
            key,
            result.payload,
            remote_manifest,
            result.source,
            result.unavailable_code,
        )


def _load_cache_from_args(args) -> FreeBsdUnitSharedCache:
    config = SharedCacheConfiguration.from_dict(
        json.loads(Path(args.configuration).read_text(encoding="utf-8"))
    )
    local = LocalSharedArtifactCache(config, Path(args.local_root).resolve())
    remote = None
    if config.endpoint is not None:
        token_env = args.token_env
        resolver = (
            (lambda _ref: os.environ[token_env])
            if config.credential_reference is not None and token_env in os.environ
            else None
        )
        remote = HttpSharedArtifactCache(config, credential_resolver=resolver)
    return FreeBsdUnitSharedCache(
        LayeredSharedArtifactCache(local, remote),
        namespace=SharedCacheNamespace(args.namespace),
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m literate_ai.adapters.cache.freebsd_units",
        description="Compute keys and query/publish FreeBSD native unit cache entries.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    key_cmd = sub.add_parser("key", help="Compute exact FreeBSD unit cache key JSON.")
    key_cmd.add_argument("--input-json", required=True)
    key_cmd.add_argument("--source-dir")

    for name in ("get", "put"):
        cmd = sub.add_parser(
            name, help=f"{name.upper()} a verified FreeBSD unit entry."
        )
        cmd.add_argument("--configuration", required=True)
        cmd.add_argument("--local-root", required=True)
        cmd.add_argument("--namespace", default="package")
        cmd.add_argument("--token-env", default="LITAI_CACHE_TOKEN")
        cmd.add_argument("--input-json", required=True)
        cmd.add_argument("--source-dir")
        cmd.add_argument("--artifact", required=True)

    args = parser.parse_args(argv)
    raw_input = json.loads(Path(args.input_json).read_text(encoding="utf-8"))
    if args.source_dir:
        raw_input["source_input_identity"] = observe_freebsd_unit_inputs(
            Path(args.source_dir)
        ).to_dict()
    unit_input = FreeBsdNativeUnitCacheInput.from_dict(raw_input)
    key = unit_input.cache_key()

    if args.command == "key":
        print(json.dumps(key.to_dict(), indent=2, sort_keys=True))
        return 0

    cache = _load_cache_from_args(args)
    if args.command == "put":
        payload = Path(args.artifact).read_bytes()
        manifest, remote_published = cache.put(key, payload)
        print(
            json.dumps(
                {
                    "action": "put",
                    "key_identity": key.key_identity.uri,
                    "payload_identity": manifest.payload_identity.uri,
                    "size_bytes": manifest.size_bytes,
                    "remote_published": remote_published,
                },
                sort_keys=True,
            )
        )
        return 0

    lookup = cache.lookup(key)
    if lookup.hit:
        assert lookup.payload is not None
        assert lookup.manifest is not None
        Path(args.artifact).write_bytes(lookup.payload)
    print(
        json.dumps(
            {
                "action": "get",
                "hit": lookup.hit,
                "source": lookup.source,
                "key_identity": key.key_identity.uri,
                "payload_identity": (
                    None
                    if lookup.manifest is None
                    else lookup.manifest.payload_identity.uri
                ),
                "unavailable_code": lookup.unavailable_code,
            },
            sort_keys=True,
        )
    )
    return 0 if lookup.hit else 1


if __name__ == "__main__":
    raise SystemExit(main())

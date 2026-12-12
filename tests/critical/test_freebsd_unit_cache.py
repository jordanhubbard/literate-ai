"""Tests for FreeBSD native unit cache keying and two-worker shared HTTP cache."""

from __future__ import annotations

import json
import os
import tempfile
import threading
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from literate_ai.adapters.cache.freebsd_units import (
    FreeBsdUnitCacheError,
    FreeBsdUnitSharedCache,
    observe_freebsd_unit_inputs,
)
from literate_ai.adapters.cache.freebsd_units import (
    main as freebsd_units_main,
)
from literate_ai.adapters.cache.http_artifacts import HttpSharedArtifactCache
from literate_ai.adapters.cache.http_reference import ReferenceSharedCacheServer
from literate_ai.adapters.cache.layered_artifacts import LayeredSharedArtifactCache
from literate_ai.adapters.cache.shared_artifacts import (
    LocalSharedArtifactCache,
    SharedArtifactCacheError,
)
from literate_ai.contracts.freebsd_unit_cache import (
    FreeBsdNativeUnitCacheInput,
    FreeBsdNativeUnitCacheKey,
    FreeBsdNativeUnitKind,
    FreeBsdToolchainIdentity,
)
from literate_ai.contracts.identity import ComponentCoordinate, canonical_identity
from literate_ai.contracts.shared_cache import (
    SharedCacheAccessMode,
    SharedCacheNamespace,
)
from tests.support.fixtures_test_shared_artifact_cache import _configuration

_READER = "freebsd-reader-token-0001"
_WRITER = "freebsd-writer-token-0001"


def _sample_toolchain(**updates) -> FreeBsdToolchainIdentity:
    base = dict(
        compiler_family="clang",
        compiler_version="19.1.7",
        linker_identity="lld-19.1.7",
        freebsd_abi="FreeBSD:16:amd64",
        sysroot_identity=canonical_identity({"sysroot": "freebsd-16.0-amd64"}),
        make_identity="bmake-20250101",
    )
    return FreeBsdToolchainIdentity(**(base | updates))


def _sample_input(**updates) -> FreeBsdNativeUnitCacheInput:
    base = dict(
        unit_kind=FreeBsdNativeUnitKind.BUILDWORLD,
        component=ComponentCoordinate("freebsd", "base-world"),
        authoring_identity=canonical_identity({"authoring": "freebsd/base-world@1"}),
        target_name="freebsd-amd64",
        architecture="amd64",
        freebsd_release="16.0-CURRENT",
        toolchain=_sample_toolchain(),
        unit_identifier="world",
        source_input_identity=canonical_identity({"src": "world-rev-1"}),
        flavor_selectors=("+freebsd", "+native"),
        dependency_identities=(
            ("freebsd/sysroot", canonical_identity({"dep": "sysroot-1"})),
        ),
        build_options=(("WITHOUT_TESTS", "1"), ("WITH_CLANG", "1")),
        output_media_type="application/x-tar+zstd",
        sbom_identity=canonical_identity({"sbom": "world-sbom-1"}),
    )
    return FreeBsdNativeUnitCacheInput(**(base | updates))


class FreeBsdUnitCacheTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.server_root = self.root / "server-cache"
        self.server_root.mkdir()
        self.server = ReferenceSharedCacheServer(
            _configuration(),
            self.server_root,
            reader_token=_READER,
            writer_token=_WRITER,
            pending_bytes=65536,
            maximum_object_bytes=32768,
            deadline_seconds=5,
        )
        thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(thread.join)
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.endpoint = f"http://127.0.0.1:{self.server.server_port}"
        self.writer_config = replace(
            _configuration(),
            endpoint=self.endpoint,
            tls_required=False,
            credential_reference="freebsd/writer",
        )
        self.reader_config = replace(
            self.writer_config,
            credential_reference="freebsd/reader",
            policies=tuple(
                replace(policy, mode=SharedCacheAccessMode.READ_ONLY)
                for policy in self.writer_config.policies
            ),
        )

    def _worker_cache(
        self, name: str, *, read_only: bool = False
    ) -> FreeBsdUnitSharedCache:
        config = self.reader_config if read_only else self.writer_config
        token = _READER if read_only else _WRITER
        local_root = self.root / name
        local_root.mkdir(exist_ok=True)
        local = LocalSharedArtifactCache(config, local_root)
        remote = HttpSharedArtifactCache(config, credential_resolver=lambda _ref: token)
        return FreeBsdUnitSharedCache(
            LayeredSharedArtifactCache(local, remote),
            namespace=SharedCacheNamespace.PACKAGE,
        )

    def test_key_roundtrips_and_changes_on_any_authority_dimension(self):
        unit_input = _sample_input()
        self.assertEqual(
            FreeBsdNativeUnitCacheInput.from_dict(unit_input.to_dict()), unit_input
        )
        key = unit_input.cache_key()
        self.assertEqual(FreeBsdNativeUnitCacheKey.from_dict(key.to_dict()), key)

        variants = [
            _sample_input(unit_kind=FreeBsdNativeUnitKind.BUILDKERNEL),
            _sample_input(unit_kind=FreeBsdNativeUnitKind.PORT_ORIGIN),
            _sample_input(unit_kind=FreeBsdNativeUnitKind.RETAINED_UNIT),
            _sample_input(architecture="arm64"),
            _sample_input(freebsd_release="15.0-RELEASE"),
            _sample_input(toolchain=_sample_toolchain(compiler_version="20.1.0")),
            _sample_input(
                toolchain=_sample_toolchain(freebsd_abi="FreeBSD:16:aarch64")
            ),
            _sample_input(flavor_selectors=("+freebsd", "+native", "+pie")),
            _sample_input(build_options=(("WITHOUT_TESTS", "0"), ("WITH_CLANG", "1"))),
            _sample_input(
                source_input_identity=canonical_identity({"src": "world-rev-2"})
            ),
            _sample_input(
                dependency_identities=(
                    ("freebsd/sysroot", canonical_identity({"dep": "sysroot-2"})),
                )
            ),
            _sample_input(sbom_identity=canonical_identity({"sbom": "world-sbom-2"})),
        ]
        for variant in variants:
            self.assertNotEqual(variant.cache_key().key_identity, key.key_identity)

    def test_observe_inputs_ignores_checkout_path_and_mtime_and_preserves_symlinks(
        self,
    ):
        checkout_a = self.root / "worker-a-checkout"
        checkout_b = self.root / "worker-b-other-path"
        for base, mtime in ((checkout_a, 1_700_000_000), (checkout_b, 1_750_000_000)):
            (base / "sub").mkdir(parents=True)
            src = base / "sub" / "main.c"
            src.write_text("int main(void) { return 0; }\n", encoding="utf-8")
            os.chmod(src, 0o644)
            os.utime(src, (mtime, mtime))
            os.symlink("sub/main.c", base / "alias.c")
        digest_a = observe_freebsd_unit_inputs(checkout_a)
        digest_b = observe_freebsd_unit_inputs(checkout_b)
        self.assertEqual(digest_a, digest_b)

        # Changing symlink target text invalidates the digest.
        (checkout_b / "alias.c").unlink()
        os.symlink("sub/other.c", checkout_b / "alias.c")
        self.assertNotEqual(observe_freebsd_unit_inputs(checkout_b), digest_a)

        # Enforcing file budget fails closed.
        with self.assertRaises(FreeBsdUnitCacheError) as err:
            observe_freebsd_unit_inputs(checkout_a, max_files=1)
        self.assertEqual(err.exception.code, "freebsd_unit_cache.input_file_limit")

    def test_two_worker_cold_warm_readonly_and_corrupt_scenarios(self):
        worker_a = self._worker_cache("mudflap-freebsd")
        worker_b_rw = self._worker_cache("daemon-freebsd-rw")
        worker_b_ro = self._worker_cache("daemon-freebsd-ro", read_only=True)

        key = _sample_input(
            unit_kind=FreeBsdNativeUnitKind.PORT_ORIGIN,
            unit_identifier="devel/cmake-core",
        ).cache_key()
        payload = b"freebsd-pkg-cmake-core-verified-bytes\x00\x01\x02"

        # 1. Cold miss on Worker A.
        cold = worker_a.lookup(key)
        self.assertFalse(cold.hit)
        self.assertEqual(cold.source, "miss")

        # 2. Worker A builds and publishes to shared HTTP cache.
        manifest, remote_published = worker_a.put(key, payload)
        self.assertTrue(remote_published)

        # 3. Read-only Worker B gets verified remote hit WITHOUT populating local tier.
        ro_hit = worker_b_ro.lookup(key)
        self.assertTrue(ro_hit.hit)
        self.assertEqual(ro_hit.source, "remote")
        self.assertEqual(ro_hit.payload, payload)
        self.assertEqual(ro_hit.manifest, manifest)
        ro_local_manifest = (
            worker_b_ro.layered.local.root
            / "package"
            / "manifests"
            / f"{key.key_identity.digest}.json"
        )
        self.assertFalse(ro_local_manifest.exists())
        with self.assertRaises(SharedArtifactCacheError) as ro_put:
            worker_b_ro.put(key, payload)
        self.assertEqual(ro_put.exception.code, "shared_cache.read_only")

        # 4. Read-write Worker B gets remote hit, then local hit on second lookup.
        warm_remote = worker_b_rw.lookup(key)
        self.assertTrue(warm_remote.hit)
        self.assertEqual(warm_remote.source, "remote")
        self.assertEqual(warm_remote.payload, payload)

        warm_local = worker_b_rw.lookup(key)
        self.assertTrue(warm_local.hit)
        self.assertEqual(warm_local.source, "local")
        self.assertEqual(warm_local.payload, payload)

        # 5a. Corrupt local object on Worker B raises shared_cache.payload_corrupt.
        local_object = (
            worker_b_rw.layered.local.root
            / "package"
            / "objects"
            / manifest.payload_identity.digest
        )
        local_object.write_bytes(b"corrupted" + payload[9:])
        with self.assertRaises(SharedArtifactCacheError) as corrupt:
            worker_b_rw.lookup(key)
        self.assertEqual(corrupt.exception.code, "shared_cache.payload_corrupt")

        # 5b. Corrupt object on reference server never returns corrupt bytes
        # (reference server refuses to serve corrupt bytes -> transport_failed miss).
        server_object = (
            self.server_root
            / "release"
            / "package"
            / "objects"
            / manifest.payload_identity.digest
        )
        server_object.write_bytes(b"corrupted" + payload[9:])
        fresh_worker = self._worker_cache("fresh-freebsd-corrupt-check")
        corrupt_server = fresh_worker.lookup(key)
        self.assertFalse(corrupt_server.hit)
        self.assertEqual(corrupt_server.source, "miss")
        self.assertEqual(
            corrupt_server.unavailable_code, "shared_cache.transport_failed"
        )

    def test_relayed_manifest_authority_mismatch_refuses_fail_closed(self):
        worker_a = self._worker_cache("worker-a-forged")
        worker_b = self._worker_cache("worker-b-forged")
        key = _sample_input(unit_kind=FreeBsdNativeUnitKind.BUILDKERNEL).cache_key()
        payload = b"GENERIC-kernel-image-bytes"
        worker_a.put(key, payload)

        # Tamper with ABI identity in server manifest while keeping valid JSON schema.
        server_manifest = (
            self.server_root
            / "release"
            / "package"
            / "manifests"
            / f"{key.key_identity.digest}.json"
        )
        tampered = json.loads(server_manifest.read_text(encoding="utf-8"))
        tampered["abi_identity"] = canonical_identity({"abi": "FreeBSD:14:i386"}).uri
        server_manifest.write_text(json.dumps(tampered), encoding="utf-8")

        with self.assertRaises(FreeBsdUnitCacheError) as err:
            worker_b.lookup(key)
        self.assertEqual(err.exception.code, "shared_cache.manifest_mismatch")

    def test_two_worker_unchanged_rerun_and_compatible_update_reuse(self):
        worker_a = self._worker_cache("mudflap-sim")
        worker_b = self._worker_cache("daemon-sim")

        def unit_keys(port_b_rev: str):
            world = _sample_input(
                unit_kind=FreeBsdNativeUnitKind.BUILDWORLD,
                unit_identifier="world",
            ).cache_key()
            kernel = _sample_input(
                unit_kind=FreeBsdNativeUnitKind.BUILDKERNEL,
                component=ComponentCoordinate("freebsd", "kernel-generic"),
                unit_identifier="GENERIC",
                dependency_identities=(("world", world.key_identity),),
            ).cache_key()
            port_a = _sample_input(
                unit_kind=FreeBsdNativeUnitKind.PORT_ORIGIN,
                component=ComponentCoordinate("freebsd-ports", "devel-gmake"),
                unit_identifier="devel/gmake",
                dependency_identities=(("world", world.key_identity),),
            ).cache_key()
            port_b = _sample_input(
                unit_kind=FreeBsdNativeUnitKind.PORT_ORIGIN,
                component=ComponentCoordinate("freebsd-ports", "shells-bash"),
                unit_identifier="shells/bash",
                source_input_identity=canonical_identity({"port_b": port_b_rev}),
                dependency_identities=(
                    ("devel/gmake", port_a.key_identity),
                    ("world", world.key_identity),
                ),
            ).cache_key()
            return [
                ("world", world),
                ("kernel", kernel),
                ("port-a", port_a),
                ("port-b", port_b),
            ]

        def run_build(worker: FreeBsdUnitSharedCache, port_b_rev: str):
            hits = []
            rebuilt = []
            for label, key in unit_keys(port_b_rev):
                res = worker.lookup(key)
                if res.hit:
                    hits.append((label, res.source))
                else:
                    rebuilt.append(label)
                    worker.put(key, f"built:{label}:{port_b_rev}".encode())
            return hits, rebuilt

        # Cold run on Worker A: 0 hits, 4 builds.
        hits_cold, rebuilt_cold = run_build(worker_a, "rev-1")
        self.assertEqual(hits_cold, [])
        self.assertEqual(rebuilt_cold, ["world", "kernel", "port-a", "port-b"])

        # Unchanged rerun on Worker B: 4/4 remote hits, 0 rebuilds.
        hits_warm, rebuilt_warm = run_build(worker_b, "rev-1")
        self.assertEqual(len(hits_warm), 4)
        self.assertEqual(rebuilt_warm, [])
        self.assertTrue(all(source == "remote" for _label, source in hits_warm))

        # Compatible update modifying only port-b: 3/4 hits, only port-b rebuilt.
        hits_compat, rebuilt_compat = run_build(worker_b, "rev-2")
        self.assertEqual(
            [label for label, _ in hits_compat], ["world", "kernel", "port-a"]
        )
        self.assertEqual(rebuilt_compat, ["port-b"])

    def test_cli_key_put_and_get_roundtrip(self):
        cfg_writer = self.root / "writer.json"
        cfg_reader = self.root / "reader.json"
        cfg_writer.write_text(
            json.dumps(self.writer_config.to_dict()), encoding="utf-8"
        )
        cfg_reader.write_text(
            json.dumps(self.reader_config.to_dict()), encoding="utf-8"
        )
        src_dir = self.root / "unit-src"
        src_dir.mkdir()
        (src_dir / "Makefile").write_text("all:\n\t@true\n", encoding="utf-8")

        input_path = self.root / "unit-input.json"
        input_path.write_text(json.dumps(_sample_input().to_dict()), encoding="utf-8")
        produced = self.root / "produced.tar.zst"
        restored = self.root / "restored.tar.zst"
        produced.write_bytes(b"freebsd-unit-archive-bytes")

        self.assertEqual(
            freebsd_units_main(
                ["key", "--input-json", str(input_path), "--source-dir", str(src_dir)]
            ),
            0,
        )
        with patch.dict(os.environ, {"LITAI_CACHE_TOKEN": _WRITER}):
            self.assertEqual(
                freebsd_units_main(
                    [
                        "put",
                        "--configuration",
                        str(cfg_writer),
                        "--local-root",
                        str(self.root / "cli-writer-cache"),
                        "--input-json",
                        str(input_path),
                        "--source-dir",
                        str(src_dir),
                        "--artifact",
                        str(produced),
                    ]
                ),
                0,
            )
        with patch.dict(os.environ, {"LITAI_CACHE_TOKEN": _READER}):
            self.assertEqual(
                freebsd_units_main(
                    [
                        "get",
                        "--configuration",
                        str(cfg_reader),
                        "--local-root",
                        str(self.root / "cli-reader-cache"),
                        "--input-json",
                        str(input_path),
                        "--source-dir",
                        str(src_dir),
                        "--artifact",
                        str(restored),
                    ]
                ),
                0,
            )
        self.assertEqual(restored.read_bytes(), b"freebsd-unit-archive-bytes")

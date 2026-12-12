"""Rebar3 build-manager custody (#137) and OTP application dependencies (#138)."""

from __future__ import annotations

import hashlib
import io
import json
import tarfile
import tempfile
import unittest
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest import mock

from literate_ai.adapters.builders import (
    MIX_BUILD_EVIDENCE_SCHEMA_V2,
    BuildError,
    GuardedMixBuilder,
    OtpApplicationClosure,
    Rebar3Toolchain,
    discover_rebar3_toolchain,
    observe_otp_application_closure,
    require_otp_application_closure_unchanged,
    verify_mix_artifact,
)
from literate_ai.adapters.builders._process import BoundedProcessResult
from literate_ai.adapters.builders.elixir import ElixirToolchain
from literate_ai.adapters.builders.hex import HexToolchain
from literate_ai.adapters.builders.mix import MixToolchain
from literate_ai.adapters.builders.mix_project import _require_metadata
from literate_ai.adapters.builders.python import (
    UNSANDBOXED_HOST_BUILD_PRIVILEGES,
    UNSANDBOXED_HOST_BUILD_PROFILE,
    canonical_tree_digest,
    executable_file_digest,
)
from literate_ai.adapters.dependencies import build_cyclonedx_bom
from literate_ai.adapters.dependencies.mix_lock import (
    MixLock,
    MixLockedDependency,
    render_mix_lock,
    select_package_build_manager,
)
from literate_ai.adapters.dependencies.mix_resolution import (
    MIX_BUILD_MANAGERS_PROPERTY,
    MIX_DEPENDENCY_PROPERTY,
    MIX_INNER_SHA256_PROPERTY,
    MixDependencyEvidence,
    admitted_mix_lock,
    mix_build_managers_property,
    mix_dependency_property,
    observe_mix_artifact,
    project_mix_evidence,
    require_admitted_mix_lock,
)
from literate_ai.adapters.dependencies.mix_source import prepare_mix_source_authority
from literate_ai.adapters.dependencies.types import (
    DependencyObservationError,
    HostDependencyObservation,
)
from literate_ai.adapters.lifecycle.standard_mix import StandardMixTarget
from literate_ai.contracts import CycloneDxLifecycle, canonical_identity
from literate_ai.contracts.mix_projects import (
    MIX_PROJECT_SCHEMA,
    MIX_PROJECT_SCHEMA_V2,
    MixDependencyIntent,
    MixProjectIntent,
)
from literate_ai.security import (
    AuthorizationRevocationSet,
    BuildRequest,
    OriginAttestation,
    SecurityPolicy,
)
from tests.support.fixtures_test_dependency_lifecycle import _managed_graph
from tests.support.fixtures_test_elixir_mix_dependencies import _entry, _lock

_NOW = datetime(2026, 12, 11, tzinfo=UTC)
_DIGEST = "sha256:" + "a" * 64


def _v2_project(
    *,
    app: str = "broadway_fixture",
    dependencies: tuple[MixDependencyIntent, ...] = (
        MixDependencyIntent("broadway", "== 1.3.0"),
    ),
    extra_applications: tuple[str, ...] = (),
    build_managers: tuple[str, ...] = ("mix", "rebar3"),
) -> MixProjectIntent:
    return MixProjectIntent(
        app=app,
        version="1.0.0",
        description="Mixed Mix/Rebar3 and OTP fixture",
        licenses=("Apache-2.0",),
        dependencies=dependencies,
        links=(("Source", "https://example.invalid/broadway-fixture"),),
        extra_applications=extra_applications,
        build_managers=build_managers,
        schema=MIX_PROJECT_SCHEMA_V2,
    )


def _hex_tar(
    name: str, version: str, contents: dict[str, bytes]
) -> tuple[bytes, str, str]:
    inner_stream = io.BytesIO()
    with tarfile.open(fileobj=inner_stream, mode="w:gz") as tar:
        for path, data in sorted(contents.items()):
            info = tarfile.TarInfo(path)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    meta = f'{{<<"name">>,<<"{name}">>}}.\n{{<<"version">>,<<"{version}">>}}.\n'
    files = {
        "VERSION": b"3",
        "metadata.config": meta.encode(),
        "contents.tar.gz": inner_stream.getvalue(),
    }
    inner = hashlib.sha256(
        files["VERSION"] + files["metadata.config"] + files["contents.tar.gz"]
    ).hexdigest()
    files["CHECKSUM"] = inner.upper().encode()
    outer_stream = io.BytesIO()
    with tarfile.open(fileobj=outer_stream, mode="w") as tar:
        for path, data in files.items():
            info = tarfile.TarInfo(path)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    outer_bytes = outer_stream.getvalue()
    return outer_bytes, inner, hashlib.sha256(outer_bytes).hexdigest()


def _make_fake_otp_installation(root: Path) -> tuple[ElixirToolchain, Path, Path]:
    otp_root = root / "otp"
    erts_bin = otp_root / "erts-15.2" / "bin"
    erts_bin.mkdir(parents=True)
    vm = erts_bin / "beam.smp"
    vm.write_bytes(b"fake-beam-vm")
    escript = erts_bin / "escript"
    escript.write_bytes(b"fake-escript")
    elixir_bin = root / "elixir" / "bin"
    elixir_bin.mkdir(parents=True)
    elixir_launcher = elixir_bin / "elixir"
    elixir_launcher.write_bytes(b"#!/bin/sh\n")
    elixir = ElixirToolchain(
        command=(str(elixir_launcher),),
        version="1.18.0",
        version_info=(1, 18, 0),
        otp_version="27",
        file_bindings=(
            (str(elixir_launcher.resolve()), executable_file_digest(elixir_launcher)),
            (str(vm.resolve()), executable_file_digest(vm)),
        ),
    )
    return elixir, otp_root, escript


def _populate_otp_app(
    otp_root: Path,
    name: str,
    version: str,
    *,
    headers: dict[str, bytes] | None = None,
    priv_files: dict[str, bytes] | None = None,
) -> Path:
    app_root = otp_root / "lib" / f"{name}-{version}"
    ebin = app_root / "ebin"
    ebin.mkdir(parents=True)
    (ebin / f"{name}.app").write_bytes(
        f'{{application,{name},[{{vsn,"{version}"}}]}}.\n'.encode()
    )
    (ebin / f"{name}.beam").write_bytes(f"beam:{name}:{version}".encode())
    if headers:
        inc = app_root / "include"
        inc.mkdir(parents=True)
        for rel, data in headers.items():
            target = inc / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
    if priv_files:
        priv = app_root / "priv"
        priv.mkdir(parents=True)
        for rel, data in priv_files.items():
            target = priv / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
    return app_root


class MixProjectV2IntentTests(unittest.TestCase):
    def test_v1_identity_and_projection_are_preserved_byte_for_byte(self):
        v1 = MixProjectIntent(
            "fixture",
            "1.0.0",
            "A portable fixture",
            ("MIT",),
            (MixDependencyIntent("decimal", "== 2.3.0"),),
            links=(("Source", "https://example.invalid/fixture"),),
        )
        self.assertEqual(v1.schema, MIX_PROJECT_SCHEMA)
        self.assertEqual(v1.extra_applications, ())
        self.assertEqual(v1.build_managers, ("mix",))
        self.assertNotIn("extra_applications", v1.to_dict())
        self.assertNotIn("build_managers", v1.to_dict())
        native = v1.native_project(package_files=("mix.exs", "main.exs"))
        self.assertNotIn(b"def application do", native)
        # V1 schema rejects v2 keys in JSON and Python construction.
        with self.assertRaises(ValueError):
            MixProjectIntent.from_bytes(
                json.dumps(
                    {**v1.to_dict(), "extra_applications": ["public_key"]}
                ).encode()
            )
        with self.assertRaises(ValueError):
            MixProjectIntent.from_bytes(
                json.dumps(
                    {**v1.to_dict(), "build_managers": ["mix", "rebar3"]}
                ).encode()
            )
        with self.assertRaises(ValueError):
            MixProjectIntent(
                "fixture",
                "1.0.0",
                "v1 reject",
                ("MIT",),
                links=(("Source", "https://example.invalid/fixture"),),
                extra_applications=("public_key",),
            )

    def test_v2_roundtrip_and_extra_applications_projection_preserves_pruning(self):
        v2 = _v2_project(
            extra_applications=("public_key", "crypto"),
            build_managers=("mix", "rebar3"),
        )
        encoded = json.dumps(v2.to_dict()).encode()
        self.assertEqual(MixProjectIntent.from_bytes(encoded), v2)
        native = v2.native_project(package_files=("mix.exs", "main.exs"))
        self.assertIn(b"def application do", native)
        self.assertIn(b"[extra_applications: [:public_key, :crypto]]", native)
        self.assertNotIn(b"prune_code_paths: false", native)
        self.assertNotIn(b"applications:", native.replace(b"extra_applications:", b""))

    def test_v2_rejects_duplicate_invalid_and_colliding_otp_and_managers(self):
        for bad_extra in (
            ("public_key", "public_key"),
            ("PublicKey",),
            ("broadway_fixture",),  # collides with project app
            ("broadway",),  # collides with Hex dependency
            ("../public_key",),
            ("#{System.cmd()}",),
        ):
            with self.subTest(bad_extra=bad_extra), self.assertRaises(ValueError):
                _v2_project(extra_applications=bad_extra)
        for bad_managers in (
            (),
            ("make",),
            ("rebar",),
            ("mix", "mix"),
            ("mix", "make"),
        ):
            with self.subTest(bad_managers=bad_managers), self.assertRaises(ValueError):
                _v2_project(build_managers=bad_managers)


class BroadwayTelemetryMixedLockTests(unittest.TestCase):
    def _broadway_lock_bytes(self) -> bytes:
        broadway = (
            '"broadway": {:hex, :broadway, "1.3.0", "' + "1" * 64 + '", [:mix], ['
            '{:gen_stage, "~> 1.2", '
            '[hex: :gen_stage, repo: "hexpm", optional: false]}, '
            '{:nimble_options, "~> 1.0", '
            '[hex: :nimble_options, repo: "hexpm", optional: false]}, '
            '{:telemetry, "~> 1.0", '
            '[hex: :telemetry, repo: "hexpm", optional: false]}'
            '], "hexpm", "' + "2" * 64 + '"}'
        )
        gen_stage = (
            '"gen_stage": {:hex, :gen_stage, "1.3.2", "'
            + "3" * 64
            + '", [:mix], [], "hexpm", "'
            + "4" * 64
            + '"}'
        )
        nimble_options = (
            '"nimble_options": {:hex, :nimble_options, "1.1.1", "'
            + "5" * 64
            + '", [:mix], [], "hexpm", "'
            + "6" * 64
            + '"}'
        )
        telemetry = (
            '"telemetry": {:hex, :telemetry, "1.4.2", "'
            + "7" * 64
            + '", [:rebar3], [], "hexpm", "'
            + "8" * 64
            + '"}'
        )
        return _lock(broadway, gen_stage, nimble_options, telemetry)

    def test_broadway_telemetry_rebar3_graph_admitted_in_v2_and_refused_in_v1(self):
        v1 = MixProjectIntent(
            "broadway_fixture",
            "1.0.0",
            "v1 mix only",
            ("Apache-2.0",),
            (MixDependencyIntent("broadway", "== 1.3.0"),),
            links=(("Source", "https://example.invalid/broadway"),),
        )
        with self.assertRaises(DependencyObservationError) as caught:
            MixLock.from_bytes(self._broadway_lock_bytes(), project=v1)
        self.assertEqual(caught.exception.code, "dependencies.mix-lock-invalid")

        v2 = _v2_project()
        lock = MixLock.from_bytes(self._broadway_lock_bytes(), project=v2)
        self.assertTrue(lock.requires_rebar3)
        by_name = {pkg.name: pkg for pkg in lock.packages}
        self.assertEqual(by_name["broadway"].managers, ("mix",))
        self.assertEqual(by_name["gen_stage"].managers, ("mix",))
        self.assertEqual(by_name["nimble_options"].managers, ("mix",))
        self.assertEqual(by_name["telemetry"].managers, ("rebar3",))
        rendered = render_mix_lock(lock.packages)
        self.assertIn(b"[:rebar3]", rendered)
        self.assertEqual(MixLock.from_bytes(rendered, project=v2), lock)

    def test_multi_manager_order_preserved_and_selection_is_deterministic(self):
        v2 = _v2_project(dependencies=(MixDependencyIntent("dual", "== 1.0.0"),))
        entry = (
            '"dual": {:hex, :dual, "1.0.0", "'
            + "a" * 64
            + '", [:rebar3, :mix], [], "hexpm", "'
            + "b" * 64
            + '"}'
        )
        lock = MixLock.from_bytes(_lock(entry), project=v2)
        pkg = lock.packages[0]
        self.assertEqual(pkg.managers, ("rebar3", "mix"))
        rendered = render_mix_lock(lock.packages)
        self.assertIn(b"[:rebar3, :mix]", rendered)
        self.assertEqual(
            select_package_build_manager(pkg, archive_files={"mix.exs": b""}), "mix"
        )
        self.assertEqual(
            select_package_build_manager(pkg, archive_files={"rebar.config": b""}),
            "rebar3",
        )
        with self.assertRaises(DependencyObservationError):
            select_package_build_manager(pkg, archive_files={"README.md": b""})

    def test_duplicate_empty_and_unsupported_managers_rejected_in_lock(self):
        v2 = _v2_project(dependencies=(MixDependencyIntent("decimal", "== 2.3.0"),))
        for raw_managers in ("[]", "[:mix, :mix]", "[:make]", "[:rebar]", '["rebar3"]'):
            raw = (
                b'%{"decimal": {:hex, :decimal, "2.3.0", "'
                + b"a" * 64
                + b'", '
                + raw_managers.encode()
                + b', [], "hexpm", "'
                + b"b" * 64
                + b'"}}\n'
            )
            with (
                self.subTest(raw_managers=raw_managers),
                self.assertRaises(DependencyObservationError),
            ):
                MixLock.from_bytes(raw, project=v2)

    def test_bom_pins_and_manager_drift_detection(self):
        v2 = _v2_project(
            dependencies=(MixDependencyIntent("broadway", "== 1.3.0"),),
        )
        bom = {
            "components": [
                {
                    "bom-ref": "hex-broadway",
                    "name": "broadway",
                    "purl": "pkg:hex/broadway@1.3.0",
                    "version": "1.3.0",
                    "hashes": [{"alg": "SHA-256", "content": "2" * 64}],
                    "properties": [
                        {"name": MIX_INNER_SHA256_PROPERTY, "value": "1" * 64},
                        {
                            "name": MIX_DEPENDENCY_PROPERTY,
                            "value": mix_dependency_property(
                                MixLockedDependency("telemetry", "~> 1.0", False)
                            ),
                        },
                    ],
                },
                {
                    "bom-ref": "hex-telemetry",
                    "name": "telemetry",
                    "purl": "pkg:hex/telemetry@1.4.2",
                    "version": "1.4.2",
                    "hashes": [{"alg": "SHA-256", "content": "8" * 64}],
                    "properties": [
                        {"name": MIX_INNER_SHA256_PROPERTY, "value": "7" * 64},
                        {
                            "name": MIX_BUILD_MANAGERS_PROPERTY,
                            "value": mix_build_managers_property(("rebar3",)),
                        },
                    ],
                },
            ],
            "dependencies": [
                {"ref": "root", "dependsOn": ["hex-broadway"]},
                {"ref": "hex-broadway", "dependsOn": ["hex-telemetry"]},
            ],
        }
        lock_bytes, lock = admitted_mix_lock(json.dumps(bom).encode(), project=v2)
        self.assertIn(b"[:rebar3]", lock_bytes)
        require_admitted_mix_lock(lock, lock)
        # Manager drift fails closed.
        drifted = tuple(
            replace(pkg, managers=("mix",)) if pkg.name == "telemetry" else pkg
            for pkg in lock.packages
        )
        with self.assertRaises(DependencyObservationError) as caught:
            require_admitted_mix_lock(MixLock(drifted, lock.edges), lock)
        self.assertEqual(caught.exception.code, "dependencies.mix-lock-not-admitted")

        # Metadata build_tools drift fails closed.
        meta_ok = [
            {
                "name": "broadway",
                "app": "broadway",
                "version": "1.3.0",
                "build_tools": ["mix"],
                "requirements": {
                    "telemetry": {
                        "app": "telemetry",
                        "requirement": "~> 1.0",
                        "optional": False,
                        "repository": "hexpm",
                    }
                },
            },
            {
                "name": "telemetry",
                "app": "telemetry",
                "version": "1.4.2",
                "build_tools": ["rebar3"],
                "requirements": {},
            },
        ]
        _require_metadata(meta_ok, lock)
        meta_bad = [meta_ok[0], {**meta_ok[1], "build_tools": ["mix"]}]
        with self.assertRaises(BuildError):
            _require_metadata(meta_bad, lock)


class Rebar3ToolchainCustodyTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        self.elixir, self.otp_root, self.escript = _make_fake_otp_installation(
            self.root
        )
        self.rebar3_bin = self.root / "bin" / "rebar3"
        self.rebar3_bin.parent.mkdir(parents=True)
        self.rebar3_bin.write_bytes(f"#!{self.escript}\nrebar3-payload".encode())
        guard = mock.patch.object(ElixirToolchain, "require_unchanged")
        guard.start()
        self.addCleanup(guard.stop)

    def test_discover_binds_rebar3_and_selected_escript_with_sanitized_env(self):
        seen_envs = []

        def fake_run(argv, **kwargs):
            seen_envs.append((argv, kwargs["environment"]))
            return BoundedProcessResult(
                0, b"rebar 3.24.0 on Erlang/OTP 27 Erts 15.2\n", b""
            )

        with mock.patch(
            "literate_ai.adapters.builders.rebar3.run_bounded_process",
            side_effect=fake_run,
        ):
            tool = discover_rebar3_toolchain(
                self.elixir,
                {
                    "PATH": str(self.rebar3_bin.parent),
                    "REBAR_CACHE_DIR": "/ambient/cache",
                    "ERL_LIBS": "/ambient/erl",
                    "MIX_HOME": "/ambient/mix",
                },
                pinned_command=str(self.rebar3_bin),
            )
        self.assertEqual(tool.version, "3.24.0")
        self.assertEqual(tool.executable, str(self.rebar3_bin.resolve()))
        self.assertEqual(tool.escript, str(self.escript.resolve()))
        self.assertTrue(tool.identity.startswith("sha256:"))
        for argv, env in seen_envs:
            self.assertEqual(
                argv,
                (
                    str(self.escript.resolve()),
                    str(self.rebar3_bin.resolve()),
                    "version",
                ),
            )
            self.assertNotIn("ERL_LIBS", env)
            self.assertNotIn("MIX_HOME", env)
            self.assertEqual(env["REBAR_OFFLINE"], "1")
            self.assertNotEqual(env["REBAR_CACHE_DIR"], "/ambient/cache")

    def test_wrong_otp_version_changed_binary_and_ambient_escript_fail_closed(self):
        with (
            mock.patch(
                "literate_ai.adapters.builders.rebar3.run_bounded_process",
                return_value=BoundedProcessResult(
                    0, b"rebar 3.24.0 on Erlang/OTP 26 Erts 14.2\n", b""
                ),
            ),
            self.assertRaises(BuildError),
        ):
            discover_rebar3_toolchain(
                self.elixir, {}, pinned_command=str(self.rebar3_bin)
            )

        # Ambient escript in shebang pointing to a foreign installation fails closed.
        foreign_escript = self.root / "foreign-escript"
        foreign_escript.write_bytes(b"foreign")
        self.rebar3_bin.write_bytes(f"#!{foreign_escript}\nrebar3-payload".encode())
        with (
            mock.patch(
                "literate_ai.adapters.builders.rebar3.run_bounded_process",
                return_value=BoundedProcessResult(
                    0, b"rebar 3.24.0 on Erlang/OTP 27 Erts 15.2\n", b""
                ),
            ),
            self.assertRaises(BuildError),
        ):
            discover_rebar3_toolchain(
                self.elixir, {}, pinned_command=str(self.rebar3_bin)
            )

        # Post-selection mutation fails require_unchanged.
        self.rebar3_bin.write_bytes(f"#!{self.escript}\nrebar3-payload".encode())
        with mock.patch(
            "literate_ai.adapters.builders.rebar3.run_bounded_process",
            return_value=BoundedProcessResult(
                0, b"rebar 3.24.0 on Erlang/OTP 27 Erts 15.2\n", b""
            ),
        ):
            tool = discover_rebar3_toolchain(
                self.elixir, {}, pinned_command=str(self.rebar3_bin)
            )
            self.rebar3_bin.write_bytes(f"#!{self.escript}\ntampered".encode())
            with self.assertRaises(BuildError) as caught:
                tool.require_unchanged({})
            self.assertEqual(caught.exception.code, "builder.rebar3_toolchain_changed")

        # Missing pin fails closed without fallback.
        with self.assertRaises(BuildError):
            discover_rebar3_toolchain(
                self.elixir, {"REBAR3": str(self.root / "missing-rebar3")}
            )


class OtpApplicationCustodyTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        self.elixir, self.otp_root, _ = _make_fake_otp_installation(self.root)
        self.pk_root = _populate_otp_app(
            self.otp_root,
            "public_key",
            "1.16.3",
            headers={"OTP-PUB-KEY.hrl": b"-record('OTPCertificate', {}).\n"},
        )
        self.crypto_root = _populate_otp_app(
            self.otp_root,
            "crypto",
            "5.5.1",
            priv_files={"lib/crypto.so": b"fake-nif-bytes"},
        )
        guard = mock.patch.object(ElixirToolchain, "require_unchanged")
        guard.start()
        self.addCleanup(guard.stop)

    def _probe_payload(self, *, pk_root=None, module_path=None):
        pk = pk_root or self.pk_root
        return {
            "otp_version": "27",
            "root_dir": str(self.otp_root),
            "applications": [
                {
                    "name": "crypto",
                    "version": "5.5.1",
                    "root": str(self.crypto_root),
                    "applications": [],
                    "modules": [
                        {
                            "module": "crypto",
                            "path": str(self.crypto_root / "ebin" / "crypto.beam"),
                        }
                    ],
                },
                {
                    "name": "public_key",
                    "version": "1.16.3",
                    "root": str(pk),
                    "applications": ["crypto"],
                    "modules": [
                        {
                            "module": "public_key",
                            "path": str(
                                module_path or (pk / "ebin" / "public_key.beam")
                            ),
                        }
                    ],
                },
            ],
        }

    def test_observes_transitive_closure_and_detects_header_or_nif_mutation(self):
        with mock.patch(
            "literate_ai.adapters.builders.otp_applications.run_bounded_process",
            return_value=BoundedProcessResult(
                0, json.dumps(self._probe_payload()).encode(), b""
            ),
        ):
            closure, roots, _, _ = observe_otp_application_closure(
                self.elixir,
                ("public_key",),
                environment={},
                probe_input_path=self.root / "otp-probe.json",
                forbidden_names=frozenset({"broadway_fixture", "decimal"}),
            )
        self.assertEqual(closure.declared, ("public_key",))
        self.assertEqual(
            [a.name for a in closure.applications], ["crypto", "public_key"]
        )
        by_name = {a.name: a for a in closure.applications}
        self.assertIsNotNone(by_name["public_key"].include_tree_digest)
        self.assertIsNotNone(by_name["crypto"].priv_tree_digest)
        self.assertEqual(OtpApplicationClosure.from_dict(closure.to_dict()), closure)
        require_otp_application_closure_unchanged(closure, roots)

        # Mutate OTP header -> fails closed!
        (self.pk_root / "include" / "OTP-PUB-KEY.hrl").write_bytes(b"tampered")
        with self.assertRaises(BuildError) as caught:
            require_otp_application_closure_unchanged(closure, roots)
        self.assertEqual(caught.exception.code, "builder.mix_otp_application_changed")
        (self.pk_root / "include" / "OTP-PUB-KEY.hrl").write_bytes(
            b"-record('OTPCertificate', {}).\n"
        )
        require_otp_application_closure_unchanged(closure, roots)

        # Mutate native NIF in priv/ -> fails closed!
        (self.crypto_root / "priv" / "lib" / "crypto.so").write_bytes(b"tampered-nif")
        with self.assertRaises(BuildError) as caught:
            require_otp_application_closure_unchanged(closure, roots)
        self.assertEqual(caught.exception.code, "builder.mix_otp_application_changed")

    def test_substituted_outside_root_colliding_and_unknown_otp_apps_fail_closed(self):
        # Collision with Hex dependency name fails before running any probe.
        with self.assertRaises(BuildError) as caught:
            observe_otp_application_closure(
                self.elixir,
                ("public_key",),
                environment={},
                probe_input_path=self.root / "otp-probe.json",
                forbidden_names=frozenset({"public_key"}),
            )
        self.assertEqual(caught.exception.code, "builder.mix_otp_application_collision")

        # OTP app resolved from ambient ERL_LIBS / outside OTP root fails closed.
        ambient = _populate_otp_app(self.root / "ambient", "public_key", "1.16.3")
        with (
            mock.patch(
                "literate_ai.adapters.builders.otp_applications.run_bounded_process",
                return_value=BoundedProcessResult(
                    0, json.dumps(self._probe_payload(pk_root=ambient)).encode(), b""
                ),
            ),
            self.assertRaises(BuildError) as caught,
        ):
            observe_otp_application_closure(
                self.elixir,
                ("public_key",),
                environment={},
                probe_input_path=self.root / "otp-probe.json",
            )
        self.assertEqual(caught.exception.code, "builder.mix_otp_application_invalid")

        # Module origin escaping app ebin fails closed.
        escaped = self.root / "escaped.beam"
        escaped.write_bytes(b"escaped")
        with (
            mock.patch(
                "literate_ai.adapters.builders.otp_applications.run_bounded_process",
                return_value=BoundedProcessResult(
                    0,
                    json.dumps(self._probe_payload(module_path=escaped)).encode(),
                    b"",
                ),
            ),
            self.assertRaises(BuildError),
        ):
            observe_otp_application_closure(
                self.elixir,
                ("public_key",),
                environment={},
                probe_input_path=self.root / "otp-probe.json",
            )


class GuardedMixV2BuildAndVerifyTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        self.elixir, self.otp_root, self.escript = _make_fake_otp_installation(
            self.root
        )
        self.pk_root = _populate_otp_app(
            self.otp_root,
            "public_key",
            "1.16.3",
            headers={"OTP-PUB-KEY.hrl": b"-record('OTPCertificate', {}).\n"},
        )
        self.crypto_root = _populate_otp_app(
            self.otp_root,
            "crypto",
            "5.5.1",
            priv_files={"lib/crypto.so": b"fake-nif-bytes"},
        )
        mix_bin = self.root / "mix"
        mix_bin.write_bytes(b"mix-script")
        mix_files = tuple(
            (str((self.root / name).resolve()), _DIGEST)
            for name in ("mix", "a.beam", "b.beam", "c.beam")
        )
        mix = MixToolchain(self.elixir, self.elixir.version, mix_files)
        ebin = self.root / "hex-ebin"
        ebin.mkdir()
        hex_payload = b"hex-plugin-bytes"
        hex_bindings = []
        for idx in range(11):
            p = ebin / f"file-{idx}.beam"
            p.write_bytes(hex_payload)
            hex_bindings.append((str(p), executable_file_digest(p)))
        self.hex_tool = HexToolchain(mix, str(ebin), "2.5.1", tuple(hex_bindings))
        rebar3_bin = self.root / "rebar3"
        rebar3_bin.write_bytes(f"#!{self.escript}\nrebar3-bin".encode())
        self.rebar3_tool = Rebar3Toolchain(
            elixir=self.elixir,
            executable=str(rebar3_bin.resolve()),
            escript=str(self.escript.resolve()),
            version="3.24.0",
            file_bindings=(
                (str(rebar3_bin.resolve()), executable_file_digest(rebar3_bin)),
                (str(self.escript.resolve()), executable_file_digest(self.escript)),
            ),
        )
        self.broadway_contents = {
            "mix.exs": b"defmodule Broadway.MixProject do\nend\n",
            "lib/broadway.ex": b"defmodule Broadway do\nend\n",
        }
        self.telemetry_contents = {
            "rebar.config": b"{erl_opts, [debug_info]}.\n",
            "src/telemetry.app.src": b'{application, telemetry, [{vsn, "1.4.2"}]}.\n',
            "src/telemetry.erl": b"-module(telemetry).\n",
        }
        self.broadway_tar, self.broadway_inner, self.broadway_outer = _hex_tar(
            "broadway", "1.3.0", self.broadway_contents
        )
        self.telemetry_tar, self.telemetry_inner, self.telemetry_outer = _hex_tar(
            "telemetry", "1.4.2", self.telemetry_contents
        )

    def _prepare_source(
        self,
        intent: MixProjectIntent,
        *,
        include_telemetry: bool = True,
    ) -> Path:
        source = self.root / (
            "src-" + intent.app + ("-rebar" if include_telemetry else "-mix")
        )
        pkg_dir = source / "source"
        (pkg_dir / ".literate").mkdir(parents=True)
        (pkg_dir / "mix-project.json").write_bytes(
            json.dumps(intent.to_dict()).encode("utf-8")
        )
        (pkg_dir / "main.exs").write_bytes(b"IO.puts(:ok)\n")
        components = [
            {
                "bom-ref": "hex-broadway",
                "name": "broadway",
                "purl": "pkg:hex/broadway@1.3.0",
                "version": "1.3.0",
                "hashes": [{"alg": "SHA-256", "content": self.broadway_outer}],
                "properties": [
                    {"name": MIX_INNER_SHA256_PROPERTY, "value": self.broadway_inner},
                    *(
                        (
                            {
                                "name": MIX_DEPENDENCY_PROPERTY,
                                "value": mix_dependency_property(
                                    MixLockedDependency("telemetry", "~> 1.0", False)
                                ),
                            },
                        )
                        if include_telemetry
                        else ()
                    ),
                ],
            }
        ]
        deps = [{"ref": "root", "dependsOn": ["hex-broadway"]}]
        if include_telemetry:
            components.append(
                {
                    "bom-ref": "hex-telemetry",
                    "name": "telemetry",
                    "purl": "pkg:hex/telemetry@1.4.2",
                    "version": "1.4.2",
                    "hashes": [{"alg": "SHA-256", "content": self.telemetry_outer}],
                    "properties": [
                        {
                            "name": MIX_INNER_SHA256_PROPERTY,
                            "value": self.telemetry_inner,
                        },
                        {
                            "name": MIX_BUILD_MANAGERS_PROPERTY,
                            "value": mix_build_managers_property(("rebar3",)),
                        },
                    ],
                }
            )
            deps.append({"ref": "hex-broadway", "dependsOn": ["hex-telemetry"]})
        (pkg_dir / ".literate/sbom.cdx.json").write_bytes(
            json.dumps({"components": components, "dependencies": deps}).encode("utf-8")
        )
        return source

    def _authorize(self, source: Path, *, rebar3: Rebar3Toolchain | None = None):
        digest = canonical_tree_digest(source)
        policy = SecurityPolicy(policy_digest=_DIGEST)
        classification = policy.classify(
            effective_revision_digest=_DIGEST,
            attestations=(
                OriginAttestation(
                    source_digest=digest,
                    signer="fixture",
                    trust_root="fixture",
                    signature_identity="fixture",
                    verified=True,
                ),
            ),
            findings=(),
        )
        builder_id = GuardedMixBuilder.provider_bound_builder_id(
            [],
            rebar3_toolchain_identity=rebar3.identity if rebar3 is not None else None,
        )
        request = BuildRequest(
            effective_revision_digest=_DIGEST,
            source_bundle_digest=digest,
            builder_id=builder_id,
            toolchain_digest=self.hex_tool.identity,
            sandbox_profile=UNSANDBOXED_HOST_BUILD_PROFILE,
            requested_privileges=UNSANDBOXED_HOST_BUILD_PRIVILEGES,
            allowed_outputs=("elixir-mix-tree",),
        )
        grant = policy.authorize_build(
            classification,
            request,
            actor="fixture",
            reason="v2 mix test",
            issued_at=_NOW,
            expires_at=_NOW + timedelta(minutes=10),
            yolo_acknowledged=True,
        )
        return request, grant

    def test_mixed_rebar3_and_otp_build_produces_and_verifies_v2_evidence(self):
        intent = _v2_project(
            extra_applications=("public_key",),
            build_managers=("mix", "rebar3"),
        )
        source = self._prepare_source(intent, include_telemetry=True)
        request, grant = self._authorize(source, rebar3=self.rebar3_tool)
        compile_envs = []

        def fake_mix_proc(argv, **kwargs):
            env = kwargs["environment"]
            if argv[-1] == "deps.get":
                cache = Path(env["HEX_HOME"]) / "packages/hexpm"
                cache.mkdir(parents=True)
                (cache / "broadway-1.3.0.tar").write_bytes(self.broadway_tar)
                (cache / "telemetry-1.4.2.tar").write_bytes(self.telemetry_tar)
                for pkg_name, files in (
                    ("broadway", self.broadway_contents),
                    ("telemetry", self.telemetry_contents),
                ):
                    dst = Path(env["MIX_DEPS_PATH"]) / pkg_name
                    for rel, data in files.items():
                        target = dst / rel
                        target.parent.mkdir(parents=True, exist_ok=True)
                        target.write_bytes(data)
                return BoundedProcessResult(0, b"", b"")
            if Path(argv[-1]).name == "dependency-probe.json":
                meta = [
                    {
                        "name": "broadway",
                        "app": "broadway",
                        "version": "1.3.0",
                        "build_tools": ["mix"],
                        "requirements": {
                            "telemetry": {
                                "app": "telemetry",
                                "requirement": "~> 1.0",
                                "optional": False,
                                "repository": "hexpm",
                            }
                        },
                    },
                    {
                        "name": "telemetry",
                        "app": "telemetry",
                        "version": "1.4.2",
                        "build_tools": ["rebar3"],
                        "requirements": {},
                    },
                ]
                return BoundedProcessResult(0, json.dumps(meta).encode(), b"")
            if argv[-2:] == ("compile", "--warnings-as-errors"):
                compile_envs.append(dict(env))
                build_lib = Path(env["MIX_BUILD_PATH"]) / "lib"
                for app_name in ("broadway_fixture", "broadway", "telemetry"):
                    ebin = build_lib / app_name / "ebin"
                    ebin.mkdir(parents=True)
                    (ebin / f"{app_name}.app").write_bytes(b"app")
                    (ebin / f"Elixir.{app_name.title()}.beam").write_bytes(b"beam")
                return BoundedProcessResult(0, b"", b"")
            if len(argv) >= 3 and argv[-3] == "hex.build":
                Path(argv[-1]).write_bytes(b"hex-pkg")
                return BoundedProcessResult(0, b"", b"")
            if Path(argv[-1]).name == "runtime-probe.json":
                probe = json.loads(Path(argv[-1]).read_bytes())
                self.assertEqual(
                    [item["name"] for item in probe["otp_applications"]],
                    ["crypto", "public_key"],
                )
                result = [
                    {"module": f"Elixir.Mod{i}", "path": path}
                    for i, path in enumerate(probe["modules"])
                ]
                return BoundedProcessResult(0, json.dumps(result).encode(), b"")
            raise AssertionError(f"unexpected argv: {argv}")

        otp_payload = {
            "otp_version": "27",
            "root_dir": str(self.otp_root),
            "applications": [
                {
                    "name": "crypto",
                    "version": "5.5.1",
                    "root": str(self.crypto_root),
                    "applications": [],
                    "modules": [
                        {
                            "module": "crypto",
                            "path": str(self.crypto_root / "ebin" / "crypto.beam"),
                        }
                    ],
                },
                {
                    "name": "public_key",
                    "version": "1.16.3",
                    "root": str(self.pk_root),
                    "applications": ["crypto"],
                    "modules": [
                        {
                            "module": "public_key",
                            "path": str(self.pk_root / "ebin" / "public_key.beam"),
                        }
                    ],
                },
            ],
        }

        with (
            mock.patch.object(HexToolchain, "require_unchanged"),
            mock.patch.object(Rebar3Toolchain, "require_unchanged"),
            mock.patch.object(ElixirToolchain, "require_unchanged"),
            mock.patch(
                "literate_ai.adapters.builders.mix_project.run_bounded_process",
                side_effect=fake_mix_proc,
            ),
            mock.patch(
                "literate_ai.adapters.builders.otp_applications.run_bounded_process",
                return_value=BoundedProcessResult(
                    0, json.dumps(otp_payload).encode(), b""
                ),
            ),
        ):
            artifact = GuardedMixBuilder(
                self.hex_tool,
                AuthorizationRevocationSet(),
                rebar3_toolchain=self.rebar3_tool,
                clock=lambda: _NOW,
            ).build(
                request,
                grant,
                source_root=source,
                artifact_store=self.root / "artifacts",
                now=_NOW,
            )

            # Verify MIX_REBAR3, REBAR_OFFLINE, HEX_OFFLINE during compile!
            self.assertEqual(len(compile_envs), 1)
            self.assertIn("MIX_REBAR3", compile_envs[0])
            self.assertEqual(compile_envs[0]["REBAR_OFFLINE"], "1")
            self.assertEqual(compile_envs[0]["HEX_OFFLINE"], "1")

            # Verify v2 evidence succeeds with exact Rebar3 toolchain.
            doc = verify_mix_artifact(
                artifact,
                toolchain=self.hex_tool,
                rebar3_toolchain=self.rebar3_tool,
            )
            self.assertEqual(doc["schema"], MIX_BUILD_EVIDENCE_SCHEMA_V2)
            self.assertEqual(
                doc["rebar3_toolchain_identity"], self.rebar3_tool.identity
            )
            self.assertEqual(
                doc["selected_managers"],
                [
                    {"package": "broadway", "managers": ["mix"], "selected": "mix"},
                    {
                        "package": "telemetry",
                        "managers": ["rebar3"],
                        "selected": "rebar3",
                    },
                ],
            )
            self.assertEqual(doc["otp_applications"]["declared"], ["public_key"])

            # Missing or different rebar3 toolchain fails closed on reopen!
            with self.assertRaises(BuildError):
                verify_mix_artifact(artifact, toolchain=self.hex_tool)
            other_rebar3 = replace(self.rebar3_tool, version="3.25.0")
            with self.assertRaises(BuildError):
                verify_mix_artifact(
                    artifact,
                    toolchain=self.hex_tool,
                    rebar3_toolchain=other_rebar3,
                )

            # Observe artifact produces BOM with build-managers for telemetry.
            src_authority = prepare_mix_source_authority(
                {
                    "source/mix-project.json": (source / "source/mix-project.json")
                    .read_bytes()
                    .decode("utf-8"),
                    "source/main.exs": (source / "source/main.exs")
                    .read_bytes()
                    .decode("utf-8"),
                    "source/.literate/sbom.cdx.json": (
                        source / "source/.literate/sbom.cdx.json"
                    )
                    .read_bytes()
                    .decode("utf-8"),
                }
            )
            evidence = observe_mix_artifact(
                src_authority,
                artifact,
                toolchain=self.hex_tool,
                rebar3_toolchain=self.rebar3_tool,
            )
            by_pkg = {c["name"]: c for c in evidence.observation.components}
            self.assertIn(
                {"name": MIX_BUILD_MANAGERS_PROPERTY, "value": '["rebar3"]'},
                by_pkg["telemetry"]["properties"],
            )

    def test_rebar3_dependency_without_rebar3_toolchain_fails_before_compile(self):
        intent = _v2_project(build_managers=("mix", "rebar3"))
        source = self._prepare_source(intent, include_telemetry=True)
        request, grant = self._authorize(source, rebar3=None)

        def fake_fetch(argv, **kwargs):
            if argv[-1] != "deps.get":
                raise AssertionError(f"must fail before {argv}")
            env = kwargs["environment"]
            cache = Path(env["HEX_HOME"]) / "packages/hexpm"
            cache.mkdir(parents=True)
            (cache / "broadway-1.3.0.tar").write_bytes(self.broadway_tar)
            (cache / "telemetry-1.4.2.tar").write_bytes(self.telemetry_tar)
            for pkg_name, files in (
                ("broadway", self.broadway_contents),
                ("telemetry", self.telemetry_contents),
            ):
                dst = Path(env["MIX_DEPS_PATH"]) / pkg_name
                for rel, data in files.items():
                    target = dst / rel
                    target.parent.mkdir(parents=True, exist_ok=True)
                    target.write_bytes(data)
            return BoundedProcessResult(0, b"", b"")

        with (
            mock.patch.object(HexToolchain, "require_unchanged"),
            mock.patch(
                "literate_ai.adapters.builders.mix_project.run_bounded_process",
                side_effect=fake_fetch,
            ),
            self.assertRaises(BuildError) as caught,
        ):
            GuardedMixBuilder(
                self.hex_tool, AuthorizationRevocationSet(), clock=lambda: _NOW
            ).build(
                request,
                grant,
                source_root=source,
                artifact_store=self.root / "artifacts",
                now=_NOW,
            )
        self.assertEqual(caught.exception.code, "builder.rebar3_toolchain_required")

    def test_mix_only_v2_graph_needs_no_rebar3_and_refuses_unused_rebar3_binding(self):
        intent = _v2_project(build_managers=("mix", "rebar3"))
        source = self._prepare_source(intent, include_telemetry=False)
        request, grant = self._authorize(source, rebar3=self.rebar3_tool)

        def fake_fetch(argv, **kwargs):
            if argv[-1] != "deps.get":
                raise AssertionError(f"unexpected {argv}")
            env = kwargs["environment"]
            cache = Path(env["HEX_HOME"]) / "packages/hexpm"
            cache.mkdir(parents=True)
            (cache / "broadway-1.3.0.tar").write_bytes(self.broadway_tar)
            dst = Path(env["MIX_DEPS_PATH"]) / "broadway"
            for rel, data in self.broadway_contents.items():
                target = dst / rel
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(data)
            return BoundedProcessResult(0, b"", b"")

        with (
            mock.patch.object(HexToolchain, "require_unchanged"),
            mock.patch(
                "literate_ai.adapters.builders.mix_project.run_bounded_process",
                side_effect=fake_fetch,
            ),
            self.assertRaises(BuildError) as caught,
        ):
            GuardedMixBuilder(
                self.hex_tool,
                AuthorizationRevocationSet(),
                rebar3_toolchain=self.rebar3_tool,
                clock=lambda: _NOW,
            ).build(
                request,
                grant,
                source_root=source,
                artifact_store=self.root / "artifacts",
                now=_NOW,
            )
        self.assertEqual(caught.exception.code, "builder.rebar3_toolchain_unused")

    def test_standard_mix_target_v1_vs_v2_identity(self):
        rev = canonical_identity({"rev": 1})
        resolver = canonical_identity({"resolver": 1})
        t1 = StandardMixTarget(rev, resolver, self.hex_tool)
        self.assertEqual(t1.to_dict()["schema"], "literate-ai/standard-mix-target@1")
        self.assertNotIn("rebar3_toolchain_identity", t1.to_dict())
        t2 = StandardMixTarget(
            rev, resolver, self.hex_tool, rebar3_toolchain=self.rebar3_tool
        )
        self.assertEqual(t2.to_dict()["schema"], "literate-ai/standard-mix-target@2")
        self.assertEqual(
            t2.to_dict()["rebar3_toolchain_identity"], self.rebar3_tool.identity
        )
        self.assertNotEqual(t1.identity, t2.identity)


class MixResolutionV2ProjectionTests(unittest.TestCase):
    def test_project_mix_evidence_validates_build_managers_property(self):
        graph = _managed_graph()
        component = {
            "type": "library",
            "bom-ref": "hex-telemetry",
            "name": "telemetry",
            "purl": "pkg:hex/telemetry@1.4.2",
            "isExternal": True,
            "version": "1.4.2",
            "properties": [
                {"name": "literate-ai:dependency-kind", "value": "package"},
                {"name": "literate-ai:dependency-scope", "value": "runtime"},
                {"name": MIX_BUILD_MANAGERS_PROPERTY, "value": '["rebar3"]'},
            ],
        }
        bom, _ = build_cyclonedx_bom(
            lifecycle=CycloneDxLifecycle.SOURCE,
            managed_graph=graph,
            additional_components=(component,),
            additional_edges=((graph.root_ref, component["bom-ref"]),),
        )
        intent = _v2_project(
            dependencies=(MixDependencyIntent("telemetry", "== 1.4.2"),),
            build_managers=("mix", "rebar3"),
        )
        files = {
            "source/mix-project.json": json.dumps(intent.to_dict()),
            "source/main.exs": "IO.puts(:ok)\n",
            "source/.literate/sbom.cdx.json": bom.decode(),
        }
        authority = prepare_mix_source_authority(files)
        lock = MixLock.from_bytes(
            _lock(_entry("telemetry", manager="rebar3").replace('"2.3.0"', '"1.4.2"')),
            project=authority.project,
        )
        observed = {
            "type": "library",
            "bom-ref": "pkg:hex/telemetry@1.4.2",
            "name": "telemetry",
            "purl": "pkg:hex/telemetry@1.4.2",
            "version": "1.4.2",
            "hashes": [{"alg": "SHA-256", "content": "b" * 64}],
            "properties": [
                {"name": "literate-ai:dependency-kind", "value": "package"},
                {"name": MIX_BUILD_MANAGERS_PROPERTY, "value": '["rebar3"]'},
            ],
        }
        evidence = MixDependencyEvidence(
            authority,
            canonical_identity({"fixture": "rebar3-mix-evidence"}),
            lock,
            HostDependencyObservation((observed,), (("@root", observed["bom-ref"]),)),
        )
        projected = project_mix_evidence(
            bom, root_ref=graph.root_ref, source=authority, evidence=evidence
        )
        self.assertEqual(projected.components[0]["version"], "1.4.2")

        # Claiming ["mix"] in source BOM when lock observed ["rebar3"] fails closed.
        doc = json.loads(bom)
        doc["components"][-1]["properties"][-1]["value"] = '["mix"]'
        with self.assertRaises(DependencyObservationError):
            project_mix_evidence(
                json.dumps(doc).encode(),
                root_ref=graph.root_ref,
                source=authority,
                evidence=evidence,
            )


if __name__ == "__main__":
    unittest.main()

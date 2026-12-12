"""End-to-end qualification of Issue #5 / ADR 0045 remote Debian package custody."""

from __future__ import annotations

import hashlib
import json
import platform
import shutil
import sys
import tempfile
import threading
import unittest
from argparse import Namespace
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from literate_ai.adapters.debian_packaging import (
    DpkgDebToolBinding,
    project_debian_package,
    verify_debian_package_bytes,
)
from literate_ai.adapters.packaging import native_archive_package_plan
from literate_ai.adapters.remote_debian_packaging import (
    RemoteDebianPackageRequest,
    RemoteDebianPackagingError,
    dispatch_remote_debian_package,
    execute_worker_debian_package,
    probe_remote_debian_tool,
    verify_remote_debian_custody_record,
    verify_remote_debian_package_response,
)
from literate_ai.cli.errors import CliFailure
from literate_ai.cli.package import package_from_args
from literate_ai.contracts import (
    ContentIdentity,
    ExecutionRequirements,
    ExecutionWorker,
    ExecutionWorkerKind,
    PackagePlan,
    WorkerReachability,
    canonical_identity,
)
from literate_ai.contracts.executable_components.packages import PackageKind
from tests.support import fixtures_test_package_adapters as package_adapter_fixtures
from tests.support.fixtures_test_package_release_contracts import _identity

REPO_ROOT = Path(__file__).resolve().parents[2]
SRC_ROOT = REPO_ROOT / "src"


def _write_executable(path: Path, body: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(body, encoding="utf-8")
    path.chmod(0o755)
    return path


def _make_litai_launcher(root: Path, *, extra_pre_exec: str = "") -> Path:
    python_bin = sys.executable
    return _write_executable(
        root / "bin" / "litai-worker",
        f"""#!/bin/sh
set -eu
{extra_pre_exec}
export PYTHONPATH="{SRC_ROOT}:${{PYTHONPATH:-}}"
exec "{python_bin}" -m literate_ai.cli "$@"
""",
    )


def _sample_materialized_plan(
    root: Path,
) -> tuple[PackagePlan, Path, bytes, PackagePlan]:
    fixture = package_adapter_fixtures.PackageAdapterTests()
    fixture.setUp()
    contents = dict(fixture.contents)
    specification = b"# Demo Component\n"
    resolved_sbom = b'{"bomFormat":"CycloneDX","components":[]}'
    base_plan = fixture.fixture.plan(PackageKind.ARCHIVE, ())
    plan = native_archive_package_plan(
        base_plan,
        packager_identity=base_plan.packager_identity,
        specification=specification,
        resolved_sbom=resolved_sbom,
        resolved_sbom_source_identity=_identity("resolved-sbom"),
    )
    for item in plan.inputs:
        if item.path == "specification/component.md":
            contents[item.blob.identity] = specification
        elif item.path == "sbom/resolved.cdx.json":
            contents[item.blob.identity] = resolved_sbom
    materialized = root / "materialized"
    materialized.mkdir(parents=True, exist_ok=True)
    for item in plan.inputs:
        target = materialized / item.path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(contents[item.blob.identity])
        if item.kind.value == "executable":
            target.chmod(0o755)
    return plan, materialized, resolved_sbom, base_plan


def _make_remote_v2_worker(
    root: Path,
    *,
    worker_id: str = "linux-remote-deb",
    launcher: Path,
    os_family: str = "linux",
    cpu_architecture: str | None = None,
) -> ExecutionWorker:
    remote_workspace = root / "remote-worker-workspace"
    remote_workspace.mkdir(parents=True, exist_ok=True)
    return ExecutionWorker(
        worker_id=worker_id,
        kind=ExecutionWorkerKind.REMOTE,
        lifecycle_executable=str(launcher),
        workspace=str(remote_workspace),
        requirements=ExecutionRequirements(
            os_family=os_family,
            cpu_architecture=cpu_architecture,
        ),
        reachability=WorkerReachability(
            execute=("/bin/sh", "-c", "{remote_command}"),
            upload=("/bin/cp", "{local_file}", "{remote_file}"),
            download=("/bin/cp", "{remote_file}", "{local_file}"),
        ),
    )


def _make_command_worker(
    launcher: Path,
    *,
    worker_id: str = "linux-cmd-deb",
    os_family: str = "linux",
) -> ExecutionWorker:
    return ExecutionWorker(
        worker_id=worker_id,
        kind=ExecutionWorkerKind.COMMAND,
        command=(str(launcher),),
        requirements=ExecutionRequirements(os_family=os_family),
    )


@unittest.skipUnless(
    platform.system().casefold() == "linux" and shutil.which("dpkg-deb") is not None,
    "requires a Linux host with dpkg-deb to execute the remote worker side",
)
class RemoteDebianPackagingTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="litai-remote-deb-test-")
        self.root = Path(self._tmp.name).resolve()
        (
            self.plan,
            self.materialized,
            self.resolved_sbom,
            self.base_plan,
        ) = _sample_materialized_plan(self.root)
        self.catalog_id = canonical_identity({"catalog": "remote-deb-v1"}).uri
        self.observation_id = canonical_identity({"obs": "remote-deb-v1"}).uri

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_remote_v2_transport_from_simulated_non_linux_controller(self) -> None:
        launcher = _make_litai_launcher(self.root)
        worker = _make_remote_v2_worker(self.root, launcher=launcher)
        seen_ids: set[str] = set()
        controller_obj = self.root / "controller-obj"

        # Simulate a macOS controller that has NO local dpkg-deb binary.
        with (
            mock.patch("platform.system", return_value="Darwin"),
            mock.patch.object(
                DpkgDebToolBinding,
                "discover",
                side_effect=AssertionError("controller must never call local dpkg-deb"),
            ),
        ):
            first = dispatch_remote_debian_package(
                worker,
                catalog_identity=self.catalog_id,
                observation_identity=self.observation_id,
                source_plan=self.plan,
                materialized_root=self.materialized,
                package="demo-component",
                version="1.0.0",
                resolved_sbom=self.resolved_sbom,
                target_architecture=None,
                cwd=self.root,
                obj_dir=controller_obj,
                local_controller_identity="sha256:" + "a" * 64,
                seen_request_ids=seen_ids,
            )
            second = dispatch_remote_debian_package(
                worker,
                catalog_identity=self.catalog_id,
                observation_identity=self.observation_id,
                source_plan=self.plan,
                materialized_root=self.materialized,
                package="demo-component",
                version="1.0.0",
                resolved_sbom=self.resolved_sbom,
                target_architecture=None,
                cwd=self.root,
                obj_dir=controller_obj,
                local_controller_identity="sha256:" + "a" * 64,
                seen_request_ids=seen_ids,
            )

            # Byte-for-byte reproducibility across independent remote builds.
            self.assertEqual(first.deb_bytes, second.deb_bytes)
            self.assertTrue(
                first.response.inspection_evidence.constructed_under_obj_dir
            )
            self.assertTrue(first.response.inspection_evidence.inspected_in_fresh_root)
            self.assertEqual(first.response.recovery_state, "clean")

            # Verify remote attempt directory was cleaned up on worker.
            remote_pkg_dir = Path(worker.workspace) / "deb-pkg"
            leftover = (
                list(remote_pkg_dir.glob("attempt-*"))
                if remote_pkg_dir.exists()
                else []
            )
            self.assertEqual(leftover, [])

            # Controller verification succeeds without local dpkg-deb.
            facts = verify_remote_debian_custody_record(
                first.projection,
                first.result,
                first.deb_bytes,
                first.custody_record(),
            )
            self.assertEqual(facts["package_name"], "demo-component")
            self.assertEqual(facts["package_version"], "1.0.0")

            # Pure-Python verification also works directly on non-Linux controller.
            direct_facts = verify_debian_package_bytes(
                first.projection, first.result, first.deb_bytes
            )
            self.assertEqual(direct_facts, facts)

    def test_command_worker_transport_succeeds(self) -> None:
        launcher = _make_litai_launcher(self.root)
        worker = _make_command_worker(launcher)
        dispatched = dispatch_remote_debian_package(
            worker,
            catalog_identity=self.catalog_id,
            observation_identity=self.observation_id,
            source_plan=self.plan,
            materialized_root=self.materialized,
            package="demo-component",
            version="1.0.0",
            resolved_sbom=self.resolved_sbom,
            target_architecture=None,
            cwd=self.root,
            obj_dir=self.root / "cmd-obj",
        )
        self.assertEqual(dispatched.response.worker_identity, worker.identity.uri)
        self.assertEqual(
            dispatched.response.inspection_evidence.package_name, "demo-component"
        )

    def test_refuses_changed_worker_route_and_tool_identity(self) -> None:
        launcher = _make_litai_launcher(self.root)
        worker = _make_remote_v2_worker(self.root, launcher=launcher)
        dispatched = dispatch_remote_debian_package(
            worker,
            catalog_identity=self.catalog_id,
            observation_identity=self.observation_id,
            source_plan=self.plan,
            materialized_root=self.materialized,
            package="demo-component",
            version="1.0.0",
            resolved_sbom=self.resolved_sbom,
            target_architecture=None,
            cwd=self.root,
            obj_dir=self.root / "ctrl-obj",
        )

        # 1. Changed worker identity
        other_worker = _make_remote_v2_worker(
            self.root, worker_id="different-worker", launcher=launcher
        )
        with self.assertRaises(RemoteDebianPackagingError) as ctx:
            verify_remote_debian_package_response(
                dispatched.request,
                dispatched.response,
                dispatched.deb_bytes,
                expected_worker=other_worker,
                observed_tool=dispatched.observed_tool,
                catalog_identity=self.catalog_id,
                observation_identity=self.observation_id,
            )
        self.assertEqual(ctx.exception.code, "package.remote_route_changed")

        # 2. Changed catalog/observation route
        with self.assertRaises(RemoteDebianPackagingError) as ctx:
            verify_remote_debian_package_response(
                dispatched.request,
                dispatched.response,
                dispatched.deb_bytes,
                expected_worker=worker,
                observed_tool=dispatched.observed_tool,
                catalog_identity=canonical_identity({"catalog": "drifted"}).uri,
                observation_identity=self.observation_id,
            )
        self.assertEqual(ctx.exception.code, "package.remote_route_changed")

        # 3. Route validator changes mid-dispatch
        calls = [0]

        def drifting_route() -> None:
            calls[0] += 1
            if calls[0] >= 2:
                raise RemoteDebianPackagingError(
                    "package.remote_route_changed", "route changed mid-dispatch"
                )

        with self.assertRaises(RemoteDebianPackagingError) as ctx:
            dispatch_remote_debian_package(
                worker,
                catalog_identity=self.catalog_id,
                observation_identity=self.observation_id,
                source_plan=self.plan,
                materialized_root=self.materialized,
                package="demo-component",
                version="1.0.0",
                resolved_sbom=self.resolved_sbom,
                target_architecture=None,
                cwd=self.root,
                obj_dir=self.root / "ctrl-obj",
                route_validator=drifting_route,
            )
        self.assertEqual(ctx.exception.code, "package.remote_route_changed")

        # 4. Changed dpkg-deb tool identity between pre-build and post-build
        drifted_response = replace(
            dispatched.response,
            post_build_tool_identity="sha256:" + "f" * 64,
        )
        with self.assertRaises(RemoteDebianPackagingError) as ctx:
            verify_remote_debian_package_response(
                dispatched.request,
                drifted_response,
                dispatched.deb_bytes,
                expected_worker=worker,
                observed_tool=dispatched.observed_tool,
                catalog_identity=self.catalog_id,
                observation_identity=self.observation_id,
            )
        self.assertEqual(ctx.exception.code, "package.remote_tool_changed")

        # 5. Changed dpkg-deb tool between probe and worker build
        fake_tool = replace(
            dispatched.observed_tool, tool_identity="sha256:" + "1" * 64
        )
        with self.assertRaises(RemoteDebianPackagingError) as ctx:
            dispatch_remote_debian_package(
                worker,
                catalog_identity=self.catalog_id,
                observation_identity=self.observation_id,
                source_plan=self.plan,
                materialized_root=self.materialized,
                package="demo-component",
                version="1.0.0",
                resolved_sbom=self.resolved_sbom,
                target_architecture=None,
                cwd=self.root,
                obj_dir=self.root / "ctrl-obj",
                observed_tool=fake_tool,
            )
        self.assertEqual(ctx.exception.code, "package.remote_tool_changed")

    def test_refuses_corruption_mismatch_replay_and_controller_evidence(
        self,
    ) -> None:
        launcher = _make_litai_launcher(self.root)
        worker = _make_remote_v2_worker(self.root, launcher=launcher)
        dispatched = dispatch_remote_debian_package(
            worker,
            catalog_identity=self.catalog_id,
            observation_identity=self.observation_id,
            source_plan=self.plan,
            materialized_root=self.materialized,
            package="demo-component",
            version="1.0.0",
            resolved_sbom=self.resolved_sbom,
            target_architecture=None,
            cwd=self.root,
            obj_dir=self.root / "ctrl-obj",
        )

        # 1. Transfer corruption (single flipped byte in downloaded .deb)
        corrupted = bytearray(dispatched.deb_bytes)
        corrupted[-1] ^= 0xFF
        with self.assertRaises(RemoteDebianPackagingError) as ctx:
            verify_remote_debian_package_response(
                dispatched.request,
                dispatched.response,
                bytes(corrupted),
                expected_worker=worker,
                observed_tool=dispatched.observed_tool,
                catalog_identity=self.catalog_id,
                observation_identity=self.observation_id,
            )
        self.assertEqual(ctx.exception.code, "package.remote_transfer_corrupt")

        # 2. Inspection mismatch (worker lies about control_sha256)
        forged_inspection = replace(
            dispatched.response.inspection_evidence,
            control_sha256="sha256:" + "0" * 64,
        )
        forged_response = replace(
            dispatched.response, inspection_evidence=forged_inspection
        )
        with self.assertRaises(RemoteDebianPackagingError) as ctx:
            verify_remote_debian_package_response(
                dispatched.request,
                forged_response,
                dispatched.deb_bytes,
                expected_worker=worker,
                observed_tool=dispatched.observed_tool,
                catalog_identity=self.catalog_id,
                observation_identity=self.observation_id,
            )
        self.assertEqual(ctx.exception.code, "package.remote_inspection_mismatch")

        # 3. Replay refusal (reusing request_id)
        seen: set[str] = set()
        verify_remote_debian_package_response(
            dispatched.request,
            dispatched.response,
            dispatched.deb_bytes,
            expected_worker=worker,
            observed_tool=dispatched.observed_tool,
            catalog_identity=self.catalog_id,
            observation_identity=self.observation_id,
            seen_request_ids=seen,
        )
        with self.assertRaises(RemoteDebianPackagingError) as ctx:
            verify_remote_debian_package_response(
                dispatched.request,
                dispatched.response,
                dispatched.deb_bytes,
                expected_worker=worker,
                observed_tool=dispatched.observed_tool,
                catalog_identity=self.catalog_id,
                observation_identity=self.observation_id,
                seen_request_ids=seen,
            )
        self.assertEqual(ctx.exception.code, "package.remote_evidence_replayed")

        # 4. Controller-constructed evidence refusal (obj_dir flag or same id)
        ctrl_forged = replace(
            dispatched.response,
            inspection_evidence=replace(
                dispatched.response.inspection_evidence,
                constructed_under_obj_dir=False,
            ),
        )
        with self.assertRaises(RemoteDebianPackagingError) as ctx:
            verify_remote_debian_package_response(
                dispatched.request,
                ctrl_forged,
                dispatched.deb_bytes,
                expected_worker=worker,
                observed_tool=dispatched.observed_tool,
                catalog_identity=self.catalog_id,
                observation_identity=self.observation_id,
            )
        self.assertEqual(ctx.exception.code, "package.controller_evidence_refused")

        with self.assertRaises(RemoteDebianPackagingError) as ctx:
            verify_remote_debian_package_response(
                dispatched.request,
                dispatched.response,
                dispatched.deb_bytes,
                expected_worker=worker,
                observed_tool=dispatched.observed_tool,
                catalog_identity=self.catalog_id,
                observation_identity=self.observation_id,
                local_controller_identity=worker.identity.uri,
            )
        self.assertEqual(ctx.exception.code, "package.controller_evidence_refused")

        # 5. Missing/incomplete custody record on verify
        with self.assertRaises(RemoteDebianPackagingError) as ctx:
            verify_remote_debian_custody_record(
                dispatched.projection,
                dispatched.result,
                dispatched.deb_bytes,
                {"schema": "incomplete"},
            )
        self.assertEqual(ctx.exception.code, "package.remote_evidence_incomplete")

    def test_cancellation_timeout_recovery_and_incompatible_worker(self) -> None:
        launcher = _make_litai_launcher(self.root)
        worker = _make_remote_v2_worker(self.root, launcher=launcher)

        # 1. Pre-cancelled dispatch
        cancelled = threading.Event()
        cancelled.set()
        with self.assertRaises(RemoteDebianPackagingError) as ctx:
            dispatch_remote_debian_package(
                worker,
                catalog_identity=self.catalog_id,
                observation_identity=self.observation_id,
                source_plan=self.plan,
                materialized_root=self.materialized,
                package="demo-component",
                version="1.0.0",
                resolved_sbom=self.resolved_sbom,
                target_architecture=None,
                cwd=self.root,
                obj_dir=self.root / "cancel-obj",
                cancel_event=cancelled,
            )
        self.assertEqual(ctx.exception.code, "package.remote_cancelled")

        # 2. Timeout against a hung worker wrapper
        slow_launcher = _make_litai_launcher(
            self.root / "slow", extra_pre_exec="sleep 5"
        )
        slow_worker = _make_command_worker(slow_launcher, worker_id="slow-worker")
        with self.assertRaises(RemoteDebianPackagingError) as ctx:
            probe_remote_debian_tool(
                slow_worker,
                cwd=self.root,
                timeout_seconds=0.3,
            )
        self.assertEqual(ctx.exception.code, "package.remote_timeout")

        # 3. Stale staging recovery on worker OBJ_DIR
        obs = probe_remote_debian_tool(worker, cwd=self.root)
        projection = project_debian_package(
            self.plan,
            package="demo-component",
            version="1.0.0",
            target_architecture=obs.worker_architecture,
            worker_architecture=obs.worker_architecture,
            resolved_sbom=self.resolved_sbom,
            tool_identity=ContentIdentity.parse_uri(obs.tool_identity),
        )
        plan = replace(
            self.plan,
            packager_identity=canonical_identity(
                {
                    "schema": "literate-ai/debian-packager@1",
                    "projection_identity": projection.identity.uri,
                }
            ),
        )
        worker_obj = self.root / "recovery-worker-obj"
        stale_dir = worker_obj / "deb-attempt-interrupted"
        stale_dir.mkdir(parents=True)
        (stale_dir / "leftover.tmp").write_text("stale", encoding="utf-8")
        (worker_obj / ".deb-staging-in-progress").write_text(
            stale_dir.name, encoding="utf-8"
        )

        # Build input archive and execute worker recovery
        import gzip
        import tarfile

        archive_path = self.root / "recovery-inputs.tar.gz"
        with (
            archive_path.open("wb") as raw,
            gzip.GzipFile(fileobj=raw, mode="wb", mtime=0, filename="") as gz,
            tarfile.open(fileobj=gz, mode="w") as archive,
        ):
            for item in sorted(self.materialized.rglob("*")):
                if item.is_file():
                    rel_name = item.relative_to(self.materialized).as_posix()
                    info = tarfile.TarInfo(rel_name)
                    body = item.read_bytes()
                    info.size = len(body)
                    info.mode = 0o755 if item.stat().st_mode & 0o111 else 0o644
                    info.mtime = 0
                    with item.open("rb") as stream:
                        archive.addfile(info, stream)
        archive_bytes = archive_path.read_bytes()
        req = RemoteDebianPackageRequest(
            request_id="req-recovery-1",
            worker_identity=worker.identity.uri,
            catalog_identity=self.catalog_id,
            observation_identity=self.observation_id,
            expected_tool_identity=obs.tool_identity,
            package_plan=plan.to_dict(),
            debian_projection=projection.to_dict(),
            input_archive_sha256="sha256:" + hashlib.sha256(archive_bytes).hexdigest(),
            input_archive_size=len(archive_bytes),
            target_architecture=projection.architecture,
        )
        resp = execute_worker_debian_package(
            req,
            input_archive=archive_path,
            obj_dir=worker_obj,
            output_deb=self.root / "recovered.deb",
            output_response=self.root / "recovered-response.json",
        )
        self.assertEqual(resp.recovery_state, "cleaned_stale_staging")
        self.assertFalse(stale_dir.exists())

        # 4. Incompatible non-Linux worker refused cleanly
        macos_worker = _make_remote_v2_worker(
            self.root,
            worker_id="macos-worker",
            launcher=launcher,
            os_family="macos",
        )
        with self.assertRaises(RemoteDebianPackagingError) as ctx:
            probe_remote_debian_tool(macos_worker, cwd=self.root)
        self.assertEqual(ctx.exception.code, "package.no_compatible_debian_worker")

    def test_cli_package_build_and_verify_with_remote_debian_worker(self) -> None:
        launcher = _make_litai_launcher(self.root)
        worker = _make_remote_v2_worker(self.root, launcher=launcher)
        project_root = self.root / "project"
        component_dir = project_root / "components" / "demo"
        component_dir.mkdir(parents=True)
        spec_file = component_dir / "component.md"
        spec_file.write_text("# Demo Component\n", encoding="utf-8")

        obj_dir = self.root / "cli-obj"
        custody_root = self.root / "cli-custody"
        shutil.copytree(self.materialized, custody_root)
        shutil.rmtree(custody_root / "specification", ignore_errors=True)
        shutil.rmtree(custody_root / "sbom", ignore_errors=True)
        base_plan = self.base_plan
        base_result = SimpleNamespace(
            package_plan_identity=base_plan.identity,
            packager_identity=base_plan.packager_identity,
            files=base_plan.inputs,
            artifacts=(),
        )
        build_evidence = SimpleNamespace(
            identity=canonical_identity({"build": "demo@1.0.0"}),
            source_sbom=SimpleNamespace(
                bom_identity=canonical_identity({"source-sbom": "demo"})
            ),
        )
        lifecycle_ports = SimpleNamespace(
            project_package_custody=lambda _p, _r: SimpleNamespace(root=custody_root),
            resolved_sbom_content=lambda _e: self.resolved_sbom,
            source_sbom_content=lambda _e: b"{}",
        )
        adapter = SimpleNamespace(
            runtime=SimpleNamespace(lifecycle_ports=lifecycle_ports)
        )
        rebuilt = SimpleNamespace(
            execution=SimpleNamespace(
                lifecycle=SimpleNamespace(
                    identity=canonical_identity({"lifecycle": "demo"}),
                    root_integration=SimpleNamespace(
                        package_plan=base_plan,
                        package_result=base_result,
                    ),
                    node_results=(
                        SimpleNamespace(
                            component_revision=base_plan.root_component_revision,
                            build_evidence=build_evidence,
                        ),
                    ),
                )
            )
        )
        directories = SimpleNamespace(obj_dir=obj_dir)
        selected_worker = SimpleNamespace(
            worker=worker,
            catalog_identity=ContentIdentity.parse_uri(self.catalog_id),
            observation_identity=ContentIdentity.parse_uri(self.observation_id),
        )
        generation = {
            "schema": "literate-ai/generation-plan@6",
            "component": {
                "coordinate": "component://example/demo",
                "version": "1.0.0",
                "identity": "sha256:" + "1" * 64,
                "revision_identity": "sha256:" + "2" * 64,
            },
            "resolution": {
                "component_lock_identity": "sha256:" + "3" * 64,
                "target_profile_identity": "sha256:" + "4" * 64,
                "root_revision_identity": "sha256:" + "2" * 64,
            },
            "specifications": [
                {"path": "component.md", "identity": "sha256:" + "5" * 64}
            ],
            "input_closure": {
                "identity": "sha256:" + "6" * 64,
                "file_count": 4,
                "total_bytes": 1024,
            },
            "selected_flavors": [
                {
                    "id": "package.apt",
                    "coordinate": "flavor://literate-ai/package-apt",
                    "axis": "packaging",
                    "value": "apt",
                    "revision_identity": "sha256:" + "7" * 64,
                    "slot_ids": ["package"],
                }
            ],
        }

        def fake_rebuild(_ns, *, standard_observer):
            standard_observer(rebuilt, adapter, SimpleNamespace(), directories)

        build_args = Namespace(
            package_command="build",
            component="components/demo",
            project=str(project_root),
            target="host",
            flavor=[],
            model=None,
            jobs=None,
            force_regeneration=False,
            allow_host_execution=True,
            worker=worker.worker_id,
            worker_config=None,
            worker_timeout_seconds=120,
        )
        verify_args = Namespace(
            package_command="verify",
            component="components/demo",
            project=str(project_root),
            target="host",
            flavor=[],
            model=None,
            jobs=None,
            force_regeneration=False,
            allow_host_execution=False,
            worker=worker.worker_id,
            worker_config=None,
            worker_timeout_seconds=120,
        )

        with (
            mock.patch(
                "literate_ai.cli.package.discover_project",
                return_value=SimpleNamespace(root=project_root),
            ),
            mock.patch(
                "literate_ai.cli.generation.plan_from_args",
                return_value=generation,
            ),
            mock.patch(
                "literate_ai.cli.execution_workers.select_execution_worker",
                return_value=selected_worker,
            ),
            mock.patch(
                "literate_ai.cli.package._dispatch_remote_package_lifecycle",
                return_value={"status": "passed", "worker_id": worker.worker_id},
            ),
            mock.patch(
                "literate_ai.cli.rebuild.rebuild_from_args", side_effect=fake_rebuild
            ),
            mock.patch(
                "literate_ai.cli.package.resolve_cache_directories",
                return_value=directories,
            ),
            mock.patch("platform.system", return_value="Darwin"),
            mock.patch.object(
                DpkgDebToolBinding,
                "discover",
                side_effect=AssertionError("controller must never call local dpkg-deb"),
            ),
        ):
            built, build_status = package_from_args(build_args)
            self.assertEqual(build_status, 0)
            manifest = json.loads(Path(built["manifest"]).read_text(encoding="utf-8"))
            self.assertIn("remote_debian_custody", manifest["providers"][0])

            verified, verify_status = package_from_args(verify_args)
            self.assertEqual(verify_status, 0)
            self.assertTrue(verified["verified"][0]["remote_custody_verified"])

            # Verify local non-Linux worker without remote worker fails cleanly.
            local_selected = SimpleNamespace(
                worker=SimpleNamespace(
                    kind=ExecutionWorkerKind.LOCAL,
                    worker_id="local",
                    requirements=SimpleNamespace(os_family=None),
                )
            )
            with (
                mock.patch(
                    "literate_ai.cli.execution_workers.select_execution_worker",
                    return_value=local_selected,
                ),
                self.assertRaises(CliFailure) as raised,
            ):
                package_from_args(build_args)
            self.assertEqual(
                raised.exception.code, "package.no_compatible_debian_worker"
            )


if __name__ == "__main__":
    unittest.main()

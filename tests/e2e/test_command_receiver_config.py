"""Public receiver configuration surface for BUILD/TEST command workers (#446)."""

from __future__ import annotations

import io
import json
import os
import platform
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from literate_ai import action_worker, standard_receiver, worker_storage_probe
from literate_ai.adapters.action_build_worker import ConfiguredBuildWorker
from literate_ai.adapters.action_test_worker import ConfiguredTestWorker
from literate_ai.adapters.builders.make import discover_make_toolchain
from literate_ai.adapters.builders.python import discover_python_toolchain
from literate_ai.adapters.project_initialization import (
    FilesystemProjectInitializationAdapter,
)
from literate_ai.adapters.standard_lifecycle_binding import (
    InstalledFrameworkDistribution,
    InstalledFrameworkDistributionMember,
    resolve_standard_project_lifecycle_driver,
)
from literate_ai.adapters.standard_receiver_config import (
    StandardReceiverConfigError,
    load_standard_receiver_config,
)
from literate_ai.adapters.worker_registry import change_registry
from literate_ai.cli import main
from literate_ai.contracts import (
    ExecutionRequirements,
    ExecutionWorker,
    ExecutionWorkerCatalog,
    ExecutionWorkerEnvironment,
    ExecutionWorkerKind,
    ProjectInitializationOrigin,
    ProjectTestReceiptPolicy,
    RepositoryParentSelection,
    StandardProjectLifecycleDriver,
    canonical_json_bytes,
    load_current_standard_lifecycle_policy,
)
from literate_ai.contracts.execution_dispatch import LIFECYCLE_ACTION_WIRE_PROTOCOL
from literate_ai.storage import FileSystemCAS

REPO_ROOT = Path(__file__).resolve().parents[2]
SRC_ROOT = REPO_ROOT / "src"
FAKE_CLAUDE = REPO_ROOT / "tests" / "support" / "fake_claude.py"


def _host_os_family() -> str:
    return {"Darwin": "macos", "FreeBSD": "freebsd", "Windows": "windows"}.get(
        platform.system(), "linux"
    )


def _install_fake_claude(directory: Path) -> Path:
    path = directory / "claude"
    path.write_text(
        f"#!{sys.executable}\n" + FAKE_CLAUDE.read_text(encoding="utf-8"),
        encoding="utf-8",
    )
    path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return path


def _make_executable() -> str:
    return discover_make_toolchain().command[0]


@unittest.skipUnless(
    os.name == "posix" and (shutil.which("make") or shutil.which("gmake")),
    "POSIX receiver configuration E2E requires GNU make",
)
class CommandReceiverConfigTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.cas_root = self.root / "shared-cas"
        FileSystemCAS(self.cas_root)
        self.workspace = self.root / "worker-workspace"
        self.workspace.mkdir()
        self.make_executable = _make_executable()
        self.python_executable = discover_python_toolchain().command[0]
        self.receiver_config = self.root / "receiver.json"

    def _write_receiver_config(
        self,
        *,
        phases: list[str],
        extra_tools: dict[str, list[str]] | None = None,
        path: Path | None = None,
    ) -> Path:
        target = self.receiver_config if path is None else path
        document: dict[str, object] = {
            "schema": "literate-ai/standard-receiver@1",
            "cas": str(self.cas_root),
            "workspace": str(self.workspace),
            "phases": phases,
            "tools": {
                "python": [self.python_executable],
                "make": [self.make_executable],
            },
            "child_environment": {
                "PATH": os.environ.get("PATH", ""),
                "PYTHONPATH": str(SRC_ROOT),
            },
            "contract_policy": "portable-starter@1",
            "dependency_cache": str(self.root / "private-dependency-facts.json"),
        }
        if extra_tools is not None:
            document["extra_tools"] = extra_tools
        target.write_text(json.dumps(document), encoding="utf-8")
        return target

    def test_compose_print_profiles_and_extra_tools_tamper_refusal(self) -> None:
        helper_tool = self.root / "custom-tool"
        helper_tool.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        helper_tool.chmod(0o755)
        config_path = self._write_receiver_config(
            phases=["BUILD", "TEST", "EXECUTE", "ACCEPT"],
            extra_tools={"custom-helper": [str(helper_tool)]},
        )
        loaded = load_standard_receiver_config(config_path)
        self.assertEqual(loaded.extra_tools["custom-helper"], (str(helper_tool),))

        workers, tools = standard_receiver.compose_configured_tool_workers(config_path)
        self.assertIsInstance(workers["build_worker"], ConfiguredBuildWorker)
        self.assertIsInstance(workers["test_worker"], ConfiguredTestWorker)
        self.assertEqual(len(tools.bindings), 2)
        self.assertEqual(len(tools.extra_bindings), 1)

        # Print profiles via both standard_receiver and action_worker --config.
        for module in ("literate_ai.standard_receiver", "literate_ai.action_worker"):
            completed = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    "-m",
                    module,
                    "--config",
                    str(config_path),
                    "--print-profiles",
                ],
                env={**os.environ, "PYTHONPATH": str(SRC_ROOT)},
                capture_output=True,
                text=True,
                check=False,
                timeout=30,
            )
            self.assertEqual(completed.returncode, 0, completed.stderr)
            profiles = json.loads(completed.stdout)
            self.assertTrue(profiles["build_profile"].startswith("sha256:"))
            self.assertTrue(profiles["test_profile"].startswith("sha256:"))
            self.assertEqual(len(profiles["build_toolchains"]), 2)
            self.assertEqual(len(profiles["test_toolchains"]), 2)
            self.assertEqual(len(profiles["extra_toolchains"]), 1)

        # Tampering with an observed extra tool fails live re-measurement.
        helper_tool.write_text("#!/bin/sh\n# tampered\nexit 0\n", encoding="utf-8")
        with self.assertRaises(RuntimeError):
            tools.measure()

        # Invalid extra_tools name or overlapping core tool name is refused.
        bad_config = self.root / "bad-receiver.json"
        self._write_receiver_config(
            phases=["BUILD"],
            extra_tools={"python": [sys.executable]},
            path=bad_config,
        )
        with self.assertRaises(StandardReceiverConfigError):
            load_standard_receiver_config(bad_config)

    def test_action_worker_config_refuses_override_flags_and_programmatic_conflict(
        self,
    ) -> None:
        config_path = self._write_receiver_config(phases=["BUILD", "TEST"])
        workers, _tools = standard_receiver.compose_configured_tool_workers(config_path)
        with patch.object(sys, "stderr", io.StringIO()):
            self.assertEqual(
                action_worker.main(
                    ["--config", str(config_path), "--cas", str(self.cas_root)]
                ),
                2,
            )
            self.assertEqual(
                action_worker.main(
                    ["--config", str(config_path)],
                    build_worker=workers["build_worker"],
                ),
                2,
            )

    def test_probe_build_test_run_through_configured_command_receiver(self) -> None:
        """Exact #446 fixture: probe -> build -> test -> run + unconfigured refusal."""
        distribution = InstalledFrameworkDistribution(
            "literate-ai",
            "1.4.0",
            (
                InstalledFrameworkDistributionMember(
                    "literate_ai/__init__.py", 1, "sha256:" + "a" * 64
                ),
            ),
        )
        policy = load_current_standard_lifecycle_policy()
        driver = StandardProjectLifecycleDriver(distribution.identity, policy.identity)
        receipt = ProjectTestReceiptPolicy(
            policy.policy_id,
            policy.policy_version,
            driver.identity,
            policy.required_evidence_kinds,
            policy.minimum_test_count,
        )
        project = self.root / "project"
        project.mkdir()
        FilesystemProjectInitializationAdapter(
            standard_binding_provider=lambda: (driver, receipt),
            initialization_origin_provider=lambda: ProjectInitializationOrigin(
                repository_url="https://github.com/jordanhubbard/literate-ai.git",
                git_revision="a" * 40,
                distribution_name="literate-ai",
                distribution_version="1.4.0",
            ),
        ).initialize(
            project,
            parent_selection=RepositoryParentSelection.root(),
            source_intelligence_provider="none",
        )
        tools_dir = self.root / "tools"
        tools_dir.mkdir()
        _install_fake_claude(tools_dir)

        # Wrapper script that mirrors a real downstream command worker invoking
        # `python -m literate_ai.action_worker --config <receiver.json>`.
        config_path = self._write_receiver_config(
            phases=["BUILD", "TEST", "EXECUTE", "ACCEPT"]
        )
        unconfigured_wrapper = self.root / "unconfigured-receiver.sh"
        unconfigured_wrapper.write_text(
            "#!/bin/sh\n"
            f"exec {shlex.quote(sys.executable)} -B -m literate_ai.action_worker "
            f"--cas {shlex.quote(str(self.cas_root))} "
            f"--workspace {shlex.quote(str(self.workspace))} "
            '"$@"\n',
            encoding="utf-8",
        )
        unconfigured_wrapper.chmod(0o755)

        configured_wrapper = self.root / "configured-receiver.sh"
        configured_wrapper.write_text(
            "#!/bin/sh\n"
            f"exec {shlex.quote(sys.executable)} -B -m literate_ai.action_worker "
            f"--config {shlex.quote(str(config_path))} "
            '"$@"\n',
            encoding="utf-8",
        )
        configured_wrapper.chmod(0o755)

        worker_config = self.root / "workers.json"
        observations_path = self.root / "worker-observations.json"
        configured_worker = ExecutionWorker(
            "cmd-builder",
            ExecutionWorkerKind.COMMAND,
            target_profile="host",
            requirements=ExecutionRequirements(os_family=_host_os_family()),
            action_protocol=LIFECYCLE_ACTION_WIRE_PROTOCOL,
            command=(str(configured_wrapper),),
            environment=(
                ExecutionWorkerEnvironment(
                    "LITAI_ACTION_WORKER_IDENTITY", "CMD_BUILDER_IDENTITY", True
                ),
                ExecutionWorkerEnvironment("PYTHONPATH", "PYTHONPATH", True),
            ),
        )
        unconfigured_worker = ExecutionWorker(
            "cmd-unconfigured",
            ExecutionWorkerKind.COMMAND,
            target_profile="host",
            requirements=ExecutionRequirements(os_family=_host_os_family()),
            action_protocol=LIFECYCLE_ACTION_WIRE_PROTOCOL,
            command=(str(unconfigured_wrapper),),
            environment=(
                ExecutionWorkerEnvironment(
                    "LITAI_ACTION_WORKER_IDENTITY", "CMD_UNCONFIGURED_IDENTITY", True
                ),
                ExecutionWorkerEnvironment("PYTHONPATH", "PYTHONPATH", True),
            ),
        )
        change_registry(
            worker_config,
            lambda _current: ExecutionWorkerCatalog(
                (configured_worker, unconfigured_worker)
            ),
        )

        # Storage health configuration for action-execution.json
        from tests.support.fixtures_test_worker_capacity import ROLES
        from tests.support.fixtures_test_worker_capacity import policy as health_policy

        health_roots = self.root / "health-roots"
        health_roots.mkdir()
        for role in ROLES:
            (health_roots / role).mkdir()
        capacity = health_policy(require_quota=False).to_dict()
        capacity.pop("schema")
        capacity.pop("storage_bindings_identity")
        health_config = self.root / "health.json"
        health_config.write_text(
            json.dumps(
                {
                    "schema": "literate-ai/private-worker-health@1",
                    "worker_id": "cmd-builder",
                    "os_family": _host_os_family(),
                    "paths": [[role, str(health_roots / role)] for role in ROLES],
                    "python_executable": None,
                    "health_command": {
                        "schema": "literate-ai/private-worker-storage-command@1",
                        "command": [
                            sys.executable,
                            "-B",
                            worker_storage_probe.__file__,
                        ],
                        "environment": [],
                    },
                    "capacity": capacity,
                }
            ),
            encoding="utf-8",
        )

        action_execution_path = self.root / "action-execution.json"
        base_env = {
            **os.environ,
            "CODING_CLI": "claude",
            "PATH": str(tools_dir) + os.pathsep + os.environ.get("PATH", ""),
            "PYTHONPATH": str(SRC_ROOT),
            "BUILD_DIR": str(self.root / "build"),
            "OBJ_DIR": str(self.root / "obj"),
            "LITAI_CONFIG_DIR": str(self.root),
            "LITAI_STATE_DIR": str(self.root),
            "LITAI_WORKER_CONFIG": str(worker_config),
            "LITAI_WORKER_OBSERVATIONS": str(observations_path),
            "CMD_BUILDER_IDENTITY": configured_worker.identity.uri,
            "CMD_UNCONFIGURED_IDENTITY": unconfigured_worker.identity.uri,
        }
        base_env.pop("LITAI_ACTION_EXECUTION_CONFIG", None)

        def run_cli(
            argv: list[str], *, env: dict[str, str]
        ) -> tuple[int, dict[str, object]]:
            out = io.StringIO()
            err = io.StringIO()
            with (
                patch.dict(os.environ, env, clear=True),
                patch(
                    "literate_ai.cli.rebuild.resolve_standard_project_lifecycle_driver",
                    lambda drv: resolve_standard_project_lifecycle_driver(
                        drv, distribution_observer=lambda: distribution
                    ),
                ),
            ):
                status = main(argv, stdout=out, stderr=err)
            raw = out.getvalue() or err.getvalue()
            return status, json.loads(raw)

        # 1. `litai worker probe --all` succeeds for both command workers.
        probe_status, probe_payload = run_cli(
            [
                "--json",
                "worker",
                "probe",
                "--all",
                "--worker-config",
                str(worker_config),
            ],
            env=base_env,
        )
        self.assertEqual(probe_status, 0, probe_payload)
        self.assertTrue(probe_payload["ok"], probe_payload)

        # 2. Unconfigured receiver fails closed with action_build.not_configured
        #    (no legacy dispatcher_failed, no silent local fallback).
        fail_status, fail_payload = run_cli(
            [
                "--json",
                "build",
                "samples/hello-component",
                "--project",
                str(project),
                "--worker",
                "cmd-unconfigured",
                "--worker-config",
                str(worker_config),
            ],
            env=base_env,
        )
        self.assertNotEqual(fail_status, 0, fail_payload)
        self.assertEqual(
            fail_payload["error"]["code"], "action_build.not_configured", fail_payload
        )

        # 3. With action-execution.json pointing at our configured receiver,
        #    `litai build`, `litai test`, and `litai run` all complete end-to-end!
        action_execution_path.write_bytes(
            canonical_json_bytes(
                {
                    "schema": "literate-ai/private-action-execution@1",
                    "source_cas_root": str(self.cas_root),
                    "source_handoff": "filesystem-cas",
                    "duration_seconds": 1800,
                    "maximum_hardware_age_seconds": 300,
                    "health_configurations": {"cmd-builder": str(health_config)},
                    "result_sources": {"cmd-builder": {"kind": "shared-cas"}},
                }
            )
        )
        exec_env = {
            **base_env,
            "LITAI_ACTION_EXECUTION_CONFIG": str(action_execution_path),
        }

        build_status, build_payload = run_cli(
            [
                "--json",
                "build",
                "samples/hello-component",
                "--project",
                str(project),
                "--worker",
                "cmd-builder",
                "--worker-config",
                str(worker_config),
            ],
            env=exec_env,
        )
        self.assertEqual(build_status, 0, build_payload)
        self.assertTrue(build_payload["ok"], build_payload)
        self.assertTrue(build_payload["result"]["passed"])
        self.assertEqual(
            build_payload["result"]["execution_worker"]["worker_id"], "cmd-builder"
        )

        test_status, test_payload = run_cli(
            [
                "--json",
                "test",
                "samples/hello-component",
                "--project",
                str(project),
                "--worker",
                "cmd-builder",
                "--worker-config",
                str(worker_config),
            ],
            env=exec_env,
        )
        self.assertEqual(test_status, 0, test_payload)
        self.assertTrue(test_payload["ok"], test_payload)
        self.assertTrue(test_payload["result"]["passed"])

        run_status, run_payload = run_cli(
            [
                "--json",
                "run",
                "samples/hello-component",
                "--project",
                str(project),
                "--worker",
                "cmd-builder",
                "--worker-config",
                str(worker_config),
            ],
            env=exec_env,
        )
        self.assertEqual(run_status, 0, run_payload)
        self.assertTrue(run_payload["ok"], run_payload)
        self.assertEqual(run_payload["result"]["exit_status"], 0)
        self.assertEqual(
            json.loads(run_payload["result"]["stdout"]),
            {"greeting": "Hello, Ada Lovelace!", "name": "Ada Lovelace"},
        )


if __name__ == "__main__":
    unittest.main()

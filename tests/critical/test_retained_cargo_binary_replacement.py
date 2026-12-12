"""Real Rust Cargo workspace E2E tests for retained binary replacement (#216)."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import tempfile
import textwrap
import unittest
from pathlib import Path

from literate_ai.adapters._stdio_oracle import canonical_mcp_served_surface
from literate_ai.adapters.builders.cargo import discover_cargo_toolchain
from literate_ai.adapters.builders.rust import discover_rust_toolchain
from literate_ai.adapters.component_acceptance import (
    IPC_SURFACE_STDIO_SCHEMA,
    load_ipc_surface_conformance_acceptance,
)
from literate_ai.adapters.directory_artifacts import (
    DirectoryExportFile,
    encode_directory_export,
)
from literate_ai.adapters.ipc_surface_acceptance import decide_ipc_surface_conformance
from literate_ai.adapters.lifecycle.standard_local import LocalComponentToolBinding
from literate_ai.adapters.qualification_archive import encode_qualification_archive
from literate_ai.adapters.retained_cargo_binary import (
    apply_retained_cargo_binary_retirement,
    execute_and_admit_retained_cargo_binary,
    materialize_retained_cargo_binary,
    reopen_retained_cargo_binary_plan,
    reopen_retained_cargo_binary_receipt,
    verify_prospective_cargo_binary_workspace,
)
from literate_ai.adapters.stdio_surface_acceptance import StdioIpcSurfaceProbe
from literate_ai.cli.dispatch import main as cli_main
from literate_ai.contracts import (
    ContentIdentity,
    canonical_identity,
    canonical_json_bytes,
)
from literate_ai.contracts._validation import ContractValidationError
from literate_ai.contracts.blobs import BlobRef
from literate_ai.contracts.cargo_workspace import (
    CargoDependencyExpectation,
    CargoPackageExpectation,
    CargoTargetExpectation,
    CargoWorkspaceExpectation,
)
from literate_ai.contracts.executable_components.artifacts import (
    ArtifactBuildGraph,
    ArtifactExport,
    BuildActionRequest,
    ComponentBuildManifest,
    ExactLinkPlan,
)
from literate_ai.contracts.executable_components.interfaces import (
    CompatibilityPolicy,
    CompatibilityPromise,
)
from literate_ai.contracts.repositories import RepositoryBuildCommand
from literate_ai.contracts.retained_cargo import CargoManifestChange
from literate_ai.contracts.retained_cargo_binary import (
    RetainedBinaryExportSet,
    RetainedBinaryInvocationMapping,
    RetainedBinaryProduct,
    RetainedBinaryTargetTransfer,
    RetainedCargoBinaryBinding,
    RetainedCargoBinarySourceRetirement,
    RetainedCargoBinaryTestAccounting,
    RetainedCargoBinaryWorkspacePlan,
)
from literate_ai.contracts.retained_libraries import (
    RetainedLibraryExportSet,
    RetainedLibraryGatePolicy,
)

# Zero-dependency Rust MCP 2025-11-25 stdio server so builds & tests run 100% offline.
_RUST_MCP_SERVER_MAIN = textwrap.dedent(
    """\
    use std::io::{self, BufRead, Write};

    fn main() {
        let stdin = io::stdin();
        let mut stdout = io::stdout();
        for line in stdin.lock().lines() {
            let line = match line {
                Ok(v) => v,
                Err(_) => break,
            };
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            if trimmed.contains("\\"method\\":\\"notifications/initialized\\"") {
                continue;
            }
            if trimmed.contains("\\"method\\":\\"initialize\\"") {
                let id = extract_id(trimmed).unwrap_or_else(|| "1".to_string());
                let resp = format!(
                    concat!(
                        "{{\\"jsonrpc\\":\\"2.0\\",\\"id\\":{id},\\"result\\":{{",
                        "\\"protocolVersion\\":\\"2025-11-25\\",",
                        "\\"capabilities\\":{{\\"tools\\":{{}}}},",
                        "\\"serverInfo\\":{{\\"name\\":\\"rust-mcp-server\\",",
                        "\\"version\\":\\"1.0.0\\"}}}}}}\\n"
                    ),
                    id = id
                );
                stdout.write_all(resp.as_bytes()).unwrap();
                stdout.flush().unwrap();
                continue;
            }
            if trimmed.contains("\\"method\\":\\"tools/list\\"") {
                let id = extract_id(trimmed).unwrap_or_else(|| "2".to_string());
                let resp = format!(
                    concat!(
                        "{{\\"jsonrpc\\":\\"2.0\\",\\"id\\":{id},\\"result\\":{{",
                        "\\"tools\\":[",
                        "{{\\"name\\":\\"add\\",\\"description\\":\\"Add two ints\\",",
                        "\\"inputSchema\\":{{\\"type\\":\\"object\\",\\"properties\\":{{",
                        "\\"a\\":{{\\"type\\":\\"integer\\"}},",
                        "\\"b\\":{{\\"type\\":\\"integer\\"}}}},",
                        "\\"required\\":[\\"a\\",\\"b\\"]}}}},",
                        "{{\\"name\\":\\"echo\\",\\"description\\":\\"Echo text\\",",
                        "\\"inputSchema\\":{{\\"type\\":\\"object\\",\\"properties\\":{{",
                        "\\"text\\":{{\\"type\\":\\"string\\"}}}},",
                        "\\"required\\":[\\"text\\"]}}}}",
                        "]}}}}\\n"
                    ),
                    id = id
                );
                stdout.write_all(resp.as_bytes()).unwrap();
                stdout.flush().unwrap();
                continue;
            }
            if trimmed.contains("\\"method\\":\\"tools/call\\"") {
                let id = extract_id(trimmed).unwrap_or_else(|| "10".to_string());
                let resp = if trimmed.contains("\\"name\\":\\"add\\"") {
                    format!(
                        concat!(
                            "{{\\"jsonrpc\\":\\"2.0\\",\\"id\\":{id},",
                            "\\"result\\":{{\\"sum\\":42}}}}\\n"
                        ),
                        id = id
                    )
                } else if trimmed.contains("\\"name\\":\\"echo\\"") {
                    format!(
                        concat!(
                            "{{\\"jsonrpc\\":\\"2.0\\",\\"id\\":{id},",
                            "\\"result\\":{{\\"text\\":\\"hello-rust-mcp\\"}}}}\\n"
                        ),
                        id = id
                    )
                } else {
                    format!(
                        concat!(
                            "{{\\"jsonrpc\\":\\"2.0\\",\\"id\\":{id},",
                            "\\"error\\":{{\\"code\\":-32602,",
                            "\\"message\\":\\"unknown tool\\"}}}}\\n"
                        ),
                        id = id
                    )
                };
                stdout.write_all(resp.as_bytes()).unwrap();
                stdout.flush().unwrap();
                continue;
            }
            if !trimmed.starts_with('{') || !trimmed.ends_with('}') {
                let resp = concat!(
                    "{\\"jsonrpc\\":\\"2.0\\",\\"id\\":null,",
                    "\\"error\\":{\\"code\\":-32700,",
                    "\\"message\\":\\"Parse error\\"}}\\n"
                );
                stdout.write_all(resp.as_bytes()).unwrap();
                stdout.flush().unwrap();
                continue;
            }
            let id = extract_id(trimmed).unwrap_or_else(|| "null".to_string());
            let resp = format!(
                concat!(
                    "{{\\"jsonrpc\\":\\"2.0\\",\\"id\\":{id},",
                    "\\"error\\":{{\\"code\\":-32601,",
                    "\\"message\\":\\"Method not found\\"}}}}\\n"
                ),
                id = id
            );
            stdout.write_all(resp.as_bytes()).unwrap();
            stdout.flush().unwrap();
        }
    }

    fn extract_id(raw: &str) -> Option<String> {
        let idx = raw.find("\\"id\\":")?;
        let rest = &raw[idx + 5..];
        let end = rest.find(|c: char| c == ',' || c == '}').unwrap_or(rest.len());
        Some(rest[..end].trim().to_string())
    }
    """
)

_RUST_CONSUMER_LIB = textwrap.dedent(
    """\
    use std::io::{BufRead, BufReader, Write};
    use std::path::PathBuf;
    use std::process::{Command, Stdio};

    pub fn resolve_mcp_binary() -> PathBuf {
        if let Ok(explicit) = std::env::var("MCP_SERVER_BIN") {
            return PathBuf::from(explicit);
        }
        if let Ok(dir) = std::env::var("LITAI_PRIVATE_BIN_DIR") {
            let bin_name = if cfg!(windows) {
                "mcp-server-bin.exe"
            } else {
                "mcp-server-bin"
            };
            return PathBuf::from(dir).join(bin_name);
        }
        panic!("neither MCP_SERVER_BIN nor LITAI_PRIVATE_BIN_DIR was provided");
    }

    pub fn call_mcp_add_and_echo() -> (String, String) {
        let bin = resolve_mcp_binary();
        let mut child = Command::new(bin)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("launch bound native mcp server");
        let mut stdin = child.stdin.take().unwrap();
        let stdout = child.stdout.take().unwrap();
        let mut reader = BufReader::new(stdout);
        let mut line = String::new();

        writeln!(
            stdin,
            concat!(
                "{{\\"jsonrpc\\":\\"2.0\\",\\"id\\":1,\\"method\\":\\"initialize\\",",
                "\\"params\\":{{\\"protocolVersion\\":\\"2025-11-25\\",",
                "\\"capabilities\\":{{}},\\"clientInfo\\":{{",
                "\\"name\\":\\"consumer\\",\\"version\\":\\"1.0.0\\"}}}}}}"
            )
        ).unwrap();
        stdin.flush().unwrap();
        reader.read_line(&mut line).unwrap();
        assert!(
            line.contains("\\"protocolVersion\\":\\"2025-11-25\\""),
            "bad init: {line}"
        );

        writeln!(
            stdin,
            "{{\\"jsonrpc\\":\\"2.0\\",\\"method\\":\\"notifications/initialized\\"}}"
        ).unwrap();
        writeln!(
            stdin,
            concat!(
                "{{\\"jsonrpc\\":\\"2.0\\",\\"id\\":2,\\"method\\":\\"tools/call\\",",
                "\\"params\\":{{\\"name\\":\\"add\\",\\"arguments\\":{{\\"a\\":20,\\"b\\":22}}}}}}"
            )
        ).unwrap();
        stdin.flush().unwrap();
        line.clear();
        reader.read_line(&mut line).unwrap();
        let add_resp = line.trim().to_string();

        writeln!(
            stdin,
            concat!(
                "{{\\"jsonrpc\\":\\"2.0\\",\\"id\\":3,\\"method\\":\\"tools/call\\",",
                "\\"params\\":{{\\"name\\":\\"echo\\",\\"arguments\\":{{\\"text\\":\\"hello-rust-mcp\\"}}}}}}"
            )
        ).unwrap();
        stdin.flush().unwrap();
        line.clear();
        reader.read_line(&mut line).unwrap();
        let echo_resp = line.trim().to_string();

        drop(stdin);
        let status = child.wait().unwrap();
        assert!(status.success(), "mcp server exited with {status}");
        (add_resp, echo_resp)
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn consumer_invokes_bound_mcp_server_binary() {
            let (add_resp, echo_resp) = call_mcp_add_and_echo();
            assert!(add_resp.contains("\\"sum\\":42"), "unexpected add: {add_resp}");
            assert!(
                echo_resp.contains("\\"text\\":\\"hello-rust-mcp\\""),
                "unexpected echo: {echo_resp}"
            );
        }
    }
    """
)


def _host_target_triple() -> str:
    out = subprocess.check_output(["rustc", "-vV"], text=True)
    for line in out.splitlines():
        if line.startswith("host:"):
            return line.split(":", 1)[1].strip()
    raise RuntimeError("could not determine host rust target triple")


def _foreign_target_triple(host_triple: str) -> str:
    return (
        "aarch64-apple-darwin"
        if host_triple != "aarch64-apple-darwin"
        else "x86_64-unknown-linux-gnu"
    )


def _blob_ref(data: bytes, media_type: str = "text/plain") -> BlobRef:
    return BlobRef(hashlib.sha256(data).hexdigest(), len(data), media_type=media_type)


def _make_binary_export_set(
    *,
    package_blob: BlobRef,
    component_revision: ContentIdentity,
    target_triple: str,
    package_name: str = "mcp-server",
    binary_target_name: str = "mcp-server",
    deployment_unit: str = "mcp-server",
    executable_relative_path: str = "bin/mcp-server",
    role: str = "executable",
    runtime_companion_paths: tuple[str, ...] = (),
) -> tuple[RetainedBinaryExportSet, ArtifactExport]:
    driver_id = canonical_identity({"driver": "rust-native"})
    src_id = canonical_identity({"src": package_name})
    tc_id = canonical_identity({"tc": "rustc"})
    auth_id = canonical_identity({"auth": "grant-1"})
    abi_id = canonical_identity({"abi": target_triple})
    tgt_id = canonical_identity({"target": target_triple})
    prod_id = canonical_identity({"producer": "rust-native"})
    export = ArtifactExport(
        export_id=deployment_unit,
        component_revision=component_revision,
        role=role,
        abi_identity=abi_id,
        target_identity=tgt_id,
        media_type="application/vnd.literate-ai.directory-export+json",
        producer_identity=prod_id,
        source_tree_identity=src_id,
        toolchain_identity=tc_id,
        authorization_identity=auth_id,
        dependency_artifact_identities=(),
        blob=package_blob,
    )
    action = BuildActionRequest(
        action_id=f"build-{deployment_unit}",
        component_revision=component_revision,
        role=role,
        abi_identity=abi_id,
        target_identity=tgt_id,
        media_type="application/vnd.literate-ai.directory-export+json",
        producer_identity=prod_id,
        source_tree_identity=src_id,
        toolchain_identity=tc_id,
        authorization_identity=auth_id,
        dependency_artifacts=(),
        declared_output_ids=(export.export_id,),
        output_declarations=(export.declaration,),
    )
    manifest = ComponentBuildManifest(
        component_revision=component_revision,
        source_tree_identity=src_id,
        build_system_driver_identity=driver_id,
        actions=(action,),
        exports=(export,),
    )
    link_plan = ExactLinkPlan(
        root_artifact_identity=export.identity,
        ordered_artifact_identities=(export.identity,),
    )
    graph = ArtifactBuildGraph(
        build_system_driver_identity=driver_id,
        manifests=(manifest,),
        link_plans=(link_plan,),
    )
    product = RetainedBinaryProduct(
        artifact_export=export,
        package_name=package_name,
        binary_target_name=binary_target_name,
        deployment_unit=deployment_unit,
        executable_relative_path=executable_relative_path,
        target_triple=target_triple,
        protocol="mcp",
        surface_version="1.0.0",
        compatibility=CompatibilityPromise(
            CompatibilityPolicy.SEMVER_STABLE,
            ">=1.0.0 <2.0.0",
            "Additive MCP tools only within 1.x",
        ),
        runtime_companion_paths=runtime_companion_paths,
    )
    return (
        RetainedBinaryExportSet(
            graph=graph,
            link_plan_identity=link_plan.identity,
            binaries=(product,),
        ),
        export,
    )


def _write_minimal_project_json(root: Path, project_id: str) -> None:
    repo_root = Path(__file__).resolve().parents[2]
    data = json.loads((repo_root / "literate.project.json").read_text(encoding="utf-8"))
    data["project_id"] = project_id
    (root / "literate.project.json").write_text(json.dumps(data), encoding="utf-8")


def _create_workspace(root: Path) -> None:
    (root / "crates" / "mcp-server" / "src").mkdir(parents=True)
    (root / "crates" / "consumer" / "src").mkdir(parents=True)
    (root / "Cargo.toml").write_text(
        textwrap.dedent(
            """\
            [workspace]
            resolver = "2"
            members = ["crates/mcp-server", "crates/consumer"]
            default-members = ["crates/mcp-server", "crates/consumer"]
            """
        ),
        encoding="utf-8",
    )
    (root / "crates" / "mcp-server" / "Cargo.toml").write_text(
        textwrap.dedent(
            """\
            [package]
            name = "mcp-server"
            version = "0.1.0"
            edition = "2021"

            [[bin]]
            name = "mcp-server"
            path = "src/main.rs"
            """
        ),
        encoding="utf-8",
    )
    (root / "crates" / "mcp-server" / "src" / "main.rs").write_text(
        _RUST_MCP_SERVER_MAIN, encoding="utf-8"
    )
    (root / "crates" / "consumer" / "Cargo.toml").write_text(
        textwrap.dedent(
            """\
            [package]
            name = "consumer"
            version = "0.1.0"
            edition = "2021"
            """
        ),
        encoding="utf-8",
    )
    (root / "crates" / "consumer" / "src" / "lib.rs").write_text(
        _RUST_CONSUMER_LIB, encoding="utf-8"
    )
    # Generate real Cargo.lock offline via real cargo metadata
    subprocess.run(
        ["cargo", "metadata", "--offline", "--format-version=1"],
        cwd=root,
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
    )


def _generate_after_lockfile(root: Path, after_ws_toml: bytes) -> bytes:
    """Compute genuine Cargo.lock after-state using real cargo in a scratch copy."""
    with tempfile.TemporaryDirectory() as tmp:
        scratch = Path(tmp).resolve() / "ws"
        shutil.copytree(root, scratch, ignore=shutil.ignore_patterns("target", ".git"))
        shutil.rmtree(scratch / "crates" / "mcp-server")
        (scratch / "Cargo.toml").write_bytes(after_ws_toml)
        subprocess.run(
            ["cargo", "generate-lockfile", "--offline"],
            cwd=scratch,
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
        )
        return (scratch / "Cargo.lock").read_bytes()


def _qualify_compiled_rust_mcp_binary(exe_path: Path, workdir: Path) -> ContentIdentity:
    """Run our real StdioIpcSurfaceProbe against the compiled Rust binary."""
    tools = [
        {
            "name": "add",
            "description": "Add two ints",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "a": {"type": "integer"},
                    "b": {"type": "integer"},
                },
                "required": ["a", "b"],
            },
        },
        {
            "name": "echo",
            "description": "Echo text",
            "inputSchema": {
                "type": "object",
                "properties": {"text": {"type": "string"}},
                "required": ["text"],
            },
        },
    ]
    served = canonical_mcp_served_surface(
        protocol_version="2025-11-25",
        capabilities=("tools",),
        tools=tools,
    )
    contract_path = workdir / "rust-mcp-oracle.json"
    contract_path.write_text(
        json.dumps(
            {
                "schema": IPC_SURFACE_STDIO_SCHEMA,
                "specification_set_identity": "sha256:" + "a" * 64,
                "protocol": "mcp",
                "declared_schema_identity": canonical_identity(served).uri,
                "surface_version": "1.0.0",
                "compatibility": {
                    "policy": "semver-stable",
                    "compatible_versions": ">=1.0.0 <2.0.0",
                    "statement": "Additive MCP tools only within 1.x",
                },
                "process": {
                    "arguments": [],
                    "environment": {},
                    "startup_timeout_seconds": 5.0,
                    "timeout_seconds": 15.0,
                    "shutdown_timeout_seconds": 3.0,
                    "stdout_limit_bytes": 262144,
                    "stderr_limit_bytes": 65536,
                },
                "description_probe": {
                    "protocol_version": "2025-11-25",
                    "client_name": "litai-verifier",
                    "client_version": "1.5.0",
                    "expected_server_name": "rust-mcp-server",
                    "expected_server_version": "1.0.0",
                    "expected_capabilities": ["tools"],
                    "expected_tools": ["add", "echo"],
                    "initialize_request_id": 1,
                    "discovery_request_ids": {"tools": 2},
                    "timeout_milliseconds": 5000,
                },
                "request_cases": [
                    {
                        "request_id": 10,
                        "method": "tools/call",
                        "params": {"name": "add", "arguments": {"a": 20, "b": 22}},
                        "expected_kind": "result",
                        "expected_value": {"sum": 42},
                        "timeout_milliseconds": 5000,
                    },
                    {
                        "request_id": 11,
                        "method": "tools/call",
                        "params": {
                            "name": "echo",
                            "arguments": {"text": "hello-rust-mcp"},
                        },
                        "expected_kind": "result",
                        "expected_value": {"text": "hello-rust-mcp"},
                        "timeout_milliseconds": 5000,
                    },
                    {
                        "request_id": 12,
                        "method": "unknown/method",
                        "params": {},
                        "expected_kind": "error",
                        "expected_value": {"code": -32601},
                        "timeout_milliseconds": 5000,
                    },
                ],
            }
        ),
        encoding="utf-8",
    )
    contract = load_ipc_surface_conformance_acceptance(contract_path, "rust-mcp-server")
    cwd = workdir / "mcp-qual-cwd"
    cwd.mkdir(exist_ok=True)
    obs = StdioIpcSurfaceProbe().observe_command(
        [str(exe_path)], cwd=cwd, environment={}, contract=contract
    )
    decision = decide_ipc_surface_conformance(contract, obs)
    assert decision["outcome"] == "accepted"
    return canonical_identity(decision)


class RetainedCargoBinaryContractTests(unittest.TestCase):
    def test_strict_separation_from_library_exports(self) -> None:
        comp_rev = canonical_identity({"comp": "demo"})
        blob = _blob_ref(
            b"binary-archive", "application/vnd.literate-ai.directory-export+json"
        )
        # RetainedBinaryProduct rejects role == "library"
        with self.assertRaises(ContractValidationError):
            _make_binary_export_set(
                package_blob=blob,
                component_revision=comp_rev,
                target_triple="x86_64-unknown-linux-gnu",
                role="library",
            )
        # RetainedLibraryExportSet still rejects role == "executable"
        binary_exports, _ = _make_binary_export_set(
            package_blob=blob,
            component_revision=comp_rev,
            target_triple="x86_64-unknown-linux-gnu",
            role="executable",
        )
        with self.assertRaises(ContractValidationError):
            RetainedLibraryExportSet(
                graph=binary_exports.graph,
                link_plan_identity=binary_exports.link_plan_identity,
                libraries=(),
            )

    def test_target_transfer_forbids_whole_retirement_when_library_or_sibling_remains(
        self,
    ) -> None:
        with self.assertRaises(ContractValidationError):
            RetainedBinaryTargetTransfer(
                package_name="hybrid",
                package_manifest_path="crates/hybrid/Cargo.toml",
                affected_binary_targets=("mcp-retire",),
                remaining_library_target=True,
                retire_whole_package=True,
            )
        with self.assertRaises(ContractValidationError):
            RetainedBinaryTargetTransfer(
                package_name="multi",
                package_manifest_path="crates/multi/Cargo.toml",
                affected_binary_targets=("bin-a",),
                remaining_binary_targets=("bin-b",),
                retire_whole_package=True,
            )
        # Valid partial transfer preserving both lib and sibling binary
        partial = RetainedBinaryTargetTransfer(
            package_name="hybrid",
            package_manifest_path="crates/hybrid/Cargo.toml",
            affected_binary_targets=("mcp-retire",),
            remaining_binary_targets=("helper-keep",),
            remaining_library_target=True,
            retire_whole_package=False,
        )
        self.assertEqual(
            RetainedBinaryTargetTransfer.from_dict(partial.to_dict()), partial
        )

    def test_invocation_mapping_rejects_secrets_and_target_mismatches(
        self,
    ) -> None:
        export_id = canonical_identity({"export": "bin"})
        for bad_var in ("API_TOKEN", "DB_SECRET", "PATH", "LD_PRELOAD", "CARGO"):
            with self.assertRaises(ContractValidationError):
                RetainedBinaryInvocationMapping(
                    binary_export_identity=export_id,
                    mode="named-env-var",
                    declared_basename="mcp-server",
                    variable_name=bad_var,
                )
        with self.assertRaises(ContractValidationError):
            RetainedBinaryInvocationMapping(
                binary_export_identity=export_id,
                mode="named-env-var",
                declared_basename="../evil",
                variable_name="MCP_SERVER_BIN",
            )
        # Windows target requires .exe, POSIX forbids .exe
        comp_rev = canonical_identity({"comp": "win"})
        blob = _blob_ref(
            b"win-bin", "application/vnd.literate-ai.directory-export+json"
        )
        with self.assertRaises(ContractValidationError):
            _make_binary_export_set(
                package_blob=blob,
                component_revision=comp_rev,
                target_triple="x86_64-pc-windows-msvc",
                executable_relative_path="bin/mcp-server",
            )
        win_exports, _ = _make_binary_export_set(
            package_blob=blob,
            component_revision=comp_rev,
            target_triple="x86_64-pc-windows-msvc",
            executable_relative_path="bin/mcp-server.exe",
        )
        self.assertEqual(
            win_exports.binaries[0].target_triple, "x86_64-pc-windows-msvc"
        )

    def test_test_accounting_requires_native_acceptance_and_consumer_tests(
        self,
    ) -> None:
        with self.assertRaises(ContractValidationError):
            RetainedCargoBinaryTestAccounting(
                retired_provider_tests=("mcp-server::unit_add",),
                native_provider_acceptance_identities=(),
                remaining_consumer_tests=(
                    "consumer::consumer_invokes_bound_mcp_server_binary",
                ),
            )
        with self.assertRaises(ContractValidationError):
            RetainedCargoBinaryTestAccounting(
                retired_provider_tests=(),
                native_provider_acceptance_identities=(),
                remaining_consumer_tests=(),
            )


@unittest.skipUnless(
    shutil.which("cargo") and shutil.which("rustc"),
    "cargo and rustc are required for real Cargo workspace binary E2E tests",
)
class RetainedCargoBinaryWorkspaceE2ETests(unittest.TestCase):
    def _build_and_prepare_workspace(
        self,
        root: Path,
        *,
        invocation_mode: str = "named-env-var",
    ):
        target_triple = _host_target_triple()
        _write_minimal_project_json(root, "demo-importer")
        _create_workspace(root)

        env = dict(os.environ)
        cargo_tc = discover_cargo_toolchain(env)
        rust_tc = discover_rust_toolchain(env)
        cargo_tool = LocalComponentToolBinding.from_observed_toolchain(cargo_tc)
        rustc_tool = LocalComponentToolBinding.from_observed_toolchain(rust_tc)

        # Build the real Rust MCP server binary offline
        subprocess.run(
            ["cargo", "build", "--offline", "--bin", "mcp-server"],
            cwd=root,
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
        )
        exe_suffix = ".exe" if os.name == "nt" else ""
        compiled_exe = root / "target" / "debug" / f"mcp-server{exe_suffix}"
        self.assertTrue(compiled_exe.is_file())

        # Qualify the compiled native executable with our real StdioIpcSurfaceProbe!
        with tempfile.TemporaryDirectory() as qtmp:
            acceptance_id = _qualify_compiled_rust_mcp_binary(
                compiled_exe, Path(qtmp).resolve()
            )

        exe_bytes = compiled_exe.read_bytes()
        pkg_bytes = encode_directory_export(
            (
                DirectoryExportFile(f"bin/mcp-server{exe_suffix}", exe_bytes, 0o755),
                DirectoryExportFile("share/manifest.txt", b"mcp-server-v1\n", 0o644),
            ),
            max_bytes=64 * 1024 * 1024,
            max_entries=100,
        )
        pkg_blob = _blob_ref(
            pkg_bytes, "application/vnd.literate-ai.directory-export+json"
        )
        archive_bytes = encode_qualification_archive(
            ((ContentIdentity.parse_uri(pkg_blob.identity), pkg_bytes),),
            max_bytes=64 * 1024 * 1024,
            max_records=100,
        )

        comp_rev = canonical_identity({"component": "mcp-server", "rev": 1})
        exports, export = _make_binary_export_set(
            package_blob=pkg_blob,
            component_revision=comp_rev,
            target_triple=target_triple,
            executable_relative_path=f"bin/mcp-server{exe_suffix}",
            runtime_companion_paths=("share/manifest.txt",),
        )

        before_ws_toml = (root / "Cargo.toml").read_bytes()
        before_lock = (root / "Cargo.lock").read_bytes()
        before_mcp_toml = (root / "crates" / "mcp-server" / "Cargo.toml").read_bytes()
        after_ws_toml = textwrap.dedent(
            """\
            [workspace]
            resolver = "2"
            members = ["crates/consumer"]
            default-members = ["crates/consumer"]
            """
        ).encode("utf-8")
        after_lock = _generate_after_lockfile(root, after_ws_toml)

        expected_after_graph = CargoWorkspaceExpectation(
            packages=(
                CargoPackageExpectation(
                    root="crates/consumer",
                    name="consumer",
                    version="0.1.0",
                    features=(),
                    targets=(
                        CargoTargetExpectation(
                            name="consumer",
                            kinds=("lib",),
                            crate_types=("lib",),
                            source="crates/consumer/src/lib.rs",
                            edition="2021",
                            test=True,
                            doctest=True,
                        ),
                    ),
                ),
            ),
            dependencies=(),
            members=("crates/consumer",),
            default_members=("crates/consumer",),
            root_package=None,
            output_directory="target",
        )

        if invocation_mode == "named-env-var":
            mapping = RetainedBinaryInvocationMapping(
                binary_export_identity=export.identity,
                mode="named-env-var",
                declared_basename=f"mcp-server{exe_suffix}",
                variable_name="MCP_SERVER_BIN",
            )
        else:
            mapping = RetainedBinaryInvocationMapping(
                binary_export_identity=export.identity,
                mode="private-search-dir",
                declared_basename=f"mcp-server-bin{exe_suffix}",
                directory_variable="LITAI_PRIVATE_BIN_DIR",
                private_dir_subpath="private-bin",
            )

        gate_policy = RetainedLibraryGatePolicy(
            importer_project_id="demo-importer",
            commands=(
                RepositoryBuildCommand(
                    step_id="consumer-cargo-test",
                    argv=("cargo", "test", "--offline", "--locked"),
                    working_directory=".",
                ),
            ),
            toolchains=tuple(
                sorted(
                    (cargo_tool.authority_identity, rustc_tool.authority_identity),
                    key=lambda x: x.uri,
                )
            ),
        )
        test_accounting = RetainedCargoBinaryTestAccounting(
            retired_provider_tests=("mcp-server::stdio_protocol",),
            native_provider_acceptance_identities=(acceptance_id,),
            remaining_consumer_tests=(
                "consumer::tests::consumer_invokes_bound_mcp_server_binary",
            ),
        )
        plan = RetainedCargoBinaryWorkspacePlan(
            importer_project_id="demo-importer",
            workspace_root=".",
            disposable_root=".litai-bin",
            cargo_identity=cargo_tool.authority_identity,
            rustc_identity=rustc_tool.authority_identity,
            target_triple=target_triple,
            transfers=(
                RetainedBinaryTargetTransfer(
                    package_name="mcp-server",
                    package_manifest_path="crates/mcp-server/Cargo.toml",
                    affected_binary_targets=("mcp-server",),
                    retire_whole_package=True,
                ),
            ),
            manifests=(
                CargoManifestChange(
                    path="Cargo.lock",
                    before=_blob_ref(before_lock),
                    after=_blob_ref(after_lock),
                ),
                CargoManifestChange(
                    path="Cargo.toml",
                    before=_blob_ref(before_ws_toml),
                    after=_blob_ref(after_ws_toml),
                ),
                CargoManifestChange(
                    path="crates/mcp-server/Cargo.toml",
                    before=_blob_ref(before_mcp_toml),
                    after=None,
                ),
            ),
            expected_after_graph=expected_after_graph,
            removed_workspace_members=("crates/mcp-server",),
            removed_default_members=("crates/mcp-server",),
            invocation_mappings=(mapping,),
            gate_policy=gate_policy,
            test_accounting=test_accounting,
        )
        plan_bytes = canonical_json_bytes(plan.to_dict())
        binding = RetainedCargoBinaryBinding(
            importer_project_id="demo-importer",
            source_store_id="local-store",
            provider_component_revision=comp_rev,
            qualification_identity=acceptance_id,
            run_identity=canonical_identity({"run": 1}),
            verifier_identity=canonical_identity({"verifier": 1}),
            policy_identity=canonical_identity({"policy": 1}),
            exports=exports,
            workspace_plan=_blob_ref(plan_bytes, "application/json"),
            destinations=((export.identity, ".litai-bin/mcp-server"),),
        )
        retirement = RetainedCargoBinarySourceRetirement(
            importer_project_id="demo-importer",
            binding_identity=binding.identity,
            plan_identity=plan.identity,
            retired_roots=("crates/mcp-server",),
            journal_root=".litai-retirement-journal",
        )
        after_manifest_bytes = {
            "Cargo.toml": after_ws_toml,
            "Cargo.lock": after_lock,
        }
        return {
            "target_triple": target_triple,
            "cargo_tool": cargo_tool,
            "rustc_tool": rustc_tool,
            "env": env,
            "pkg_blob": pkg_blob,
            "pkg_bytes": pkg_bytes,
            "archive_bytes": archive_bytes,
            "plan": plan,
            "plan_bytes": plan_bytes,
            "binding": binding,
            "retirement": retirement,
            "gate_policy": gate_policy,
            "after_manifest_bytes": after_manifest_bytes,
        }

    def test_end_to_end_named_env_var_and_cli_fresh_offline_checkout(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp).resolve()
            root = base / "workspace"
            root.mkdir()
            ctx = self._build_and_prepare_workspace(
                root, invocation_mode="named-env-var"
            )

            # 1. Reopen plan against binding
            reopened_plan = reopen_retained_cargo_binary_plan(
                ctx["plan_bytes"], ctx["binding"]
            )
            self.assertEqual(reopened_plan, ctx["plan"])

            # 2. Verify prospective Cargo workspace in disposable view (read-only)
            prospective = verify_prospective_cargo_binary_workspace(
                root,
                ctx["plan"],
                after_manifest_bytes=ctx["after_manifest_bytes"],
                retired_roots=ctx["retirement"].retired_roots,
                cargo_executable=Path(ctx["cargo_tool"].executable),
                environment=ctx["env"],
            )
            self.assertEqual(prospective.verified_packages, ("consumer",))
            self.assertTrue((root / "crates" / "mcp-server").is_dir())

            # 3. Transactional retirement with recoverable journal
            journal = apply_retained_cargo_binary_retirement(
                root,
                plan=ctx["plan"],
                retirement=ctx["retirement"],
                after_manifest_bytes=ctx["after_manifest_bytes"],
                acknowledge_source_retirement=True,
            )
            self.assertFalse((root / "crates" / "mcp-server").exists())
            self.assertTrue((journal.journal_dir / "journal.json").is_file())
            self.assertTrue(
                (
                    journal.journal_dir
                    / "retired"
                    / "crates"
                    / "mcp-server"
                    / "src"
                    / "main.rs"
                ).is_file()
            )

            # 4. Fresh checkout with original binary source & target/ completely absent!
            fresh = base / "fresh-checkout"
            shutil.copytree(
                root,
                fresh,
                ignore=shutil.ignore_patterns("target", ".litai-retirement-journal"),
            )
            self.assertFalse((fresh / "crates" / "mcp-server").exists())

            # Write reviewed binding/plan/gates/retirement + local archive
            review_dir = fresh / "review"
            review_dir.mkdir()
            binding_bytes = canonical_json_bytes(ctx["binding"].to_dict())
            gate_bytes = canonical_json_bytes(ctx["gate_policy"].to_dict())
            retirement_bytes = canonical_json_bytes(ctx["retirement"].to_dict())
            (review_dir / "binding.json").write_bytes(binding_bytes)
            (review_dir / "plan.json").write_bytes(ctx["plan_bytes"])
            (review_dir / "gates.json").write_bytes(gate_bytes)
            (review_dir / "retirement.json").write_bytes(retirement_bytes)
            archive_file = base / "qualified.archive"
            archive_file.write_bytes(ctx["archive_bytes"])

            common_cli = [
                "--project",
                str(fresh),
                "--binding",
                "review/binding.json",
                "--plan",
                "review/plan.json",
                "--gates",
                "review/gates.json",
                "--reviewed-binding",
                _blob_ref(binding_bytes, "application/json").identity,
                "--binding-size",
                str(len(binding_bytes)),
                "--reviewed-gates",
                _blob_ref(gate_bytes, "application/json").identity,
                "--gate-size",
                str(len(gate_bytes)),
                "--provider-project",
                str(fresh),
                "--provider-component",
                "mcp-server",
                "--provider-profile",
                "default",
                "--provider-id",
                "mcp-server",
                "--store-id",
                "local-store",
                "--archive",
                str(archive_file),
                "--offline",
            ]

            # 4a. Public CLI check (before materialization -> missing_packages=1)
            from contextlib import redirect_stdout
            from io import StringIO

            buf = StringIO()
            with redirect_stdout(buf):
                rc = cli_main(["project", "retained-cargo", "check", *common_cli])
            self.assertEqual(rc, 0)
            check_out = json.loads(buf.getvalue())
            self.assertTrue(check_out["ok"])
            self.assertEqual(check_out["result"]["missing_packages"], 1)

            # 4b. Public CLI admit (materializes + runs offline cargo test gates)
            buf = StringIO()
            with redirect_stdout(buf):
                rc = cli_main(
                    [
                        "project",
                        "retained-cargo",
                        "admit",
                        *common_cli,
                        "--tests",
                        "review/gates.json",
                        "--reviewed-tests",
                        _blob_ref(gate_bytes, "application/json").identity,
                        "--tests-size",
                        str(len(gate_bytes)),
                        "--retirement",
                        "review/retirement.json",
                        "--reviewed-retirement",
                        _blob_ref(retirement_bytes, "application/json").identity,
                        "--retirement-size",
                        str(len(retirement_bytes)),
                        "--allow-host-execution",
                        "--acknowledge-source-retirement",
                    ]
                )
            self.assertEqual(rc, 0)
            admit_out = json.loads(buf.getvalue())
            self.assertTrue(admit_out["ok"])
            self.assertTrue(admit_out["result"]["consumer_gates_executed"])
            self.assertTrue(admit_out["result"]["importer_admission"])
            receipt_dict = admit_out["result"]["admission_receipt"]

            # 5. Reopen archived receipt offline & verify tamper refusal
            receipt_bytes = canonical_json_bytes(receipt_dict)
            reopened_receipt = reopen_retained_cargo_binary_receipt(
                receipt_bytes,
                binding=ctx["binding"],
                plan=ctx["plan"],
                retirement=ctx["retirement"],
            )
            self.assertEqual(reopened_receipt.outcome, "admitted")

            tampered = dict(
                receipt_dict,
                target_triple=_foreign_target_triple(ctx["target_triple"]),
            )
            with self.assertRaises(ValueError):
                reopen_retained_cargo_binary_receipt(
                    canonical_json_bytes(tampered),
                    binding=ctx["binding"],
                    plan=ctx["plan"],
                    retirement=ctx["retirement"],
                )

    def test_private_search_dir_invocation_mode_e2e(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve() / "workspace"
            root.mkdir()
            ctx = self._build_and_prepare_workspace(
                root, invocation_mode="private-search-dir"
            )
            apply_retained_cargo_binary_retirement(
                root,
                plan=ctx["plan"],
                retirement=ctx["retirement"],
                after_manifest_bytes=ctx["after_manifest_bytes"],
                acknowledge_source_retirement=True,
            )
            materialized = materialize_retained_cargo_binary(
                root,
                binding=ctx["binding"],
                plan=ctx["plan"],
                archive_blobs={ctx["pkg_blob"]: ctx["pkg_bytes"]},
                expected_target_triple=ctx["target_triple"],
            )
            self.assertEqual(materialized.invocations[0].mode, "private-search-dir")
            self.assertEqual(
                materialized.invocations[0].environment_variable,
                "LITAI_PRIVATE_BIN_DIR",
            )
            receipt = execute_and_admit_retained_cargo_binary(
                root,
                binding=ctx["binding"],
                plan=ctx["plan"],
                materialization=materialized,
                retirement=ctx["retirement"],
                acknowledge_source_retirement=True,
                allow_host_execution=True,
                cargo=ctx["cargo_tool"],
                rustc=ctx["rustc_tool"],
                gate_tools={"cargo": ctx["cargo_tool"]},
                environment=ctx["env"],
                offline=True,
            )
            self.assertEqual(receipt.outcome, "admitted")
            self.assertEqual(
                receipt.invocation_evidence[0]["mode"], "private-search-dir"
            )

    def test_multi_binary_and_mixed_library_partial_transfer(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve() / "hybrid-ws"
            (root / "crates" / "hybrid" / "src" / "bin").mkdir(parents=True)
            (root / "crates" / "consumer" / "src").mkdir(parents=True)
            (root / "Cargo.toml").write_text(
                textwrap.dedent(
                    """\
                    [workspace]
                    resolver = "2"
                    members = ["crates/hybrid", "crates/consumer"]
                    """
                ),
                encoding="utf-8",
            )
            before_hybrid_toml = textwrap.dedent(
                """\
                [package]
                name = "hybrid"
                version = "0.1.0"
                edition = "2021"

                [lib]
                name = "hybrid"
                path = "src/lib.rs"

                [[bin]]
                name = "helper-keep"
                path = "src/bin/helper_keep.rs"

                [[bin]]
                name = "mcp-retire"
                path = "src/bin/mcp_retire.rs"
                """
            ).encode("utf-8")
            (root / "crates" / "hybrid" / "Cargo.toml").write_bytes(before_hybrid_toml)
            (root / "crates" / "hybrid" / "src" / "lib.rs").write_text(
                "pub fn shared_value() -> i32 { 7 }\n", encoding="utf-8"
            )
            (root / "crates" / "hybrid" / "src" / "bin" / "helper_keep.rs").write_text(
                'fn main() { println!("{}", hybrid::shared_value()); }\n',
                encoding="utf-8",
            )
            (root / "crates" / "hybrid" / "src" / "bin" / "mcp_retire.rs").write_text(
                _RUST_MCP_SERVER_MAIN, encoding="utf-8"
            )
            (root / "crates" / "consumer" / "Cargo.toml").write_text(
                textwrap.dedent(
                    """\
                    [package]
                    name = "consumer"
                    version = "0.1.0"
                    edition = "2021"

                    [dependencies]
                    hybrid = { path = "../hybrid" }
                    """
                ),
                encoding="utf-8",
            )
            (root / "crates" / "consumer" / "src" / "lib.rs").write_text(
                "#[test] fn uses_remaining_lib() {\n"
                "    assert_eq!(hybrid::shared_value(), 7);\n"
                "}\n",
                encoding="utf-8",
            )
            subprocess.run(
                ["cargo", "metadata", "--offline", "--format-version=1"],
                cwd=root,
                check=True,
                stdout=subprocess.DEVNULL,
            )

            after_hybrid_toml = textwrap.dedent(
                """\
                [package]
                name = "hybrid"
                version = "0.1.0"
                edition = "2021"

                [lib]
                name = "hybrid"
                path = "src/lib.rs"

                [[bin]]
                name = "helper-keep"
                path = "src/bin/helper_keep.rs"
                """
            ).encode("utf-8")

            env = dict(os.environ)
            cargo_tool = LocalComponentToolBinding.from_observed_toolchain(
                discover_cargo_toolchain(env)
            )
            rustc_tool = LocalComponentToolBinding.from_observed_toolchain(
                discover_rust_toolchain(env)
            )
            target_triple = _host_target_triple()
            export_id = canonical_identity({"export": "hybrid-mcp"})

            expected_after_graph = CargoWorkspaceExpectation(
                packages=(
                    CargoPackageExpectation(
                        root="crates/hybrid",
                        name="hybrid",
                        version="0.1.0",
                        features=(),
                        targets=(
                            CargoTargetExpectation(
                                name="hybrid",
                                kinds=("lib",),
                                crate_types=("lib",),
                                source="crates/hybrid/src/lib.rs",
                                edition="2021",
                                test=True,
                                doctest=True,
                            ),
                            CargoTargetExpectation(
                                name="helper-keep",
                                kinds=("bin",),
                                crate_types=("bin",),
                                source="crates/hybrid/src/bin/helper_keep.rs",
                                edition="2021",
                                test=True,
                                doctest=False,
                            ),
                        ),
                    ),
                    CargoPackageExpectation(
                        root="crates/consumer",
                        name="consumer",
                        version="0.1.0",
                        features=(),
                        targets=(
                            CargoTargetExpectation(
                                name="consumer",
                                kinds=("lib",),
                                crate_types=("lib",),
                                source="crates/consumer/src/lib.rs",
                                edition="2021",
                                test=True,
                                doctest=True,
                            ),
                        ),
                    ),
                ),
                dependencies=(
                    CargoDependencyExpectation(
                        consumer="crates/consumer",
                        provider="crates/hybrid",
                        alias="hybrid",
                        resolved_name="hybrid",
                        kind=None,
                        target=None,
                        features=(),
                        uses_default_features=True,
                        optional=False,
                        version_requirement="*",
                        resolved=True,
                    ),
                ),
                members=("crates/consumer", "crates/hybrid"),
                default_members=("crates/consumer", "crates/hybrid"),
                root_package=None,
                output_directory="target",
            )
            plan = RetainedCargoBinaryWorkspacePlan(
                importer_project_id="hybrid-importer",
                workspace_root=".",
                disposable_root=".litai-bin",
                cargo_identity=cargo_tool.authority_identity,
                rustc_identity=rustc_tool.authority_identity,
                target_triple=target_triple,
                transfers=(
                    RetainedBinaryTargetTransfer(
                        package_name="hybrid",
                        package_manifest_path="crates/hybrid/Cargo.toml",
                        affected_binary_targets=("mcp-retire",),
                        remaining_binary_targets=("helper-keep",),
                        remaining_library_target=True,
                        retire_whole_package=False,
                    ),
                ),
                manifests=(
                    CargoManifestChange(
                        path="crates/hybrid/Cargo.toml",
                        before=_blob_ref(before_hybrid_toml),
                        after=_blob_ref(after_hybrid_toml),
                    ),
                ),
                expected_after_graph=expected_after_graph,
                removed_workspace_members=(),
                removed_default_members=(),
                invocation_mappings=(
                    RetainedBinaryInvocationMapping(
                        binary_export_identity=export_id,
                        mode="named-env-var",
                        declared_basename="mcp-retire.exe"
                        if os.name == "nt"
                        else "mcp-retire",
                        variable_name="MCP_RETIRE_BIN",
                    ),
                ),
                gate_policy=RetainedLibraryGatePolicy(
                    importer_project_id="hybrid-importer",
                    commands=(
                        RepositoryBuildCommand(
                            step_id="test-workspace",
                            argv=("cargo", "test", "--offline", "--locked"),
                        ),
                    ),
                    toolchains=tuple(
                        sorted(
                            (
                                cargo_tool.authority_identity,
                                rustc_tool.authority_identity,
                            ),
                            key=lambda x: x.uri,
                        )
                    ),
                ),
                test_accounting=RetainedCargoBinaryTestAccounting(
                    retired_provider_tests=(),
                    native_provider_acceptance_identities=(),
                    remaining_consumer_tests=("consumer::uses_remaining_lib",),
                ),
            )
            verification = verify_prospective_cargo_binary_workspace(
                root,
                plan,
                after_manifest_bytes={"crates/hybrid/Cargo.toml": after_hybrid_toml},
                retired_roots=("crates/hybrid/src/bin/mcp_retire.rs",),
                cargo_executable=Path(cargo_tool.executable),
                environment=env,
            )
            self.assertEqual(verification.verified_packages, ("consumer", "hybrid"))
            self.assertTrue(verification.remaining_targets_verified)

    def test_safety_controls_rollback_tamper_and_target_refusals(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve() / "workspace"
            root.mkdir()
            ctx = self._build_and_prepare_workspace(
                root, invocation_mode="named-env-var"
            )

            # Foreign unrelated file must survive untouched through rollback
            foreign = root / "README.local.txt"
            foreign.write_text("foreign-bytes-do-not-touch", encoding="utf-8")

            # 1. Target incompatibility refused
            with self.assertRaisesRegex(ValueError, "target-incompatible"):
                materialize_retained_cargo_binary(
                    root,
                    binding=ctx["binding"],
                    plan=ctx["plan"],
                    archive_blobs={ctx["pkg_blob"]: ctx["pkg_bytes"]},
                    expected_target_triple=_foreign_target_triple(ctx["target_triple"]),
                )

            # 2. Interrupted mid-apply retirement rolls back ONLY owned changes
            orig_ws_toml = (root / "Cargo.toml").read_bytes()
            orig_lock = (root / "Cargo.lock").read_bytes()

            def _failing_remove(path: Path) -> None:
                raise OSError("injected disk failure during retirement")

            with self.assertRaises(OSError):
                apply_retained_cargo_binary_retirement(
                    root,
                    plan=ctx["plan"],
                    retirement=ctx["retirement"],
                    after_manifest_bytes=ctx["after_manifest_bytes"],
                    acknowledge_source_retirement=True,
                    _remove_hook=_failing_remove,
                )
            # Owned manifests and retired crate restored byte-for-byte
            self.assertEqual((root / "Cargo.toml").read_bytes(), orig_ws_toml)
            self.assertEqual((root / "Cargo.lock").read_bytes(), orig_lock)
            self.assertTrue(
                (root / "crates" / "mcp-server" / "src" / "main.rs").is_file()
            )
            self.assertEqual(
                foreign.read_text(encoding="utf-8"), "foreign-bytes-do-not-touch"
            )

            # Clean journal before retrying
            shutil.rmtree(root / ctx["retirement"].journal_root)

            # 3. Concurrent foreign manifest edit refused without overwriting bytes
            (root / "Cargo.toml").write_bytes(orig_ws_toml + b"# foreign edit\n")
            with self.assertRaisesRegex(ValueError, "manifest-before-drift"):
                apply_retained_cargo_binary_retirement(
                    root,
                    plan=ctx["plan"],
                    retirement=ctx["retirement"],
                    after_manifest_bytes=ctx["after_manifest_bytes"],
                    acknowledge_source_retirement=True,
                )
            self.assertIn(b"# foreign edit", (root / "Cargo.toml").read_bytes())

            # Restore Cargo.toml and retire cleanly, then verify tampered binary refusal
            (root / "Cargo.toml").write_bytes(orig_ws_toml)
            apply_retained_cargo_binary_retirement(
                root,
                plan=ctx["plan"],
                retirement=ctx["retirement"],
                after_manifest_bytes=ctx["after_manifest_bytes"],
                acknowledge_source_retirement=True,
            )
            materialized = materialize_retained_cargo_binary(
                root,
                binding=ctx["binding"],
                plan=ctx["plan"],
                archive_blobs={ctx["pkg_blob"]: ctx["pkg_bytes"]},
                expected_target_triple=ctx["target_triple"],
            )
            # Tamper materialized executable before admission -> must fail closed!
            exe_path = materialized.invocations[0].materialized_executable
            exe_path.write_bytes(b"#!/bin/sh\necho hijacked\n")
            with self.assertRaisesRegex(ValueError, "materialized-file-mutated"):
                execute_and_admit_retained_cargo_binary(
                    root,
                    binding=ctx["binding"],
                    plan=ctx["plan"],
                    materialization=materialized,
                    retirement=ctx["retirement"],
                    acknowledge_source_retirement=True,
                    allow_host_execution=True,
                    cargo=ctx["cargo_tool"],
                    rustc=ctx["rustc_tool"],
                    gate_tools={"cargo": ctx["cargo_tool"]},
                    environment=ctx["env"],
                )


if __name__ == "__main__":
    unittest.main()

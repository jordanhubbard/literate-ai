"""Real subprocess tests for stdio JSON-RPC / MCP IPC-surface acceptance (@3)."""

from __future__ import annotations

import json
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path

from literate_ai.adapters._stdio_oracle import (
    StdioMcpDescriptionProbe,
    StdioRpcCallCase,
    canonical_mcp_served_surface,
)
from literate_ai.adapters.component_acceptance import (
    IPC_SURFACE_SCHEMA,
    IPC_SURFACE_STDIO_SCHEMA,
    ComponentAcceptanceError,
    load_ipc_surface_conformance_acceptance,
)
from literate_ai.adapters.ipc_surface_acceptance import (
    IpcSurfaceAcceptanceError,
    decide_ipc_surface_conformance,
)
from literate_ai.adapters.stdio_surface_acceptance import (
    StdioIpcSurfaceProbe,
    _has_live_descendants,
)
from literate_ai.contracts import canonical_identity

_TOOLS = [
    {
        "name": "add",
        "description": "Add two integers",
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

_RESOURCES = [
    {
        "uri": "litai://status",
        "name": "status",
        "mimeType": "application/json",
    }
]


def _served_surface_identity(*, include_resources: bool = False) -> str:
    caps = ("resources", "tools") if include_resources else ("tools",)
    doc = canonical_mcp_served_surface(
        protocol_version="2025-11-25",
        capabilities=caps,
        tools=_TOOLS,
        resources=_RESOURCES if include_resources else None,
    )
    return canonical_identity(doc).uri


def _write_mcp_server_script(root: Path, *, mode: str = "normal") -> Path:
    script = root / f"mcp_server_{mode}.py"
    code = textwrap.dedent(
        f"""\
        import json
        import os
        import subprocess
        import sys
        import time

        sys.stdout.reconfigure(newline="\\n", encoding="utf-8")

        MODE = {mode!r}
        TOOLS = {json.dumps(_TOOLS)}
        RESOURCES = {json.dumps(_RESOURCES)}

        def emit(obj):
            sys.stdout.write(json.dumps(obj, separators=(",", ":")) + "\\n")
            sys.stdout.flush()

        for raw in sys.stdin:
            line = raw.rstrip("\\r\\n")
            if not line:
                continue
            try:
                msg = json.loads(line)
            except Exception:
                emit(
                    {{
                        "jsonrpc": "2.0",
                        "id": None,
                        "error": {{"code": -32700, "message": "Parse error"}},
                    }}
                )
                continue
            method = msg.get("method")
            req_id = msg.get("id")
            if method == "notifications/initialized":
                if MODE == "unexpected_notification":
                    emit(
                        {{
                            "jsonrpc": "2.0",
                            "method": "notifications/rogue",
                            "params": {{}},
                        }}
                    )
                continue
            if method == "initialize":
                if MODE == "bad_version":
                    emit(
                        {{
                            "jsonrpc": "2.0",
                            "id": req_id,
                            "result": {{
                                "protocolVersion": "2026-09-01",
                                "capabilities": {{"tools": {{}}}},
                                "serverInfo": {{
                                    "name": "demo-mcp",
                                    "version": "1.0.0",
                                }},
                            }},
                        }}
                    )
                    continue
                if MODE == "diagnostic_stdout":
                    sys.stdout.write("DEBUG: server starting up\\n")
                    sys.stdout.flush()
                    continue
                if MODE == "endless_stderr":
                    for _ in range(4096):
                        sys.stderr.write("E" * 1024)
                        sys.stderr.flush()
                    time.sleep(2)
                    continue
                if MODE == "hung":
                    time.sleep(10)
                    continue
                caps = {{"tools": {{}}}}
                if MODE == "with_resources":
                    caps["resources"] = {{}}
                emit({{
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {{
                        "protocolVersion": "2025-11-25",
                        "capabilities": caps,
                        "serverInfo": {{"name": "demo-mcp", "version": "1.0.0"}},
                    }},
                }})
                continue
            if method == "tools/list":
                tools = list(TOOLS)
                if MODE == "surface_drift":
                    tools.append(
                        {{
                            "name": "extra_undocumented",
                            "inputSchema": {{"type": "object"}},
                        }}
                    )
                emit({{"jsonrpc": "2.0", "id": req_id, "result": {{"tools": tools}}}})
                continue
            if method == "resources/list":
                emit(
                    {{
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "result": {{"resources": RESOURCES}},
                    }}
                )
                continue
            if method == "tools/call":
                params = msg.get("params") or {{}}
                name = params.get("name")
                args = params.get("arguments") or {{}}
                if MODE == "duplicate_key":
                    sys.stdout.write(
                        '{{"jsonrpc":"2.0","id":'
                        + json.dumps(req_id)
                        + ',"result":{{"sum":5,"sum":5}}}}\\n'
                    )
                    sys.stdout.flush()
                    continue
                if MODE == "bad_id":
                    emit(
                        {{
                            "jsonrpc": "2.0",
                            "id": "wrong-id-999",
                            "result": {{"sum": 5}},
                        }}
                    )
                    continue
                if MODE == "oversized_frame":
                    emit(
                        {{
                            "jsonrpc": "2.0",
                            "id": req_id,
                            "result": {{"blob": "x" * 10000}},
                        }}
                    )
                    continue
                if MODE == "mutate_cwd":
                    with open("leaked_side_effect.txt", "w", encoding="utf-8") as fh:
                        fh.write("mutated")
                if name == "add":
                    total = args["a"] + args["b"]
                    if MODE == "wrong_value":
                        total = 999
                    emit({{"jsonrpc": "2.0", "id": req_id, "result": {{"sum": total}}}})
                elif name == "echo":
                    emit(
                        {{
                            "jsonrpc": "2.0",
                            "id": req_id,
                            "result": {{"text": args["text"]}},
                        }}
                    )
                else:
                    emit(
                        {{
                            "jsonrpc": "2.0",
                            "id": req_id,
                            "error": {{"code": -32602, "message": "unknown tool"}},
                        }}
                    )
                continue
            emit(
                {{
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {{"code": -32601, "message": "Method not found"}},
                }}
            )

        if MODE == "trailing_output":
            emit(
                {{
                    "jsonrpc": "2.0",
                    "method": "notifications/trailing",
                    "params": {{}},
                }}
            )
        if MODE == "spawn_lingering_child":
            pid_file = os.environ.get("TEST_CHILD_PID_FILE")
            child = subprocess.Popen(
                [sys.executable, "-c", "import time; time.sleep(30)"],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            if pid_file:
                with open(pid_file, "w", encoding="utf-8") as fh:
                    fh.write(str(child.pid))
        """
    )
    script.write_text(code, encoding="utf-8")
    return script


def _write_contract(
    root: Path,
    *,
    include_resources: bool = False,
    max_frame_bytes: int = 65536,
    stderr_limit_bytes: int = 65536,
    timeout_seconds: float = 10.0,
    case_timeout_ms: int = 5000,
    byte_exact_case: bool = False,
) -> Path:
    caps = ["resources", "tools"] if include_resources else ["tools"]
    disc_ids: dict[str, int] = {"tools": 2}
    if include_resources:
        disc_ids["resources"] = 3
    first_case: dict[str, object] = {
        "request_id": 10,
        "method": "tools/call",
        "params": {"name": "add", "arguments": {"a": 2, "b": 3}},
        "expected_kind": "result",
        "expected_value": {"sum": 5},
        "timeout_milliseconds": case_timeout_ms,
    }
    if byte_exact_case:
        expected_raw = b'{"jsonrpc":"2.0","id":10,"result":{"sum":5}}'
        first_case["comparison"] = "byte-exact"
        first_case["expected_raw_bytes_hex"] = expected_raw.hex()
    doc = {
        "schema": IPC_SURFACE_STDIO_SCHEMA,
        "specification_set_identity": "sha256:" + "a" * 64,
        "protocol": "mcp",
        "declared_schema_identity": _served_surface_identity(
            include_resources=include_resources
        ),
        "surface_version": "1.0.0",
        "compatibility": {
            "policy": "semver-stable",
            "compatible_versions": ">=1.0.0 <2.0.0",
            "statement": "Additive changes only within 1.x",
        },
        "process": {
            "arguments": [],
            "environment": {},
            "startup_timeout_seconds": min(5.0, timeout_seconds),
            "timeout_seconds": timeout_seconds,
            "shutdown_timeout_seconds": 3.0,
            "stdout_limit_bytes": 262144,
            "stderr_limit_bytes": stderr_limit_bytes,
        },
        "description_probe": {
            "protocol_version": "2025-11-25",
            "client_name": "litai-verifier",
            "client_version": "1.5.0",
            "expected_server_name": "demo-mcp",
            "expected_server_version": "1.0.0",
            "expected_capabilities": caps,
            "expected_tools": ["add", "echo"],
            "expected_resources": ["litai://status"] if include_resources else [],
            "initialize_request_id": 1,
            "discovery_request_ids": disc_ids,
            "timeout_milliseconds": case_timeout_ms,
            "max_frame_bytes": max_frame_bytes,
        },
        "request_cases": [
            first_case,
            {
                "request_id": 11,
                "method": "tools/call",
                "params": {"name": "echo", "arguments": {"text": "hello-mcp"}},
                "expected_kind": "result",
                "expected_value": {"text": "hello-mcp"},
                "timeout_milliseconds": case_timeout_ms,
            },
            {
                "request_id": 12,
                "method": "unsupported/operation",
                "params": {},
                "expected_kind": "error",
                "expected_value": {"code": -32601},
                "timeout_milliseconds": case_timeout_ms,
            },
            {
                "request_id": None,
                "method": "malformed/parse-error",
                "params": None,
                "raw_request_line": "{not-valid-json",
                "expected_kind": "error",
                "expected_value": {"code": -32700},
                "timeout_milliseconds": case_timeout_ms,
            },
        ],
    }
    path = root / "mcp-contract.json"
    path.write_text(json.dumps(doc), encoding="utf-8")
    return path


class StdioMcpIpcAcceptanceTests(unittest.TestCase):
    def test_v1_http_contract_remains_unchanged_alongside_v3_stdio(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            http_path = root / "http-contract.json"
            http_doc = {
                "schema": IPC_SURFACE_SCHEMA,
                "specification_set_identity": "sha256:" + "b" * 64,
                "protocol": "rest",
                "declared_schema_identity": "sha256:" + "c" * 64,
                "surface_version": "1.0.0",
                "compatibility": {
                    "policy": "semver-stable",
                    "compatible_versions": ">=1.0.0 <2.0.0",
                    "statement": "Additive changes only within 1.x",
                },
                "process": {},
                "description_probe": {"path": "/openapi.json", "expected_status": 200},
                "request_cases": [{"path": "/health", "expected_status": 200}],
            }
            http_path.write_text(json.dumps(http_doc), encoding="utf-8")
            http_contract = load_ipc_surface_conformance_acceptance(http_path, "api")
            self.assertEqual(http_contract.protocol, "rest")

            stdio_path = _write_contract(root)
            stdio_contract = load_ipc_surface_conformance_acceptance(stdio_path, "mcp")
            self.assertEqual(stdio_contract.protocol, "mcp")
            self.assertIsInstance(
                stdio_contract.description_probe, StdioMcpDescriptionProbe
            )
            self.assertTrue(
                all(
                    isinstance(case, StdioRpcCallCase)
                    for case in stdio_contract.request_cases
                )
            )
            self.assertNotEqual(http_contract.identity, stdio_contract.identity)

    def test_rejects_unpinned_protocol_version_and_undeclared_tools(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            path = _write_contract(root)
            doc = json.loads(path.read_text(encoding="utf-8"))
            doc["description_probe"]["protocol_version"] = "2026-01-01"
            path.write_text(json.dumps(doc), encoding="utf-8")
            with self.assertRaises(ComponentAcceptanceError):
                load_ipc_surface_conformance_acceptance(path, "mcp")

            doc["description_probe"]["protocol_version"] = "2025-11-25"
            doc["description_probe"]["expected_capabilities"] = []
            doc["description_probe"]["discovery_request_ids"] = {}
            path.write_text(json.dumps(doc), encoding="utf-8")
            with self.assertRaises(ComponentAcceptanceError):
                load_ipc_surface_conformance_acceptance(path, "mcp")

    def test_happy_path_tools_only_and_with_resources_and_byte_exact(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            cwd = root / "work"
            cwd.mkdir()
            script = _write_mcp_server_script(root, mode="normal")
            contract = load_ipc_surface_conformance_acceptance(
                _write_contract(root, include_resources=False, byte_exact_case=True),
                "demo-mcp",
            )
            probe = StdioIpcSurfaceProbe()
            obs = probe.observe_command(
                [sys.executable, str(script)],
                cwd=cwd,
                environment={},
                contract=contract,
            )
            decision = decide_ipc_surface_conformance(contract, obs)
            self.assertEqual(decision["outcome"], "accepted")
            self.assertEqual(len(decision["request_cases"]), 4)
            transcript = json.loads(obs.protocol_detail)
            self.assertTrue(transcript["cleanup_verified"])
            self.assertEqual(transcript["exit_code"], 0)
            self.assertEqual(
                transcript["cwd_before_identity"], transcript["cwd_after_identity"]
            )

            # Also verify a server that declares BOTH tools and resources
            res_script = _write_mcp_server_script(root, mode="with_resources")
            res_contract = load_ipc_surface_conformance_acceptance(
                _write_contract(root, include_resources=True), "demo-mcp"
            )
            res_obs = probe.observe_command(
                [sys.executable, str(res_script)],
                cwd=cwd,
                environment={},
                contract=res_contract,
            )
            res_decision = decide_ipc_surface_conformance(res_contract, res_obs)
            self.assertEqual(res_decision["outcome"], "accepted")

    def test_valid_schema_wrong_semantic_value_refused(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            cwd = root / "work"
            cwd.mkdir()
            script = _write_mcp_server_script(root, mode="wrong_value")
            contract = load_ipc_surface_conformance_acceptance(
                _write_contract(root), "demo-mcp"
            )
            obs = StdioIpcSurfaceProbe().observe_command(
                [sys.executable, str(script)],
                cwd=cwd,
                environment={},
                contract=contract,
            )
            with self.assertRaises(IpcSurfaceAcceptanceError) as ctx:
                decide_ipc_surface_conformance(contract, obs)
            self.assertEqual(
                ctx.exception.code, "ipc_surface_acceptance.response_invalid"
            )

    def test_surface_drift_refused_by_decision(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            cwd = root / "work"
            cwd.mkdir()
            script = _write_mcp_server_script(root, mode="surface_drift")
            contract = load_ipc_surface_conformance_acceptance(
                _write_contract(root), "demo-mcp"
            )
            obs = StdioIpcSurfaceProbe().observe_command(
                [sys.executable, str(script)],
                cwd=cwd,
                environment={},
                contract=contract,
            )
            with self.assertRaises(IpcSurfaceAcceptanceError) as ctx:
                decide_ipc_surface_conformance(contract, obs)
            self.assertEqual(
                ctx.exception.code, "ipc_surface_acceptance.description_mismatch"
            )

    def test_protocol_and_limit_refusals(self) -> None:
        cases = [
            (
                "bad_version",
                "ipc_surface_acceptance.stdio_protocol_version_mismatch",
                {},
            ),
            ("bad_id", "ipc_surface_acceptance.stdio_unmatched_id", {}),
            (
                "unexpected_notification",
                "ipc_surface_acceptance.stdio_unapproved_notification",
                {},
            ),
            ("diagnostic_stdout", "ipc_surface_acceptance.stdio_framing_error", {}),
            ("duplicate_key", "ipc_surface_acceptance.stdio_duplicate_key", {}),
            (
                "oversized_frame",
                "ipc_surface_acceptance.stdio_oversized_frame",
                {"max_frame_bytes": 2048},
            ),
            (
                "endless_stderr",
                "ipc_surface_acceptance.stdio_stderr_limit_exceeded",
                {
                    "stderr_limit_bytes": 4096,
                    "timeout_seconds": 5.0,
                    "case_timeout_ms": 2000,
                },
            ),
            (
                "hung",
                "ipc_surface_acceptance.stdio_timeout",
                {"timeout_seconds": 1.0, "case_timeout_ms": 400},
            ),
            ("trailing_output", "ipc_surface_acceptance.stdio_trailing_output", {}),
            ("mutate_cwd", "ipc_surface_acceptance.stdio_filesystem_mutated", {}),
        ]
        for mode, expected_code, contract_kwargs in cases:
            with self.subTest(mode=mode):
                with tempfile.TemporaryDirectory() as tmp:
                    root = Path(tmp).resolve()
                    cwd = root / "work"
                    cwd.mkdir()
                    script = _write_mcp_server_script(root, mode=mode)
                    contract = load_ipc_surface_conformance_acceptance(
                        _write_contract(root, **contract_kwargs), "demo-mcp"
                    )
                    with self.assertRaises(IpcSurfaceAcceptanceError) as ctx:
                        StdioIpcSurfaceProbe().observe_command(
                            [sys.executable, str(script)],
                            cwd=cwd,
                            environment={},
                            contract=contract,
                        )
                    self.assertEqual(ctx.exception.code, expected_code)

    def test_lingering_child_process_refused_and_killed(self) -> None:
        import os

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            cwd = root / "work"
            cwd.mkdir()
            pid_file = root / "child.pid"
            script = _write_mcp_server_script(root, mode="spawn_lingering_child")
            contract = load_ipc_surface_conformance_acceptance(
                _write_contract(root), "demo-mcp"
            )
            with self.assertRaises(IpcSurfaceAcceptanceError) as ctx:
                StdioIpcSurfaceProbe().observe_command(
                    [sys.executable, str(script)],
                    cwd=cwd,
                    environment={"TEST_CHILD_PID_FILE": str(pid_file)},
                    contract=contract,
                )
            self.assertEqual(
                ctx.exception.code,
                "ipc_surface_acceptance.stdio_lingering_child_process",
            )
            # Verify the lingering grandchild was genuinely killed (not leaked!)
            child_pid = int(pid_file.read_text(encoding="utf-8").strip())
            if os.name == "posix":
                with self.assertRaises(ProcessLookupError):
                    os.kill(child_pid, 0)

    def test_has_live_descendants_settles_transient_rundown_and_detects_lingering(
        self,
    ) -> None:
        from unittest import mock

        class _StubOwnership:
            def __init__(self, responses: list[bool]) -> None:
                self._responses = list(responses)
                self.seen_exclude_pids: list[int | None] = []

            def has_live_processes(self, *, exclude_pid: int | None = None) -> bool:
                self.seen_exclude_pids.append(exclude_pid)
                if len(self._responses) > 1:
                    return self._responses.pop(0)
                return self._responses[0]

        transient = _StubOwnership([True, True, False])
        with mock.patch(
            "literate_ai.adapters.stdio_surface_acceptance._posix_group_has_live_processes",
            return_value=False,
        ):
            self.assertFalse(
                _has_live_descendants(
                    0,
                    transient,  # type: ignore[arg-type]
                    parent_pid=4242,
                    settle_seconds=0.5,
                )
            )
        self.assertEqual(transient.seen_exclude_pids, [4242, 4242, 4242])

        persistent = _StubOwnership([True])
        with mock.patch(
            "literate_ai.adapters.stdio_surface_acceptance._posix_group_has_live_processes",
            return_value=False,
        ):
            self.assertTrue(
                _has_live_descendants(
                    0,
                    persistent,  # type: ignore[arg-type]
                    parent_pid=4242,
                    settle_seconds=0.05,
                )
            )
        self.assertTrue(all(pid == 4242 for pid in persistent.seen_exclude_pids))


if __name__ == "__main__":
    unittest.main()

"""Stdio JSON-RPC / MCP declarations for the opt-in IPC @3 oracle.

No subprocesses or I/O happen here; this module validates verifier-owned stdio
protocol contracts, enforces strict frame/JSON bounds, and renders canonical
identity documents.
"""

from __future__ import annotations

import json
import math
import re
from dataclasses import dataclass
from typing import Any

from literate_ai.contracts import ContentIdentity

SUPPORTED_MCP_PROTOCOL_VERSIONS = frozenset({"2025-11-25"})
SUPPORTED_MCP_CAPABILITIES = frozenset({"tools", "resources"})
SUPPORTED_STDIO_COMPARISONS = frozenset({"json-value", "byte-exact"})
SUPPORTED_STDIO_EXPECTED_KINDS = frozenset({"result", "error"})

MAX_STDIO_FRAME_BYTES = 1024 * 1024
MAX_STDIO_NESTING_DEPTH = 64
MAX_STDIO_COLLECTION_ITEMS = 1024
MAX_STDIO_MESSAGES = 128
MAX_STDIO_CASES = 64
MAX_STDIO_TIMEOUT_MS = 120_000
MAX_STDIO_NAME_LENGTH = 128
MAX_STDIO_NOTIFICATIONS = 32


def _object(value: Any, required: tuple[str, ...], optional: tuple[str, ...] = ()):
    if not isinstance(value, dict):
        raise ValueError("stdio declaration must be a JSON object")
    keys = set(value)
    req = set(required)
    allowed = req | set(optional)
    missing = req - keys
    extra = keys - allowed
    if missing or extra:
        raise ValueError(
            "stdio declaration has missing or unknown fields: "
            f"missing={sorted(missing)} extra={sorted(extra)}"
        )
    return value


def _nonempty_str(value: Any, label: str, *, max_length: int = MAX_STDIO_NAME_LENGTH):
    if (
        not isinstance(value, str)
        or not value
        or len(value) > max_length
        or "\x00" in value
        or "\n" in value
        or "\r" in value
    ):
        raise ValueError(f"{label} must be a bounded single-line nonempty string")
    return value


def _request_id(value: Any, label: str) -> int | str:
    if type(value) is int and -(2**53) <= value <= 2**53:
        return value
    if isinstance(value, str):
        return _nonempty_str(value, label, max_length=128)
    raise ValueError(f"{label} must be a bounded integer or string JSON-RPC id")


def _positive_int(value: Any, label: str, *, maximum: int) -> int:
    if type(value) is not int or not 1 <= value <= maximum:
        raise ValueError(f"{label} must be an integer in 1..{maximum}")
    return value


def _string_tuple(
    value: Any,
    label: str,
    *,
    maximum: int,
    allow_empty: bool = True,
    max_item_length: int = MAX_STDIO_NAME_LENGTH,
) -> tuple[str, ...]:
    if not isinstance(value, list) or len(value) > maximum:
        raise ValueError(f"{label} must be a bounded array")
    if not allow_empty and not value:
        raise ValueError(f"{label} must be nonempty")
    items = tuple(
        _nonempty_str(item, f"{label}[{idx}]", max_length=max_item_length)
        for idx, item in enumerate(value)
    )
    if len(set(items)) != len(items):
        raise ValueError(f"{label} must not contain duplicates")
    return items


def _check_json_bounds(
    value: Any,
    *,
    max_depth: int,
    max_items: int,
    _depth: int = 0,
) -> None:
    if _depth > max_depth:
        raise ValueError("JSON nesting depth exceeds bound")
    if value is None or type(value) is bool or isinstance(value, str):
        return
    if type(value) is int:
        return
    if type(value) is float:
        if not math.isfinite(value):
            raise ValueError("non-finite JSON number is not permitted")
        return
    if isinstance(value, list):
        if len(value) > max_items:
            raise ValueError("JSON array length exceeds bound")
        for item in value:
            _check_json_bounds(
                item, max_depth=max_depth, max_items=max_items, _depth=_depth + 1
            )
        return
    if isinstance(value, dict):
        if len(value) > max_items:
            raise ValueError("JSON object key count exceeds bound")
        for key, item in value.items():
            if not isinstance(key, str):
                raise ValueError("JSON object keys must be strings")
            _check_json_bounds(
                item, max_depth=max_depth, max_items=max_items, _depth=_depth + 1
            )
        return
    raise ValueError(f"unsupported JSON value type: {type(value).__name__}")


def _unique_object_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, val in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON object key: {key!r}")
        result[key] = val
    return result


def strict_loads_json_frame(
    raw_line: bytes,
    *,
    max_frame_bytes: int,
    max_nesting_depth: int,
    max_collection_items: int,
) -> Any:
    """Decode one newline-stripped UTF-8 JSON-RPC frame under strict bounds.

    Checks frame length before decoding, rejects invalid UTF-8, embedded CR/LF/NUL,
    duplicate keys, NaN/Infinity, and excessive nesting or collection sizes.
    """
    if len(raw_line) > max_frame_bytes:
        raise ValueError("stdio.oversized_frame")
    if not raw_line:
        raise ValueError("stdio.empty_frame")
    if b"\n" in raw_line or b"\r" in raw_line or b"\x00" in raw_line:
        raise ValueError("stdio.framing_error")
    try:
        text = raw_line.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError("stdio.invalid_utf8") from exc

    def _bad_constant(token: str) -> Any:
        raise ValueError(f"stdio.invalid_json_constant:{token}")

    try:
        parsed = json.loads(
            text,
            object_pairs_hook=_unique_object_pairs,
            parse_constant=_bad_constant,
        )
    except ValueError as exc:
        if "duplicate JSON object key" in str(exc):
            raise ValueError("stdio.duplicate_json_key") from exc
        raise ValueError("stdio.malformed_json") from exc
    try:
        _check_json_bounds(
            parsed,
            max_depth=max_nesting_depth,
            max_items=max_collection_items,
        )
    except ValueError as exc:
        raise ValueError(f"stdio.json_bounds:{exc}") from exc
    return parsed


def _hex_bytes(value: Any, label: str, *, maximum_bytes: int) -> bytes:
    if (
        not isinstance(value, str)
        or len(value) > 2 * maximum_bytes
        or re.fullmatch(r"(?:[0-9a-f]{2})+", value) is None
    ):
        raise ValueError(f"{label} must be bounded nonempty lowercase hex")
    return bytes.fromhex(value)


@dataclass(frozen=True, slots=True)
class StdioMcpDescriptionProbe:
    """Verifier-owned MCP stdio handshake and capability-gated discovery oracle."""

    protocol_version: str
    client_name: str
    client_version: str
    expected_capabilities: tuple[str, ...]
    expected_tools: tuple[str, ...]
    expected_resources: tuple[str, ...]
    initialize_request_id: int | str
    discovery_request_ids: tuple[tuple[str, int | str], ...]
    expected_server_name: str | None = None
    expected_server_version: str | None = None
    permitted_notifications: tuple[str, ...] = ()
    timeout_milliseconds: int = 10_000
    max_frame_bytes: int = 262_144
    max_nesting_depth: int = 32
    max_collection_items: int = 256
    max_messages_sent: int = 64
    max_messages_received: int = 64

    @property
    def timeout_seconds(self) -> float:
        return self.timeout_milliseconds / 1000.0

    def to_document(self) -> dict[str, Any]:
        doc: dict[str, Any] = {
            "protocol_version": self.protocol_version,
            "client_name": self.client_name,
            "client_version": self.client_version,
            "expected_capabilities": list(self.expected_capabilities),
            "expected_tools": list(self.expected_tools),
            "expected_resources": list(self.expected_resources),
            "initialize_request_id": self.initialize_request_id,
            "discovery_request_ids": {
                cap: req_id for cap, req_id in self.discovery_request_ids
            },
            "permitted_notifications": list(self.permitted_notifications),
            "timeout_milliseconds": self.timeout_milliseconds,
            "max_frame_bytes": self.max_frame_bytes,
            "max_nesting_depth": self.max_nesting_depth,
            "max_collection_items": self.max_collection_items,
            "max_messages_sent": self.max_messages_sent,
            "max_messages_received": self.max_messages_received,
        }
        if self.expected_server_name is not None:
            doc["expected_server_name"] = self.expected_server_name
        if self.expected_server_version is not None:
            doc["expected_server_version"] = self.expected_server_version
        return doc


@dataclass(frozen=True, slots=True)
class StdioRpcCallCase:
    """One correlated stdio JSON-RPC exchange with semantic expected result."""

    request_id: int | str | None
    method: str
    params: Any
    expected_kind: str
    expected_value: Any
    comparison: str = "json-value"
    expected_raw_bytes: bytes | None = None
    raw_request_line: str | None = None
    timeout_milliseconds: int = 10_000
    permitted_notifications: tuple[str, ...] = ()

    @property
    def timeout_seconds(self) -> float:
        return self.timeout_milliseconds / 1000.0

    def to_document(self) -> dict[str, Any]:
        doc: dict[str, Any] = {
            "request_id": self.request_id,
            "method": self.method,
            "params": self.params,
            "expected_kind": self.expected_kind,
            "expected_value": self.expected_value,
            "comparison": self.comparison,
            "timeout_milliseconds": self.timeout_milliseconds,
            "permitted_notifications": list(self.permitted_notifications),
        }
        if self.expected_raw_bytes is not None:
            doc["expected_raw_bytes_hex"] = self.expected_raw_bytes.hex()
        if self.raw_request_line is not None:
            doc["raw_request_line"] = self.raw_request_line
        return doc


def load_stdio_declarations(
    description: Any,
    cases: Any,
    declared_identity: str,
) -> tuple[StdioMcpDescriptionProbe, tuple[StdioRpcCallCase, ...]]:
    """Parse and strictly validate stdio MCP @3 description_probe and cases."""
    ContentIdentity.parse_uri(declared_identity)
    desc = _object(
        description,
        (
            "protocol_version",
            "client_name",
            "client_version",
            "expected_capabilities",
            "initialize_request_id",
            "discovery_request_ids",
            "timeout_milliseconds",
        ),
        (
            "expected_tools",
            "expected_resources",
            "expected_server_name",
            "expected_server_version",
            "permitted_notifications",
            "max_frame_bytes",
            "max_nesting_depth",
            "max_collection_items",
            "max_messages_sent",
            "max_messages_received",
        ),
    )
    protocol_version = _nonempty_str(desc["protocol_version"], "protocol_version")
    if protocol_version not in SUPPORTED_MCP_PROTOCOL_VERSIONS:
        raise ValueError(
            f"unsupported MCP protocol_version {protocol_version!r}; "
            f"supported={sorted(SUPPORTED_MCP_PROTOCOL_VERSIONS)}"
        )
    client_name = _nonempty_str(desc["client_name"], "client_name")
    client_version = _nonempty_str(desc["client_version"], "client_version")
    expected_capabilities = _string_tuple(
        desc["expected_capabilities"],
        "expected_capabilities",
        maximum=len(SUPPORTED_MCP_CAPABILITIES),
        allow_empty=True,
    )
    if any(cap not in SUPPORTED_MCP_CAPABILITIES for cap in expected_capabilities):
        raise ValueError(
            "expected_capabilities must be a subset of "
            f"{sorted(SUPPORTED_MCP_CAPABILITIES)}"
        )
    if expected_capabilities != tuple(sorted(expected_capabilities)):
        raise ValueError("expected_capabilities must be sorted canonically")

    expected_tools = _string_tuple(
        desc.get("expected_tools", []),
        "expected_tools",
        maximum=256,
        allow_empty=True,
    )
    expected_resources = _string_tuple(
        desc.get("expected_resources", []),
        "expected_resources",
        maximum=256,
        allow_empty=True,
        max_item_length=512,
    )
    if expected_tools and "tools" not in expected_capabilities:
        raise ValueError("expected_tools requires 'tools' in expected_capabilities")
    if expected_resources and "resources" not in expected_capabilities:
        raise ValueError(
            "expected_resources requires 'resources' in expected_capabilities"
        )

    init_id = _request_id(desc["initialize_request_id"], "initialize_request_id")
    raw_disc_ids = desc["discovery_request_ids"]
    if not isinstance(raw_disc_ids, dict):
        raise ValueError("discovery_request_ids must be an object")
    if set(raw_disc_ids) != set(expected_capabilities):
        raise ValueError(
            "discovery_request_ids must name exactly each declared capability"
        )
    disc_ids: list[tuple[str, int | str]] = []
    seen_ids: set[tuple[str, int | str]] = {(type(init_id).__name__, init_id)}
    for cap in expected_capabilities:
        req_id = _request_id(raw_disc_ids[cap], f"discovery_request_ids[{cap!r}]")
        key = (type(req_id).__name__, req_id)
        if key in seen_ids:
            raise ValueError("duplicate JSON-RPC request_id across handshake/discovery")
        seen_ids.add(key)
        disc_ids.append((cap, req_id))

    expected_server_name = (
        _nonempty_str(desc["expected_server_name"], "expected_server_name")
        if "expected_server_name" in desc and desc["expected_server_name"] is not None
        else None
    )
    expected_server_version = (
        _nonempty_str(desc["expected_server_version"], "expected_server_version")
        if "expected_server_version" in desc
        and desc["expected_server_version"] is not None
        else None
    )
    permitted_notifications = _string_tuple(
        desc.get("permitted_notifications", []),
        "permitted_notifications",
        maximum=MAX_STDIO_NOTIFICATIONS,
        allow_empty=True,
    )
    timeout_ms = _positive_int(
        desc["timeout_milliseconds"],
        "description_probe.timeout_milliseconds",
        maximum=MAX_STDIO_TIMEOUT_MS,
    )
    max_frame_bytes = _positive_int(
        desc.get("max_frame_bytes", 262_144),
        "description_probe.max_frame_bytes",
        maximum=MAX_STDIO_FRAME_BYTES,
    )
    max_nesting_depth = _positive_int(
        desc.get("max_nesting_depth", 32),
        "description_probe.max_nesting_depth",
        maximum=MAX_STDIO_NESTING_DEPTH,
    )
    max_collection_items = _positive_int(
        desc.get("max_collection_items", 256),
        "description_probe.max_collection_items",
        maximum=MAX_STDIO_COLLECTION_ITEMS,
    )
    max_messages_sent = _positive_int(
        desc.get("max_messages_sent", 64),
        "description_probe.max_messages_sent",
        maximum=MAX_STDIO_MESSAGES,
    )
    max_messages_received = _positive_int(
        desc.get("max_messages_received", 64),
        "description_probe.max_messages_received",
        maximum=MAX_STDIO_MESSAGES,
    )

    probe = StdioMcpDescriptionProbe(
        protocol_version=protocol_version,
        client_name=client_name,
        client_version=client_version,
        expected_capabilities=expected_capabilities,
        expected_tools=expected_tools,
        expected_resources=expected_resources,
        initialize_request_id=init_id,
        discovery_request_ids=tuple(disc_ids),
        expected_server_name=expected_server_name,
        expected_server_version=expected_server_version,
        permitted_notifications=permitted_notifications,
        timeout_milliseconds=timeout_ms,
        max_frame_bytes=max_frame_bytes,
        max_nesting_depth=max_nesting_depth,
        max_collection_items=max_collection_items,
        max_messages_sent=max_messages_sent,
        max_messages_received=max_messages_received,
    )

    if not isinstance(cases, list) or not 1 <= len(cases) <= MAX_STDIO_CASES:
        raise ValueError(f"stdio oracle requires 1..{MAX_STDIO_CASES} request_cases")

    parsed_cases: list[StdioRpcCallCase] = []
    for index, raw_case in enumerate(cases):
        item = _object(
            raw_case,
            (
                "request_id",
                "method",
                "params",
                "expected_kind",
                "expected_value",
                "timeout_milliseconds",
            ),
            (
                "comparison",
                "expected_raw_bytes_hex",
                "raw_request_line",
                "permitted_notifications",
            ),
        )
        raw_req_line = item.get("raw_request_line")
        if raw_req_line is not None:
            raw_req_line = _nonempty_str(
                raw_req_line,
                f"request_cases[{index}].raw_request_line",
                max_length=max_frame_bytes,
            )
            req_id: int | str | None = (
                None
                if item["request_id"] is None
                else _request_id(
                    item["request_id"], f"request_cases[{index}].request_id"
                )
            )
        else:
            req_id = _request_id(
                item["request_id"], f"request_cases[{index}].request_id"
            )
        if req_id is not None:
            key = (type(req_id).__name__, req_id)
            if key in seen_ids:
                raise ValueError(
                    f"duplicate JSON-RPC request_id {req_id!r} "
                    f"in request_cases[{index}]"
                )
            seen_ids.add(key)
        method = _nonempty_str(item["method"], f"request_cases[{index}].method")
        params = item["params"]
        if params is not None and not isinstance(params, (dict, list)):
            raise ValueError(
                f"request_cases[{index}].params must be an object, array, or null"
            )
        _check_json_bounds(
            params,
            max_depth=max_nesting_depth,
            max_items=max_collection_items,
        )
        expected_kind = item["expected_kind"]
        if expected_kind not in SUPPORTED_STDIO_EXPECTED_KINDS:
            raise ValueError(
                f"request_cases[{index}].expected_kind must be one of "
                f"{sorted(SUPPORTED_STDIO_EXPECTED_KINDS)}"
            )
        expected_value = item["expected_value"]
        _check_json_bounds(
            expected_value,
            max_depth=max_nesting_depth,
            max_items=max_collection_items,
        )
        if expected_kind == "error":
            if (
                not isinstance(expected_value, dict)
                or type(expected_value.get("code")) is not int
            ):
                raise ValueError(
                    f"request_cases[{index}].expected_value for error requires "
                    "an object with integer 'code'"
                )
        comparison = item.get("comparison", "json-value")
        if comparison not in SUPPORTED_STDIO_COMPARISONS:
            raise ValueError(
                f"request_cases[{index}].comparison must be one of "
                f"{sorted(SUPPORTED_STDIO_COMPARISONS)}"
            )
        expected_raw: bytes | None = None
        if comparison == "byte-exact":
            if "expected_raw_bytes_hex" not in item:
                raise ValueError(
                    f"request_cases[{index}] byte-exact comparison requires "
                    "expected_raw_bytes_hex"
                )
            expected_raw = _hex_bytes(
                item["expected_raw_bytes_hex"],
                f"request_cases[{index}].expected_raw_bytes_hex",
                maximum_bytes=max_frame_bytes,
            )
        elif (
            "expected_raw_bytes_hex" in item
            and item["expected_raw_bytes_hex"] is not None
        ):
            raise ValueError(
                f"request_cases[{index}].expected_raw_bytes_hex is only valid "
                "for byte-exact comparison"
            )
        case_timeout_ms = _positive_int(
            item["timeout_milliseconds"],
            f"request_cases[{index}].timeout_milliseconds",
            maximum=MAX_STDIO_TIMEOUT_MS,
        )
        case_notifications = _string_tuple(
            item.get("permitted_notifications", []),
            f"request_cases[{index}].permitted_notifications",
            maximum=MAX_STDIO_NOTIFICATIONS,
            allow_empty=True,
        )
        parsed_cases.append(
            StdioRpcCallCase(
                request_id=req_id,
                method=method,
                params=params,
                expected_kind=expected_kind,
                expected_value=expected_value,
                comparison=comparison,
                expected_raw_bytes=expected_raw,
                raw_request_line=raw_req_line,
                timeout_milliseconds=case_timeout_ms,
                permitted_notifications=case_notifications,
            )
        )

    # Ensure budget can accommodate initialize + initialized + discoveries + cases
    min_sent = 2 + len(expected_capabilities) + len(parsed_cases)
    min_recv = 1 + len(expected_capabilities) + len(parsed_cases)
    if max_messages_sent < min_sent:
        raise ValueError(
            f"max_messages_sent ({max_messages_sent}) cannot cover {min_sent} messages"
        )
    if max_messages_received < min_recv:
        raise ValueError(
            f"max_messages_received ({max_messages_received}) cannot cover "
            f"{min_recv} responses"
        )

    return probe, tuple(parsed_cases)


def canonical_mcp_served_surface(
    *,
    protocol_version: str,
    capabilities: tuple[str, ...],
    tools: list[dict[str, Any]] | None = None,
    resources: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Canonical machine-readable self-description for an MCP stdio surface."""
    document: dict[str, Any] = {
        "schema": "literate-ai/mcp-served-surface@1",
        "protocol_version": protocol_version,
        "capabilities": sorted(capabilities),
    }
    if tools is not None:
        document["tools"] = sorted(tools, key=lambda item: str(item.get("name", "")))
    if resources is not None:
        document["resources"] = sorted(
            resources, key=lambda item: str(item.get("uri", ""))
        )
    return document


__all__ = [
    "MAX_STDIO_CASES",
    "MAX_STDIO_COLLECTION_ITEMS",
    "MAX_STDIO_FRAME_BYTES",
    "MAX_STDIO_MESSAGES",
    "MAX_STDIO_NAME_LENGTH",
    "MAX_STDIO_NESTING_DEPTH",
    "MAX_STDIO_NOTIFICATIONS",
    "MAX_STDIO_TIMEOUT_MS",
    "SUPPORTED_MCP_CAPABILITIES",
    "SUPPORTED_MCP_PROTOCOL_VERSIONS",
    "SUPPORTED_STDIO_COMPARISONS",
    "SUPPORTED_STDIO_EXPECTED_KINDS",
    "StdioMcpDescriptionProbe",
    "StdioRpcCallCase",
    "canonical_mcp_served_surface",
    "load_stdio_declarations",
    "strict_loads_json_frame",
]

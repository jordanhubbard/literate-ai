"""E3/E4/E5: admit release steps from their own evidence-ledger runs.

Every ``$(STEP)``-wrapped Make target and the release gate runner write a
``literate-ai/evidence-ledger@1`` run (``index.json`` plus retained output files).
These validators read that run and its retained bytes; they never accept a bare
success flag or exit status, and they never relabel a step's output as tests.

* E5 command result: one ``steps/<target>`` node that passed, with its retained
  stdout/stderr bytes matching their recorded digests.
* E3 wheel smoke: an E5 ``wheel-check`` step whose final stdout line is the
  smoke script's own JSON result with ``ok: true`` and the exact wheel identity.
* E4 release gate: one ``release/gate/<suite>/<gate>`` node per reviewed gate, in
  the reviewed order, each passed, inside a passed run.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Mapping, Sequence

from .standard_tested_pin_binding import StandardTestedPinBindingError

LEDGER_SCHEMA = "literate-ai/evidence-ledger@1"
LEDGER_NODE_SCHEMA = "literate-ai/evidence-ledger-node@1"
MAX_LEDGER_BYTES = 16 * 1024 * 1024
_DIGEST = re.compile(r"sha256:[0-9a-f]{64}\Z")


class ReceiptEvidenceStepError(StandardTestedPinBindingError):
    """A release step's evidence does not prove the reviewed step passed."""


def _error(code: str, message: str) -> None:
    raise ReceiptEvidenceStepError(code, message)


def _ledger(index: bytes) -> dict:
    if not isinstance(index, bytes) or not 1 <= len(index) <= MAX_LEDGER_BYTES:
        _error("step.ledger_invalid", "ledger index bytes are invalid")
    try:
        value = json.loads(index)
    except (ValueError, UnicodeError, RecursionError) as exc:
        raise ReceiptEvidenceStepError(
            "step.ledger_invalid", "ledger index is not JSON"
        ) from exc
    if (
        not isinstance(value, dict)
        or value.get("schema") != LEDGER_SCHEMA
        or not isinstance(value.get("nodes"), list)
        or value.get("node_count") != len(value["nodes"])
    ):
        _error("step.ledger_invalid", "not an evidence ledger index")
    if value.get("state") != "passed" or not value.get("closed_at"):
        _error("step.not_passed", "the evidence run did not close as passed")
    for node in value["nodes"]:
        if not isinstance(node, dict) or node.get("schema") != LEDGER_NODE_SCHEMA:
            _error("step.ledger_invalid", "ledger node shape")
    return value


def _passed(node: Mapping[str, object]) -> None:
    if node.get("state") != "passed" or node.get("error") is not None:
        _error("step.not_passed", "a required step node did not pass")
    if not node.get("ended_at"):
        _error("step.not_passed", "a required step node did not finish")


def _retained_outputs(
    node: Mapping[str, object], files: Mapping[str, bytes]
) -> dict[str, bytes]:
    outputs = node.get("outputs")
    if not isinstance(outputs, list):
        _error("step.ledger_invalid", "node outputs")
    retained: dict[str, bytes] = {}
    for output in outputs:
        if not isinstance(output, dict):
            _error("step.ledger_invalid", "node output")
        path, digest, size = (
            output.get("path"),
            output.get("digest"),
            output.get("bytes"),
        )
        role = output.get("role")
        if (
            not isinstance(path, str)
            or not isinstance(digest, str)
            or not _DIGEST.fullmatch(digest)
            or type(size) is not int
            or output.get("retention") != "retained"
        ):
            _error("step.ledger_invalid", "output record")
        content = files.get(path)
        if content is None:
            _error("step.output_missing", f"retained output {path} is absent")
        if len(content) != size or "sha256:" + hashlib.sha256(content).hexdigest() != (
            digest
        ):
            _error("step.output_mismatch", f"retained output {path} changed")
        if role in retained:
            _error("step.ledger_invalid", "duplicate output role")
        retained[str(role)] = content
    if not {"stdout", "stderr"} <= set(retained):
        _error("step.output_missing", "stdout and stderr must be retained")
    return retained


def command_step_result(
    index: bytes,
    files: Mapping[str, bytes],
    *,
    step: str,
    argv_tail: Sequence[str] | None = None,
) -> dict[str, bytes]:
    """E5: exactly one passed ``steps/<step>`` node with verified output bytes."""

    value = _ledger(index)
    nodes = [node for node in value["nodes"] if node.get("path") == f"steps/{step}"]
    if len(value["nodes"]) != 1 or len(nodes) != 1:
        _error("step.node_mismatch", "the run is not exactly the reviewed step")
    node = nodes[0]
    if node.get("operation") != "release.step":
        _error("step.node_mismatch", "node is not a release step")
    _passed(node)
    if argv_tail is not None:
        argv = (node.get("pins") or {}).get("argv")
        if not isinstance(argv, list) or argv[1:] != list(argv_tail):
            _error("step.invocation_mismatch", "step ran another command")
    return _retained_outputs(node, files)


def wheel_smoke_result(
    index: bytes,
    files: Mapping[str, bytes],
    *,
    wheel_identity: str,
    step: str = "wheel-check",
) -> dict[str, object]:
    """E3: the smoke script's own final JSON result for the exact wheel."""

    outputs = command_step_result(index, files, step=step)
    lines = [line for line in outputs["stdout"].splitlines() if line.strip()]
    if not lines:
        _error("wheel.result_missing", "wheel smoke printed no result")
    try:
        result = json.loads(lines[-1])
    except (ValueError, UnicodeError) as exc:
        raise ReceiptEvidenceStepError(
            "wheel.result_missing", "final stdout line is not the JSON result"
        ) from exc
    if not isinstance(result, dict) or result.get("ok") is not True:
        _error("wheel.not_passing", "wheel smoke result is not ok")
    if not _DIGEST.fullmatch(wheel_identity) or result.get("wheel_identity") != (
        wheel_identity
    ):
        _error("wheel.identity_mismatch", "smoke result names another wheel")
    for key in ("wheel", "retained_manifest", "version"):
        if not isinstance(result.get(key), str) or not result[key]:
            _error("wheel.result_incomplete", f"wheel smoke result lacks {key}")
    return result


def release_gate_result(
    index: bytes, *, suite: str, gates: Sequence[str]
) -> tuple[str, ...]:
    """E4: one passed gate node per reviewed gate, in the reviewed order."""

    if not gates or len(set(gates)) != len(gates):
        _error("gate.requirement_invalid", "reviewed gates must be unique")
    value = _ledger(index)
    prefix = f"release/gate/{suite}/"
    nodes = [
        node
        for node in value["nodes"]
        if isinstance(node.get("path"), str) and node["path"].startswith(prefix)
    ]
    nodes.sort(key=lambda node: str(node.get("started_at")))
    ran = tuple(str(node["path"]).removeprefix(prefix) for node in nodes)
    if ran != tuple(gates):
        _error(
            "gate.set_mismatch",
            "gate nodes are not exactly the reviewed gates in order",
        )
    for node in nodes:
        if node.get("operation") != "release.gate.checkpoint":
            _error("gate.set_mismatch", "node is not a gate checkpoint")
        pins = node.get("pins") or {}
        if pins.get("gate") != str(node["path"]).removeprefix(prefix) or not pins.get(
            "pin"
        ):
            _error("gate.set_mismatch", "gate node pins")
        _passed(node)
    return ran


__all__ = [
    "LEDGER_SCHEMA",
    "ReceiptEvidenceStepError",
    "command_step_result",
    "release_gate_result",
    "wheel_smoke_result",
]

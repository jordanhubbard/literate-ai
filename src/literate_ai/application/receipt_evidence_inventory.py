"""Derive the release-required CI cells, jobs and typed steps at one exact head.

The inputs are the head's own workflow, the rows its CI profile selects for a
release ref, and the release policy's qualification. Nothing here is read from a
run's jobs or artifacts. Every step whose condition holds for a row is either given
an evidence type or listed as unbound; an unbound required step makes the inventory
incomplete, never silently dropped.
"""

from __future__ import annotations

import re
import shlex
from collections.abc import Mapping, Sequence
from dataclasses import dataclass

E1_UNITTEST = "unittest-report"
E2_JUNIT = "junit-xml"
E3_WHEEL = "wheel-smoke"
E4_RELEASE_GATE = "release-gate"
E5_COMMAND = "command-result"
E2_GUARD = "junit-guard"
SUPPORT = "provisioning"
UNBOUND = "unbound"
EVIDENCE_TYPES = frozenset(
    {
        E1_UNITTEST,
        E2_JUNIT,
        E2_GUARD,
        E3_WHEEL,
        E4_RELEASE_GATE,
        E5_COMMAND,
        SUPPORT,
        UNBOUND,
    }
)
# Provisioning steps prepare a runner; they attest no acceptance and are listed,
# never counted as evidence. Their failure still fails the job.
_PROVISIONING = (
    "Install ",
    "Stage ",
    "Preflight ",
    "Expose ",
    "Pin ",
    "Create an isolated",
    "Configure the ",
    "Require native ",
    "Detect, install",
    "Verify pinned uv",
)
_UNKNOWN = object()
_PLATFORMS = {"ubuntu": "linux", "macos": "macos", "windows": "windows"}
_SUPPORT_USES = (
    "actions/checkout",
    "actions/setup-",
    "actions/upload-artifact",
    "actions/download-artifact",
    "astral-sh/setup-uv",
    "bazel-contrib/setup-bazel",
    "erlef/setup-beam",
)


class ReceiptEvidenceInventoryError(ValueError):
    """The head's workflow cannot be read into an honest required inventory."""

    def __init__(self, code: str, message: str) -> None:
        self.code = code
        self.message = message
        super().__init__(message)


def _error(code: str, message: str) -> None:
    raise ReceiptEvidenceInventoryError(code, message)


@dataclass(frozen=True, slots=True)
class RequiredStep:
    """One required step instance and the evidence type it must produce."""

    job: str
    step: str
    evidence: str
    selector: str

    def to_dict(self) -> dict[str, str]:
        return {
            "job": self.job,
            "step": self.step,
            "evidence": self.evidence,
            "selector": self.selector,
        }


@dataclass(frozen=True, slots=True)
class ReleaseInventory:
    """Cells to required steps. ``complete`` is false while any step is unbound."""

    cells: tuple[tuple[str, tuple[RequiredStep, ...]], ...]

    @property
    def unbound(self) -> tuple[RequiredStep, ...]:
        return tuple(
            step
            for _, steps in self.cells
            for step in steps
            if step.evidence == UNBOUND
        )

    @property
    def complete(self) -> bool:
        return not self.unbound

    def to_dict(self) -> dict[str, object]:
        return {
            "cells": {cell: [s.to_dict() for s in steps] for cell, steps in self.cells},
            "complete": self.complete,
        }


# --- a minimal evaluator for the exact condition forms the workflow uses ---

_TOKEN = re.compile(
    r"\s*(\(|\)|&&|\|\||==|!=|'[^']*'|[A-Za-z_][A-Za-z0-9_.-]*\(\)|"
    r"[A-Za-z_][A-Za-z0-9_.-]*|-?\d+)"
)


def _tokens(expression: str) -> list[str]:
    tokens = []
    position = 0
    text = expression.strip()
    if text.startswith("${{") and text.endswith("}}"):
        text = text[3:-2]
    while position < len(text):
        match = _TOKEN.match(text, position)
        if match is None:
            if text[position:].strip() == "":
                break
            _error("inventory.condition_unsupported", f"cannot read condition: {text}")
        tokens.append(match.group(1))
        position = match.end()
    return tokens


def evaluate_condition(expression: object, context: Mapping[str, object]) -> bool:
    """Evaluate ``==``, ``!=``, ``&&``, ``||``, parentheses, literals and names.

    ``always()`` is true; ``failure()``/``cancelled()`` are false for a successful
    release run. Any other function or a missing name refuses rather than guesses.
    """

    if expression is None:
        return True
    if isinstance(expression, bool):
        return expression
    tokens = _tokens(str(expression))
    position = 0

    def value(token: str) -> object:
        if token.startswith("'"):
            return token[1:-1]
        if re.fullmatch(r"-?\d+", token):
            return int(token)
        if token in ("true", "false"):
            return token == "true"
        if token.endswith("()"):
            name = token[:-2]
            if name in ("always", "success"):
                return True
            if name in ("failure", "cancelled"):
                return False
            _error("inventory.condition_unsupported", f"function {name}")
        # Unknown names are three-valued: they decide nothing unless needed.
        return context.get(token, _UNKNOWN)

    def primary() -> object:
        nonlocal position
        token = tokens[position]
        position += 1
        if token == "(":
            result = disjunction()
            if tokens[position] != ")":
                _error("inventory.condition_unsupported", "unbalanced condition")
            position += 1
            return result
        left = value(token)
        if position < len(tokens) and tokens[position] in ("==", "!="):
            operator = tokens[position]
            right = value(tokens[position + 1])
            position += 2
            if left is _UNKNOWN or right is _UNKNOWN:
                return _UNKNOWN
            if isinstance(left, int) and isinstance(right, str):
                right = int(right) if right.lstrip("-").isdigit() else right
            if isinstance(right, int) and isinstance(left, str):
                left = int(left) if left.lstrip("-").isdigit() else left
            return (left == right) if operator == "==" else (left != right)
        return left

    def conjunction() -> object:
        nonlocal position
        result = primary()
        while position < len(tokens) and tokens[position] == "&&":
            position += 1
            right = primary()
            if result is False or right is False:
                result = False
            elif result is _UNKNOWN or right is _UNKNOWN:
                result = _UNKNOWN
            else:
                result = bool(result) and bool(right)
        return result

    def disjunction() -> object:
        nonlocal position
        result = conjunction()
        while position < len(tokens) and tokens[position] == "||":
            position += 1
            right = conjunction()
            if result is True or right is True:
                result = True
            elif result is _UNKNOWN or right is _UNKNOWN:
                result = _UNKNOWN
            else:
                result = bool(result) or bool(right)
        return result

    result = disjunction()
    if position != len(tokens):
        _error("inventory.condition_unsupported", "trailing condition tokens")
    if result is _UNKNOWN:
        _error(
            "inventory.condition_unsupported",
            f"condition depends on a run-time value: {expression}",
        )
    return bool(result)


def _platform(row: Mapping[str, object]) -> str:
    os_name = str(row.get("os", ""))
    for prefix, platform in _PLATFORMS.items():
        if os_name.startswith(prefix):
            return platform
    _error("inventory.platform_unknown", f"runner {os_name} has no platform")
    return ""


def _context(row: Mapping[str, object], platform: str) -> dict[str, object]:
    context: dict[str, object] = {
        f"matrix.{key}": value for key, value in row.items() if key != "steps"
    }
    for key in ("gates", "test_patterns", "worker_timeout", "group", "task"):
        context.setdefault(f"matrix.{key}", "")
    context["runner.os"] = {"linux": "Linux", "macos": "macOS", "windows": "Windows"}[
        platform
    ]
    return context


def _job_name(job: str, row: Mapping[str, object]) -> str:
    parts = [
        job,
        str(row.get("task", "")),
        str(row.get("os", "")),
        str(row.get("python", "")),
        str(row.get("otp", "")),
    ]
    if "group" in row:
        parts.append(f"g{row['group']}")
    return "/".join(part for part in parts if part)


def _classify(
    step: Mapping[str, object], row: Mapping[str, object]
) -> list[tuple[str, str]]:
    """Evidence type and selector for every requirement one step creates."""

    uses = str(step.get("uses") or "")
    if uses.startswith(_SUPPORT_USES):
        return []
    run = str(step.get("run") or "")
    name = str(step.get("name") or uses)
    if not run.strip():
        return []
    if name.startswith("Reject skipped or incomplete"):
        # The workflow's own exact count/no-skip assertion over the preceding
        # JUnit file; it is retained as that file's expectation.
        return [(E2_GUARD, name)]
    if name.startswith(_PROVISIONING):
        return [(SUPPORT, name)]
    if "make python-check" in run or "make validate" in run:
        patterns = str(row.get("test_patterns") or "")
        if "${patterns[" in run or "TEST_PATTERNS" in run:
            selected = shlex.split(patterns) or ["test*.py"]
        else:
            match = re.search(r"PYTHON_TEST_PATTERN='?\"?([^'\"\s]+)", run)
            selected = [match.group(1)] if match else ["test*.py"]
        result = [(E1_UNITTEST, pattern) for pattern in selected]
        if "make validate" in run:
            result.append((E5_COMMAND, "make validate (non-unittest gates)"))
        return result
    if "pytest" in run:
        files = re.findall(r"--junitxml=([^\s'\"]+)", run)
        if not files:
            return [(UNBOUND, f"{name}: pytest without --junitxml")]
        return [(E2_JUNIT, item) for item in files]
    if "wheel_smoke.py" in run or "make wheel-check" in run:
        return [(E3_WHEEL, name)]
    if "python -m unittest" in run:
        return [(UNBOUND, f"{name}: plain unittest writes no report")]
    if any(
        marker in run
        for marker in (
            "project validate",
            "make repository-layout-check",
            "make install",
            "make skills-check",
            "compileall",
            "ruff",
            "openspec",
            "documentation",
        )
    ):
        return [(E5_COMMAND, name)]
    return [(UNBOUND, f"{name}: no structured evidence")]


def derive_release_inventory(
    workflow: Mapping[str, object],
    selected_rows: Sequence[Mapping[str, object]],
    *,
    release_platforms: Sequence[str],
    release_actions: Sequence[Mapping[str, object]],
    full_qualification: bool,
) -> ReleaseInventory:
    """Required steps per release cell from the head's own workflow and profile.

    ``selected_rows`` are the rows the head's CI profile selects for a release ref
    (``scripts/select_ci_profile.select_matrix``); macOS qualification rows are read
    from the workflow's own include list when full qualification is selected.
    """

    jobs = workflow.get("jobs")
    if not isinstance(jobs, Mapping) or "checks" not in jobs:
        _error("inventory.workflow_invalid", "workflow has no checks job")
    instances: list[tuple[str, Mapping[str, object], Mapping[str, object]]] = [
        ("checks", row, jobs["checks"]) for row in selected_rows
    ]
    if full_qualification and "macos-qualification" in jobs:
        macos = jobs["macos-qualification"]
        include = macos.get("strategy", {}).get("matrix", {}).get("include")
        if not isinstance(include, list) or not include:
            _error("inventory.workflow_invalid", "macOS qualification has no rows")
        runs_on = str(macos.get("runs-on", "macos-latest"))
        for row in include:
            instances.append(("macos-qualification", {"os": runs_on, **row}, macos))
    cells: dict[str, list[RequiredStep]] = {name: [] for name in release_platforms}
    for job, row, spec in instances:
        platform = _platform(row)
        if platform not in cells:
            continue
        context = _context(row, platform)
        job_name = _job_name(job, row)
        for step in spec.get("steps", []):
            try:
                selected = evaluate_condition(step.get("if"), context)
            except ReceiptEvidenceInventoryError as exc:
                if "run-time value" not in exc.message:
                    raise
                # Whether this step runs is decided during the run; it cannot be
                # a silent omission, so it stays an explicit unbound requirement.
                cells[platform].append(
                    RequiredStep(
                        job_name,
                        str(step.get("name") or step.get("uses") or "step"),
                        UNBOUND,
                        f"run-time condition: {step.get('if')}",
                    )
                )
                continue
            if not selected:
                continue
            for evidence, selector in _classify(step, row):
                cells[platform].append(
                    RequiredStep(
                        job_name,
                        str(step.get("name") or step.get("uses") or "step"),
                        evidence,
                        selector,
                    )
                )
    for action in release_actions:
        for platform in release_platforms:
            argv = action.get("windows_argv") if platform == "windows" else None
            argv = argv or action.get("argv")
            cells[platform].append(
                RequiredStep(
                    f"release-action/{action.get('name')}/{platform}",
                    str(action.get("name")),
                    E4_RELEASE_GATE,
                    " ".join(str(item) for item in argv or ()),
                )
            )
    return ReleaseInventory(
        tuple((cell, tuple(steps)) for cell, steps in sorted(cells.items()))
    )


__all__ = [
    "E1_UNITTEST",
    "E2_GUARD",
    "E2_JUNIT",
    "E3_WHEEL",
    "E4_RELEASE_GATE",
    "E5_COMMAND",
    "EVIDENCE_TYPES",
    "SUPPORT",
    "UNBOUND",
    "ReceiptEvidenceInventoryError",
    "ReleaseInventory",
    "RequiredStep",
    "derive_release_inventory",
    "evaluate_condition",
]

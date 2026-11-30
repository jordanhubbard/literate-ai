"""Receipt-evidence steps for the protected workflow (inactive).

Subcommands:

``required``
    Print the release inventory derived from the head's own workflow, CI profile
    and release policy (read-only; always available).
``discover``
    In its own discovery job, write the runner's pre-execution selection for every
    pattern of every macOS-qualification row of one Python version, read from the
    workflow's include list (no matrix literal). Nothing executes a test.
``discover-pytest``
    In its own discovery job, write one pytest step's structured collection.
``collect``
    In the executing job, package one row's step reports and selections into the
    deterministic collector archive the signer admits.
``sign``
    Refuses: no reviewed signer is configured, so nothing is signed.

Every subcommand except ``required`` refuses unless ``LITAI_RECEIPT_EVIDENCE`` is
``enabled``; the workflow sets it only from ``vars.LITAI_RECEIPT_EVIDENCE``, which
is unset, so these steps do not run today.
"""

from __future__ import annotations

import argparse
import json
import os
import shlex
import subprocess
import sys
from collections.abc import Mapping, Sequence
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = ROOT / ".github" / "workflows" / "ci.yml"
MACOS_JOB = "macos-qualification"
ENABLED = "LITAI_RECEIPT_EVIDENCE"
START_DIRECTORY = "tests"
SUITE = "python-unittest"


class ReceiptEvidenceScriptError(RuntimeError):
    pass


def _require_enabled(environ: Mapping[str, str]) -> None:
    if environ.get(ENABLED) != "enabled":
        raise ReceiptEvidenceScriptError(
            f"receipt evidence is inactive: {ENABLED} is not 'enabled'"
        )


def _workflow(path: Path) -> dict:
    return yaml.safe_load(path.read_text(encoding="utf-8"))


def macos_rows(workflow: Mapping[str, object], python: str) -> list[dict]:
    """The workflow's own macOS-qualification rows for one Python version."""

    include = (
        workflow.get("jobs", {})
        .get(MACOS_JOB, {})
        .get("strategy", {})
        .get("matrix", {})
        .get("include")
    )
    if not isinstance(include, list) or not include:
        raise ReceiptEvidenceScriptError("workflow has no macOS qualification rows")
    rows = [dict(row) for row in include if str(row.get("python")) == python]
    if not rows:
        raise ReceiptEvidenceScriptError(f"no macOS rows for Python {python}")
    groups = [row.get("group") for row in rows]
    if len(set(groups)) != len(groups):
        raise ReceiptEvidenceScriptError("macOS groups repeat for one Python")
    return rows


def partition_steps(row: Mapping[str, object]) -> list[dict[str, str]]:
    """One step per pattern, named, invoked and reported as the workflow runs it.

    Index 0 writes the default report under ``OBJ_DIR``; later indexes write
    ``_build/python-test-report-<index>.json`` exactly as the partition step does.
    """

    patterns = shlex.split(str(row.get("test_patterns") or ""))
    if not patterns:
        raise ReceiptEvidenceScriptError("row selects no test patterns")
    group = row.get("group")
    steps = []
    for index, pattern in enumerate(patterns):
        steps.append(
            {
                "step": f"g{group}-p{index}",
                "pattern": pattern,
                "invocation": (
                    "make python-check PYTHON=python "
                    f"PYTHON_TEST_PATTERN={pattern} PYTHON_TEST_RELEASE_EVIDENCE=1"
                ),
                "report": (
                    "python-test-report.json"
                    if index == 0
                    else f"python-test-report-{index}.json"
                ),
            }
        )
    return steps


def _selection_bytes(pattern: str) -> bytes:
    from literate_ai.contracts.identity import canonical_json_bytes
    from literate_ai.test_checkpointing import unittest_selection

    return canonical_json_bytes(
        unittest_selection(ROOT, start_directory=START_DIRECTORY, pattern=pattern)
    )


def discover(args, environ) -> int:
    _require_enabled(environ)
    out = Path(args.out)
    (out / "selections").mkdir(parents=True, exist_ok=False)
    written = []
    for row in macos_rows(_workflow(Path(args.workflow)), args.python):
        for step in partition_steps(row):
            path = out / "selections" / f"{step['step']}.json"
            path.write_bytes(_selection_bytes(step["pattern"]))
            written.append(path.relative_to(out).as_posix())
    print(json.dumps({"python": args.python, "selections": written}))
    return 0


def discover_pytest(args, environ) -> int:
    _require_enabled(environ)
    junit = Path(args.junit).name
    out = Path(args.out) / "pytest-collections"
    out.mkdir(parents=True, exist_ok=True)
    record = out / f"{junit}.json"
    if record.exists():
        raise ReceiptEvidenceScriptError(f"collection for {junit} already written")
    command = [
        sys.executable,
        "-m",
        "pytest",
        "--collect-only",
        "-q",
        "-p",
        "literate_ai.adapters.pytest_selection_plugin",
        f"--receipt-selection-out={record}",
        *args.pytest_args,
    ]
    status = subprocess.run(command, cwd=ROOT, check=False).returncode
    from literate_ai.application.receipt_evidence_junit import (
        selection_from_collection,
    )

    # A failed or partial collection refuses here, not later.
    selection_from_collection(record.read_bytes())
    return status


def collect(args, environ) -> int:
    _require_enabled(environ)
    from literate_ai.application.receipt_evidence_matrix import (
        ReceiptEvidenceJobRequirement,
        ReceiptEvidenceManifest,
        ReceiptEvidenceStepRequirement,
        receipt_evidence_job_archive,
    )
    from literate_ai.contracts.identity import ContentIdentity

    rows = [
        row
        for row in macos_rows(_workflow(Path(args.workflow)), args.python)
        if str(row.get("group")) == args.group
    ]
    if len(rows) != 1:
        raise ReceiptEvidenceScriptError("exactly one row must match the group")
    reports: dict[str, bytes] = {}
    selections: dict[str, bytes] = {}
    requirements = []
    for step in partition_steps(rows[0]):
        report = (
            Path(args.obj_dir) / step["report"]
            if step["report"] == "python-test-report.json"
            else ROOT / "_build" / step["report"]
        )
        reports[step["step"]] = report.read_bytes()
        selection = _selection_bytes(step["pattern"])
        selections[step["step"]] = selection
        requirements.append(
            ReceiptEvidenceStepRequirement(
                step=step["step"],
                invocation=step["invocation"],
                suite=SUITE,
                start_directory=START_DIRECTORY,
                pattern=step["pattern"],
                authority_identity=ContentIdentity.parse_uri(
                    json.loads(selection)["authority"]
                ),
            )
        )
    requirement = ReceiptEvidenceJobRequirement(
        name=args.job,
        target=f"{MACOS_JOB}/{args.python}",
        steps=tuple(sorted(requirements, key=lambda item: item.step)),
    )
    manifest = ReceiptEvidenceManifest(
        repository=environ["GITHUB_REPOSITORY"],
        run_id=environ["GITHUB_RUN_ID"],
        run_attempt=environ["GITHUB_RUN_ATTEMPT"],
        head_sha=environ["GITHUB_SHA"],
        workflow_ref=environ["GITHUB_WORKFLOW_REF"],
        workflow_sha=environ["GITHUB_WORKFLOW_SHA"],
        required_jobs=(("macos", (requirement,)),),
        started_at=0,
        finished_at=0,
    )
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_bytes(
        receipt_evidence_job_archive(manifest, requirement, reports, selections)
    )
    print(json.dumps({"job": args.job, "steps": sorted(reports), "archive": str(out)}))
    return 0


def required(args, environ) -> int:
    import importlib.util

    from literate_ai.application.receipt_evidence_inventory import (
        derive_release_inventory,
    )

    spec = importlib.util.spec_from_file_location(
        "receipt_evidence_select_ci_profile", ROOT / "scripts" / "select_ci_profile.py"
    )
    selector = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(selector)
    release = json.loads(Path(args.release).read_text(encoding="utf-8"))
    inventory = derive_release_inventory(
        _workflow(Path(args.workflow)),
        selector.select_matrix("push", args.ref)["include"],
        release_platforms=release["qualification"]["ci"]["platforms"],
        release_actions=release["qualification"]["actions"],
        full_qualification=True,
    )
    print(json.dumps(inventory.to_dict(), indent=2, sort_keys=True))
    return 0 if inventory.complete or not args.require_complete else 1


def sign(args, environ) -> int:
    _require_enabled(environ)
    raise ReceiptEvidenceScriptError(
        "receipt evidence signing is inactive: no reviewed signer is configured"
    )


def parser() -> argparse.ArgumentParser:
    root = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    commands = root.add_subparsers(dest="command", required=True)
    item = commands.add_parser("required")
    item.add_argument("--workflow", default=str(WORKFLOW))
    item.add_argument("--release", default=str(ROOT / "literate.release.json"))
    item.add_argument("--ref", required=True)
    item.add_argument("--require-complete", action="store_true")
    item.set_defaults(handler=required)
    item = commands.add_parser("discover")
    item.add_argument("--workflow", default=str(WORKFLOW))
    item.add_argument("--python", required=True)
    item.add_argument("--out", required=True)
    item.set_defaults(handler=discover)
    item = commands.add_parser("discover-pytest")
    item.add_argument("--junit", required=True)
    item.add_argument("--out", required=True)
    item.add_argument("pytest_args", nargs=argparse.REMAINDER)
    item.set_defaults(handler=discover_pytest)
    item = commands.add_parser("collect")
    item.add_argument("--workflow", default=str(WORKFLOW))
    item.add_argument("--python", required=True)
    item.add_argument("--group", required=True)
    item.add_argument("--job", required=True)
    item.add_argument("--obj-dir", required=True)
    item.add_argument("--out", required=True)
    item.set_defaults(handler=collect)
    item = commands.add_parser("sign")
    item.set_defaults(handler=sign)
    return root


def main(argv: Sequence[str] | None = None, environ=None) -> int:
    args = parser().parse_args(argv)
    try:
        return args.handler(args, os.environ if environ is None else environ)
    except ReceiptEvidenceScriptError as exc:
        print(f"receipt-evidence: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())

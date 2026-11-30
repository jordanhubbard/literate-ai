"""Row 9 (TEST-CACHE-001) actual-measurement driver: metadata and reports only.

This is the orchestration driver for the row 9 baseline, cold, warm and
fresh-release measurement (track-row9/driver-plan.md, revision 2). In this
revision it implements only what needs no workload and no provider:

* ``plan`` binds a frozen, clean candidate, runs the repository's own CI
  profile classifier (``scripts/select_ci_profile.py``) with the given event,
  base and head, derives every required cell of the selected full PR scope and
  the owner-derived pipeline and test-policy identities, binds the reviewed
  host commands (cell, argv, timeout) into ``plan_identity``, and writes
  ``plan.json``. It uses read-only git plumbing only.
* ``run`` executes ONE role on the frozen candidate (plan §§1-5): a scratch
  git worktree (baseline its own; cold and warm the SAME tree at the same
  path; fresh-release its own), a fresh OBJ_DIR and session key, an isolated
  ``LITAI_CONFIG_DIR``/``LITAI_STATE_DIR`` (empty for baseline and
  fresh-release; a TEST development-evidence configuration for cold, reused
  unchanged by warm), the plan's OWN bound commands as owned process groups
  under one role budget (an expired budget spawns nothing; an interrupt kills
  and reaps the group; a reaped parent's observed end is recorded and only
  unobserved ends stay censored), one ambient evidence run, and fresh-release
  through ``qualify_release(..., observer=)`` in an owned child that sees
  only a read-only snapshot of the reviewed worker catalog and named CLI
  directories. Actual benchmark
  dispatch on the real repository is held for review; the run path is
  exercised only on fixtures. Its refusals
  (dirty tree, wrong head, ``PYTHON`` set, missing budget, stale OBJ_DIR, a
  foreign development-evidence configuration, unpublished interfaces) are
  checked and recorded.
* ``compare`` reads recorded run reports, requires one candidate and one plan,
  applies the completeness gate and embeds
  ``literate_ai.row9_measurement.compare_runs`` verbatim. It never computes a
  figure of its own.

It never imports a development-evidence, mediation or roadmap-unit module and
never dispatches CI, workers or a release.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import signal
import subprocess
import sys
import time
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path


def _bootstrap() -> None:
    root = Path(__file__).resolve().parents[1]
    sys.path.insert(0, str(root / "src"))


_bootstrap()

from literate_ai.contracts.identity import canonical_identity  # noqa: E402
from literate_ai.row9_measurement import (  # noqa: E402
    RUN_KINDS,
    InterventionLog,
    QualificationObserver,
    RunIdentity,
    compare_runs,
    measure_run,
)

SCHEMA = "literate-ai/row9-driver-report@1"
IDENTITY_LABEL = "owner-derived"
CLASSIFIER = "scripts/select_ci_profile.py"
CLASSIFIER_INPUTS = ("CI_EVENT", "CI_BASE_REF", "CI_BASE_SHA", "CI_HEAD_SHA")
CLASSIFIER_OUTPUTS = (
    "matrix",
    "freebsd_acl",
    "freebsd_sdk",
    "full_qualification",
    "schema_preflight",
)
# Sources whose bytes define the PR pipeline and its test policy (plan §6).
PIPELINE_SOURCES = (
    ".github/workflows/ci.yml",
    ".github/ci-matrix.json",
    "scripts/select_ci_profile.py",
    "Makefile",
    "scripts/litai_step.py",
    "scripts/run_checkpointed_gates.py",
)
TEST_POLICY_SOURCES = ("scripts/run_checkpointed_unittests.py", "Makefile")
CLASSIFIER_TIMEOUT_SECONDS = 60
PENDING = (
    "routing-contract (G): isolated development-evidence config root/env",
    "runner_id on ledger nodes (consumer/ledger)",
    "qualify_release observer hook (consumer/release)",
    "Makefile:340 $(STEP) for the roadmap subgate (shared)",
    "per-role CI job export (G provenance)",
)
_SHA = re.compile(r"[0-9a-f]{40}\Z")


class DriverRefusal(Exception):
    """A recorded refusal: exit 2, no figures."""

    def __init__(self, code: str, detail: str = "") -> None:
        super().__init__(f"{code}: {detail}" if detail else code)
        self.code = code
        self.detail = detail


# --- read-only git plumbing ------------------------------------------------------


def _git(repo: Path, *args: str) -> str:
    completed = subprocess.run(
        ("git", "-C", str(repo), *args),
        capture_output=True,
        timeout=60,
        check=False,
    )
    if completed.returncode:
        raise DriverRefusal(
            "git_failed", f"git {' '.join(args)}: {completed.stderr.decode()[:200]}"
        )
    return completed.stdout.decode("utf-8", "replace")


def require_frozen_clean(repo: Path, candidate: str, frozen_ref: str) -> None:
    """The tree is clean and its HEAD is exactly the frozen candidate."""

    if not isinstance(candidate, str) or not _SHA.fullmatch(candidate):
        raise DriverRefusal("candidate_invalid", "a full 40-hex commit is required")
    head = _git(repo, "rev-parse", "HEAD").strip()
    if head != candidate:
        raise DriverRefusal("head_mismatch", f"HEAD {head} != candidate {candidate}")
    frozen = _git(repo, "rev-parse", "--verify", f"{frozen_ref}^{{commit}}").strip()
    if frozen != candidate:
        raise DriverRefusal("not_frozen", f"{frozen_ref} is {frozen}")
    if _git(repo, "status", "--porcelain", "--untracked-files=all").strip():
        raise DriverRefusal("dirty_tree", "the candidate tree has changes")


def require_environment(environment: Mapping[str, str]) -> None:
    if "PYTHON" in environment:
        raise DriverRefusal("python_set", "PYTHON must stay unset")


# --- the CI profile classifier -----------------------------------------------------


def select_profile(
    repo: Path, *, event: str, base_ref: str, base_sha: str, head_sha: str
) -> dict[str, object]:
    """Run the repository's own classifier with bound inputs; parse its outputs."""

    inputs = {
        "CI_EVENT": event,
        "CI_BASE_REF": base_ref,
        "CI_BASE_SHA": base_sha,
        "CI_HEAD_SHA": head_sha,
    }
    environment = {
        key: value
        for key, value in os.environ.items()
        if key in {"PATH", "HOME", "LANG", "LC_ALL", "TMPDIR"}
    }
    environment.update(inputs)
    completed = subprocess.run(
        (sys.executable, CLASSIFIER),
        cwd=repo,
        env=environment,
        capture_output=True,
        timeout=CLASSIFIER_TIMEOUT_SECONDS,
        check=False,
    )
    if completed.returncode:
        raise DriverRefusal("classifier_failed", completed.stderr.decode()[:300])
    outputs: dict[str, object] = {}
    for line in completed.stdout.decode("utf-8").splitlines():
        key, sep, value = line.partition("=")
        if not sep:
            raise DriverRefusal("classifier_output", line[:200])
        outputs[key] = json.loads(value) if key == "matrix" else value == "true"
    missing = [key for key in CLASSIFIER_OUTPUTS if key not in outputs]
    if missing:
        raise DriverRefusal("classifier_output", f"missing {missing}")
    return {"inputs": inputs, "outputs": outputs}


# The activation facts a job condition may read, all bound EXPLICITLY (plan §2):
# the profile outputs, the planned ``needs.profile.result``, whether the run
# was cancelled, the event, the same-repository fact and named ``vars``. Any
# other name stays unknown and the condition is refused, never assumed true.
def _glob(pattern: str) -> re.Pattern[str]:
    """GitHub filter glob: ``**`` any characters, ``*`` any but ``/``, ``?`` one."""

    if pattern.startswith("!") or any(c in pattern for c in "[]{}+"):
        raise DriverRefusal("workflow_filter_unsupported", pattern)
    out = ""
    index = 0
    while index < len(pattern):
        if pattern.startswith("**", index):
            out += ".*"
            index += 2
        elif pattern[index] == "*":
            out += "[^/]*"
            index += 1
        elif pattern[index] == "?":
            out += "[^/]"
            index += 1
        else:
            out += re.escape(pattern[index])
            index += 1
    return re.compile(out + r"\Z")


def _pull_request_trigger(on: object) -> tuple[bool, dict]:
    """(triggered by pull_request, its filter mapping)."""

    if isinstance(on, str):
        return on == "pull_request", {}
    if isinstance(on, list):
        return "pull_request" in on, {}
    if isinstance(on, dict) and "pull_request" in on:
        value = on["pull_request"]
        if value is None:
            return True, {}
        if not isinstance(value, dict):
            raise DriverRefusal("workflow_trigger_unsupported", repr(value)[:80])
        unknown = set(value) - {"branches", "paths", "types"}
        if unknown:
            raise DriverRefusal("workflow_trigger_unsupported", sorted(unknown)[0])
        return True, value
    return False, {}


def _activated(
    filters: Mapping[str, object], base_branch: str, changed: Sequence[str]
) -> bool:
    branches = filters.get("branches")
    if branches is not None and not any(
        _glob(item).match(base_branch) for item in branches
    ):
        return False
    paths = filters.get("paths")
    if paths is not None:
        matchers = [_glob(item) for item in paths]
        return any(matcher.match(path) for path in changed for matcher in matchers)
    return True


def condition_context(
    outputs: Mapping[str, object], facts: Mapping[str, object]
) -> dict[str, object]:
    """The names a condition may read, from the bound facts only."""

    context: dict[str, object] = {}
    for key, value in outputs.items():
        rendered = (
            ("true" if value else "false")
            if isinstance(value, bool)
            else json.dumps(value, separators=(",", ":"))
        )
        context[f"needs.profile.outputs.{key}"] = rendered
    context["github.event_name"] = facts["event"]
    same = facts.get("same_repository")
    if same is not None:
        context["github.repository"] = "base-repository"
        context["github.event.pull_request.head.repo.full_name"] = (
            "base-repository" if same else "fork-repository"
        )
    for name, value in (facts.get("vars") or {}).items():
        context[f"vars.{name}"] = value
    return context


# The only status-check function a planned job condition may use. GitHub reads
# a condition without one as ``success() && <condition>``: every needed job
# must have succeeded. ``!cancelled()`` instead runs the job whatever its
# needs concluded, unless the run is cancelled (a bound fact).
_NOT_CANCELLED = re.compile(r"!\s*cancelled\(\)")


def _unwrap(text: str) -> str:
    text = text.strip()
    if text.startswith("${{") and text.endswith("}}"):
        text = text[3:-2].strip()
    return text


def _job_active(
    condition: object,
    context: Mapping[str, object],
    facts,
    *,
    needs: Sequence[str] = (),
    needs_results: Mapping[str, str] | None = None,
) -> bool:
    """Decide one job condition with the strict owner evaluator, or refuse.

    The real-head forms are a profile output or ``vars`` comparison, the
    event/same-repository facts, and
    ``!cancelled() && needs.profile.result == 'success' [&& ...]``.
    ``!cancelled()`` is decided only from the bound ``run_cancelled`` fact and
    replaced by its literal before the owner evaluator reads the rest; any
    other status function or negation is refused, never guessed.
    """

    results = dict(needs_results or {})
    text = None if condition is None else _unwrap(str(condition))
    status_checked = text is not None and bool(_NOT_CANCELLED.search(text))
    if not status_checked:
        # Implicit success(): every needed job must have a planned success.
        for need in needs:
            result = results.get(need)
            if result is None:
                raise DriverRefusal("fact_unbound", f"needs.{need}.result")
            if result != "success":
                return False
    if text is None:
        return True
    if status_checked:
        cancelled = facts.get("run_cancelled")
        if cancelled is not False:
            # The owner evaluator would read cancelled() as false; that is only
            # valid for a role whose run is bound as not cancelled.
            raise DriverRefusal("fact_unbound", f"run_cancelled: {text}")
        text = _NOT_CANCELLED.sub("true", text)
    if "!" in text.replace("!=", "") or re.search(r"[A-Za-z_]+\(\)", text):
        raise DriverRefusal("job_condition_unsupported", str(condition))
    from literate_ai.application.receipt_evidence_inventory import evaluate_condition

    scoped = dict(context)
    for need, result in results.items():
        scoped[f"needs.{need}.result"] = result
    try:
        return evaluate_condition(text, scoped)
    except Exception as exc:  # the owner refuses unknown names and syntax
        message = str(getattr(exc, "message", exc))
        code = (
            "fact_unbound"
            if "run-time value" in message
            else "job_condition_unsupported"
        )
        raise DriverRefusal(code, f"{condition}: {message}") from exc


def _job_needs(workflow: str, job_id: str, job: Mapping, jobs: Mapping) -> list[str]:
    needs = job.get("needs") or []
    if isinstance(needs, str):
        needs = [needs]
    if not isinstance(needs, list) or not all(isinstance(n, str) for n in needs):
        raise DriverRefusal("job_needs_unsupported", f"{workflow}/{job_id}")
    unknown = [need for need in needs if need not in jobs]
    if unknown:
        raise DriverRefusal("job_needs_unknown", f"{workflow}/{job_id}: {unknown[0]}")
    return list(needs)


def _resolve_jobs(
    workflow: str,
    jobs: Mapping[str, Mapping],
    context: Mapping[str, object],
    facts: Mapping[str, object],
) -> dict[str, dict[str, object]]:
    """Each job's planned activation, in ``needs`` order (plan resolution).

    A job's planned result is ``success`` when it is active and ``skipped``
    otherwise; a bound ``needs_results`` fact (e.g. the profile job's) wins.
    A cycle is refused.
    """

    bound = dict(facts.get("needs_results") or {})
    resolved: dict[str, dict[str, object]] = {}
    visiting: set[str] = set()

    def resolve(job_id: str) -> None:
        if job_id in resolved:
            return
        if job_id in visiting:
            raise DriverRefusal("job_needs_cycle", f"{workflow}/{job_id}")
        visiting.add(job_id)
        job = jobs[job_id]
        needs = _job_needs(workflow, job_id, job, jobs)
        for need in needs:
            resolve(need)
        results = {
            need: bound.get(need, resolved[need]["planned_result"]) for need in needs
        }
        active = _job_active(
            job.get("if"), context, facts, needs=needs, needs_results=results
        )
        resolved[job_id] = {
            "condition": job.get("if"),
            "needs": needs,
            "active": active,
            "planned_result": bound.get(job_id, "success" if active else "skipped"),
        }
        visiting.discard(job_id)

    for job_id in jobs:
        resolve(job_id)
    return {job_id: resolved[job_id] for job_id in jobs}


def _matrix_rows(matrix: object, outputs: Mapping[str, object]) -> list[dict]:
    if matrix == "${{ fromJSON(needs.profile.outputs.matrix) }}":
        return [dict(row) for row in outputs["matrix"].get("include", [])]
    if isinstance(matrix, dict) and set(matrix) == {"include"}:
        return [dict(row) for row in matrix["include"]]
    if (
        isinstance(matrix, dict)
        and matrix
        and "include" not in matrix
        and "exclude" not in matrix
        and all(isinstance(value, list) and value for value in matrix.values())
    ):
        rows = [{}]
        for axis, values in matrix.items():
            rows = [{**row, axis: value} for row in rows for value in values]
        return rows
    raise DriverRefusal("matrix_shape_unsupported", repr(matrix)[:80])


def _job_cells(
    workflow: str, job_id: str, job: Mapping, outputs: Mapping[str, object]
) -> list[str]:
    from literate_ai.application.receipt_evidence_pipeline import matrix_text

    matrix = (job.get("strategy") or {}).get("matrix")
    if matrix is None:
        return [f"{workflow}/{job_id}"]
    try:
        rows = _matrix_rows(matrix, outputs)
    except DriverRefusal as refusal:
        raise DriverRefusal(refusal.code, f"{workflow}/{job_id}") from refusal
    template = job.get("name")
    names = [
        matrix_text(str(template), row) if template else row.get("name") for row in rows
    ]
    if not names or any(not isinstance(name, str) or not name for name in names):
        raise DriverRefusal("matrix_row_unnamed", f"{workflow}/{job_id}")
    if len(set(names)) != len(names):
        raise DriverRefusal("matrix_row_duplicate", f"{workflow}/{job_id}")
    return [f"{workflow}/{job_id}:{name}" for name in names]


def required_cells(
    repo: Path,
    profile: Mapping[str, object],
    *,
    changed_paths: Sequence[str],
    base_branch: str,
    facts: Mapping[str, object],
) -> dict[str, object]:
    """Every job and matrix cell the pull request's workflows require (plan §2).

    Every ``.github/workflows`` file triggered by ``pull_request`` is evaluated:
    its branch/path filters against the bound base branch and changed paths,
    every job condition by the strict owner evaluator over the bound facts
    (``condition_context``), and every matrix expanded to its rows (the profile
    matrix, a static include list or plain axes), each cell named by the job's
    rendered name. An unsupported trigger, condition, fact or matrix shape is
    refused, never guessed.
    """

    import yaml

    outputs = profile["outputs"]
    context = condition_context(outputs, facts)
    cells: list[str] = []
    activation: dict[str, object] = {}
    for path in sorted((repo / ".github" / "workflows").glob("*.yml")):
        document = yaml.safe_load(path.read_text(encoding="utf-8"))
        on = document.get(True, document.get("on"))
        triggered, filters = _pull_request_trigger(on)
        name = path.name
        if not triggered:
            continue
        active = _activated(filters, base_branch, changed_paths)
        activation[name] = {"filters": filters, "active": active, "jobs": {}}
        if not active:
            continue
        jobs = document.get("jobs") or {}
        resolved = _resolve_jobs(name, jobs, context, facts)
        activation[name]["jobs"] = resolved
        for job_id, job in jobs.items():
            if resolved[job_id]["active"]:
                cells.extend(_job_cells(name, job_id, job, outputs))
    if len(set(cells)) != len(cells):
        raise DriverRefusal("cell_duplicate")
    return {"cells": tuple(sorted(cells)), "activation": activation}


# --- owner-derived identities --------------------------------------------------------


def _source_digests(repo: Path, paths: Sequence[str]) -> dict[str, str]:
    digests = {}
    for path in paths:
        try:
            data = (repo / path).read_bytes()
        except OSError as exc:
            raise DriverRefusal("source_missing", path) from exc
        digests[path] = "sha256:" + hashlib.sha256(data).hexdigest()
    return digests


def plan_identity_input(
    cells: Sequence[str], commands: Sequence[Mapping[str, object]]
) -> dict[str, object]:
    """The executed plan: the required cells AND the reviewed host commands.

    Every command's cell, exact argv and timeout is bound, so a run whose
    commands differ from the planned ones can never carry this identity.
    """

    return {
        "schema": "literate-ai/row9-plan@2",
        "cells": list(cells),
        "commands": [
            {
                "cell": item["cell"],
                "argv": list(item["argv"]),
                "timeout_seconds": item["timeout_seconds"],
            }
            for item in commands
        ],
    }


def derive_identities(
    repo: Path,
    profile: Mapping[str, object],
    cells: Sequence[str],
    commands: Sequence[Mapping[str, object]] = (),
) -> dict[str, object]:
    """Pipeline, test-policy, scope and plan identities, labelled owner-derived."""

    pipeline_sources = _source_digests(repo, PIPELINE_SOURCES)
    test_sources = _source_digests(repo, TEST_POLICY_SOURCES)
    tests_tree = _git(repo, "rev-parse", "HEAD:tests").strip()
    rows = profile["outputs"]["matrix"].get("include", [])
    patterns = sorted(
        (row["name"], row.get("test_patterns")) for row in rows if "name" in row
    )
    pipeline = {
        "schema": "literate-ai/row9-pipeline@1",
        "label": IDENTITY_LABEL,
        "classifier": profile,
        "sources": pipeline_sources,
    }
    test_policy = {
        "schema": "literate-ai/row9-test-policy@1",
        "label": IDENTITY_LABEL,
        "sources": test_sources,
        "tests_tree": tests_tree,
        "patterns": [list(item) for item in patterns],
    }
    scope = {"schema": "literate-ai/row9-scope@1", "scope": "full-pr"}
    plan = plan_identity_input(cells, commands)
    return {
        "label": IDENTITY_LABEL,
        "pipeline_identity": canonical_identity(pipeline).uri,
        "test_policy_identity": canonical_identity(test_policy).uri,
        "scope_identity": canonical_identity(scope).uri,
        "plan_identity": canonical_identity(plan).uri,
        "inputs": {
            "pipeline": pipeline,
            "test_policy": test_policy,
            "scope": scope,
            "plan": plan,
        },
    }


def run_identity(plan: Mapping[str, object], role: str) -> RunIdentity:
    identities = plan["identities"]
    return RunIdentity(
        role=role,
        candidate_head=plan["candidate"],
        pipeline_identity=identities["pipeline_identity"],
        test_policy_identity=identities["test_policy_identity"],
        scope_identity=identities["scope_identity"],
        cells=tuple(plan["cells"]),
        plan_identity=identities["plan_identity"],
    )


def build_plan(
    repo: Path,
    *,
    candidate: str,
    frozen_ref: str,
    event: str,
    base_ref: str,
    base_sha: str,
    same_repository: bool = True,
    release_plan_identity: str | None = None,
    variables: Mapping[str, str] | None = None,
    commands: Sequence[Mapping[str, object]] = (),
) -> dict[str, object]:
    require_environment(os.environ)
    if release_plan_identity is not None and not re.fullmatch(
        r"sha256:[0-9a-f]{64}", release_plan_identity
    ):
        raise DriverRefusal("release_plan_invalid", release_plan_identity[:80])
    require_frozen_clean(repo, candidate, frozen_ref)
    profile = select_profile(
        repo, event=event, base_ref=base_ref, base_sha=base_sha, head_sha=candidate
    )
    merge_base = _git(repo, "merge-base", base_sha, candidate).strip()
    changed = tuple(
        item
        for item in _git(
            repo, "diff", "--no-renames", "--name-only", merge_base, candidate
        ).splitlines()
        if item
    )
    # Planned activation facts; each role's own run must match them (§2).
    facts = {
        "event": event,
        "same_repository": same_repository,
        "run_cancelled": False,
        "needs_results": {"profile": "success"},
        "vars": dict(variables or {}),
    }
    selected = required_cells(
        repo,
        profile,
        changed_paths=changed,
        base_branch=base_ref.removeprefix("refs/heads/"),
        facts=facts,
    )
    cells = selected["cells"]
    checked = _host_commands({"cells": cells}, commands)
    return {
        "schema": SCHEMA,
        "document": "plan",
        "candidate": candidate,
        "frozen_ref": frozen_ref,
        "profile": profile,
        "changed_paths": list(changed),
        "facts": facts,
        "activation": selected["activation"],
        "cells": list(cells),
        "commands": checked,
        "identities": derive_identities(repo, profile, cells, checked),
        # The fresh-release role is bound to its OWN expected release plan
        # and the same candidate, never to the PR cells (plan §4).
        "release": {
            "plan_identity": release_plan_identity,
            "status": "bound" if release_plan_identity else "unbound",
        },
        "pending": list(PENDING),
    }


# --- completeness and run reports ---------------------------------------------------


def completeness(
    cells: Sequence[str],
    local_results: Mapping[str, object],
    ci_jobs: Sequence[Mapping[str, object]],
    *,
    candidate: str,
) -> dict[str, object]:
    """Every required cell has a result from THIS role's own work (plan §2)."""

    foreign = [job.get("name") for job in ci_jobs if job.get("head_sha") != candidate]
    if foreign:
        return {
            "status": "INCOMPLETE",
            "missing": sorted(cells),
            "reasons": [f"ci_job_foreign_head:{name}" for name in foreign],
        }
    covered = set(local_results)
    covered.update(
        str(job.get("cell"))
        for job in ci_jobs
        if job.get("conclusion") is not None and job.get("cell")
    )
    missing = sorted(set(cells) - covered)
    return {
        "status": "COMPLETE" if not missing else "INCOMPLETE",
        "missing": missing,
        "reasons": [f"missing_cell:{cell}" for cell in missing],
    }


def require_run_preconditions(
    *,
    role: str,
    budget_seconds: float | None,
    obj_dir: Path,
    evidence_config: Path | None,
    isolated_root: Path | None,
    environment: Mapping[str, str],
) -> None:
    """Every refusal ``run`` checks before any workload (plan §7)."""

    if role not in RUN_KINDS:
        raise DriverRefusal("role_unknown", role)
    require_environment(environment)
    if budget_seconds is None or budget_seconds <= 0:
        raise DriverRefusal("budget_missing", "a positive --budget-seconds is required")
    if obj_dir.exists():
        raise DriverRefusal("obj_dir_exists", str(obj_dir))
    if evidence_config is not None:
        if role in {"baseline", "fresh-release"}:
            raise DriverRefusal(f"{role}_configured", "this role has no treatment")
        if isolated_root is None or not _inside(evidence_config, isolated_root):
            raise DriverRefusal(
                "foreign_evidence_config",
                "only the driver's isolated TEST configuration is accepted",
            )


def _inside(path: Path, root: Path) -> bool:
    try:
        Path(os.path.realpath(path)).relative_to(Path(os.path.realpath(root)))
    except ValueError:
        return False
    return True


def refusal_report(
    role: str, candidate: str | None, refusal: DriverRefusal
) -> dict[str, object]:
    return {
        "schema": SCHEMA,
        "document": "run",
        "role": role,
        "candidate": candidate,
        "treatment": None,
        "measurement": None,
        "completeness": {"status": "INCOMPLETE", "missing": [], "reasons": []},
        "refusal": {"code": refusal.code, "detail": refusal.detail},
        "pending": list(PENDING),
    }


# --- running one role -----------------------------------------------------------

KILL_GRACE_SECONDS = 5.0
DEFAULT_RELEASE_ENTRY = "literate_ai.project_releases:qualify_release"
PASSED_ENVIRONMENT = ("PATH", "HOME", "LANG", "LC_ALL", "TMPDIR", "USER", "LOGNAME")
# The fresh-release child: it runs the real qualification entry with a
# record-only observer that implements the published protocol (route 1) and
# writes what it saw. It never decides anything.
_RELEASE_CHILD = r"""
import importlib, json, os, sys, traceback
from pathlib import Path
entry, project, output, record = sys.argv[1:5]
module, _, name = entry.partition(":")
function = getattr(importlib.import_module(module), name)
seen = {"plan": None, "gates": [], "complete": None, "error": None,
        "observer_errors": []}
def save():
    # After EVERY callback, atomically: a child killed at the budget still
    # leaves what it observed (and no completion).
    partial = Path(record + ".partial")
    partial.write_text(json.dumps(seen, default=str))
    os.replace(partial, record)
class Observer:
    def on_plan(self, plan):
        seen["plan"] = plan.to_dict()
        save()
    def on_gate(self, **gate):
        seen["gates"].append(gate)
        save()
    def on_complete(self, *, outcome, observer_errors):
        seen["complete"] = {
            "outcome": outcome, "observer_errors": list(observer_errors)
        }
        save()
observer = Observer()
try:
    function(Path(project), output=Path(output), observer=observer)
except BaseException as exc:
    seen["error"] = type(exc).__name__ + ": " + str(exc)[:400]
seen["observer_errors"] = [
    dict(item) for item in getattr(observer, "qualification_observer_errors", ())
]
save()
sys.exit(0 if seen["error"] is None else 1)
"""


def _now() -> str:
    return datetime.now(UTC).isoformat(timespec="milliseconds")


def _private_directory(path: Path) -> Path:
    path.mkdir(mode=0o700, parents=True)
    path.chmod(0o700)
    return path


def _base_environment(extra: Mapping[str, str]) -> dict[str, str]:
    environment = {
        key: os.environ[key] for key in PASSED_ENVIRONMENT if key in os.environ
    }
    environment.update(extra)
    environment.pop("PYTHON", None)
    return environment


def _group_alive(pgid: int) -> bool:
    """Whether any process (zombies included) is still in the owned group."""

    try:
        os.killpg(pgid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def _await_group_exit(pgid: int, seconds: float) -> bool:
    deadline = time.monotonic() + seconds
    while _group_alive(pgid):
        if time.monotonic() >= deadline:
            return False
        time.sleep(0.05)
    return True


def _clean_group(process: subprocess.Popen) -> dict[str, object]:
    """End the WHOLE owned process group, leader or no leader (plan §5).

    The group id is the leader's pid (``start_new_session``). Whether or not the
    leader has already exited and been reaped, every remaining member gets
    SIGTERM, a bounded grace, then the repository's canonical tree kill
    (``adapters._processes.terminate_process_tree``: SIGKILL to the group).
    The leader is reaped, and the group is verified empty with
    ``killpg(pgid, 0)`` -> ESRCH. This is cleanup after the deadline, never
    extra budget; the leader's observed exit is not changed.
    """

    from literate_ai.adapters._processes import terminate_process_tree

    pgid = process.pid
    signals: list[str] = []
    if process.returncode is not None and not _group_alive(pgid):
        return {"signals": signals, "group_empty": True}
    try:
        os.killpg(pgid, signal.SIGTERM)
        signals.append("SIGTERM")
    except (ProcessLookupError, PermissionError):
        pass
    deadline = time.monotonic() + KILL_GRACE_SECONDS
    if process.returncode is None:
        try:
            process.wait(timeout=KILL_GRACE_SECONDS)
        except subprocess.TimeoutExpired:
            pass
    if not _await_group_exit(pgid, max(0.0, deadline - time.monotonic())):
        terminate_process_tree(process, platform_name="posix")
        signals.append("SIGKILL")
    if process.returncode is None:
        try:
            process.wait(timeout=KILL_GRACE_SECONDS)
        except subprocess.TimeoutExpired:
            pass
    return {
        "signals": signals,
        "group_empty": _await_group_exit(pgid, KILL_GRACE_SECONDS),
    }


def run_owned(
    argv: Sequence[str],
    *,
    cwd: Path,
    environment: Mapping[str, str],
    timeout_seconds: float,
    log: Path,
) -> dict[str, object]:
    """One owned process group: its real exit, or a kill at the deadline.

    An expired budget is refused BEFORE anything is spawned. After the leader
    ends, by itself or at the deadline, the WHOLE group is cleaned up
    (``_clean_group``): a descendant that ignores SIGTERM or outlives its
    leader is killed and the group verified empty. Any interruption while
    waiting (``KeyboardInterrupt``, ``SystemExit``, an error) cleans up the same
    way before it propagates, and the log handle is always released, so no
    owned child outlives the driver. The leader's observed exit (code or
    negative signal) is recorded as is, with the cleanup in ``group_cleanup``.
    """

    if not timeout_seconds > 0:
        raise DriverRefusal("budget_expired", "no budget remains to spawn a child")
    log.parent.mkdir(parents=True, exist_ok=True)
    handle = log.open("wb")
    process = None
    cleaned = False
    try:
        process = subprocess.Popen(
            list(argv),
            cwd=cwd,
            env=dict(environment),
            stdin=subprocess.DEVNULL,
            stdout=handle,
            stderr=subprocess.STDOUT,
            start_new_session=True,
        )
        try:
            process.wait(timeout=timeout_seconds)
            timed_out = False
        except subprocess.TimeoutExpired:
            timed_out = True
        # The leader's end before any cleanup signal: a normal exit keeps its
        # code; at the deadline the cleanup's signal ends it.
        cleanup = _clean_group(process)
        cleaned = True
        return {
            "exit": process.returncode,
            "timed_out": timed_out,
            "group_cleanup": cleanup,
        }
    finally:
        try:
            if process is not None and not cleaned:
                _clean_group(process)
        finally:
            handle.close()


def prepare_tree(
    repo: Path, tree: Path, candidate: str, frozen_ref: str, *, create: bool
):
    """The role's scratch worktree: created fresh, or the existing same tree."""

    if create:
        if tree.exists():
            raise DriverRefusal("tree_exists", str(tree))
        _git(repo, "worktree", "add", "--detach", str(tree), candidate)
    elif not tree.is_dir():
        raise DriverRefusal("tree_missing", f"{tree}: warm needs cold's tree")
    require_frozen_clean(tree, candidate, frozen_ref)


def _file_digest(path: Path) -> str:
    return "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest()


def prepare_treatment(role: str, scratch: Path, builder) -> dict[str, object]:
    """The isolated config/state roots and the TEST treatment (plan §1)."""

    if role in {"baseline", "fresh-release"}:
        root = _private_directory(scratch / f"config-{role}")
        config = _private_directory(root / "config")
        state = _private_directory(root / "state")
        return {"config_root": config, "state_root": state, "treatment": None}
    root = scratch / "treatment"
    record = root / "treatment.json"
    if role == "cold":
        if root.exists():
            raise DriverRefusal("treatment_exists", str(root))
        if builder is None:
            raise DriverRefusal(
                "treatment_builder_missing", "cold needs a TEST builder"
            )
        _private_directory(root)
        config = _private_directory(root / "config")
        state = _private_directory(root / "state")
        path = Path(builder(config_root=config, state_root=state))
        if not _inside(path, root) or path.name != "development-evidence.json":
            raise DriverRefusal("foreign_evidence_config", str(path))
        treatment = {
            "kind": "test-development-evidence",
            "config_path": str(path),
            "config_identity": _file_digest(path),
            "config_root": str(config),
            "state_root": str(state),
        }
        record.write_text(json.dumps(treatment, sort_keys=True))
    else:
        if not record.is_file():
            raise DriverRefusal("treatment_missing", "warm needs cold's treatment")
        treatment = json.loads(record.read_text())
        if _file_digest(Path(treatment["config_path"])) != treatment["config_identity"]:
            raise DriverRefusal("treatment_changed", treatment["config_path"])
    return {
        "config_root": Path(treatment["config_root"]),
        "state_root": Path(treatment["state_root"]),
        "treatment": treatment,
    }


def _host_commands(plan: Mapping[str, object], commands) -> list[dict[str, object]]:
    cells = set(plan["cells"])
    checked = []
    for item in commands:
        argv = item.get("argv")
        if item.get("cell") not in cells:
            raise DriverRefusal("command_cell_unplanned", str(item.get("cell")))
        if (
            not isinstance(argv, list)
            or not argv
            or not all(isinstance(part, str) for part in argv)
        ):
            raise DriverRefusal("command_invalid", str(item.get("cell")))
        timeout = item.get("timeout_seconds")
        if not isinstance(timeout, (int, float)) or timeout <= 0:
            raise DriverRefusal("command_timeout_missing", str(item.get("cell")))
        checked.append(
            {"cell": item["cell"], "argv": list(argv), "timeout_seconds": timeout}
        )
    if len({item["cell"] for item in checked}) != len(checked):
        raise DriverRefusal("command_cell_duplicate")
    return checked


def planned_commands(
    plan: Mapping[str, object], commands=None
) -> list[dict[str, object]]:
    """The plan's own bound commands; a run may never substitute others.

    The plan's ``plan_identity`` must be the identity of its cells and
    commands, so an edited ``plan.json`` is refused, and commands given to
    ``run`` must be exactly the planned ones.
    """

    planned = _host_commands(plan, plan.get("commands") or ())
    expected = canonical_identity(plan_identity_input(plan["cells"], planned)).uri
    if plan["identities"]["plan_identity"] != expected:
        raise DriverRefusal("plan_identity_mismatch", "cells or commands changed")
    if commands is not None and _host_commands(plan, commands) != planned:
        raise DriverRefusal("command_plan_mismatch", "commands differ from the plan")
    return planned


def _role_jobs(jobs, *, plan, started_at: str) -> list[dict[str, object]]:
    """CI jobs of THIS role's own run: the candidate, planned cells, after start."""

    start = datetime.fromisoformat(started_at)
    planned = (plan.get("facts") or {}).get("needs_results") or {}
    checked = []
    for job in jobs:
        if job.get("cell") == "ci.yml/profile" and planned.get("profile") not in (
            None,
            job.get("conclusion"),
        ):
            raise DriverRefusal("fact_mismatch", "needs.profile.result")
        if job.get("head_sha") != plan["candidate"]:
            raise DriverRefusal("ci_job_foreign_head", str(job.get("name")))
        if job.get("cell") not in set(plan["cells"]):
            raise DriverRefusal("ci_job_cell_unplanned", str(job.get("cell")))
        begun = job.get("started_at")
        if (
            not isinstance(begun, str)
            or datetime.fromisoformat(begun.replace("Z", "+00:00")) < start
        ):
            raise DriverRefusal("ci_job_predates_role", str(job.get("name")))
        checked.append(dict(job))
    return checked


def _interventions():
    from literate_ai.intervention_points import (
        INTERVENTION_POINTS,
        WIRED_INTERVENTION_POINTS,
        recording_interventions,
    )

    log = InterventionLog(INTERVENTION_POINTS, wired=WIRED_INTERVENTION_POINTS)
    return log, recording_interventions(log)


def _open_run(tree: Path, obj_dir: Path):
    from literate_ai.evidence_ledger import open_run

    previous = os.environ.get("OBJ_DIR")
    os.environ["OBJ_DIR"] = str(obj_dir)
    try:
        run = open_run(tree, operation="row9.measure")
    finally:
        if previous is None:
            os.environ.pop("OBJ_DIR", None)
        else:
            os.environ["OBJ_DIR"] = previous
    if run is None:
        raise DriverRefusal("ledger_unavailable", str(tree))
    return run


_LIVE_SELECTION_KEYS = ("coding_cli", "model")


def _owner_selection(**arguments) -> dict[str, str] | None:
    """The live-test pair exactly as the release owner resolves it
    (``_remote_live_gate_overlay``: environment pins ignored, opencode
    required); only the two values are kept."""

    from literate_ai.adapters.live_test_selection import (
        try_resolve_live_test_selection,
    )

    selection = try_resolve_live_test_selection(
        ignore_environment_pins=True, require_opencode=True, **arguments
    )
    if selection is None:
        return None
    return {"coding_cli": selection.coding_cli, "model": selection.model}


def operator_live_selection(repo: Path) -> dict[str, str] | None:
    """The approved selection, read-only, from the operator's own context."""

    return _owner_selection(project_root=repo)


def release_visibility(
    root: Path,
    *,
    worker_config: Path | None,
    cli_directories: Sequence[Path] = (),
    live_selection: Mapping[str, str] | None = None,
) -> dict[str, object]:
    """Scoped, read-only worker, CLI and selection visibility (plan §4).

    The release child keeps its own empty config root. The ONLY operator
    inputs it sees are:

    * the reviewed worker catalog, as a read-only snapshot
      (``LITAI_WORKER_CONFIG``, the owner's override) with its digest;
    * the approved live-test selection, as a closed, non-secret
      ``{"coding_cli", "model"}`` snapshot through the owner's existing
      ``LITAI_TEST_CONFIG`` override, with its digest. No other key (so no
      development reuse) and no credential is copied;
    * the named CLI directories, first on ``PATH``.

    The config root is then made read-only. Nothing else of the operator
    configuration is read, pointed at or changed.
    """

    environment: dict[str, str] = {}
    record: dict[str, object] = {
        "worker_config": None,
        "live_selection": None,
        "cli_directories": [],
    }
    if worker_config is not None:
        source = Path(worker_config)
        if not source.is_file():
            raise DriverRefusal("release_worker_config_missing", str(source))
        snapshot = root / "workers.json"
        snapshot.write_bytes(source.read_bytes())
        snapshot.chmod(0o400)
        environment["LITAI_WORKER_CONFIG"] = str(snapshot)
        record["worker_config"] = {
            "source": str(source),
            "snapshot": str(snapshot),
            "identity": _file_digest(snapshot),
        }
    if live_selection is not None:
        if set(live_selection) != set(_LIVE_SELECTION_KEYS) or not all(
            isinstance(live_selection[key], str) and live_selection[key].strip()
            for key in _LIVE_SELECTION_KEYS
        ):
            raise DriverRefusal(
                "release_selection_invalid", "exactly coding_cli and model"
            )
        snapshot = root / "test-selection.json"
        snapshot.write_text(
            json.dumps(
                {key: live_selection[key] for key in _LIVE_SELECTION_KEYS},
                sort_keys=True,
            )
        )
        snapshot.chmod(0o400)
        environment["LITAI_TEST_CONFIG"] = str(snapshot)
        record["live_selection"] = {
            **{key: live_selection[key] for key in _LIVE_SELECTION_KEYS},
            "snapshot": str(snapshot),
            "identity": _file_digest(snapshot),
        }
    directories = []
    for directory in cli_directories:
        resolved = Path(os.path.realpath(directory))
        if not resolved.is_dir():
            raise DriverRefusal("release_cli_missing", str(directory))
        directories.append(str(resolved))
    if directories:
        environment["PATH"] = os.pathsep.join(
            [*directories, os.environ.get("PATH", "")]
        )
    record["cli_directories"] = directories
    root.chmod(0o500)
    return {"environment": environment, "record": record}


def run_role(
    *,
    repo: Path,
    plan: Mapping[str, object],
    role: str,
    scratch: Path,
    out: Path,
    budget_seconds: float,
    commands=None,
    ci_jobs=(),
    treatment_builder=None,
    release_entry: str = DEFAULT_RELEASE_ENTRY,
    release_pythonpath: Sequence[str] = (),
    release_worker_config: Path | None = None,
    release_cli_directories: Sequence[Path] = (),
    release_live_selection: Mapping[str, str] | None = None,
) -> dict[str, object]:
    """Execute one role and assemble its report (plan §§1-5, 8)."""

    nonce = os.urandom(4).hex()
    obj_dir = scratch / f"obj-{role}-{nonce}"
    require_run_preconditions(
        role=role,
        budget_seconds=budget_seconds,
        obj_dir=obj_dir,
        evidence_config=None,
        isolated_root=None,
        environment=os.environ,
    )
    deadline = time.monotonic() + budget_seconds
    host_commands = [] if role == "fresh-release" else planned_commands(plan, commands)
    tree = (
        scratch
        / {
            "baseline": "tree-baseline",
            "cold": "tree-treated",
            "warm": "tree-treated",
            "fresh-release": "tree-fresh",
        }[role]
    )
    prepare_tree(
        repo, tree, plan["candidate"], plan["frozen_ref"], create=role != "warm"
    )
    roots = prepare_treatment(role, scratch, treatment_builder)
    visibility = None
    if role == "fresh-release":
        visibility = release_visibility(
            roots["config_root"],
            worker_config=release_worker_config,
            cli_directories=release_cli_directories,
            live_selection=release_live_selection,
        )
    obj_dir.mkdir(mode=0o700)
    environment = _base_environment(
        {
            "OBJ_DIR": str(obj_dir),
            "LITAI_SESSION_KEY": f"row9-{role}-{nonce}",
            "LITAI_CONFIG_DIR": str(roots["config_root"]),
            "LITAI_STATE_DIR": str(roots["state_root"]),
            **(visibility["environment"] if visibility else {}),
        }
    )
    if visibility is not None:
        # The REAL owner resolver, in the child's own isolated environment,
        # must select exactly the approved pair. Without one the release
        # owner would refuse (release.live_selection_unavailable), so the
        # role is refused before anything is spawned.
        try:
            resolved = _owner_selection(environment=environment, project_root=tree)
        except Exception as exc:  # the owner's own refusal, recorded
            raise DriverRefusal("release_selection_invalid", str(exc)[:200]) from exc
        expected = visibility["record"]["live_selection"]
        if resolved is None:
            raise DriverRefusal(
                "release_selection_unconfigured",
                "no approved coding CLI/model resolves under isolation",
            )
        if expected is None or any(
            resolved[key] != expected[key] for key in _LIVE_SELECTION_KEYS
        ):
            raise DriverRefusal("release_selection_mismatch", str(resolved))
        visibility["record"]["resolved_selection"] = resolved
    started_at = _now()
    run = _open_run(tree, obj_dir)
    log, recording = _interventions()
    results: dict[str, object] = {}
    exits: list[dict[str, object]] = []
    budget_exceeded = False
    release: dict[str, object] | None = None
    state = "failed"
    try:
        with recording as active:
            if role == "fresh-release":
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    # An expired budget refuses before anything is spawned.
                    budget_exceeded = True
                else:
                    record = out / "logs" / f"{role}-{nonce}-observer.json"
                    record.parent.mkdir(parents=True, exist_ok=True)
                    child_environment = run.child_environment("", environment)
                    child_environment.pop("LITAI_EVIDENCE_PARENT", None)
                    child_environment["PYTHONPATH"] = os.pathsep.join(
                        [*release_pythonpath, str(tree / "src")]
                    )
                    outcome = run_owned(
                        (
                            sys.executable,
                            "-c",
                            _RELEASE_CHILD,
                            release_entry,
                            str(tree),
                            str(out / "release-output"),
                            str(record),
                        ),
                        cwd=tree,
                        environment=child_environment,
                        timeout_seconds=remaining,
                        log=out / "logs" / f"{role}-qualify.log",
                    )
                    budget_exceeded = bool(outcome["timed_out"])
                    exits.append({"cell": "release", **outcome})
                    if record.is_file():
                        release = json.loads(record.read_text())
            else:
                for item in host_commands:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        # Refused before spawn: the cell stays missing.
                        budget_exceeded = True
                        break
                    with run.node(item["cell"], operation="release.step") as node:
                        node_environment = run.child_environment(
                            getattr(node, "node_id", ""), environment
                        )
                        outcome = run_owned(
                            item["argv"],
                            cwd=tree,
                            environment=node_environment,
                            timeout_seconds=min(
                                float(item["timeout_seconds"]), remaining
                            ),
                            log=out / "logs" / f"{role}-{len(exits)}.log",
                        )
                        exits.append({"cell": item["cell"], **outcome})
                        # The parent was reaped, so its end is OBSERVED and
                        # recorded with its real exit (D66). Only ends never
                        # observed (its descendants' nodes, remote work) stay
                        # right-censored; the driver never closes those.
                        node.finish(int(outcome["exit"]))
                    if outcome["timed_out"]:
                        # Killed at a deadline: not a result for the cell.
                        budget_exceeded = time.monotonic() >= deadline
                        if budget_exceeded:
                            break
                        continue
                    results[item["cell"]] = outcome
        if not budget_exceeded and not any(e["exit"] for e in exits):
            state = "passed"
    finally:
        # Released whatever happens, interrupts included: the run is closed
        # (``failed`` unless every spawned child passed in budget).
        run.close(state)
    ledger = run.reduced()
    observer = None
    identity = run_identity(plan, role)
    status = {"status": "INCOMPLETE", "missing": [], "reasons": []}
    if role == "fresh-release":
        status, observer, identity = _release_account(plan, release, budget_exceeded)
    else:
        jobs = _role_jobs(ci_jobs, plan=plan, started_at=started_at)
        status = completeness(plan["cells"], results, jobs, candidate=plan["candidate"])
        if budget_exceeded and "budget_exceeded" not in status["reasons"]:
            status = {
                **status,
                "status": "INCOMPLETE",
                "reasons": [*status["reasons"], "budget_exceeded"],
            }
        ci_jobs = jobs
    survivors = [
        f"process_group_survived:{item['cell']}"
        for item in exits
        if not (item.get("group_cleanup") or {}).get("group_empty", True)
    ]
    if survivors:
        status = {
            **status,
            "status": "INCOMPLETE",
            "reasons": [*status["reasons"], *survivors],
        }
    measurement = (
        measure_run(
            role,
            ledger,
            jobs=list(ci_jobs) if role != "fresh-release" else [],
            interventions=log,
            observer=observer,
            identity=identity,
        )
        if (role != "fresh-release" or observer is not None)
        else None
    )
    if measurement is not None:
        # Route 3: the recording scope's coverage, with every UNKNOWN applied.
        measurement["interventions"] = active.coverage(log.coverage())
    report = {
        "schema": SCHEMA,
        "document": "run",
        "role": role,
        "candidate": plan["candidate"],
        "tree": str(tree),
        "obj_dir": str(obj_dir),
        "treatment": roots["treatment"],
        "release_visibility": visibility["record"] if visibility else None,
        "budget_seconds": budget_seconds,
        "budget_exceeded": budget_exceeded,
        "started_at": started_at,
        "ended_at": _now(),
        "exits": exits,
        "completeness": status,
        "release": release,
        "sources": {"ledger_run_id": ledger.get("run_id"), "ci_jobs": len(ci_jobs)},
        "measurement": measurement,
        "refusal": None,
        "pending": list(PENDING),
    }
    _write(out / f"run-{role}.json", report)
    return report


_GATE_FIELDS = (
    "tier",
    "action",
    "platform",
    "node_id",
    "started_at",
    "finished_at",
    "outcome",
    "interval_kind",
)


def rehydrate_observer(release: Mapping[str, object]) -> QualificationObserver:
    """G's observer exactly as the child saw it: all eight gate fields, the
    completion and the owner-set observer errors. Nothing is reinterpreted;
    a missing field stays ``None`` so G's ``report`` marks it UNKNOWN."""

    observer = QualificationObserver()
    observer.plan = release.get("plan")
    observer.gates = [
        {name: gate.get(name) for name in _GATE_FIELDS}
        for gate in (release.get("gates") or [])
    ]
    complete = release.get("complete")
    if complete is not None:
        observer.completion = {
            "outcome": complete.get("outcome"),
            "observer_errors": tuple(
                dict(item) for item in complete.get("observer_errors") or ()
            ),
        }
    observer.qualification_observer_errors = tuple(
        dict(item) for item in release.get("observer_errors") or ()
    )
    return observer


def _release_account(plan, release, budget_exceeded):
    """The fresh-release completeness, G's observer and its OWN identity."""

    reasons = ["budget_exceeded"] if budget_exceeded else []
    if release is None:
        return (
            {
                "status": "INCOMPLETE",
                "missing": [],
                "reasons": reasons + ["observer_record_missing"],
            },
            None,
            None,
        )
    if release.get("error"):
        reasons.append("qualification_error")
    if release.get("observer_errors"):
        reasons.append("observer_errors")
    if release.get("complete") is None:
        reasons.append("no_completion")
    gates = release.get("gates") or []
    for gate in gates:
        missing = [name for name in _GATE_FIELDS if name not in gate]
        if missing:
            reasons.append(
                f"gate_field_missing:{gate.get('tier')}:{gate.get('action')}:"
                + ",".join(missing)
            )
        if gate.get("outcome") not in {"passed", "failed"}:
            reasons.append(
                f"gate_{gate.get('outcome')}:{gate.get('tier')}:{gate.get('action')}"
            )
    if release.get("plan") is None:
        return (
            {"status": "INCOMPLETE", "missing": [], "reasons": reasons + ["no_plan"]},
            None,
            None,
        )
    observer = rehydrate_observer(release)
    cells = tuple(
        sorted(
            f"{gate.get('tier')}:{gate.get('action')}:{gate.get('platform') or 'local'}"
            for gate in gates
        )
    )
    identities = plan["identities"]
    identity = RunIdentity(
        role="fresh-release",
        candidate_head=plan["candidate"],
        pipeline_identity=identities["pipeline_identity"],
        test_policy_identity=identities["test_policy_identity"],
        scope_identity=canonical_identity(
            {"schema": "literate-ai/row9-scope@1", "scope": "fresh-release"}
        ).uri,
        cells=cells,
        plan_identity=canonical_identity(release["plan"]).uri,
    )
    status = {
        "status": "INCOMPLETE" if reasons else "COMPLETE",
        "missing": [],
        "reasons": reasons,
    }
    return status, observer, identity


# --- compare ------------------------------------------------------------------------


_PR_ROLES = ("baseline", "cold", "warm")


def compare(plan: Mapping[str, object], runs: Mapping[str, Mapping]) -> dict:
    """G's compare_runs on ELIGIBLE runs only; the rest are diagnostics.

    A run is eligible only when it was not refused, belongs to the plan's
    candidate, is COMPLETE, and carries the plan it must carry: baseline, cold
    and warm the identical PR plan; fresh-release its own bound release plan.
    An ineligible run is passed to ``compare_runs`` as missing, so no
    reduction involving it can be numeric; its raw measurement is kept under
    ``diagnostics`` only.
    """

    reasons: dict[str, list[str]] = {}
    eligible: dict[str, Mapping | None] = {}
    diagnostics: dict[str, object] = {}
    release = plan.get("release") or {}
    for role in (*_PR_ROLES, "fresh-release"):
        run = runs.get(role)
        problems: list[str] = []
        if run is None:
            problems.append("missing_run")
        else:
            measurement = run.get("measurement")
            identity = (measurement or {}).get("identity") or {}
            if run.get("refusal") is not None:
                problems.append(f"refused:{run['refusal'].get('code')}")
            if measurement is None:
                problems.append("no_measurement")
            if run.get("candidate") != plan["candidate"]:
                problems.append("candidate_mismatch")
            if (run.get("completeness") or {}).get("status") != "COMPLETE":
                problems.append("incomplete_scope")
            if role == "fresh-release":
                expected = release.get("plan_identity")
                if not expected:
                    problems.append("release_plan_unbound")
                elif identity.get("plan_identity") != expected:
                    problems.append("release_plan_mismatch")
            elif identity.get("plan_identity") != (
                plan["identities"]["plan_identity"]
            ) or list(identity.get("cells") or ()) != list(plan["cells"]):
                problems.append("pr_plan_mismatch")
            if measurement is not None:
                diagnostics[role] = {
                    "label": "diagnostic only; not compared",
                    "measurement": measurement,
                }
        reasons[role] = problems
        eligible[role] = None if problems else run["measurement"]
    result = compare_runs(
        eligible["baseline"],
        eligible["cold"],
        eligible["warm"],
        eligible["fresh-release"],
    )
    return {
        "schema": SCHEMA,
        "document": "comparison",
        "candidate": plan["candidate"],
        "eligibility": {
            role: {"eligible": not problems, "reasons": problems}
            for role, problems in reasons.items()
        },
        "compare": result,
        "diagnostics": {
            role: value for role, value in diagnostics.items() if reasons[role]
        },
    }


# --- CLI ----------------------------------------------------------------------------


def _write(path: Path, document: Mapping[str, object]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(document, indent=2, sort_keys=True) + "\n")


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="row9_measure.py")
    commands = parser.add_subparsers(dest="command", required=True)
    plan_parser = commands.add_parser("plan")
    run_parser = commands.add_parser("run")
    compare_parser = commands.add_parser("compare")
    for item in (plan_parser, run_parser):
        item.add_argument("--repo", type=Path, default=Path("."))
        item.add_argument("--candidate", required=True)
        item.add_argument("--out", type=Path, required=True)
    plan_parser.add_argument("--frozen-ref", required=True)
    plan_parser.add_argument("--event", default="pull_request")
    plan_parser.add_argument("--base-ref", required=True)
    plan_parser.add_argument("--base-sha", required=True)
    plan_parser.add_argument(
        "--fork-pull-request",
        action="store_true",
        help="the PR head is in another repository (same-repository jobs skip)",
    )
    plan_parser.add_argument(
        "--var",
        action="append",
        default=[],
        help="NAME=VALUE: a repository variable a job condition reads",
    )
    plan_parser.add_argument(
        "--release-plan-identity",
        help="the expected fresh-release plan identity (sha256:...)",
    )
    plan_parser.add_argument(
        "--commands",
        type=Path,
        help="reviewed host plan [{cell, argv, timeout_seconds}], bound into the plan",
    )
    run_parser.add_argument("--role", required=True)
    run_parser.add_argument("--budget-seconds", type=float)
    run_parser.add_argument("--scratch", type=Path, required=True)
    run_parser.add_argument(
        "--commands",
        type=Path,
        help="optional check: must equal the plan's bound commands exactly",
    )
    run_parser.add_argument(
        "--ci-jobs-json", type=Path, help="THIS role's own CI run's job metadata"
    )
    run_parser.add_argument(
        "--treatment-builder", help="module:function writing the TEST configuration"
    )
    run_parser.add_argument("--release-entry", default=DEFAULT_RELEASE_ENTRY)
    run_parser.add_argument(
        "--release-worker-config",
        type=Path,
        help="fresh-release: the reviewed worker catalog, snapshotted read-only",
    )
    run_parser.add_argument(
        "--release-coding-cli",
        help="fresh-release: the approved live-test coding CLI (with --release-model)",
    )
    run_parser.add_argument(
        "--release-model",
        help="fresh-release: the approved live-test model (with --release-coding-cli)",
    )
    run_parser.add_argument(
        "--release-cli-dir",
        type=Path,
        action="append",
        default=[],
        help="fresh-release: a CLI directory placed first on PATH (repeatable)",
    )
    compare_parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        if args.command == "plan":
            document = build_plan(
                args.repo.resolve(),
                candidate=args.candidate,
                frozen_ref=args.frozen_ref,
                event=args.event,
                base_ref=args.base_ref,
                base_sha=args.base_sha,
                same_repository=not args.fork_pull_request,
                release_plan_identity=args.release_plan_identity,
                variables=dict(item.split("=", 1) for item in args.var),
                commands=(
                    json.loads(args.commands.read_text()) if args.commands else ()
                ),
            )
            _write(args.out / "plan.json", document)
            return 0
        if args.command == "run":
            try:
                plan_path = args.out / "plan.json"
                if not plan_path.is_file():
                    raise DriverRefusal("plan_missing", str(plan_path))
                plan = json.loads(plan_path.read_text())
                if plan["candidate"] != args.candidate:
                    raise DriverRefusal("plan_candidate_mismatch", args.candidate)
                builder = None
                if args.treatment_builder:
                    module, _, name = args.treatment_builder.partition(":")
                    import importlib

                    builder = getattr(importlib.import_module(module), name)
                selection = None
                if args.role == "fresh-release":
                    explicit = (args.release_coding_cli, args.release_model)
                    if (explicit[0] is None) != (explicit[1] is None):
                        raise DriverRefusal(
                            "release_selection_invalid",
                            "give both --release-coding-cli and --release-model",
                        )
                    selection = (
                        {"coding_cli": explicit[0], "model": explicit[1]}
                        if explicit[0] is not None
                        else operator_live_selection(args.repo.resolve())
                    )
                report = run_role(
                    repo=args.repo.resolve(),
                    plan=plan,
                    role=args.role,
                    scratch=args.scratch.resolve(),
                    out=args.out,
                    budget_seconds=args.budget_seconds,
                    commands=(
                        json.loads(args.commands.read_text()) if args.commands else None
                    ),
                    ci_jobs=(
                        json.loads(args.ci_jobs_json.read_text())
                        if args.ci_jobs_json
                        else ()
                    ),
                    treatment_builder=builder,
                    release_entry=args.release_entry,
                    release_worker_config=args.release_worker_config,
                    release_cli_directories=args.release_cli_dir,
                    release_live_selection=selection,
                )
            except DriverRefusal as refusal:
                _write(
                    args.out / f"run-{args.role}.json",
                    refusal_report(args.role, args.candidate, refusal),
                )
                print(f"refused: {refusal}", file=sys.stderr)
                return 2
            return 0 if report["completeness"]["status"] == "COMPLETE" else 1
        plan = json.loads((args.out / "plan.json").read_text())
        runs = {}
        for role in sorted(RUN_KINDS):
            path = args.out / f"run-{role}.json"
            if path.is_file():
                runs[role] = json.loads(path.read_text())
        _write(args.out / "comparison.json", compare(plan, runs))
        return 0
    except DriverRefusal as refusal:
        print(f"refused: {refusal}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())

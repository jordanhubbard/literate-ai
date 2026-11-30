"""Row 9 (TEST-CACHE-001) actual-measurement driver: metadata and reports only.

This is the orchestration driver for the row 9 baseline, cold, warm and
fresh-release measurement (track-row9/driver-plan.md, revision 2). In this
revision it implements only what needs no workload and no provider:

* ``plan`` binds a frozen, clean candidate, runs the repository's own CI
  profile classifier (``scripts/select_ci_profile.py``) with the given event,
  base and head, derives every required cell of the selected full PR scope and
  the owner-derived pipeline and test-policy identities, and writes
  ``plan.json``. It uses read-only git plumbing only.
* ``run`` is INTERIM: it always refuses, because workload execution is
  neither implemented nor authorized yet. This is not driver completion. Its refusals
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
import subprocess
import sys
from collections.abc import Mapping, Sequence
from pathlib import Path


def _bootstrap() -> None:
    root = Path(__file__).resolve().parents[1]
    sys.path.insert(0, str(root / "src"))


_bootstrap()

from literate_ai.contracts.identity import canonical_identity  # noqa: E402
from literate_ai.row9_measurement import (  # noqa: E402
    RUN_KINDS,
    RunIdentity,
    compare_runs,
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


# Job conditions this driver can decide, and how. Anything else is refused,
# never guessed.
_PROFILE_CONDITION = re.compile(r"needs\.profile\.outputs\.([a-z_]+) == 'true'\Z")
_SAME_REPOSITORY = "github.event.pull_request.head.repo.full_name == github.repository"
_NOT_PULL_REQUEST = re.compile(r"github\.event_name != 'pull_request'( && .*)?\Z")
_PROFILE_MATRIX = "${{ fromJSON(needs.profile.outputs.matrix) }}"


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


def _job_active(
    condition: object, outputs: Mapping[str, object], same_repository: bool
) -> bool:
    if condition is None:
        return True
    text = str(condition).strip()
    profile = _PROFILE_CONDITION.fullmatch(text)
    if profile:
        if profile.group(1) not in outputs:
            raise DriverRefusal("job_condition_unsupported", text)
        return outputs[profile.group(1)] is True
    if text == _SAME_REPOSITORY:
        return same_repository
    if _NOT_PULL_REQUEST.fullmatch(text):
        return False
    raise DriverRefusal("job_condition_unsupported", text)


def _job_cells(
    workflow: str, job_id: str, job: Mapping, outputs: Mapping[str, object]
) -> list[str]:
    matrix = (job.get("strategy") or {}).get("matrix")
    if matrix is None:
        return [f"{workflow}/{job_id}"]
    if matrix == _PROFILE_MATRIX:
        rows = outputs["matrix"].get("include", [])
    elif isinstance(matrix, dict) and set(matrix) == {"include"}:
        rows = matrix["include"]
    else:
        raise DriverRefusal("matrix_shape_unsupported", f"{workflow}/{job_id}")
    names = [row.get("name") if isinstance(row, dict) else None for row in rows]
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
    same_repository: bool = True,
) -> dict[str, object]:
    """Every job and matrix cell the pull request's workflows require (plan §2).

    Every ``.github/workflows`` file triggered by ``pull_request`` is evaluated:
    its branch/path filters against the bound base branch and changed paths,
    every job condition against the selected CI profile outputs (or a
    reviewed same-repository fact), and every matrix expanded to its named
    rows (the profile matrix for ``checks``, a static include list otherwise).
    An unsupported trigger, condition or matrix shape is refused, never guessed.
    """

    import yaml

    outputs = profile["outputs"]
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
        for job_id, job in (document.get("jobs") or {}).items():
            job_active = _job_active(job.get("if"), outputs, same_repository)
            activation[name]["jobs"][job_id] = job_active
            if job_active:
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


def derive_identities(
    repo: Path, profile: Mapping[str, object], cells: Sequence[str]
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
    plan = {"schema": "literate-ai/row9-plan@1", "cells": list(cells)}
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
    selected = required_cells(
        repo,
        profile,
        changed_paths=changed,
        base_branch=base_ref.removeprefix("refs/heads/"),
        same_repository=same_repository,
    )
    cells = selected["cells"]
    return {
        "schema": SCHEMA,
        "document": "plan",
        "candidate": candidate,
        "frozen_ref": frozen_ref,
        "profile": profile,
        "changed_paths": list(changed),
        "same_repository": same_repository,
        "activation": selected["activation"],
        "cells": list(cells),
        "identities": derive_identities(repo, profile, cells),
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
        if role == "baseline":
            raise DriverRefusal("baseline_configured", "baseline has no treatment")
        if isolated_root is None or not _inside(evidence_config, isolated_root):
            raise DriverRefusal(
                "foreign_evidence_config",
                "only the driver's isolated TEST configuration is accepted",
            )
    if role in {"cold", "warm"}:
        raise DriverRefusal("routing_contract_unpublished", role)
    if role == "fresh-release":
        raise DriverRefusal("observer_hook_unavailable", role)
    # INTERIM: workload execution is neither implemented nor authorized in this
    # revision. An always-refusing ``run`` is NOT driver completion.
    raise DriverRefusal(
        "workload_not_authorized", f"{role}: interim refusal, workload not implemented"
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
        "--release-plan-identity",
        help="the expected fresh-release plan identity (sha256:...)",
    )
    run_parser.add_argument("--role", required=True)
    run_parser.add_argument("--budget-seconds", type=float)
    run_parser.add_argument("--obj-dir", type=Path, required=True)
    run_parser.add_argument("--evidence-config", type=Path)
    run_parser.add_argument("--isolated-root", type=Path)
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
            )
            _write(args.out / "plan.json", document)
            return 0
        if args.command == "run":
            try:
                require_run_preconditions(
                    role=args.role,
                    budget_seconds=args.budget_seconds,
                    obj_dir=args.obj_dir,
                    evidence_config=args.evidence_config,
                    isolated_root=args.isolated_root,
                    environment=os.environ,
                )
            except DriverRefusal as refusal:
                _write(
                    args.out / f"run-{args.role}.json",
                    refusal_report(args.role, args.candidate, refusal),
                )
                print(f"refused: {refusal}", file=sys.stderr)
                return 2
            return 2  # pragma: no cover - require_run_preconditions always refuses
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

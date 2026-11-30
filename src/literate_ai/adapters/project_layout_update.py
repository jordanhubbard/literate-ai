"""`litai update` layout composition (PROJECT-LAYOUT-001 §5-§8).

This is an internal sequencer over the existing owners and their journals. It
writes no project file itself: every effect is planned, applied, compensated
and archived by its owner. The composer only

- detects the layout state (§5.1) and audits containment (§6.4), read-only;
- binds every owner step's plan into one ``update_plan_identity`` (§5.6);
- runs the steps inside one envelope with EXACT closure equality per owner
  (§6.2): a step's live plan must equal its bound plan before that owner
  writes, otherwise the envelope compensates in reverse through the owners'
  own recovery entry points (§7) and the result is non-zero;
- crosses the commit boundary only after every step and the audit succeed;
  after ``committed`` nothing is compensated and recovery only completes the
  owners' archival (constraint 3).

Lock order (§8.3): the composer is the only acquirer of L1 (layout lease) and
L2 (lifecycle coordinate, legacy then contained); owners borrow them and take
their own L3-L6.
"""

from __future__ import annotations

import hashlib
import json
import os
from collections.abc import Callable, Sequence
from contextlib import ExitStack
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from literate_ai.adapters.project_layout_planning import (
    LEGACY_FRAMEWORK_DIRECTORIES,
    LEGACY_FRAMEWORK_FILES,
    LEGACY_LOCK_ROOTS,
    LEGACY_OUTPUT_SCOPES,
    ProjectLayoutPlanError,
    _fail,
)
from literate_ai.contracts import canonical_identity
from literate_ai.projects import ProjectConfigurationStore, ProjectError

PLAN_SCHEMA = "literate-ai/project-update-layout-plan@1"
UPDATE_SCHEMA = "literate-ai/composite-project-update@2"
RESULT_SCHEMA = "literate-ai/project-update-result@2"

NOT_DERIVED = "not-derived"
NATIVE = "native"
CONTAINED = "contained"
LEGACY = "legacy"
PARTIAL = "partial"
RECOVERY_REQUIRED = "recovery-required"
BLOCKED = "blocked"

_INITIALIZATION = (
    ".literate/initialization-origin.json",
    ".literate/initialization-baseline.json",
)
# Root producer records that are framework clutter once a project is
# contained (an application-root .literate is otherwise application).
_PRODUCER_RECORDS = (
    "initialization-origin.json",
    "initialization-baseline.json",
    "imports.json",
    "update-bases.json",
    "repository-parent.json",
    "repository-lineage.json",
    "conversion-authority.json",
    "harness-inventory.json",
    "legacy-harness-baseline.json",
    "legacy-wrapper-parity.json",
    "legacy-lift-shift.json",
    "conversion-authority.lock",
    "repository-lineage.lock",
)


_CACHE_MARKER = ".litai-cache-root.json"
_AMBIGUOUS_OUTPUTS = frozenset({"_build", "generated", "logs", ".codegraph"})


@dataclass(frozen=True, slots=True)
class LayoutState:
    state: str
    root: Path
    reasons: tuple[str, ...] = ()
    findings: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "state": self.state,
            "reasons": list(self.reasons),
            "findings": list(self.findings),
        }


# --------------------------------------------------------------------------
# Read-only detection and audit


def _exists(path: Path) -> bool:
    return os.path.lexists(path)


def _derived(directory: Path) -> bool:
    return all(_exists(directory / path) for path in _INITIALIZATION)


def containment_audit(root: Path, *, held: Sequence[str] = ()) -> tuple[str, ...]:
    """List known framework clutter at the application root (§6.4).

    Read-only and bounded: it probes the finite §3.1/§3.2 coordinates and the
    root producer records, whether tracked, untracked or ignored; it never
    consults Git ignore status. ``held`` names root coordination the caller
    currently holds as L1/L2 (its owners retire it after release).
    """
    from literate_ai.adapters.project_layout_migration import ROOT_COORDINATION

    root = Path(root)
    findings = []
    for name in (
        *LEGACY_FRAMEWORK_FILES,
        *LEGACY_OUTPUT_SCOPES,
        *LEGACY_LOCK_ROOTS,
        ROOT_COORDINATION,
    ):
        if name in held or not _exists(root / name):
            continue
        if name in _AMBIGUOUS_OUTPUTS and not _exists(root / name / _CACHE_MARKER):
            # Common application names (Sphinx _build, app logs): framework
            # clutter only when the framework cache owner's marker proves it.
            continue
        findings.append(name)
    for directory in LEGACY_FRAMEWORK_DIRECTORIES:
        base = root / directory
        if directory == ".literate":
            findings.extend(
                f".literate/{name}"
                for name in _PRODUCER_RECORDS
                if _exists(base / name) and f".literate/{name}" not in held
            )
        elif directory == "verification" and _exists(base / "current.json"):
            findings.append("verification/current.json")
    return tuple(sorted(set(findings)))


def detect_layout_state(start: Path) -> LayoutState:
    """Report exactly one §5.1 state; never acquires a lock or writes."""
    from literate_ai.adapters.project_layout_migration import layout_coordination
    from literate_ai.adapters.project_layout_update_envelope import load_envelope

    selected = Path(start).absolute()
    try:
        snapshot = ProjectConfigurationStore.discover(selected)
    except ProjectError as exc:
        if exc.code == "project.manifest_ambiguous":
            return LayoutState(BLOCKED, selected, (exc.code,))
        raise
    if snapshot is None:
        found = _probe_transit(selected)
        if found is not None:
            return LayoutState(
                RECOVERY_REQUIRED, found, ("manifest in transit in a layout journal",)
            )
        _fail("project_missing", "no project authority found")
    root = snapshot.root
    context = ProjectConfigurationStore.context(root)
    legacy = context.framework_root == root
    if not _derived(context.framework_root):
        # Framework self-authoring and other non-derived trees (§4.4).
        return LayoutState(NOT_DERIVED, root)
    try:
        coordination = layout_coordination(root)
        envelope = load_envelope(coordination, root)
    except ProjectLayoutPlanError as exc:
        return LayoutState(BLOCKED, root, (exc.code,))
    if envelope is not None:
        return LayoutState(
            RECOVERY_REQUIRED, root, (f"update envelope is {envelope['state']}",)
        )
    if _exists(coordination.journal):
        completed = _exists(coordination.journal / "completed")
        if not completed:
            return LayoutState(
                RECOVERY_REQUIRED, root, ("metadata journal is not terminal",)
            )
        return LayoutState(
            PARTIAL, root, ("completed metadata journal without its successors",)
        )
    if legacy:
        return LayoutState(LEGACY, root)
    baseline = json.loads(
        (context.framework_root / _INITIALIZATION[1]).read_bytes() or b"{}"
    )
    if baseline.get("profile") == "native":
        return LayoutState(NATIVE, root)
    findings = containment_audit(root)
    if findings:
        return LayoutState(
            PARTIAL, root, ("framework members remain at the root",), findings
        )
    return LayoutState(CONTAINED, root)


def _probe_transit(selected: Path) -> Path | None:
    """Find a project whose manifest is inside a metadata journal (§5.1)."""
    from literate_ai.adapters.project_layout_migration import ROOT_COORDINATION

    for candidate in (selected, *selected.parents):
        if _exists(candidate / ROOT_COORDINATION):
            return candidate
        git = candidate / ".git"
        if _exists(git) and git.is_dir():
            if _exists(git / "literate-layout-migration") or _exists(
                git / "literate-layout-update"
            ):
                return candidate
            return None
    return None


# --------------------------------------------------------------------------
# Owner steps


@dataclass(frozen=True, slots=True)
class StepPlan:
    """One owner's plan: identity, public effect closure, private selection."""

    owner: str
    plan_identity: str
    effects: tuple[dict, ...]
    applicable: bool = True
    blockers: tuple[dict, ...] = ()
    private: Any = field(default=None, compare=False)

    @property
    def closure(self) -> str:
        return canonical_identity(
            {
                "owner": self.owner,
                "plan_identity": self.plan_identity,
                "effects": list(self.effects),
            }
        ).uri

    def to_dict(self) -> dict[str, Any]:
        return {
            "owner": self.owner,
            "plan_identity": self.plan_identity,
            "closure": self.closure,
            "applicable": self.applicable,
            "effects": list(self.effects),
            "blockers": list(self.blockers),
        }


class OwnerStep:
    """The internal entrypoints one owner exposes to the composer.

    ``plan`` is read-only. ``apply`` writes the owner's own journal and
    terminal marker. ``applied`` reports from the owner's journal whether it
    wrote. ``compensate`` calls the owner's own recovery. ``archive`` runs
    only after the envelope is committed.
    """

    name = "owner"

    def plan(self, root: Path, decisions: dict) -> StepPlan:  # pragma: no cover
        raise NotImplementedError

    def apply(self, root: Path, plan: StepPlan, decisions: dict) -> dict:
        raise NotImplementedError

    def applied(self, root: Path, plan_identity: str) -> bool:
        raise NotImplementedError

    def compensate(self, root: Path, plan_identity: str) -> dict:
        raise NotImplementedError

    def archive(self, root: Path, plan_identity: str) -> dict:
        raise NotImplementedError

    def contained_after(self) -> bool:
        """Whether the canonical manifest is contained after this step."""
        return False


class MetadataStep(OwnerStep):
    """The metadata owner (``project_layout_migration``), proof P1/P6/D."""

    name = "metadata"

    def plan(self, root: Path, decisions: dict) -> StepPlan:
        from literate_ai.adapters.project_layout_migration import (
            plan_legacy_layout_migration,
        )

        plan = plan_legacy_layout_migration(
            root,
            tuple(decisions.get("rewrite_reference", ())),
            place_forward_skills=False,
        )
        effects = [
            {
                "kind": "move",
                "path": path,
                "to": "litai/" + path,
                "before": row["from"],
                "after": row["to"],
                "mode": row["mode"],
                "proof": "P1",
            }
            for path, row in sorted(plan["move"].items())
        ]
        effects.extend(
            {
                "kind": "edit",
                "path": path,
                "before": row["from"],
                "after": row["to"],
                "mode": row["mode"],
                "proof": "D",
            }
            for path, row in sorted(plan["reference_edits"].items())
        )
        blockers = tuple(
            {
                "code": "project.layout.reference_authority",
                "path": row["path"],
                "line": row["line"],
                "decision": "--rewrite-reference",
            }
            for row in plan["blocked_references"]
        )
        return StepPlan(
            self.name,
            plan["plan_identity"],
            tuple(effects),
            plan["applicable"],
            blockers,
            plan,
        )

    def apply(self, root: Path, plan: StepPlan, decisions: dict) -> dict:
        from literate_ai.adapters.project_layout_migration import (
            apply_legacy_layout_migration,
        )

        return apply_legacy_layout_migration(
            root,
            plan.plan_identity,
            acknowledge=True,
            references=tuple(decisions.get("rewrite_reference", ())),
            place_forward_skills=False,
        )

    def applied(self, root: Path, plan_identity: str) -> bool:
        from literate_ai.adapters.project_layout_migration import (
            _load_journal,
            layout_coordination,
        )

        coordination = layout_coordination(root)
        if not _exists(coordination.journal):
            return False
        _load_journal(coordination, plan_identity)
        return True

    def compensate(self, root: Path, plan_identity: str) -> dict:
        from literate_ai.adapters.project_layout_migration import (
            recover_legacy_layout_migration,
        )

        return recover_legacy_layout_migration(root, plan_identity, acknowledge=True)

    def archive(self, root: Path, plan_identity: str) -> dict:
        from literate_ai.adapters.project_layout_migration import (
            archive_completed_migration,
        )

        return archive_completed_migration(root, plan_identity)

    def contained_after(self) -> bool:
        return True


# Owners whose predecessor-bound planning entrypoint (design §5.2, slice S6)
# is not available yet. Their remaining legacy members are typed blockers.
PENDING_OWNERS = ("catalog", "framework", "renewal", "finalization", "output/config")


def _pending_owner_blockers(metadata: StepPlan) -> tuple[dict, ...]:
    """Every observed framework member the metadata step does not place."""
    if metadata.private is None:
        return ()
    moved = set(metadata.private["move"])
    held = metadata.private.get("held", [])
    rows = []
    for row in held:
        if row["path"] in moved or row["role"] in {"application"}:
            continue
        rows.append(
            {
                "code": "project.layout.owner_planning_pending",
                "path": row["path"],
                "role": row["role"],
                "owners": list(PENDING_OWNERS),
            }
        )
    return tuple(rows)


def default_steps() -> tuple[OwnerStep, ...]:
    return (MetadataStep(),)


# --------------------------------------------------------------------------
# Plan


def plan_update_layout(
    start: Path,
    decisions: dict | None = None,
    *,
    steps: Sequence[OwnerStep] | None = None,
    state: LayoutState | None = None,
) -> dict[str, Any]:
    """Return the combined, owner-planned layout closure (read-only)."""
    decisions = dict(decisions or {})
    state = detect_layout_state(start) if state is None else state
    root = state.root
    plan: dict[str, Any] = {
        "schema": PLAN_SCHEMA,
        "state": state.state,
        "reasons": list(state.reasons),
        "steps": [],
        "blockers": [],
        "decisions": {key: sorted(value) for key, value in sorted(decisions.items())},
        "pending_qualification": [],
        "writes": False,
        "qualification": False,
    }
    if state.state in {LEGACY, PARTIAL}:
        selected = tuple(default_steps() if steps is None else steps)
        planned = [step.plan(root, decisions) for step in selected]
        plan["steps"] = [item.to_dict() for item in planned]
        blockers = [row for item in planned for row in item.blockers]
        if steps is None and state.state == LEGACY:
            blockers.extend(_pending_owner_blockers(planned[0]))
        elif steps is None:
            blockers.append(
                {
                    "code": "project.layout.owner_planning_pending",
                    "path": ".",
                    "findings": list(state.findings),
                    "owners": list(PENDING_OWNERS),
                }
            )
        blockers.extend(_platform_path_blockers(root, plan["steps"]))
        plan["blockers"] = blockers
        plan["pending_qualification"] = [
            {
                "path": "litai/verification/current.json",
                "owner": "test receipt",
                "reason": "path-bound receipt moves as history; never re-signed",
                "renewal_command": "litai project test-receipt",
            },
            {
                "path": "litai/SKILL.md",
                "owner": "documentation authority",
                "reason": "authority review marker becomes pending",
                "renewal_command": "litai project documentation-review --record",
            },
        ]
        plan["applicable"] = (
            bool(planned) and not blockers and all(item.applicable for item in planned)
        )
    else:
        plan["applicable"] = False
    plan["project_id"] = _project_id(root)
    plan["update_plan_identity"] = canonical_identity(
        {
            "steps": [
                {"owner": row["owner"], "closure": row["closure"]}
                for row in plan["steps"]
            ],
            "decisions": plan["decisions"],
            "state": plan["state"],
            "project_id": plan["project_id"],
            "blockers": plan["blockers"],
        }
    ).uri
    return plan


def _platform_path_blockers(root: Path, steps: list[dict]) -> list[dict]:
    """Windows path preflight ONCE over the whole effect closure (§5.5).

    Covers every effect source and target plus the project-scoped journal,
    envelope and history coordinates. The owner is the Windows path module
    (slice S4); until that branch is merged this seam reports nothing.
    """
    try:
        from literate_ai.adapters.project_layout_windows_paths import (
            windows_layout_path_blockers,
        )
    except ImportError:
        return []
    from literate_ai.adapters.project_layout_migration import (
        HISTORY,
        ROOT_COORDINATION,
    )

    coordinates = {
        value
        for row in steps
        for effect in row["effects"]
        for value in (effect.get("path"), effect.get("to"))
        if isinstance(value, str)
    }
    digest = "0" * 64
    coordinates.update(
        {
            f"{ROOT_COORDINATION}/journal/intent.json",
            f"{ROOT_COORDINATION}/update/envelope.json",
            f"{HISTORY}/metadata-placement-{digest}/intent.json",
            f"{HISTORY}/root-coordination-{digest}/rolled-back-{'9' * 20}/intent.json",
            f"{HISTORY}/update-{digest}/envelope.json",
        }
    )
    return [
        {"code": row["code"], "path": row["path"], "reason": row["reason"]}
        for row in windows_layout_path_blockers(root, sorted(coordinates))
    ]


def _project_id(root: Path) -> str | None:
    snapshot = ProjectConfigurationStore.discover(root)
    return None if snapshot is None else snapshot.definition.project_id


# --------------------------------------------------------------------------
# Apply, compensation and recovery


class _Refusal(Exception):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


def _lifecycle_coordinate(root: Path, framework: Path) -> Path:
    identity = hashlib.sha256(str(root).encode("utf-8")).hexdigest()
    return framework / ".litai-locks" / identity / "lifecycle.lock"


def _held_root_coordination(root: Path) -> tuple[str, ...]:
    # L1's lease file at a non-Git root and L2-legacy are held by the composer
    # through the audit; their owners retire them after release.
    return (".literate-layout.write.lock", ".litai-locks")


def apply_update_layout(
    start: Path,
    expected: str,
    decisions: dict | None = None,
    *,
    steps: Sequence[OwnerStep] | None = None,
    after_step: Callable[[str], None] | None = None,
    audit: Callable[..., tuple[str, ...]] = containment_audit,
) -> dict[str, Any]:
    """Execute the bound plan as one envelope; any failure compensates.

    ``steps``, ``after_step`` and ``audit`` are internal composition seams
    (tests inject owners, crash points and audit outcomes); public callers use
    the defaults.
    """
    from literate_ai.adapters.lifecycle_lock import hold_lifecycle_lock_coordinate
    from literate_ai.adapters.project_layout_migration import (
        _claim_container,
        layout_coordination,
    )
    from literate_ai.adapters.project_layout_update_envelope import (
        mark_envelope,
        publish_envelope,
    )

    decisions = dict(decisions or {})
    selected = tuple(default_steps() if steps is None else steps)
    state = detect_layout_state(start)
    root = state.root
    with ExitStack() as locks:
        locks.enter_context(ProjectConfigurationStore.layout_lock(root))  # L1
        locks.enter_context(  # L2-legacy (borrowed by the metadata owner)
            hold_lifecycle_lock_coordinate(
                _lifecycle_coordinate(root, root), operation="update.layout"
            )
        )
        plan = plan_update_layout(root, decisions, steps=steps)
        if plan["update_plan_identity"] != expected:
            _fail("plan_stale", "update inputs changed after review; plan again")
        if not plan["applicable"]:
            _fail("plan_blocked", "the reviewed update plan is not applicable")
        bound = {row["owner"]: row for row in plan["steps"]}
        coordination = layout_coordination(root)
        _claim_container(coordination)
        envelope = publish_envelope(
            coordination,
            {
                "project": str(root),
                "update_plan_identity": expected,
                "steps": [
                    {"owner": row["owner"], "plan_identity": row["plan_identity"]}
                    for row in plan["steps"]
                ],
            },
        )
        results: list[dict] = []
        # L2-contained lives inside litai/. It is released before compensating
        # the step that created litai/ (whose recovery moves litai/ away and
        # re-acquires that coordinate itself); L1 still excludes every other
        # contained lifecycle operation meanwhile (§8.3).
        contained_lock = locks.enter_context(ExitStack())
        try:
            for step in selected:
                live = step.plan(root, decisions)
                if live.to_dict() != bound[step.name]:
                    raise _Refusal(
                        "project.layout.closure_changed",
                        f"the {step.name} owner's live closure differs from the "
                        "reviewed plan; refused before it wrote",
                    )
                outcome = step.apply(root, live, decisions)
                results.append({"owner": step.name, "status": "applied"})
                if step.contained_after():
                    contained_lock.enter_context(  # L2-contained
                        hold_lifecycle_lock_coordinate(
                            _lifecycle_coordinate(root, root / "litai"),
                            operation="update.layout",
                        )
                    )
                del outcome
                if after_step is not None:
                    after_step(step.name)
            findings = audit(root, held=_held_root_coordination(root))
            if findings:
                raise _Refusal(
                    "project.layout.containment_incomplete",
                    "framework members remain at the root: " + ", ".join(findings),
                )
        except (
            ProjectLayoutPlanError,
            ProjectError,
            _Refusal,
            OSError,
            ValueError,
        ) as exc:
            compensation = _compensate(
                root, selected, plan, coordination, release=contained_lock.close
            )
            return _result(
                plan,
                envelope,
                results,
                status="compensated"
                if compensation["complete"]
                else "recovery_required",
                error={
                    "code": getattr(exc, "code", "project.layout.update_failed"),
                    "message": str(exc),
                },
                retained=compensation["retained"],
                compensation=compensation["steps"],
            )
        mark_envelope(coordination, root, "committed")
        if after_step is not None:
            after_step("committed")
        archived = _complete_archival(root, selected, plan, envelope, coordination)
    return _result(plan, envelope, results, status="applied", archived=archived)


def _compensate(root, selected, plan, coordination, *, release=None) -> dict:
    """Reverse compensation through the owners' own recovery entry points."""
    from literate_ai.adapters.project_layout_update_envelope import mark_envelope

    rows, retained = [], []
    complete = True
    identities = {row["owner"]: row["plan_identity"] for row in plan["steps"]}
    for step in reversed(tuple(selected)):
        identity = identities[step.name]
        try:
            if not step.applied(root, identity):
                rows.append({"owner": step.name, "status": "refused_before_write"})
                continue
            if step.contained_after() and release is not None:
                release()
            step.compensate(root, identity)
            rows.append({"owner": step.name, "status": "compensated"})
        except (ProjectLayoutPlanError, ProjectError, OSError, ValueError) as exc:
            complete = False
            rows.append(
                {
                    "owner": step.name,
                    "status": "recovery_required",
                    "error": getattr(exc, "code", type(exc).__name__),
                }
            )
            break
    if complete:
        mark_envelope(coordination, root, "compensated")
    if _exists(coordination.container):
        retained.extend(
            str(coordination.container / name)
            for name in sorted(os.listdir(coordination.container))
        )
    return {"complete": complete, "steps": rows, "retained": retained}


def _complete_archival(root, selected, plan, envelope, coordination) -> dict:
    """Post-commit only: archive every owner journal, then the envelope."""
    from literate_ai.adapters.project_layout_migration import archive_root_coordination
    from literate_ai.adapters.project_layout_update_envelope import archive_envelope

    identities = {row["owner"]: row["plan_identity"] for row in plan["steps"]}
    archived = {}
    for step in selected:
        archived[step.name] = step.archive(root, identities[step.name])
    archived["envelope"] = str(
        archive_envelope(coordination, root, envelope["identity"])
    )
    if "metadata" in identities:
        archived["root_coordination"] = archive_root_coordination(
            root, identities["metadata"], envelope["identity"]
        )
    return archived


def recover_update_layout(
    start: Path,
    expected: str,
    *,
    steps: Sequence[OwnerStep] | None = None,
) -> dict[str, Any]:
    """Resume a retained envelope: archival after commit, else compensation."""
    from literate_ai.adapters.lifecycle_lock import hold_lifecycle_lock_coordinate
    from literate_ai.adapters.project_layout_migration import layout_coordination
    from literate_ai.adapters.project_layout_update_envelope import load_envelope

    selected = tuple(default_steps() if steps is None else steps)
    root = detect_layout_state(start).root
    with ExitStack() as locks:
        locks.enter_context(ProjectConfigurationStore.layout_lock(root))
        coordination = layout_coordination(root)
        envelope = load_envelope(coordination, root)
        if envelope is None:
            _fail("recovery_unavailable", "no update envelope is retained")
        if envelope["update_plan_identity"] != expected:
            _fail("plan_stale", "the retained envelope binds another update plan")
        plan = {
            "steps": [
                {"owner": row["owner"], "plan_identity": row["plan_identity"]}
                for row in envelope["steps"]
            ],
            "update_plan_identity": expected,
        }
        by_name = {step.name: step for step in selected}
        ordered = [by_name[row["owner"]] for row in envelope["steps"]]
        if envelope["state"] == "committed":
            contained = root / "litai"
            locks.enter_context(
                hold_lifecycle_lock_coordinate(
                    _lifecycle_coordinate(
                        root, contained if _exists(contained) else root
                    ),
                    operation="update.recover",
                )
            )
            archived = _complete_archival(root, ordered, plan, envelope, coordination)
            return _result(plan, envelope, [], status="applied", archived=archived)
        if envelope["state"] == "compensated":
            return _result(plan, envelope, [], status="compensated", retained=[])
        locks.enter_context(
            hold_lifecycle_lock_coordinate(
                _lifecycle_coordinate(root, root), operation="update.recover"
            )
        )
        compensation = _compensate(root, ordered, plan, coordination)
        return _result(
            plan,
            envelope,
            [],
            status="compensated" if compensation["complete"] else "recovery_required",
            retained=compensation["retained"],
            compensation=compensation["steps"],
        )


def _result(plan, envelope, steps, *, status, **extra) -> dict[str, Any]:
    succeeded = status == "applied"
    return {
        "schema": RESULT_SCHEMA,
        "status": status,
        "update_plan_identity": plan["update_plan_identity"],
        "envelope_identity": envelope["identity"],
        "steps": steps,
        "full_containment": succeeded,
        "pending_qualification": plan.get("pending_qualification", []),
        "qualification": False,
        "writes": True,
        "exit_status": 0 if succeeded else 1,
        **extra,
    }

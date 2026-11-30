"""The update composer's content ``OwnerStep`` (PROJECT-LAYOUT-001 S6/S9, G7).

PLAN: the existing three-way content owner (``FilesystemProjectUpdateAdapter``)
plans through ``PredecessorUpdateObservation`` against the LATEST issued
predecessor of the composer's planning chain. The content choices the operator
reviewed (``content_decisions``: take-upstream, keep-local, the resolutions
file's bytes identity, adopt-added, unpin, follow-ref, allow-major and
work-item recording) are joined to that real owner here, before any write:

- the contained root-project contract keeps refusing every choice that changes
  parent selectors or records work (``project.native_update_options``);
- resolutions are parsed from the exact bound bytes by the owner's own review
  loader against the planned files, and the overlap/unknown-path validation is
  the owner's (``apply_project_update``);
- a project with repository parents (the composite inherited-catalog path) is
  not owner-planned against a predecessor yet: typed blocker, never a partial
  or template-only content plan.

The prospective plan is marked prospective (the mutator refuses it). Its
identity binds the whole public plan, the choices and the selected effects.

APPLY (successor; the composer holds L1 and L2): the owner re-plans NATIVELY
after its predecessors published; the fresh plan's identity and effects must
equal the bound ones exactly (no normalization: the content plan carries no
native node). Only then does ``apply_project_update`` run, through the content
journal keyed by the BOUND identity (G7), with the owner's validator. Recovery
and archival locate the journal from that bound identity.
"""

from __future__ import annotations

import hashlib
from contextlib import contextmanager
from contextvars import ContextVar
from pathlib import Path

from literate_ai.adapters.project_layout_planning import ProjectLayoutPlanError
from literate_ai.contracts import canonical_identity

OWNER = "content"

_DEFAULT_CHOICES = {
    "take_upstream": [],
    "keep_local": [],
    "adopt_added": False,
    "unpin": False,
    "follow_ref": None,
    "allow_major": False,
    "record_work_items": False,
    "queue": None,
    "resolutions": None,
}
_PARENT_CHOICES = (
    "take_upstream",
    "keep_local",
    "unpin",
    "follow_ref",
    "allow_major",
    "record_work_items",
)
_INPUTS: ContextVar = ContextVar("literate_ai_content_inputs", default=None)


@contextmanager
def content_inputs(choices: dict, resolutions: bytes | None = None):
    """Hand the front door's reviewed content inputs to the content step.

    ``choices`` is exactly ``project_layout_update.content_decisions(...)``;
    ``resolutions`` the resolutions file's bytes, read ONCE by the front door.
    The step re-derives the bytes identity and requires it to equal the bound
    choice; nothing here is trusted beyond that equality."""
    if resolutions is not None and type(resolutions) is not bytes:
        raise TypeError("resolution inputs must be the reviewed bytes")
    token = _INPUTS.set((dict(choices), resolutions))
    try:
        yield
    finally:
        _INPUTS.reset(token)


def _inputs(bound: dict | None = None) -> tuple[dict, bytes | None]:
    value = _INPUTS.get()
    choices, resolutions = (dict(_DEFAULT_CHOICES), None) if value is None else value
    if set(choices) != set(_DEFAULT_CHOICES):
        raise ProjectLayoutPlanError(
            "content_choices_invalid", "content choices are not the bound record"
        )
    digest = (
        None
        if resolutions is None
        else "sha256:" + hashlib.sha256(resolutions).hexdigest()
    )
    if choices["resolutions"] != digest:
        raise ProjectLayoutPlanError(
            "plan_stale", "the resolutions bytes differ from the reviewed choice"
        )
    if bound is not None and (bound or _DEFAULT_CHOICES) != choices:
        raise ProjectLayoutPlanError(
            "plan_stale", "content choices differ from the reviewed plan"
        )
    return choices, resolutions


def _blocked(code: str, message: str, path: str = ".") -> tuple[str, tuple[dict, ...]]:
    blockers = ({"code": code, "path": path, "owner": OWNER, "reason": message},)
    identity = canonical_identity({"owner": OWNER, "blockers": list(blockers)}).uri
    return identity, blockers


def _effects(plan, root, choices: dict, resolutions: dict, observation=None):
    """The owner's CLOSED effect set: every write the journaled apply performs
    (selected files with their derived post-image bytes, and the advanced
    update-base checkpoint, including advances for unchanged files), by
    bytes identity."""
    from literate_ai.adapters.project_update_apply import planned_content_writes
    from literate_ai.adapters.project_update_journal import effect_rows

    return tuple(
        effect_rows(
            planned_content_writes(
                plan,
                Path(root),
                adopt_added=choices["adopt_added"],
                resolutions=resolutions,
                observation=observation,
            )
        )
    )


def _identity(plan, choices: dict, effects) -> str:
    return canonical_identity(
        {
            "owner": OWNER,
            "plan": plan.to_dict(),
            "choices": choices,
            "effects": list(effects),
        }
    ).uri


def _validator(root: Path):
    from literate_ai.adapters.project_validation import (
        FilesystemProjectValidationAdapter,
    )

    return FilesystemProjectValidationAdapter().validate(
        root, require_authority_review=False, include_test_receipt=False
    )


def _parents(root: Path, observation) -> bool:
    """Whether the PLANNED project has repository parents: the lineage store's
    own contract reads (``repository_lineage._read_contract``), answered by
    the planned namespace."""
    import json

    from literate_ai.adapters.project_updates import _framework_coordinate
    from literate_ai.adapters.repository_lineage import (
        _MAX_AUTHORITY_BYTES,
        REPOSITORY_LINEAGE_FILE,
        REPOSITORY_PARENT_FILE,
        RepositoryLineageStoreError,
    )
    from literate_ai.contracts import RepositoryLineage, RepositoryParentSelection

    def read(relative, contract_type):
        content = observation.read(
            _framework_coordinate(root, relative, observation), optional=True
        )
        if content is None:
            raise RepositoryLineageStoreError(
                "repository_lineage.evidence_missing",
                f"repository-lineage evidence is missing: {relative}",
            )
        if len(content) > _MAX_AUTHORITY_BYTES:
            raise RepositoryLineageStoreError(
                "repository_lineage.evidence_oversized",
                f"repository-lineage evidence exceeds the byte limit: {relative}",
            )
        try:
            return contract_type.from_dict(json.loads(content))
        except (TypeError, ValueError, UnicodeError) as exc:
            raise RepositoryLineageStoreError(
                "repository_lineage.evidence_invalid",
                f"repository-lineage evidence is invalid: {relative}",
            ) from exc

    selection = read(REPOSITORY_PARENT_FILE, RepositoryParentSelection)
    lineage = read(REPOSITORY_LINEAGE_FILE, RepositoryLineage)
    if lineage.selection != selection:
        raise RepositoryLineageStoreError(
            "repository_lineage.selection_mismatch",
            "repository parent authority does not match its resolved lineage",
        )
    return bool(selection.parents)


def content_step(*, origin_provider=None, validator=None, after_phase=None):
    """The content owner step. Arguments are internal composition seams
    (tests model the initializing origin and inject validator outcomes and
    crash points); the public composer uses the defaults."""
    from literate_ai.adapters.project_layout_update import OwnerStep, StepPlan

    class ContentStep(OwnerStep):
        name = OWNER
        successor = True

        def _adapter(self, observation=None):
            from literate_ai.adapters.project_initialization import (
                discover_installed_initialization_origin,
            )
            from literate_ai.adapters.project_updates import (
                FilesystemProjectUpdateAdapter,
            )

            options = {
                "origin_provider": origin_provider
                or discover_installed_initialization_origin
            }
            if observation is not None:
                options["_observation"] = observation
            return FilesystemProjectUpdateAdapter(**options)

        def plan(self, root: Path, decisions: dict) -> StepPlan:
            raise ProjectLayoutPlanError(
                "predecessor_unavailable",
                "the content step plans only after its layout predecessors",
            )

        def plan_after(self, root: Path, decisions: dict, planned) -> StepPlan:
            from literate_ai.adapters.project_layout_content_observation import (
                PredecessorUpdateObservation,
            )
            from literate_ai.adapters.project_layout_predecessor import (
                mark_prospective,
            )
            from literate_ai.adapters.project_updates import ProjectUpdateError
            from literate_ai.adapters.repository_lineage import (
                RepositoryLineageStoreError,
            )
            from literate_ai.adapters.update_merge import parse_resolutions
            from literate_ai.projects import ProjectError

            previous = next(
                (
                    item.predecessor
                    for item in reversed(tuple(planned))
                    if getattr(item, "predecessor", None) is not None
                ),
                None,
            )
            if previous is None:
                identity, blockers = _blocked(
                    "project.layout.predecessor_unavailable",
                    "no issued layout predecessor to plan content against",
                )
                return StepPlan(self.name, identity, (), False, blockers)
            choices, raw = _inputs()
            try:
                observation = PredecessorUpdateObservation(previous)
                if _parents(Path(root), observation):
                    identity, blockers = _blocked(
                        "project.layout.content_owner_pending",
                        "inherited-catalog content is not owner-planned against a "
                        "layout predecessor yet",
                    )
                    return StepPlan(self.name, identity, (), False, blockers)
                refused = [key for key in _PARENT_CHOICES if choices[key]]
                if refused:
                    identity, blockers = _blocked(
                        "project.native_update_options",
                        "contained template updates do not change parent "
                        "selectors or create generation work: " + ", ".join(refused),
                    )
                    return StepPlan(self.name, identity, (), False, blockers)
                plan = self._adapter(observation).plan(Path(root))
                resolutions = {} if raw is None else parse_resolutions(raw, plan.files)
                effects = _effects(
                    plan, root, choices, resolutions, observation
                )
                observation.close()
            except (
                ProjectUpdateError,
                ProjectError,
                ProjectLayoutPlanError,
                RepositoryLineageStoreError,
            ) as exc:
                identity, blockers = _blocked(
                    exc.code, getattr(exc, "message", None) or str(exc)
                )
                return StepPlan(self.name, identity, (), False, blockers)
            mark_prospective(plan, previous)
            return StepPlan(
                self.name,
                _identity(plan, choices, effects),
                effects,
                True,
                (),
                plan,
            )

        def apply_bound(self, root: Path, bound: dict, decisions: dict, plan) -> dict:
            from literate_ai.adapters.project_update_apply import (
                apply_project_update,
            )
            from literate_ai.adapters.project_update_journal import (
                ContentJournal,
                _require_custody,
            )
            from literate_ai.adapters.project_updates import ProjectUpdateError
            from literate_ai.adapters.update_merge import parse_resolutions

            root = Path(root)
            choices, raw = _inputs(plan.get("content_decisions") or None)
            try:
                _require_custody(root)
                live = self._adapter().plan(root)
                resolutions = {} if raw is None else parse_resolutions(raw, live.files)
                effects = _effects(live, root, choices, resolutions)
                if (
                    _identity(live, choices, effects) != bound["plan_identity"]
                    or list(effects) != list(bound["effects"])
                ):
                    raise ProjectLayoutPlanError(
                        "closure_changed",
                        "the content owner's fresh native plan differs from the "
                        "bound prospective plan",
                    )
                applied = apply_project_update(
                    live,
                    root,
                    adopt_added=choices["adopt_added"],
                    resolutions=resolutions,
                    validator=validator or _validator,
                    _journal=ContentJournal(
                        root,
                        bound["plan_identity"],
                        expected=list(bound["effects"]),
                        after_phase=after_phase,
                    ),
                )
            except ProjectUpdateError as exc:
                raise ProjectLayoutPlanError(
                    "content_refused", f"{exc.code}: {exc.message}"
                ) from exc
            return applied.to_dict()

        def applied(self, root: Path, plan_identity: str) -> bool:
            from literate_ai.adapters.project_update_journal import (
                applied_content_update,
            )
            from literate_ai.projects import ProjectConfigurationStore

            context = ProjectConfigurationStore.context(Path(root))
            if context.framework_root == context.root:
                return False  # no contained framework root: nothing was written
            return applied_content_update(Path(root), plan_identity)

        def compensate(self, root: Path, plan_identity: str) -> dict:
            from literate_ai.adapters.project_update_journal import (
                recover_content_update,
            )

            report = recover_content_update(Path(root), plan_identity)
            if not report["complete"]:
                raise ProjectLayoutPlanError(
                    "foreign_state",
                    "content recovery preserved foreign changes: "
                    + ", ".join(row["path"] for row in report["foreign"]),
                )
            return report

        def archive(self, root: Path, plan_identity: str) -> dict:
            import os

            from literate_ai.adapters.project_update_journal import (
                _decode_intent,
                _marker,
                journal_path,
            )

            journal = journal_path(Path(root), plan_identity)
            if not os.path.lexists(journal):
                return {"journal": None, "retained": False}  # nothing to write
            intent = _decode_intent(journal, plan_identity)
            if os.path.lexists(journal / "rolled-back"):
                raise ProjectLayoutPlanError(
                    "recovery_conflict", "a rolled-back content journal never commits"
                )
            _marker(journal, "completed", plan_identity, intent["digest"])
            return {"journal": str(journal), "retained": True}

    return ContentStep()


__all__ = ["OWNER", "content_inputs", "content_step"]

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
- a project with repository parents is planned as the COMPOSITE content
  (``project_layout_composite_content``): the follow-ref / unpin / allow-major
  parent-selector change through the reparent owner (modeled, never staged
  ahead), the inherited-catalog plan, the one take-upstream / keep-local /
  overlap validation, and the complete framework plan over the prospective
  catalog; ONE journaled write list (catalog files with their modes,
  imports.json, the lineage pair, the framework files and the one merged
  checkpoint).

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
_PROVIDER: ContextVar = ContextVar("literate_ai_content_provider", default=None)


@contextmanager
def content_inputs(choices: dict, resolutions: bytes | None = None, *, provider=None):
    """Hand the front door's reviewed content inputs to the content step.

    ``choices`` is exactly ``project_layout_update.content_decisions(...)``;
    ``resolutions`` the resolutions file's bytes, read ONCE by the front door.
    The step re-derives the bytes identity and requires it to equal the bound
    choice; nothing here is trusted beyond that equality. ``provider`` is the
    front door's repository fetch provider (its deadline policy); it only
    fetches parent snapshots whose identities the plans bind."""
    if resolutions is not None and type(resolutions) is not bytes:
        raise TypeError("resolution inputs must be the reviewed bytes")
    token = _INPUTS.set((dict(choices), resolutions))
    fetch = _PROVIDER.set(provider)
    try:
        yield
    finally:
        _PROVIDER.reset(fetch)
        _INPUTS.reset(token)


def _provider():
    from literate_ai.adapters.repository_updates import _provider as default

    return _PROVIDER.get() or default()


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

    # No source-intelligence synchronization: that would write outside the
    # journaled effect set (the provider's side-effect-free check runs).
    return FilesystemProjectValidationAdapter().validate(
        root,
        require_authority_review=False,
        include_test_receipt=False,
        synchronize_source_intelligence=False,
    )


def _composite_identity(composite, choices: dict, effects) -> str:
    return canonical_identity(
        {
            "owner": OWNER,
            "composite": composite.record(),
            "choices": choices,
            "effects": list(effects),
        }
    ).uri


def _live_parents(root: Path) -> bool:
    from literate_ai.adapters.repository_lineage import (
        FilesystemRepositoryLineageStore,
    )

    recorded = FilesystemRepositoryLineageStore(root).load_optional()
    return bool(recorded and recorded[0].parents)


def _parents(root: Path, observation) -> bool:
    """Whether the PLANNED project has repository parents: the lineage store's
    own contract reads (``repository_lineage._read_contract``), answered by
    the planned namespace."""
    from literate_ai.adapters.repository_updates import planned_lineage_authority

    selection, _lineage = planned_lineage_authority(root, observation)
    return bool(selection.parents)


def content_step(*, origin_provider=None, validator=None, after_phase=None):
    """The content owner step. Arguments are internal composition seams
    (tests model the initializing origin and inject validator outcomes and
    crash points); the public composer uses the defaults."""
    from literate_ai.adapters.project_layout_update import OwnerStep, StepPlan

    class ContentStep(OwnerStep):
        name = OWNER
        successor = True

        def _origin(self):
            from literate_ai.adapters.project_initialization import (
                discover_installed_initialization_origin,
            )

            return origin_provider or discover_installed_initialization_origin

        def _adapter(self, observation=None):
            from literate_ai.adapters.project_updates import (
                FilesystemProjectUpdateAdapter,
            )

            options = {"origin_provider": self._origin()}
            if observation is not None:
                options["_observation"] = observation
            return FilesystemProjectUpdateAdapter(**options)

        def plan(self, root: Path, decisions: dict) -> StepPlan:
            raise ProjectLayoutPlanError(
                "predecessor_unavailable",
                "the content step plans only after its layout predecessors",
            )

        def plan_after(self, root: Path, decisions: dict, planned) -> StepPlan:
            from literate_ai.adapters.catalog_import import CatalogImportError
            from literate_ai.adapters.project_layout_composite_content import (
                plan_composite_content,
            )
            from literate_ai.adapters.project_layout_content_observation import (
                PredecessorUpdateObservation,
            )
            from literate_ai.adapters.project_layout_predecessor import (
                mark_prospective,
            )
            from literate_ai.adapters.project_reparenting import (
                RepositoryReparentError,
            )
            from literate_ai.adapters.project_update_journal import effect_rows
            from literate_ai.adapters.project_updates import ProjectUpdateError
            from literate_ai.adapters.repository_lineage import (
                GitRepositoryLineageError,
                RepositoryLineageStoreError,
            )
            from literate_ai.adapters.repository_updates import RepositoryUpdateError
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
                    composite = plan_composite_content(
                        Path(root),
                        choices,
                        raw,
                        provider=_provider(),
                        origin_provider=self._origin(),
                        observation=observation,
                    )
                    effects = tuple(effect_rows(list(composite.writes)))
                    observation.close()
                    return StepPlan(
                        self.name,
                        _composite_identity(composite, choices, effects),
                        effects,
                        True,
                        (),
                        composite,
                    )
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
                effects = _effects(plan, root, choices, resolutions, observation)
                observation.close()
            except (
                ProjectUpdateError,
                ProjectError,
                ProjectLayoutPlanError,
                RepositoryLineageStoreError,
                RepositoryUpdateError,
                RepositoryReparentError,
                GitRepositoryLineageError,
                CatalogImportError,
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
            from literate_ai.adapters.project_validation import ProjectValidationError
            from literate_ai.adapters.update_merge import parse_resolutions

            root = Path(root)
            choices, raw = _inputs(plan.get("content_decisions") or None)
            try:
                _require_custody(root)
                if _live_parents(root):
                    return self._apply_composite(root, bound, choices, raw)
                live = self._adapter().plan(root)
                resolutions = {} if raw is None else parse_resolutions(raw, live.files)
                effects = _effects(live, root, choices, resolutions)
                if _identity(live, choices, effects) != bound["plan_identity"] or list(
                    effects
                ) != list(bound["effects"]):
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
            except (ProjectUpdateError, ProjectValidationError) as exc:
                raise ProjectLayoutPlanError(
                    "content_refused", f"{exc.code}: {exc.message}"
                ) from exc
            return applied.to_dict()

        def _apply_composite(self, root: Path, bound: dict, choices, raw) -> dict:
            """The composite content's NATIVE re-plan (predecessors published),
            exact identity and effect equality with the bound plan, the owners'
            pre-write checks, then ONE journaled apply under the lineage
            writer's lock, with the composite validator (no side writes)."""
            from literate_ai._cache_lock import CacheLockError, exclusive_cache_lock
            from literate_ai.adapters.catalog_import import CatalogImportError
            from literate_ai.adapters.project_layout_composite_content import (
                composite_validator,
                plan_composite_content,
            )
            from literate_ai.adapters.project_reparenting import (
                RepositoryReparentError,
            )
            from literate_ai.adapters.project_update_compatibility import (
                require_selected_skill_closure,
            )
            from literate_ai.adapters.project_update_journal import (
                ContentJournal,
                effect_rows,
            )
            from literate_ai.adapters.project_updates import ProjectUpdateError
            from literate_ai.adapters.project_validation import ProjectValidationError
            from literate_ai.adapters.repository_lineage import (
                GitRepositoryLineageError,
                RepositoryLineageStoreError,
                _lineage_writer_lock_path,
            )
            from literate_ai.adapters.repository_updates import RepositoryUpdateError
            from literate_ai.adapters.roadmap_dependencies import (
                require_project_roadmap_acyclic,
            )
            from literate_ai.application.roadmap_dependencies import (
                RoadmapDependencyError,
            )

            # The ONE bound provenance timestamp (owner input fixed at planning).
            stamps = [
                row["bound"]["materialized_at"]
                for row in bound["effects"]
                if row.get("proof") == "provenance" and "bound" in row
            ]
            try:
                composite = plan_composite_content(
                    root,
                    choices,
                    raw,
                    provider=_provider(),
                    origin_provider=self._origin(),
                    materialized_at=stamps[0] if len(stamps) == 1 else None,
                )
                effects = effect_rows(list(composite.writes))
                if _composite_identity(composite, choices, effects) != bound[
                    "plan_identity"
                ] or effects != list(bound["effects"]):
                    raise ProjectLayoutPlanError(
                        "closure_changed",
                        "the composite content's fresh native plan differs from "
                        "the bound prospective plan",
                    )
                # The owners' pre-write checks over the one prospective tree
                # (catalog and framework writes together, as the sequential
                # composite sees them after its catalog stage).
                require_selected_skill_closure(root, composite.write_content)
                try:
                    require_project_roadmap_acyclic(root, composite.write_content)
                except RoadmapDependencyError as exc:
                    raise ProjectUpdateError(exc.code, exc.message) from exc
                with exclusive_cache_lock(_lineage_writer_lock_path(root)):
                    journal = ContentJournal(
                        root,
                        bound["plan_identity"],
                        expected=list(bound["effects"]),
                        after_phase=after_phase,
                    ).apply(
                        list(composite.writes),
                        validator=validator or composite_validator,
                    )
            except (
                ProjectUpdateError,
                ProjectValidationError,
                RepositoryUpdateError,
                RepositoryReparentError,
                RepositoryLineageStoreError,
                GitRepositoryLineageError,
                CatalogImportError,
                CacheLockError,
            ) as exc:
                raise ProjectLayoutPlanError(
                    "content_refused",
                    f"{getattr(exc, 'code', 'cache_lock')}: "
                    f"{getattr(exc, 'message', None) or exc}",
                ) from exc
            return {
                **composite.record(),
                "applied": [write["path"] for write in composite.writes],
                "journal": journal,
            }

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

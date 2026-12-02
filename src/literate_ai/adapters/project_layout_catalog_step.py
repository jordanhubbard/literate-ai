"""The update composer's catalog-continuation ``OwnerStep`` (PROJECT-LAYOUT-001 S6).

ORDER: metadata -> catalog -> framework (approved S6-APPROACH §2.3: catalog
plans against P_meta, framework against P_cat; and the existing owner model:
catalog recovery already takes the FRAMEWORK journal as its successor,
``project_layout_catalog_successor``). The catalog owner plans against the
LATEST issued predecessor (P_meta today).

PLAN:

- NO-OP: the owner-issued, canonical, FINITE no-op statement
  (``noop_statement``) holds over the predecessor's prospective view. Its
  complete input closure is the catalog owner's REQUIRED producer record
  ``litai/.literate/imports.json``: without it the owner has no imported
  catalog item to continue (it refuses ``provenance_missing``), and root
  catalog members belong to the framework owner. The step's identity and its
  one effect ARE that statement; it issues no predecessor and writes no
  journal.
- Otherwise (an imports record exists): the catalog owner's REAL prospective
  selection is planned (``plan_contained_catalog_continuation(predecessor=P)``,
  marked prospective so its writer refuses it). An inapplicable plan, or one
  that holds any imported item back (owner blockers / reference decisions),
  blocks typed. An applicable one issues P_cat
  (``project_layout_catalog_predecessor``): the step identity is that
  prospective plan's identity and its first effect binds the planned
  framework token; the framework owner then plans against P_cat. An
  empty-looking catalog plan is NEVER treated as a no-op.

APPLY (under the composer's L1), route (a):

- no-op: the SAME producer over the NATIVE observation and its WHOLE
  statement must equal the bound one.
- otherwise: the SAME catalog planner over the NATIVE observation with the
  metadata journal's custody-declared owner locks normalized away
  (``normalize_owner_lock_inventory``, inventory identity recomputed) and
  ``framework_node`` -> the bound planned token (plan identity recomputed,
  ``bound_catalog_plan_identity``); the WHOLE plan identity and every effect
  must equal the bound ones before the native selection applies. Its journal
  (v3) is NAMED and decoded by the bound identity.
- no-Git: the metadata owner's root journal/envelope are admitted only by the
  owner's exact coordination decoder (``admit_metadata_coordination``) and lie
  outside every curated catalog scope.
"""

from __future__ import annotations

from pathlib import Path

from literate_ai.adapters.project_layout_planning import ProjectLayoutPlanError
from literate_ai.contracts import canonical_identity

OWNER = "catalog"
_PROOF = "P_cat"
_STATEMENT = "literate-ai/project-layout-catalog-no-op@1"


def _blocked(code: str, message: str, rows=()) -> tuple[str, tuple[dict, ...]]:
    blockers = (
        {"code": code, "path": "litai", "owner": OWNER, "reason": message},
        *rows,
    )
    identity = canonical_identity({"owner": OWNER, "blockers": list(blockers)}).uri
    return identity, blockers


def latest_predecessor(planned):
    """The latest ISSUED predecessor in the composer's planning chain."""
    for item in reversed(tuple(planned)):
        if item.predecessor is not None:
            return item.predecessor
    return None


def _imports_coordinate() -> str:
    from literate_ai.contracts import CatalogImportsFile

    return "litai/" + CatalogImportsFile.PATH


def noop_statement(observation) -> dict | None:
    """The catalog owner's ONE canonical no-op statement, or None.

    The SAME producer for the prospective (predecessor-mode) and the native
    observation. Finite: it states only the absence of the owner's required
    imports record at its exact coordinate, which is the owner's complete
    no-op input closure.
    """
    coordinate = _imports_coordinate()
    if coordinate in observation.observations or coordinate in observation.contents:
        return None
    return {
        "schema": _STATEMENT,
        "kind": "catalog-no-op",
        "path": coordinate,
        "imports": None,
    }


def _effects(public: dict, token) -> tuple[dict, ...]:
    from literate_ai.adapters.project_layout_catalog_predecessor import (
        catalog_entries,
    )

    rows = [{"kind": "framework-node", "path": "litai", "token": token}]
    for source, row in catalog_entries(public).items():
        rows.append(
            {
                "kind": row["group"],
                "path": source,
                "row": {k: v for k, v in row.items() if k != "group"},
                "proof": _PROOF,
            }
        )
    # S1a: the reviewed catalog replacement rows this plan bound (the content
    # owner must write exactly these in its one ContentJournal; the composer
    # requires it). Present only when the plan carries them.
    rows.extend(dict(row) for row in public.get("replacements", ()))
    return tuple(rows)


def _require_unobserved(admission) -> None:
    """The admitted owner coordination lies outside every curated catalog
    scope: the catalog observation never reads it (so its plan cannot depend
    on it). Refuse if a curated scope could reach it."""
    from literate_ai.adapters.project_layout_migration import ROOT_COORDINATION

    prefixes, _nodes = admission
    if any(
        prefix != ROOT_COORDINATION and not prefix.startswith(ROOT_COORDINATION + "/")
        for prefix in prefixes
    ):
        raise ProjectLayoutPlanError(
            "foreign_state", "metadata coordination is not at the root container"
        )


def _plan(root: Path, decisions: dict, **options):
    """The catalog owner's plan with ONLY the operator's reference approvals
    that this owner's own plan requires (its ``blocked_references``); the
    composer's decisions are global, and the owner refuses an approval that
    selects nothing of its own. Deterministic: the same producer twice."""
    from literate_ai.adapters.project_layout_planning import (
        plan_contained_catalog_continuation,
    )

    approved = tuple(decisions.get("rewrite_reference", ()))
    public, selection = plan_contained_catalog_continuation(Path(root), (), **options)
    wanted = {row["path"] for row in public["blocked_references"]}
    references = tuple(path for path in approved if path in wanted)
    if references:
        del selection
        public, selection = plan_contained_catalog_continuation(
            Path(root), references, **options
        )
    return public, selection, references


def catalog_step():
    from literate_ai.adapters.project_layout_update import OwnerStep, StepPlan

    class CatalogStep(OwnerStep):
        name = OWNER
        successor = True

        def plan(self, root: Path, decisions: dict) -> StepPlan:
            raise ProjectLayoutPlanError(
                "predecessor_unavailable",
                "the catalog step plans only after its metadata predecessor",
            )

        def plan_after(self, root: Path, decisions: dict, planned) -> StepPlan:
            from literate_ai.adapters.project_layout_catalog_predecessor import (
                catalog_predecessor,
            )
            from literate_ai.adapters.project_layout_planning import (
                observe_project_layout,
                plan_contained_catalog_continuation,
            )

            previous = latest_predecessor(planned)
            if previous is None:
                identity, blockers = _blocked(
                    "project.layout.predecessor_unavailable",
                    "no issued predecessor to plan against",
                )
                return StepPlan(self.name, identity, (), False, blockers)
            from literate_ai.adapters.project_layout_continuation import (
                completed_catalog_prefix,
            )
            from literate_ai.adapters.project_layout_framework_step import (
                already_applied_plan,
            )

            try:
                already = already_applied_plan(
                    self.name, root, previous, completed_catalog_prefix, "P_cat-journal"
                )
            except ProjectLayoutPlanError as exc:
                identity, blockers = _blocked(exc.code, str(exc))
                return StepPlan(self.name, identity, (), False, blockers)
            if already is not None:
                return already
            try:
                observation = observe_project_layout(Path(root), predecessor=previous)
                statement = noop_statement(observation)
                del observation
                if statement is not None:
                    return StepPlan(
                        self.name,
                        canonical_identity(statement).uri,
                        (statement,),
                        True,
                        (),
                    )
                public, selection, references = _plan(
                    root, decisions, predecessor=previous
                )
                if not public["applicable"] or public["blockers"]:
                    identity, blockers = _blocked(
                        "project.layout.catalog_owner_blocked",
                        "imported catalog items need their required owners or "
                        "reviewed reference decisions",
                        (
                            *(
                                {"code": "project.layout.catalog_item_blocked", **row}
                                for row in public["blockers"]
                            ),
                            *(
                                {
                                    "code": "project.layout.reference_authority",
                                    "decision": "--rewrite-reference",
                                    **row,
                                }
                                for row in public["blocked_references"]
                            ),
                        ),
                    )
                    return StepPlan(self.name, identity, (), False, blockers)

                def plan_again(approvals, root=Path(root), previous=previous):
                    return plan_contained_catalog_continuation(
                        root, approvals, predecessor=previous
                    )

                value = catalog_predecessor(
                    public, selection, references, plan_again=plan_again
                )
            except ProjectLayoutPlanError as exc:
                identity, blockers = _blocked(exc.code, str(exc))
                return StepPlan(self.name, identity, (), False, blockers)
            return StepPlan(
                self.name,
                public["plan_identity"],
                _effects(public, public["framework_node"]),
                True,
                (),
                public,
                value,
            )

        def apply_bound(self, root: Path, bound: dict, decisions: dict, plan) -> dict:
            from literate_ai.adapters.project_layout_catalog_continuation import (
                bound_catalog_plan_identity,
            )
            from literate_ai.adapters.project_layout_continuation import (
                apply_catalog_continuation,
            )
            from literate_ai.adapters.project_layout_framework_step import (
                _metadata_admissions,
            )
            from literate_ai.adapters.project_layout_planning import (
                observe_project_layout,
            )

            identities = {row["owner"]: row["plan_identity"] for row in plan["steps"]}
            options = _metadata_admissions(Path(root), identities["metadata"])
            if "metadata_journal" in options:
                # No-Git / project-scoped coordination: the owner's root journal
                # and envelope are outside the catalog owner's curated scopes
                # (never observed, so nothing is waived), but they must still be
                # EXACTLY the owner's current coordination (decoder custody,
                # active envelope naming this metadata step), never by name.
                from literate_ai.adapters.project_layout_predecessor import (
                    admit_metadata_coordination,
                )

                admission = admit_metadata_coordination(
                    Path(root), options["metadata_journal"]
                )
                _require_unobserved(admission)
            effects = bound["effects"]
            if effects and effects[0].get("kind") != "framework-node":
                native = noop_statement(
                    observe_project_layout(
                        Path(root), lock_custody=options["lock_custody"]
                    )
                )
                if (
                    not bound["applicable"]
                    or native is None
                    or effects != [native]
                    or bound["plan_identity"] != canonical_identity(native).uri
                ):
                    raise ProjectLayoutPlanError(
                        "closure_changed",
                        "the catalog owner's native no-op statement differs from "
                        "the bound one; refused before it wrote",
                    )
                return {"owner": OWNER, "status": "no-op", "statement": native}
            # Route (a): the SAME producer over the NATIVE observation, with
            # the metadata journal's custody-declared owner locks normalized
            # away (identity recomputed) and ``framework_node`` -> the bound
            # planned token (identity recomputed); the WHOLE plan identity and
            # every effect must equal the bound ones.
            token = effects[0]["token"]
            live, selection, _references = _plan(
                root, decisions, lock_custody=options["lock_custody"]
            )
            if (
                not bound["applicable"]
                or not live["applicable"]
                or live["blockers"]
                or bound_catalog_plan_identity(live, token) != bound["plan_identity"]
                or list(_effects(live, token)) != effects
            ):
                raise ProjectLayoutPlanError(
                    "closure_changed",
                    "the catalog owner's fresh native plan differs from the bound "
                    "prospective plan under the declared normalization",
                )
            return apply_catalog_continuation(
                selection,
                live["plan_identity"],
                bound={
                    "plan_identity": bound["plan_identity"],
                    "framework_node": token,
                },
            )

        def applied(self, root: Path, plan_identity: str) -> bool:
            import os

            from literate_ai.adapters.project_layout_continuation import (
                _decode_intent,
                journal_path,
            )

            if not os.path.lexists(journal_path(Path(root), plan_identity)):
                # A no-op step (statement identity) writes no journal.
                return False
            _decode_intent(Path(root), plan_identity)
            return True

        def protected_names(self, root: Path, plan_identity: str) -> dict:
            """§7.3 rev4 §4: this owner's names in protected directories,
            decoded from its OWN journal intent (none for a no-op step)."""
            import os

            from literate_ai.adapters.project_layout_continuation import (
                _catalog_own,
                _decode_intent,
                journal_path,
            )
            from literate_ai.adapters.project_layout_historical_retention import (
                scoped_names,
            )

            if not os.path.lexists(journal_path(Path(root), plan_identity)):
                return {}
            journal, intent = _decode_intent(Path(root), plan_identity)
            return scoped_names(Path(root), _catalog_own(root, journal, intent))

        def compensate(self, root: Path, plan_identity: str) -> dict:
            if not self.applied(root, plan_identity):
                return {"owner": OWNER, "status": "no-op"}
            from literate_ai.adapters.project_layout_continuation import (
                recover_catalog_continuation,
            )

            return recover_catalog_continuation(Path(root), plan_identity)

        def archive(self, root: Path, plan_identity: str) -> dict:
            # The completed journal is RETAINED in place (as the framework
            # owner's): the renewal/finalization owners locate it by this
            # bound identity.
            if not self.applied(root, plan_identity):
                return {"owner": OWNER, "status": "no-op"}
            from literate_ai.adapters.project_layout_continuation import (
                _decode_intent,
                marker_present,
            )

            journal, intent = _decode_intent(Path(root), plan_identity)
            # The ONE canonical marker reader: owner-issued v3 markers bound to
            # this exact intent and their own creation witness.
            if not marker_present(journal, intent, "completed") or marker_present(
                journal, intent, "rolled-back"
            ):
                raise ProjectLayoutPlanError(
                    "recovery_conflict",
                    "only a completed catalog journal is retained after commit",
                )
            return {"journal": str(journal), "retained": True}

    return CatalogStep()


__all__ = ["OWNER", "catalog_step", "latest_predecessor", "noop_statement"]

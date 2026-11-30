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
  marked prospective so its writer refuses it) and the step BLOCKS typed
  ``predecessor_unavailable``: issuing P_cat (renamed entries + rewritten
  imports/bases) is not implemented, so no successor can plan against it. An
  empty-looking catalog plan is NOT treated as a no-op (no derived-ID waiver).

APPLY (no-op only, under the composer's L1): the SAME producer runs over the
NATIVE observation (metadata journal owner-lock custody) and its WHOLE
statement must equal the bound one.
"""

from __future__ import annotations

from pathlib import Path

from literate_ai.adapters.project_layout_planning import ProjectLayoutPlanError
from literate_ai.contracts import canonical_identity

OWNER = "catalog"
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
                public, _selection = plan_contained_catalog_continuation(
                    Path(root),
                    tuple(decisions.get("rewrite_reference", ())),
                    predecessor=previous,
                )
            except ProjectLayoutPlanError as exc:
                identity, blockers = _blocked(exc.code, str(exc))
                return StepPlan(self.name, identity, (), False, blockers)
            identity, blockers = _blocked(
                "project.layout.predecessor_unavailable",
                "catalog continuation issues no planned predecessor yet; its "
                "successors cannot plan against it",
                (
                    {
                        "code": "project.layout.owner_planning_pending",
                        "path": "litai",
                        "owner": OWNER,
                        "plan_identity": public["plan_identity"],
                    },
                ),
            )
            return StepPlan(self.name, identity, (), False, blockers, public)

        def apply_bound(self, root: Path, bound: dict, decisions: dict, plan) -> dict:
            from literate_ai.adapters.project_layout_framework_step import (
                _metadata_admissions,
            )
            from literate_ai.adapters.project_layout_planning import (
                observe_project_layout,
            )

            identities = {row["owner"]: row["plan_identity"] for row in plan["steps"]}
            options = _metadata_admissions(Path(root), identities["metadata"])
            native = noop_statement(
                observe_project_layout(Path(root), lock_custody=options["lock_custody"])
            )
            if (
                not bound["applicable"]
                or native is None
                or bound["effects"] != [native]
                or bound["plan_identity"] != canonical_identity(native).uri
            ):
                raise ProjectLayoutPlanError(
                    "closure_changed",
                    "the catalog owner's native no-op statement differs from the "
                    "bound one; refused before it wrote",
                )
            return {"owner": OWNER, "status": "no-op", "statement": native}

        def applied(self, root: Path, plan_identity: str) -> bool:
            # The only applicable catalog step is the no-op: no journal.
            return False

        def compensate(self, root: Path, plan_identity: str) -> dict:
            return {"owner": OWNER, "status": "no-op"}

        def archive(self, root: Path, plan_identity: str) -> dict:
            return {"owner": OWNER, "status": "no-op"}

    return CatalogStep()


__all__ = ["OWNER", "catalog_step", "latest_predecessor", "noop_statement"]

"""The update composer's finalization ``OwnerStep`` (PROJECT-LAYOUT-001 S6).

Design §5.2 / S6-APPROACH §2.3: finalization has NO new observer. Its closure
is the set of Component source namespaces the planned catalog and framework
intents leave behind, bound to their live (unrenamed) directory nodes. The
records come ONLY from the issuing owners' own predecessor facts
(``PlannedPredecessor.components``, frozen at issue from the owners' own
``_component_records``), never from a name list or a walk.

PLAN (``plan_after``): consumes the LATEST issued link of the closed chain
(P_fw, or P_cat/P_meta when later owners issued none). The step identity binds
the framework, catalog and renewal step identities and its effects.

- Empty closure: the owner's canonical, finite no-op statement.
- Non-empty closure: one ``source-namespace`` row per Component (owner,
  record, live directory node). The source closers require completed normal
  producer renewal, so a non-empty closure without a planned renewal step is
  a typed blocker (``owner_planning_pending``: renewal), never applied.

It ISSUES P_fin (its own snapshot/context, so registry lookups stay
unambiguous). For a non-empty closure P_fin removes every member of each
closed namespace in the chain's prospective view (rows bound by the single
capture owner); an empty closure issues a fact-free link.

APPLY (``apply_bound``, under L1, after the framework/catalog/renewal steps):
the SAME producer over NATIVE facts (the applied, bound framework/catalog
journals' ``components`` and live directory nodes) must equal the bound
statement exactly, else ``closure_changed`` before any write. Only a FRESH
native selection applies (``apply_finalization`` refuses a predecessor-bound
one: ``prospective_apply``), through the existing owners
``finalize_catalog_components`` / ``finalize_framework_components``.

RECOVERY (design §7.1): finalization owns no journal and no recovery API.
Closing records live in the framework/catalog journals, whose owners' own
recovery restores sources; ``compensate`` writes nothing and the metadata
rollback's closed residue dispatch admits nothing for this owner.
"""

from __future__ import annotations

import weakref
from dataclasses import dataclass
from pathlib import Path

from literate_ai.adapters.project_layout_planning import ProjectLayoutPlanError
from literate_ai.contracts import canonical_identity

OWNER = "finalization"
_PROOF = "P_fin"
_STATEMENT = "literate-ai/project-layout-finalization-closure@1"
_CLOSERS = ("catalog", "framework")


def _fail(code: str, message: str):
    raise ProjectLayoutPlanError(code, message)


@dataclass(frozen=True, slots=True, weakref_slot=True)
class FinalizationSelection:
    """One finalization closure; admitted only by identity (no constructor
    outside this module's producer)."""

    root: Path
    identities: tuple  # ((owner, plan identity), ...) of the bound steps
    statement: dict


_ISSUED: dict[int, weakref.ref] = {}


def _admit(value: FinalizationSelection) -> FinalizationSelection:
    key = id(value)

    def release(dead):
        if _ISSUED.get(key) is dead:
            _ISSUED.pop(key, None)

    _ISSUED[key] = weakref.ref(value, release)
    return value


def require_original_finalization(value) -> FinalizationSelection:
    ref = _ISSUED.get(id(value))
    if type(value) is not FinalizationSelection or ref is None or ref() is not value:
        _fail("predecessor_invalid", "finalization selection lacks its admission")
    return value


def _record_row(owner: str, record, node) -> dict:
    return {
        "kind": "source-namespace",
        "owner": owner,
        "path": record["source_root"],
        "destination": record["destination_root"],
        "manifest_identity": record["manifest_identity"],
        "target_names": list(record["target_names"]),
        "node": list(node),
        "proof": _PROOF,
    }


def _statement(identities: dict, rows: list) -> dict:
    return {
        "schema": _STATEMENT,
        "kind": "finalization-closure" if rows else "finalization-no-op",
        "framework": identities.get("framework"),
        "catalog": identities.get("catalog"),
        "renewal": identities.get("renewal"),
        "effects": rows,
    }


def _source_node(root: Path, path: str):
    from literate_ai.adapters.exclusive_directory import directory_node

    try:
        return directory_node(Path(root) / path)
    except (OSError, ValueError) as exc:
        raise ProjectLayoutPlanError(
            "capture_changed", f"Component source namespace is not live: {path}"
        ) from exc


def _chain_records(previous) -> list[tuple[str, dict]]:
    """Each closing owner's records from its OWN issued link (latest link
    per owner wins; P_meta issues none)."""
    from literate_ai.adapters.project_layout_predecessor import (
        _thaw,
        require_original_predecessor,
    )

    require_original_predecessor(previous)
    found: dict[str, list] = {}
    link = previous
    while link is not None:
        if link.owner in _CLOSERS and link.owner not in found:
            found[link.owner] = [_thaw(row) for row in link.components]
        link = link.previous
    return [(owner, record) for owner in _CLOSERS for record in found.get(owner, ())]


def plan_finalization(root: Path, identities: dict, previous) -> FinalizationSelection:
    """Predecessor-mode closure (read-only); marked prospective."""
    from literate_ai.adapters.project_layout_predecessor import mark_prospective

    rows = [
        _record_row(owner, record, _source_node(root, record["source_root"]))
        for owner, record in _chain_records(previous)
    ]
    selection = _admit(
        FinalizationSelection(
            Path(root),
            tuple(sorted(identities.items())),
            _statement(identities, rows),
        )
    )
    return mark_prospective(selection, previous)


def native_finalization(root: Path, identities: dict) -> FinalizationSelection:
    """The SAME closure from the APPLIED owners' bound journals (native)."""
    import os

    from literate_ai.adapters import project_layout_continuation as catalog
    from literate_ai.adapters import project_layout_framework_transaction as tx

    root = Path(root)
    rows = []
    catalog_identity = identities.get("catalog")
    if catalog_identity is not None and os.path.lexists(
        catalog.journal_path(root, catalog_identity)
    ):
        journal, intent = catalog._decode_intent(root, catalog_identity)
        if not catalog.marker_present(
            journal, intent, "completed"
        ) or catalog.marker_present(journal, intent, "rolled-back"):
            _fail("closure_changed", "catalog placement is not completed")
        rows.extend(
            _record_row("catalog", record, _source_node(root, record["source_root"]))
            for record in intent["components"]
        )
    framework_identity = identities.get("framework")
    if framework_identity is None:
        _fail("predecessor_unavailable", "finalization needs the framework step")
    _journal, intent = tx._decode(root, framework_identity)
    rows.extend(
        _record_row("framework", record, _source_node(root, record["source_root"]))
        for record in intent["components"]
    )
    return _admit(
        FinalizationSelection(
            root, tuple(sorted(identities.items())), _statement(identities, rows)
        )
    )


def apply_finalization(selection) -> dict:
    """The ONE mutating finalization entrypoint (fresh native selection only)."""
    from literate_ai.adapters.project_layout_catalog_finalization import (
        finalize_catalog_components,
    )
    from literate_ai.adapters.project_layout_framework_finalization import (
        finalize_framework_components,
    )
    from literate_ai.adapters.project_layout_predecessor import refuse_prospective

    require_original_finalization(selection)
    refuse_prospective(selection)
    statement = selection.statement
    if not statement["effects"]:
        return {"owner": OWNER, "status": "no-op", "statement": statement}
    owners = {row["owner"] for row in statement["effects"]}
    results = {}
    if "catalog" in owners:
        results["catalog"] = finalize_catalog_components(
            selection.root,
            statement["catalog"],
            successor_plan_identity=statement["framework"],
        )
    if "framework" in owners:
        results["framework"] = finalize_framework_components(
            selection.root, statement["framework"]
        )
    return {"owner": OWNER, "status": "applied", "results": results}


def admit_finalization_residue(root, base, expected) -> set[str]:
    """Closed residue dispatch (G8): this owner writes no journal and no node
    of its own (closing records belong to the framework/catalog journals and
    their decoders), so it admits NOTHING; anything else stays observed and
    refuses in the metadata rollback."""
    if type(expected) is not str or not expected.startswith("sha256:"):
        _fail("recovery_conflict", "finalization step identity required")
    return set()


def _issue(root: Path, previous, selection: FinalizationSelection):
    """P_fin: own snapshot/context; removes each closed namespace's members
    from the chain's prospective view (bound by the single capture owner)."""
    from literate_ai.adapters.project_layout_planning import observe_project_layout
    from literate_ai.adapters.project_layout_predecessor import issue_predecessor
    from literate_ai.projects import ProjectConfigurationSnapshot, ProjectContext

    removed = {}
    rows = selection.statement["effects"]
    if rows:
        observation = observe_project_layout(Path(root), predecessor=previous)
        for row in rows:
            prefix = row["path"]
            members = {
                path: dict(value)
                for path, value in observation.observations.items()
                if path == prefix or path.startswith(prefix + "/")
            }
            if prefix not in members:
                _fail("capture_changed", f"closed namespace is not observed: {prefix}")
            removed.update(members)
        del observation
    snapshot = ProjectConfigurationSnapshot(
        previous.snapshot.root,
        previous.snapshot.definition,
        previous.snapshot.content,
        previous.snapshot.manifest_path,
        None,
    )
    context = ProjectContext(
        previous.context.root, previous.context.framework_root, None
    )

    def current():
        for row in rows:
            if list(_source_node(root, row["path"])) != row["node"]:
                _fail("capture_changed", "closed namespace node changed")

    return issue_predecessor(
        owner=OWNER,
        plan_identity=canonical_identity(selection.statement).uri,
        root=Path(root),
        root_node=previous.root_node,
        created={},
        contents={},
        renamed={},
        removed=removed,
        snapshot=snapshot,
        context=context,
        current=current,
        previous=previous,
    )


def _blocked(code: str, message: str, rows=()) -> tuple[str, tuple[dict, ...]]:
    blockers = (
        {"code": code, "path": "litai", "owner": OWNER, "reason": message},
        *rows,
    )
    identity = canonical_identity({"owner": OWNER, "blockers": list(blockers)}).uri
    return identity, blockers


def finalization_step():
    from literate_ai.adapters.project_layout_catalog_step import latest_predecessor
    from literate_ai.adapters.project_layout_update import OwnerStep, StepPlan

    class FinalizationStep(OwnerStep):
        name = OWNER
        successor = True

        def plan(self, root: Path, decisions: dict) -> StepPlan:
            raise ProjectLayoutPlanError(
                "predecessor_unavailable",
                "the finalization step plans only after its predecessors",
            )

        def plan_after(self, root: Path, decisions: dict, planned) -> StepPlan:
            previous = latest_predecessor(planned)
            steps = {item.owner: item for item in planned}
            if previous is None or "framework" not in steps:
                identity, blockers = _blocked(
                    "project.layout.predecessor_unavailable",
                    "no issued framework predecessor to finalize",
                )
                return StepPlan(self.name, identity, (), False, blockers)
            identities = {
                owner: steps[owner].plan_identity
                for owner in ("catalog", "framework", "renewal")
                if owner in steps
            }
            try:
                selection = plan_finalization(Path(root), identities, previous)
                statement = selection.statement
                if statement["effects"] and (
                    "renewal" not in steps or not steps["renewal"].applicable
                ):
                    identity, blockers = _blocked(
                        "project.layout.owner_planning_pending",
                        "closing Component source namespaces requires the "
                        "renewal owner's planned step",
                        tuple(
                            {
                                "code": "project.layout.owner_planning_pending",
                                "path": row["path"],
                                "owners": ["renewal"],
                            }
                            for row in statement["effects"]
                        ),
                    )
                    return StepPlan(self.name, identity, (), False, blockers)
                value = _issue(Path(root), previous, selection)
            except ProjectLayoutPlanError as exc:
                identity, blockers = _blocked(exc.code, str(exc))
                return StepPlan(self.name, identity, (), False, blockers)
            return StepPlan(
                self.name,
                canonical_identity(statement).uri,
                (statement,),
                True,
                (),
                selection,
                value,
            )

        def apply_bound(self, root: Path, bound: dict, decisions: dict, plan) -> dict:
            identities = {
                row["owner"]: row["plan_identity"]
                for row in plan["steps"]
                if row["owner"] in ("catalog", "framework", "renewal")
            }
            selection = native_finalization(Path(root), identities)
            if (
                not bound["applicable"]
                or bound["effects"] != [selection.statement]
                or bound["plan_identity"]
                != canonical_identity(selection.statement).uri
            ):
                raise ProjectLayoutPlanError(
                    "closure_changed",
                    "the finalization owner's native closure differs from the "
                    "bound one; refused before it wrote",
                )
            return apply_finalization(selection)

        def applied(self, root: Path, plan_identity: str) -> bool:
            # No journal of its own: closing records belong to the
            # framework/catalog journals (their owners' recovery, §7.1).
            return False

        def compensate(self, root: Path, plan_identity: str) -> dict:
            return {"owner": OWNER, "delegated": list(_CLOSERS)}

        def archive(self, root: Path, plan_identity: str) -> dict:
            return {"owner": OWNER, "retained_in": list(_CLOSERS)}

    return FinalizationStep()


__all__ = [
    "OWNER",
    "FinalizationSelection",
    "admit_finalization_residue",
    "apply_finalization",
    "finalization_step",
    "native_finalization",
    "plan_finalization",
    "require_original_finalization",
]

"""The update composer's finalization ``OwnerStep`` (PROJECT-LAYOUT-001 S6).

Design §5.2 / S6-APPROACH §2.3: the closure is the set of Component source
namespaces the planned catalog and framework intents leave behind, bound to
their live (unrenamed) directory nodes (one ``lstat`` per source root). The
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
unambiguous). An empty closure issues a fact-free link and performs no
capture. A NON-EMPTY closure is NOT fact-only reuse: P_fin's removal rows
need the chain's prospective view of the OLD namespaces, so ``_issue`` runs
ONE capture-owner read selected to exactly the closed source roots
(``_capture(selected_scopes=<roots>, predecessor=)``, which keeps those
scopes and re-proves the chain current). Planning runs inside ONE shared
framework read budget R (``framework_read_budget``, ``_MAX_ENTRIES``) and
every node the capture owner scans or stats, nested currentness re-plans and
the source-root ``lstat`` included, is charged BEFORE the read
(``charged_captures``); exhaustion is the owner's typed refusal.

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
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

from literate_ai.adapters.project_layout_planning import ProjectLayoutPlanError
from literate_ai.contracts import canonical_identity

OWNER = "finalization"
_PROOF = "P_fin"
_STATEMENT = "literate-ai/project-layout-finalization-closure@2"
_CLOSERS = ("catalog", "framework")
# int13 CONTRACT CORRECTION (closure model; for Codex review). A source row
# states WHICH closure its existing closer performs, never inferred from the
# live namespace:
#   "namespace": the whole original source namespace retires (catalog rows and
#     framework Components the converter did NOT record:
#     ``closing.close_component_source``); P_fin removes every member.
#   "controls": a framework Component whose ``component.md`` is placed by the
#     ``recorded-converter-file`` owner (the 1.3.1 converter's wrapper, whose
#     namespace holds the retained native application implementation declared
#     by ``.literate/legacy-lift-shift.json``). Only its exact original
#     coordination controls are archived (``controls.close_source_controls``);
#     the namespace directory and the application payload stay live with their
#     native nodes, bytes and security, so P_fin removes ONLY the controls.
# Planning derives it from the framework owner's public plan (the action
# owner of ``<source>/component.md``); native apply from the bound journal's
# entries (``controls.is_recorded``) — the same fact, compared exactly.
_RECORDED_OWNER = "recorded-converter-file"


def _fail(code: str, message: str):
    raise ProjectLayoutPlanError(code, message)


@dataclass(frozen=True, slots=True, weakref_slot=True)
class FinalizationSelection:
    """One finalization closure; admitted only by identity (no constructor
    outside this module's producer). ``statement`` is a recursively frozen
    mapping; ``plain()`` returns a comparable plain copy."""

    root: Path
    identities: tuple  # ((owner, plan identity), ...) of the bound steps
    statement: object  # MappingProxy (frozen at admission)

    def plain(self) -> dict:
        from literate_ai.adapters.project_layout_predecessor import _thaw

        return _plain(_thaw(self.statement))


def _plain(value):
    if isinstance(value, dict):
        return {key: _plain(item) for key, item in value.items()}
    if isinstance(value, tuple):
        return [_plain(item) for item in value]
    return value


# id -> (weakref, root, identities, statement object, statement identity):
# admission binds every field object AND the closure's canonical identity.
_ISSUED: dict[int, tuple] = {}


def _admit(root: Path, identities: dict, statement: dict) -> FinalizationSelection:
    from literate_ai.adapters.project_layout_predecessor import _freeze

    value = FinalizationSelection(
        Path(root), tuple(sorted(identities.items())), _freeze(statement)
    )
    key = id(value)

    def release(dead):
        old = _ISSUED.get(key)
        if old is not None and old[0] is dead:
            _ISSUED.pop(key, None)

    _ISSUED[key] = (
        weakref.ref(value, release),
        value.root,
        value.identities,
        value.statement,
        canonical_identity(statement).uri,
    )
    return require_original_finalization(value)


def require_original_finalization(value) -> FinalizationSelection:
    record = _ISSUED.get(id(value))
    if (
        type(value) is not FinalizationSelection
        or record is None
        or record[0]() is not value
        or object.__getattribute__(value, "root") is not record[1]
        or object.__getattribute__(value, "identities") is not record[2]
        or object.__getattribute__(value, "statement") is not record[3]
        or canonical_identity(value.plain()).uri != record[4]
    ):
        _fail("predecessor_invalid", "finalization selection lacks its admission")
    return value


def _coordination(record) -> list[str]:
    """int12: the EXACT original source coordination members this row's
    closer holds and retires with the namespace. Derived from the closing
    record through the placing owners' ONE inventory function
    (``_coordination_coordinates``: the same coordinates their journals bind
    as ``source_coordination`` and ``component_namespace_closing`` holds),
    never from a name pattern or a walk of the live namespace."""
    from literate_ai.adapters.project_layout_continuation import (
        _coordination_coordinates,
    )

    source = record["source_root"]
    members = sorted(_coordination_coordinates([record]).values())
    if any(
        not path.startswith(source + "/") or "/" in path[len(source) + 1 :]
        for path in members
    ):
        _fail("closure_changed", "source coordination escapes its namespace")
    return members


def recorded_sources(public_plan) -> frozenset:
    """Framework source roots whose ``component.md`` the public framework plan
    places through the recorded converter owner (exact coordinate)."""
    roots = set()
    for _group, rows in public_plan.items():
        if type(rows) is not dict:
            continue
        for path, row in rows.items():
            if (
                type(path) is str
                and path.endswith("/component.md")
                and isinstance(row, dict)
                and row.get("owner") == _RECORDED_OWNER
            ):
                roots.add(path[: -len("/component.md")])
    return frozenset(roots)


def _closure(owner: str, record, recorded) -> str:
    if owner == "framework" and record["source_root"] in recorded:
        return "controls"
    return "namespace"


def _record_row(owner: str, record, node, closure: str) -> dict:
    if closure not in ("namespace", "controls") or (
        closure == "controls" and owner != "framework"
    ):
        _fail("closure_changed", "unknown source closure")
    return {
        "kind": "source-namespace",
        "closure": closure,
        "owner": owner,
        "path": record["source_root"],
        "destination": record["destination_root"],
        "manifest_identity": record["manifest_identity"],
        "target_names": list(record["target_names"]),
        "coordination": _coordination(record),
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
    from literate_ai.adapters.project_layout_planning import _CAPTURE_CHARGE

    charge = _CAPTURE_CHARGE.get()
    if charge is not None:
        charge(Path(root), path)  # charged BEFORE the read
    from literate_ai._filesystem import UnsafeFilesystemPathError

    try:
        return directory_node(Path(root) / path)
    except (OSError, ValueError, UnsafeFilesystemPathError) as exc:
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
            if link.applied:
                # int11: an APPLIED link (completed prefix) states no
                # prospective components; its records are its completed
                # journal's, through the owner's ONE decoder (exactly what
                # ``native_finalization`` reads at the bound apply).
                link.require_current()
                found[link.owner] = _applied_records(
                    link.root, link.owner, link.plan_identity
                )
            else:
                found[link.owner] = [_thaw(row) for row in link.components]
        link = link.previous
    return [(owner, record) for owner in _CLOSERS for record in found.get(owner, ())]


def _applied_records(root: Path, owner: str, identity: str) -> list:
    """A completed placing owner's component records from its journal."""
    from literate_ai.adapters import project_layout_continuation as catalog
    from literate_ai.adapters import project_layout_framework_transaction as tx

    if owner == "catalog":
        journal, intent = catalog._decode_intent(root, identity)
        if not catalog.marker_present(
            journal, intent, "completed"
        ) or catalog.marker_present(journal, intent, "rolled-back"):
            _fail("closure_changed", "catalog placement is not completed")
        return list(intent["components"])
    if owner == "framework":
        _journal, intent = tx._decode(root, identity)
        return list(intent["components"])
    _fail("closure_changed", f"{owner} is not a closing owner")


def plan_finalization(
    root: Path, identities: dict, previous, *, recorded: frozenset
) -> FinalizationSelection:
    """Predecessor-mode closure (read-only); marked prospective.

    ``recorded`` (REQUIRED): ``recorded_sources`` of the framework owner's
    public plan; a recorded Component's row closes only its controls."""
    from literate_ai.adapters.project_layout_predecessor import mark_prospective

    if type(recorded) is not frozenset:
        _fail("closure_changed", "recorded Component roots must be explicit")
    rows = [
        _record_row(
            owner,
            record,
            _source_node(root, record["source_root"]),
            _closure(owner, record, recorded),
        )
        for owner, record in _chain_records(previous)
    ]
    selection = _admit(Path(root), identities, _statement(identities, rows))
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
            _record_row(
                "catalog",
                record,
                _source_node(root, record["source_root"]),
                "namespace",
            )
            for record in intent["components"]
        )
    framework_identity = identities.get("framework")
    if framework_identity is None:
        _fail("predecessor_unavailable", "finalization needs the framework step")
    _journal, intent = tx._decode(root, framework_identity)
    from literate_ai.adapters import project_layout_framework_source_controls as ctl

    rows.extend(
        _record_row(
            "framework",
            record,
            _source_node(root, record["source_root"]),
            "controls" if ctl.is_recorded(intent, record) else "namespace",
        )
        for record in intent["components"]
    )
    return _admit(root, identities, _statement(identities, rows))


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
    statement = selection.plain()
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
    """P_fin: own snapshot/context. A non-empty closure removes each closed
    namespace's members from the chain's prospective view: ONE real
    predecessor-mode capture (re-proving the chain), every observed node and
    source root charged to the shared read budget R."""
    from literate_ai.adapters.project_layout_planning import _capture
    from literate_ai.adapters.project_layout_predecessor import issue_predecessor
    from literate_ai.projects import ProjectConfigurationSnapshot, ProjectContext

    removed = {}
    rows = selection.plain()["effects"]
    if rows:
        roots = tuple(sorted(row["path"] for row in rows))
        # The single capture owner, selected to EXACTLY the old namespaces it
        # keeps in the returned prospective view (never a fabricated row).
        observations, _contents = _capture(
            Path(root), selected_scopes=roots, predecessor=previous
        )
        for row in rows:
            prefix = row["path"]
            if observations.get(prefix, {}).get("kind") != "directory":
                _fail("capture_changed", f"closed namespace is not observed: {prefix}")
            if row["closure"] == "controls":
                # int13: ONLY the exact bound controls leave the view; the
                # retained namespace and its application payload stay visible.
                members = {}
                for path in row["coordination"]:
                    if observations.get(path, {}).get("kind") != "file":
                        _fail(
                            "capture_changed", f"closed control is not observed: {path}"
                        )
                    members[path] = dict(observations[path])
            else:
                members = {
                    path: dict(value)
                    for path, value in observations.items()
                    if path == prefix or path.startswith(prefix + "/")
                }
            removed.update(members)
        del observations, _contents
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
        plan_identity=canonical_identity(selection.plain()).uri,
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


@contextmanager
def _budgeted():
    """ONE shared read budget R for this owner's planning; every capture-owner
    read is charged before it happens."""
    from literate_ai.adapters.project_layout_framework_observation import (
        _charge_framework_read,
        framework_read_budget,
    )
    from literate_ai.adapters.project_layout_planning import charged_captures

    with framework_read_budget() as budget:

        def charge(root, path):
            _charge_framework_read(budget, Path(root), path)

        with charged_captures(charge):
            yield budget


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
                with _budgeted():
                    return self._plan(root, identities, previous, steps)
            except ProjectLayoutPlanError as exc:
                identity, blockers = _blocked(exc.code, str(exc))
                return StepPlan(self.name, identity, (), False, blockers)

        def _plan(self, root, identities, previous, steps) -> StepPlan:
            selection = plan_finalization(
                Path(root),
                identities,
                previous,
                recorded=recorded_sources(steps["framework"].private or {}),
            )
            statement = selection.plain()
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
            statement = selection.plain()
            if (
                not bound["applicable"]
                or bound["effects"] != [statement]
                or bound["plan_identity"] != canonical_identity(statement).uri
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


# int17: register the ORIGINAL residue decoder with the metadata owner from
# THIS module body (never baselined at a callback).
__import__(
    "literate_ai.adapters.project_layout_migration", fromlist=["_"]
).register_successor_residue("finalization", admit_finalization_residue)

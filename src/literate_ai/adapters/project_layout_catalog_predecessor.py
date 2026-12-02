"""P_cat: the catalog continuation owner's issued predecessor (S6, PROJECT-LAYOUT-001).

Issued ONLY from the catalog owner's own REAL prospective selection, planned
against the issued chain (P_meta today). The catalog transaction COPIES every
selected placement and resident/reference rewrite into its journal (``after``)
and renames that fresh node to its destination, moving each original into
``before`` (``project_layout_continuation._stage``/``apply_catalog_continuation``).
So every placed or rewritten coordinate is CREATED (planned bytes, mode,
security policy) and every moved source is REMOVED (its bound prospective-view
row). Directories the transaction creates under ``litai/`` are CREATED with the
owner's own ``_directory_inventory`` mode rule (the legacy directory's mode),
and Component destination coordination it stages is CREATED as the owner's
fresh one-byte lock at 0o600. Nothing is renamed in place.

Currentness: ``require_current`` re-runs the catalog owner's OWN planner over
the previous link with the same reference approvals and requires the exact
same plan identity (the metadata predecessor's pattern), then the chain's.
"""

from __future__ import annotations

from pathlib import Path

from literate_ai.adapters.project_layout_observation import current_identity
from literate_ai.adapters.project_layout_planning import ProjectLayoutPlanError

_GROUPS = ("placements", "resident_edits", "reference_edits")

# f (catalog plan_again OBSERVE/DERIVE reuse) stays OFF until the R1 read
# ledger is complete and proven: every transition/lock-planning read
# (ComponentLockStore, ResolutionAudit, ProjectConfigurationStore.read,
# catalog loads, source namespace census and searches, positive AND
# negative) must sit inside a read owner, shown by the catalog I/O-guard
# harness (tests/critical/test_project_layout_observe_derive.py) with no
# guarded primitive reached and an identical plan. Until then currentness
# is today's full plan_again at every boundary.
CATALOG_OBSERVATION_PROVEN = False
_COORDINATION_BYTES = b"\0"


def _fail(message):
    raise ProjectLayoutPlanError("predecessor_invalid", message)


def catalog_entries(plan) -> dict:
    """PURE public entries of a decoded catalog plan, in the writer's order.

    The writer's ``_entries`` (which refuses a prospective plan) assigns the
    same order; no native/prospective policy here."""
    result = {}
    for group in _GROUPS:
        for source, row in sorted(plan[group].items()):
            if source in result:
                _fail("catalog action coordinates overlap")
            result[source] = {
                **row,
                "destination": row.get("destination", source),
                "group": group,
            }
    return result


def _component_records(selection):
    records = []
    for endpoint in selection.component_endpoints:
        names = endpoint.target_names
        if (
            endpoint.producer_transition is None
            or type(names) is not tuple
            or any(type(name) is not str for name in names)
        ):
            # The writer refuses such an endpoint (``_bind_transitions``).
            raise ProjectLayoutPlanError(
                "component_fencing_unavailable",
                "original Component transition owner required",
            )
        records.append(
            {
                "source_root": endpoint.source_root,
                "destination_root": endpoint.destination_root,
                "manifest_identity": endpoint.manifest_identity,
                "target_names": list(names),
            }
        )
    return records


def catalog_predecessor(public, selection, references, *, plan_again):
    """Issue P_cat from the catalog owner's REAL prospective selection.

    ``plan_again()`` is the catalog owner's own planner over the same previous
    link and approvals (``plan_contained_catalog_continuation``); it is the
    issued fact's currentness check, never an effect.
    """
    import hashlib

    from literate_ai.adapters import project_layout_continuation as native
    from literate_ai.adapters.project_layout_framework_predecessor import (
        _created_policy,
        _parents,
        _view_security,
    )
    from literate_ai.adapters.project_layout_migration import _identity
    from literate_ai.adapters.project_layout_predecessor import (
        issue_predecessor,
        planned_directory_token,
        predecessor_for,
        require_original_predecessor,
    )
    from literate_ai.projects import (
        ProjectConfigurationSnapshot,
        ProjectContext,
        parse_project_configuration,
    )

    previous = predecessor_for(selection.snapshot, selection.context)
    require_original_predecessor(previous)
    plan = selection.public_plan
    if (
        public != plan
        or not plan["applicable"]
        or plan["blockers"]
        # §7.3 A5: or the RETAINED-SHARED Q node token (re-validated live).
        or plan["framework_node"]
        != planned_directory_token(previous, "litai", retained=True)
    ):
        _fail("P_cat requires the applicable prospective public plan it issues")
    root = Path(selection.context.root)
    observations = selection.observations
    created, contents, removed, rewritten = {}, {}, {}, {}
    source_security = {}
    entries = catalog_entries(plan)
    for source, row in entries.items():
        destination = row["destination"]
        data = selection.rewritten_contents.get(
            source, selection.original_contents.get(source)
        )
        bound = observations.get(source)
        if (
            type(data) is not bytes
            or _identity(data) != row["to"]
            or bound is None
            or bound.get("kind") != "file"
            or bound.get("identity") != row["from"]
            or bound.get("mode") != row["mode"]
        ):
            _fail(f"catalog source is not a bound view file: {source}")
        if destination == source:
            rewritten[source] = dict(bound)
        else:
            if destination in observations:
                _fail(f"catalog destination is observed: {destination}")
            removed[source] = dict(bound)
        # A fresh COPY keeps the original's owner/group/ACL policy
        # (``_stage`` applies it and refuses otherwise).
        source_security[source] = _view_security(previous, root, source)
        created[destination] = {
            "kind": "file",
            "mode": row["mode"],
            "identity": row["to"],
            "size": len(data),
            "security": _created_policy(source_security[source], row["mode"]),
        }
        contents[destination] = data
    # Directories: the owner's ``_directory_inventory`` rule over the view (a
    # missing destination parent takes its legacy directory's mode).
    for row in entries.values():
        for coordinate in _parents(row["destination"]):
            if coordinate in observations or coordinate in created:
                continue
            if not coordinate.startswith("litai/"):
                _fail("new catalog parent is outside contained authority")
            old = observations.get(coordinate.removeprefix("litai/"))
            if old is None or old.get("kind") != "directory":
                _fail(f"new catalog parent has no legacy directory: {coordinate}")
            parent = next(
                p
                for p in reversed(_parents(coordinate))
                if p in observations or p in created
            )
            policy = (
                created[parent]["security"]
                if parent in created
                else _view_security(previous, root, parent)
            )
            created[coordinate] = {
                "kind": "directory",
                "mode": old["mode"],
                "security": _created_policy(policy, old["mode"]),
            }
    # Component destination coordination the transaction stages at apply
    # (``native._stage_coordination``): absent -> CREATED one-byte 0o600 lock
    # (nearest bound parent's policy, fails closed under a default ACL, as for
    # P_fw); present -> preexisting and unchanged; present+empty refuses.
    identity = "sha256:" + hashlib.sha256(_COORDINATION_BYTES).hexdigest()
    records = _component_records(selection)
    for path in native._coordination_coordinates(records):
        if path in created:
            _fail(f"catalog coordination is also a payload: {path}")
        bound = observations.get(path)
        if bound is not None:
            if bound.get("kind") != "file" or not bound.get("size"):
                _fail(f"destination coordination needs its owner: {path}")
            continue
        parent = next(
            p for p in reversed(_parents(path)) if p in observations or p in created
        )
        policy = (
            created[parent]["security"]
            if parent in created
            else _view_security(previous, root, parent)
        )
        created[path] = {
            "kind": "file",
            "mode": 0o600,
            "identity": identity,
            "size": len(_COORDINATION_BYTES),
            "security": _created_policy(policy, 0o600),
        }
        contents[path] = _COORDINATION_BYTES
    manifest = previous.snapshot.manifest_path.relative_to(root).as_posix()
    planned_manifest = contents.get(manifest, previous.snapshot.content)
    snapshot = ProjectConfigurationSnapshot(
        root,
        parse_project_configuration(planned_manifest),
        planned_manifest,
        previous.snapshot.manifest_path,
        None,
    )
    context = ProjectContext(root, previous.context.framework_root, None)
    identity_bound = plan["plan_identity"]
    approvals = tuple(references)
    observation = [None]

    def current():
        if CATALOG_OBSERVATION_PROVEN:
            # C.OBSERVE at this boundary (first boundary: recorded full
            # proof); equal -> that proof's identity; else today's full
            # plan_again with its own errors.
            fresh_identity = current_identity(
                observation, lambda: plan_again(approvals)[0]["plan_identity"]
            )
        else:
            # Full plan_again fallback (R1 read ledger not yet proven).
            fresh, _selection = plan_again(approvals)
            fresh_identity = fresh["plan_identity"]
        if fresh_identity != identity_bound:
            raise ProjectLayoutPlanError(
                "plan_stale", "the catalog predecessor's inputs changed"
            )
        # The planned copy policy is each source's CURRENT security identity
        # (a chain-created source's planned policy, else the live node's).
        for source, security in source_security.items():
            if _view_security(previous, root, source) != security:
                raise ProjectLayoutPlanError(
                    "capture_changed", f"catalog source security changed: {source}"
                )

    return issue_predecessor(
        owner="catalog",
        plan_identity=identity_bound,
        root=root,
        root_node=previous.root_node,
        created=created,
        contents=contents,
        renamed={},
        removed=removed,
        rewritten=rewritten,
        snapshot=snapshot,
        context=context,
        current=current,
        previous=previous,
        components=records,
    )


__all__ = ["catalog_entries", "catalog_predecessor"]

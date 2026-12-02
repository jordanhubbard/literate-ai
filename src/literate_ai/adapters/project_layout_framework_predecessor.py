"""P_fw: the framework owner's issued predecessor (S6 step 9, PROJECT-LAYOUT-001).

Issued ONLY from the framework owner's own REAL prospective selection (planned
against an issued predecessor chain). The framework transaction COPIES every
selected replacement into its journal (``after``) and renames that fresh node
to its destination, moving each original into ``before``. So every placed or
rewritten coordinate is CREATED (planned bytes, mode, security policy) and
every moved source is REMOVED (its bound prospective-view row). Directories
the transaction creates under ``litai/`` are CREATED with the policy the
owner applies (its ``_directories`` rule). Nothing is renamed in place.

``framework_declarations`` reads the APPLIED transaction journal: the native
nodes it recorded for each published node, which normalization requires.
"""

from __future__ import annotations

import os
from pathlib import Path, PurePosixPath

from literate_ai.adapters.project_layout_planning import ProjectLayoutPlanError


def _fail(message):
    raise ProjectLayoutPlanError("predecessor_invalid", message)


def _parents(path):
    parts = PurePosixPath(path).parts[:-1]
    return ["/".join(parts[:count]) for count in range(1, len(parts) + 1)]


def _created_policy(security, mode):
    """A fresh node's expected policy: the bound policy, at the planned mode."""
    if security.get("kind") == "posix":
        return {**security, "mode": mode}
    return dict(security)


_COORDINATION_BYTES = b"\0"


def _component_records(selection, plan):
    """The transaction's OWN Component records for ``plan`` (its writer
    derives exactly these at apply, ``_component_records``)."""
    from literate_ai.adapters import project_layout_framework_transaction as tx

    return tx._component_records(selection, tx._action_entries(plan))


def _coordination(records):
    """The transaction's own Component coordination coordinates for ``records``."""
    import hashlib

    from literate_ai.adapters import project_layout_continuation as native

    identity = "sha256:" + hashlib.sha256(_COORDINATION_BYTES).hexdigest()
    return {
        path: {"source": source, "identity": identity}
        for path, source in native._coordination_coordinates(records).items()
    }


def _view_security(previous, root, path):
    """The bound security of a view coordinate: a chain creation's planned
    policy, else the live node's CURRENT identity (re-proved by ``current``)."""
    from literate_ai.adapters.project_layout_native_security import (
        native_security_identity,
    )

    link = previous
    while link is not None:
        if path in link.created:
            row = link.created[path]
            if "security" not in row:
                _fail(f"planned coordinate lacks its security policy: {path}")
            from literate_ai.adapters.project_layout_predecessor import _thaw

            return _thaw(row["security"])
        link = link.previous
    # A live native security read is an R1 read owner (plain call outside
    # an observation).
    from literate_ai.adapters.project_layout_observation import observed_call

    return observed_call(
        "native_security.identity", native_security_identity, Path(root) / path
    )


def framework_predecessor(public, selection):
    """Issue P_fw from the framework owner's REAL prospective selection."""
    from literate_ai.adapters.project_layout_framework_ingress import (
        require_current_observed_framework_selection,
        require_original_observed_framework_selection,
    )
    from literate_ai.adapters.project_layout_framework_plan import ACTION_GROUPS
    from literate_ai.adapters.project_layout_predecessor import (
        issue_predecessor,
        planned_directory_token,
        require_original_predecessor,
    )

    require_original_observed_framework_selection(selection)
    previous = selection.resources.predecessor
    if previous is None:
        _fail("only a predecessor-bound framework selection issues P_fw")
    require_original_predecessor(previous)
    plan = selection.public_plan
    if (
        public != plan
        or not plan["applicable"]
        # The token names the chain link that CREATES ``litai`` (P_meta,
        # also when a later link such as P_cat extends the chain), or, under
        # the metadata owner's APPLIED link (PARTIAL), the native node that
        # link's custody vouches for (``planned_directory_token``).
        # §7.3 A5: or the RETAINED-SHARED Q node token, whose Q row and
        # child-set rule the token itself re-validates live.
        or plan["framework_node"]
        != planned_directory_token(previous, "litai", retained=True)
    ):
        _fail("P_fw requires the applicable prospective public plan it issues")
    root = Path(selection.context.root)
    observations = selection.observations
    created, contents, removed, rewritten = {}, {}, {}, {}
    entries = {}
    for group in (
        "owned_creations",
        *(g for g in ACTION_GROUPS if g != "owned_creations"),
    ):
        for source, row in sorted(plan[group].items()):
            if source in entries:
                _fail("framework action coordinates overlap")
            entries[source] = {**row, "destination": row.get("destination", source)}
    for source, row in entries.items():
        destination = row["destination"]
        data = selection.rewritten_contents[destination]
        if row["from"] is None:
            if destination in observations:
                _fail(f"framework creation target is observed: {destination}")
            parent = next(
                (p for p in reversed(_parents(destination)) if p in observations),
                None,
            )
            if parent is None:
                _fail(f"framework creation has no bound parent: {destination}")
            security = _created_policy(
                _view_security(previous, root, parent), row["mode"]
            )
        else:
            bound = observations.get(source)
            if bound is None or bound.get("kind") != "file":
                _fail(f"framework source is not a bound view file: {source}")
            # A fresh COPY keeps the original's owner/group/ACL policy.
            security = _created_policy(
                _view_security(previous, root, source), row["mode"]
            )
            if destination == source:
                rewritten[source] = dict(bound)
            else:
                removed[source] = dict(bound)
        created[destination] = {
            "kind": "file",
            "mode": row["mode"],
            "identity": row["to"],
            "size": len(data),
            "security": security,
        }
        contents[destination] = data
    # Directories: the transaction's own ``_directories`` rule over the view.
    for source, row in entries.items():
        parents = set(_parents(row["destination"]))
        if row["from"] is not None:
            parents.update(_parents(source))
        for coordinate in sorted(parents, key=lambda name: (name.count("/"), name)):
            if coordinate in observations or coordinate in created:
                continue
            if not coordinate.startswith("litai/"):
                _fail("new framework action parent is outside contained authority")
            old = observations.get(coordinate.removeprefix("litai/"))
            mode = old["mode"] if old and old["kind"] == "directory" else 0o755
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
                "mode": mode,
                "security": _created_policy(policy, mode),
            }
    # Component coordination the transaction stages at apply
    # (``native._stage_coordination``) and publishes by rename: every
    # destination writer coordinate the planned view lacks is CREATED as the
    # owner's fresh one-byte lock at 0o600. A destination coordinate already in
    # the view is preexisting and unchanged; an empty one refuses, as apply
    # does. Source coordination stays in place (its closure is the separate
    # finalizer). The policy of a sourceless creation is the nearest bound
    # parent's at the planned mode (fails closed under a default ACL).
    records = _component_records(selection, plan)
    for path, row in _coordination(records).items():
        if path in created:
            _fail(f"framework coordination is also a payload: {path}")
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
            "identity": row["identity"],
            "size": len(_COORDINATION_BYTES),
            "security": _created_policy(policy, 0o600),
        }
        contents[path] = _COORDINATION_BYTES
    # P_fw owns its OWN planned snapshot/context (never a shared pair, so an
    # identity-based registry lookup is unambiguous). The manifest is the
    # framework plan's planned bytes when the plan rewrites it, else the
    # previous link's planned manifest.
    from literate_ai.projects import (
        ProjectConfigurationSnapshot,
        ProjectContext,
        parse_project_configuration,
    )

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

    def current():
        require_current_observed_framework_selection(selection)

    return issue_predecessor(
        owner="framework",
        plan_identity=plan["plan_identity"],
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


def framework_declarations(root, journal):
    """Journal-declared CREATED nodes of an APPLIED framework transaction.

    Native nodes come from the owner's durable intent (published ``after``
    nodes, created directories); the security identity is read live now, so
    normalization compares it with P_fw's planned policy.
    """
    from literate_ai.adapters import project_layout_framework_transaction as tx
    from literate_ai.adapters.project_layout_native_security import (
        native_security_identity,
    )

    root = Path(root)
    expected = journal
    _journal, intent = tx._decode(root, expected)
    if not os.path.lexists(_journal / "placed"):
        _fail("framework journal is not published")
    declared = {}
    for row in intent["entries"].values():
        destination = row["destination"]
        declared[destination] = {
            "kind": "created",
            "node": row["after_node"],
            "security": native_security_identity(root / destination),
        }
    for path, row in intent["coordination"].items():
        if row["preexisting"]:
            continue
        # The owner's fresh one-byte coordination, published by its node.
        declared[path] = {
            "kind": "created",
            "node": row["node"],
            "security": native_security_identity(root / path),
        }
    for path, row in intent["new_directories"].items():
        declared[path] = {
            "kind": "created",
            "node": row["node"],
            "security": native_security_identity(root / path),
        }
    # The owner's own retained journal: exact membership from its intent.
    import hashlib

    from literate_ai.contracts import canonical_identity, canonical_json_bytes

    def digest(data):
        return "sha256:" + hashlib.sha256(data).hexdigest()

    if intent["schema"] != tx._JOURNAL_V4:
        # Older journals carry no owner-issued native witnesses of their
        # control files (intent document, markers): no successor closure.
        _fail("framework journal lacks its control files' native witnesses")
    witnesses = intent["journal_security"]
    placed_node, placed_security, placed = tx.marker_witness(_journal, intent, "placed")
    base = _journal.relative_to(root).as_posix()
    members = {
        base: {
            "node": intent["journal_node"],
            "node_kind": "directory",
            "security": witnesses["."],
        },
        **{
            f"{base}/{name}": {
                "node": node,
                "node_kind": "directory",
                "security": witnesses[name],
            }
            for name, node in intent["journal_directories"].items()
        },
        # Control files: the owner-issued creation witnesses (node + complete
        # security) AND the exact owner bytes.
        f"{base}/intent.json": {
            "node": intent["intent_node"],
            "identity": digest(
                canonical_json_bytes(
                    {**intent, "identity": canonical_identity(intent).uri}
                )
                + b"\n"
            ),
            "node_kind": "file",
            "security": intent["intent_security"],
        },
        f"{base}/placed": {
            "node": placed_node,
            "identity": digest(placed),
            "node_kind": "file",
            "security": placed_security,
        },
    }
    for row in intent["entries"].values():
        if row["from"] is not None:
            # The original preimage moved into ``before`` by its own node.
            members[f"{base}/before/{row['slot']}"] = {
                "node": row["node"],
                "identity": row["from"],
                "node_kind": "file",
                "security": row["security"],
            }
    for path, member in members.items():
        declared[path] = {
            "kind": "owner-journal",
            **member,
            "live_security": native_security_identity(root / path),
        }
    # Parents whose entry lists the transaction changed: every source parent
    # (its original moved out / replaced) and every destination parent.
    for source, row in intent["entries"].items():
        for parent in (
            *(_parents(source) if row["from"] is not None else ()),
            *_parents(row["destination"]),
        ):
            declared.setdefault(parent, {"kind": "parent"})
    return declared, intent


def chain_declarations(root, metadata_intent, framework_journal):
    """The metadata + framework chain's journal declarations, composed.

    A coordinate the metadata step created and the framework step REMOVED is
    superseded (the framework journal recorded its move into ``before``); a
    coordinate both created is declared by the LATER (framework) journal.
    """
    from literate_ai.adapters.project_layout_predecessor import (
        metadata_declarations,
    )

    framework, intent = framework_declarations(root, framework_journal)
    removed = frozenset(
        source
        for source, row in intent["entries"].items()
        if row["from"] is not None and row["destination"] != source
    )
    declared = metadata_declarations(
        root,
        metadata_intent,
        superseded=removed
        | frozenset(path for path, row in framework.items() if row["kind"] != "parent"),
    )
    # A parent row never overrides an earlier link's CREATED declaration.
    for path, row in framework.items():
        if row["kind"] != "parent" or path not in declared:
            declared[path] = row
    return declared

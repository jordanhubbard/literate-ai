"""Fresh catalog-migration producer ownership and native pair history.

The catalog's original intent/history stays immutable. This call's current Root,
actual normal preparation and exact native custody issue the new closing guard.
"""

from __future__ import annotations

import json
import os
import stat
import types
from contextlib import ExitStack
from pathlib import Path

from literate_ai._filesystem import UnsafeFilesystemPathError
from literate_ai.adapters import component_lock_operations as operations
from literate_ai.adapters import project_layout_catalog_successor as successor_owner
from literate_ai.adapters import project_layout_continuation as native
from literate_ai.adapters import project_layout_filesystem as secured_filesystem
from literate_ai.adapters import project_layout_migration as filesystem
from literate_ai.adapters import project_layout_pair_publication as publication
from literate_ai.adapters import project_layout_renewal_security as renewal_security
from literate_ai.adapters.exclusive_directory import (
    directory_node,
    move_file_between_owned_parents_exclusive,
    publish_directory_between_owned_parents_exclusive,
)
from literate_ai.adapters.project_layout_filesystem import (
    charge_access,
    charged_lexists,
)
from literate_ai.adapters.project_layout_lease import (
    current_layout_lease,
    require_layout_lease,
)
from literate_ai.adapters.project_layout_native_identity import (
    bind_native_identity_calls as _bind_native_identity_calls,
)
from literate_ai.adapters.project_layout_native_identity import (
    catalog_intent_wire,
    catalog_renewal_native,
    catalog_renewal_wire,
    native_node,
)
from literate_ai.adapters.project_layout_planning import ProjectLayoutPlanError
from literate_ai.contracts import (
    ContentIdentity,
    canonical_identity,
    canonical_json_bytes,
)
from literate_ai.contracts.paths import canonical_relative_posix_path
from literate_ai.projects import ProjectConfigurationStore

globals().update(
    _bind_native_identity_calls(
        globals(),
        (
            "catalog_intent_wire",
            "catalog_renewal_native",
            "catalog_renewal_wire",
            "native_node",
        ),
    )
)
del _bind_native_identity_calls

_SCHEMA_V1 = "literate-ai/catalog-producer-renewal@1"
_SCHEMA = "literate-ai/catalog-producer-renewal@2"
# @3 (written ONLY when the update composer's renewal step applies it, as the
# catalog continuation owner writes its v3 journal only for a bound step; the
# standalone call keeps @2): the framework producer-renewal v2 witnesses.
# Every file the owner creates is written through ``filesystem._write_witnessed``
# and binds the CREATING descriptor's native witness: ``intent.json`` its own
# node and security (``intent_node``/``intent_security``), each staged
# after-image its security (``after_security``; its node is ``after_node``),
# and each terminal marker is a canonical record of its OWN creation witness
# and this intent's identity. ``before_security`` is the placed preimage's
# security; ``journal_security`` the private directories'. ``bound`` is the
# composer's renewal step identity and ``catalog_journal`` the identity that
# NAMES the catalog owner's journal (its bound step identity for a v3
# catalog journal), so discovery decodes through the original decoders.
_SCHEMA_V3 = "literate-ai/catalog-producer-renewal@3"
# @4 (int17, PROJECT-LAYOUT-001 P2): the STANDALONE call's witnessed profile.
# EXACTLY the @3 owner-issued witness profile (intent, private directories,
# retained slots, terminal markers), with an explicit ``bound: null`` (no
# composer renewal step) and ``catalog_journal`` the native plan identity of
# the UNBOUND catalog journal it names (``_journal_identity``). It lets the
# placing catalog owner admit its standalone renewals as residue under ITS
# identity C. Historical @1/@2 standalone journals stay readable and
# recoverable by the placing owner but carry no witnesses: envelope-less
# owner recovery refuses them typed (recorded compatibility gap).
_SCHEMA_V4 = "literate-ai/catalog-producer-renewal@4"
_WITNESSED = (_SCHEMA_V3, _SCHEMA_V4)
_MARKER_SCHEMA = "literate-ai/catalog-producer-renewal-marker@1"
_V3_FIELDS = (
    "bound",
    "catalog_journal",
    "journal_security",
    "intent_node",
    "intent_security",
)
_DIRECTORIES = ("before", "after")
_MARKERS = {
    "renewed": b"normal catalog producer renewed\n",
    "rolled-back": b"normal catalog producer restored\n",
}
_ADMIT = operations.require_original_prepared_component_lock
_OPERATE = operations.operate_component_lock
_STAGING = renewal_security.hold_owned_staging
_STAGE_BOUND = secured_filesystem.require_stage_bound
_AFTER_IMAGE = renewal_security.stage_after_image


def _fail(message):
    raise ProjectLayoutPlanError("catalog_producer_renewal_conflict", message)


def _witnessed(record):
    """@3 (bound) and @4 (standalone) share ONE owner-issued witness profile;
    @1/@2 never recorded a native witness."""
    return record["schema"] in _WITNESSED


def _tx():
    from literate_ai.adapters import project_layout_framework_transaction

    return project_layout_framework_transaction


def _native_security(path):
    return _tx().native_security_identity(path)


def _witness(value):
    """An exact native creation witness ``(node, security)`` of a file."""
    try:
        node, security = value
        node, security = _tx()._native_witness((list(node), security))
    except (ProjectLayoutPlanError, TypeError, ValueError) as error:
        raise ProjectLayoutPlanError(
            "catalog_producer_renewal_conflict",
            "normal catalog creation witness is malformed",
        ) from error
    return [list(node), security]


def _live(path):
    node, security = _tx()._live_witness(path)
    return [list(node), security]


def _record_identity(record):
    return canonical_identity(catalog_renewal_wire(record)).uri


def _journal_identity(intent):
    """The identity that NAMES the catalog owner's journal: its bound step
    identity for a v3 (composer) journal, else its native plan identity."""
    bound = intent.get("bound")
    return (intent["plan"] if bound is None else bound)["plan_identity"]


def _intent_witness_current(journal, record):
    if [record["intent_node"], record["intent_security"]] != _live(
        journal / "intent.json"
    ):
        _fail("normal catalog intent is not its owner-issued node")


def _write_marker(journal, record, name):
    """Publish one terminal marker; @3/@4 bind its OWN creation witness."""
    if not _witnessed(record):
        filesystem._write(journal / name, _MARKERS[name])
        return
    identity = _record_identity(record)

    def build(node, security):
        return (
            canonical_json_bytes(
                {
                    "schema": _MARKER_SCHEMA,
                    "marker": name,
                    "intent": identity,
                    "node": node,
                    "security": security,
                }
            )
            + b"\n"
        )

    filesystem._write_witnessed(journal / name, build)


def _marker_present(journal, record, name):
    """THE canonical renewal marker reader: False when absent; True only for
    the owner-issued marker of THIS journal. @3: a canonical record naming this
    marker and this exact intent whose recorded creation witness IS the live
    node and security (a same-bytes substitute is another node), and the
    intent it binds is its owner-issued node. @1/@2: the exact owner bytes (no
    native witness was ever recorded)."""
    if _witnessed(record):
        _intent_witness_current(journal, record)
    path = journal / name
    if not os.path.lexists(path):
        return False
    content = filesystem._file(path)[1]
    if not _witnessed(record):
        if content != _MARKERS[name]:
            _fail("normal catalog marker changed")
        return True
    try:
        marker = json.loads(content, object_pairs_hook=native._unique)
    except ValueError:
        _fail("normal catalog marker changed")
    if (
        type(marker) is not dict
        or set(marker) != {"schema", "marker", "intent", "node", "security"}
        or marker["schema"] != _MARKER_SCHEMA
        or marker["marker"] != name
        or marker["intent"] != _record_identity(record)
        or canonical_json_bytes(marker) + b"\n" != content
    ):
        _fail("normal catalog marker changed")
    if _witness((marker["node"], marker["security"])) != _live(path):
        _fail("normal catalog marker is not its owner-issued node")
    return True


def _witnesses_current(root, journal, record, place=None):
    """@3: the owner-issued native witnesses of the intent, the private
    directories, every RETAINED slot (exact node, bytes, mode and full
    security) and of whichever recorded node the coordinate holds.
    ``place``: the coordinate's live path (another base), else root-relative."""
    if place is None:

        def place(coordinate):
            return root / coordinate

    _intent_witness_current(journal, record)
    security = record["journal_security"]
    if _native_security(journal) != security["."] or any(
        _native_security(journal / name) != security[name] for name in _DIRECTORIES
    ):
        _fail("normal catalog private directory security changed")
    for coordinate, row in record["entries"].items():
        # Constraint 4: the bound after-image security is the rewrite policy.
        renewal_security.require_rewrite_policy(row, _fail)
        before = (row["node"], row["from"], row["before_mode"])
        after = (row["after_node"], row["to"], row["after_mode"])
        for name, view, recorded in (
            ("before", before, row["before_security"]),
            ("after", after, row["after_security"]),
        ):
            path = journal / name / row["slot"]
            if not os.path.lexists(path):
                continue
            if native._view(path) != view or _native_security(path) != recorded:
                _fail("normal catalog retained slot is not its recorded node")
        live = native._view(place(coordinate))
        for view, recorded in (
            (before, row["before_security"]),
            (after, row["after_security"]),
        ):
            if live == view and _native_security(place(coordinate)) != recorded:
                _fail("normal catalog pair security changed")


def _path(root, intent, component, target):
    return (
        root
        / "litai/.literate"
        / (
            "catalog-renewal-"
            + canonical_identity(
                {
                    "catalog_intent": canonical_identity(
                        catalog_intent_wire(intent)
                    ).uri,
                    "component": component["source_root"],
                    "target": target,
                }
            ).digest
        )
    )


def _pairs(intent):
    for component in intent["components"]:
        for target in component["target_names"]:
            yield component, target


def _original_rows(intent, component, target):
    names = ("component.lock.json", "component.resolution-audit." + target + ".json")
    result = {}
    for name in names:
        source = component["source_root"] + "/" + name
        row = intent["entries"].get(source)
        history = intent["history"].get(source)
        destination = component["destination_root"] + "/" + name
        kind = (
            "ComponentLock"
            if name == "component.lock.json"
            else "ComponentResolutionAudit"
        )
        if (
            row is None
            or row["destination"] != destination
            or row["group"] != "placements"
            or row["from"] != row["to"]
            or history is None
            or history["identity"] != row["from"]
            or history["kind"] != kind
        ):
            _fail("exact original catalog producer/history pair required")
        result[destination] = source, row
    return result


def _state(root, journal, coordinate, row):
    before = row["node"], row["from"], row["before_mode"]
    after = row["after_node"], row["to"], row["after_mode"]
    actual, saved, staged = (
        native._view(path)
        for path in (
            root / coordinate,
            journal / "before" / row["slot"],
            journal / "after" / row["slot"],
        )
    )
    if actual == before and saved is None and staged == after:
        return "original"
    if actual is None and saved == before and staged == after:
        return "backed-up"
    if actual == after and saved == before and staged is None:
        return "published"
    _fail("catalog producer has ambiguous or foreign native custody")


def _parent(root, journal, record, path):
    if path == journal:
        return tuple(record["journal_node"])
    if path.parent == journal and path.name in record["journal_directories"]:
        return tuple(record["journal_directories"][path.name])
    coordinate = "." if path == root else path.relative_to(root).as_posix()
    if coordinate not in record["original_directories"]:
        _fail("normal publication parent is not in original intent")
    return tuple(record["original_directories"][coordinate])


def _move(root, journal, record, source, target, row, *, after, namespace):
    expected = (
        (row["after_node"], row["to"], row["after_mode"])
        if after
        else (row["node"], row["from"], row["before_mode"])
    )
    node, content, mode = filesystem._file(source)
    if (node, filesystem._identity(content), mode) != expected:
        _fail("normal catalog publication source changed")
    with (
        native._parent_scope(namespace, source.parent),
        native._parent_scope(namespace, target.parent),
    ):
        move_file_between_owned_parents_exclusive(
            source,
            target,
            expected_source=tuple(node),
            expected_source_parent=_parent(root, journal, record, source.parent),
            expected_destination_parent=_parent(root, journal, record, target.parent),
        )
        if filesystem._file(target) != (node, content, mode):
            _fail("normal catalog publication output changed")
        filesystem._flush(source.parent)
        filesystem._flush(target.parent)


def _decode(root, intent, component, target, journal=None):
    """``journal``: the SAME owner journal at another base (the metadata
    rollback's ``future``, in the metadata owner's custody); named exactly
    as ``_path`` names it."""
    path = _path(root, intent, component, target)
    if journal is None:
        filesystem._require_worktree_members(
            root, ((path / "intent.json").relative_to(root).as_posix(),)
        )
    elif journal.name != path.name:
        _fail("normal catalog journal name binds another selection")
    else:
        path = journal
    record = json.loads(
        filesystem._file(path / "intent.json")[1], object_pairs_hook=native._unique
    )
    if type(record) is not dict:
        _fail("invalid original catalog renewal intent")
    fields = {
        "schema",
        "project",
        "plan_identity",
        "catalog_intent_identity",
        "selection",
        "entries",
        "original_directories",
        "journal_node",
        "journal_directories",
        "identity",
    }
    if record.get("schema") in (_SCHEMA, *_WITNESSED):
        fields.add("successor")
    if record.get("schema") in _WITNESSED:
        fields.update(_V3_FIELDS)
    if set(record) != fields:
        _fail("invalid original catalog renewal intent fields")
    identity = record.pop("identity")
    if (
        record["schema"] not in (_SCHEMA_V1, _SCHEMA, *_WITNESSED)
        or record["project"] != str(root)
        or record["plan_identity"] != intent["plan"]["plan_identity"]
        or record["catalog_intent_identity"]
        != canonical_identity(catalog_intent_wire(intent)).uri
        or canonical_identity(record).uri != identity
    ):
        _fail("catalog renewal intent differs from its actual parent")
    record = catalog_renewal_native(record)
    if record.get("successor") is not None:
        successor_owner.validate_successor_binding(record["successor"])
    v3 = _witnessed(record)
    if v3:
        from literate_ai.adapters.project_layout_predecessor import _security_shape

        if record["schema"] == _SCHEMA_V3:
            if type(record["bound"]) is not str:
                _fail("normal catalog renewal bound step identity required")
            ContentIdentity.parse_uri(record["bound"])
        elif record["bound"] is not None:
            # @4: the standalone profile binds NO composer step, explicitly.
            _fail("normal standalone catalog renewal binds a composer step")
        elif intent.get("bound") is not None:
            # @4 partition (Codex int17): a standalone renewal names ONLY an
            # UNBOUND placing catalog journal; never a composer-bound one.
            _fail("normal standalone catalog renewal names a bound catalog journal")
        if record["catalog_journal"] != _journal_identity(intent):
            _fail("normal catalog renewal names another catalog journal")
        record["intent_node"], record["intent_security"] = _witness(
            (record["intent_node"], record["intent_security"])
        )
        if (
            type(record["journal_security"]) is not dict
            or set(record["journal_security"]) != {".", *_DIRECTORIES}
            or not all(map(_security_shape, record["journal_security"].values()))
        ):
            _fail("normal catalog directory security witnesses malformed")
    selection = record["selection"]
    if (
        type(selection) is not dict
        or set(selection)
        != {
            "source_root",
            "destination_root",
            "manifest_identity",
            "target",
            "flavors",
            "flavor_roots",
            "prepared_plan_identity",
            "component_lock_identity",
            "catalog_audit_identity",
        }
        or any(
            selection[key] != component[key]
            for key in ("source_root", "destination_root", "manifest_identity")
        )
        or selection["target"] != target
    ):
        _fail("catalog normal selection changed")
    for key in (
        "prepared_plan_identity",
        "component_lock_identity",
        "catalog_audit_identity",
    ):
        ContentIdentity.parse_uri(selection[key])
    if type(selection["flavors"]) is not list or any(
        type(value) is not str for value in selection["flavors"]
    ):
        _fail("invalid original normal Flavor selection")
    if type(selection["flavor_roots"]) is not list:
        _fail("invalid original normal Flavor roots")
    for value in selection["flavor_roots"]:
        canonical_relative_posix_path(value, label="normal Flavor root")
    originals = _original_rows(intent, component, target)
    if type(record["entries"]) is not dict or set(record["entries"]) != set(originals):
        _fail("normal catalog producer inventory changed")
    for index, (coordinate, row) in enumerate(sorted(record["entries"].items())):
        source, original = originals[coordinate]
        if (
            type(row) is not dict
            or set(row)
            != {
                "source",
                "slot",
                "node",
                "after_node",
                "from",
                "to",
                "before_mode",
                "after_mode",
                *(("after_security", "before_security") if v3 else ()),
            }
            or (
                row["source"],
                row["slot"],
                row["node"],
                row["from"],
                row["before_mode"],
            )
            != (
                source,
                f"{index:05d}",
                original["after_node"],
                original["to"],
                original["mode"],
            )
        ):
            _fail("normal beforeimage is not original catalog placement")
        native._node(row["node"])
        native._node(row["after_node"])
        if v3:
            _witness((row["after_node"], row["after_security"]))
            _witness((row["node"], row["before_security"]))
            # Constraint 4: the bound after-image security IS the rewrite
            # policy of the recorded predecessor security.
            renewal_security.require_rewrite_policy(row, _fail)
        ContentIdentity.parse_uri(row["to"])
        if type(row["after_mode"]) is not int or row["after_mode"] != stat.S_IMODE(
            row["after_node"][2]
        ):
            _fail("normal replacement mode changed")
    parents = {".": native_node(intent["plan"]["root_node"])}
    for coordinate in ("litai/.literate", component["destination_root"]):
        parents[coordinate] = intent["original_directories"].get(coordinate) or intent[
            "new_directories"
        ].get(coordinate, {}).get("node")
    if record["original_directories"] != parents or any(
        node is None for node in parents.values()
    ):
        _fail("normal catalog parent mapping changed")
    native._node(record["journal_node"], directory=True)
    if type(record["journal_directories"]) is not dict or set(
        record["journal_directories"]
    ) != {"before", "after"}:
        _fail("normal catalog private directories changed")
    for node in record["journal_directories"].values():
        native._node(node, directory=True)
    return path, record


def _journal_current(root, journal, record):
    filesystem._require_worktree_members(
        root,
        (
            *record["entries"],
            (journal / "intent.json").relative_to(root).as_posix(),
            *(
                (journal / name / row["slot"]).relative_to(root).as_posix()
                for name in ("before", "after")
                for row in record["entries"].values()
            ),
        ),
    )
    if (
        list(directory_node(journal)) != record["journal_node"]
        or filesystem._file(journal / "intent.json")[1]
        != canonical_json_bytes(
            {
                **catalog_renewal_wire(record),
                "identity": canonical_identity(catalog_renewal_wire(record)).uri,
            }
        )
        + b"\n"
    ):
        _fail("normal catalog native intent changed")
    if not native._names(journal) <= {"intent.json", "before", "after", *_MARKERS}:
        _fail("normal catalog journal gained unknown data")
    slots = {row["slot"] for row in record["entries"].values()}
    for name, node in record["journal_directories"].items():
        if (
            list(directory_node(journal / name)) != node
            or not native._names(journal / name) <= slots
        ):
            _fail("normal catalog private custody changed")
    for name in _MARKERS:
        _marker_present(journal, record, name)
    if _witnessed(record):
        _witnesses_current(root, journal, record)
    for coordinate, node in record["original_directories"].items():
        if (
            list(directory_node(root if coordinate == "." else root / coordinate))
            != node
        ):
            _fail("normal catalog original parent changed")


def _guard(
    root,
    parent,
    intent,
    lease,
    namespace,
    *,
    active=None,
    recovering=False,
    successor=None,
):
    _bindings()
    require_layout_lease(lease, root)
    outputs = {}
    observed_successors = []
    for component, target in _pairs(intent):
        path = _path(root, intent, component, target)
        if not os.path.lexists(path):
            continue
        path, record = _decode(root, intent, component, target)
        _journal_current(root, path, record)
        if record.get("successor") is not None:
            observed_successors.append(record["successor"])
        if (
            path != active
            and not recovering
            and (
                not _marker_present(path, record, "renewed")
                or _marker_present(path, record, "rolled-back")
            )
        ):
            _fail("another normal catalog renewal must finish or recover first")
        for coordinate, row in record["entries"].items():
            if row["source"] in outputs:
                _fail("normal producer histories overlap")
            state = _state(root, path, coordinate, row)
            expected = "original" if row["from"] == row["to"] else "published"
            if path != active and not recovering and state != expected:
                _fail("other normal catalog pair is not at its completed postimage")
            outputs[row["source"]] = row
    if observed_successors:
        if successor is None:
            if not recovering:
                _fail(
                    "explicit original successor identity required for normal renewal"
                )
            successor = observed_successors[0]
        if any(binding != successor for binding in observed_successors):
            _fail("normal catalog histories name different successor epochs")
    native._current(
        root,
        parent,
        intent,
        namespace,
        lease=lease,
        successor=successor,
        recovering=recovering,
    )
    shadowed = (
        successor_owner.require_catalog_successor(
            root, parent, intent, lease, namespace, successor, recovering=recovering
        )
        if successor is not None
        else set()
    )
    for source, row in intent["entries"].items():
        if source in outputs:
            if (
                not native._matches(
                    native._view(parent / "before" / row["slot"]), row, original=True
                )
                or native._view(parent / "after" / row["slot"]) is not None
                or os.path.lexists(root / source)
            ):
                _fail("original catalog source history changed")
        elif (
            source not in shadowed
            and native._entry_state(root, parent, source, row) != "published"
        ):
            _fail("original nonrenewed catalog postimage changed")
    _bindings()


def _stage(
    root,
    parent,
    intent,
    component,
    prepared,
    lease,
    namespace,
    *,
    successor=None,
    bound=None,
):
    planner, target, flavors, roots = _ADMIT(prepared)
    if bound is not None:
        ContentIdentity.parse_uri(bound)
    elif intent.get("bound") is not None:
        # @4 partition (Codex int17): refused BEFORE any write.
        _fail("standalone catalog renewal under a composer-bound catalog journal")
    _guard(root, parent, intent, lease, namespace, successor=successor)
    path = _path(root, intent, component, target)
    if os.path.lexists(path):
        _fail("catalog producer already retains original renewal intent")
    payloads = {
        component["destination_root"] + "/component.lock.json": canonical_json_bytes(
            prepared.result.lock.to_dict()
        )
        + b"\n",
        component["destination_root"]
        + "/component.resolution-audit."
        + target
        + ".json": canonical_json_bytes(prepared.result.catalog_audit.to_dict())
        + b"\n",
    }
    originals = _original_rows(intent, component, target)
    # Native snapshots all precede private staging and remain fixed afterwards.
    parents = {".": native_node(intent["plan"]["root_node"])}
    for coordinate in ("litai/.literate", component["destination_root"]):
        parents[coordinate] = list(directory_node(root / coordinate))
    # Constraint 4: held-parent mkdirat/openat staging; witnesses from the
    # held descriptors (never a later path capture).
    # Core held stage (RENEWAL-INTEGRATION-PLAN §4 REVISION 2): the shared
    # parent, the stage and its areas stay HELD by descriptor for every staged
    # write below (after-images and the intent are created relative to the
    # held area/stage descriptors). The namespace mutation scope covers the
    # creation only, as before; publication runs only after the block.
    with ExitStack() as staging:
        with native._parent_scope(namespace, path.parent):
            incoming, held_parent, held = staging.enter_context(
                _STAGING(path.parent, ".catalog-renewal-", _DIRECTORIES, _fail)
            )
        _STAGE_BOUND(incoming, held)
        if held_parent != parents["litai/.literate"]:
            _fail("catalog producer staging parent is not the original custody parent")
        entries = {}
        for index, coordinate in enumerate(sorted(originals)):
            source, original = originals[coordinate]
            payload = payloads[coordinate]
            node, content, mode = filesystem._file(root / coordinate)
            if (node, filesystem._identity(content), mode) != (
                original["after_node"],
                original["to"],
                original["mode"],
            ):
                _fail("catalog producer no longer has exact placed preimage")
            slot = f"{index:05d}"
            before_security = _native_security(root / coordinate)
            if filesystem._file(root / coordinate)[0] != node:
                _fail("catalog producer placed preimage changed during capture")
            # Constraint 4 (both @2 and @3): the rewrite keeps its predecessor's
            # owner, group and ACL at the ordinary replacement mode (0o600),
            # applied through the creating descriptor; a mismatch refuses before
            # publication. Only @3 binds the witness into its journal.
            witness = _AFTER_IMAGE(
                incoming / "after" / slot, payload, before_security, _fail
            )
            # The first path-based read inside the stage: bind it first.
            _STAGE_BOUND(incoming, held)
            after_node, after_bytes, after_mode = filesystem._file(
                incoming / "after" / slot
            )
            if list(witness[0]) != list(after_node) or after_bytes != payload:
                _fail("normal catalog after-image is not its creating node")
            entries[coordinate] = {
                "source": source,
                "slot": slot,
                "node": node,
                "after_node": after_node,
                "from": filesystem._identity(content),
                "to": filesystem._identity(after_bytes),
                "before_mode": mode,
                "after_mode": after_mode,
            }
            # @3 and @4 (int17): bound AND standalone production bind the
            # SAME owner-issued witnesses.
            entries[coordinate].update(
                after_security=witness[1], before_security=before_security
            )
        record = {
            "schema": _SCHEMA_V4 if bound is None else _SCHEMA_V3,
            "successor": successor,
            "project": str(root),
            "plan_identity": intent["plan"]["plan_identity"],
            "catalog_intent_identity": canonical_identity(
                catalog_intent_wire(intent)
            ).uri,
            "selection": {
                key: component[key]
                for key in ("source_root", "destination_root", "manifest_identity")
            },
            "entries": entries,
            "original_directories": parents,
            "journal_node": held["."][0],
            "journal_directories": {name: held[name][0] for name in _DIRECTORIES},
        }
        record["selection"].update(
            target=target,
            flavors=list(flavors),
            flavor_roots=[path.relative_to(root).as_posix() for path in roots],
            prepared_plan_identity=prepared.plan.identity.uri,
            component_lock_identity=prepared.result.lock.identity.uri,
            catalog_audit_identity=prepared.result.catalog_audit.identity.uri,
        )
        _STAGE_BOUND(incoming, held)
        # @3 (bound) and @4 (standalone): ONE owner-issued witness profile.
        record.update(
            bound=bound,
            catalog_journal=_journal_identity(intent),
            journal_security={
                ".": held["."][1],
                **{name: held[name][1] for name in _DIRECTORIES},
            },
        )

        def build(node, security):
            # The intent binds its OWN creating descriptor's native witness.
            record["intent_node"] = node
            record["intent_security"] = security
            wire = catalog_renewal_wire(record)
            return (
                canonical_json_bytes({**wire, "identity": canonical_identity(wire).uri})
                + b"\n"
            )

        filesystem._write_witnessed(incoming / "intent.json", build)
        record["intent_node"], record["intent_security"] = _witness(
            (record["intent_node"], record["intent_security"])
        )
        for directory in (incoming / "before", incoming / "after", incoming):
            filesystem._flush(directory)
    _guard(root, parent, intent, lease, namespace, successor=successor)
    with native._parent_scope(namespace, path.parent):
        publish_directory_between_owned_parents_exclusive(
            incoming,
            path,
            expected_source=tuple(record["journal_node"]),
            expected_source_parent=tuple(parents["litai/.literate"]),
            expected_destination_parent=tuple(parents["litai/.literate"]),
        )
    filesystem._flush(path.parent)
    return path, record


def renew_placed_catalog_component(
    root,
    plan_identity,
    *,
    prepared,
    layout_lease,
    successor_plan_identity=None,
    bound=None,
):
    """``bound``: the update composer's renewal step identity (journal @3 with
    owner-issued native witnesses); None for the standalone call, which writes
    the SAME witnessed profile as @4 (``bound: null``, ``catalog_journal`` the
    native identity of the catalog journal it names)."""
    # S6 constraint 2: a predecessor-bound (prospective) selection never
    # applies; only a fresh native selection made after its predecessor.
    from literate_ai.adapters.project_layout_predecessor import refuse_prospective

    refuse_prospective(prepared)
    if bound is not None:
        ContentIdentity.parse_uri(bound)
    check, move, state, publish = (
        _bindings,
        _move,
        _state,
        publication.publish_prepared_pair,
    )
    check()
    planner, target, flavors, roots = _ADMIT(prepared)
    root = Path(root).absolute()
    require_layout_lease(layout_lease, root)
    parent, intent = native._decode_intent(root, plan_identity)
    if bound is None and intent.get("bound") is not None:
        # @4 partition (Codex int17): refused before any producer call/write.
        _fail("standalone catalog renewal under a composer-bound catalog journal")
    successor = (
        successor_owner.observe_catalog_successor(
            root, parent, intent, layout_lease, None, successor_plan_identity
        )
        if successor_plan_identity is not None
        else None
    )
    _guard(root, parent, intent, layout_lease, None, successor=successor)
    # The catalog owner's ONE canonical marker reader (v3: owner-issued
    # markers bound to this exact intent and their own creation witness).
    if not native.marker_present(parent, intent, "completed") or (
        native.marker_present(parent, intent, "rolled-back")
    ):
        _fail("normal catalog renewal requires completed original placement")
    matches = [
        row
        for row in intent["components"]
        if root / row["destination_root"] == prepared.component_root
    ]
    if len(matches) != 1 or target not in matches[0]["target_names"]:
        _fail("actual normal preparation selects no original catalog target")
    component = matches[0]
    if os.path.lexists(_path(root, intent, component, target)):
        _fail("normal catalog intent exists; recover before another renewal")
    snapshot = ProjectConfigurationStore(root).read()
    if (
        prepared.catalog_snapshot is None
        or prepared.catalog_snapshot.project is None
        or prepared.catalog_snapshot.project.root != root
        or prepared.catalog_snapshot.project.definition != snapshot.definition
        or prepared.plan.target_name != target
        or prepared.result.lock.target_name != target
        or prepared.result.catalog_audit.component_lock_identity
        != prepared.result.lock.identity
        or prepared.result.catalog_audit.resolver_identity
        != prepared.result.lock.resolver_identity
        or prepared.plan.root_authoring_identity
        != prepared.catalog_snapshot.root_authoring.identity
        or snapshot.definition.project_id != intent["plan"]["project_id"]
    ):
        _fail("actual normal catalog/project/target preparation differs")
    field_names = (
        "root",
        "manifest_path",
        "definition",
        "content",
        "directory_binding",
    )
    original_fields = tuple(
        object.__getattribute__(snapshot, name) for name in field_names
    )

    def snapshot_current():
        if any(
            object.__getattribute__(snapshot, name) is not value
            for name, value in zip(field_names, original_fields, strict=True)
        ):
            _fail("fresh original project snapshot changed")

    def owner_current():
        check()
        _ADMIT(prepared)
        require_layout_lease(layout_lease, root)
        snapshot_current()
        actual = ProjectConfigurationStore(root).read()
        check()
        _ADMIT(prepared)
        if (
            tuple(object.__getattribute__(actual, name) for name in field_names)
            != original_fields
        ):
            _fail("actual current destination project changed")
        prepared.catalog_snapshot.require_unchanged()
        check()
        _ADMIT(prepared)
        snapshot_current()

    owner_current()
    report, status = _OPERATE(
        prepared,
        target=target,
        flavors=flavors,
        flavor_roots=roots,
        planner=planner,
        check=True,
        difference=False,
    )
    owner_current()
    _guard(root, parent, intent, layout_lease, None, successor=successor)
    if (
        type(status) is not int
        or status not in (0, 1)
        or type(report) is not dict
        or report.get("current") is not (status == 0)
        or report.get("schema") != "literate-ai/component-lock-command@1"
        or report.get("mode") != "check"
        or report.get("target") != target
        or report.get("component") != str(prepared.component_root)
        or report.get("resolution_plan_identity") != prepared.plan.identity.uri
        or report.get("component_lock_identity") != prepared.result.lock.identity.uri
        or report.get("catalog_audit_identity")
        != prepared.result.catalog_audit.identity.uri
    ):
        _fail("actual normal check did not establish currentness or renewal need")
    if status == 0:
        return {
            "current": True,
            "writes": False,
            "journal": None,
            "finalized": False,
            "full_containment": False,
            "qualification": False,
        }
    with native._operation(root) as namespace, native._reserve(root, namespace):
        journal, record = _stage(
            root,
            parent,
            intent,
            component,
            prepared,
            layout_lease,
            namespace,
            successor=successor,
            bound=bound,
        )

        def guard():
            owner_current()
            _guard(
                root,
                parent,
                intent,
                layout_lease,
                namespace,
                active=journal,
                successor=successor,
            )

        def complete():
            _write_marker(journal, record, "renewed")
            filesystem._flush(journal)

        return publish(
            root,
            journal,
            record,
            prepared,
            guard=guard,
            state=state,
            move=move,
            complete=complete,
            fail=_fail,
            namespace_owner=namespace,
        )


def recover_catalog_renewals(root, parent, intent, namespace, *, successor=None):
    check, move = _bindings, _move
    check()
    lease = current_layout_lease(root)
    require_layout_lease(lease, root)
    for component, target in _pairs(intent):
        journal = _path(root, intent, component, target)
        if not os.path.lexists(journal):
            continue
        journal, record = _decode(root, intent, component, target)
        _guard(
            root,
            parent,
            intent,
            lease,
            namespace,
            active=journal,
            recovering=True,
            successor=successor,
        )
        for coordinate, row in reversed(tuple(record["entries"].items())):
            state = _state(root, journal, coordinate, row)
            if state == "published":
                move(
                    root,
                    journal,
                    record,
                    root / coordinate,
                    journal / "after" / row["slot"],
                    row,
                    after=True,
                    namespace=namespace,
                )
                _guard(
                    root,
                    parent,
                    intent,
                    lease,
                    namespace,
                    active=journal,
                    recovering=True,
                    successor=successor,
                )
            if state != "original":
                move(
                    root,
                    journal,
                    record,
                    journal / "before" / row["slot"],
                    root / coordinate,
                    row,
                    after=False,
                    namespace=namespace,
                )
                _guard(
                    root,
                    parent,
                    intent,
                    lease,
                    namespace,
                    active=journal,
                    recovering=True,
                    successor=successor,
                )
        if not _marker_present(journal, record, "rolled-back"):
            from literate_ai.adapters.project_layout_historical_scope import (
                scoped_terminal,
            )

            if not scoped_terminal("catalog-renewal", journal):
                _write_marker(journal, record, "rolled-back")
            filesystem._flush(journal)


def _journal_proof(root, journal, record, place=None):
    """Shared canonical proof of one decoded @3 journal's own members: its
    directory node, exact intent bytes, owner-issued native witnesses (intent,
    directories, every retained slot's exact node/bytes/security, the pair's
    held node) and any present marker."""
    if list(directory_node(journal)) != record["journal_node"]:
        _fail("normal catalog journal directory changed")
    wire = catalog_renewal_wire(record)
    if (
        filesystem._file(journal / "intent.json")[1]
        != canonical_json_bytes({**wire, "identity": canonical_identity(wire).uri})
        + b"\n"
    ):
        _fail("normal catalog native intent changed")
    if not native._names(journal) <= {"intent.json", *_DIRECTORIES, *_MARKERS}:
        _fail("normal catalog journal gained unknown data")
    slots = {row["slot"] for row in record["entries"].values()}
    for name, node in record["journal_directories"].items():
        if (
            list(directory_node(journal / name)) != node
            or not native._names(journal / name) <= slots
        ):
            _fail("normal catalog private custody changed")
    _witnesses_current(root, journal, record, place)
    for name in _MARKERS:
        _marker_present(journal, record, name)


def _terminal(journal, record):
    """Shared terminal predicate: the canonical ``renewed`` marker, and no
    ``rolled-back`` marker."""
    if not _marker_present(journal, record, "renewed") or _marker_present(
        journal, record, "rolled-back"
    ):
        _fail("normal catalog renewal is not terminally renewed")


def _owner_decoded(root, base=None):
    """EVERY catalog renewal journal under ``litai/.literate`` (or the
    metadata journal's ``future`` when ``base`` is given), each decoded by the
    ORIGINAL canonical decoders: the catalog owner's journal it names
    (``_decode_intent``) and this owner's ``_decode`` for its (Component,
    target); it must sit at exactly the owner's own coordinate. A candidate
    that does not decode refuses (foreign data under the owner's prefix is
    never skipped or granted). Yields ``(journal, decoded, place)``; the
    caller selects its partition and proves the witnesses."""
    root = Path(root).absolute()
    moved = base is not None
    directory = (Path(base) if moved else root / "litai") / ".literate"
    place = None
    if moved:

        def place(coordinate):
            if not coordinate.startswith("litai/"):
                _fail("normal catalog pair is outside the contained directory")
            return Path(base) / coordinate.removeprefix("litai/")

    # int17 (Codex): the owners' BUDGETED safe scan (``native._names``: safe
    # no-link directory, incremental entry cap, typed ``entry_limit``), never
    # an unbounded listing; an absent coordinate holds no journal.
    if not charged_lexists(directory):
        return
    try:
        names = sorted(native._names(directory))
    except UnsafeFilesystemPathError as error:
        raise ProjectLayoutPlanError(
            "recovery_conflict",
            f"renewal journal coordinate is not a safe directory: {error}",
        ) from error
    for name in names:
        if not name.startswith("catalog-renewal-"):
            continue
        candidate = directory / name
        try:
            charge_access(candidate)
            if not stat.S_ISDIR(os.lstat(candidate).st_mode):
                raise ValueError("not a directory")
            record = json.loads(
                filesystem._file(candidate / "intent.json")[1],
                object_pairs_hook=native._unique,
            )
            if record["schema"] in _WITNESSED:
                expected = record["catalog_journal"]
            elif record["schema"] in (_SCHEMA_V1, _SCHEMA):
                expected = record["plan_identity"]
            else:
                raise ValueError("unknown catalog renewal schema")
            selection = record["selection"]
            _parent, intent = native._decode_intent(
                root,
                expected,
                directory / native.journal_path(root, expected).name if moved else None,
            )
            (component,) = [
                row
                for row in intent["components"]
                if row["source_root"] == selection["source_root"]
                and selection["target"] in row["target_names"]
            ]
            journal, decoded = _decode(
                root,
                intent,
                component,
                selection["target"],
                candidate if moved else None,
            )
        except (KeyError, TypeError, ValueError, OSError) as error:
            raise ProjectLayoutPlanError(
                "catalog_producer_renewal_conflict",
                "foreign data under the normal catalog renewal journal prefix",
            ) from error
        if journal != candidate:
            _fail("normal catalog journal is not at its owner coordinate")
        yield journal, decoded, place


def _bound_decoded(root, bound, base=None):
    """The @3 catalog renewal journals bound to the composer step ``bound``
    (every candidate decoded by ``_owner_decoded``), each proving its
    owner-issued native witnesses (``_journal_proof``). Only decoded @3
    journals whose ``bound`` equals ``bound`` are returned."""
    ContentIdentity.parse_uri(bound)
    root = Path(root).absolute()
    found = []
    for journal, decoded, place in _owner_decoded(root, base):
        if decoded["schema"] != _SCHEMA_V3 or decoded["bound"] != bound:
            continue
        _journal_proof(root, journal, decoded, place)
        found.append((journal, decoded))
    return found


def _standalone_decoded(root, catalog, base=None):
    """int17 P2: the STANDALONE (@4, ``bound`` null) catalog renewal journals
    the placing catalog journal ``catalog`` (its native plan identity C)
    names, keyed by the PLACING identity, each decoded by ``_owner_decoded``
    and proving the SAME owner-issued witnesses as a bound journal
    (``_journal_proof``). Disjoint from ``_bound_decoded``: a bound @3 journal
    is never returned here. A historical unwitnessed @1/@2 journal naming C
    refuses typed (never adopted on observation)."""
    ContentIdentity.parse_uri(catalog)
    root = Path(root).absolute()
    found = []
    for journal, decoded, place in _owner_decoded(root, base):
        if decoded["schema"] in (_SCHEMA_V1, _SCHEMA):
            if decoded["plan_identity"] == catalog:
                _fail(
                    "historical unwitnessed catalog renewal journal is not "
                    "owner-recoverable residue"
                )
            continue
        if decoded["schema"] != _SCHEMA_V4 or decoded["catalog_journal"] != catalog:
            continue
        _journal_proof(root, journal, decoded, place)
        found.append((journal, decoded))
    return found


def catalog_renewals_naming(root, catalog, base=None):
    """``(journal, bound)`` of EVERY catalog renewal journal naming the
    catalog journal ``catalog`` (C), in any partition (``bound`` None for a
    witnessed standalone @4, the step identity for @3, ``False`` for a
    historical unwitnessed @1/@2). Read-only partition evidence for the
    placing owner's cross-partition refusal; admits nothing."""
    ContentIdentity.parse_uri(catalog)
    found = []
    for journal, decoded, _place in _owner_decoded(root, base):
        if decoded["schema"] in _WITNESSED:
            if decoded["catalog_journal"] == catalog:
                found.append((journal, decoded["bound"]))
        elif decoded["plan_identity"] == catalog:
            found.append((journal, False))
    return found


def rolled_back_catalog_renewal_residue(root, bound, base=None):
    """G8 residue: every bound @3 journal ROLLED BACK (canonical
    ``rolled-back`` marker, empty ``before``) with its validated members; the
    closing membership must equal them exactly. ``base``: the placed
    ``litai`` (None) or the metadata journal's ``future``."""
    return _rolled_back(_bound_decoded(root, bound, base))


def rolled_back_standalone_catalog_renewal_residue(root, catalog, base=None):
    """int17 P2: the SAME residue rule over the standalone @4 journals the
    placing catalog journal ``catalog`` names (``_standalone_decoded``);
    admitted only by the placing catalog owner's residue delegate."""
    return _rolled_back(_standalone_decoded(root, catalog, base))


def _rolled_back(decoded):
    found = []
    for journal, record in decoded:
        markers = {name for name in _MARKERS if _marker_present(journal, record, name)}
        if "rolled-back" not in markers:
            _fail("normal catalog residue requires its rolled-back journal")
        if native._names(journal / "before"):
            _fail("normal catalog residue still holds restored inputs")
        slots = {row["slot"] for row in record["entries"].values()}
        after = set(native._names(journal / "after"))
        if not after <= slots:
            _fail("normal catalog residue holds an unrecorded slot")
        admitted = {"intent.json", *markers, *_DIRECTORIES} | {
            "after/" + slot for slot in after
        }
        present = set(native._names(journal)) | {
            f"{area}/{name}"
            for area in _DIRECTORIES
            for name in native._names(journal / area)
        }
        if present != admitted:
            _fail("normal catalog residue journal holds an unrecorded member")
        found.append((journal, admitted))
    return found


def bound_catalog_renewal_journals(root, bound, base=None):
    """Discovery (recovery, applied): bound @3 journals in ANY state, each
    proved by the shared canonical predicates."""
    return [journal for journal, _record in _bound_decoded(root, bound, base)]


def standalone_catalog_renewal_journals(root, catalog, base=None):
    """int17 P2 discovery: the standalone @4 journals in ANY state that the
    placing catalog journal ``catalog`` names, each proved by the shared
    canonical predicates."""
    return [journal for journal, _record in _standalone_decoded(root, catalog, base)]


def terminal_catalog_renewal_journals(root, bound):
    """Archive proof: every bound @3 journal is TERMINALLY renewed."""
    found = []
    for journal, record in _bound_decoded(root, bound):
        _terminal(journal, record)
        found.append(journal)
    return found


def _bind():
    namespace = globals()
    aliases = tuple(
        (name, namespace[name])
        for name in (
            "_ADMIT",
            "_OPERATE",
            "_SCHEMA",
            "_SCHEMA_V1",
            "_SCHEMA_V3",
            "_SCHEMA_V4",
            "_WITNESSED",
            "_witnessed",
            "_owner_decoded",
            "_standalone_decoded",
            "_rolled_back",
            "catalog_renewals_naming",
            "rolled_back_standalone_catalog_renewal_residue",
            "standalone_catalog_renewal_journals",
            "_MARKER_SCHEMA",
            "_V3_FIELDS",
            "_DIRECTORIES",
            "_MARKERS",
            "_tx",
            "_native_security",
            "_witness",
            "_live",
            "_record_identity",
            "_journal_identity",
            "_intent_witness_current",
            "_write_marker",
            "_marker_present",
            "_witnesses_current",
            "_journal_proof",
            "_terminal",
            "_bound_decoded",
            "rolled_back_catalog_renewal_residue",
            "bound_catalog_renewal_journals",
            "terminal_catalog_renewal_journals",
            "_fail",
            "_path",
            "_pairs",
            "_original_rows",
            "_state",
            "_parent",
            "_decode",
            "_journal_current",
            "_guard",
            "_stage",
            "renew_placed_catalog_component",
            "recover_catalog_renewals",
            "operations",
            "native",
            "filesystem",
            "publication",
            "successor_owner",
            "Path",
            "json",
            "os",
            "stat",
            "types",
            "_STAGING",
            "_STAGE_BOUND",
            "secured_filesystem",
            "ExitStack",
            "_AFTER_IMAGE",
            "renewal_security",
            "canonical_identity",
            "_native_identity_guard",
            "catalog_intent_wire",
            "catalog_renewal_native",
            "catalog_renewal_wire",
            "native_node",
            "canonical_json_bytes",
            "ContentIdentity",
            "ProjectConfigurationStore",
            "require_layout_lease",
            "current_layout_lease",
            "directory_node",
            "move_file_between_owned_parents_exclusive",
            "publish_directory_between_owned_parents_exclusive",
        )
    )
    originals = tuple(
        (module, name, vars(module)[name])
        for module, names in (
            (
                operations,
                ("require_original_prepared_component_lock", "operate_component_lock"),
            ),
            (ProjectConfigurationStore, ("read",)),
            (publication, ("publish_prepared_pair",)),
            (
                successor_owner,
                (
                    "validate_successor_binding",
                    "observe_catalog_successor",
                    "require_catalog_successor",
                    "require_catalog_successor_members",
                    "_bindings",
                ),
            ),
            (
                native,
                (
                    "_decode_intent",
                    "marker_present",
                    "_current",
                    "_guard",
                    "_guard_journal",
                    "_guard_directories",
                    "_install_successor_directories",
                    "_successor_directory_query",
                    "_entry_state",
                    "_view",
                    "_matches",
                    "_names",
                    "_node",
                    "_operation",
                    "_reserve",
                    "_parent_scope",
                    "marker_present",
                ),
            ),
            (
                filesystem,
                (
                    "_file",
                    "_write",
                    "_write_witnessed",
                    "_identity",
                    "_flush",
                    "_require_worktree_members",
                ),
            ),
        )
        for name in names
    )
    # The renewal security path's whole invoked closure, policy values included.
    originals = originals + renewal_security.ORIGINAL_CLOSURE
    directory_functions = tuple(
        (
            value,
            value.__code__,
            value.__defaults__,
            value.__kwdefaults__,
            tuple((value.__kwdefaults__ or {}).items()),
        )
        for module, name, value in originals
        if type(value) is types.FunctionType
        and (
            (
                module is native
                and name
                in (
                    "_current",
                    "_guard_journal",
                    "_guard_directories",
                    "_successor_directory_query",
                )
            )
            or module is successor_owner
        )
    )
    closure_current = renewal_security.closure_current
    identity_guard = namespace["_native_identity_guard"]
    identity_ports = tuple(
        (function, function.__code__, function.__defaults__, function.__kwdefaults__)
        for name, function in aliases
        if name == "_native_identity_guard"
        or name
        in (
            "catalog_intent_wire",
            "catalog_renewal_native",
            "catalog_renewal_wire",
            "native_node",
        )
    )
    error_type = ProjectLayoutPlanError

    def check():
        if (
            namespace.get("_bindings") is not check
            or any(namespace.get(name) is not original for name, original in aliases)
            or any(
                function.__code__ is not code
                or function.__defaults__ is not defaults
                or function.__kwdefaults__ is not keywords
                for function, code, defaults, keywords in identity_ports
            )
            or any(
                fn.__code__ is not code
                or fn.__defaults__ is not defaults
                or fn.__kwdefaults__ is not kwdefaults
                or len(fn.__kwdefaults__ or {}) != len(items)
                or any(type(key) is not str for key in (fn.__kwdefaults__ or {}))
                or any(
                    (fn.__kwdefaults__ or {}).get(key) is not value
                    for key, value in items
                )
                for fn, code, defaults, kwdefaults, items in directory_functions
            )
            or any(
                vars(module).get(name) is not original
                for module, name, original in originals
            )
            or not closure_current()
        ):
            raise error_type(
                "catalog_producer_renewal_conflict",
                "original catalog renewal delegate changed",
            )

        try:
            identity_guard()
        except ValueError as error:
            raise error_type(
                "catalog_producer_renewal_conflict",
                "original catalog renewal delegate changed",
            ) from error

    return check


_bindings = _bind()

# int17 P2: register the ORIGINAL standalone residue decoder with the placing
# catalog owner from THIS module body (never at a callback).
native.register_standalone_residue(rolled_back_standalone_catalog_renewal_residue)

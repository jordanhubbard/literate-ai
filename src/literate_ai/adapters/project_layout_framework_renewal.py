"""Normal Component publication with durable native pre/postimage custody.

The normal producers own planning, input revalidation and their operation/write
locks. Their existing finite atomic-publication port supplies this journal with
exact writes. Recovery restores the placed pair before framework-file rollback;
original source history is never rebased. This does not retire source namespaces
or qualify a complete migration, build or release.
"""

from __future__ import annotations

import json
import os
import stat
from pathlib import Path

from literate_ai import _atomic_publication as atomic
from literate_ai._filesystem import UnsafeFilesystemPathError
from literate_ai.adapters import component_lock_operations as operations
from literate_ai.adapters import (
    component_locks,
    component_namespace,
    component_resolution_audits,
    project_layout_component_transition,
)
from literate_ai.adapters import project_layout_component_destination as destination
from literate_ai.adapters import project_layout_continuation as native
from literate_ai.adapters import project_layout_filesystem as secured_filesystem
from literate_ai.adapters import project_layout_framework_transaction as framework
from literate_ai.adapters import project_layout_migration as filesystem
from literate_ai.adapters import project_layout_pair_publication as publication
from literate_ai.adapters import project_layout_renewal_security as renewal_security
from literate_ai.adapters.exclusive_directory import (
    directory_node,
    publish_directory_between_owned_parents_exclusive,
)
from literate_ai.adapters.project_layout_filesystem import (
    charge_access,
    charged_lexists,
)
from literate_ai.adapters.project_layout_lease import require_layout_lease
from literate_ai.adapters.project_layout_planning import ProjectLayoutPlanError
from literate_ai.contracts import (
    ContentIdentity,
    canonical_identity,
    canonical_json_bytes,
)
from literate_ai.contracts.paths import canonical_relative_posix_path
from literate_ai.projects import ProjectConfigurationSnapshot, ProjectConfigurationStore

_SCHEMA_V1 = "literate-ai/project-layout-framework-producer-renewal@1"
# v2: the owner-issued NATIVE witnesses of every file it creates, taken from
# the CREATING descriptor (``filesystem._write_witnessed``): ``intent.json``
# binds its own node and security (``intent_node``/``intent_security``), each
# staged after-image binds its security (``after_security``; its node is
# ``after_node``), the private directories bind their security
# (``journal_security``), and each terminal marker is a canonical record of
# its OWN creation witness and this intent's identity. ``bound`` is the update
# composer's bound renewal step identity (else null), so the composer locates
# this journal from its envelope's bound step.
_SCHEMA = "literate-ai/project-layout-framework-producer-renewal@2"
_MARKER_SCHEMA = "literate-ai/project-layout-framework-producer-renewal-marker@1"
_V2_FIELDS = ("bound", "journal_security", "intent_node", "intent_security")
_MARKERS = {
    "renewed": b"normal producer renewal complete\n",
    "rolled-back": b"normal producer renewal rolled back\n",
}
_DIRECTORIES = ("before", "after")
_ADMIT = operations.require_original_prepared_component_lock
_CLASSIFY = destination.classify_framework_component_destination
_OPERATE = operations.operate_component_lock
_SCOPE = atomic.atomic_publication_scope
_SCOPED = atomic._scoped_atomic_writer
_TRANSITION = project_layout_component_transition.require_original_component_transition
_SOURCE_IDENTITY = component_namespace.original_component_namespace_identity
_SOURCE_PHYSICAL = component_namespace.original_component_physical_binding
_STAGING = renewal_security.hold_owned_staging
_STAGE_BOUND = secured_filesystem.require_stage_bound
_AFTER_IMAGE = renewal_security.stage_after_image


def _fail(message):
    raise ProjectLayoutPlanError("framework_producer_renewal_conflict", message)


def _native_security(path):
    from literate_ai.adapters.project_layout_native_security import (
        native_security_identity,
    )

    return native_security_identity(path)


def _write_marker(journal, record, name):
    """Publish one terminal marker; v2 binds its OWN creation witness."""
    if record["schema"] == _SCHEMA_V1:
        filesystem._write(journal / name, _MARKERS[name])
        return
    identity = canonical_identity(record).uri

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


def _marker_current(journal, record, name):
    content = filesystem._file(journal / name)[1]
    if record["schema"] == _SCHEMA_V1:
        if content != _MARKERS[name]:
            _fail("normal producer marker changed")
        return
    try:
        marker = json.loads(content, object_pairs_hook=native._unique)
    except ValueError:
        _fail("normal producer marker changed")
    if (
        type(marker) is not dict
        or set(marker) != {"schema", "marker", "intent", "node", "security"}
        or marker["schema"] != _MARKER_SCHEMA
        or marker["marker"] != name
        or marker["intent"] != canonical_identity(record).uri
        or canonical_json_bytes(marker) + b"\n" != content
    ):
        _fail("normal producer marker changed")
    if [marker["node"], marker["security"]] != list(
        framework._live_witness(journal / name)
    ):
        _fail("normal producer marker is not its owner-issued node")


def _bindings():
    if any(
        vars(module).get(name) is not original for module, name, original in _ORIGINALS
    ):
        _fail("original normal producer/publication delegate changed")


def _path(root, expected, component, target):
    ContentIdentity.parse_uri(expected)
    return (
        root
        / "litai/.literate"
        / (
            "framework-renewal-"
            + canonical_identity(
                {"layout_plan": expected, "component": component, "target": target}
            ).digest
        )
    )


def _expected_pairs(frame):
    for component in frame["components"]:
        for target in component["target_names"]:
            yield component, target


def _triple(row, *, after):
    return (
        row["after_node"] if after else row["node"],
        row["to"] if after else row["from"],
        row["after_mode"] if after else row["before_mode"],
    )


def _state(root, journal, coordinate, row):
    current = native._view(root / coordinate)
    saved = native._view(journal / "before" / row["slot"])
    staged = native._view(journal / "after" / row["slot"])
    before, after = _triple(row, after=False), _triple(row, after=True)
    if saved is None and staged == after and current == before:
        return "original"
    if saved == before and staged == after and current is None:
        return "backed-up"
    if saved == before and staged is None and current == after:
        return "published"
    _fail("normal producer has an ambiguous or foreign native state")


def _guard_journal(root, journal, record, frame_journal, frame, lease, namespace):
    _bindings()
    require_layout_lease(lease, root)
    framework._guard(root, frame["plan"], lease, namespace)
    framework._guard_intent(root, frame_journal, frame)
    if record["framework_intent_identity"] != canonical_identity(frame).uri:
        _fail("original framework intent differs from renewal")
    if list(directory_node(journal)) != record["journal_node"]:
        _fail("normal producer journal directory changed")
    if (
        filesystem._file(journal / "intent.json")[1]
        != canonical_json_bytes({**record, "identity": canonical_identity(record).uri})
        + b"\n"
    ):
        _fail("normal producer intent changed")
    if not native._names(journal) <= {"intent.json", *_DIRECTORIES, *_MARKERS}:
        _fail("normal producer journal gained unknown data")
    for marker in _MARKERS:
        if os.path.lexists(journal / marker):
            _marker_current(journal, record, marker)
    if record["schema"] != _SCHEMA_V1:
        if [record["intent_node"], record["intent_security"]] != list(
            framework._live_witness(journal / "intent.json")
        ):
            _fail("normal producer intent is not its owner-issued node")
        if _native_security(journal) != record["journal_security"]["."] or any(
            _native_security(journal / name) != record["journal_security"][name]
            for name in _DIRECTORIES
        ):
            _fail("normal producer private directory security changed")
        _slots_current(journal, record)
        for coordinate, row in record["entries"].items():
            staged = journal / "after" / row["slot"]
            holder = staged if os.path.lexists(staged) else root / coordinate
            view = native._view(holder)
            if (
                view is not None
                and view[0] == row["after_node"]
                and _native_security(holder) != row["after_security"]
            ):
                _fail("normal producer after-image security changed")
    slots = {row["slot"] for row in record["entries"].values()}
    for name, node in record["journal_directories"].items():
        if (
            list(directory_node(journal / name)) != node
            or not native._names(journal / name) <= slots
        ):
            _fail("normal producer private slot directory changed")
    for coordinate, node in record["original_directories"].items():
        path = root if coordinate == "." else root / coordinate
        if list(directory_node(path)) != node:
            _fail("normal producer original parent changed")
    members = [*record["entries"], journal.relative_to(root).as_posix()]
    members.extend(
        (journal / name / row["slot"]).relative_to(root).as_posix()
        for name in _DIRECTORIES
        for row in record["entries"].values()
    )
    filesystem._require_worktree_members(root, members)


def _guard(root, journal, record, frame_journal, frame, lease, namespace):
    _guard_journal(root, journal, record, frame_journal, frame, lease, namespace)
    selected = {
        row["source"]: coordinate for coordinate, row in record["entries"].items()
    }
    for source, row in frame["entries"].items():
        if source not in selected:
            if framework._state(root, frame_journal, source, row) != "published":
                _fail("nonproducer original framework postimage changed")
            continue
        # Native source history is distinct from the placed pair this journal
        # owns. Never replace that history with normal renewed evidence.
        if not native._matches(
            native._view(frame_journal / "before" / row["slot"]), row, original=True
        ):
            _fail("original source producer backup custody changed")
        try:
            os.lstat(root / source)
        except FileNotFoundError:
            pass
        else:
            _fail("original source producer coordinate became occupied")
        _state(root, journal, selected[source], record["entries"][selected[source]])
    require_layout_lease(lease, root)
    _bindings()


def _decode(root, expected, component, target, frame, journal=None):
    """``journal``: the SAME owner journal at another base (the metadata
    rollback's ``future``); named exactly as ``_path`` names it."""
    named = _path(root, expected, component["source_root"], target)
    if journal is None:
        journal = named
    elif journal.name != named.name:
        _fail("normal producer journal name binds another selection")
    try:
        raw = filesystem._file(journal / "intent.json")[1]
        record = json.loads(raw, object_pairs_hook=native._unique)
        if type(record) is not dict:
            _fail("normal producer intent is not an object")
        identity = record.pop("identity")
        fields = {
            "schema",
            "plan_identity",
            "framework_intent_identity",
            "selection",
            "entries",
            "original_directories",
            "new_directories",
            "journal_node",
            "journal_directories",
        }
        if record.get("schema") == _SCHEMA:
            fields |= set(_V2_FIELDS)
        if (
            type(record) is not dict
            or set(record) != fields
            or record["schema"] not in {_SCHEMA_V1, _SCHEMA}
            or record["plan_identity"] != expected
            or canonical_identity(record).uri != identity
        ):
            _fail("unsupported or changed normal producer intent")
        if record["schema"] == _SCHEMA:
            from literate_ai.adapters.project_layout_predecessor import (
                _security_shape,
            )

            if record["bound"] is not None:
                ContentIdentity.parse_uri(record["bound"])
            framework._native_witness(
                (record["intent_node"], record["intent_security"])
            )
            if (
                type(record["journal_security"]) is not dict
                or set(record["journal_security"]) != {".", *_DIRECTORIES}
                or not all(map(_security_shape, record["journal_security"].values()))
            ):
                _fail("normal producer directory security witnesses malformed")
        selected = record["selection"]
        if (
            type(selected) is not dict
            or set(selected)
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
                selected[key] != component[key]
                for key in ("source_root", "destination_root", "manifest_identity")
            )
            or selected["target"] != target
        ):
            _fail("normal producer selection differs from original Component")
        for key in (
            "manifest_identity",
            "prepared_plan_identity",
            "component_lock_identity",
            "catalog_audit_identity",
        ):
            ContentIdentity.parse_uri(selected[key])
        if type(selected["flavors"]) is not list or any(
            type(x) is not str for x in selected["flavors"]
        ):
            _fail("invalid original normal Flavor selection")
        if type(selected["flavor_roots"]) is not list:
            _fail("invalid original normal Flavor roots")
        for coordinate in selected["flavor_roots"]:
            if coordinate != ".":
                canonical_relative_posix_path(
                    coordinate, label="normal producer Flavor root"
                )
        expected_entries = {
            row["destination"]: (source, row)
            for source, row in frame["entries"].items()
            if source.startswith(component["source_root"] + "/")
            and row["owner"] == "original-component-producer"
        }
        names = {
            component["destination_root"] + "/component.lock.json",
            component["destination_root"]
            + "/component.resolution-audit."
            + target
            + ".json",
        }
        if (
            set(expected_entries) != names
            or type(record["entries"]) is not dict
            or set(record["entries"]) != names
        ):
            _fail("normal producer pair inventory changed")
        for index, (coordinate, row) in enumerate(sorted(record["entries"].items())):
            source, original = expected_entries[coordinate]
            if type(row) is not dict or set(row) != {
                "source",
                "slot",
                "destination",
                "node",
                "after_node",
                "from",
                "to",
                "before_mode",
                "after_mode",
                *(
                    ("after_security", "before_security")
                    if record["schema"] == _SCHEMA
                    else ()
                ),
            }:
                _fail("normal producer row fields changed")
            if record["schema"] == _SCHEMA:
                framework._native_witness((row["after_node"], row["after_security"]))
                framework._native_witness((row["node"], row["before_security"]))
                # Constraint 4: the bound after-image security IS the
                # rewrite policy of the recorded predecessor security.
                renewal_security.require_rewrite_policy(row, _fail)
            if (
                row["source"] != source
                or row["destination"] != coordinate
                or row["slot"] != f"{index:05d}"
                or row["node"] != original["after_node"]
                or row["from"] != original["to"]
                or row["before_mode"] != original["mode"]
            ):
                _fail("normal producer beforeimage differs from original placement")
            native._node(row["node"])
            native._node(row["after_node"])
            ContentIdentity.parse_uri(row["to"])
            if (
                type(row["after_mode"]) is not int
                or not 0 <= row["after_mode"] <= 0o7777
                or stat.S_IMODE(row["after_node"][2]) != row["after_mode"]
            ):
                _fail("normal producer after mode differs from ordinary replacement")
        parents = {
            ".": frame["plan"]["root_node"],
            "litai": frame["plan"]["framework_node"],
        }
        for path in [
            root / "litai/.literate",
            *((root / name).parent for name in names),
        ]:
            parents[path.relative_to(root).as_posix()] = list(
                framework._parent_node(
                    root, framework.journal_path(root, expected), frame, path
                )
            )
        if record["original_directories"] != parents or record["new_directories"] != {}:
            _fail("normal producer parent custody differs from original intent")
        native._node(record["journal_node"], directory=True)
        if type(record["journal_directories"]) is not dict or set(
            record["journal_directories"]
        ) != set(_DIRECTORIES):
            _fail("normal producer private directories changed")
        for node in record["journal_directories"].values():
            native._node(node, directory=True)
        return journal, record
    except (KeyError, TypeError, ValueError) as error:
        if isinstance(error, ProjectLayoutPlanError):
            raise
        raise ProjectLayoutPlanError(
            "framework_producer_renewal_conflict", "invalid normal producer intent"
        ) from error


def _move(root, journal, record, source, target, row, *, after, namespace):
    framework._move(
        root,
        journal,
        record,
        source,
        target,
        {**row, "mode": row["after_mode"] if after else row["before_mode"]},
        original=not after,
        namespace=namespace,
    )


def _stage(
    root,
    expected,
    component,
    target,
    prepared,
    flavors,
    flavor_roots,
    frame_journal,
    frame,
    lease,
    namespace,
    bound=None,
):
    _bindings()
    _ADMIT(prepared)
    if bound is not None:
        ContentIdentity.parse_uri(bound)
    elif frame.get("bound") is not None:
        # Partition (int17): refused BEFORE any write.
        _fail("standalone renewal under a composer-bound framework journal")
    framework._guard(root, frame["plan"], lease, namespace)
    framework._guard_intent(root, frame_journal, frame)
    journal = _path(root, expected, component["source_root"], target)
    if os.path.lexists(journal):
        _fail("original normal renewal already has an intent; recover it first")
    # Constraint 4: held-parent mkdirat/openat staging; witnesses from the
    # held descriptors (never a later path capture).
    staging_parent = list(
        framework._parent_node(root, frame_journal, frame, journal.parent)
    )
    # Core held stage (RENEWAL-INTEGRATION-PLAN §4 REVISION 2): the shared
    # parent, the stage and its areas stay HELD by descriptor for every staged
    # write below (after-images and the intent are created relative to the
    # held area/stage descriptors); publication runs only after the block.
    with _STAGING(journal.parent, ".framework-renewal-", _DIRECTORIES, _fail) as (
        incoming,
        held_parent,
        held,
    ):
        _STAGE_BOUND(incoming, held)
        if held_parent != staging_parent:
            _fail("normal producer staging parent is not the original custody parent")
        payloads = {
            component["destination_root"]
            + "/component.lock.json": canonical_json_bytes(
                prepared.result.lock.to_dict()
            )
            + b"\n",
            component["destination_root"]
            + "/component.resolution-audit."
            + target
            + ".json": canonical_json_bytes(prepared.result.catalog_audit.to_dict())
            + b"\n",
        }
        rows = {}
        for index, coordinate in enumerate(sorted(payloads)):
            source, original = next(
                (s, r)
                for s, r in frame["entries"].items()
                if r["destination"] == coordinate
            )
            node, before, mode = filesystem._file(root / coordinate)
            if (node, filesystem._identity(before), mode) != (
                original["after_node"],
                original["to"],
                original["mode"],
            ):
                _fail("normal producer no longer has its original placed preimage")
            before_security = _native_security(root / coordinate)
            if filesystem._file(root / coordinate)[0] != node:
                _fail("normal producer placed preimage changed during capture")
            slot = f"{index:05d}"
            payload = payloads[coordinate]
            # Constraint 4: the rewrite keeps its predecessor's owner, group and
            # ACL at the ordinary replacement mode (0o600), applied through the
            # creating descriptor; a mismatch refuses before publication.
            witness = _AFTER_IMAGE(
                incoming / "after" / slot, payload, before_security, _fail
            )
            # The first path-based read inside the stage: bind it first.
            _STAGE_BOUND(incoming, held)
            after_node, after_bytes, after_mode = filesystem._file(
                incoming / "after" / slot
            )
            if list(witness[0]) != list(after_node) or after_bytes != payload:
                _fail("normal producer after-image is not its creating node")
            rows[coordinate] = {
                "source": source,
                "slot": slot,
                "destination": coordinate,
                "node": node,
                "after_node": after_node,
                "from": filesystem._identity(before),
                "to": filesystem._identity(after_bytes),
                "before_mode": mode,
                "after_mode": after_mode,
                "after_security": witness[1],
                "before_security": before_security,
            }
        parents = {
            ".": frame["plan"]["root_node"],
            "litai": frame["plan"]["framework_node"],
        }
        for path in [
            root / "litai/.literate",
            *((root / name).parent for name in rows),
        ]:
            parents[path.relative_to(root).as_posix()] = list(
                framework._parent_node(root, frame_journal, frame, path)
            )
        record = {
            "schema": _SCHEMA,
            "plan_identity": expected,
            "framework_intent_identity": canonical_identity(frame).uri,
            "selection": {
                **component,
                "target": target,
                "flavors": list(flavors),
                "flavor_roots": [
                    path.relative_to(root).as_posix() for path in flavor_roots
                ],
                "prepared_plan_identity": prepared.plan.identity.uri,
                "component_lock_identity": prepared.result.lock.identity.uri,
                "catalog_audit_identity": prepared.result.catalog_audit.identity.uri,
            },
            "entries": rows,
            "original_directories": parents,
            "new_directories": {},
            "journal_node": held["."][0],
            "journal_directories": {name: held[name][0] for name in _DIRECTORIES},
            "bound": bound,
            "journal_security": {
                ".": held["."][1],
                **{name: held[name][1] for name in _DIRECTORIES},
            },
        }
        # target_names belongs to the original framework Component record. The
        # concrete normal producer target above is the renewal selection's field.
        del record["selection"]["target_names"]

        def build(node, security):
            # The intent binds its OWN creating descriptor's native witness.
            record["intent_node"] = node
            record["intent_security"] = security
            return (
                canonical_json_bytes(
                    {**record, "identity": canonical_identity(record).uri}
                )
                + b"\n"
            )

        _STAGE_BOUND(incoming, held)
        filesystem._write_witnessed(incoming / "intent.json", build)
        for path in [*(incoming / name for name in _DIRECTORIES), incoming]:
            filesystem._flush(path)
    _bindings()
    _ADMIT(prepared)
    framework._guard(root, frame["plan"], lease, namespace)
    framework._guard_intent(root, frame_journal, frame)
    for source, row in frame["entries"].items():
        if framework._state(root, frame_journal, source, row) != "published":
            _fail("framework publication changed before normal renewal intent")
    # §7.3 A5 + rev4 §4 (protecting roots ONLY; a no-op elsewhere): the
    # renewal journal is a V name in the shared ``litai/.literate``.
    framework._retained_effect(
        root, (journal,), journal=journal, intent=record, extra=(incoming,)
    )
    with native._parent_scope(namespace, journal.parent):
        publish_directory_between_owned_parents_exclusive(
            incoming,
            journal,
            expected_source=tuple(record["journal_node"]),
            expected_source_parent=tuple(parents["litai/.literate"]),
            expected_destination_parent=tuple(parents["litai/.literate"]),
        )
    filesystem._flush(journal.parent)
    return journal, record


def renew_framework_component(
    transition, expected_snapshot, *, prepared, layout_lease, plan_identity
):
    """Use actual normal stores outside generic Component fences, same Root lease."""

    # S6 constraint 2: a predecessor-bound (prospective) selection never
    # applies; only a fresh native selection made after its predecessor.
    from literate_ai.adapters.project_layout_predecessor import refuse_prospective

    refuse_prospective(prepared)
    check, move = _bindings, _move
    check()
    planner, target, flavors, flavor_roots = _ADMIT(prepared)
    _TRANSITION(transition)
    if type(expected_snapshot) is not ProjectConfigurationSnapshot:
        _fail("exact original destination snapshot required")
    root = expected_snapshot.root
    require_layout_lease(layout_lease, root)
    source_namespace = _SOURCE_IDENTITY(transition.original_lock_store)
    if source_namespace[0] != root / transition.source_root:
        _fail("original normal Component belongs to a different project Root")
    # Physical namespace data may span the intentional metadata transition.
    # This does not invoke retired source/catalog/project-current guards.
    if _SOURCE_PHYSICAL(transition.original_lock_store) != source_namespace:
        _fail("original Component physical namespace changed")
    classified = _CLASSIFY(
        transition,
        expected_snapshot,
        prepared=prepared,
        layout_lease=layout_lease,
        plan_identity=plan_identity,
    )
    check()
    _ADMIT(prepared)
    frame_journal, frame = framework._decode(root, plan_identity)
    if frame.get("bound") is not None:
        # Partition (int17): the transition entry is always standalone.
        _fail("standalone renewal under a composer-bound framework journal")
    framework._guard(root, frame["plan"], layout_lease, None)
    framework._guard_intent(root, frame_journal, frame)
    if any(
        framework._state(root, frame_journal, source, row) != "published"
        for source, row in frame["entries"].items()
    ):
        _fail("normal renewal requires exact original placement custody")
    if os.path.lexists(_path(root, plan_identity, transition.source_root, target)):
        _fail("normal renewal intent already exists; recover it first")
    if classified["state"] == "current":
        return {
            "current": True,
            "writes": False,
            "journal": None,
            "finalized": False,
            "full_containment": False,
            "qualification": False,
        }
    component = next(
        row
        for row in frame["components"]
        if row["source_root"] == transition.source_root
    )

    def require_source():
        check()
        _TRANSITION(transition)
        if _SOURCE_IDENTITY(transition.original_lock_store) != source_namespace:
            _fail("original Component namespace binding changed")
        if _SOURCE_PHYSICAL(transition.original_lock_store) != source_namespace:
            _fail("original Component physical namespace changed")

    return _renew_prepared_component(
        root,
        plan_identity,
        component,
        prepared,
        layout_lease,
        frame_journal,
        frame,
        require_owner=require_source,
        move=move,
    )


def _renew_prepared_component(
    root,
    plan_identity,
    component,
    prepared,
    layout_lease,
    frame_journal,
    frame,
    *,
    require_owner,
    move,
    bound=None,
):
    """Common finite publisher; live origin checks add restrictions, never grants."""
    check = _bindings
    check()
    planner, target, flavors, flavor_roots = _ADMIT(prepared)
    require_layout_lease(layout_lease, root)
    require_owner()
    publish, state = publication.publish_prepared_pair, _state
    with native._operation(root) as namespace, native._reserve(root, namespace):
        journal, record = _stage(
            root,
            plan_identity,
            component,
            target,
            prepared,
            flavors,
            flavor_roots,
            frame_journal,
            frame,
            layout_lease,
            namespace,
            bound=bound,
        )

        def guard():
            check()
            _ADMIT(prepared)
            require_owner()
            _guard(root, journal, record, frame_journal, frame, layout_lease, namespace)
            _ADMIT(prepared)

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


def _renewed_placement(root, plan_identity, frame_journal, frame):
    """int21 (G, DESIGN row 16) continuation, READ-ONLY: the original
    placement actions THIS owner's COMPLETED standalone renewals moved on, as
    ``({source: renewal row}, litai-relative names)``.

    Discovery is the placing owner's own (``framework._renewal_moved_on``);
    admission is ONLY this owner's sealed projection
    (``completed_renewal_projection``: canonical decoder against F, unbound
    partition, owner-issued witnesses, terminal ``renewed`` marker, exact
    closing membership). Journal presence and current bytes grant nothing; a
    journal without ``renewed``, a bound or v1 journal, or an action the
    projection does not cover keeps the original custody refusal."""
    moved_on = {
        source
        for source, row in frame["entries"].items()
        if framework._renewal_moved_on(root, frame_journal, source, row)
    }
    if not moved_on:
        return {}, set()
    witnesses = frame.get("witnesses")
    if type(witnesses) is not dict:
        _fail("fresh normal renewal requires exact original placement custody")
    projected, names = completed_renewal_projection(
        root, plan_identity, frame, witnesses
    )
    if not set(projected) <= moved_on:
        _fail("framework renewal projects an action that was not renewed")
    return projected, names


def renew_placed_framework_component(
    root, plan_identity, *, prepared, layout_lease, bound=None
):
    """Issue this call's new destination owner; never restore a source actor.

    A real current Root lease, actual normal preparation and exact native
    placement/history provide independent authority. Journal data supplies only
    finite coordinates and immutable provenance. The owner is a live closing
    guard, local to this call, and is never serialized or returned.
    """
    # S6 constraint 2: a predecessor-bound (prospective) selection never
    # applies; only a fresh native selection made after its predecessor.
    from literate_ai.adapters.project_layout_predecessor import refuse_prospective

    refuse_prospective(prepared)

    check, move = _bindings, _move
    check()
    planner, target, flavors, flavor_roots = _ADMIT(prepared)
    root = Path(root).absolute()
    require_layout_lease(layout_lease, root)
    frame_journal, frame = framework._decode(root, plan_identity)
    if bound is None and frame.get("bound") is not None:
        # Partition (int17): refused at producer entry, before any write.
        _fail("standalone renewal under a composer-bound framework journal")
    framework._current(root, frame_journal, frame, layout_lease, None)
    if not os.path.lexists(frame_journal / "placed") or os.path.lexists(
        frame_journal / "rolled-back"
    ):
        _fail("fresh destination owner requires completed original placement")
    matches = [
        row
        for row in frame["components"]
        if root / row["destination_root"] == prepared.component_root
    ]
    if len(matches) != 1:
        _fail("normal preparation does not select one original placed Component")
    component = matches[0]
    if target not in component["target_names"]:
        _fail("normal preparation target is outside original producer inventory")
    # int21 (G, DESIGN row 16): an existing intent at THIS owner coordinate is
    # admitted ONLY as this owner's own COMPLETED standalone renewal, proved
    # by its projection; then this call may only report the pair ``current``
    # (never stage a second intent there). Anything else refuses as before.
    existing = _path(root, plan_identity, component["source_root"], target)
    continued = os.path.lexists(existing)
    existing_name = existing.relative_to(root / "litai").as_posix()
    if (
        continued
        and existing_name
        not in _renewed_placement(root, plan_identity, frame_journal, frame)[1]
    ):
        _fail("normal renewal intent already exists; recover it first")
    snapshot = ProjectConfigurationStore(root).read()
    check()
    _ADMIT(prepared)
    fields = tuple(
        object.__getattribute__(snapshot, name)
        for name in (
            "root",
            "manifest_path",
            "definition",
            "content",
            "directory_binding",
        )
    )
    if (
        prepared.catalog_snapshot is None
        or prepared.catalog_snapshot.project is None
        or prepared.catalog_snapshot.project.root != root
        or prepared.catalog_snapshot.project.definition != snapshot.definition
        or prepared.plan.target_name != target
        or prepared.result.lock.target_name != target
        or prepared.plan.root_authoring_identity
        != prepared.catalog_snapshot.root_authoring.identity
        or prepared.result.catalog_audit.component_lock_identity
        != prepared.result.lock.identity
        or prepared.result.catalog_audit.resolver_identity
        != prepared.result.lock.resolver_identity
        or frame["plan"]["project_id"] != snapshot.definition.project_id
    ):
        _fail("fresh normal preparation/catalog/project join differs")
    lock = operations.ComponentLockStore(prepared.component_root)
    audit = operations.ComponentResolutionAuditStore(prepared.component_root, target)
    if (
        lock.storage_root != prepared.component_root
        or audit.storage_root != prepared.component_root
    ):
        _fail("normal producer storage is not the original placed Component")
    coordinates = {
        path.relative_to(root).as_posix() for path in (lock.path, audit.path)
    }
    original_coordinates = {
        row["destination"]
        for source, row in frame["entries"].items()
        if row["owner"] == "original-component-producer"
        and source.startswith(component["source_root"] + "/")
    }
    if coordinates != original_coordinates:
        _fail("fresh normal finite pair differs from original producer inventory")

    def require_destination():
        check()
        _ADMIT(prepared)
        require_layout_lease(layout_lease, root)
        if any(
            object.__getattribute__(snapshot, name) is not value
            for name, value in zip(
                ("root", "manifest_path", "definition", "content", "directory_binding"),
                fields,
                strict=True,
            )
        ):
            _fail("fresh owner's original project snapshot changed")
        actual = ProjectConfigurationStore(root).read()
        check()
        _ADMIT(prepared)
        if (
            actual.root != root
            or actual.content != snapshot.content
            or actual.manifest_path != snapshot.manifest_path
            or actual.definition != snapshot.definition
            or actual.directory_binding != snapshot.directory_binding
        ):
            _fail("fresh destination project changed")
        prepared.catalog_snapshot.require_unchanged()
        check()
        _ADMIT(prepared)
        framework._guard(root, frame["plan"], layout_lease, None)
        framework._guard_intent(root, frame_journal, frame)
        require_layout_lease(layout_lease, root)
        check()
        _ADMIT(prepared)
        if any(
            object.__getattribute__(snapshot, name) is not value
            for name, value in zip(
                ("root", "manifest_path", "definition", "content", "directory_binding"),
                fields,
                strict=True,
            )
        ):
            _fail("fresh owner's snapshot changed during closing guard")

    require_destination()

    # Native preimages must be exact before the normal checker can take its
    # creating operation locks, and again after its callbacks return.
    # An action a completed renewal moved on is custody ONLY through that
    # renewal owner's projection (re-proved on every call); every other action
    # keeps the framework owner's own ``published`` proof.
    def require_original_placement():
        require_destination()
        renewed, names = _renewed_placement(root, plan_identity, frame_journal, frame)
        if continued and existing_name not in names:
            _fail("normal renewal intent already exists; recover it first")
        if any(
            source not in renewed
            and framework._state(root, frame_journal, source, row) != "published"
            for source, row in frame["entries"].items()
        ):
            _fail("fresh normal renewal requires exact original placement custody")

    require_original_placement()
    report, status = _OPERATE(
        prepared,
        target=target,
        flavors=flavors,
        flavor_roots=flavor_roots,
        planner=planner,
        check=True,
        difference=False,
    )
    require_original_placement()
    if (
        type(status) is not int
        or status not in (0, 1)
        or type(report) is not dict
        or report.get("schema") != "literate-ai/component-lock-command@1"
        or report.get("mode") != "check"
        or report.get("component") != str(prepared.component_root)
        or report.get("target") != target
        or report.get("resolution_plan_identity") != prepared.plan.identity.uri
        or report.get("component_lock_identity") != prepared.result.lock.identity.uri
        or report.get("catalog_audit_identity")
        != prepared.result.catalog_audit.identity.uri
        or report.get("current") is not (status == 0)
    ):
        _fail("fresh normal producer check contradicts its actual preparation")
    if status == 0:
        return {
            "current": True,
            "writes": False,
            "journal": None,
            "finalized": False,
            "full_containment": False,
            "qualification": False,
        }
    if continued:
        # The completed renewal is not current: a second renewal intent at
        # the same owner coordinate is never staged; recover first.
        _fail("normal renewal intent already exists; recover it first")
    return _renew_prepared_component(
        root,
        plan_identity,
        component,
        prepared,
        layout_lease,
        frame_journal,
        frame,
        require_owner=require_destination,
        move=move,
        bound=bound,
    )


def _slots_current(journal, record):
    """v2: every RETAINED slot is its exact recorded node, bytes and full
    security (before: the placed preimage; after: the staged after-image)."""
    for row in record["entries"].values():
        # Constraint 4: the bound after-image security is the rewrite policy.
        renewal_security.require_rewrite_policy(row, _fail)
        for name, node, identity, security in (
            ("before", row["node"], row["from"], row["before_security"]),
            ("after", row["after_node"], row["to"], row["after_security"]),
        ):
            path = journal / name / row["slot"]
            if not os.path.lexists(path):
                continue
            live_node, content, _mode = filesystem._file(path)
            if (
                list(live_node) != list(node)
                or filesystem._identity(content) != identity
                or _native_security(path) != security
            ):
                _fail("normal producer retained slot is not its recorded node")


def _journal_proof(root, journal, decoded):
    """Shared canonical proof of one decoded v2 journal's own members."""
    if list(directory_node(journal)) != decoded["journal_node"]:
        _fail("normal producer journal directory changed")
    if (
        filesystem._file(journal / "intent.json")[1]
        != canonical_json_bytes(
            {**decoded, "identity": canonical_identity(decoded).uri}
        )
        + b"\n"
    ):
        _fail("normal producer intent changed")
    if [decoded["intent_node"], decoded["intent_security"]] != list(
        framework._live_witness(journal / "intent.json")
    ):
        _fail("normal producer intent is not its owner-issued node")
    if not native._names(journal) <= {"intent.json", *_DIRECTORIES, *_MARKERS}:
        _fail("normal producer journal gained unknown data")
    slots = {row["slot"] for row in decoded["entries"].values()}
    for member, node in decoded["journal_directories"].items():
        if (
            list(directory_node(journal / member)) != node
            or not native._names(journal / member) <= slots
        ):
            _fail("normal producer private slot directory changed")
    if _native_security(journal) != decoded["journal_security"]["."] or any(
        _native_security(journal / member) != decoded["journal_security"][member]
        for member in _DIRECTORIES
    ):
        _fail("normal producer private directory security changed")
    _slots_current(journal, decoded)
    for marker in _MARKERS:
        if os.path.lexists(journal / marker):
            _marker_current(journal, decoded, marker)


def _terminal(journal, decoded):
    """Shared terminal predicate: the canonical ``renewed`` marker, and no
    ``rolled-back`` marker."""
    if not os.path.lexists(journal / "renewed") or os.path.lexists(
        journal / "rolled-back"
    ):
        _fail("normal producer renewal is not terminally renewed")
    _marker_current(journal, decoded, "renewed")


def terminal_renewal_journals(root, bound):
    """Archive proof: every bound journal is TERMINALLY renewed."""
    found = []
    for journal, decoded in _bound_decoded(root, bound):
        _terminal(journal, decoded)
        found.append(journal)
    return found


def rolled_back_renewal_residue(root, bound, base=None):
    """G8 residue: every bound journal ROLLED BACK (canonical ``rolled-back``
    marker, empty ``before``) with its validated members; the closing
    membership must equal them exactly. ``base``: the placed ``litai``
    (None) or the metadata journal's ``future``."""
    return _rolled_back(_bound_decoded(root, bound, base))


def _rolled_back(selected):
    found = []
    for journal, decoded in selected:
        markers = set()
        for marker in _MARKERS:
            if charged_lexists(journal / marker):
                _marker_current(journal, decoded, marker)
                markers.add(marker)
        if "rolled-back" not in markers:
            _fail("normal producer residue requires its rolled-back journal")
        if native._names(journal / "before"):
            _fail("normal producer residue still holds restored inputs")
        slots = {row["slot"] for row in decoded["entries"].values()}
        after = set(native._names(journal / "after"))
        if not after <= slots:
            _fail("normal producer residue holds an unrecorded slot")
        admitted = {"intent.json", *markers, *_DIRECTORIES} | {
            "after/" + slot for slot in after
        }
        # Each present after slot was proved exact by ``_journal_proof``.
        present = set(native._names(journal)) | {
            f"{area}/{name}"
            for area in _DIRECTORIES
            for name in native._names(journal / area)
        }
        if present != admitted:
            _fail("normal producer residue journal holds an unrecorded member")
        found.append((journal, admitted))
    return found


def bound_renewal_journals(root, bound, base=None):
    """Discovery (recovery, applied): bound journals in ANY state, each
    proved by the shared canonical predicates."""
    return [journal for journal, _decoded in _bound_decoded(root, bound, base)]


def _owner_decoded(root, base=None):
    """EVERY framework renewal journal under ``litai/.literate`` (or the
    metadata journal's ``future`` when ``base`` is given), decoded by the
    ORIGINAL canonical decoder against its framework journal (bounded
    no-follow reads), at exactly the owner's own coordinate for its
    (framework plan, Component, target). A candidate that does not decode
    refuses (foreign data under the owner's prefix is never skipped or
    granted). Yields ``(journal, decoded, placing_bound)``; the caller selects
    its partition and proves the witnesses."""
    root = Path(root).absolute()
    moved = base is not None
    directory = (Path(base) if moved else root / "litai") / ".literate"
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
        if not name.startswith("framework-renewal-"):
            continue
        candidate = directory / name
        charge_access(candidate)
        if not stat.S_ISDIR(os.lstat(candidate).st_mode):
            _fail("foreign data under the normal producer journal prefix")
        try:
            raw = filesystem._file(candidate / "intent.json")[1]
            record = json.loads(raw, object_pairs_hook=native._unique)
            plan_identity = record["plan_identity"]
            selection = record["selection"]
            frame_journal, frame = framework._decode(
                root,
                plan_identity,
                directory / framework.journal_path(root, plan_identity).name
                if moved
                else None,
            )
            (component,) = [
                row
                for row in frame["components"]
                if row["source_root"] == selection["source_root"]
                and selection["target"] in row["target_names"]
            ]
        except (KeyError, TypeError, ValueError, OSError) as error:
            if isinstance(error, ProjectLayoutPlanError):
                raise
            raise ProjectLayoutPlanError(
                "framework_producer_renewal_conflict",
                "foreign data under the normal producer journal prefix",
            ) from error
        journal, decoded = _decode(
            root,
            plan_identity,
            component,
            selection["target"],
            frame,
            candidate if moved else None,
        )
        if journal != candidate:
            _fail("normal producer journal is not at its owner coordinate")
        yield journal, decoded, frame.get("bound") is not None


def _bound_decoded(root, bound, base=None):
    """The v2 renewal journals bound to the composer step ``bound`` (every
    candidate decoded by ``_owner_decoded``), each proving its owner-issued
    native witnesses (intent node/security, directory nodes and security,
    slot membership, markers). Only decoded v2 journals whose ``bound``
    equals ``bound`` are returned."""
    ContentIdentity.parse_uri(bound)
    root = Path(root).absolute()
    found = []
    for journal, decoded, _placing_bound in _owner_decoded(root, base):
        if decoded["schema"] == _SCHEMA_V1 or decoded["bound"] != bound:
            continue
        _journal_proof(root, journal, decoded)
        found.append((journal, decoded))
    return found


def _standalone_decoded(root, plan_identity, base=None):
    """int17 P2: the STANDALONE (v2, ``bound`` null) renewal journals of the
    placing framework journal ``plan_identity`` (F, the identity that names
    it), keyed by the PLACING identity, each proving the SAME owner-issued
    witnesses as a bound journal (``_journal_proof``). Disjoint from
    ``_bound_decoded``. A historical unwitnessed v1 journal naming F refuses
    typed (never adopted on observation)."""
    ContentIdentity.parse_uri(plan_identity)
    root = Path(root).absolute()
    found = []
    for journal, decoded, placing_bound in _owner_decoded(root, base):
        if decoded["plan_identity"] != plan_identity:
            continue
        if decoded["schema"] == _SCHEMA_V1:
            _fail(
                "historical unwitnessed normal producer journal is not "
                "owner-recoverable residue"
            )
        if decoded["bound"] is not None:
            continue
        if placing_bound:
            # Partition (Codex int17): a standalone renewal is residue ONLY of
            # an UNBOUND placing framework journal; never adopted across.
            _fail("standalone normal producer journal names a bound framework journal")
        _journal_proof(root, journal, decoded)
        found.append((journal, decoded))
    return found


def framework_renewals_naming(root, plan_identity, base=None):
    """``(journal, bound)`` of EVERY framework renewal journal naming the
    placing framework journal ``plan_identity`` (F), in any partition
    (``bound`` None for a witnessed standalone v2, the step identity for a
    bound v2, ``False`` for a historical unwitnessed v1). Read-only partition
    evidence for the placing owner's cross-partition refusal; admits
    nothing."""
    ContentIdentity.parse_uri(plan_identity)
    return [
        (journal, False if decoded["schema"] == _SCHEMA_V1 else decoded["bound"])
        for journal, decoded, _placing_bound in _owner_decoded(root, base)
        if decoded["plan_identity"] == plan_identity
    ]


def rolled_back_standalone_renewal_residue(root, plan_identity, base=None):
    """int17 P2: the SAME residue rule as ``rolled_back_renewal_residue`` over
    the standalone journals of the placing framework journal F; admitted
    only by the placing framework owner's residue delegate."""
    return _rolled_back(_standalone_decoded(root, plan_identity, base))


def standalone_renewal_journals(root, plan_identity, base=None):
    """int17 P2 discovery: the standalone journals in ANY state of the
    placing framework journal F, each proved by the shared predicates."""
    return [
        journal for journal, _decoded in _standalone_decoded(root, plan_identity, base)
    ]


def recover_framework_renewals(root, expected, frame_journal, frame, lease, namespace):
    """Internal original-framework recovery phase, inside its physical fences."""
    check = _bindings
    move = _move
    check()
    for component, target in _expected_pairs(frame):
        journal = _path(root, expected, component["source_root"], target)
        if not os.path.lexists(journal):
            continue
        journal, record = _decode(root, expected, component, target, frame)
        _guard(root, journal, record, frame_journal, frame, lease, namespace)
        for coordinate, row in sorted(record["entries"].items(), reverse=True):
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
                _guard(root, journal, record, frame_journal, frame, lease, namespace)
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
                _guard(root, journal, record, frame_journal, frame, lease, namespace)
        if not os.path.lexists(journal / "rolled-back"):
            from literate_ai.adapters.project_layout_historical_scope import (
                scoped_terminal,
            )

            if not scoped_terminal("framework-renewal", journal):
                _write_marker(journal, record, "rolled-back")
        filesystem._flush(journal)
        _guard(root, journal, record, frame_journal, frame, lease, namespace)


_ORIGINALS = tuple(
    (module, name, vars(module)[name])
    for module, names in (
        (ProjectConfigurationStore, ("read",)),
        (publication, ("publish_prepared_pair",)),
        (
            operations,
            ("require_original_prepared_component_lock", "operate_component_lock"),
        ),
        (destination, ("classify_framework_component_destination",)),
        (
            atomic,
            (
                "atomic_publication_scope",
                "_scoped_atomic_writer",
                "publish_atomic_file_if_scoped",
            ),
        ),
        (
            component_namespace,
            (
                "original_component_namespace_identity",
                "original_component_physical_binding",
                "require_component_physical_current",
                "_state",
                "_pointers",
                "_directory_identity",
            ),
        ),
        (
            project_layout_component_transition,
            ("require_original_component_transition",),
        ),
        (component_locks, ("publish_atomic_file_if_scoped",)),
        (component_resolution_audits, ("publish_atomic_file_if_scoped",)),
        (
            framework,
            (
                "_decode",
                "_guard",
                "_guard_intent",
                "_state",
                "_move",
                "_parent_node",
                "_current",
                "_live_witness",
                "_native_witness",
            ),
        ),
        (
            filesystem,
            (
                "_file",
                "_write",
                "_write_witnessed",
                "_flush",
                "_identity",
                "_require_worktree_members",
            ),
        ),
        (
            native,
            (
                "_view",
                "_matches",
                "_names",
                "_node",
                "_operation",
                "_reserve",
                "_parent_scope",
            ),
        ),
    )
    for name in names
)


def _bind_original_delegates():
    # Keep checker and refusal dispatch in this closure across producer callbacks.
    # The native move boundary is captured before those callbacks by each caller.
    namespace = globals()
    aliases = tuple(
        (name, namespace[name])
        for name in (
            "_ADMIT",
            "_TRANSITION",
            "_SOURCE_IDENTITY",
            "_SOURCE_PHYSICAL",
            "_STAGING",
            "_STAGE_BOUND",
            "secured_filesystem",
            "_AFTER_IMAGE",
            "renewal_security",
            "component_namespace",
            "project_layout_component_transition",
            "ProjectConfigurationSnapshot",
            "ProjectConfigurationStore",
            "Path",
            "os",
            "renew_placed_framework_component",
            "renew_framework_component",
            "_renew_prepared_component",
            "_renewed_placement",
            "_CLASSIFY",
            "_OPERATE",
            "_SCOPE",
            "_SCOPED",
            "require_layout_lease",
            "canonical_identity",
            "canonical_json_bytes",
            "directory_node",
            "publish_directory_between_owned_parents_exclusive",
            "_fail",
            "_path",
            "_state",
            "_guard",
            "_guard_journal",
            "_decode",
            "_stage",
            "operations",
            "destination",
            "framework",
            "filesystem",
            "native",
            "atomic",
            "publication",
        )
    )
    # The renewal security path's whole invoked closure, policy values included.
    delegates = _ORIGINALS + renewal_security.ORIGINAL_CLOSURE
    error_type = ProjectLayoutPlanError
    closure_current = renewal_security.closure_current

    def check():
        if (
            namespace.get("_bindings") is not check
            or not closure_current()
            or any(namespace.get(name) is not original for name, original in aliases)
            or any(
                vars(module).get(name) is not original
                for module, name, original in delegates
            )
        ):
            raise error_type(
                "framework_producer_renewal_conflict",
                "original normal producer/publication delegate changed",
            )

    return check


_bindings = _bind_original_delegates()

# int17 P2: register the ORIGINAL standalone residue decoder with the placing
# framework owner from THIS module body (never at a callback).
framework.register_standalone_residue(rolled_back_standalone_renewal_residue)


def completed_renewal_projection(root, plan_identity, intent, witnesses):
    """int21 (G, DESIGN row 16): THIS owner's READ-ONLY projection of its
    COMPLETED standalone renewals of the placing framework journal
    ``plan_identity`` (F), for the placing owner's completed prefix. The
    §7.3 legacy-ladder obligation is NOT claimed here.

    No lease and no writer guard (``_guard`` is never called); neither
    journal presence nor current bytes are authority. Each journal is decoded
    by this owner's ONE canonical decoder against F (``_standalone_decoded``:
    same placing identity, unbound partition only; a standalone journal
    naming a bound F, or a historical v1 journal, refuses), proves its
    owner-issued witnesses (``_journal_proof``) and is projected only when
    TERMINALLY renewed (``_terminal``). The canonical ``_decode`` already
    binds each row's pre-image (node/bytes/mode) to F's recorded after-image;
    this adds: the SAME placing intent identity, the original parents' nodes,
    each action claimed once at F's own destination, this owner's ``_state``
    ``published``, the destination's native security equal to the recorded
    after-image security, the retained pre-image security equal to F's
    recorded after-image creation witness, and exact closing membership. A
    journal without a ``renewed`` marker is never projected.

    The whole read closure is sealed at THIS module's initialization
    (``_projection_bindings``) and re-proved before and after the live reads;
    the placing owner holds the registered function and checker. Returns
    ``({source: row}, litai-relative member names)``."""
    _projection_bindings()
    root = Path(root).absolute()
    placing = canonical_identity(intent).uri
    projected, names = {}, set()
    for journal, decoded in _standalone_decoded(root, plan_identity):
        if not os.path.lexists(journal / "renewed"):
            continue
        _terminal(journal, decoded)
        if decoded["framework_intent_identity"] != placing:
            _fail("normal producer renewal binds another placing intent")
        for coordinate, node in decoded["original_directories"].items():
            path = root if coordinate == "." else root / coordinate
            if list(directory_node(path)) != node:
                _fail("normal producer original parent changed")
        closing = {"intent.json", "renewed", *_DIRECTORIES}
        for coordinate, row in decoded["entries"].items():
            source = row["source"]
            original = intent["entries"].get(source)
            if (
                original is None
                or original["destination"] != coordinate
                or source in projected
            ):
                _fail("normal producer renewal claims a foreign or repeated action")
            if _state(root, journal, coordinate, row) != "published":
                _fail("normal producer renewal is not published")
            if _native_security(root / coordinate) != row["after_security"]:
                _fail("normal producer after-image security changed")
            if row["before_security"] != witnesses["after"][original["slot"]]:
                _fail("normal producer pre-image is not the placed after-image")
            closing.add("before/" + row["slot"])
            projected[source] = row
        present = set(native._names(journal)) | {
            f"{area}/{name}"
            for area in _DIRECTORIES
            for name in native._names(journal / area)
        }
        if present != closing:
            _fail("normal producer renewal journal holds an unrecorded member")
        prefix = journal.relative_to(root / "litai").as_posix()
        names |= {prefix} | {f"{prefix}/{name}" for name in closing}
    _projection_bindings()
    return projected, names


def _bind_projection_reader():
    """Seal, at TRUSTED MODULE INITIALIZATION, the projection's ENTIRE invoked
    read graph (int21, Codex): starting from ``completed_renewal_projection``,
    every reachable ``literate_ai`` function (through its globals, its
    closure cells, function-level imports and attribute reads on the owner
    modules it references, to a fixpoint) is recorded with its FULL state
    (code, defaults and keyword defaults: object AND repr, closure cells and
    their contents, globals and builtins mappings), and every name each one
    reads is recorded with its resolution (module global, or builtin with NO
    shadowing global), plus every attribute those names reach on the
    referenced owner modules. The checker below uses only callables captured
    here (never a global or builtin lookup at check time). It first re-proves
    the full function state (code, defaults, keyword defaults, closure cells)
    of every helper it calls, and it refuses with an inline typed raise, never
    through a callable failure function. The checker itself is pinned (code,
    cells) by the placing owner.
    Any later change, in place or by rebinding, refuses typed; nothing is
    re-baselined at a callback."""
    import sys as trusted_sys
    import types as trusted_types

    namespace = globals()
    empty = object()
    # Captured once here; the check-time helpers read them from their closure
    # cells, never through a module global or builtin lookup.
    trusted_repr, trusted_tuple, trusted_value_error = repr, tuple, ValueError

    def cells_of(function):
        held = []
        for cell in function.__closure__ or ():
            try:
                held.append(cell.cell_contents)
            except trusted_value_error:
                held.append(empty)
        return trusted_tuple(held)

    def state_of(function):
        return (
            function.__code__,
            function.__defaults__,
            function.__kwdefaults__,
            trusted_repr(function.__defaults__),
            trusted_repr(function.__kwdefaults__),
            function.__closure__,
            cells_of(function),
            function.__globals__,
            function.__builtins__,
        )

    def names_of(code):
        found, pending = set(), [code]
        while pending:
            item = pending.pop()
            found.update(item.co_names)
            pending.extend(
                const
                for const in item.co_consts
                if isinstance(const, trusted_types.CodeType)
            )
        return found

    def ours(value):
        return isinstance(value, trusted_types.FunctionType) and (
            value.__module__ or ""
        ).startswith("literate_ai")

    functions, modules, all_names = {}, {}, set()
    pending = [completed_renewal_projection]
    while pending:
        while pending:
            function = pending.pop()
            if id(function) in functions:
                continue
            names = names_of(function.__code__)
            all_names.update(names)
            resolved = []
            for name in sorted(names):
                if name in function.__globals__:
                    value = function.__globals__[name]
                    resolved.append((name, True, value))
                elif name in function.__builtins__:
                    value = function.__builtins__[name]
                    resolved.append((name, False, value))
                else:
                    module = trusted_sys.modules.get(name)
                    if module is not None and name.startswith("literate_ai"):
                        modules[id(module)] = module
                    continue
                if isinstance(value, trusted_types.ModuleType):
                    if value.__name__.startswith("literate_ai"):
                        modules[id(value)] = value
                elif ours(value):
                    pending.append(value)
            for value in cells_of(function):
                if ours(value):
                    pending.append(value)
            functions[id(function)] = (function, state_of(function), tuple(resolved))
        for module in list(modules.values()):
            for name in sorted(all_names):
                child = trusted_sys.modules.get(module.__name__ + "." + name)
                if child is not None and id(child) not in modules:
                    modules[id(child)] = child
        for module in list(modules.values()):
            for name in sorted(all_names):
                value = vars(module).get(name)
                if ours(value) and id(value) not in functions:
                    pending.append(value)
    graph = tuple(functions.values())
    attributes = tuple(
        (module.__dict__, name, module.__dict__[name])
        for module in modules.values()
        for name in sorted(all_names)
        if name in module.__dict__
    )
    # Policy constants: object AND value (a mutated marker table refuses).
    constants = tuple(
        (name, namespace[name], trusted_repr(namespace[name]))
        for name in (
            "_SCHEMA",
            "_SCHEMA_V1",
            "_MARKER_SCHEMA",
            "_V2_FIELDS",
            "_MARKERS",
            "_DIRECTORIES",
        )
    )
    closure_current = renewal_security.closure_current
    error_type = ProjectLayoutPlanError
    length = len
    # int22 (Codex counter on the int21 binder): the checker has NO mutable
    # failure function. Every refusal is an inline ``raise error_type(*reason)``
    # of the captured original type with an immutable reason, so recoding a
    # helper cannot turn a refusal into a no-op. EVERY function the checker
    # calls at check time (``state_of``, ``cells_of`` and
    # ``renewal_security.closure_current``) is sealed here: function object,
    # code, defaults, keyword defaults, closure tuple and each cell's contents.
    # These are re-proved FIRST by direct attribute reads, before any of those
    # helpers is called. Explicit boundary: the reads that ``closure_current``
    # itself performs are renewal_security's own guard over its own closure;
    # this seal pins that function's state, not its read graph.
    reason = (
        "framework_producer_renewal_conflict",
        "original renewal projection reader changed",
    )

    def helper_pin(function):
        cells = function.__closure__ or ()
        return (
            function,
            function.__code__,
            function.__defaults__,
            function.__kwdefaults__,
            function.__closure__,
            trusted_tuple(cell.cell_contents for cell in cells),
        )

    helpers = (
        helper_pin(state_of),
        helper_pin(cells_of),
        helper_pin(closure_current),
    )

    def check():
        for function, code, defaults, keywords, closure, contents in helpers:
            if (
                function.__code__ is not code
                or function.__defaults__ is not defaults
                or function.__kwdefaults__ is not keywords
                or function.__closure__ is not closure
            ):
                raise error_type(*reason)
            index = 0
            for cell in closure or ():
                try:
                    held = cell.cell_contents
                except trusted_value_error:
                    raise error_type(*reason) from None
                if held is not contents[index]:
                    raise error_type(*reason)
                index += 1
        if namespace.get("_projection_bindings") is not check or not closure_current():
            raise error_type(*reason)
        for function, state, resolved in graph:
            live = state_of(function)
            if (
                live[0] is not state[0]
                or live[1] is not state[1]
                or live[2] is not state[2]
                or live[3] != state[3]
                or live[4] != state[4]
                or live[5] is not state[5]
                or live[7] is not state[7]
                or live[8] is not state[8]
                or length(live[6]) != length(state[6])
            ):
                raise error_type(*reason)
            index = 0
            for value in live[6]:
                if value is not state[6][index]:
                    raise error_type(*reason)
                index += 1
            scope, builtin_scope = state[7], state[8]
            for name, is_global, value in resolved:
                if is_global:
                    if name not in scope or scope[name] is not value:
                        raise error_type(*reason)
                elif name in scope or builtin_scope.get(name) is not value:
                    raise error_type(*reason)
        for scope, name, value in attributes:
            if scope.get(name) is not value:
                raise error_type(*reason)
        for name, value, held in constants:
            if namespace.get(name) is not value or trusted_repr(value) != held:
                raise error_type(*reason)

    return check


_projection_bindings = _bind_projection_reader()

# int21 (G): register the ORIGINAL read-only projection AND its sealed checker
# with the placing framework owner from THIS module body (never at a callback).
framework.register_renewal_projection(
    completed_renewal_projection, _projection_bindings
)

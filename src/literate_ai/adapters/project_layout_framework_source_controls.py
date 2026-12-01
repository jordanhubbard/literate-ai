"""Close only original wrapper control files; keep application directories native.

A separate versioned sidecar preserves immutable framework intent. Data states
bind original control inodes, never a deserialized source actor or write grant.
Windows holds both directories and the byte-locked controls through
rename-compatible native handles (``project_layout_held_controls``), so the
held control leaves themselves can be moved by the exclusive mover.
"""

from __future__ import annotations

import json
import os
from contextlib import ExitStack, contextmanager
from pathlib import Path

from literate_ai._cache_lock import _acquire, _release
from literate_ai.adapters import component_namespace_closing as physical
from literate_ai.adapters import project_layout_continuation as native
from literate_ai.adapters import project_layout_migration as filesystem
from literate_ai.adapters.exclusive_directory import (
    directory_node,
    move_file_between_owned_parents_exclusive,
    publish_directory_between_owned_parents_exclusive,
)
from literate_ai.adapters.project_layout_lease import require_layout_lease
from literate_ai.adapters.project_layout_native_security import (
    native_security_identity,
)
from literate_ai.adapters.project_layout_planning import ProjectLayoutPlanError
from literate_ai.contracts import canonical_identity, canonical_json_bytes

# int13/int14 (@3): the child journal binds its OWN creation witnesses
# (journal and archive directory security, ``intent.json``'s creating-
# descriptor node and security). Those are self-described; the RECORDED-node
# authority (DESIGN.md §7.2) is the framework OWNER's anchor written into the
# framework journal (custody created BEFORE the child) while the child is
# still unpublished 0700 staging, and flushed before publication: so no
# published child can affect recovery or admission without an anchor issued
# when its nodes were created. The staging itself is created INSIDE the
# framework journal at an exact per-Component name (owner custody sealed
# before it, trusted exactly as the journal's own markers), so a crash before
# the anchor leaves only canonical, bounded owner residue, never an unknown
# sibling of the metadata directory. ``closed`` is an owner record in the framework
# journal too (never a node in the replaceable child). @1/@2 journals were
# written only by unreleased 1.4 development builds and are not decodable.
_SCHEMA = "literate-ai/framework-original-source-controls@3"
_MARKER_SCHEMA = "literate-ai/framework-original-source-controls-marker@1"
_ANCHOR_SCHEMA = "literate-ai/framework-original-source-controls-anchor@1"
_WITNESS_FIELDS = (
    "journal_node",
    "archive_node",
    "journal_security",
    "archive_security",
    "intent_node",
    "intent_security",
)
_ANCHOR_FIELDS = {
    "schema",
    "anchor",
    "framework_intent",
    "component",
    "journal",
    "staging",
    "record",
    "node",
    "security",
}


def _fail(message):
    raise ProjectLayoutPlanError("framework_source_controls_conflict", message)


def is_recorded(intent, component):
    row = intent["entries"].get(component["source_root"] + "/component.md")
    return row is not None and row["owner"] == "recorded-converter-file"


def _expected(root, intent, component):
    if not is_recorded(intent, component):
        _fail("original recorded Component required for control-only closure")
    coordinates = native._coordination_coordinates([component]).values()
    return {
        "schema": _SCHEMA,
        "project": str(root),
        "plan_identity": intent["plan"]["plan_identity"],
        "framework_intent_identity": canonical_identity(intent).uri,
        "source_root": component["source_root"],
        "source_node": intent["original_directories"][component["source_root"]],
        "metadata_parent_node": intent["original_directories"]["litai/.literate"],
        "controls": {
            path: {**intent["source_coordination"][path], "slot": f"{index:05d}"}
            for index, path in enumerate(sorted(coordinates))
        },
    }


def _path(root, record):
    # Include the original EXECUTION intent identity. A later acknowledged
    # attempt must not reuse a previous attempt's control archive.
    return (
        root
        / "litai/.literate"
        / (
            "framework-source-controls-"
            + canonical_identity(
                {
                    "framework_intent": record["framework_intent_identity"],
                    "component": record["source_root"],
                }
            ).digest
        )
    )


def _closed_record(identity, node, security):
    return {
        "schema": _MARKER_SCHEMA,
        "marker": "closed",
        "intent": identity,
        "node": node,
        "security": security,
    }


def _anchor_name(index):
    return f"source-controls-{index:05d}"


def _closed_name(index):
    return f"source-controls-{index:05d}-closed"


def _staging_name(index):
    return f"source-controls-{index:05d}-staging"


def anchor_names(intent):
    """The framework-journal member names THIS intent's recorded Components
    may own (int14 owner anchors); exact, from the immutable intent."""
    return frozenset(
        name
        for index, component in enumerate(intent["components"])
        if is_recorded(intent, component)
        for name in (_anchor_name(index), _closed_name(index), _staging_name(index))
    )


def _anchored(root, intent):
    for index, component in enumerate(intent["components"]):
        if is_recorded(intent, component):
            yield index, _expected(root, intent, component)


def _owner_record(path, fields, check):
    """Decode one framework-owner record that binds its OWN creation witness
    (the same canonical shape as the framework v4 journal markers)."""
    from literate_ai.adapters.project_layout_framework_transaction import (
        _live_witness,
        _native_witness,
    )

    content = filesystem._file(path)[1]
    try:
        record = json.loads(content, object_pairs_hook=native._unique)
    except ValueError:
        _fail("source control owner anchor changed")
    if (
        type(record) is not dict
        or set(record) != fields
        or not check(record)
        or canonical_json_bytes(record) + b"\n" != content
        or list(_native_witness((record["node"], record["security"])))
        != list(_live_witness(path))
    ):
        _fail("source control owner anchor is not its owner-issued node")
    return record


def _anchor(journal, index, expected):
    """The framework owner's anchor for one recorded Component, or ``None``.

    Written into the framework journal (owner custody sealed before any
    control journal exists) while the control journal is unpublished staging,
    binding the control record's identity (and through it the journal/archive
    nodes + securities and ``intent.json``'s creating node + security), the
    exact published name and the staging name."""
    path = journal / _anchor_name(index)
    if not os.path.lexists(path):
        return None
    name = _path(Path("/"), expected).name
    staging = _staging_name(index)
    return _owner_record(
        path,
        _ANCHOR_FIELDS,
        lambda record: (
            record["schema"] == _ANCHOR_SCHEMA
            and record["anchor"] == "source-controls"
            and record["framework_intent"] == expected["framework_intent_identity"]
            and record["component"] == expected["source_root"]
            and record["journal"] == name
            and record["staging"] == staging
            and type(record["record"]) is str
        ),
    )


def _closed(journal, index, identity):
    path = journal / _closed_name(index)
    if not os.path.lexists(path):
        return None
    return _owner_record(
        path,
        {"schema", "marker", "intent", "node", "security"},
        lambda record: (
            record["schema"] == _MARKER_SCHEMA
            and record["marker"] == "closed"
            and record["intent"] == identity
        ),
    )


def _decode(root, path, expected, anchor=None, parent=None):
    """The ONE canonical decoder of an existing control journal at ``path``
    against the framework owner's ``anchor`` (required: a control journal
    without its owner anchor refuses): exact fields and identity, the
    recorded identity the anchor bound at creation, the recorded journal/
    archive/metadata-parent/source directory nodes, the journal's creation
    witnesses, a closed member set, and each control live XOR archived as its
    recorded inode/data. Returns ``(record, locations)``."""
    from literate_ai.adapters.project_layout_framework_transaction import (
        _live_witness,
        _native_witness,
    )

    if anchor is None and parent is None:
        _fail("source control journal has no framework owner anchor")
    content = filesystem._file(path / "intent.json")[1]
    record = json.loads(content, object_pairs_hook=native._unique)
    if type(record) is not dict or set(record) != {
        *expected,
        *_WITNESS_FIELDS,
        "identity",
    }:
        _fail("original source control intent fields changed")
    identity = record.pop("identity")
    if (
        any(record[key] != value for key, value in expected.items())
        or canonical_identity(record).uri != identity
        or canonical_json_bytes({**record, "identity": identity}) + b"\n" != content
    ):
        _fail("source control intent differs from original framework facts")
    if anchor is not None and identity != anchor["record"]:
        _fail("source control intent is not the owner-anchored record")
    for name in ("journal_node", "archive_node"):
        native._node(record[name], directory=True)
    if (
        list(directory_node(path)) != record["journal_node"]
        or list(directory_node(path / "controls")) != record["archive_node"]
        or list(directory_node(path.parent))
        != (record["metadata_parent_node"] if parent is None else parent)
        or list(directory_node(root / record["source_root"])) != record["source_node"]
    ):
        _fail("original source control directory changed")
    if (
        native_security_identity(path) != record["journal_security"]
        or native_security_identity(path / "controls") != record["archive_security"]
        or list(_native_witness((record["intent_node"], record["intent_security"])))
        != list(_live_witness(path / "intent.json"))
    ):
        _fail("original source control journal is not its recorded node")
    if not native._names(path) <= {"intent.json", "controls"}:
        _fail("source control journal gained unknown data")
    slots = {row["slot"] for row in record["controls"].values()}
    if not native._names(path / "controls") <= slots:
        _fail("source control archive gained unknown data")
    locations = []
    for coordinate, row in record["controls"].items():
        source, archive = root / coordinate, path / "controls" / row["slot"]
        live, archived = os.path.lexists(source), os.path.lexists(archive)
        if live == archived:
            _fail("original source control has ambiguous native custody")
        actual = archive if archived else source
        if not native._coord_matches(native._coordination_view(actual), row):
            _fail("original source control inode/data changed")
        locations.append((coordinate, actual, archived))
    return record, tuple(locations)


def _journal(journal, index, expected, path):
    """The validated owner anchor (or ``None``) after the owner checks that
    need no control journal: a closed record or a published control journal
    needs its anchor."""
    anchor = _anchor(journal, index, expected)
    closed = os.path.lexists(journal / _closed_name(index))
    if anchor is None and (closed or os.path.lexists(path)):
        _fail("source control journal has no framework owner anchor")
    if closed:
        _closed(journal, index, anchor["record"])
    return anchor


def _pending(root, journal, intent, index, expected, anchor, path):
    """The staging in the framework journal's OWN custody at its exact name:
    ``None`` (absent), ``False`` (created but no record yet: no data, no
    claim) or the decoded record. Never holds an archived control; never
    coexists with the published journal."""
    staging = journal / _staging_name(index)
    if not os.path.lexists(staging):
        if anchor is not None and not os.path.lexists(path):
            _fail("anchored source control journal is unavailable")
        return None
    if os.path.lexists(path):
        _fail("source control journal is both staged and published")
    directory_node(staging)
    if not os.path.lexists(staging / "intent.json"):
        if anchor is not None or not native._names(staging) <= {"controls"}:
            _fail("source control staging holds unrecorded data")
        if os.path.lexists(staging / "controls") and native._names(
            staging / "controls"
        ):
            _fail("source control staging holds unrecorded data")
        return False
    record, rows = _decode(
        root, staging, expected, anchor, parent=intent["journal_node"]
    )
    if any(archived for _coordinate, _actual, archived in rows):
        _fail("unpublished source control staging holds a control")
    return record


def verify_anchored(root, journal, intent):
    """Framework canonical decode hook (int14): every owner anchor in
    ``journal``, its staging, and every control journal it names at the
    framework journal's OWN ``.literate`` (live ``litai`` or the metadata
    journal's ``future``), decoded against the anchor. Read-only."""
    root, journal = Path(root), Path(journal)
    for index, expected in _anchored(root, intent):
        path = journal.parent / _path(root, expected).name
        anchor = _journal(journal, index, expected, path)
        _pending(root, journal, intent, index, expected, anchor, path)
        if os.path.lexists(path):
            _decode(root, path, expected, anchor)


def records(root, journal, intent):
    """Read exact data states only; no source discovery, callbacks or effects."""
    result = []
    for index, expected in _anchored(root, intent):
        path = _path(root, expected)
        anchor = _journal(journal, index, expected, path)
        _pending(root, journal, intent, index, expected, anchor, path)
        if not os.path.lexists(path):
            continue
        filesystem._require_worktree_members(
            root,
            (
                *expected["controls"],
                (path / "intent.json").relative_to(root).as_posix(),
                *(
                    (path / "controls" / row["slot"]).relative_to(root).as_posix()
                    for row in expected["controls"].values()
                ),
            ),
        )
        record, locations = _decode(root, path, expected, anchor)
        result.append((record, path, locations))
    return tuple(result)


def admit_restored_controls(root, base, intent, journal):
    """Names (relative to ``base``: the placed ``litai`` or the metadata
    journal's ``future``) of THIS framework intent's control journals and the
    owner records in the framework ``journal`` (anchors, closed records and
    exact-name staging) after the framework owner ROLLED BACK (called only by
    the framework residue decoder for its decoded, rolled-back v4 journal).

    Each journal is located by its EXACT intent-bound name (never a prefix
    or a walk), decoded by ``_decode`` against the framework owner's anchor
    (int14) and admitted only when EVERY recorded control is restored live at
    its source with the archive EMPTY. Staging left by a crash before
    publication is admitted at its exact owner name only as decoded (no
    control ever archived there). Anything else refuses."""
    root, base, journal = Path(root), Path(base), Path(journal)
    admitted = set()
    owner = journal.relative_to(base).as_posix()
    for index, expected in _anchored(root, intent):
        path = base / ".literate" / _path(root, expected).name
        anchor = _journal(journal, index, expected, path)
        staged = _pending(root, journal, intent, index, expected, anchor, path)
        for name in (_anchor_name(index), _closed_name(index)):
            if os.path.lexists(journal / name):
                admitted.add(f"{owner}/{name}")
        if staged is not None:
            staging = f"{owner}/{_staging_name(index)}"
            admitted |= {staging} | {
                f"{staging}/{member}"
                for member in native._names(journal / _staging_name(index))
            }
        if not os.path.lexists(path):
            continue
        _record, locations = _decode(root, path, expected, anchor)
        if any(archived for _coordinate, _actual, archived in locations) or (
            native._names(path / "controls")
        ):
            _fail("rolled-back source control journal still holds a control")
        prefix = path.relative_to(base).as_posix()
        admitted |= {prefix} | {f"{prefix}/{member}" for member in native._names(path)}
    return admitted


def locations(root, journal, intent):
    return {
        coordinate: actual
        for _record, _path, rows in records(root, journal, intent)
        for coordinate, actual, _archived in rows
    }


def _index(intent, component):
    (index,) = (
        index
        for index, row in enumerate(intent["components"])
        if row["source_root"] == component["source_root"]
    )
    return index


def _write_anchor(journal, index, expected, identity, namespace):
    """The framework owner's anchor, created exclusively in its own journal
    and flushed BEFORE the control journal is published (int14)."""
    name = _path(Path("/"), expected).name

    def build(node, security):
        return (
            canonical_json_bytes(
                {
                    "schema": _ANCHOR_SCHEMA,
                    "anchor": "source-controls",
                    "framework_intent": expected["framework_intent_identity"],
                    "component": expected["source_root"],
                    "journal": name,
                    "staging": _staging_name(index),
                    "record": identity,
                    "node": node,
                    "security": security,
                }
            )
            + b"\n"
        )

    with native._parent_scope(namespace, journal):
        filesystem._write_witnessed(journal / _anchor_name(index), build)
    filesystem._flush(journal)


def _publish(root, journal, intent, index, expected, anchor, lease, namespace):
    """Publish the ANCHORED staging (fresh, or left by a crash after the
    anchor was flushed) from the framework journal at its exact name."""
    from literate_ai.adapters import project_layout_framework_transaction as frame

    path = _path(root, expected)
    incoming = journal / _staging_name(index)
    record = _pending(root, journal, intent, index, expected, anchor, path)
    if not record:
        _fail("anchored source control staging is unavailable")
    frame._current(root, journal, intent, lease, namespace)
    with (
        native._parent_scope(namespace, journal),
        native._parent_scope(namespace, path.parent),
    ):
        publish_directory_between_owned_parents_exclusive(
            incoming,
            path,
            expected_source=tuple(record["journal_node"]),
            expected_source_parent=tuple(intent["journal_node"]),
            expected_destination_parent=tuple(record["metadata_parent_node"]),
        )
    filesystem._flush(journal)
    filesystem._flush(path.parent)
    frame._current(root, journal, intent, lease, namespace)
    return record, path


def _stage(root, journal, intent, component, lease, namespace):
    from literate_ai.adapters import project_layout_framework_transaction as frame

    expected = _expected(root, intent, component)
    index = _index(intent, component)
    path = _path(root, expected)
    if os.path.lexists(path):
        matches = [row for row in records(root, journal, intent) if row[1] == path]
        if len(matches) != 1:
            _fail("original source control journal unavailable")
        return matches[0][0], path
    anchor = _journal(journal, index, expected, path)
    if anchor is not None:
        # A crash after the anchor was flushed: publish THAT staging only.
        return _publish(
            root, journal, intent, index, expected, anchor, lease, namespace
        )
    frame._current(root, journal, intent, lease, namespace)
    # int14: staged at its exact name in the framework journal's own custody;
    # a crash before the anchor resumes here from what the owner staged.
    incoming = journal / _staging_name(index)
    staged = _pending(root, journal, intent, index, expected, None, path)
    if not os.path.lexists(incoming):
        with native._parent_scope(namespace, journal):
            incoming.mkdir(mode=0o700)
    if not os.path.lexists(incoming / "controls"):
        with native._parent_scope(namespace, incoming):
            (incoming / "controls").mkdir(mode=0o700)
    if staged:
        record = staged
    else:
        record = {
            **expected,
            "journal_node": list(directory_node(incoming)),
            "archive_node": list(directory_node(incoming / "controls")),
            # Creation witnesses taken in the unpublished 0700 staging.
            "journal_security": native_security_identity(incoming),
            "archive_security": native_security_identity(incoming / "controls"),
        }

        def build(node, security):
            # The intent binds its OWN creating descriptor's witness.
            record["intent_node"] = node
            record["intent_security"] = security
            return (
                canonical_json_bytes(
                    {**record, "identity": canonical_identity(record).uri}
                )
                + b"\n"
            )

        with native._parent_scope(namespace, incoming):
            filesystem._write_witnessed(incoming / "intent.json", build)
    for member in (incoming / "controls", incoming, journal):
        filesystem._flush(member)
    frame._current(root, journal, intent, lease, namespace)
    # The owner anchor binds these creation nodes while the journal is still
    # unpublished, durable before it can affect recovery or admission.
    _write_anchor(journal, index, expected, canonical_identity(record).uri, namespace)
    anchor = _journal(journal, index, expected, path)
    return _publish(root, journal, intent, index, expected, anchor, lease, namespace)


@contextmanager
def _held(root, journal, intent, record, path, lease, namespace):
    from literate_ai.adapters import project_layout_framework_transaction as frame

    frame._current(root, journal, intent, lease, namespace)
    with ExitStack() as stack:
        source_path = root / record["source_root"]
        physical._held_current()
        source = physical.hold_directory(source_path, stack)
        archive = physical.hold_directory(path / "controls", stack)
        held = {}
        actuals = locations(root, journal, intent)
        for coordinate, row in record["controls"].items():
            actual = actuals[coordinate]
            live = actual == root / coordinate
            fd = (source if live else archive).open_control(
                Path(coordinate).name if live else row["slot"],
                source_path if live else path / "controls",
            )
            stack.callback(os.close, fd)
            if not native._coord_matches(physical._file_record(fd), row):
                _fail("source control changed before independent data hold")
            _acquire(fd, actual, timeout_seconds=0)
            stack.callback(_release, fd)
            held[coordinate] = fd
        physical._held_current()
        stack.enter_context(physical.registered(held.values()))
        physical._held_current()

        def current():
            frame._current(root, journal, intent, lease, namespace)
            require_layout_lease(lease, root)
            if namespace is not None:
                namespace.require_current()
            for directory, location, node in (
                (source, source_path, record["source_node"]),
                (archive, path / "controls", record["archive_node"]),
            ):
                if directory.node(location) != node:
                    _fail("original held source control parent changed")
            for coordinate, fd in held.items():
                if not native._coord_matches(
                    physical._file_record(fd), record["controls"][coordinate]
                ):
                    _fail("original held source control changed")

        current()
        yield current
        current()


def _move(root, record, path, coordinate, actual, *, restore, namespace):
    row = record["controls"][coordinate]
    source, archive = root / coordinate, path / "controls" / row["slot"]
    target = source if restore else archive
    if actual == target:
        return
    parent = record["source_node"] if restore else record["archive_node"]
    previous = record["archive_node"] if restore else record["source_node"]
    with (
        native._parent_scope(namespace, actual.parent),
        native._parent_scope(namespace, target.parent),
    ):
        move_file_between_owned_parents_exclusive(
            actual,
            target,
            expected_source=tuple(row["node"]),
            expected_source_parent=tuple(previous),
            expected_destination_parent=tuple(parent),
        )
    filesystem._flush(actual.parent)
    filesystem._flush(target.parent)


def close_source_controls(root, journal, intent, component, lease, namespace):
    require_layout_lease(lease, root)
    from literate_ai.adapters import project_layout_framework_transaction as frame

    frame._current(root, journal, intent, lease, namespace)
    if "retired-source" not in intent["journal_directories"]:
        _fail("original v1 framework intent permits rollback, not source closing")
    if not os.path.lexists(journal / "placed") or os.path.lexists(
        journal / "rolled-back"
    ):
        _fail("source controls require completed original framework placement")
    if os.path.lexists(root / component["source_root"] / "component.md"):
        _fail("original source authoring remains live")
    if native._FENCES.get():
        _fail("source controls close only after generic Component fences release")
    record, path = _stage(root, journal, intent, component, lease, namespace)
    with _held(root, journal, intent, record, path, lease, namespace) as current:
        for coordinate in record["controls"]:
            current()
            actual = locations(root, journal, intent)[coordinate]
            _move(
                root,
                record,
                path,
                coordinate,
                actual,
                restore=False,
                namespace=namespace,
            )
            current()
        index = _index(intent, component)
        if not os.path.lexists(journal / _closed_name(index)):
            identity = canonical_identity(record).uri

            def closed(node, security):
                return (
                    canonical_json_bytes(_closed_record(identity, node, security))
                    + b"\n"
                )

            with native._parent_scope(namespace, journal):
                filesystem._write_witnessed(journal / _closed_name(index), closed)
            filesystem._flush(journal)
        current()


def restore_source_controls(root, journal, intent, lease, namespace):
    # int14: a crash after the owner anchor was flushed but before publication
    # leaves anchored staging; publish it so its exact name is the residue.
    # Unanchored staging stays at its exact owner name (admitted as decoded).
    for index, expected in _anchored(root, intent):
        path = _path(root, expected)
        anchor = _journal(journal, index, expected, path)
        if anchor is not None and not os.path.lexists(path):
            _publish(root, journal, intent, index, expected, anchor, lease, namespace)
    for record, path, rows in records(root, journal, intent):
        if not any(archived for _coordinate, _actual, archived in rows):
            continue
        with _held(root, journal, intent, record, path, lease, namespace) as current:
            for coordinate in record["controls"]:
                current()
                actual = locations(root, journal, intent)[coordinate]
                _move(
                    root,
                    record,
                    path,
                    coordinate,
                    actual,
                    restore=True,
                    namespace=namespace,
                )
                current()

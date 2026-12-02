"""Original framework Component namespace closure and restart restoration.

Only fixed original journal facts determine source/archive names and native
preimages. Closure preserves original control inodes. Logical normal stores are
never retargeted. No source proof or callback is reconstructed from these records.
Windows holds the source directory and its byte-locked controls through
rename-compatible native handles (``project_layout_held_controls``).
"""

from __future__ import annotations

import os
import re
import tempfile
from contextlib import ExitStack, contextmanager
from pathlib import Path

from literate_ai._cache_lock import _acquire, _identity_matches, _release
from literate_ai.adapters import component_namespace_closing as physical
from literate_ai.adapters import project_layout_continuation as native
from literate_ai.adapters import project_layout_migration as filesystem
from literate_ai.adapters.exclusive_directory import (
    directory_node,
    move_file_between_owned_parents_exclusive,
)
from literate_ai.adapters.project_layout_lease import require_layout_lease
from literate_ai.adapters.project_layout_planning import ProjectLayoutPlanError
from literate_ai.contracts import canonical_identity, canonical_json_bytes

_SCHEMA = "literate-ai/framework-component-source-closure@1"
# Framework closure reservations (the catalog owner's int23 pattern): a
# dormant top-level ``closure-NNNNN`` leaf per closable Component, written in
# the HELD, UNPUBLISHED framework stage BEFORE ``intent.json``, holding the
# exact closure record; the canonical v4 intent carries its creation witness
# and the ``.<slot>.pending-<32 hex>`` coordinate the close renames it to.
_FRAMEWORK_RESERVED_LEAF = re.compile(r"closure-[0-9]{5}")
_FRAMEWORK_PENDING_SUFFIX = re.compile(r"[0-9a-f]{32}")


def _fail(message):
    raise ProjectLayoutPlanError("framework_source_closure_conflict", message)


def _closure_bytes(record):
    return (
        canonical_json_bytes({**record, "identity": canonical_identity(record).uri})
        + b"\n"
    )


def _closable(intent, component):
    """Whether THIS owner's ``close_component_source`` may close the
    Component (a recorded-converter Component closes control-only through
    the control owner; a Component without original controls never closes)."""
    source = component["source_root"]
    entry = intent["entries"].get(source + "/component.md")
    return (
        entry is not None
        and entry.get("owner") != "recorded-converter-file"
        and any(path.startswith(source + "/") for path in intent["source_coordination"])
    )


def reserve_framework_closures(root, intent, components, incoming) -> dict:
    """Called by the framework placement owner (``_stage``) in its HELD,
    UNPUBLISHED stage BEFORE ``intent.json`` is built: for each closable
    Component, writes the exact closure record the original journal facts
    determine (``_expected``) into a dormant top-level leaf of the stage
    (``_write_witnessed``: the creating descriptor's witness) and returns the
    reservation rows the canonical intent then carries (leaf, pending
    coordinate minted now, node, security). Nothing else is written."""
    import uuid

    reservations = {}
    ordinal = 0
    for component in components:
        if not _closable(intent, component):
            continue
        record = _expected(root, None, intent, component)
        slot = _paths(root, Path(incoming), record)[1].name
        leaf = Path(incoming) / f"closure-{ordinal:05d}"
        ordinal += 1
        data = _closure_bytes(record)
        node, security = filesystem._write_witnessed(
            leaf, lambda _node, _security, data=data: data
        )
        reservations[component["source_root"]] = {
            "leaf": leaf.name,
            "pending": "." + slot + ".pending-" + uuid.uuid4().hex,
            "node": list(node),
            "security": security,
        }
    return reservations


def framework_closure_reservations(intent):
    """The ORIGINAL v4 framework intent's ``closure_reservations`` (None when
    the owner never recorded them: every earlier intent). Strictly one row
    per closable Component, unique ``closure-NNNNN`` leaves, unique
    ``.<slot>.pending-<32 hex>`` coordinates of THAT Component's slot.
    Raises typed on any other shape."""
    if "closure_reservations" not in intent:
        return None
    value = intent["closure_reservations"]
    closable = {
        component["source_root"]: component
        for component in intent["components"]
        if _closable(intent, component)
    }
    if type(value) is not dict or not value or set(value) != set(closable):
        _fail("framework closure reservations differ from the closable Components")
    leaves, pendings = set(), set()
    for source, row in value.items():
        if type(row) is not dict or set(row) != {"leaf", "pending", "node", "security"}:
            _fail("invalid framework closure reservation")
        prefix = (
            "."
            + canonical_identity(
                {
                    "source_root": source,
                    "plan_identity": intent["plan"]["plan_identity"],
                }
            ).digest
            + ".pending-"
        )
        leaf, pending = row["leaf"], row["pending"]
        if (
            type(leaf) is not str
            or _FRAMEWORK_RESERVED_LEAF.fullmatch(leaf) is None
            or type(pending) is not str
            or not pending.startswith(prefix)
            or _FRAMEWORK_PENDING_SUFFIX.fullmatch(pending[len(prefix) :]) is None
            or leaf in leaves
            or pending in pendings
            or type(row["node"]) is not list
            or not row["node"]
            or not all(type(item) is int for item in row["node"])
            or type(row["security"]) is not dict
        ):
            _fail("invalid framework closure reservation coordinate")
        leaves.add(leaf)
        pendings.add(pending)
    return value


def _framework_reserved_current(path, row, record):
    """Re-proved at every use: ``path`` holds exactly the node and security
    the ORIGINAL intent recorded for this reservation, with the exact closure
    record bytes. Never adopted by bytes alone."""
    from literate_ai.adapters import project_layout_framework_transaction as framework

    node, security = framework._live_witness(path)
    if [list(node), security] != [row["node"], row["security"]]:
        _fail("source closure staging is not its owner-reserved node")
    if filesystem._file(path)[1] != _closure_bytes(record):
        _fail("source closure reservation is not the reserved record")


def framework_dormant_closure_leaves(root, journal, intent) -> set:
    """Top-level names of THIS journal's still-DORMANT reservations, each
    re-proved by its recorded node, security and record bytes. A reservation
    whose leaf is gone must be at exactly one later owner location (its
    pending coordinate or its published record), proved by ``records``."""
    reservations = framework_closure_reservations(intent)
    if not reservations:
        return set()
    by_source = {
        component["source_root"]: component for component in intent["components"]
    }
    names = set()
    for source, row in reservations.items():
        leaf = Path(journal) / row["leaf"]
        if not os.path.lexists(leaf):
            continue
        record = _expected(root, journal, intent, by_source[source])
        _framework_reserved_current(leaf, row, record)
        names.add(row["leaf"])
    return names


def _framework_reservation_of(intent, slot_name):
    """(row, source_root) of the reservation whose pending coordinate or
    record belongs to ``slot_name`` (the archive slot digest), or None."""
    for source, row in (framework_closure_reservations(intent) or {}).items():
        if row["pending"].startswith("." + slot_name + ".pending-"):
            return row, source
    return None


def _framework_stage_reserved(journal, intent, record, row, archive, namespace):
    """Start closing from the ORIGINAL reservation: the dormant leaf is
    renamed (same inode) to its recorded pending coordinate; a resumed close
    finds it there. Either way the pending leaf is re-proved by node."""
    leaf = Path(journal) / row["leaf"]
    pending = archive.parent / row["pending"]
    if os.path.lexists(leaf):
        if os.path.lexists(pending):
            _fail("source closure reservation is at two owner locations")
        _framework_reserved_current(leaf, row, record)
        scope = (
            native._parent_scope(namespace, pending.parent)
            if namespace is None
            else namespace.mutation_parents(leaf.parent, pending.parent)
        )
        with scope:
            move_file_between_owned_parents_exclusive(
                leaf,
                pending,
                expected_source=tuple(row["node"]),
                expected_source_parent=tuple(intent["journal_node"]),
                expected_destination_parent=tuple(record["archive_parent_node"]),
            )
        filesystem._flush(pending.parent)
        filesystem._flush(leaf.parent)
    _framework_reserved_current(pending, row, record)
    return pending, row["node"]


def _expected(root, journal, intent, component):
    source = component["source_root"]
    parent = Path(source).parent.as_posix()
    return {
        "schema": _SCHEMA,
        "project": str(root),
        "plan_identity": intent["plan"]["plan_identity"],
        "source_root": source,
        "source_node": intent["original_directories"][source],
        "source_parent_node": intent["original_directories"][parent],
        "archive_parent_node": intent["journal_directories"]["retired-source"],
        "coordination": {
            path.removeprefix(source + "/"): row
            for path, row in intent["source_coordination"].items()
            if path.startswith(source + "/")
        },
        "empty_directories": {
            path.removeprefix(source + "/"): row
            for path, row in intent["original_directories"].items()
            if path.startswith(source + "/")
        },
        "payloads": {
            path.removeprefix(source + "/"): {
                "node": row["node"],
                "identity": row["from"],
                "mode": row["mode"],
            }
            for path, row in intent["entries"].items()
            if path.startswith(source + "/")
        },
    }


def _paths(root, journal, record):
    slot = canonical_identity(
        {"source_root": record["source_root"], "plan_identity": record["plan_identity"]}
    ).digest
    archive = journal / "retired-source" / slot
    return root / record["source_root"], archive, archive.with_suffix(".json")


def _residual(path, record, *, live):
    # Census names/types first. Unknown data (especially private children) is
    # never opened while deciding whether this is an eligible source namespace.
    expected = {**record["coordination"], **(record["payloads"] if live else {})}
    directories = record["empty_directories"]
    seen = set()

    def walk(current, prefix=""):
        with os.scandir(current) as entries:
            for index, entry in enumerate(entries):
                if index >= 16384:
                    _fail("source residual exceeds original finite bound")
                name = prefix + entry.name
                if name in directories:
                    if list(directory_node(Path(entry.path))) != directories[name]:
                        _fail("original residual directory changed")
                    seen.add(name)
                    walk(Path(entry.path), name + "/")
                elif name in expected:
                    seen.add(name)
                else:
                    _fail("source residual gained unrelated data or Git boundary")

    walk(path)
    if not set(record["coordination"]) <= seen or set(directories) != seen & set(
        directories
    ):
        _fail("original source coordination or directory is missing")
    for name in seen - set(directories):
        row = expected[name]
        if name in record["coordination"]:
            if not native._coord_matches(native._coordination_view(path / name), row):
                _fail("original source coordination changed")
        elif native._view(path / name) != (row["node"], row["identity"], row["mode"]):
            _fail("restored original source payload changed")


def records(root, journal, intent):
    """Validate original closure data and exact current locations, not effect grants."""
    if "retired-source" not in intent["journal_directories"]:
        return ()
    container = journal / "retired-source"
    if (
        list(directory_node(container))
        != intent["journal_directories"]["retired-source"]
    ):
        _fail("original source archive namespace changed")
    expected = {}
    for component in intent["components"]:
        record = _expected(root, journal, intent, component)
        source, archive, path = _paths(root, journal, record)
        expected[path.name] = (record, source, archive, path)
    allowed = set(expected) | {row[2].name for row in expected.values()}
    reservations = framework_closure_reservations(intent) or {}
    for name in native._names(container):
        if name in allowed:
            continue
        match = re.fullmatch(r"\.([0-9a-f]{64})\.pending-[A-Za-z0-9_-]+", name)
        if match is None or match[1] + ".json" not in expected:
            _fail("source archive gained unknown data")
        reserved = _framework_reservation_of(intent, match[1])
        if reserved is not None:
            # A reserved slot's ONLY staging is its recorded pending node.
            row, _source = reserved
            if name != row["pending"]:
                _fail(
                    "interrupted source closure staging is unsupported residue: "
                    "it is not the owner-reserved coordinate"
                )
            _framework_reserved_current(
                container / name, row, expected[match[1] + ".json"][0]
            )
            continue
        # Preserve interrupted private staging; it never supplies a closure.
        filesystem._file(container / name)
    for source, row in reservations.items():
        # The location invariant: EXACTLY one owner location holds the
        # reserved node (dormant leaf, pending coordinate or record).
        record, _source_path, _archive, path = next(
            value for value in expected.values() if value[0]["source_root"] == source
        )
        found = [
            location
            for location in (journal / row["leaf"], container / row["pending"], path)
            if os.path.lexists(location)
        ]
        if len(found) != 1:
            _fail("framework closure reservation is not at exactly one owner location")
        _framework_reserved_current(found[0], row, record)
    result = []
    for record, source, archive, path in expected.values():
        if not os.path.lexists(path):
            if os.path.lexists(archive):
                _fail("source archive has no original durable closure record")
            continue
        if (
            filesystem._file(path)[1]
            != canonical_json_bytes(
                {**record, "identity": canonical_identity(record).uri}
            )
            + b"\n"
        ):
            _fail("source closure differs from exact original framework facts")
        source_exists, archived = os.path.lexists(source), os.path.lexists(archive)
        if source_exists == archived:
            _fail("source closure has ambiguous native custody")
        actual = archive if archived else source
        if list(directory_node(actual)) != record["source_node"]:
            _fail("original source directory identity changed")
        if list(directory_node(source.parent)) != record["source_parent_node"]:
            _fail("original source parent identity changed")
        _residual(actual, record, live=not archived)
        result.append((record, actual, archived))
    return tuple(result)


def restored_closure_records(root, journal, intent):
    """Names in ``retired-source`` a ROLLED-BACK framework journal still
    carries as evidence after its recovery restored every closed source
    namespace (the metadata rollback's successor-residue census).

    Only THIS owner's original journal facts decide (``_expected``,
    ``_paths``, ``records``): each published closure record is the exact
    canonical encoding of those facts, its source is live again at the
    recorded directory/parent nodes with its COMPLETE restored payload
    (every recorded payload at its exact node/bytes/mode, nothing else
    besides the recorded coordination) and its archive is absent.

    An interrupted staging leaf of ``close_component_source`` is residue
    ONLY when the ORIGINAL intent RESERVED it (``closure_reservations``,
    written in the unpublished stage before ``intent.json``): its recorded
    pending coordinate holding exactly the reserved node, security and
    record bytes. An unreserved ``.pending-*`` leaf (an intent without
    reservations, or any other name) is no publication or ownership proof,
    so it refuses typed as unsupported residue (never adopted by
    observation or by its bytes). Anything else (an archived or partly
    restored source, an unknown or foreign member) refuses typed too;
    unknown names are never returned."""
    if "retired-source" not in intent["journal_directories"]:
        return set()
    container = journal / "retired-source"

    def restored(record):
        source, archive, _ = _paths(root, journal, record)
        if not os.path.lexists(source) or os.path.lexists(archive):
            _fail("source closure is not restored; its record is not residue")
        if (
            list(directory_node(source)) != record["source_node"]
            or list(directory_node(source.parent)) != record["source_parent_node"]
        ):
            _fail("original source directory identity changed")
        _residual(source, record, live=True)
        for name, row in record["payloads"].items():
            if native._view(source / name) != (
                row["node"],
                row["identity"],
                row["mode"],
            ):
                _fail("restored original source payload changed")

    names = set()
    for record, _actual, archived in records(root, journal, intent):
        if archived:
            _fail("source closure is not restored; its record is not residue")
        restored(record)
        names.add(_paths(root, journal, record)[2].name)
    for name in native._names(container):
        if name in names:
            continue
        match = re.fullmatch(r"\.([0-9a-f]{64})\.pending-[A-Za-z0-9_-]+", name)
        reserved = (
            None if match is None else _framework_reservation_of(intent, match[1])
        )
        if reserved is not None and name == reserved[0]["pending"]:
            # The ORIGINAL intent reserved this staging leaf: ``records``
            # above re-proved its recorded node, security and exact record
            # bytes (never its bytes alone); the close never published it,
            # so its source was never archived. It is this owner's residue.
            names.add(name)
            continue
        if match is not None:
            _fail(
                "interrupted source closure staging is unsupported residue: "
                "the framework journal records no custody fact for it"
            )
        _fail("source archive gained unknown data")
    return names


def locations(root, journal, intent):
    return {
        record["source_root"]: actual
        for record, actual, _ in records(root, journal, intent)
    }


def resolve(root, coordinate, mapping):
    for source, actual in mapping.items():
        if coordinate == source or coordinate.startswith(source + "/"):
            return actual / Path(coordinate).relative_to(source)
    return root if coordinate == "." else root / coordinate


@contextmanager
def _held(root, journal, intent, record, lease, namespace):
    from literate_ai.adapters import project_layout_framework_transaction as framework

    require_layout_lease(lease, root)
    framework._current(root, journal, intent, lease, namespace)
    source, archive, _ = _paths(root, journal, record)
    actual = archive if os.path.lexists(archive) else source
    with ExitStack() as stack:
        physical._held_current()
        directory = physical.hold_directory(actual, stack)
        held = {}
        for name, expected in record["coordination"].items():
            fd = directory.open_control(name, actual)
            stack.callback(os.close, fd)
            if physical._file_record(fd) != expected:
                _fail("source control changed before independent closing hold")
            _acquire(fd, actual / name, timeout_seconds=0)
            stack.callback(_release, fd)
            held[name] = fd
        physical._held_current()
        stack.enter_context(physical.registered(held.values()))
        physical._held_current()

        def current():
            framework._current(root, journal, intent, lease, namespace)
            require_layout_lease(lease, root)
            if namespace is not None:
                namespace.require_current()
            mapping = locations(root, journal, intent)
            path = mapping.get(record["source_root"], source)
            if (
                directory.node(path) != record["source_node"]
                or list(directory_node(path)) != record["source_node"]
            ):
                _fail("held source directory changed")
            for name, fd in held.items():
                target = path / name
                if (
                    not _identity_matches(target, target.lstat(), fd, os.fstat(fd))
                    or physical._file_record(fd) != record["coordination"][name]
                ):
                    _fail("held original source control changed")

        current()
        yield current
        current()


def close_component_source(root, journal, intent, component, lease, namespace):
    """Separate original physical owner; call after generic file fences release."""
    from literate_ai.adapters import project_layout_framework_transaction as framework

    source = component["source_root"] + "/component.md"
    if intent["entries"][source]["owner"] == "recorded-converter-file":
        _fail("retained application directory requires control-only source closure")
    record = _expected(root, journal, intent, component)
    source, archive, path = _paths(root, journal, record)
    if os.path.lexists(path):
        records(root, journal, intent)
        if os.path.lexists(archive):
            return
        with _held(root, journal, intent, record, lease, namespace) as current:
            current()
            framework._move_directory(
                root, journal, intent, source, archive, record["source_node"], namespace
            )
            current()
        return
    if not record["coordination"] or os.path.lexists(archive):
        _fail("source has no exact original control namespace")
    _residual(source, record, live=False)
    reservation = (framework_closure_reservations(intent) or {}).get(
        component["source_root"]
    )
    if reservation is not None:
        with _held(root, journal, intent, record, lease, namespace) as current:
            # Start from the ORIGINAL intent-time reservation (same inode,
            # renamed), never a newly minted staging leaf.
            pending, node = _framework_stage_reserved(
                journal, intent, record, reservation, archive, namespace
            )
            current()
            with native._parent_scope(namespace, path.parent):
                move_file_between_owned_parents_exclusive(
                    pending,
                    path,
                    expected_source=tuple(node),
                    expected_source_parent=tuple(record["archive_parent_node"]),
                    expected_destination_parent=tuple(record["archive_parent_node"]),
                )
            filesystem._flush(path.parent)
            current()
            framework._move_directory(
                root, journal, intent, source, archive, record["source_node"], namespace
            )
            current()
        return
    with _held(root, journal, intent, record, lease, namespace) as current:
        encoded = (
            canonical_json_bytes({**record, "identity": canonical_identity(record).uri})
            + b"\n"
        )
        fd, name = tempfile.mkstemp(
            prefix="." + archive.name + ".pending-", dir=archive.parent
        )
        os.close(fd)
        pending = Path(name)
        # Preserve a failed staging leaf; no unlink/delete grant is inferred.
        with pending.open("wb") as stream:
            if os.name == "nt":
                # Windows chmod maps only the read-only attribute; no fchmod
                # before CPython 3.13. The private staging leaf stays writable.
                os.chmod(pending, 0o600)
            else:
                os.fchmod(stream.fileno(), 0o600)
            stream.write(encoded)
            stream.flush()
            os.fsync(stream.fileno())
        node = filesystem._file(pending)[0]
        current()
        with native._parent_scope(namespace, path.parent):
            move_file_between_owned_parents_exclusive(
                pending,
                path,
                expected_source=tuple(node),
                expected_source_parent=tuple(record["archive_parent_node"]),
                expected_destination_parent=tuple(record["archive_parent_node"]),
            )
        filesystem._flush(path.parent)
        current()
        framework._move_directory(
            root, journal, intent, source, archive, record["source_node"], namespace
        )
        current()


def restore_sources(root, journal, intent, lease, namespace):
    """Restore native source namespaces before normal pair/file recovery fences."""
    if "retired-source" not in intent["journal_directories"]:
        return
    from literate_ai.adapters import project_layout_framework_transaction as framework

    for record, _actual, archived in records(root, journal, intent):
        if not archived:
            continue
        with _held(root, journal, intent, record, lease, namespace) as current:
            source, archive, _ = _paths(root, journal, record)
            current()
            framework._move_directory(
                root, journal, intent, archive, source, record["source_node"], namespace
            )
            current()

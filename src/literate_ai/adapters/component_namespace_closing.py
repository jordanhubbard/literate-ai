"""Purpose-specific original source retirement; normal stores never retarget.

Whole-directory closing only; mixed application directories remain an explicit
refusal. Windows holds the directory and its byte-locked controls through
rename-compatible native handles (``project_layout_held_controls``) and reads a
held control only through its holder's descriptor.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import sys
import unicodedata
import uuid
import weakref
from contextlib import ExitStack, contextmanager
from pathlib import Path

from literate_ai._cache_lock import _acquire, _identity_matches, _release
from literate_ai._filesystem import stat_is_link_or_reparse
from literate_ai.adapters.component_namespace import original_component_physical_binding
from literate_ai.adapters.exclusive_directory import (
    directory_node,
    move_file_between_owned_parents_exclusive,
    publish_directory_between_owned_parents_exclusive,
)
from literate_ai.adapters.project_layout_component_transition import (
    require_original_inherited_component_transition as _admit,
)
from literate_ai.adapters.project_layout_component_transition import (
    verify_component_transition_destination_current as _destination_current,
)
from literate_ai.adapters.project_layout_continuation_result import (
    decode_catalog_continuation_result,
)
from literate_ai.adapters.project_layout_filesystem import (
    flush_migration_directory,
    write_migration_file,
)
from literate_ai.adapters.project_layout_held_controls import (
    descriptor_native,
    held_view,
    hold_directory,
    registered,
    seal_dependencies,
)
from literate_ai.adapters.project_layout_lease import (
    current_layout_lease,
    require_layout_lease,
)
from literate_ai.adapters.project_layout_native_identity import (
    bind_native_identity_boundaries as _bind_native_identity_boundaries,
)
from literate_ai.adapters.project_layout_native_identity import (
    bind_native_identity_calls as _bind_native_identity_calls,
)
from literate_ai.adapters.project_layout_native_identity import (
    source_closure_native,
    source_closure_wire,
)
from literate_ai.adapters.project_layout_planning import (
    ProjectLayoutPlanError,
    _capture,
)
from literate_ai.adapters.qualification_workspace_namespace import (
    hold_qualification_workspace_namespace,
)
from literate_ai.contracts import canonical_identity, canonical_json_bytes
from literate_ai.contracts.paths import canonical_relative_posix_path
from literate_ai.projects import ProjectConfigurationSnapshot, ProjectConfigurationStore

globals().update(
    _bind_native_identity_calls(
        globals(), ("source_closure_wire", "source_closure_native")
    )
)
del _bind_native_identity_calls

_SCHEMA = "literate-ai/component-source-namespace-closure@1"
_KEY = object()
_LIVE = {}


def _fail(message):
    raise ProjectLayoutPlanError("source_namespace_closure", message)


_held_current = seal_dependencies(
    _fail,
    *(
        (sys.modules[__name__], name)
        for name in ("descriptor_native", "held_view", "hold_directory", "registered")
    ),
    binding=(sys.modules[__name__], "_held_current"),
)


def _coordinate(value):
    canonical_relative_posix_path(value, label="source namespace closure coordinate")
    if ".git" in Path(value).parts:
        _fail("source namespace crosses Git administration")
    return value


def _file_record(descriptor):
    before = os.fstat(descriptor)
    if (
        not stat.S_ISREG(before.st_mode)
        or before.st_nlink != 1
        or before.st_size > 1024 * 1024
    ):
        _fail("source coordination is not bounded direct data")
    digest, remaining = hashlib.sha256(), before.st_size
    os.lseek(descriptor, 0, os.SEEK_SET)
    while remaining:
        try:
            block = os.read(descriptor, min(remaining, 65536))
        except PermissionError as error:
            if os.name != "nt":
                raise
            # A mandatory Windows byte-range lock held by another owner.
            raise ProjectLayoutPlanError(
                "source_namespace_closure", "source coordination is held elsewhere"
            ) from error
        if not block:
            _fail("source coordination changed")
        digest.update(block)
        remaining -= len(block)
    if os.read(descriptor, 1):
        _fail("source coordination grew")
    after = os.fstat(descriptor)
    if (
        before.st_dev,
        before.st_ino,
        before.st_mode,
        before.st_size,
        before.st_mtime_ns,
        before.st_ctime_ns,
    ) != (
        after.st_dev,
        after.st_ino,
        after.st_mode,
        after.st_size,
        after.st_mtime_ns,
        after.st_ctime_ns,
    ):
        _fail("source coordination changed during capture")
    _held_current()
    native_kind, native_node = descriptor_native(descriptor)
    _held_current()
    return {
        "node": [after.st_dev, after.st_ino, after.st_mode],
        "native_kind": native_kind,
        "native_node": native_node,
        "identity": "sha256:" + digest.hexdigest(),
        "size": after.st_size,
        "mode": stat.S_IMODE(after.st_mode),
    }


def _native_key(row):
    """POSIX keeps (dev, ino); Windows binds volume serial + 64-bit file index."""
    if os.name != "nt":
        return row["native_kind"] == "posix" and row["native_node"] == row["node"][:2]
    value = row["native_node"]
    return (
        row["native_kind"] == "nt"
        and type(value) is list
        and len(value) == 3
        and all(type(part) is int and part >= 0 for part in value)
    )


def _entry_lstat(entry):
    # Windows DirEntry.stat() reports st_ino, st_dev and st_nlink as zero.
    return (
        os.lstat(entry.path) if os.name == "nt" else entry.stat(follow_symlinks=False)
    )


def _validate_record(record, root, plan=None):
    if not root.is_absolute() or ".." in root.parts:
        _fail("source closure requires its original absolute project root")
    if type(record) is not dict or set(record) != {
        "schema",
        "project",
        "plan_identity",
        "source_root",
        "source_node",
        "coordination",
        "empty_directories",
        "payloads",
        "source_parent_node",
        "archive_parent_node",
    }:
        _fail("unknown or missing source closure field")
    if record["schema"] != _SCHEMA or record["project"] != str(root):
        _fail("source closure root/schema differs")
    source = _coordinate(record["source_root"])
    from literate_ai.contracts import ContentIdentity

    ContentIdentity.parse_uri(record["plan_identity"])
    if source == "." or (root / "litai").is_relative_to(root / source):
        _fail("source closure overlaps live project/framework authority")

    def node(value, directory):
        if (
            type(value) is not list
            or len(value) != 3
            or any(type(x) is not int or x < 0 for x in value)
            or not (stat.S_ISDIR(value[2]) if directory else stat.S_ISREG(value[2]))
        ):
            _fail("invalid original source native node")

    node(record["source_node"], True)
    node(record["source_parent_node"], True)
    node(record["archive_parent_node"], True)
    for mapping in (
        record["coordination"],
        record["payloads"],
        record["empty_directories"],
    ):
        if type(mapping) is not dict or len(mapping) > 8192:
            _fail("source closure inventory exceeds original bound")
        for name in mapping:
            _coordinate(name)
    if not record["coordination"] or set(record["coordination"]) & set(
        record["payloads"]
    ):
        _fail("source coordination/payload inventory overlaps or is absent")
    for row in record["payloads"].values():
        if type(row) is not dict or set(row) != {"node", "mode", "identity"}:
            _fail("invalid original source payload preimage")
        node(row["node"], False)
        if type(row["mode"]) is not int or stat.S_IMODE(row["node"][2]) != row["mode"]:
            _fail("original source payload mode differs")
        ContentIdentity.parse_uri(row["identity"])
    for name, row in record["coordination"].items():
        if (
            len(Path(name).parts) != 1
            or type(row) is not dict
            or set(row)
            != {"node", "native_kind", "native_node", "identity", "size", "mode"}
            or not _native_key(row)
            or type(row["size"]) is not int
            or not 0 <= row["size"] <= 1024 * 1024
        ):
            _fail("invalid source coordination preimage")
        node(row["node"], False)
        if type(row["mode"]) is not int or stat.S_IMODE(row["node"][2]) != row["mode"]:
            _fail("original source coordination mode differs")
        ContentIdentity.parse_uri(row["identity"])
    parents = {
        parent.as_posix()
        for name in record["payloads"]
        for parent in Path(name).parents
        if parent != Path(".")
    }
    if set(record["empty_directories"]) != parents:
        _fail("source directory scope is not the exact selected payload ancestry")
    for value in record["empty_directories"].values():
        node(value, True)
    if plan is not None:
        if (
            plan["project"] != str(root)
            or plan["plan_identity"] != record["plan_identity"]
        ):
            _fail("source closure differs from original reviewed plan")
        selected = {
            name.removeprefix(source + "/"): row
            for name, row in plan["placements"].items()
            if name.startswith(source + "/")
        }
        if set(selected) != set(record["payloads"]):
            _fail("source payload preimages differ from selected placements")
        for name, row in selected.items():
            if (
                row["from"] != record["payloads"][name]["identity"]
                or row["mode"] != record["payloads"][name]["mode"]
            ):
                _fail("source payload binding differs from reviewed source")
    return record


def read_source_namespace_record(root, plan, path, *, journal=None):
    """Strict data reopen; caller still acquires a fresh original recovery gate."""
    from literate_ai.adapters.project_layout_migration import _file

    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                _fail("duplicate source closure record key")
            result[key] = value
        return result

    try:
        value = json.loads(_file(path)[1], object_pairs_hook=unique)
        identity = value.pop("identity")
        original_wire = value
        value = source_closure_native(original_wire)
        _validate_record(value, root, plan)
        if (
            canonical_identity(original_wire).uri != identity
            or _fixed_paths(root, value, journal)[2] != path
        ):
            _fail("source closure record identity/coordinate differs")
        return value
    except (OSError, KeyError, TypeError, ValueError) as error:
        if isinstance(error, ProjectLayoutPlanError):
            raise
        raise ProjectLayoutPlanError(
            "source_namespace_closure", "invalid original source closure record"
        ) from error


@contextmanager
def _owned_stack():
    stack = ExitStack()
    try:
        yield stack
    except BaseException as primary:
        try:
            stack.close()
        except BaseException as cleanup:
            try:
                BaseException.add_note(
                    primary,
                    "source namespace cleanup refused: " + type(cleanup).__name__,
                )
            except BaseException:
                pass
        raise
    else:
        stack.close()


def _census_residual(path, record, *, restored):
    files = {
        **record["coordination"],
        **(record["payloads"] if restored else {}),
    }
    directories = record["empty_directories"]
    seen = set()

    def walk(current, prefix=""):
        aliases = set()
        with os.scandir(current) as entries:
            for entry in entries:
                if len(seen) >= 8192:
                    _fail("source residual exceeds original finite bound")
                alias = unicodedata.normalize("NFC", entry.name.casefold())
                if alias in aliases:
                    _fail("source residual gained a portable alias")
                aliases.add(alias)
                name = prefix + entry.name
                if entry.name == ".git":
                    _fail("independent Git blocks source retirement")
                if name not in files and name not in directories:
                    _fail(
                        "source residual contains application, foreign "
                        "or unselected data"
                    )
                _coordinate(name)
                if name in directories:
                    if list(directory_node(Path(entry.path))) != directories[name]:
                        _fail("original source subdirectory changed")
                    seen.add(name)
                    walk(Path(entry.path), name + "/")
                else:
                    observed = _entry_lstat(entry)
                    if (
                        stat_is_link_or_reparse(observed)
                        or not stat.S_ISREG(observed.st_mode)
                        or observed.st_nlink != 1
                        or [observed.st_dev, observed.st_ino, observed.st_mode]
                        != files[name]["node"]
                    ):
                        _fail("source residual file changed")
                    seen.add(name)

    walk(path)
    if not set(record["coordination"]) <= seen or set(directories) != seen & set(
        directories
    ):
        _fail("original source coordination or directory is missing")


def _held_coordination(path, record):
    """Windows: verify controls this process holds through their own handles."""
    verified = set()
    for name, expected in record["coordination"].items():
        _held_current()
        view = held_view(path / name)
        _held_current()
        if view is None:
            continue
        if any(
            view[key] != expected[key]
            for key in ("node", "native_kind", "native_node", "identity", "mode")
        ):
            _fail("source residual file changed")
        verified.add(name)
    return verified


def _residual(path, record, *, restored=False, complete=False):
    # Reject unknown names BEFORE opening any payload, including private files.
    # A late new name is excluded from the bounded leaf read, then rejected by
    # the closing census. Directory ancestry comes from these exact file scopes.
    _census_residual(path, record, restored=restored)
    held = _held_coordination(path, record)
    nodes, _ = _capture(
        path,
        selected_scopes=tuple(
            name
            for name in {**record["coordination"], **record["payloads"]}
            if name not in held
        ),
    )
    _census_residual(path, record, restored=restored)
    if held != _held_coordination(path, record):
        _fail("held source coordination changed during capture")
    expected_files = {
        name: row for name, row in record["coordination"].items() if name not in held
    }
    expected_dirs = record["empty_directories"]
    if restored:
        expected_files = {**expected_files, **record["payloads"]}
    allowed = set(expected_files) | set(expected_dirs)
    for name in nodes:
        if name not in allowed:
            _fail("source residual contains application, foreign or unselected data")
    for name, expected in expected_dirs.items():
        if (
            name not in nodes
            or nodes[name]["kind"] != "directory"
            or list(nodes[name]["stamp"][:3]) != expected
        ):
            _fail("original source subdirectory changed")
    for name, expected in expected_files.items():
        observed = nodes.get(name)
        if (
            restored
            and not complete
            and observed is None
            and name in record["payloads"]
        ):
            continue  # original rollback owner restores its exact entries below
        if (
            observed is None
            or observed["kind"] != "file"
            or list(observed["stamp"][:3]) != expected["node"]
            or observed["mode"] != expected["mode"]
            or observed["identity"] != expected["identity"]
        ):
            _fail("source residual file changed")


def _fixed_paths(root, record, journal=None):
    """Exact closing coordinates. ``journal``: the catalog owner's DECODED
    journal directory. A v3 (composer-bound) journal is named by its BOUND
    identity, never by the native plan identity the record carries, so every
    caller holding the decoded journal passes it; without it (v1/v2 callers)
    the journal is named by the record's plan identity, as before."""
    source = root / _coordinate(record["source_root"])
    if journal is None:
        journal = (
            root
            / "litai/.literate"
            / (
                "catalog-placement-"
                + canonical_identity({"layout_plan": record["plan_identity"]}).digest
            )
        )
    elif (
        Path(journal).parent != root / "litai/.literate"
        or re.fullmatch(r"catalog-placement-[0-9a-f]{64}", Path(journal).name) is None
    ):
        _fail("source closure journal is not a catalog owner coordinate")
    slot = canonical_identity(
        {"source_root": record["source_root"], "plan_identity": record["plan_identity"]}
    ).digest
    archive = journal / "retired-source" / slot
    return source, archive, archive.with_suffix(".json")


def _move(source, target, node):
    publish_directory_between_owned_parents_exclusive(
        source,
        target,
        expected_source=tuple(node),
        expected_source_parent=directory_node(source.parent),
        expected_destination_parent=directory_node(target.parent),
    )
    flush_migration_directory(source.parent)
    flush_migration_directory(target.parent)


class _Owner:
    __slots__ = ("__weakref__",)

    def __new__(cls, key=None):
        if key is not _KEY:
            raise TypeError("original source closing owner required")
        return super().__new__(cls)

    def __reduce__(self):
        raise TypeError("source closing owner cannot be serialized")


def _state(owner):
    pair = _LIVE.get(id(owner))
    if (
        type(owner) is not _Owner
        or pair is None
        or pair[0]() is not owner
        or not pair[1]["active"]
    ):
        _fail("original source closing owner expired or differs")
    return pair[1]


def require_source_closing_current(owner):
    state = _state(owner)
    _held_current()
    record, source, archive = state["record"], state["source"], state["archive"]
    require_layout_lease(state["lease"], state["root"])
    current, absent = (
        (source, archive) if state["phase"] == "live" else (archive, source)
    )
    if (
        os.path.lexists(absent)
        or list(directory_node(current)) != record["source_node"]
    ):
        _fail("retired/live source names have changed or ambiguous custody")
    if state["directory"].node(current) != record["source_node"]:
        _fail("original held source directory changed")
    if (
        list(directory_node(source.parent)) != record["source_parent_node"]
        or list(directory_node(archive.parent)) != record["archive_parent_node"]
    ):
        _fail("original source/archive parent changed")
    _residual(current, record)
    for name, descriptor in state["descriptors"].items():
        path = current / name
        observed = path.lstat()
        if (
            not _identity_matches(path, observed, descriptor, os.fstat(descriptor))
            or _file_record(descriptor) != record["coordination"][name]
        ):
            _fail("original held source coordination changed")


def retire_source_namespace(owner):
    """The sole live->retired action; no ordinary store points at the archive."""
    state = _state(owner)
    require_source_closing_current(owner)
    if state["phase"] != "live":
        _fail("source namespace already retired")
    _move(state["source"], state["archive"], state["record"]["source_node"])
    state["phase"] = "retired"
    require_source_closing_current(owner)


def source_namespace_record(owner):
    require_source_closing_current(owner)
    return source_closure_native(
        json.loads(canonical_json_bytes(source_closure_wire(_state(owner)["record"])))
    )


def _project_current(snapshot):
    current = ProjectConfigurationStore(snapshot.root).read()
    if (
        current.manifest_path != snapshot.manifest_path
        or current.content != snapshot.content
        or current.directory_binding != snapshot.directory_binding
    ):
        _fail("original current destination project changed")


@contextmanager
def source_namespace_closing(
    transition, *, result, snapshot, expected_coordination, empty_directories, payloads
):
    """Original live source/data closing under the SAME project layout lease.

    Caller stages the original journal's retired-source container BEFORE this
    factory. Payload preimages are data used solely by exact rollback, never a
    new catalog/producer grant. All source coordination leaves must preexist.
    """
    _admit(transition)  # factory proof BEFORE any original member dereference
    if (
        type(snapshot) is not ProjectConfigurationSnapshot
        or type(snapshot.root) is not type(Path())
        or type(snapshot.content) is not bytes
    ):
        _fail("actual original current destination snapshot required")
    result = decode_catalog_continuation_result(result)
    plan, root = result["plan"], snapshot.root
    source = root / _coordinate(transition.source_root)
    original, identity = original_component_physical_binding(
        transition.original_lock_store
    )
    if (
        original != source
        or plan["project"] != str(root)
        or result["operation"] != "apply"
    ):
        _fail("closing original source/result correlation differs")
    if source == root or (root / "litai").is_relative_to(source):
        _fail("mixed retained application source needs its distinct metadata role")
    manifest = plan["placements"].get(transition.source_root + "/component.md")
    if manifest is None or manifest["from"] != transition.manifest_identity:
        _fail("source authoring is not the exact admitted placement")
    node = list(directory_node(source))
    if (tuple(node[:2]), node[2]) != identity:
        _fail("original source physical identity differs")
    coordination = {}
    expected_paths = tuple(transition.coordination_paths)
    if set(expected_coordination) != set(expected_paths):
        _fail("source coordination differs from the original endpoint owner")
    for path in expected_paths:
        name = Path(path).relative_to(transition.source_root).as_posix()
        if len(Path(name).parts) != 1:
            _fail("source coordination is not an original leaf")
        coordination[name] = dict(expected_coordination[path])
    record = {
        "schema": _SCHEMA,
        "project": str(root),
        "plan_identity": plan["plan_identity"],
        "source_root": transition.source_root,
        "source_node": node,
        "coordination": coordination,
        "empty_directories": dict(empty_directories),
        "payloads": dict(payloads),
    }
    for mapping in (record["empty_directories"], record["payloads"]):
        for name in mapping:
            _coordinate(name)
    source, archive, intent = _fixed_paths(root, record)
    record["source_parent_node"] = list(directory_node(source.parent))
    record["archive_parent_node"] = list(directory_node(archive.parent))
    _validate_record(record, root, plan)
    with ProjectConfigurationStore.layout_lock(root), _owned_stack() as stack:
        lease = current_layout_lease(root)
        require_layout_lease(lease, root)
        _project_current(snapshot)
        _admit(transition)
        original_component_physical_binding(transition.original_lock_store)
        _destination_current(transition, snapshot)
        _project_current(snapshot)
        intent_data = _original_intent(root, plan["plan_identity"])
        eligible = next(
            (
                row
                for row in intent_data["components"]
                if row["source_root"] == transition.source_root
            ),
            None,
        )
        if (
            eligible is None
            or eligible["manifest_identity"] != transition.manifest_identity
        ):
            _fail("original journal has no admitted source endpoint")
        expected_payloads, expected_directories, expected_coord = _expected_preimages(
            intent_data, transition.source_root
        )
        if (
            record["source_node"]
            != intent_data["original_directories"].get(transition.source_root)
            or record["payloads"] != expected_payloads
            or record["empty_directories"] != expected_directories
            or record["coordination"] != expected_coord
            or record["archive_parent_node"]
            != intent_data["journal_directories"]["retired-source"]
        ):
            _fail("source closing inputs differ from original journal preimages")
        if (
            os.path.lexists(source / "component.md")
            or os.path.lexists(archive)
            or os.path.lexists(intent)
        ):
            _fail("source retirement is not at its exact pre-archive boundary")
        for parent in (source.parent, archive.parent):
            stack.enter_context(hold_qualification_workspace_namespace(parent))
        _held_current()
        directory = hold_directory(source, stack)
        if list(directory_node(source)) != record["source_node"]:
            _fail("source replaced before directory hold")
        descriptors = {}
        for name, expected in coordination.items():
            descriptor = directory.open_control(name, source)
            stack.callback(os.close, descriptor)
            if _file_record(descriptor) != expected:
                _fail("original source coordination preimage changed")
            _acquire(descriptor, source / name, timeout_seconds=0)
            stack.callback(_release, descriptor)
            descriptors[name] = descriptor
        _held_current()
        stack.enter_context(registered(descriptors.values()))
        _held_current()
        owner = _Owner(_KEY)
        state = {
            "active": True,
            "root": root,
            "lease": lease,
            "record": record,
            "source": source,
            "archive": archive,
            "directory": directory,
            "descriptors": descriptors,
            "phase": "live",
        }
        _LIVE[id(owner)] = (weakref.ref(owner), state)
        try:
            require_source_closing_current(owner)
            wire = source_closure_wire(record)
            envelope = {**wire, "identity": canonical_identity(wire).uri}
            pending = intent.parent / (
                "." + intent.stem + ".pending-" + uuid.uuid4().hex
            )
            write_migration_file(pending, canonical_json_bytes(envelope) + b"\n")
            move_file_between_owned_parents_exclusive(
                pending,
                intent,
                expected_source=tuple(
                    (lambda node: (node.st_dev, node.st_ino, node.st_mode))(
                        pending.lstat()
                    )
                ),
                expected_source_parent=directory_node(intent.parent),
                expected_destination_parent=directory_node(intent.parent),
            )
            flush_migration_directory(intent.parent)
            yield owner
            require_source_closing_current(owner)
            _admit(transition)
            _destination_current(transition, snapshot)
            _project_current(snapshot)
            require_source_closing_current(owner)
        finally:
            state["active"] = False
            _LIVE.pop(id(owner), None)


@contextmanager
def restored_source_namespace(root, record, *, journal=None):
    """Restore original directory BEFORE caller opens any normal source fence."""
    root = Path(root)
    # Original public recovery verifies the durable record identity and exact
    # acknowledged plan before this private data-restoration owner is entered.
    _validate_record(record, root)
    source, archive, _ = _fixed_paths(root, record, journal)
    with ProjectConfigurationStore.layout_lock(root), _owned_stack() as stack:
        lease = current_layout_lease(root)
        require_layout_lease(lease, root)
        for parent in (source.parent, archive.parent):
            stack.enter_context(hold_qualification_workspace_namespace(parent))
        live, retired = os.path.lexists(source), os.path.lexists(archive)
        if live == retired:
            _fail("source recovery has ambiguous or missing original namespace")
        if (
            list(directory_node(source.parent)) != record["source_parent_node"]
            or list(directory_node(archive.parent)) != record["archive_parent_node"]
        ):
            _fail("original recovery source/archive parent changed")
        current = source if live else archive
        if list(directory_node(current)) != record["source_node"]:
            _fail("original source recovery directory changed")
        _residual(current, record, restored=live)
        if retired:
            _move(archive, source, record["source_node"])
        require_layout_lease(lease, root)
        # No store construction, cache lock, mkdir or metadata write preceded restore.
        yield source
        require_layout_lease(lease, root)
        if (
            os.path.lexists(archive)
            or list(directory_node(source)) != record["source_node"]
        ):
            _fail("restored original source namespace changed")
        _residual(source, record, restored=True)


def _original_intent(root, expected):
    from literate_ai.adapters.project_layout_continuation import (
        _entry_state,
        _guard,
        _load,
    )

    journal, intent = _load(root, expected)
    _guard(root, intent["plan"])
    for source, entry in intent["entries"].items():
        if _entry_state(root, journal, source, entry) != "published":
            _fail("source retirement requires every exact placement/edit published")
    return intent


def _expected_preimages(intent, source_root):
    prefix = source_root + "/"
    payloads = {
        name.removeprefix(prefix): {
            "node": row["node"],
            "mode": row["mode"],
            "identity": row["from"],
        }
        for name, row in intent["entries"].items()
        if name.startswith(prefix)
    }
    directories = {
        name.removeprefix(prefix): node
        for name, node in intent["original_directories"].items()
        if name.startswith(prefix)
    }
    coordination = {
        name.removeprefix(prefix): row
        for name, row in intent["source_coordination"].items()
        if name.startswith(prefix)
    }
    return payloads, directories, coordination


def source_closure_records(root, journal, intent):
    """Strict original-journal extension; returns data mappings, never a lease."""
    container = journal / "retired-source"
    if (
        list(directory_node(container))
        != intent["journal_directories"]["retired-source"]
    ):
        _fail("original source retirement container changed")
    expected = {}
    for component in intent["components"]:
        source = component["source_root"]
        partial = {
            "source_root": source,
            "plan_identity": intent["plan"]["plan_identity"],
        }
        _, archive, path = _fixed_paths(root, partial, journal)
        expected[path.name] = source
        expected[archive.name] = source
    records, found = [], set()
    with os.scandir(container) as entries:
        for ordinal, entry in enumerate(entries):
            if ordinal >= 16384:
                _fail("source closure extension exceeds record bound")
            if re.fullmatch(r"\.[0-9a-f]{64}\.pending-[0-9a-f]{32}", entry.name):
                if entry.name[1:65] not in expected:
                    _fail("unselected source closure staging coordinate")
                node = _entry_lstat(entry)
                if (
                    stat_is_link_or_reparse(node)
                    or not stat.S_ISREG(node.st_mode)
                    or node.st_nlink != 1
                    or node.st_size > 16 * 1024 * 1024
                ):
                    _fail("unsafe retained source closure staging data")
                continue  # preserve interrupted private bytes; no cleanup grant
            if entry.name not in expected:
                _fail("unknown source closure extension member")
            if entry.name.endswith(".json"):
                record = read_source_namespace_record(
                    root, intent["plan"], Path(entry.path), journal=journal
                )
                source = record["source_root"]
                if record["source_node"] != intent["original_directories"].get(source):
                    _fail("source closure directory differs from original journal")
                parent = Path(source).parent.as_posix()
                if record["source_parent_node"] != intent["original_directories"].get(
                    parent
                ):
                    _fail("source closure parent differs from original journal")
                payloads, directories, coordination = _expected_preimages(
                    intent, source
                )
                if (
                    record["payloads"] != payloads
                    or record["empty_directories"] != directories
                    or record["coordination"] != coordination
                    or record["archive_parent_node"]
                    != intent["journal_directories"]["retired-source"]
                ):
                    _fail("source closure preimages differ from original journal")
                records.append(record)
                found.add(source)
    roots = [record["source_root"] for record in records]
    if any(
        first != second and Path(first).is_relative_to(Path(second))
        for first in roots
        for second in roots
    ):
        _fail("overlapping original source namespace records")
    for name, source in expected.items():
        if (
            not name.endswith(".json")
            and os.path.lexists(container / name)
            and source not in found
        ):
            _fail("source archive has no complete original closure record")
    return records


def source_closure_location(root, journal, intent, coordinate):
    """Map only exact ORIGINAL physical data while normal logical stores expire."""
    for record in source_closure_records(root, journal, intent):
        source, archive, _ = _fixed_paths(root, record, journal)
        live, retired = os.path.lexists(source), os.path.lexists(archive)
        if live == retired:
            _fail("source closure has ambiguous or missing physical custody")
        actual = source if live else archive
        if list(directory_node(actual)) != record["source_node"]:
            _fail("original source namespace changed")
        _residual(actual, record, restored=live)
        prefix = record["source_root"]
        if coordinate == prefix or coordinate.startswith(prefix + "/"):
            return actual / Path(coordinate).relative_to(prefix)
    return root / coordinate


def restored_source_closure_records(root, journal, intent):
    """Names in ``retired-source`` a rolled-back owner journal still carries as
    EVIDENCE after its recovery RESTORED every closed source namespace (Integration-4
    diagnosis: RENEW census, finalization closing record left beside the
    restored source). Only the original canonical decoder's validated closure
    RECORDS (``source_closure_records``); each source must be live again at
    its recorded node with its exact restored residual (``_residual``) and
    its archive absent. Staging/pending or unknown names are never returned,
    so the caller's closing membership refuses them."""
    names = set()
    for record in source_closure_records(root, journal, intent):
        source, archive, path = _fixed_paths(root, record, journal)
        if not os.path.lexists(source) or os.path.lexists(archive):
            _fail("source closure is not restored; its record is not residue")
        if list(directory_node(source)) != record["source_node"]:
            _fail("original source namespace changed")
        # STRICT post-restoration: the rollback owner has finished, so every
        # recorded payload must be present as its exact node/bytes/mode.
        _residual(source, record, restored=True, complete=True)
        names.add(path.name)
    return names


@contextmanager
def restore_retired_source_namespaces(root, journal, intent):
    """Original recovery enters this BEFORE its ordinary live journal guards."""
    with _owned_stack() as stack:
        for record in source_closure_records(root, journal, intent):
            stack.enter_context(
                restored_source_namespace(root, record, journal=journal)
            )
        yield


globals().update(
    _bind_native_identity_boundaries(
        globals(),
        (
            "read_source_namespace_record",
            "source_namespace_record",
            "source_namespace_closing",
        ),
    )
)
del _bind_native_identity_boundaries


def _default_contents(value):
    """A comparable snapshot of a default's CONTENTS: containers are copied
    recursively, every leaf is held by identity, so mutating a mutable
    default (a list or dict element) after binding is detected."""
    if isinstance(value, dict):
        return ("dict", tuple((key, _default_contents(item)) for key, item in value.items()))
    if isinstance(value, (list, tuple, set, frozenset)):
        items = sorted(value, key=repr) if isinstance(value, (set, frozenset)) else value
        return (type(value).__name__, tuple(_default_contents(item) for item in items))
    return ("leaf", id(value), value)


def _restored_owner_guard():
    """Bind, at TRUSTED MODULE INITIALIZATION (after the native identity
    boundaries above), the post-restoration closure-record owner and its
    strict delegates: each function object, code, defaults and keyword
    defaults (object AND contents), held only in this closure (no resettable
    global). Any later substitution, rebinding, reset or default mutation
    refuses typed."""
    module = sys.modules[__name__]
    names = (
        "restored_source_closure_records",
        "source_closure_records",
        "_residual",
        "_census_residual",
        "_fixed_paths",
        "directory_node",
        "_fail",
    )
    originals = tuple(
        (
            name,
            vars(module)[name],
            vars(module)[name].__code__,
            vars(module)[name].__defaults__,
            vars(module)[name].__kwdefaults__,
            _default_contents(vars(module)[name].__defaults__),
            _default_contents(vars(module)[name].__kwdefaults__),
        )
        for name in names
    )
    fail = originals[-1][1]
    contents = _default_contents

    def require_restored_closure_owner():
        if sys.modules.get(__name__) is not module or (
            vars(module).get("require_restored_closure_owner")
            is not require_restored_closure_owner
        ):
            fail("restored source closure owner changed")
        for name, function, code, defaults, keywords, held, kwheld in originals:
            if (
                vars(module).get(name) is not function
                or function.__code__ is not code
                or function.__defaults__ is not defaults
                or function.__kwdefaults__ is not keywords
                or contents(defaults) != held
                or contents(keywords) != kwheld
            ):
                fail("restored source closure owner changed")
        return originals[0][1]

    return require_restored_closure_owner


require_restored_closure_owner = _restored_owner_guard()
del _restored_owner_guard


def bind_restored_closure_consumer(binding, fail):
    """Called ONCE by a residue consumer at ITS trusted module initialization.

    Binds the checker ITSELF (never a late import of the exported name): the
    guard object this module created, its code, closure cells and the
    original records owner it returns now. ``binding`` is the consumer's
    ``(module, name)`` that must keep holding the returned function. On use,
    a replaced or rebound guard, a changed guard code/closure, a rebound
    consumer binding, or a guard returning another owner refuses through the
    consumer's own typed ``fail``; else the ORIGINAL owner runs."""
    module = sys.modules[__name__]
    guard = vars(module)["require_restored_closure_owner"]
    code = guard.__code__
    if (
        code.co_filename != module.__file__
        or code.co_qualname
        != "_restored_owner_guard.<locals>.require_restored_closure_owner"
    ):
        fail("restored source closure checker is not the closing owner's")
    cells = tuple(cell.cell_contents for cell in guard.__closure__ or ())
    owner = guard()

    def restored_closure_records(root, journal, intent):
        if (
            vars(binding[0]).get(binding[1]) is not restored_closure_records
            or sys.modules.get(module.__name__) is not module
            or vars(module).get("require_restored_closure_owner") is not guard
            or guard.__code__ is not code
            or tuple(cell.cell_contents for cell in guard.__closure__ or ())
            != cells
        ):
            fail("restored source closure checker changed")
        if guard() is not owner:
            fail("restored source closure checker returned another owner")
        return owner(root, journal, intent)

    return restored_closure_records

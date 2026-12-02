"""The `litai update` envelope sequencing record (PROJECT-LAYOUT-001 §6.2, §7).

The record holds no file state and grants no ownership. It names the ordered
owner steps, each owner's expected plan identity, and the owner journal
coordinates, so that recovery can find every journal even while the manifest
is in transit. It lives beside the metadata journal at the project-scoped
coordinate (design Q3):

- Git worktree toplevel: ``<git-admin>/literate-layout-update``;
- Git subdirectory or no Git: ``<root>/.literate-layout-migration/update``.

Its two terminal markers decide the only legal continuation after a crash.
Each marker is written and flushed under a unique name in the record's own
private ``staging/`` directory and then published at its canonical name with
the existing no-replace file mover, so a canonical marker is either absent or
complete; an interrupted staging leaf is retained, bounded, and never decoded
as a marker:

- ``committed``: every step and the containment audit succeeded. From then
  on nothing is compensated; recovery only completes archival, validating
  each journal at its live or history coordinate (constraint 3).
- ``compensated``: reverse compensation finished; the record is retained.
"""

from __future__ import annotations

import json
import os
import re
from pathlib import Path

from literate_ai.adapters.project_layout_filesystem import (
    charge_access,
    charged_listdir,
    flush_migration_directory,
    read_migration_file,
    write_migration_file,
)
from literate_ai.adapters.project_layout_planning import (
    ProjectLayoutPlanError,
    _fail,
    _stamp,
)
from literate_ai.contracts import canonical_identity, canonical_json_bytes

# @2 records the exact reviewed aggregate ``pending_qualification`` (Codex:
# recovery must report what the normal apply reported, never re-derive it).
SCHEMA = "literate-ai/project-update-envelope@2"
# @1 has no recorded aggregate: decoded EXPLICITLY as legacy (the field is
# absent from the decoded value), never defaulted to an empty list.
SCHEMA_V1 = "literate-ai/project-update-envelope@1"
_PENDING_KEYS = ("owner", "path", "reason", "renewal_command")
_RECORD = "envelope.json"
_MARKERS = ("committed", "compensated")
_STAGING = "staging"
_MAX_STAGING = 8
_MAX_BYTES = 1024 * 1024
_MAX_HISTORY = 4096
_ARCHIVED_ENVELOPE = re.compile(r"update-[0-9a-f]{64}")
# A fully compensated envelope is retired from the canonical coordinate into
# this owner's retained history beside it, named by its own native inode.
COMPENSATED_PREFIX = "compensated-update-"


def envelope_path(coordination) -> Path:
    """The envelope directory for one metadata-owner coordination."""
    if coordination.project_scoped:
        return coordination.container / "update"
    return coordination.container / "literate-layout-update"


def _read(path: Path) -> bytes:
    return read_migration_file(
        path, maximum_bytes=_MAX_BYTES, fail=_fail, stamp=_stamp
    )[1]


def publish_envelope(coordination, record: dict) -> dict:
    """Publish a COMPLETE staged record at its final coordinate exclusively.

    The record is written and flushed in a private stage beside the final
    coordinate, then moved with the existing exclusive mover, so the final
    coordinate never exists without its whole record. A crash leaves only a
    stage, which owner validation refuses as unknown state (never decoded).
    """
    import tempfile

    from literate_ai.adapters.exclusive_directory import (
        directory_node,
        publish_directory_between_owned_parents_exclusive,
    )

    directory = envelope_path(coordination)
    if os.path.lexists(directory):
        _fail("recovery_pending", "an update envelope is already pending")
    stage = Path(tempfile.mkdtemp(prefix="update-stage-", dir=directory.parent))
    # The record's own native directory node, as its owner issued it (the
    # stage is RENAMED to the final coordinate): successors admit this
    # envelope only at that node, never a same-text copy.
    if not _pending_rows_valid(record.get("pending_qualification")):
        _fail("plan_invalid", "the update envelope needs its pending aggregate")
    value = {**record, "schema": SCHEMA, "node": list(directory_node(stage))}
    value["identity"] = canonical_identity(value).uri
    write_migration_file(stage / _RECORD, canonical_json_bytes(value) + b"\n")
    os.mkdir(stage / _STAGING, 0o700)
    flush_migration_directory(stage / _STAGING)
    flush_migration_directory(stage)
    parent = directory_node(directory.parent)
    try:
        publish_directory_between_owned_parents_exclusive(
            stage,
            directory,
            expected_source=directory_node(stage),
            expected_source_parent=parent,
            expected_destination_parent=parent,
        )
    except FileExistsError:
        _fail("recovery_pending", "an update envelope is already pending")
    flush_migration_directory(directory.parent)
    return value


def _pending_rows_valid(rows) -> bool:
    return isinstance(rows, list) and all(
        type(row) is dict
        and tuple(sorted(row)) == _PENDING_KEYS
        and all(type(row[key]) is str and row[key] for key in row)
        for row in rows
    )


def _security_valid(value, mode: int) -> bool:
    """The native security identity schema (POSIX or NT), nothing else."""
    if type(value) is not dict:
        return False
    if value.get("kind") == "posix":
        acl = value.get("acl")
        return (
            set(value) == {"kind", "mode", "uid", "gid", "acl"}
            and all(type(value[key]) is int for key in ("mode", "uid", "gid"))
            and value["mode"] == mode
            and type(acl) is dict
            and all(
                type(name) is str and (item is None or type(item) is str)
                for name, item in acl.items()
            )
        )
    return (
        value.get("kind") == "nt"
        and set(value) == {"kind", "owner", "group", "control", "dacl"}
        and all(type(value[key]) is str for key in ("owner", "group"))
        and type(value["control"]) is int
        and (value["dacl"] is None or type(value["dacl"]) is str)
    )


def _created_rows_valid(rows, project: str) -> bool:
    """Core-16 ``created_coordination``: CLOSED roles only. The keys must be
    the composer's own creatable coordinates for THIS project (its root
    L2-legacy lifecycle coordinate and the project-scoped container) with
    their fixed kinds; each row is ``{kind, node: [dev, ino, permission
    bits], security}`` with the native security schema whose mode equals the
    node's. Any other (application, pre-existing or forged) path refuses."""
    import hashlib

    if type(rows) is not dict:
        return False
    digest = hashlib.sha256(project.encode("utf-8")).hexdigest()
    roles = {
        ".litai-locks": "directory",
        f".litai-locks/{digest}": "directory",
        f".litai-locks/{digest}/lifecycle.lock": "file",
        ".literate-layout-migration": "directory",
    }
    return all(
        type(path) is str
        and roles.get(path) is not None
        and type(row) is dict
        and set(row) == {"kind", "node", "security"}
        and row["kind"] == roles[path]
        and type(row["node"]) is list
        and len(row["node"]) == 3
        and all(type(item) is int for item in row["node"])
        and _security_valid(row["security"], row["node"][2])
        for path, row in rows.items()
    )


def _preserved_valid(rows, steps) -> bool:
    """PARTIAL: absent, or a non-empty list naming only the metadata step
    (the one owner that issues an ALREADY-APPLIED predecessor) that the
    record's own steps contain."""
    if rows is None:
        return True
    # int8: a completed catalog/framework PREFIX extends it, in step order:
    # ["metadata"], ["metadata", "catalog"], ["metadata", "framework"] or
    # ["metadata", "catalog", "framework"]; each named step must be present.
    owners = (
        [step.get("owner") for step in steps if isinstance(step, dict)]
        if isinstance(steps, list)
        else []
    )
    return (
        isinstance(rows, list)
        and rows
        and rows[0] == "metadata"
        and len(set(rows)) == len(rows)
        and all(row in ("metadata", "catalog", "framework") for row in rows)
        and rows == [owner for owner in owners if owner in rows]
        and set(rows) <= set(owners)
    )


def _prior_residue_valid(rows, preserved) -> bool:
    """int7: absent, or (only beside a preserved predecessor) the non-empty,
    sorted, unique ``litai/`` residue paths of earlier compensated attempts
    this envelope found in place at creation."""
    if rows is None:
        return True
    return (
        isinstance(preserved, list)
        and preserved[:1] == ["metadata"]
        and isinstance(rows, list)
        and bool(rows)
        and all(isinstance(row, str) and row.startswith("litai/") for row in rows)
        and rows == sorted(set(rows))
    )


def _validated(directory: Path, root: Path) -> dict:
    """The ONE envelope decoder, for live and archived coordinates alike.

    It recomputes the canonical record identity over every field (so a
    changed step cannot keep an old identity), checks schema, project and
    step shape, admits no unknown entries, and binds each terminal marker to
    that recomputed identity.
    """
    try:
        value = json.loads(_read(directory / _RECORD))
        if not isinstance(value, dict):
            raise ValueError("envelope must be an object")
        identity = value.pop("identity")
        steps = value["steps"]
        schema = value.get("schema")
        if (
            schema not in {SCHEMA, SCHEMA_V1}
            or (
                schema == SCHEMA
                and not _pending_rows_valid(value.get("pending_qualification"))
            )
            or (schema == SCHEMA_V1 and "pending_qualification" in value)
            or canonical_identity(value).uri != identity
            or value.get("project") != str(root)
            or not isinstance(value.get("update_plan_identity"), str)
            or not isinstance(value.get("declared_application", []), list)
            or any(
                not isinstance(name, str)
                for name in value.get("declared_application", [])
            )
            or not isinstance(value.get("lock_directories", {}), dict)
            or any(
                not isinstance(name, str)
                or not isinstance(node, list)
                or not all(isinstance(item, int) for item in node)
                for name, node in value.get("lock_directories", {}).items()
            )
            or not _created_rows_valid(value.get("created_coordination", {}), str(root))
            or not _preserved_valid(value.get("preserved_predecessors"), steps)
            or not _prior_residue_valid(
                value.get("preserved_residue"), value.get("preserved_predecessors")
            )
            or not isinstance(steps, list)
            or any(
                not isinstance(step, dict)
                or set(step) != {"owner", "plan_identity"}
                or not isinstance(step["owner"], str)
                or not isinstance(step["plan_identity"], str)
                for step in steps
            )
        ):
            raise ValueError("envelope bindings differ")
        # §7.3 rev10 §3.3 (queued repair; evidence: Codex in-memory decoder
        # counterexample): the record's publication node is COMPARED with the
        # live directory node. The stage is renamed to the final (and later the
        # archive) coordinate, which preserves the node, so a same-bytes copy
        # at another coordinate or a re-created directory refuses here.
        if schema == SCHEMA:
            from literate_ai.adapters.exclusive_directory import directory_node

            recorded = value.get("node")
            if (
                type(recorded) is not list
                or len(recorded) != 3
                or list(directory_node(directory)) != recorded
            ):
                raise ValueError("envelope node differs from its publication node")
        names = set(charged_listdir(directory))
        if names - {_RECORD, _STAGING, *_MARKERS}:
            raise ValueError("envelope gained unknown entries")
        if _STAGING in names:
            _staging_leaves(directory / _STAGING)
        markers = {}
        for marker in _MARKERS:
            if marker in names:
                if _read(directory / marker) != (identity + "\n").encode():
                    raise ValueError("envelope marker does not bind its record")
                markers[marker] = True
        if len(markers) > 1:
            raise ValueError("envelope is both committed and compensated")
    except (KeyError, TypeError, ValueError, OSError, RecursionError) as exc:
        raise ProjectLayoutPlanError(
            "recovery_conflict", "the update envelope record is invalid"
        ) from exc
    value["identity"] = identity
    value["state"] = next(iter(markers), "pending")
    return value


def _staging_leaves(staging: Path) -> list[str]:
    """Bounded marker staging: regular leaves named ``<marker>.<token>`` only.

    A leaf is never decoded; an interrupted write or flush leaves it here, and
    the envelope's state is decided by published markers alone.
    """
    from literate_ai._filesystem import require_safe_directory, stat_is_link_or_reparse

    require_safe_directory(staging)
    leaves = sorted(charged_listdir(staging))
    if len(leaves) > _MAX_STAGING:
        raise ValueError("envelope marker staging exceeds its bound")
    for name in leaves:
        marker, _, token = name.partition(".")
        node = (staging / name).lstat()
        if (
            marker not in _MARKERS
            or len(token) != 32
            or any(c not in "0123456789abcdef" for c in token)
            or stat_is_link_or_reparse(node)
            or not os.path.isfile(staging / name)
        ):
            raise ValueError("envelope marker staging holds unknown state")
    return leaves


def load_envelope(coordination, root: Path) -> dict | None:
    """Return the validated live record, or None when no envelope exists."""
    directory = envelope_path(coordination)
    if not os.path.lexists(directory):
        return None
    return _validated(directory, root)


def mark_envelope(coordination, root: Path, marker: str) -> None:
    if marker not in _MARKERS:
        raise ValueError(marker)
    value = load_envelope(coordination, root)
    if value is None:
        _fail("recovery_unavailable", "no update envelope exists")
    if value["state"] == marker:
        return
    if value["state"] != "pending":
        _fail("recovery_conflict", "the update envelope is already terminal")
    _publish_marker(envelope_path(coordination), marker, value["identity"])


def _publish_marker(directory: Path, marker: str, identity: str) -> None:
    """Stage, flush, then publish one marker with the no-replace file mover."""
    import secrets

    from literate_ai.adapters.exclusive_directory import (
        directory_node,
        move_file_between_owned_parents_exclusive,
    )

    staging = directory / _STAGING
    if len(_staging_leaves(staging)) >= _MAX_STAGING:
        _fail("recovery_conflict", "update envelope marker staging is exhausted")
    leaf = staging / f"{marker}.{secrets.token_hex(16)}"
    write_migration_file(leaf, (identity + "\n").encode())
    flush_migration_directory(staging)
    node = leaf.lstat()
    try:
        move_file_between_owned_parents_exclusive(
            leaf,
            directory / marker,
            expected_source=(node.st_dev, node.st_ino, node.st_mode),
            expected_source_parent=directory_node(staging),
            expected_destination_parent=directory_node(directory),
        )
    except FileExistsError:
        _fail("recovery_conflict", "the update envelope marker already exists")
    flush_migration_directory(staging)
    flush_migration_directory(directory)


def require_committed_step(coordination, root: Path, owner: str, identity: str) -> dict:
    """The typed archival admission: a committed envelope that names this step.

    Owner archival entrypoints call this, so post-commit archival never relies
    on an unenforced caller promise.
    """
    value = load_envelope(coordination, root)
    if value is None or value["state"] != "committed":
        _fail(
            "recovery_conflict",
            "archival requires a committed update envelope for this project",
        )
    if not any(
        step["owner"] == owner and step["plan_identity"] == identity
        for step in value["steps"]
    ):
        _fail("recovery_conflict", "the committed envelope does not name this step")
    return value


def archived_envelope_path(root: Path, identity: str) -> Path:
    return (
        Path(root)
        / "litai/.literate/history"
        / ("update-" + identity.removeprefix("sha256:"))
    )


def archive_envelope(coordination, root: Path, identity: str) -> Path:
    """Move a COMMITTED envelope into ``litai/.literate/history/`` by native node.

    Requires the live layout lease. Idempotent across a crash: an envelope
    already at its history coordinate is validated there.
    """
    from literate_ai.adapters.exclusive_directory import (
        directory_node,
        publish_directory_between_owned_parents_exclusive,
    )
    from literate_ai.adapters.project_layout_lease import (
        current_layout_lease,
        require_layout_lease,
    )

    try:
        require_layout_lease(current_layout_lease(root), root)
    except Exception as exc:
        raise ProjectLayoutPlanError(
            "recovery_conflict", "envelope archival requires the live layout lease"
        ) from exc
    directory = envelope_path(coordination)
    target = archived_envelope_path(root, identity)
    live, archived = os.path.lexists(directory), os.path.lexists(target)
    if live == archived:
        _fail("recovery_conflict", "the envelope must occupy exactly one coordinate")
    if archived:
        value = _validated(target, root)
        if value["identity"] != identity or value["state"] != "committed":
            _fail("recovery_conflict", "the archived envelope does not bind its plan")
        return target
    value = load_envelope(coordination, root)
    assert value is not None
    if value["state"] != "committed" or value["identity"] != identity:
        _fail("recovery_conflict", "only this committed envelope is archived")
    history = target.parent
    try:
        os.mkdir(history, 0o700)
    except FileExistsError:
        pass
    node = directory_node(directory)
    publish_directory_between_owned_parents_exclusive(
        directory,
        target,
        expected_source=node,
        expected_source_parent=directory_node(directory.parent),
        expected_destination_parent=directory_node(history),
    )
    flush_migration_directory(directory.parent)
    flush_migration_directory(history)
    return target


def require_archived_committed_step(
    root: Path, envelope_identity: str, owner: str, identity: str
) -> dict:
    """Admit post-envelope archival: the ARCHIVED envelope committed this step.

    Uses the same decoder as the live reader (``_validated``).
    """
    target = archived_envelope_path(root, envelope_identity)
    if not os.path.lexists(target):
        _fail("recovery_conflict", "the committed envelope archive is missing")
    value = _validated(target, root)
    if (
        value["identity"] != envelope_identity
        or value["state"] != "committed"
        or not any(
            step["owner"] == owner and step["plan_identity"] == identity
            for step in value["steps"]
        )
    ):
        _fail(
            "recovery_conflict",
            "archival requires the committed envelope that names this step",
        )
    return value


def find_archived_committed(
    root: Path,
    *,
    update_plan_identity: str | None = None,
    step: tuple[str, str] | None = None,
) -> list[dict]:
    """Archived COMMITTED envelopes under ``litai/.literate/history`` (bounded).

    Each candidate is decoded with the one envelope decoder (``_validated``)
    and must sit at the coordinate its own identity names. Selection is by
    the user-facing update plan identity or by an owner step, so recovery
    never needs a phase or envelope identity from the user.
    """
    history = Path(root) / "litai/.literate/history"
    if not os.path.isdir(history) or os.path.islink(history):
        return []
    # Only the envelope archive coordinate form ``update-<64 hex>`` is a
    # candidate: other producers archive into the same history directory
    # (``update-locks-<digest>``, ``update-lock-directories-<digest>``) and
    # those are not envelopes. Each candidate is still decoded and must sit
    # at the coordinate its own identity names.
    names = sorted(
        name for name in os.listdir(history) if _ARCHIVED_ENVELOPE.fullmatch(name)
    )
    if len(names) > _MAX_HISTORY:
        _fail("recovery_conflict", "layout history exceeds its bound")
    found = []
    for name in names:
        value = _validated(history / name, Path(root))
        if (
            archived_envelope_path(root, value["identity"]) != history / name
            or value["state"] != "committed"
        ):
            _fail("recovery_conflict", f"archived update envelope is invalid: {name}")
        if update_plan_identity is not None and (
            value["update_plan_identity"] != update_plan_identity
        ):
            continue
        if step is not None and not any(
            (row["owner"], row["plan_identity"]) == step for row in value["steps"]
        ):
            continue
        found.append(value)
    return found


def require_committed_step_anywhere(
    coordination, root: Path, owner: str, identity: str
) -> dict:
    """Live committed envelope naming this step, else its archived one.

    Archival of an owner journal is idempotent across a crash that happened
    after the envelope itself was archived (constraint 3).
    """
    if load_envelope(coordination, root) is not None:
        return require_committed_step(coordination, root, owner, identity)
    found = find_archived_committed(root, step=(owner, identity))
    if len(found) != 1:
        _fail(
            "recovery_conflict",
            "archival requires exactly one committed envelope naming this step",
        )
    return found[0]


def retire_compensated_envelope(coordination, root: Path) -> str | None:
    """Move a COMPENSATED envelope out of the canonical coordinate.

    It is retained (never deleted) beside the owner journals as
    ``compensated-update-<inode>``, moved by native node with the exclusive
    mover, so a fresh plan can publish a new envelope. Idempotent: no live
    envelope means nothing to retire.
    """
    from literate_ai.adapters.exclusive_directory import (
        directory_node,
        publish_directory_between_owned_parents_exclusive,
    )

    value = load_envelope(coordination, root)
    if value is None:
        return None
    if value["state"] != "compensated":
        _fail("recovery_conflict", "only a compensated envelope is retired")
    directory = envelope_path(coordination)
    node = directory_node(directory)
    target = directory.parent / f"{COMPENSATED_PREFIX}{node[1]}"
    parent = directory_node(directory.parent)
    try:
        publish_directory_between_owned_parents_exclusive(
            directory,
            target,
            expected_source=node,
            expected_source_parent=parent,
            expected_destination_parent=parent,
        )
    except (FileExistsError, ValueError) as exc:
        raise ProjectLayoutPlanError(
            "recovery_conflict", "the compensated envelope changed; preserved"
        ) from exc
    flush_migration_directory(directory.parent)
    return str(target)


def require_retired_compensated(coordination, root: Path, name: str) -> dict:
    """Validate one retained compensated envelope with the owner's decoder."""
    path = coordination.container / name
    charge_access(path)
    if str(path.lstat().st_ino) != name.removeprefix(COMPENSATED_PREFIX):
        _fail("recovery_pending", f"retained envelope was replaced: {name}")
    value = _validated(path, Path(root))
    if value["state"] != "compensated":
        _fail("recovery_pending", f"retained envelope is not compensated: {name}")
    return value

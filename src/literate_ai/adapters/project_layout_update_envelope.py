"""The `litai update` envelope sequencing record (PROJECT-LAYOUT-001 §6.2, §7).

The record holds no file state and grants no ownership. It names the ordered
owner steps, each owner's expected plan identity, and the owner journal
coordinates, so that recovery can find every journal even while the manifest
is in transit. It lives beside the metadata journal at the project-scoped
coordinate (design Q3):

- Git worktree toplevel: ``<git-admin>/literate-layout-update``;
- Git subdirectory or no Git: ``<root>/.literate-layout-migration/update``.

Its two terminal markers decide the only legal continuation after a crash:

- ``committed``: every step and the containment audit succeeded. From then
  on nothing is compensated; recovery only completes archival, validating
  each journal at its live or history coordinate (constraint 3).
- ``compensated``: reverse compensation finished; the record is retained.
"""

from __future__ import annotations

import json
import os
from pathlib import Path

from literate_ai.adapters.project_layout_filesystem import (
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

SCHEMA = "literate-ai/project-update-envelope@1"
_RECORD = "envelope.json"
_MARKERS = ("committed", "compensated")
_MAX_BYTES = 1024 * 1024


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
    value = {**record, "schema": SCHEMA}
    value["identity"] = canonical_identity(value).uri
    stage = Path(tempfile.mkdtemp(prefix="update-stage-", dir=directory.parent))
    write_migration_file(stage / _RECORD, canonical_json_bytes(value) + b"\n")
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
        if (
            value.get("schema") != SCHEMA
            or canonical_identity(value).uri != identity
            or value.get("project") != str(root)
            or not isinstance(value.get("update_plan_identity"), str)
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
        names = set(os.listdir(directory))
        if names - {_RECORD, *_MARKERS}:
            raise ValueError("envelope gained unknown entries")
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
    directory = envelope_path(coordination)
    write_migration_file(directory / marker, (value["identity"] + "\n").encode())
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

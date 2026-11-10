"""Explicit fresh-process finish/rollback of one evidence-publication attempt."""

from __future__ import annotations

import json
import os
from contextlib import ExitStack
from dataclasses import dataclass
from pathlib import Path

from literate_ai._cache_lock import _acquire, _release
from literate_ai.contracts import canonical_identity, canonical_json_bytes

from .exclusive_file import (
    file_observation_stamp,
    publish_file_between_owned_parents_exclusive,
)
from .lifecycle_lock import project_lifecycle_lock_path
from .retained_layout_recovery import _RECORD_BYTES, _fill_file, _read_file
from .retained_layout_recovery_custody import _pin
from .retained_project_inputs import _directory_access
from .selected_evidence_publication import (
    _project_parent,
    _start_execution,
    _sync_recovery_namespace,
)
from .selected_evidence_records import (
    expected_direction_bytes,
    observation_identity,
    observe_evidence_publication,
    read_evidence_publication,
)


@dataclass(frozen=True, slots=True)
class EvidencePublicationRecoveryPlan:
    canonical_bytes: bytes

    def to_dict(self):
        return json.loads(self.canonical_bytes)

    @property
    def identity(self):
        return canonical_identity(self.to_dict()).uri


def plan_evidence_publication_recovery(
    project_root, store, *, expected_record_identity, direction
):
    saved = read_evidence_publication(
        store, project_root=project_root, expected_identity=expected_record_identity
    )
    observed = observe_evidence_publication(saved)
    raw = expected_direction_bytes(saved, observed, direction)
    return EvidencePublicationRecoveryPlan(
        canonical_json_bytes(
            {
                "schema": "literate-ai/selected-evidence-recovery-plan@1",
                "project_root": saved.to_dict()["project_root"],
                "record_path": str(saved.path),
                "record_identity": saved.identity,
                "direction": direction,
                "observation_identity": observation_identity(observed),
                "direction_bytes": raw.hex(),
                "qualified": False,
                "mutation_authorized": False,
            }
        )
    )


def _check_pin(pin):
    access, descriptor, name, physical, content = pin
    if (
        _read_file(access.directory(())[0], name, _RECORD_BYTES) != (content, physical)
        or file_observation_stamp(os.fstat(descriptor)) != physical
    ):
        raise ValueError("Evidence recovery live lease changed")
    access.require_current()


def _direction_lease(stack, saved, observed, raw):
    access = stack.enter_context(_directory_access(saved.path.parent))
    parent = access.directory(())[0]
    existing = observed["direction"]
    descriptor = os.open(
        "direction.json",
        os.O_RDWR | os.O_NOFOLLOW | (os.O_CREAT | os.O_EXCL if existing is None else 0),
        0o600,
        dir_fd=parent,
    )
    stack.callback(os.close, descriptor)
    _acquire(descriptor, saved.path.parent / "direction.json", timeout_seconds=0)
    stack.callback(_release, descriptor)
    if existing is None:
        os.fchmod(descriptor, 0o600)
        document = json.loads(raw)
        node = file_observation_stamp(os.fstat(descriptor))
        document["node"] = [node[i] for i in (0, 1, 2, 7, 8)]
        raw = canonical_json_bytes(document)
        physical = _fill_file(descriptor, parent, "direction.json", raw, 0o600)
    else:
        before_raw, before = _read_file(parent, "direction.json", 4096)
        if (
            list(before) != existing["physical"]
            or before_raw.hex() != existing["raw"]
            or file_observation_stamp(os.fstat(descriptor)) != before
            or not raw.startswith(before_raw)
        ):
            raise ValueError("Evidence direction stage changed before continuation")
        os.lseek(descriptor, 0, os.SEEK_END)
        remaining = memoryview(raw)[len(before_raw) :]
        while remaining:
            count = os.write(descriptor, remaining)
            if count <= 0:
                raise OSError("Evidence direction append made no progress")
            remaining = remaining[count:]
        os.fsync(descriptor)
        physical = file_observation_stamp(os.fstat(descriptor))
        if physical[:3] + physical[4:] != before[:3] + before[4:] or _read_file(
            parent, "direction.json", 4096
        ) != (raw, physical):
            raise ValueError("Evidence direction stage changed during continuation")
    os.fsync(parent)
    return access, descriptor, "direction.json", physical, raw


def recover_evidence_publication(plan, *, expected_plan_identity, acknowledge):
    """Acquire the existing primary and immutable records; never restore an owner.

    One immutable direction is selected before recovery effects. Fresh resumers
    continue that direction and can finish a truncated pre-effect direction file.
    A different direction requires a separately implemented reviewed renewal;
    it is never inferred from the current source or silently restarted.
    """
    if acknowledge is not True:
        raise ValueError("Evidence recovery requires acknowledgement")
    if (
        type(plan) is not EvidencePublicationRecoveryPlan
        or plan.identity != expected_plan_identity
    ):
        raise ValueError("Evidence recovery acknowledgement differs")
    document = plan.to_dict()
    root, path = Path(document["project_root"]), Path(document["record_path"])
    fresh = plan_evidence_publication_recovery(
        root,
        path.parent,
        expected_record_identity=document["record_identity"],
        direction=document["direction"],
    )
    if fresh != plan:
        raise ValueError("Evidence recovery plan is stale")
    saved = read_evidence_publication(
        path.parent, project_root=root, expected_identity=document["record_identity"]
    )
    record = saved.to_dict()
    observed = observe_evidence_publication(saved)
    pid = os.getpid()
    with ExitStack() as stack:
        primary = _pin(
            stack,
            project_lifecycle_lock_path(root),
            expected_physical=record["runtime"][0]["physical"],
            primary=True,
        )
        journal = _pin(
            stack,
            saved.path,
            expected_physical=observed["record_frame"],
            expected_identity=saved.identity,
        )
        if (
            plan_evidence_publication_recovery(
                root,
                path.parent,
                expected_record_identity=saved.identity,
                direction=document["direction"],
            )
            != plan
        ):
            raise ValueError("Evidence recovery changed while acquiring leases")
        os.fsync(journal[1])
        _sync_recovery_namespace(saved, primary[1])
        direction_pin = _direction_lease(
            stack, saved, observed, bytes.fromhex(document["direction_bytes"])
        )
        hint_pin = None

        def check():
            if os.getpid() != pid:
                raise ValueError("Evidence recovery belongs to another process")
            for pin in (primary, journal, direction_pin):
                _check_pin(pin)
            if hint_pin is not None and file_observation_stamp(
                os.fstat(hint_pin[1])
            ) != tuple(record["runtime"][1]["physical"]):
                raise ValueError("Evidence recovery diagnostic lease changed")

        check()
        current = observe_evidence_publication(saved)
        if (
            current["progress"] != observed["progress"]
            or current["project_identity"] != observed["project_identity"]
            or current["runtime_position"] != observed["runtime_position"]
        ):
            raise ValueError(
                "Evidence recovery frontier changed during direction publication"
            )
        if current["runtime_position"] == "project":
            hint = record["runtime"][1]
            hint_pin = _pin(
                stack, root / hint["path"], expected_physical=hint["physical"]
            )
            check()
            if observe_evidence_publication(saved) != current:
                raise ValueError("Evidence recovery diagnostic changed before archive")
            publish_file_between_owned_parents_exclusive(
                root / hint["path"],
                path.parent / "runtime-owner.json",
                expected_source=tuple(hint["physical"]),
                expected_source_parent=tuple(_project_parent(record, hint["path"])[:3]),
                expected_destination_parent=tuple(record["store_frames"]["."][:3]),
                expected_identity="sha256:" + hint["sha256"],
                maximum_bytes=hint["physical"][3],
            )
            check()
            observe_evidence_publication(saved)
        observed = _start_execution(
            stack, saved, document["direction"], check
        ).execute()
        check()
        return {
            "state": "evidence-recovery-complete",
            "direction": document["direction"],
            "record_path": str(saved.path),
            "record_identity": saved.identity,
            "observation": observed,
            "qualified": False,
            "mutation_authorized": False,
        }

"""Complete no-follow observations of one journaled source recovery direction.

Only prefixes of this journal's steps justify new physical frame changes. The
result is passive data: it restores neither leases nor execution authority.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

from literate_ai.contracts.identity import canonical_identity, canonical_json_bytes

from .retained_layout_recovery import read_layout_recovery_intent
from .retained_layout_source_observation import (
    _close_namespace_frames,
    _exists,
    _placement_graph,
    _scan_exact,
    _source_projection,
)
from .retained_layout_source_recovery_journal import (
    StoredSourceRecoveryJournal,
    read_source_recovery_journal,
)
from .retained_layout_source_reservation import (
    _git,
    read_source_placement_reservation,
)
from .retained_project_inputs import _directory_access, _root


@dataclass(frozen=True, slots=True)
class SourceRecoveryObservation:
    identity: str
    canonical_bytes: bytes

    def to_dict(self):
        return json.loads(self.canonical_bytes)


def _progress(root, reservation, plan, moves, forest):
    with _directory_access(root) as access:
        states = []
        for row in moves:
            old, new = (
                _exists(access, root, row["source"]),
                _exists(access, root, row["target"]),
            )
            if old == new:
                raise ValueError("Source recovery has ambiguous move coordinates")
            states.append(new)
        count = sum(states)
        if states != [True] * count + [False] * (len(states) - count):
            raise ValueError("Source recovery is outside its original move frontier")
        published = forest is not None and _exists(access, root, forest["target"])
        access.require_current()
    if forest is not None:
        with _directory_access(reservation.path) as access:
            if _exists(access, reservation.path, "forest") == published or (
                count and not published
            ):
                raise ValueError("Source recovery has ambiguous forest coordinates")
            access.require_current()
    frontier = (plan["initial_moved_count"], plan["initial_forest_published"])
    frontiers = [frontier]
    for step in plan["steps"]:
        old_count, old_published = frontier
        operation = step["operation"]
        if operation == "publish-forest":
            frontier = (old_count, True)
        elif operation == "return-forest":
            frontier = (old_count, False)
        elif operation == "finish-source-move":
            frontier = (old_count + 1, old_published)
        elif operation == "return-source-move":
            frontier = (old_count - 1, old_published)
        else:
            raise ValueError("Source recovery journal has an unknown step")
        frontiers.append(frontier)
    if (count, bool(published)) not in frontiers:
        raise ValueError("Source recovery moved against its reviewed direction")
    return frontiers.index((count, bool(published))), count, bool(published)


def observe_source_recovery(
    project_root: Path, journal: StoredSourceRecoveryJournal
) -> SourceRecoveryObservation:
    """Observe exact causal progress; never infer a new recovery direction."""
    if type(journal) is not StoredSourceRecoveryJournal:
        raise TypeError("Typed source recovery journal required")
    root = _root(Path(project_root))
    document = journal.to_dict()

    def reopen():
        return read_source_recovery_journal(
            journal.path,
            project_root=root,
            reservation_path=Path(document["reservation_path"]),
            expected_reservation_identity=document["reservation_identity"],
            expected_identity=journal.identity,
        )

    if reopen() != journal:
        raise ValueError("Source recovery journal changed")
    reservation = read_source_placement_reservation(
        root,
        Path(document["reservation_path"]),
        expected_identity=document["reservation_identity"],
    )
    source = reservation.plan.to_dict()
    record = reservation.to_dict()
    intent = read_layout_recovery_intent(
        Path(source["intent_path"]),
        project_root=root,
        expected_identity=source["intent_identity"],
    )
    moves, forest = source["geometry"]["moves"], record["forest"]
    plan, initial = document["reviewed_plan"], document["initial_observation"]
    progress, count, published = _progress(root, reservation, plan, moves, forest)
    expected, digests, _ = _placement_graph(
        reservation, intent.to_dict(), count, published
    )
    starting = {row["path"]: tuple(row["physical"]) for row in initial["nodes"]}
    _, current_place = _source_projection(moves, count)
    _, initial_place = _source_projection(moves, plan["initial_moved_count"])
    expected = {name: starting.get(name, node) for name, node in expected.items()}
    for row in source["physical"]["nodes"]:
        expected[current_place(row["path"])] = starting[initial_place(row["path"])]
    staged = {}
    if forest is not None:
        for row in forest["directories"]:
            name = forest["target"] + ("" if row["path"] == "." else "/" + row["path"])
            physical = (
                starting[name]
                if plan["initial_forest_published"]
                else tuple(row["physical"])
            )
            if published:
                expected[name] = physical
            else:
                staged[row["path"]] = physical
    rules, staged_rules = {}, {}

    def changed_parent(name):
        parent = name.rpartition("/")[0] or "."
        if parent in expected:
            rules[parent] = "parent"
        elif forest is not None and not published:
            if parent == forest["target"]:
                relative = "."
            elif parent.startswith(forest["target"] + "/"):
                relative = parent[len(forest["target"]) + 1 :]
            else:
                raise ValueError("Source recovery causal parent is missing")
            if relative not in staged:
                raise ValueError("Source recovery causal staged parent is missing")
            staged_rules[relative] = "parent"
        else:
            raise ValueError("Source recovery causal parent is missing")

    renamed_inodes = set()
    moved_roots = set()
    move_by_coordinates = {(m["source"], m["target"]): m for m in moves}
    for step in plan["steps"][:progress]:
        operation = step["operation"]
        if operation in ("publish-forest", "return-forest"):
            changed_parent(forest["target"])
            if published:
                rules.setdefault(forest["target"], "renamed")
            else:
                staged_rules.setdefault(".", "renamed")
            continue
        move = move_by_coordinates.get((step["source"], step["target"]))
        if move is None:
            move = move_by_coordinates.get((step["target"], step["source"]))
        if move is None:
            raise ValueError("Source recovery step differs from original geometry")
        moved_roots.add(move["source"])
        if move["kind"] != "directory":
            renamed_inodes.add(starting[initial_place(move["source"])][:2])
        changed_parent(step["source"])
        changed_parent(step["target"])
    for row in source["physical"]["nodes"]:
        current = current_place(row["path"])
        if row["path"] in moved_roots or tuple(row["physical"][:2]) in renamed_inodes:
            rules.setdefault(current, "renamed")
    git = record["git_administration"]
    if canonical_json_bytes(_git(root)) != canonical_json_bytes(git):
        raise ValueError("Source recovery Git administration differs")
    observed = _scan_exact(root, expected, digests, rules, git=git)
    staged_observed = {}
    if staged:
        staged_observed = _scan_exact(
            reservation.path / "forest", staged, {}, staged_rules
        )
    if (
        canonical_json_bytes(_git(root)) != canonical_json_bytes(git)
        or reopen() != journal
    ):
        raise ValueError("Source recovery inputs changed during observation")
    if _progress(root, reservation, plan, moves, forest) != (
        progress,
        count,
        published,
    ):
        raise ValueError("Source recovery frontier changed during observation")
    _close_namespace_frames(root, observed, git=git)
    if staged_observed:
        _close_namespace_frames(reservation.path / "forest", staged_observed)
    result = {
        "schema": "literate-ai/initial-source-recovery-observation@1",
        "project_root": str(root),
        "journal_identity": journal.identity,
        "direction": plan["direction"],
        "progress": progress,
        "complete": progress == len(plan["steps"]),
        "moved_count": count,
        "forest_published": published,
        "nodes": [
            {"path": name, "physical": node} for name, node in sorted(observed.items())
        ],
        "staged_forest_nodes": [
            {"path": name, "physical": node}
            for name, node in sorted(staged_observed.items())
        ],
        "live_custody_checked": False,
        "qualified": False,
    }
    return SourceRecoveryObservation(
        canonical_identity(result).uri, canonical_json_bytes(result)
    )

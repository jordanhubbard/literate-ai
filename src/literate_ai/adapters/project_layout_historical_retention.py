"""§7.3 rev10: the fresh update V on a PROTECTING root (handoff step 5).

Design: pl-hist-factory/SECTION-7.3-COMPAT-DESIGN.md rev10 §3.6 and §7, with
rev3 A3/A4/A5, rev4 §4 (child-set rule) and rev4 C1 carried forward. A
completed historical recovery U leaves its retained set Q in place
permanently: the historical members of ``litai/`` and the historical metadata
journal at the singleton ``<git-admin>/literate-layout-migration``. This
module is V's READ side of that protection plus V's own witnessed effects that
do not depend on the successor owners:

* ``load_retention``: the protecting U records, read ONLY from the verified
  host anchors (``historical_anchor_state``); nothing is derived from the
  project;
* ``revalidate`` (rev10 §3.6 "each V effect re-validates Q"): every Q row
  (rev3 I3), the child-set rule for every child-checked directory (rev4 §4)
  with N(D) = U's anchored candidate names plus the V names the CALLER proves
  by its own witnessed records, the singleton's complete top-level child set,
  and every anchored candidate object of U at its current legal coordinate;
* ``rows_unchanged`` (H4: "no Q row changed", I3 only);
* ``excluded`` (A4): a discovered member is excluded iff its live (path, kind,
  node, digest or child set, security, ctime) equals a Q row EXACTLY, or it is
  one of U's anchored candidate objects verified against its anchor; never by
  name or prefix; a partial match is NOT excluded (discovered normally);
* ``effect_problems`` / ``require_effect`` (A5): a V target is never a Q
  member, never has a Q member below it, never passes through a Q file; a
  Q-ancestor is only ever a SHARED directory target (recorded
  ``retained_ancestor``, never owner-created); the child-set rule runs before
  the effect;
* ``v_journal_coordinate`` (A3): V's metadata journal coordinate
  ``<git-admin>/literate-layout-migration-<d(V)>``, beside the retained
  singleton and disjoint from every candidate coordinate of U;
* ``classify`` (A3): a ``litai/`` whose whole content is Q, Q-ancestors and
  U's anchored candidate objects is a LEGACY ROOT WITH PROTECTED RETENTION;
* ``prepare_v_history`` (§7.3 H3): V's own ``litai/.literate/history/``,
  created by a witnessed stage-then-exclusive-publish under V's anchor
  directory ``S/<key>/<d(V)>/`` (``protects: d(U)``), so the archival can
  prove the history directory is V's;
* ``retirement_refusal`` (rev10 §3.6): U's anchors are never retired while
  any protected member exists (and no retirement operation is designed).

NOT IMPLEMENTED HERE (typed, never success): V's successor owners. The issued
predecessor chain (``PlannedPredecessor``; ``predecessor_created``) records
``litai`` as CREATED by the metadata owner and every successor's S6 closure
proof depends on that claim. On a protecting root ``litai`` is a retained
Q-ancestor V did not create; recording it as created is a false creation
claim (A5: "NOT as owner-created"), so V's metadata planning refuses
``historical_retained_update_owners`` at that exact point after A3's checks
pass (``project_layout_migration._read_selection``).
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path
from typing import Mapping

from literate_ai.adapters import project_layout_historical_recovery as hr
from literate_ai.contracts import canonical_identity

PROTECTS_SCHEMA = "literate-ai/layout-historical-protects@1"
PROTECTS_NAME = "protects.json"
V_HISTORY_KIND = "v-history"
V_JOURNAL_PREFIX = "literate-layout-migration-"


@dataclass(frozen=True)
class Protection:
    """One completed historical recovery U whose Q this root keeps."""

    U: str
    directory: Path  # S/<key>/<d(U)>
    planned: dict
    complete: dict

    @property
    def projection(self) -> dict:
        return self.planned["projection"]

    @property
    def owners(self) -> list[str]:
        return [row["owner"] for row in self.planned["orphan"]["recoveries"]
                if row["owner"] != "metadata"]

    @property
    def binding(self) -> dict:
        return {key: self.complete[key]
                for key in ("project_key", "U", "root_node", "git_admin_node")}

    def coordinates(self, git_admin: Path, root: Path, number: int) -> hr.Coordinates:
        return hr.Coordinates(root, git_admin, hr.attempt_digest(self.U, number))


@dataclass(frozen=True)
class Retention:
    root: Path
    journal: Path  # the retained historical singleton
    git_admin: Path
    key: Path  # S/<key>
    anchor_root: Path
    protections: tuple[Protection, ...]

    def binding(self) -> list[dict]:
        """What V binds (rev10 §3.6): d(U) and the anchors' identities."""
        return [
            {
                "protects": hr.plan_digest(row.U),
                "U": row.U,
                "planned": row.planned["identity"],
                "complete": row.complete["identity"],
            }
            for row in self.protections
        ]


def load_retention(root: Path, coordination, environment=None) -> Retention | None:
    """The PROTECTING state of this root from the verified host anchors, or
    None when no completed historical recovery protects it. An ACTIVE U is
    not protection (the recovery path owns it); an active U beside a
    protecting one refuses ``anchor_conflict``."""
    state = hr.historical_anchor_state(Path(root), coordination, environment)
    if state is None or not state["protecting"]:
        return None
    if state["active"] is not None:
        hr._fail("anchor_conflict", "a historical recovery is active beside a protecting one")
    key = Path(state["key"])
    rows = []
    for row in state["protecting"]:
        planned, complete = row["planned"], row["complete"]
        identity = planned["orphan"]["update_plan_identity"]
        if (
            complete.get("U") != identity
            or complete.get("project_key") != key.name
            or type(complete.get("n")) is not int
            or not 0 <= complete["n"] < hr.MAX_ATTEMPTS
        ):
            hr._fail("anchor_invalid", "recovery-complete does not bind its attempt")
        if planned["projection"]["binding"] != planned["orphan"].get("compatibility"):
            hr._fail("anchor_invalid", "the planned projection is not U's")
        rows.append(Protection(identity, Path(row["directory"]), planned, complete))
    return Retention(Path(root), Path(coordination.journal), Path(state["git_admin"]),
                     key, Path(state["anchor_root"]), tuple(rows))


# ---------------------------------------------------------------------------
# U's anchored candidate objects (exact coordinates from valid records only)
# ---------------------------------------------------------------------------


def _attempt_numbers(protection: Protection) -> list[int]:
    numbers = []
    for number in range(hr.MAX_ATTEMPTS):
        if not hr._exists_in(protection.directory, f"attempt-{number}.json"):
            break
        record = hr.read_anchor(protection.directory, f"attempt-{number}.json")
        if record.get("n") != number or record.get("U") != protection.U:
            hr._fail("anchor_invalid", f"attempt-{number} does not bind U")
        numbers.append(number)
    if protection.complete["n"] not in numbers:
        hr._fail("anchor_invalid", "the completing attempt has no attempt record")
    return numbers


def _objects(retention: Retention, protection: Protection) -> list[tuple[str, dict, Path]]:
    """(kind, anchor, live coordinate) of every anchored candidate object of
    the COMPLETING attempt, at its CURRENT legal coordinate (archived objects
    are looked up only through their witnessed transition records)."""
    number = protection.complete["n"]
    coordinates = protection.coordinates(retention.git_admin, retention.root, number)
    directory = protection.directory / f"a{number}"
    result = []
    for owner in [*protection.owners, "metadata"]:
        kind = f"progress-{owner}"
        anchor = hr.read_anchor(directory, f"obj-{kind}.json")
        live = coordinates.progress(owner)
        if owner == "metadata":
            live = _current(directory, "archive-metadata", live,
                            coordinates.archived("metadata"))
        result.append((kind, anchor, live))
    anchor = hr.read_anchor(directory, "obj-held.json")
    result.append(("held", anchor, _current(directory, "archive-held", coordinates.held,
                                            coordinates.archived("held"))))
    return result


def _current(directory: Path, move_kind: str, source: Path, target: Path) -> Path:
    prepare, _done = hr._move_names(move_kind, 0)
    if not hr._exists_in(directory, prepare):
        return source
    state = hr.resume_move(directory, move_kind, 0)
    return target if state in ("done", "record-done") else source


def candidate_names(retention: Retention, protection: Protection) -> dict:
    """N(D) of U: the exact candidate coordinates in Q directories derived
    from the VALID attempt records (``_created_names``)."""
    return hr._created_names(retention.root, protection.directory,
                             protection.binding, protection.owners)


def _merge(*mappings) -> dict:
    merged: dict[str, set] = {}
    for mapping in mappings:
        for directory, names in (mapping or {}).items():
            merged.setdefault(directory, set()).update(names)
    return {directory: sorted(names) for directory, names in merged.items()}


# ---------------------------------------------------------------------------
# Re-validation (rev10 §3.6; rev3 I3; rev4 §4)
# ---------------------------------------------------------------------------


def singleton_problems(retention: Retention, protection: Protection) -> list[str]:
    """A3 "singleton occupied => exactly a verified Q row": the retained
    journal's COMPLETE top-level child set equals the top-level names of U's
    journal rows (each row is checked by ``q_problems``)."""
    expected = {row["path"] for row in protection.projection["retained_journal"]
                if "/" not in row["path"]}
    try:
        with hr.held_directory(retention.journal, code="retained_member_changed") as fd:
            live = set(hr.observe_held_directory(fd)["children"])
    except FileNotFoundError:
        return [f"retained historical journal missing: {retention.journal}"]
    problems = [f"foreign child {retention.journal.name}/{name}"
                for name in sorted(live - expected)]
    problems += [f"missing protected child {retention.journal.name}/{name}"
                 for name in sorted(expected - live)]
    return problems


def _left(protection: Protection) -> frozenset:
    """Rows that left Q ONLY through U's own transfer set."""
    return frozenset(protection.projection["binding"]["selection"])


def problems(retention: Retention, v_created: Mapping | None = None) -> list[str]:
    found = []
    for protection in retention.protections:
        created = _merge(candidate_names(retention, protection), v_created)
        found += hr.q_problems(retention.root, retention.journal, protection.projection,
                               created, left=_left(protection))
        found += singleton_problems(retention, protection)
        for kind, anchor, live in _objects(retention, protection):
            try:
                hr.verify_object(anchor, live)
            except hr.HistoricalRecoveryError as exc:
                found.append(f"anchored candidate {kind} changed ({exc})")
    return found


def revalidate(retention: Retention, v_created: Mapping | None = None) -> None:
    """Refuse ``retained_member_changed`` unless every protected U still
    holds exactly (I3 + child-set rule + anchored candidates). ``v_created``
    are V's names the CALLER admits through its own witnessed records."""
    found = problems(retention, v_created)
    if found:
        hr._fail("retained_member_changed", "; ".join(found[:20]))


def rows_unchanged(retention: Retention) -> None:
    """H4 (§7.3): no Q ROW changed (I3): every row's kind, node, security,
    ctime and (strict rows) digest, and every protected child still present.
    Foreign children are the child-set rule's concern at V's closing check,
    not the archival's (V's own members are present by then)."""
    if retention is None:
        hr._fail("recovery_unanchored", "the protecting historical anchors are gone")
    found = []
    for protection in retention.protections:
        for line in hr.q_problems(retention.root, retention.journal,
                                  protection.projection, None, left=_left(protection)):
            if not line.startswith("foreign child "):
                found.append(line)
        found += [line for line in singleton_problems(retention, protection)
                  if not line.startswith("foreign child ")]
    if found:
        hr._fail("retained_member_changed", "; ".join(found[:20]))


# ---------------------------------------------------------------------------
# A4: discovery by exact retained identity
# ---------------------------------------------------------------------------


def _rows(protection: Protection, tree: str) -> dict:
    key = "retained" if tree == "root" else "retained_journal"
    return {row["path"]: row for row in protection.projection[key]}


def _row_matches(base: Path, row: dict, created=()) -> bool:
    try:
        live = hr.observe_retained(base, row["path"])
    except (FileNotFoundError, NotADirectoryError, hr.HistoricalRecoveryError):
        return False
    if (live.kind != row["kind"] or list(live.node) != list(row["node"])
            or live.security != row["security"] or live.ctime != row["ctime"]):
        return False
    if "children" not in row:
        return live.digest == row["digest"]
    parts = hr.relative_parts(row["path"], code="retained_member_changed")
    with hr.held_directory(base, parts, code="retained_member_changed") as fd:
        names = set(hr.observe_held_directory(fd)["children"])
    protected, governed = set(row["children"]), set(row["governed"])
    return names <= protected | governed | set(created) and protected - governed <= names


def excluded(retention: Retention | None, tree: str, relative: str) -> bool:
    """A4: True iff the live member at ``relative`` (root-relative for
    ``tree="root"``, Git-administration-relative for ``tree="git-admin"``)
    is EXACTLY a Q row of a protecting U, or exactly one of U's anchored
    candidate objects (verified against its anchor). Never by name or
    prefix; any differing field means NOT excluded."""
    if retention is None:
        return False
    if tree not in ("root", "git-admin"):
        hr._fail("coordinate_invalid", f"unknown tree {tree!r}")
    hr.relative_parts(relative)
    for protection in retention.protections:
        if tree == "root":
            row = _rows(protection, "root").get(relative)
            if row is not None and _row_matches(retention.root, row):
                return True
            absolute = retention.root / relative
        else:
            journal = retention.journal.name
            if relative.startswith(journal + "/"):
                row = _rows(protection, "journal").get(relative[len(journal) + 1:])
                if row is not None and _row_matches(retention.journal, row):
                    return True
            if relative == journal:
                if not singleton_problems(retention, protection) and all(
                    _row_matches(retention.journal, row)
                    for row in protection.projection["retained_journal"]
                ):
                    return True
            absolute = retention.git_admin / relative
        for _kind, anchor, live in _objects(retention, protection):
            if Path(live) == absolute:
                try:
                    hr.verify_object(anchor, live)
                except hr.HistoricalRecoveryError:
                    return False
                return True
    return False


# ---------------------------------------------------------------------------
# A5: member-wise placement disjoint from Q (+ the child-set rule)
# ---------------------------------------------------------------------------


def _candidate_paths(retention: Retention, protection: Protection) -> list[str]:
    paths = []
    for number in _attempt_numbers(protection):
        coordinates = protection.coordinates(retention.git_admin, retention.root, number)
        for owner in protection.owners:
            path = coordinates.progress(owner)
            paths.append(path.relative_to(retention.root).as_posix())
    return paths


def effect_problems(retention: Retention, relative: str, *, share: bool = False) -> list[str]:
    """A5 obligations for ONE V effect at the root-relative ``relative``.
    ``share`` declares a DIRECTORY target that is a Q-ancestor and is shared
    (recorded ``retained_ancestor``), never replaced or claimed."""
    hr.relative_parts(relative)
    found = []
    for protection in retention.protections:
        rows = _rows(protection, "root")
        row = rows.get(relative)
        below = [path for path in rows if path.startswith(relative + "/")]
        if row is not None:
            if not share:
                found.append(f"target is a retained member: {relative}")
            elif row["kind"] != "directory":
                found.append(f"shared target is a retained file, not a directory: {relative}")
            elif "children" not in row:
                found.append(f"shared target is not a child-checked Q-ancestor: {relative}")
        elif share:
            found.append(f"shared target is not a retained directory: {relative}")
        if below and not share:
            found.append(f"retained members below the target: {relative}")
        for ancestor in hr._ancestors(relative):
            parent = rows.get(ancestor)
            if parent is not None and parent["kind"] != "directory":
                found.append(f"target passes through a retained file: {ancestor}")
            elif parent is not None and "children" not in parent:
                found.append(f"target is inside a strictly retained directory: {ancestor}")
        for path in _candidate_paths(retention, protection):
            if relative == path or relative.startswith(path + "/") or path.startswith(
                relative + "/"
            ):
                found.append(f"target meets a candidate object of U: {path}")
    return found


def require_effect(retention: Retention, relative: str, *, share: bool = False,
                   v_created: Mapping | None = None) -> None:
    """Before EACH V effect: the A5 disjointness proof, then the child-set
    rule (rev4 §4 (a)) for every protected directory, then U's anchored
    candidates. Refuses typed before the effect; never writes."""
    found = effect_problems(retention, relative, share=share)
    if found:
        hr._fail("retained_target_conflict", "; ".join(found[:20]))
    revalidate(retention, v_created)


# ---------------------------------------------------------------------------
# A3: V's journal coordinate and the protected-retention classification
# ---------------------------------------------------------------------------


def v_journal_coordinate(retention: Retention, v_identity: str) -> Path:
    """``<git-admin>/literate-layout-migration-<d(V)>``: derived from V,
    disjoint from the singleton and from every candidate coordinate of U."""
    if type(v_identity) is not str or not v_identity:
        hr._fail("coordinate_invalid", "V has no plan identity")
    path = retention.git_admin / (V_JOURNAL_PREFIX + hr.plan_digest("layout-v-metadata",
                                                                    v_identity))
    taken = {retention.journal}
    for protection in retention.protections:
        for number in _attempt_numbers(protection):
            coordinates = protection.coordinates(retention.git_admin, retention.root, number)
            taken |= {coordinates.held, coordinates.progress("metadata")}
    if path in taken:
        hr._fail("coordinate_invalid", "V's journal coordinate meets a retained coordinate")
    return path


def classify(retention: Retention) -> dict:
    """A3: refuse unless ``litai/`` is exactly Q, Q-ancestors and U's
    anchored candidates (``revalidate`` with no V names) and holds no
    contained manifest; then the root is a LEGACY ROOT WITH PROTECTED
    RETENTION (never ``framework_directory = "litai"``)."""
    revalidate(retention)
    if hr._node_at(retention.root / "litai" / "literate.project.json") is not None:
        hr._fail("retained_member_changed", "a contained manifest sits in the retained litai/")
    return {"classification": "legacy-protected-retention",
            "protects": retention.binding()}


# ---------------------------------------------------------------------------
# §7.3 H3: V's own history directory (witnessed, under V's anchors)
# ---------------------------------------------------------------------------


def v_directory(retention: Retention, v_identity: str) -> Path:
    return retention.key / hr.plan_digest(v_identity)


def v_created_names(v_identity: str) -> dict:
    """V's names in ``litai/.literate`` that ``prepare_v_history`` creates
    (admitted to N(D) only beside its witnessed transition in S)."""
    return {"litai/.literate": [_stage_name(v_identity), "history"]}


def _stage_name(v_identity: str) -> str:
    return "history-stage-" + hr.plan_digest("layout-v-history", v_identity)[:32]


def _write_protects(retention: Retention, directory: Path, v_identity: str) -> dict:
    expected = {"schema": PROTECTS_SCHEMA, "V": v_identity,
                "protects": retention.binding()}
    if hr._exists_in(directory, PROTECTS_NAME):
        record = hr.read_anchor(directory, PROTECTS_NAME)
        if {key: record.get(key) for key in expected} != expected:
            hr._fail("anchor_invalid", "V's protects record binds another protection")
        return record
    return hr._write_exclusive(directory, PROTECTS_NAME, expected)


def prepare_v_history(retention: Retention, v_identity: str) -> list:
    """Create ``litai/.literate/history`` as V's OWN directory: an exclusive
    stage at a V-derived coordinate, its node witnessed in S (prepare), an
    exclusive no-replace publish, then ``done``. Resumes only through the
    witnessed records; returns the history directory's node. A history
    directory that exists without V's witness refuses (H3)."""
    from literate_ai.adapters.exclusive_directory import (
        directory_node,
        publish_directory_between_owned_parents_exclusive,
    )

    directory = v_directory(retention, v_identity)
    hr.create_anchor_suffix(retention.anchor_root.parent, directory)
    _write_protects(retention, directory, v_identity)
    literate = retention.root / "litai/.literate"
    stage, history = literate / _stage_name(v_identity), literate / "history"
    prepare, _done = hr._move_names(V_HISTORY_KIND, 0)
    if hr._exists_in(directory, prepare):
        state = hr.resume_move(directory, V_HISTORY_KIND, 0)
    else:
        if hr._node_at(history) is not None:
            hr._fail("historical_archival_refused",
                     "history/ exists without V's creation witness")
        if hr._node_at(stage) is not None:
            hr._fail("anchor_coordinate_lost", f"unwitnessed V history stage: {stage}")
        rows_unchanged(retention)  # post-commit: I3 (V's members exist by now)
        with hr.held_directory(literate, code="anchor_invalid") as fd:
            os.mkdir(stage.name, 0o700, dir_fd=fd)  # exclusive
            os.fsync(fd)
        node = hr._node_at(stage)
        hr.prepare_move(directory, V_HISTORY_KIND, 0, source=stage, target=history,
                        node=[*node], legal=[stage, history])
        state = "redo"
    record = hr._prepared(directory, V_HISTORY_KIND, 0)
    if state == "redo":
        with hr.held_directory(stage, code="anchor_object_changed") as fd:
            if hr.observe_held_directory(fd)["children"]:
                hr._fail("anchor_object_changed", f"V history stage gained members: {stage}")
        live = tuple(directory_node(stage))
        if list(live[:2]) != list(record["node"][:2]):
            hr._fail("anchor_coordinate_lost", "V history stage is not its witnessed node")
        publish_directory_between_owned_parents_exclusive(
            stage, history, expected_source=live,
            expected_source_parent=directory_node(literate),
            expected_destination_parent=directory_node(literate),
        )
        with hr.held_directory(literate, code="anchor_invalid") as fd:
            os.fsync(fd)
        state = "record-done"
    if state == "record-done":
        hr.complete_move(directory, V_HISTORY_KIND, 0, observed_node=record["node"])
    return list(record["node"])


def v_history_node(retention: Retention, v_identity: str) -> list:
    """The witnessed node of V's history directory (``done`` required)."""
    directory = v_directory(retention, v_identity)
    if hr.resume_move(directory, V_HISTORY_KIND, 0) != "done":
        hr._fail("historical_archival_refused", "V's history directory is not witnessed")
    return list(hr._prepared(directory, V_HISTORY_KIND, 0)["node"])


# ---------------------------------------------------------------------------
# Anchor lifetime (rev10 §3.6)
# ---------------------------------------------------------------------------


def retirement_refusal(retention: Retention) -> None:
    """U's anchors are NEVER retired while any protected member exists; no
    retirement operation is designed (a future, separately reviewed owner
    operation must provably remove all of Q first). Always refuses."""
    live = []
    for protection in retention.protections:
        for tree, base in (("retained", retention.root),
                           ("retained_journal", retention.journal)):
            for row in protection.projection[tree]:
                try:
                    hr.observe_retained(base, row["path"])
                except (FileNotFoundError, NotADirectoryError, hr.HistoricalRecoveryError):
                    continue
                live.append(row["path"])
                break
    if live:
        hr._fail("anchor_retirement_refused",
                 "protected members exist; U's anchors stay: " + ", ".join(live[:5]))
    hr._fail("anchor_retirement_refused",
             "no retirement operation is designed (rev10 §3.6)")


def identity(retention: Retention) -> str:
    return canonical_identity(retention.binding()).uri

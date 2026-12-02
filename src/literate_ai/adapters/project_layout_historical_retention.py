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

* ``shared_row`` / ``require_shared_row`` (A5): the RETAINED-SHARED fact of
  a Q-ancestor directory V writes beneath (bound to its anchored Q row and
  node; never a creation) and its re-validation for an accepting successor;
* ``retained_coordination`` (C1): a kept coordination file at a fresh owner's
  coordinate is PREEXISTING coordination bound to its exact Q row, never
  residue and never deleted; a changed one refuses;
* ``record_v_members`` / ``admitted_v_names`` (later V): a committed V's
  names in Q directories are admitted into a LATER V's child-set rule only
  through that V's own witnessed record in S (never by observation);
* ``require_git_admin_retention`` (§7.5 as clarified by
  DESIGN-AMENDMENT-7.5-historical-git-admin-retention.md): the retained
  historical journal is in the Git administration directory only, never
  root-visible, and exactly its anchored Q.

Still refused typed (``historical_retained_update_owners``): every successor
closure proof that binds a CREATED or APPLIED framework directory
(``planned_directory_token`` without ``retained=True``), and the metadata
owner's own A3 journal coordinate / A5 member-wise placement apply
(``project_layout_migration._require_unprotected_apply``).
"""

from __future__ import annotations

import os
import stat
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path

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
        return [
            row["owner"]
            for row in self.planned["orphan"]["recoveries"]
            if row["owner"] != "metadata"
        ]

    @property
    def binding(self) -> dict:
        return {
            key: self.complete[key]
            for key in ("project_key", "U", "root_node", "git_admin_node")
        }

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
        hr._fail(
            "anchor_conflict", "a historical recovery is active beside a protecting one"
        )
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
    return Retention(
        Path(root),
        Path(coordination.journal),
        Path(state["git_admin"]),
        key,
        Path(state["anchor_root"]),
        tuple(rows),
    )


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


def _objects(
    retention: Retention, protection: Protection
) -> list[tuple[str, dict, Path]]:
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
            live = _live_coordinate(
                directory, "archive-metadata", live, coordinates.archived("metadata")
            )
        result.append((kind, anchor, live))
    anchor = hr.read_anchor(directory, "obj-held.json")
    held = _live_coordinate(
        directory, "archive-held", coordinates.held, coordinates.archived("held")
    )
    result.append(("held", anchor, held))
    return result


# Never named ``_current``: the renewal owner's sealed projection graph
# (``project_layout_framework_renewal._bind_projection_reader``) resolves every
# name a reachable function reads on every referenced owner module, so a
# ``_current`` read here pulled the continuation/framework WRITER guards
# (``_current`` -> ``_guard_journal`` -> ``_guard_directories`` -> the catalog
# successor link) into the read-only projection's seal, where the successor's
# one-shot install (after the seal, in the same import) breaks it.
def _live_coordinate(
    directory: Path, move_kind: str, source: Path, target: Path
) -> Path:
    prepare, _done = hr._move_names(move_kind, 0)
    if not hr._exists_in(directory, prepare):
        return source
    state = hr.resume_move(directory, move_kind, 0)
    return target if state in ("done", "record-done") else source


def candidate_names(retention: Retention, protection: Protection) -> dict:
    """N(D) of U: the exact candidate coordinates in Q directories derived
    from the VALID attempt records (``_created_names``)."""
    return hr._created_names(
        retention.root, protection.directory, protection.binding, protection.owners
    )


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
    expected = {
        row["path"]
        for row in protection.projection["retained_journal"]
        if "/" not in row["path"]
    }
    try:
        with hr.held_directory(retention.journal, code="retained_member_changed") as fd:
            live = set(hr.observe_held_directory(fd)["children"])
    except FileNotFoundError:
        return [f"retained historical journal missing: {retention.journal}"]
    problems = [
        f"foreign child {retention.journal.name}/{name}"
        for name in sorted(live - expected)
    ]
    problems += [
        f"missing protected child {retention.journal.name}/{name}"
        for name in sorted(expected - live)
    ]
    return problems


def _left(protection: Protection) -> frozenset:
    """Rows that left Q ONLY through U's own transfer set."""
    return frozenset(protection.projection["binding"]["selection"])


def problems(retention: Retention, v_created: Mapping | None = None) -> list[str]:
    from literate_ai.adapters.project_layout_historical_scope import (
        v_witnessed_names,
    )

    found = []
    prior = admitted_v_names(retention)
    # The names V's COMPLETED steps placed, each decoded from that step's own
    # witnessed journal records (``v_applying``; empty outside V's apply).
    applying = v_witnessed_names()
    for protection in retention.protections:
        created = _merge(
            candidate_names(retention, protection), prior, applying, v_created
        )
        found += hr.q_problems(
            retention.root,
            retention.journal,
            protection.projection,
            created,
            left=_left(protection),
        )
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
        for line in hr.q_problems(
            retention.root,
            retention.journal,
            protection.projection,
            None,
            left=_left(protection),
        ):
            if not line.startswith("foreign child "):
                found.append(line)
        found += [
            line
            for line in singleton_problems(retention, protection)
            if not line.startswith("foreign child ")
        ]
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
    if (
        live.kind != row["kind"]
        or list(live.node) != list(row["node"])
        or live.security != row["security"]
        or live.ctime != row["ctime"]
    ):
        return False
    if "children" not in row:
        return live.digest == row["digest"]
    parts = hr.relative_parts(row["path"], code="retained_member_changed")
    with hr.held_directory(base, parts, code="retained_member_changed") as fd:
        names = set(hr.observe_held_directory(fd)["children"])
    protected, governed = set(row["children"]), set(row["governed"])
    return (
        names <= protected | governed | set(created) and protected - governed <= names
    )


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
                row = _rows(protection, "journal").get(relative[len(journal) + 1 :])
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
        coordinates = protection.coordinates(
            retention.git_admin, retention.root, number
        )
        for owner in protection.owners:
            path = coordinates.progress(owner)
            paths.append(path.relative_to(retention.root).as_posix())
    return paths


def effect_problems(
    retention: Retention, relative: str, *, share: bool = False
) -> list[str]:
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
                found.append(
                    f"shared target is a retained file, not a directory: {relative}"
                )
            elif "children" not in row:
                found.append(
                    f"shared target is not a child-checked Q-ancestor: {relative}"
                )
        elif share:
            found.append(f"shared target is not a retained directory: {relative}")
        if below and not share:
            found.append(f"retained members below the target: {relative}")
        for ancestor in hr._ancestors(relative):
            parent = rows.get(ancestor)
            if parent is not None and parent["kind"] != "directory":
                found.append(f"target passes through a retained file: {ancestor}")
            elif parent is not None and "children" not in parent:
                found.append(
                    f"target is inside a strictly retained directory: {ancestor}"
                )
        for path in _candidate_paths(retention, protection):
            if (
                relative == path
                or relative.startswith(path + "/")
                or path.startswith(relative + "/")
            ):
                found.append(f"target meets a candidate object of U: {path}")
    return found


def require_effect(
    retention: Retention,
    relative: str,
    *,
    share: bool = False,
    v_created: Mapping | None = None,
) -> None:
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
    path = retention.git_admin / (
        V_JOURNAL_PREFIX + hr.plan_digest("layout-v-metadata", v_identity)
    )
    taken = {retention.journal}
    for protection in retention.protections:
        for number in _attempt_numbers(protection):
            coordinates = protection.coordinates(
                retention.git_admin, retention.root, number
            )
            taken |= {coordinates.held, coordinates.progress("metadata")}
    if path in taken:
        hr._fail(
            "coordinate_invalid", "V's journal coordinate meets a retained coordinate"
        )
    return path


def classify(retention: Retention) -> dict:
    """A3: refuse unless ``litai/`` is exactly Q, Q-ancestors and U's
    anchored candidates plus the names a COMMITTED V's witnessed members
    record admits (``revalidate``; never observation). No contained
    manifest: a LEGACY ROOT WITH PROTECTED RETENTION (never
    ``framework_directory = "litai"``). A contained manifest is admitted
    ONLY when a committed V's own members record lists it (the root was
    contained by that V): a CONTAINED ROOT WITH PROTECTED RETENTION, routed
    to the original contained owners. Any other contained manifest refuses
    ``retained_member_changed``."""
    revalidate(retention)
    if hr._node_at(retention.root / "litai" / "literate.project.json") is not None:
        if "literate.project.json" not in admitted_v_names(retention).get("litai", ()):
            hr._fail(
                "retained_member_changed",
                "a contained manifest sits in the retained litai/",
            )
        return {
            "classification": "contained-protected-retention",
            "protects": retention.binding(),
        }
    return {
        "classification": "legacy-protected-retention",
        "protects": retention.binding(),
    }


def _protecting(root):
    """The verified retention protecting ``root``, or None (no singleton
    journal: one ``lexists``, nothing else read)."""
    from literate_ai.adapters.project_layout_migration import layout_coordination
    from literate_ai.adapters.project_layout_planning import ProjectLayoutPlanError

    try:
        coordination = layout_coordination(Path(root))
    except ProjectLayoutPlanError:
        return None
    if not os.path.lexists(coordination.journal):
        return None
    return load_retention(Path(root), coordination)


CONTAINED_KIND = "contained-update"
CONTAINED_INTENT_SCHEMA = "literate-ai/layout-historical-contained-intent@1"
CONTAINED_PUBLISHED_SCHEMA = "literate-ai/layout-historical-contained-published@1"
CONTAINED_ROLLED_BACK_SCHEMA = "literate-ai/layout-historical-contained-rolled-back@1"
CONTAINED_INTENT = "contained-intent.json"
CONTAINED_PUBLISHED = "contained-published.json"
CONTAINED_ROLLED_BACK = "contained-rolled-back.json"


@dataclass(frozen=True)
class ContainedUpdate:
    """One contained update C on a protecting root, between its intent
    (written before the owner's first write) and its terminal."""

    retention: Retention
    identity: str
    directory: Path
    intent: dict
    # THIS owner's own creation witness of C's published record
    # (``hr.creation_witness``), filled the moment the exclusive create
    # succeeded, even when its flush then failed.
    created: list = field(default_factory=list, compare=False)


def _names(mapping: Mapping) -> dict:
    return {key: sorted(set(names)) for key, names in sorted(mapping.items()) if names}


def contained_update_guard(root, targets, removals=()) -> ContainedUpdate | None:
    """§7.3 (DESIGN-AMENDMENT-7.5 §3 rule 4) for the ORIGINAL contained
    template owner (``apply_project_update``) BEFORE its first write. A
    constant no-op returning None unless a completed historical recovery U
    protects ``root`` (no singleton journal: one ``lexists``, nothing else
    read). Otherwise: every Q row, the child-set rule (names admitted only
    through witnessed host records) and U's anchors re-validate, and each
    write or removal target passes the A5 proof (never a Q row, below one or
    an anchored candidate).

    A target that ADDS a name directly below a child-checked Q directory
    (an upstream-added file the owner adopts) or RETIRES a name there (an
    untouched framework catalog file the template no longer carries) is
    recorded in an exclusive INTENT record in C's own anchor directory
    ``S/<key>/<d(C)>/`` beside a protects record. The intent ADMITS NOTHING:
    an added name enters N(D) only through C's PUBLISHED record, which the
    original owner writes after its whole publication completed
    (``contained_update_published``); a rolled-back or failed apply leaves
    the intent with its ROLLED-BACK terminal or no terminal, and the name
    stays foreign. A published retirement REVOKES the name, so a later
    foreign file of that name refuses. Returns the pending update (None when
    the update adds and retires nothing below Q: no host write at all)."""
    root = Path(root)
    retention = _protecting(root)
    if retention is None:
        return None
    revalidate(retention)
    directories = q_directories(retention)
    removing = {Path(path) for path in removals}
    added: dict[str, set] = {}
    removed: dict[str, set] = {}
    retired: list[str] = []
    for target in targets:
        relative = _root_relative(root, target)
        if relative is None or relative.startswith("../"):
            continue
        found = effect_problems(retention, relative)
        if found:
            hr._fail("retained_target_conflict", "; ".join(found[:20]))
        retiring = Path(target) in removing
        if retiring:
            retired.append(relative)
        for directory in directories:
            if relative.startswith(directory + "/"):
                head = relative[len(directory) + 1 :].split("/", 1)[0]
                present = os.path.lexists(root / directory / head)
                if retiring and relative == f"{directory}/{head}" and present:
                    hr.leaf_name(head, code="retained_target_conflict")
                    removed.setdefault(directory, set()).add(head)
                elif not retiring and not present:
                    hr.leaf_name(head, code="retained_target_conflict")
                    added.setdefault(directory, set()).add(head)
    if not added and not retired:
        return None
    revalidate(retention, _names(added))
    import secrets

    intent = {
        "schema": CONTAINED_INTENT_SCHEMA,
        "kind": CONTAINED_KIND,
        "protects": retention.binding(),
        "attempt": secrets.token_hex(16),
        "added": _names(added),
        "removed": _names(removed),
        "retired": sorted(retired),
    }
    identity = canonical_identity(intent).uri
    directory = v_directory(retention, identity)
    hr.create_anchor_suffix(retention.anchor_root.parent, directory)
    _write_protects(retention, directory, identity)
    value = hr._write_exclusive(directory, CONTAINED_INTENT, {**intent, "C": identity})
    return ContainedUpdate(retention, identity, directory, value)


def _contained_intent(directory: Path, identity: str, binding) -> dict:
    record = hr.read_anchor(directory, CONTAINED_INTENT)
    body = {key: value for key, value in record.items() if key not in ("C", "identity")}
    if (
        record.get("schema") != CONTAINED_INTENT_SCHEMA
        or record.get("kind") != CONTAINED_KIND
        or record.get("C") != identity
        or canonical_identity(body).uri != identity
        or record.get("protects") != binding
        or type(record.get("added")) is not dict
        or type(record.get("removed")) is not dict
        or type(record.get("retired")) is not list
    ):
        hr._fail("anchor_invalid", "contained intent record does not bind its C")
    return record


def _published_sequences(retention: Retention) -> list[int]:
    found = []
    for directory, protects in _v_directories(retention):
        if hr._exists_in(directory, CONTAINED_PUBLISHED):
            record = _contained_published(directory, protects["V"], retention)
            if record is not None:
                found.append(record["sequence"])
            else:
                found.append(_withdrawal(directory, protects["V"])["sequence"])
    return found


def _publication_record(identity: str, intent: dict, sequence: int) -> dict:
    """The exact published record body C's owner writes (identity added by
    ``hr._write_exclusive``)."""
    return {
        "schema": CONTAINED_PUBLISHED_SCHEMA,
        "C": identity,
        "sequence": sequence,
        **{key: intent[key] for key in ("protects", "added", "removed", "retired")},
    }


def _withdrawal(directory: Path, identity: str) -> dict | None:
    """C's ROLLED-BACK terminal when it SUPERSEDES C's own published record
    (written by the original owner after its publication's create succeeded
    and a later step of that publication failed): ``supersedes`` binds the
    published record's exact identity, sequence and (dev, ino) node, and the
    live published leaf must still BE that node. None when C has no
    superseding terminal. Anything else refuses typed (never admitted, never
    silently ignored)."""
    if not hr._exists_in(directory, CONTAINED_ROLLED_BACK):
        return None
    record = hr.read_anchor(directory, CONTAINED_ROLLED_BACK)
    if (
        record.get("schema") != CONTAINED_ROLLED_BACK_SCHEMA
        or record.get("C") != identity
    ):
        hr._fail("anchor_invalid", "contained rolled-back record does not bind its C")
    supersedes = record.get("supersedes")
    if supersedes is None:
        return None
    if (
        type(supersedes) is not dict
        or set(supersedes) != {"identity", "sequence", "node"}
        or type(supersedes["identity"]) is not str
        or type(supersedes["sequence"]) is not int
        or supersedes["sequence"] < 1
        or type(supersedes["node"]) is not list
        or len(supersedes["node"]) != 2
    ):
        hr._fail("anchor_invalid", "contained withdrawal record is malformed")
    live = hr._node_at(directory / CONTAINED_PUBLISHED)
    if live is None or list(live) != supersedes["node"]:
        hr._fail(
            "anchor_invalid",
            "the withdrawn contained publication is not the owner's node",
        )
    return supersedes


def _contained_published(
    directory: Path, identity: str, retention: Retention
) -> dict | None:
    """C's AUTHORITATIVE published record, or None when C's own rolled-back
    terminal supersedes exactly that publication node (``_withdrawal``): a
    withdrawn publication admits and revokes nothing."""
    intent = _contained_intent(directory, identity, retention.binding())
    if _withdrawal(directory, identity) is not None:
        return None
    record = hr.read_anchor(directory, CONTAINED_PUBLISHED)
    if (
        record.get("schema") != CONTAINED_PUBLISHED_SCHEMA
        or record.get("C") != identity
        or any(
            record.get(key) != intent[key]
            for key in ("protects", "added", "removed", "retired")
        )
        or type(record.get("sequence")) is not int
        or record["sequence"] < 1
    ):
        hr._fail(
            "anchor_invalid", "contained published record does not bind its intent"
        )
    if hr._exists_in(directory, CONTAINED_ROLLED_BACK):
        hr._fail(
            "anchor_invalid", "a contained update is both published and rolled back"
        )
    return record


def contained_update_published(pending: ContainedUpdate | None) -> None:
    """The ORIGINAL owner's durable PUBLICATION fact, written only after its
    whole publication completed (every write, the checkpoint advance and
    the validator): each added name is live, each retired coordinate is
    gone, then the exclusive published record (sequenced after every earlier
    publication of this protection) admits the added names and revokes the
    retired ones. A no-op for None (every non-protecting root).

    A failure AFTER the create (the leaf or directory flush) is withdrawn by
    the owner's rollback (``contained_update_withdrawn``). A process CRASH
    between the owner's writes and this record is deliberately FAIL-CLOSED:
    the contained (unjournaled) owner keeps no durable byte/node record of
    its writes, only C's intent of NAMES, so no recovery can prove the live
    names are its publication; completing the publication would admit by
    intent or by bytes. The names stay unadmitted and the next revalidation
    refuses typed (``retained_member_changed``) until the operator resolves
    them."""
    if pending is None:
        return
    retention, directory = pending.retention, pending.directory
    intent = _contained_intent(directory, pending.identity, retention.binding())
    if intent != pending.intent:
        hr._fail("anchor_invalid", "contained intent record changed")
    if hr._exists_in(directory, CONTAINED_ROLLED_BACK):
        hr._fail("anchor_invalid", "a rolled-back contained update cannot publish")
    for key, names in intent["added"].items():
        for name in names:
            if not os.path.lexists(retention.root / key / name):
                hr._fail(
                    "retained_target_conflict",
                    f"the published addition is absent: {key}/{name}",
                )
    for relative in intent["retired"]:
        if os.path.lexists(retention.root / relative):
            hr._fail(
                "retained_target_conflict",
                f"the published retirement is still present: {relative}",
            )
    sequence = max(_published_sequences(retention), default=0) + 1
    # The owner witnesses its OWN create (node + record identity) before any
    # byte or flush: if the record's flush (or anything after the create)
    # fails, its rollback can withdraw exactly this publication
    # (``contained_update_withdrawn``) instead of leaving it authoritative.
    with hr.creation_witness() as created:
        try:
            hr._write_exclusive(
                directory,
                CONTAINED_PUBLISHED,
                _publication_record(pending.identity, intent, sequence),
            )
        finally:
            pending.created.extend(
                {**row, "sequence": sequence}
                for row in created
                if row["name"] == CONTAINED_PUBLISHED
                and Path(row["directory"]) == Path(directory)
            )


def contained_update_withdrawn(pending: ContainedUpdate | None) -> bool:
    """FIRST step of the original owner's rollback contract. When C's
    published record exists after a failed apply (its create succeeded and a
    later step, e.g. the directory flush, failed), the owner withdraws it
    ONLY through its own creation witness: the live leaf must be the node it
    created, holding exactly the record it wrote (or, if its own write never
    completed, still that node); it then writes C's ROLLED-BACK terminal
    with ``supersedes`` (identity, sequence, node), BEFORE restoring any
    file, so the rolled-back names are never admitted. A published record
    the owner did not witness creating refuses typed and the owner restores
    nothing (the published state stays exactly consistent). Returns True
    when it wrote the superseding terminal; False when there is no published
    record (the ordinary terminal follows the file rollback). A no-op False
    for None."""
    if pending is None:
        return False
    directory = pending.directory
    _contained_intent(directory, pending.identity, pending.retention.binding())
    if not hr._exists_in(directory, CONTAINED_PUBLISHED):
        return False
    if hr._exists_in(directory, CONTAINED_ROLLED_BACK) or len(pending.created) != 1:
        hr._fail("anchor_invalid", "a published contained update cannot roll back")
    (own,) = pending.created
    live = hr._node_at(directory / CONTAINED_PUBLISHED)
    if live is None or list(live) != own["node"]:
        hr._fail(
            "anchor_invalid",
            "the contained published record is not this owner's creation",
        )
    try:
        record = hr.read_anchor(directory, CONTAINED_PUBLISHED)
    except hr.HistoricalRecoveryError:
        record = None  # this owner's own incomplete create (witnessed node)
    if record is not None and record.get("identity") != own["identity"]:
        hr._fail(
            "anchor_invalid",
            "the contained published record is not this owner's record",
        )
    hr._write_exclusive(
        directory,
        CONTAINED_ROLLED_BACK,
        {
            "schema": CONTAINED_ROLLED_BACK_SCHEMA,
            "C": pending.identity,
            "supersedes": {
                "identity": own["identity"],
                "sequence": own["sequence"],
                "node": list(own["node"]),
            },
        },
    )
    if _withdrawal(directory, pending.identity) is None:
        hr._fail("anchor_invalid", "the contained withdrawal did not bind")
    return True


def contained_update_rolled_back(pending: ContainedUpdate | None) -> None:
    """The ORIGINAL owner's ROLLBACK fact, written after its exact rollback
    completed: C is terminal and never admits a name. A no-op for None."""
    if pending is None:
        return
    directory = pending.directory
    _contained_intent(directory, pending.identity, pending.retention.binding())
    if hr._exists_in(directory, CONTAINED_PUBLISHED):
        hr._fail("anchor_invalid", "a published contained update cannot roll back")
    hr._write_exclusive(
        directory,
        CONTAINED_ROLLED_BACK,
        {"schema": CONTAINED_ROLLED_BACK_SCHEMA, "C": pending.identity},
    )


def contained_update_state(retention: Retention, identity: str) -> str:
    """``published`` / ``rolled-back`` / ``intent`` (no terminal) of C."""
    directory = v_directory(retention, identity)
    _contained_intent(directory, identity, retention.binding())
    if hr._exists_in(directory, CONTAINED_PUBLISHED):
        if _contained_published(directory, identity, retention) is None:
            return "rolled-back"  # withdrawn by the owner's own terminal
        return "published"
    if hr._exists_in(directory, CONTAINED_ROLLED_BACK):
        return "rolled-back"
    return "intent"


def journaled_update_guard(root) -> None:
    """The contained owner's JOURNALED branch (``_journal``) on a protecting
    root: its per-effect A5 proof and child-set rule (``_retained_effect`` ->
    ``scoped_effect``) run only inside the composer's protecting scope for
    exactly this root, so a journaled apply on a protecting root OUTSIDE
    that scope refuses typed before any write (never a silent no-op check).
    A constant no-op on every other root (one ``lexists``)."""
    from literate_ai.adapters.project_layout_historical_scope import (
        protecting_retention,
    )

    root = Path(root)
    retention = _protecting(root)
    if retention is None:
        return
    scope = protecting_retention()
    if scope is None or Path(scope.root) != Path(retention.root):
        hr._fail(
            "retained_target_conflict",
            "a journaled content update on a protecting root runs only "
            "inside the composer's protecting scope",
        )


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
    expected = {
        "schema": PROTECTS_SCHEMA,
        "V": v_identity,
        "protects": retention.binding(),
    }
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
    inherited = _inherited_history(retention, v_identity)
    if inherited is not None:
        # A LATER V: history/ is an earlier committed V's witnessed directory.
        return inherited
    if hr._exists_in(directory, prepare):
        state = hr.resume_move(directory, V_HISTORY_KIND, 0)
    else:
        if hr._node_at(history) is not None:
            hr._fail(
                "historical_archival_refused",
                "history/ exists without V's creation witness",
            )
        if hr._node_at(stage) is not None:
            hr._fail("anchor_coordinate_lost", f"unwitnessed V history stage: {stage}")
        rows_unchanged(retention)  # post-commit: I3 (V's members exist by now)
        with hr.held_directory(literate, code="anchor_invalid") as fd:
            hr._mkdir_at(fd, stage.name)  # exclusive
            hr._sync_directory(fd)
        node = hr._node_at(stage)
        hr.prepare_move(
            directory,
            V_HISTORY_KIND,
            0,
            source=stage,
            target=history,
            node=[*node],
            legal=[stage, history],
        )
        state = "redo"
    record = hr._prepared(directory, V_HISTORY_KIND, 0)
    if state == "redo":
        with hr.held_directory(stage, code="anchor_object_changed") as fd:
            if hr.observe_held_directory(fd)["children"]:
                hr._fail(
                    "anchor_object_changed", f"V history stage gained members: {stage}"
                )
        live = tuple(directory_node(stage))
        if list(live[:2]) != list(record["node"][:2]):
            hr._fail(
                "anchor_coordinate_lost", "V history stage is not its witnessed node"
            )
        publish_directory_between_owned_parents_exclusive(
            stage,
            history,
            expected_source=live,
            expected_source_parent=directory_node(literate),
            expected_destination_parent=directory_node(literate),
        )
        with hr.held_directory(literate, code="anchor_invalid") as fd:
            hr._sync_directory(fd)
        state = "record-done"
    if state == "record-done":
        hr.complete_move(directory, V_HISTORY_KIND, 0, observed_node=record["node"])
    return list(record["node"])


def v_history_node(retention: Retention, v_identity: str) -> list:
    """The witnessed node of V's history directory (``done`` required)."""
    inherited = _inherited_history(retention, v_identity)
    if inherited is not None:
        return inherited
    directory = v_directory(retention, v_identity)
    if hr.resume_move(directory, V_HISTORY_KIND, 0) != "done":
        hr._fail(
            "historical_archival_refused", "V's history directory is not witnessed"
        )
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
        for tree, base in (
            ("retained", retention.root),
            ("retained_journal", retention.journal),
        ):
            for row in protection.projection[tree]:
                try:
                    hr.observe_retained(base, row["path"])
                except (
                    FileNotFoundError,
                    NotADirectoryError,
                    hr.HistoricalRecoveryError,
                ):
                    continue
                live.append(row["path"])
                break
    if live:
        hr._fail(
            "anchor_retirement_refused",
            "protected members exist; U's anchors stay: " + ", ".join(live[:5]),
        )
    hr._fail(
        "anchor_retirement_refused", "no retirement operation is designed (rev10 §3.6)"
    )


def identity(retention: Retention) -> str:
    return canonical_identity(retention.binding()).uri


# ---------------------------------------------------------------------------
# A5: the RETAINED-SHARED fact of a Q-ancestor V writes beneath
# ---------------------------------------------------------------------------


def retention_for(root: Path, environment=None) -> Retention:
    """The protecting retention of ``root`` (the active A4 scope's, when it
    is this root's; else freshly loaded from the host anchors). Refuses
    ``recovery_unanchored`` when nothing protects it."""
    from literate_ai.adapters.project_layout_historical_scope import (
        protecting_retention,
    )

    active = protecting_retention()
    if active is not None and Path(active.root) == Path(root):
        return active
    from literate_ai.adapters import project_layout_migration as migration

    retention = load_retention(
        Path(root), migration.layout_coordination(Path(root)), environment
    )
    if retention is None:
        hr._fail(
            "recovery_unanchored", "no protecting historical recovery for this root"
        )
    return retention


def _protection_of(retention: Retention, protects: str) -> Protection:
    for protection in retention.protections:
        if hr.plan_digest(protection.U) == protects:
            return protection
    hr._fail("anchor_invalid", f"no protecting U {protects}")


def shared_row(retention: Retention, relative: str) -> dict:
    """The RETAINED-SHARED fact of the child-checked Q-ancestor directory at
    ``relative``: its anchored Q row's node, mode and security, ``protects:
    d(U)`` and the Q row identity. Never a creation. Refuses
    ``retained_target_conflict`` unless the A5 shared-target proof holds,
    and ``retained_member_changed`` unless Q (and the child-set rule) hold."""
    found = effect_problems(retention, relative, share=True)
    if found:
        hr._fail("retained_target_conflict", "; ".join(found[:20]))
    revalidate(retention)
    for protection in retention.protections:
        row = _rows(protection, "root").get(relative)
        if row is not None:
            node = [int(value) for value in row["node"]]
            return {
                "kind": "directory",
                "node": node,
                "mode": stat.S_IMODE(node[2]),
                "security": row["security"],
                "protects": hr.plan_digest(protection.U),
                "q_row": canonical_identity(row).uri,
            }
    hr._fail("retained_target_conflict", f"not a retained directory: {relative}")


def require_shared_row(root: Path, relative: str, row: Mapping) -> None:
    """Re-validate one RETAINED-SHARED fact LIVE (read-only): the protecting
    U it names still protects this root, its Q row is unchanged and is the
    one bound (identity, node, security), the A5 shared-target proof holds,
    and every Q row, child-set rule and anchored candidate of every
    protecting U holds (``revalidate``, earlier V names admitted only
    through their witnessed records)."""
    retention = retention_for(root)
    protection = _protection_of(retention, row["protects"])
    q_row = _rows(protection, "root").get(relative)
    if (
        q_row is None
        or canonical_identity(q_row).uri != row["q_row"]
        or [int(value) for value in q_row["node"]] != list(row["node"])
        or q_row["security"] != row["security"]
    ):
        hr._fail(
            "retained_member_changed",
            f"retained-shared fact is not its anchored Q row: {relative}",
        )
    found = effect_problems(retention, relative, share=True)
    if found:
        hr._fail("retained_target_conflict", "; ".join(found[:20]))
    revalidate(retention)


def require_shared_q_node(root: Path, relative: str, token: Mapping) -> None:
    """A successor's RETAINED-SHARED token (``{"retained", "node", "mode",
    "protects"}``) re-validated LIVE (read-only): the protecting U it names
    still protects this root, its anchored Q row at ``relative`` is a
    child-checked directory with exactly the token's node and mode, the A5
    shared-target proof holds, and every Q row, child-set rule and anchored
    candidate of every protecting U holds (``revalidate``; V's names only
    through witnessed records)."""
    retention = retention_for(root)
    protection = _protection_of(retention, token["protects"])
    q_row = _rows(protection, "root").get(relative)
    if (
        q_row is None
        or [int(value) for value in q_row["node"]] != list(token["node"])
        or stat.S_IMODE(int(q_row["node"][2])) != token["mode"]
    ):
        hr._fail(
            "retained_member_changed",
            f"retained-shared token is not its anchored Q row: {relative}",
        )
    found = effect_problems(retention, relative, share=True)
    if found:
        hr._fail("retained_target_conflict", "; ".join(found[:20]))
    revalidate(retention)
    live = hr._node_at(retention.root / relative)
    if live is None or list(live)[:2] != list(token["node"])[:2]:
        hr._fail(
            "retained_member_changed",
            f"retained-shared directory is not its Q node: {relative}",
        )


def q_directories(retention: Retention) -> list[str]:
    """Every child-checked Q directory (root-relative) of every protecting U:
    the directories whose child sets the rule closes."""
    found = set()
    for protection in retention.protections:
        found.update(
            path
            for path, row in _rows(protection, "root").items()
            if row["kind"] == "directory" and "children" in row
        )
    return sorted(found)


def names_in_q(retention: Retention, paths) -> dict:
    """``{D: [names]}``: for each root-relative V path (a placed file, a
    created directory, a journal), the component immediately below every
    child-checked Q directory D that is a proper ancestor of it. The
    caller passes ONLY paths from its own witnessed records."""
    directories = q_directories(retention)
    names: dict = {}
    for path in paths:
        hr.relative_parts(path)
        for directory in directories:
            if path.startswith(directory + "/"):
                head = path[len(directory) + 1 :].split("/", 1)[0]
                names.setdefault(directory, set()).add(head)
    return {key: sorted(value) for key, value in sorted(names.items())}


def _root_relative(root: Path, path) -> str | None:
    path = Path(path)
    if not path.is_absolute():
        return path.as_posix()
    try:
        return path.relative_to(root).as_posix()
    except ValueError:
        return None


def scoped_effect(root, paths, own=()) -> None:
    """A successor owner's hook before ONE effect (§7.3 A5 + rev4 §4). Only
    inside the composer's protecting scope for exactly this root; a constant
    no-op on every other root. For every ``paths`` coordinate inside
    ``litai`` (absolute, or root-relative): the A5 disjointness proof, then
    the child-set rule with V's names admitted from ``own`` (the coordinates
    THIS owner's witnessed records name: its journal, stage, placed and
    created coordinates) plus V's completed steps' records."""
    from literate_ai.adapters.project_layout_historical_scope import (
        protecting_retention,
    )

    retention = protecting_retention()
    if retention is None or Path(retention.root) != Path(root):
        return
    root = Path(retention.root)
    names = [
        name
        for name in (_root_relative(root, item) for item in own)
        if name is not None
    ]
    created = names_in_q(retention, names)
    for path in paths:
        relative = _root_relative(root, path)
        if relative is not None and (
            relative == "litai" or relative.startswith("litai/")
        ):
            require_effect(retention, relative, v_created=created)


def scoped_names(root, own) -> dict:
    """``names_in_q`` of an owner's witnessed coordinates (``own``) for the
    retention protecting ``root`` (the active scope's, else the host
    anchors')."""
    retention = retention_for(Path(root))
    names = [
        name
        for name in (_root_relative(Path(retention.root), item) for item in own)
        if name is not None
    ]
    return names_in_q(retention, names)


# ---------------------------------------------------------------------------
# C1: kept coordination files are PREEXISTING coordination bound to Q
# ---------------------------------------------------------------------------


def retained_coordination(retention: Retention | None, relative: str) -> dict | None:
    """C1 for a fresh owner's coordination coordinate ``relative`` that
    exists live. None when it is not a Q row of any protecting U (the owner
    classifies it as always). When it IS a Q row: the exact row (kind
    ``file``, node, security, ctime, digest all equal live) is returned as
    ``{"preexisting": True, "q_row": <identity>, "node": [...]}``: preexisting
    coordination, never admitted as residue and never deleted. Any differing
    field refuses ``retained_member_changed``; a Q row that is not a file
    refuses ``retained_target_conflict``."""
    if retention is None:
        return None
    hr.relative_parts(relative)
    for protection in retention.protections:
        row = _rows(protection, "root").get(relative)
        if row is None:
            continue
        if row["kind"] != "file" or "children" in row:
            hr._fail(
                "retained_target_conflict",
                f"coordination coordinate is a retained directory: {relative}",
            )
        if not _row_matches(retention.root, row):
            hr._fail(
                "retained_member_changed", f"retained coordination changed: {relative}"
            )
        return {
            "preexisting": True,
            "q_row": canonical_identity(row).uri,
            "node": list(row["node"]),
        }
    return None


def require_not_retained(retention: Retention | None, relative: str) -> None:
    """C1/I1: no V effect deletes, replaces or truncates a Q row."""
    if retention is None:
        return
    for protection in retention.protections:
        if relative in _rows(protection, "root"):
            hr._fail(
                "retained_target_conflict",
                f"a V effect would remove retained coordination: {relative}",
            )


# ---------------------------------------------------------------------------
# Later V: earlier committed V names admitted through V's witnessed records
# ---------------------------------------------------------------------------

MEMBERS_SCHEMA = "literate-ai/layout-historical-v-members@1"
MEMBERS_NAME = "members.json"


def record_v_members(retention: Retention, v_identity: str, members: Mapping) -> dict:
    """Inside V's committed boundary: V's OWN names in protected directories
    (``{directory: [names]}``, each from V's witnessed records), exclusively
    written to V's anchor directory ``S/<key>/<d(V)>/`` beside its protects
    record. Idempotent only for the identical record."""
    directory = v_directory(retention, v_identity)
    hr.create_anchor_suffix(retention.anchor_root.parent, directory)
    _write_protects(retention, directory, v_identity)
    value = {
        "schema": MEMBERS_SCHEMA,
        "V": v_identity,
        "protects": retention.binding(),
        "members": {key: sorted(set(names)) for key, names in sorted(members.items())},
    }
    for key, names in value["members"].items():
        hr.relative_parts(key, code="anchor_invalid")
        for name in names:
            hr.leaf_name(name, code="anchor_invalid")
    if hr._exists_in(directory, MEMBERS_NAME):
        record = hr.read_anchor(directory, MEMBERS_NAME)
        if {key: record.get(key) for key in value} != value:
            hr._fail("anchor_invalid", "V's members record binds other members")
        return record
    return hr._write_exclusive(directory, MEMBERS_NAME, value)


def recorded_v_members(retention: Retention, v_identity: str) -> dict | None:
    """V's OWN members record (validated exactly as ``admitted_v_names``
    validates it), or None when V has not recorded it yet. A resumed
    archival reuses it instead of re-deriving names from journals the
    archival may already have moved."""
    directory = v_directory(retention, v_identity)
    if not hr._exists_in(directory, MEMBERS_NAME):
        return None
    record = hr.read_anchor(directory, MEMBERS_NAME)
    if (
        record.get("schema") != MEMBERS_SCHEMA
        or record.get("V") != v_identity
        or record.get("protects") != retention.binding()
        or type(record.get("members")) is not dict
        or any(type(names) is not list for names in record["members"].values())
    ):
        hr._fail("anchor_invalid", "V members record does not bind its V")
    return record["members"]


def _v_directories(retention: Retention) -> list[tuple[Path, dict]]:
    """Every V anchor directory under this project key that binds exactly
    this protection (its validated protects record)."""
    protected = {hr.plan_digest(row.U) for row in retention.protections}
    with hr.held_directory(retention.key, code="anchor_invalid") as fd:
        names = hr.observe_held_directory(fd, code="anchor_invalid")["children"]
    result = []
    for name in names:
        if name in protected:
            continue
        directory = retention.key / hr.leaf_name(name, code="anchor_invalid")
        if hr.validate_anchor_chain(retention.anchor_root.parent, directory):
            hr._fail("anchor_invalid", f"V anchor directory is unsafe: {name}")
        if not hr._exists_in(directory, PROTECTS_NAME):
            continue
        record = hr.read_anchor(directory, PROTECTS_NAME)
        if (
            record.get("schema") != PROTECTS_SCHEMA
            or hr.plan_digest(record.get("V")) != name
        ):
            hr._fail("anchor_invalid", f"V protects record is not at its V: {name}")
        if record.get("protects") != retention.binding():
            continue  # another protection's V
        result.append((directory, record))
    return result


def admitted_v_names(retention: Retention) -> dict:
    """N(D) of every committed V of this protection: ONLY names a V's own
    exclusive, identity-checked members record lists (never observed),
    then every contained update C's PUBLISHED record in its sequence order
    (its retirements revoke, its additions admit). A contained intent
    without a published record (failed, crashed or rolled back) admits
    nothing."""
    merged: dict[str, set] = {}
    published = []
    for directory, protects in _v_directories(retention):
        if hr._exists_in(directory, CONTAINED_INTENT):
            if hr._exists_in(directory, MEMBERS_NAME):
                hr._fail(
                    "anchor_invalid", "a contained update holds a V members record"
                )
            if hr._exists_in(directory, CONTAINED_PUBLISHED):
                record = _contained_published(directory, protects["V"], retention)
                if record is not None:  # a withdrawn publication admits nothing
                    published.append(record)
            continue
        if not hr._exists_in(directory, MEMBERS_NAME):
            continue
        record = hr.read_anchor(directory, MEMBERS_NAME)
        if (
            record.get("schema") != MEMBERS_SCHEMA
            or record.get("V") != protects["V"]
            or record.get("protects") != retention.binding()
            or type(record.get("members")) is not dict
        ):
            hr._fail("anchor_invalid", "V members record does not bind its V")
        for key, names in record["members"].items():
            if type(names) is not list:
                hr._fail("anchor_invalid", "V members record is malformed")
            merged.setdefault(key, set()).update(names)
    sequences = [record["sequence"] for record in published]
    if len(set(sequences)) != len(sequences):
        hr._fail("anchor_invalid", "two contained publications share a sequence")
    for record in sorted(published, key=lambda row: row["sequence"]):
        for key, names in record["removed"].items():
            merged.setdefault(key, set()).difference_update(names)
        for key, names in record["added"].items():
            merged.setdefault(key, set()).update(names)
    return {key: sorted(names) for key, names in merged.items() if names}


def _inherited_history(retention: Retention, v_identity: str):
    """A LATER V's history directory: the node an EARLIER committed V
    witnessed (``v-history`` done) when it is exactly the live directory;
    None when this V must create it (or created it itself)."""
    own = v_directory(retention, v_identity)
    history = retention.root / "litai/.literate/history"
    for directory, protects in _v_directories(retention):
        if directory == own or protects.get("V") == v_identity:
            continue
        prepare, _done = hr._move_names(V_HISTORY_KIND, 0)
        if not hr._exists_in(directory, prepare):
            continue
        if hr.resume_move(directory, V_HISTORY_KIND, 0) != "done":
            continue
        node = list(hr._prepared(directory, V_HISTORY_KIND, 0)["node"])
        live = hr._node_at(history)
        if live is None or list(live)[:2] != node[:2]:
            hr._fail(
                "historical_archival_refused",
                "history/ is not the directory an earlier V witnessed",
            )
        return node
    return None


# ---------------------------------------------------------------------------
# §7.5 (clarified): the historical journal stays in the Git admin dir ONLY
# ---------------------------------------------------------------------------


def require_git_admin_retention(retention: Retention) -> dict:
    """DESIGN-AMENDMENT-7.5: the PREEXISTING historical metadata journal (U's
    protected Q) may remain ONLY (a) inside the Git administration directory
    (never a root-visible coordinate: outside the root, or under the root's
    own ``.git`` administration directory, never elsewhere in the working
    tree), (b) at its anchored coordinate as EXACTLY its anchored Q (every
    row, the complete top-level child set), and (c) under a coordination
    scope with a Git-administration anchor. Anything else refuses typed."""
    journal, git_admin, root = retention.journal, retention.git_admin, retention.root
    if journal.parent != git_admin:
        hr._fail(
            "historical_journal_root_visible",
            f"retained journal is not directly in the Git administration: {journal}",
        )
    try:
        inside = git_admin.relative_to(root)
    except ValueError:
        inside = None
    if inside is not None and (not inside.parts or inside.parts[0] != ".git"):
        hr._fail(
            "historical_journal_root_visible",
            f"the Git administration directory is root-visible: {git_admin}",
        )
    if inside is not None and hr._node_at(root / ".git") is None:
        hr._fail("historical_journal_root_visible", "no .git administration entry")
    found = []
    for protection in retention.protections:
        found += singleton_problems(retention, protection)
        for row in protection.projection["retained_journal"]:
            if not _row_matches(retention.journal, row):
                found.append(f"retained journal row changed: {row['path']}")
    if found:
        hr._fail("retained_member_changed", "; ".join(found[:20]))
    return {
        "retained": str(journal),
        "location": "git-admin",
        "protects": retention.binding(),
    }

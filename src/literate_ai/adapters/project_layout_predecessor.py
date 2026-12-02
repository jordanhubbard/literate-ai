"""Issued, in-memory planned predecessor facts (PROJECT-LAYOUT-001 S6, §5.2).

A ``PlannedPredecessor`` lets a later owner plan against the effects an earlier
owner WILL produce, without any write, copy or scratch tree. It is data for
read-only planning, never a grant:

- It is issued only inside an owner's own planner and admitted by a closure
  registry keyed by object identity with frozen fields (the pattern of
  ``project_layout_framework_resources._admissions``). There is no public
  constructor and no decode path, so a JSON plan, a copy or a forged object is
  refused (S6 constraint 1).
- Its facts are source-current: ``require_current`` re-runs the issuing
  owner's own input check, then the previous predecessor's.
- Created facts carry the planned bytes identity and mode, and prove the
  original destination's absence, the root's native custody and the issuing
  owner's inputs; they never invent a live source or native binding
  (constraint 3). Renamed facts bind the live source node.
- Every mutating owner entrypoint refuses an object derived from a
  predecessor (``refuse_prospective``): only a FRESH native selection made
  after the predecessor is published may apply, after exact closure
  comparison (constraint 2).

The capture owner (``project_layout_planning._capture``) is the single reader
that consumes it.
"""

from __future__ import annotations

import os
import stat
import weakref
from dataclasses import dataclass, fields
from pathlib import Path
from types import MappingProxyType

from literate_ai._filesystem import stat_is_link_or_reparse
from literate_ai.adapters.project_layout_observation import observable_state, observed
from literate_ai.adapters.project_layout_planning import ProjectLayoutPlanError
from literate_ai.contracts import canonical_identity

_CTIME = 5  # index of the cross-API ctime in project_layout_planning._stamp


def _fail(message: str) -> None:
    raise ProjectLayoutPlanError("predecessor_invalid", message)


@dataclass(frozen=True, slots=True, weakref_slot=True)
class PlannedPredecessor:
    """Read-only facts of one issuing owner's in-memory plan."""

    owner: str
    plan_identity: str
    root: Path
    root_node: tuple
    created: object  # MappingProxy: path -> {kind, mode, identity?, size?}
    contents: object  # MappingProxy: path -> planned bytes (created files)
    renamed: object  # MappingProxy: path -> {source, row}
    removed: object  # MappingProxy: legacy source path -> bound native row
    rewritten: object  # MappingProxy: in-place rewrite path -> bound live row
    snapshot: object
    context: object
    previous: PlannedPredecessor | None
    _current: object  # the issuing owner's own currentness callback
    # The issuing owner's OWN Component transition records (frozen): the
    # source namespaces its plan leaves for the finalization owner to close
    # (design §5.2 "finalization: planned with them"). Never a name list.
    components: object = ()
    # PARTIAL continuation (design §4.2): an APPLIED link states the issuing
    # owner's COMPLETED native placement (its canonical journal custody is
    # ``_current``). It has no prospective effects: successors observe the
    # live native state, re-proved through this link at every boundary.
    applied: bool = False
    # §7.3 rev10 A5 (RETAINED-SHARED dimension; protecting roots ONLY): the
    # Q-ancestor directories this link writes BENEATH but did NOT create
    # (``litai``, ``litai/.literate`` on a root a completed historical
    # recovery U protects). Each row binds the directory's anchored Q row
    # (node, mode, security, ``protects: d(U)``, the Q row identity). It is
    # NEVER a creation: ``predecessor_created`` never lists it, and a
    # successor admits it only where its proof re-validates the Q row and the
    # child-set rule (``require_retained_shared``). Empty on every other root,
    # where the identity and every fact are exactly as before.
    retained_shared: object = MappingProxyType({})

    @property
    def identity(self) -> str:
        value = {
            "owner": self.owner,
            "plan_identity": self.plan_identity,
            "previous": None if self.previous is None else self.previous.identity,
        }
        if self.retained_shared:
            # Bound only when present: a non-protecting link keeps its exact
            # identity bytes.
            value["retained_shared"] = _plain(self.retained_shared)
        return canonical_identity(value).uri

    @observed("predecessor.require_current")
    def require_current(self) -> None:
        """Re-prove the chain. Inside an observation this whole proof is ONE
        owner call: a fresh OBSERVE re-runs it live (every link's own fresh
        OBSERVE / full proof), never a recorded answer."""
        from literate_ai.adapters.retained_layout import RetainedLayoutError

        require_original_predecessor(self)
        try:
            self._current()
        except RetainedLayoutError as exc:
            # The issuing owner's input (its recorded retained layout) was
            # invalidated after issue: a typed, public layout refusal at the
            # predecessor currentness boundary (cause preserved), never a raw
            # owner-internal error.
            raise ProjectLayoutPlanError(
                "plan_stale",
                f"the {self.owner} predecessor's recorded inputs are no longer "
                f"valid: {exc}",
            ) from exc
        if self.previous is not None:
            self.previous.require_current()

    def __reduce__(self):
        raise TypeError("a planned predecessor cannot be serialized")

    def __copy__(self):
        raise TypeError("a planned predecessor cannot be copied")

    def __deepcopy__(self, memo):
        raise TypeError("a planned predecessor cannot be copied")


_FIELDS = tuple(field.name for field in fields(PlannedPredecessor))
# An issued predecessor is frozen and registry-bound: observations encode it
# by identity (the record holds it alive), never by its callbacks.
observable_state(PlannedPredecessor, reference=True)


def _admissions():
    registry: dict[int, tuple] = {}
    prospective: dict[int, tuple] = {}

    def issued_for(snapshot, context):
        """The ISSUED predecessor whose OWN snapshot/context these are."""
        for record in list(registry.values()):
            value = record[0]()
            if (
                value is not None
                and object.__getattribute__(value, "snapshot") is snapshot
                and object.__getattribute__(value, "context") is context
            ):
                return require(value)
        _fail("no issued predecessor owns this snapshot/context")

    def require(value):
        record = registry.get(id(value))
        if (
            type(value) is not PlannedPredecessor
            or record is None
            or record[0]() is not value
        ):
            _fail("planned predecessor lacks its issuing owner's admission")
        for name, expected in zip(_FIELDS, record[1], strict=True):
            if object.__getattribute__(value, name) is not expected:
                _fail("planned predecessor facts changed after issue")
        return value

    def register(value):
        key = id(value)
        if key in registry:
            _fail("planned predecessor cannot be re-issued")

        def release(dead):
            old = registry.get(key)
            if old is not None and old[0] is dead:
                registry.pop(key, None)

        registry[key] = (
            weakref.ref(value, release),
            tuple(object.__getattribute__(value, name) for name in _FIELDS),
        )
        return require(value)

    def mark(value, predecessor):
        """Record that ``value`` was planned against ``predecessor``."""
        require(predecessor)
        key = id(value)

        def release(dead):
            old = prospective.get(key)
            if old is not None and old[0] is dead:
                prospective.pop(key, None)

        prospective[key] = (weakref.ref(value, release), predecessor.identity)
        return value

    def refuse(value):
        record = prospective.get(id(value))
        if record is not None and record[0]() is value:
            raise ProjectLayoutPlanError(
                "prospective_apply",
                "a predecessor-bound selection never applies; re-plan natively "
                "after the predecessor is published",
            )

    return register, require, mark, refuse, issued_for


(
    _register,
    require_original_predecessor,
    mark_prospective,
    refuse_prospective,
    predecessor_for,
) = _admissions()


def _freeze(value):
    """Recursively immutable copy: mappings -> MappingProxy, lists -> tuples."""
    if isinstance(value, (dict, MappingProxyType)):
        return MappingProxyType({key: _freeze(item) for key, item in value.items()})
    if isinstance(value, (list, tuple)):
        return tuple(_freeze(item) for item in value)
    if value is None or isinstance(value, (str, int, bool, bytes, float)):
        return value
    _fail("planned predecessor facts must be plain data")


def _thaw(value):
    """Plain comparable view of frozen facts (tuples stay tuples)."""
    if isinstance(value, MappingProxyType):
        return {key: _thaw(item) for key, item in value.items()}
    if isinstance(value, tuple):
        return tuple(_thaw(item) for item in value)
    return value


def _mapping(value: dict) -> MappingProxyType:
    return _freeze(value)


def _plain(value):
    """JSON-shaped plain copy of frozen facts (tuples -> lists)."""
    if isinstance(value, MappingProxyType):
        return {key: _plain(item) for key, item in value.items()}
    if isinstance(value, tuple):
        return [_plain(item) for item in value]
    return value


RETAINED_SHARED_KEYS = frozenset(
    {"kind", "node", "mode", "security", "protects", "q_row"}
)


def _retained_shared_rows(value) -> dict:
    """The exact, bounded shape of the RETAINED-SHARED facts."""
    from literate_ai.contracts.paths import canonical_relative_posix_path

    if value is None:
        return {}
    if type(value) is not dict:
        _fail("retained-shared facts must be a plain mapping")
    for path, row in value.items():
        try:
            canonical = canonical_relative_posix_path(
                path, label="retained-shared directory"
            ).as_posix()
        except (TypeError, ValueError):
            _fail(f"retained-shared coordinate is not canonical: {path!r}")
        if (
            canonical != path
            or type(row) is not dict
            or set(row) != RETAINED_SHARED_KEYS
            or row["kind"] != "directory"
            or type(row["node"]) is not list
            or len(row["node"]) != 3
            or any(type(item) is not int for item in row["node"])
            or not stat.S_ISDIR(row["node"][2])
            or row["mode"] != stat.S_IMODE(row["node"][2])
            or not _security_shape(row["security"])
            or type(row["protects"]) is not str
            or type(row["q_row"]) is not str
        ):
            _fail(f"malformed retained-shared fact: {path}")
    return value


def issue_predecessor(
    *,
    owner: str,
    plan_identity: str,
    root: Path,
    root_node: tuple,
    created: dict,
    contents: dict,
    renamed: dict,
    removed: dict,
    snapshot,
    context,
    current,
    rewritten: dict | None = None,
    previous: PlannedPredecessor | None = None,
    components: tuple = (),
    applied: bool = False,
    retained_shared: dict | None = None,
) -> PlannedPredecessor:
    """Issue one predecessor from an owner's planner (internal to owners).

    ``retained_shared`` (§7.3 A5, protecting roots only): see
    ``PlannedPredecessor.retained_shared``. Disjoint from every coordinate
    this link or an earlier link creates, renames, removes or rewrites; an
    applied link states none."""
    if applied is not True and applied is not False:
        _fail("predecessor applied state must be a bool")
    retained_shared = _retained_shared_rows(retained_shared)
    if retained_shared:
        if applied:
            _fail("an applied predecessor states no retained-shared directory")
        claimed = set(created) | set(renamed) | set(removed) | set(rewritten or {})
        if previous is not None:
            from literate_ai.adapters.project_layout_planning import (
                predecessor_created,
            )

            claimed |= set(predecessor_created(previous))
        if set(retained_shared) & claimed:
            _fail("a retained-shared directory is never also created or moved")
    if applied and (
        created or contents or renamed or removed or rewritten or components
    ):
        _fail("an applied predecessor states no prospective effect")
    if applied and previous is not None and not previous.applied:
        _fail("an applied predecessor cannot follow a prospective one")
    if previous is not None:
        require_original_predecessor(previous)
        if previous.root != root:
            _fail("a predecessor chain must stay in one project root")
    for path, row in created.items():
        if row["kind"] == "file" and path not in contents:
            _fail(f"created file lacks its planned bytes: {path}")
    rewritten = dict(rewritten or {})
    overlap = (set(created) | set(renamed)) & set(removed)
    if overlap or set(rewritten) - set(created):
        _fail("a coordinate cannot be both produced and removed")
    value = PlannedPredecessor(
        owner,
        plan_identity,
        Path(root),
        tuple(root_node),
        _mapping(created),
        MappingProxyType(dict(contents)),
        _mapping(renamed),
        _mapping(removed),
        _mapping(rewritten),
        snapshot,
        context,
        previous,
        current,
        _freeze(list(components)),
        applied,
        *((_mapping(retained_shared),) if retained_shared else ()),
    )
    return _register(value)


def prospective_view(
    predecessor: PlannedPredecessor,
    root: Path,
    observations: dict,
    contents: dict,
    census: dict | None,
    *,
    held: tuple = (),
) -> None:
    """Turn one LIVE capture into the predecessor's prospective view, in place.

    ``held`` (§7.3 A5, protecting roots ONLY): RETAINED-SHARED directories
    the caller's own walk holds UNOPENED (output policy), so the capture has
    no row for them. Each is proved by a separate held read of its live node
    against the bound Q row, and the retained Q below it by the full Q
    re-validation and the child-set rule (``require_retained_shared``); no
    live member below it may be in the capture. Empty elsewhere: unchanged.

    Called only by the capture owner. Removed and renamed sources must be the
    exact bound native rows (full stamp); created coordinates must be absent
    live (destination absence) under the bound root node (parent custody).
    """
    from literate_ai.adapters.exclusive_directory import directory_node

    require_original_predecessor(predecessor)
    if Path(root) != predecessor.root:
        _fail("planned predecessor belongs to another project root")
    if tuple(directory_node(Path(root))) != predecessor.root_node:
        _fail("planned predecessor root custody changed")
    # The issuing owners' FULL currentness (inputs, absence, context) is
    # checked at this prospective-read boundary itself, every time.
    predecessor.require_current()
    chain = []
    current = predecessor
    while current is not None:
        chain.append(current)
        current = current.previous
    for link in reversed(chain):
        _apply_link(link, observations, contents, census)
    shared = predecessor_retained_shared(predecessor)
    if set(held) - set(shared):
        _fail("a held directory is not a retained-shared directory of the chain")
    if shared:
        _retained_view(
            predecessor, shared, observations, contents, census, held=tuple(held)
        )


def predecessor_retained_shared(predecessor) -> dict:
    """Every RETAINED-SHARED directory of the issued chain (plain rows).

    A later link that creates, renames or removes such a coordinate refuses:
    a retained Q-ancestor is never replaced (rev3 I1)."""
    require_original_predecessor(predecessor)
    chain = []
    link = predecessor
    while link is not None:
        chain.append(link)
        link = link.previous
    shared: dict = {}
    for link in reversed(chain):
        moved = (
            set(link.created)
            | set(link.removed)
            | set(link.rewritten)
            | set(link.renamed)
        )
        if moved & set(shared):
            _fail("a later link replaces a retained-shared directory")
        for path, row in link.retained_shared.items():
            shared[path] = {**_plain(row), "link": link.identity}
    return shared


def require_retained_shared(predecessor, path: str) -> dict:
    """Admit ``path`` as a RETAINED-SHARED directory of the chain, or refuse.

    The re-validation every accepting successor proof runs: the whole chain
    current (each link's own inputs, the issuing owner's Q re-validation),
    then, LIVE and read-only, the protecting retention's exact Q (I3), the
    child-set rule of every protected directory (rev4 §4), U's anchored
    candidates, and this directory's own Q row: the bound node, mode,
    security and Q row identity. Returns the plain row (with its ``link``)."""
    require_original_predecessor(predecessor)
    shared = predecessor_retained_shared(predecessor)
    row = shared.get(path)
    if row is None:
        _fail(f"not a retained-shared directory of the chain: {path}")
    predecessor.require_current()
    from literate_ai.adapters.project_layout_historical_retention import (
        require_shared_row,
    )

    require_shared_row(predecessor.root, path, row)
    return row


def _retained_view(
    predecessor, shared, observations, contents, census, *, held=()
) -> None:
    """The capture under a retained-shared chain (§7.3 A4/A5).

    Each retained-shared directory must be observed LIVE as exactly its bound
    node and mode (never replaced; no planned row). Below it, a member is
    removed from the prospective view ONLY when it is exactly a Q row or an
    anchored candidate object of the protecting U (A4,
    ``project_layout_historical_retention.excluded``); a partial match or a
    same-name replacement stays visible and the consumer refuses it as
    always. The shared directories themselves are never excluded."""
    from literate_ai.adapters.project_layout_historical_retention import (
        excluded,
        retention_for,
    )

    for path in shared:
        require_retained_shared(predecessor, path)
        row = shared[path]
        if any(path == item or path.startswith(item + "/") for item in held):
            # Held UNOPENED by the caller's walk: no capture row may exist at
            # or below it except the chain's own planned rows; its live node
            # is a separate held read, equal to the bound Q node and mode
            # (the Q below it was re-proved by ``require_retained_shared``).
            for name in observations:
                if (name == path or name.startswith(path + "/")) and (
                    "planned" not in observations[name]
                ):
                    raise ProjectLayoutPlanError(
                        "retained_member_changed",
                        f"a held retained directory has a captured member: {name}",
                    )
            from literate_ai.adapters.project_layout_historical_recovery import (
                observe_retained,
            )

            live = observe_retained(predecessor.root, path)
            if (
                live.kind != "directory"
                or list(live.node) != list(row["node"])
                or stat.S_IMODE(live.node[2]) != row["mode"]
            ):
                raise ProjectLayoutPlanError(
                    "retained_member_changed",
                    f"retained-shared directory is not its bound Q node: {path}",
                )
            continue
        observed = observations.get(path)
        if (
            observed is None
            or observed.get("kind") != "directory"
            or observed.get("stamp") is None
            or list(observed["stamp"][:3]) != list(row["node"])
            or observed.get("mode") != row["mode"]
        ):
            raise ProjectLayoutPlanError(
                "retained_member_changed",
                f"retained-shared directory is not its bound Q node: {path}",
            )
    retention = retention_for(predecessor.root)
    hidden = set()
    for path in sorted(observations):
        # Inside an excluded Q directory each member must itself be an exact
        # Q row: never hidden by its parent alone (checked below).
        if path in shared or "planned" in observations[path]:
            continue
        if not any(path.startswith(prefix + "/") for prefix in shared):
            continue
        if excluded(retention, "root", path):
            hidden.add(path)
    for path in hidden:
        observations.pop(path)
        contents.pop(path, None)
        _census_remove(census, path)
    for path in sorted(observations):
        if any(path.startswith(prefix + "/") for prefix in hidden):
            raise ProjectLayoutPlanError(
                "retained_member_changed",
                f"a member below a retained Q directory is not exactly Q: {path}",
            )


def _predecessor_sources(predecessor) -> tuple[str, ...]:
    """Every live coordinate the chain binds (captured with the scopes)."""
    sources = set()
    current = predecessor
    while current is not None:
        sources.update(current.removed)
        sources.update(current.rewritten)
        sources.update(row["source"] for row in current.renamed.values())
        current = current.previous
    return tuple(sorted(sources))


def _apply_link(link, observations, contents, census) -> None:
    for path, row in link.removed.items():
        # A missing source was DELETED (the capture covers every bound
        # source); deletion refuses exactly like replacement.
        if observations.get(path) != _thaw(row):
            raise ProjectLayoutPlanError(
                "capture_changed", f"predecessor source changed: {path}"
            )
        observations.pop(path)
        contents.pop(path, None)
        _census_remove(census, path)
    for path, row in link.renamed.items():
        source = row["source"]
        if observations.get(source) != _thaw(row["row"]):
            raise ProjectLayoutPlanError(
                "capture_changed", f"predecessor rename source changed: {source}"
            )
        if path in observations:
            raise ProjectLayoutPlanError(
                "target_occupied", f"predecessor destination is occupied: {path}"
            )
        observations[path] = observations.pop(source)
        if source in contents:
            contents[path] = contents.pop(source)
        _census_remove(census, source)
        _census_add(census, path)
    for path, row in sorted(link.created.items()):
        if (
            path in observations
            and "planned" not in observations[path]
            and path not in link.rewritten
        ):
            raise ProjectLayoutPlanError(
                "target_occupied", f"predecessor destination is occupied: {path}"
            )
        if path in link.rewritten and observations.get(path) != _thaw(
            link.rewritten[path]
        ):
            raise ProjectLayoutPlanError(
                "capture_changed", f"predecessor rewrite source changed: {path}"
            )
        planned = {**_thaw(row), "planned": link.identity, "stamp": None}
        observations[path] = planned
        if row["kind"] == "file":
            contents[path] = link.contents[path]
        _census_add(census, path)


def applied_root(predecessor) -> PlannedPredecessor | None:
    """The chain's FIRST link when it is an APPLIED link (completed native
    placement of the framework directory), else ``None``."""
    require_original_predecessor(predecessor)
    link = predecessor
    while link.previous is not None:
        link = link.previous
    return link if link.applied else None


def planned_directory_token(
    predecessor, path: str, *, retained: bool = False
) -> dict | list:
    """Public, plain token of a directory the chain CREATES (no native node).

    ``{"planned": <issuing link identity>, "mode": <planned mode>}``; refuses
    unless the latest link creating ``path`` creates it as a directory.

    PARTIAL continuation: when NO link creates ``litai`` and the chain's
    first link is the metadata owner's APPLIED link, the framework directory
    is NATIVE; its token is then the plain native wire node
    ``[dev, ino, mode]`` (exactly what a predecessor-free plan binds), read
    only after the applied link's full journal custody is re-proved current.
    """
    require_original_predecessor(predecessor)
    link = predecessor
    while link is not None and path not in link.created:
        link = link.previous
    if link is None and path in predecessor_retained_shared(predecessor):
        # §7.3 A5: the directory is a RETAINED Q-ancestor, never created.
        # Only a consumer whose own proof re-validates the Q row and the
        # child-set rule (``retained=True``) may bind it; every other
        # closure proof keeps requiring a created (or applied) directory and
        # refuses typed (never a false creation claim).
        if not retained:
            from literate_ai.adapters.project_layout_historical_recovery import (
                refuse_unresolved,
            )

            refuse_unresolved(
                "historical_retained_update_owners",
                f"{path} is retained-shared (protecting root); this successor's "
                "closure proof binds a created or applied framework directory",
            )
        row = require_retained_shared(predecessor, path)
        return {
            "retained": row["link"],
            "node": list(row["node"]),
            "mode": row["mode"],
            "protects": row["protects"],
        }
    if link is None:
        applied = applied_root(predecessor)
        if applied is not None and path == "litai":
            # The completed placement's NATIVE framework directory, re-proved
            # current through the applied link (journal custody) first.
            from literate_ai._filesystem import stat_identity_value
            from literate_ai.adapters.exclusive_directory import directory_node
            from literate_ai.projects import ProjectConfigurationStore

            applied.require_current()
            node = tuple(directory_node(applied.root / path))
            # The completed placement's LIVE binding (re-proved equal by the
            # applied link's currentness) names exactly this directory.
            binding = ProjectConfigurationStore.context(applied.root).directory_binding
            if binding is None or tuple(binding[1][:3]) != node:
                _fail("native framework directory is not the applied placement's")
            return [stat_identity_value(value) for value in node]
    if link is None or link.created[path]["kind"] != "directory":
        _fail(f"not a planned predecessor directory: {path}")
    return {"planned": link.identity, "mode": link.created[path]["mode"]}


def require_planned_row(predecessor, path: str, row, content) -> None:
    """A prospective row is EXACTLY one chain link's created fact, or refuse.

    For consumers that would otherwise demand a native witness: a planned
    (created) coordinate has none, and none is invented (S6 constraint 3).
    It is admitted only as the issuing link's own fact: the row's planned
    token is that link's identity, the coordinate is in its ``created`` set,
    kind/mode/size/bytes identity equal the planned fact, the bytes are the
    planned bytes, and no stamp is claimed. The link's destination absence,
    root custody and inputs were proved by ``prospective_view`` at capture.
    """
    require_original_predecessor(predecessor)
    if type(row) is not dict or row.get("stamp") is not None:
        _fail(f"planned row claims a native witness: {path}")
    link = predecessor
    while link is not None and link.identity != row.get("planned"):
        link = link.previous
    if link is None or path not in link.created:
        _fail(f"planned row is not a predecessor creation: {path}")
    fact = link.created[path]
    if (
        fact["kind"] != "file"
        or row != {**_thaw(fact), "planned": link.identity, "stamp": None}
        or content != link.contents.get(path)
    ):
        _fail(f"planned row differs from its predecessor creation: {path}")


def _census_remove(census, path: str) -> None:
    if census is None:
        return
    parent, _, name = path.rpartition("/")
    key = parent or "."
    if key in census:
        census[key] = tuple(item for item in census[key] if item != name)


def _census_add(census, path: str) -> None:
    if census is None:
        return
    parent, _, name = path.rpartition("/")
    key = parent or "."
    if key in census and name not in census[key]:
        census[key] = tuple(sorted((*census[key], name)))


def normalize_declared(rows: dict, bound: dict, declared: dict) -> dict:
    """Normalize ONLY journal-declared created/renamed rows of a live capture.

    ``declared`` comes from the predecessor's own JOURNAL after it applied:
    ``{path: {"kind": "created", "node", "security"}}`` or
    ``{path: {"kind": "renamed", "node": [dev, ino]}}``. The journal's native
    node is REQUIRED. A created row is replaced by the bound planned row only
    once kind, bytes identity, the producer-planned mode and the complete
    security identity (owner/group/mode/ACL, ``native_security_identity``)
    agree with the plan and the node is the journal's. A renamed row keeps every
    field and
    drops ONLY the ctime of its stamp on both sides. Every other row is
    returned unchanged, so a ctime-only change elsewhere still differs.
    """
    result = {}
    for path, row in rows.items():
        decision = declared.get(path)
        if decision is None:
            result[path] = row
            continue
        expected = bound.get(path)
        if decision["kind"] == "owner-lock":
            # The issuing owner's own lock coordinate is exempt from the
            # closure ONLY with its recorded custody proof: same native node,
            # kind, mode and security identity (a lock's bytes belong to its
            # owner). A substituted lock refuses before any later effect.
            node = decision.get("node")
            if (
                not isinstance(node, (list, tuple))
                or len(node) != 3
                or list(row["stamp"][:2]) != list(node[:2])
                or row.get("mode") != node[2]
                or row.get("kind") != decision.get("node_kind")
                or decision.get("live_security") != decision.get("security")
            ):
                raise ProjectLayoutPlanError(
                    "foreign_state", f"owner lock coordinate was substituted: {path}"
                )
            continue
        if decision["kind"] == "owner-journal":
            # A LATER owner's own retained journal member, declared by its
            # durable intent: the recorded native node (directories, moved
            # preimages) and/or the exact owner bytes (its intent document and
            # markers). Exempt from the closure only when it is exactly that;
            # an undeclared journal member stays and differs.
            node = decision.get("node")
            if (
                row.get("kind") != decision.get("node_kind")
                # Complete custody: the security witness the owner recorded
                # when it created the member (mode, owner, group, ACL), and
                # the node's mode; never node and bytes alone.
                or not _security_shape(decision.get("security"))
                or decision.get("live_security") != decision.get("security")
                or (node is not None and list(row["stamp"][:3]) != list(node[:3]))
                or (
                    decision.get("identity") is not None
                    and row.get("identity") != decision["identity"]
                )
                or (node is None and decision.get("identity") is None)
            ):
                raise ProjectLayoutPlanError(
                    "foreign_state", f"owner journal member was substituted: {path}"
                )
            continue
        if decision["kind"] == "parent":
            # A parent directory of declared effects keeps its native identity
            # and mode; its entry-list times change (``_producer_namespace``).
            if expected is None or list(row["stamp"][:3]) != list(
                expected["stamp"][:3]
            ):
                raise ProjectLayoutPlanError(
                    "closure_changed", f"declared parent directory differs: {path}"
                )
            result[path] = {**row, "stamp": tuple(row["stamp"][:3])}
            continue
        node = decision.get("node")
        if not isinstance(node, (list, tuple)) or len(node) < 2:
            raise ProjectLayoutPlanError(
                "closure_changed", f"journal declaration lacks its native node: {path}"
            )
        if decision["kind"] == "created":
            if (
                expected is None
                or "planned" not in expected
                or expected.get("mode") is None
                or "security" not in expected
                or decision.get("security") != expected["security"]
                or row.get("identity") != expected.get("identity")
                or row.get("mode") != expected.get("mode")
                or row.get("kind") != expected.get("kind")
                or list(row["stamp"][:2]) != list(node[:2])
            ):
                raise ProjectLayoutPlanError(
                    "closure_changed", f"declared created node differs: {path}"
                )
            result[path] = expected
        elif decision["kind"] == "renamed":
            if list(row["stamp"][:2]) != list(node[:2]):
                raise ProjectLayoutPlanError(
                    "closure_changed", f"declared renamed node differs: {path}"
                )
            result[path] = {**row, "stamp": _without_ctime(row["stamp"])}
        else:
            _fail("unknown journal declaration")
    return result


def normalize_bound(bound: dict, declared: dict) -> dict:
    """The bound side of a declared rename drops the same ctime field."""
    result = {}
    for path, row in bound.items():
        kind = declared.get(path, {}).get("kind")
        if kind == "renamed":
            row = {**row, "stamp": _without_ctime(row["stamp"])}
        elif kind == "parent":
            row = {**row, "stamp": tuple(row["stamp"][:3])}
        result[path] = row
    return result


def _without_ctime(stamp) -> tuple:
    values = list(stamp)
    values[_CTIME] = None
    return tuple(values)


def metadata_predecessor(root: Path, references: tuple[str, ...]):
    """Issue the metadata owner's predecessor from its own in-memory plan.

    The metadata owner COPIES producer records into ``litai/`` (journal
    ``future``), so every placed node is CREATED: bound by planned bytes and
    mode, never by a native identity. Sources are removed live coordinates
    bound by their full native rows.
    """
    from literate_ai.adapters.exclusive_directory import directory_node
    from literate_ai.adapters.project_layout_migration import (
        PROJECT_FILENAME,
        _identity,
        _read_selection,
        created_directory_sources,
    )
    from literate_ai.adapters.project_layout_native_security import (
        native_security_identity,
    )
    from literate_ai.adapters.project_layout_observation import (
        current_identity,
        recording,
    )
    from literate_ai.adapters.project_layout_planning import _capture
    from literate_ai.projects import (
        ProjectConfigurationSnapshot,
        ProjectContext,
        parse_project_configuration,
    )

    root = Path(root).absolute()
    # The issue-time proof is recorded: its owner calls are M.OBSERVE (O_M0),
    # everything else is the pure M.DERIVE whose identity this plan binds.
    with recording() as record:
        plan, _coordination, content = _read_selection(root, references, False)
    observation = [record.observation(plan["plan_identity"])]
    if not plan["applicable"]:
        _fail("an inapplicable metadata plan issues no predecessor")
    retention = None
    if "historical_protects" in plan:
        # §7.3 A5 (protecting root): ``litai`` is a retained Q-ancestor this
        # owner did NOT create. It is issued RETAINED-SHARED, bound to its
        # anchored Q row, never as a creation.
        from literate_ai.adapters.project_layout_historical_retention import (
            retention_for,
        )

        retention = retention_for(root)
        if retention.binding() != plan["historical_protects"]:
            raise ProjectLayoutPlanError(
                "anchor_invalid", "the protecting anchors are not the plan's"
            )
    elif os.path.lexists(root / "litai"):
        raise ProjectLayoutPlanError(
            "target_occupied", "the contained framework directory already exists"
        )
    sources = tuple(sorted(plan["move"]))
    edited = tuple(sorted(plan["reference_edits"]))
    live, captured = _capture(root, selected_scopes=sources + edited)
    removed = {path: live[path] for path in sources}
    created: dict[str, dict] = {}
    planned: dict[str, bytes] = {}
    # Created directories take their legacy source directory's planned
    # policy (the owner applies it in its journal); never a mode wildcard.
    for target, source in created_directory_sources(plan).items():
        node = (root / source).lstat()
        created[target] = {
            "kind": "directory",
            "mode": stat.S_IMODE(node.st_mode),
            "security": native_security_identity(root / source),
        }
    for path in sources:
        data = content["rewritten"].get(path, captured[path])
        target = "litai/" + path
        # A fresh COPY must keep the original's owner/group/mode/ACL policy.
        created[target] = {
            "kind": "file",
            "mode": plan["move"][path]["mode"],
            "identity": _identity(data),
            "size": len(data),
            "security": native_security_identity(root / path),
        }
        planned[target] = data
    for path in edited:
        # A reference edit replaces the live node with a fresh rewritten one
        # at the same coordinate: created by planned bytes; its before-bytes
        # stay bound by the metadata plan through ``current``.
        data = content["edits"][path]
        created[path] = {
            "kind": "file",
            "mode": plan["reference_edits"][path]["mode"],
            "identity": _identity(data),
            "size": len(data),
            "security": native_security_identity(root / path),
        }
        planned[path] = data
    retained_shared = {}
    if retention is not None:
        from literate_ai.adapters.project_layout_historical_retention import (
            effect_problems,
            shared_row,
        )

        for target in sorted(created):
            if created[target]["kind"] == "directory" and os.path.lexists(
                root / target
            ):
                # A Q-ancestor V writes beneath: shared, never created (a
                # live directory that is not a child-checked Q row refuses).
                retained_shared[target] = shared_row(retention, target)
            elif target.startswith("litai/") or target == "litai":
                found = effect_problems(retention, target)
                if found:
                    raise ProjectLayoutPlanError(
                        "retained_target_conflict", "; ".join(found[:20])
                    )
        for target in retained_shared:
            created.pop(target)
    manifest = planned["litai/" + PROJECT_FILENAME]
    definition = parse_project_configuration(manifest)
    snapshot = ProjectConfigurationSnapshot(
        root, definition, manifest, root / "litai" / PROJECT_FILENAME, None
    )
    context = ProjectContext(root, root / "litai", None)
    identity = plan["plan_identity"]

    root_node = tuple(directory_node(root))
    bound_security = {
        path: row["security"] for path, row in created.items() if "security" in row
    }

    def current():
        if tuple(directory_node(root)) != root_node:
            raise ProjectLayoutPlanError(
                "capture_changed", "the metadata predecessor's root changed"
            )
        # Fresh M.OBSERVE at this boundary; equal -> the issue-time DERIVE
        # identity; else today's full _read_selection (its own errors).
        fresh = current_identity(
            observation,
            lambda: _read_selection(root, references, False)[0]["plan_identity"],
        )
        if fresh != identity:
            raise ProjectLayoutPlanError(
                "plan_stale", "the metadata predecessor's inputs changed"
            )
        if retained_shared:
            # Protecting root: every shared Q-ancestor re-validated (its Q
            # row, the child-set rule, U's anchors); every created target
            # still absent.
            from literate_ai.adapters.project_layout_historical_retention import (
                require_shared_row,
            )

            for path, row in retained_shared.items():
                require_shared_row(root, path, row)
            for path in created:
                if path.startswith("litai/") and os.path.lexists(root / path):
                    raise ProjectLayoutPlanError(
                        "target_occupied", f"a planned target appeared: {path}"
                    )
        elif os.path.lexists(root / "litai"):
            raise ProjectLayoutPlanError(
                "target_occupied", "the contained framework directory appeared"
            )
        # The planned copy policy is the sources' CURRENT security identity.
        for target, source in created_directory_sources(plan).items():
            if target in retained_shared:
                continue
            if native_security_identity(root / source) != bound_security[target]:
                raise ProjectLayoutPlanError(
                    "capture_changed", f"source security changed: {source}"
                )
        for path in (*sources, *edited):
            target = path if path in edited else "litai/" + path
            if native_security_identity(root / path) != bound_security[target]:
                raise ProjectLayoutPlanError(
                    "capture_changed", f"source security changed: {path}"
                )

    value = issue_predecessor(
        owner="metadata",
        plan_identity=identity,
        root=root,
        root_node=root_node,
        created=created,
        contents=planned,
        renamed={},
        removed=removed,
        rewritten={path: live[path] for path in edited},
        snapshot=snapshot,
        context=context,
        current=current,
        previous=None,
        retained_shared=retained_shared or None,
    )
    return value, plan


def metadata_declarations(
    root: Path, intent: dict, *, superseded: frozenset = frozenset()
) -> dict:
    """Journal-declared created nodes of an APPLIED metadata placement.

    Native nodes come from the owner's journal (placed copies, created
    directories, edited documents); the security identity is read from the
    live node now, so normalization compares it with the planned policy.
    ``superseded``: coordinates a LATER issued chain link removed (its own
    journal declares their successors); they are not declared here.
    """
    from literate_ai.adapters.project_layout_native_security import (
        native_security_identity,
    )

    root = Path(root)
    declared = {}
    for path, row in intent["files"].items():
        target = "litai/" + path
        if target in superseded:
            continue
        declared[target] = {
            "kind": "created",
            "node": row["placed_node"],
            "security": native_security_identity(root / target),
        }
    for target, node in intent["future_nodes"].items():
        if target == "litai":
            node = intent["future_node"]
        if target in superseded:
            continue
        declared[target] = {
            "kind": "created",
            "node": node,
            "security": native_security_identity(root / target),
        }
    for path, row in intent["edits"].items():
        if path in superseded:
            continue
        declared[path] = {
            "kind": "created",
            "node": row["edited_node"],
            "security": native_security_identity(root / path),
        }
    # Parents of every removed or rewritten live coordinate (outside litai/).
    for path in (*intent["files"], *intent["edits"]):
        parent = Path(path).parent
        while parent != Path("."):
            declared.setdefault(parent.as_posix(), {"kind": "parent"})
            parent = parent.parent
    return declared


_POSIX_SECURITY = {"kind", "mode", "uid", "gid", "acl"}
_NT_SECURITY = {"kind", "owner", "group", "control", "dacl"}


def _security_shape(value) -> bool:
    """The exact, bounded shape ``native_security_identity`` produces."""
    if type(value) is not dict:
        return False
    if value.get("kind") == "posix":
        return (
            set(value) == _POSIX_SECURITY
            and all(type(value[key]) is int for key in ("mode", "uid", "gid"))
            and type(value["acl"]) is dict
            and len(value["acl"]) <= 4
            and all(
                type(key) is str
                and len(key) <= 64
                and (item is None or (type(item) is str and len(item) <= 131072))
                for key, item in value["acl"].items()
            )
        )
    if value.get("kind") == "nt":
        return (
            set(value) == _NT_SECURITY
            and all(
                item is None or (type(item) is str and len(item) <= 256)
                for item in (value["owner"], value["group"])
            )
            and type(value["control"]) is int
            and (
                value["dacl"] is None
                or (type(value["dacl"]) is str and len(value["dacl"]) <= 131072)
            )
        )
    return False


def metadata_lock_declarations(root: Path, journal: Path) -> dict:
    """The owner's lock coordinates, ONLY as its journal recorded them held.

    The record is DECODED, never trusted as a raw map: exact schema; the
    journal's own validated project and plan binding (``_load_journal``);
    keys canonical, relative, confined and inside the owner's CLOSED finite
    lock coordinate set (``lock_custody_coordinates``); exact bounded row
    shapes. Only then is a live security identity read, and only for those
    coordinates. A later normalization exempts a lock row only when the live
    node, kind, mode and security equal the recorded proof.
    """
    import json

    from literate_ai.adapters.project_layout_migration import (
        LOCK_CUSTODY,
        LOCK_CUSTODY_SCHEMA,
        _file,
        _load_journal,
        layout_coordination,
        lock_custody_coordinates,
    )
    from literate_ai.adapters.project_layout_native_security import (
        native_security_identity,
    )
    from literate_ai.contracts.paths import canonical_relative_posix_path

    root = Path(root)

    def invalid(message):
        raise ProjectLayoutPlanError("foreign_state", f"lock custody record: {message}")

    try:
        record = json.loads(_file(Path(journal) / LOCK_CUSTODY)[1])
    except (OSError, ValueError) as exc:
        raise ProjectLayoutPlanError(
            "closure_changed", "the owner's lock custody record is unavailable"
        ) from exc
    if (
        type(record) is not dict
        or set(record) != {"schema", "project", "plan_identity", "rows"}
        or record["schema"] != LOCK_CUSTODY_SCHEMA
        or record["project"] != str(root)
        or type(record["plan_identity"]) is not str
        or type(record["rows"]) is not dict
    ):
        invalid("schema or project binding differs")
    _, intent = _load_journal(
        layout_coordination(root), record["plan_identity"], Path(journal)
    )
    if intent["plan"]["project"] != str(root):
        invalid("journal project differs")
    allowed = lock_custody_coordinates(root, intent["plan"])
    declared = {}
    for path, row in record["rows"].items():
        try:
            canonical = canonical_relative_posix_path(
                path, label="lock custody"
            ).as_posix()
        except (TypeError, ValueError):
            invalid("non-canonical coordinate")
        if canonical != path or path not in allowed:
            invalid(f"coordinate outside the owner's lock set: {path!r}")
        if (
            type(row) is not dict
            or set(row) != {"node", "kind", "security"}
            or type(row["node"]) is not list
            or len(row["node"]) != 3
            or any(type(value) is not int for value in row["node"])
            or row["kind"] not in {"file", "directory"}
            or not _security_shape(row["security"])
        ):
            invalid(f"malformed row: {path}")
        live = root / path
        # Every ancestor below the root must be a real directory, so a live
        # read of an admitted key can never be redirected outside the root.
        ancestor = root
        for part in Path(path).parts[:-1]:
            ancestor = ancestor / part
            try:
                node = ancestor.lstat()
            except FileNotFoundError:
                break
            if not stat.S_ISDIR(node.st_mode) or stat_is_link_or_reparse(node):
                invalid(
                    f"lock coordinate ancestor is not a contained directory: {path}"
                )
        declared[path] = {
            "kind": "owner-lock",
            "node": row["node"],
            "node_kind": row["kind"],
            "security": row["security"],
            "live_security": native_security_identity(live)
            if os.path.lexists(live)
            else None,
        }
    return declared


def admit_metadata_owner_locks(
    root: Path,
    journal: Path,
    observed: dict,
    *,
    within: str | None = None,
    unobserved: tuple = (),
) -> tuple:
    """The metadata owner's FINITE lock coordinates a later observation admits.

    F1 (Codex decision a). Admission goes ONLY through the canonical decoder
    of the owner's journal-bound custody record
    (``metadata_lock_declarations``: schema, project and plan binding through
    ``_load_journal``, the closed ``lock_custody_coordinates`` set, exact row
    shapes, confined ancestors). Each admitted coordinate that is present in
    the live capture must still be the recorded native node with its recorded
    kind, mode and security identity, else ``foreign_state``: a substituted
    lock never becomes coordination. Nothing is retired or cleaned here (that
    stays the S8 output/config owner's job). Any other entry, including an
    unknown entry inside a lock directory, is NOT admitted and keeps the
    observer's ordinary classification (it blocks).

    ``within`` / ``unobserved`` name the caller's OWN capture scope: a
    contained observation captures only ``litai/`` (``within``); a source
    walk holds its unopened output prefixes (``unobserved``). A declared
    coordinate outside that scope is not this capture's to admit; every one
    inside it is checked exactly as above (F3: the ROOT-location lock
    coordinates the owner's reservation created).

    Returns the sorted admitted coordinates present live.
    """
    if (within is not None and type(within) is not str) or type(
        unobserved
    ) is not tuple:
        _fail("lock custody capture scope must be plain prefixes")
    declared = metadata_lock_declarations(root, journal)
    admitted = []
    for path, decision in sorted(declared.items()):
        if (within is not None and not path.startswith(within)) or any(
            path == prefix or path.startswith(prefix + "/") for prefix in unobserved
        ):
            continue
        row = observed.get(path)
        if row is None:
            if os.path.lexists(Path(root) / path):
                raise ProjectLayoutPlanError(
                    "foreign_state", f"owner lock coordinate was not captured: {path}"
                )
            continue
        node = decision["node"]
        if (
            row.get("stamp") is None
            or list(row["stamp"][:2]) != list(node[:2])
            or row.get("mode") != node[2]
            or row.get("kind") != decision["node_kind"]
            or decision["live_security"] != decision["security"]
        ):
            raise ProjectLayoutPlanError(
                "foreign_state", f"owner lock coordinate was substituted: {path}"
            )
        admitted.append(path)
    return tuple(admitted)


def admit_metadata_coordination(
    root: Path, plan_identity: str, *, completed: bool = False
) -> tuple:
    """The metadata owner's CURRENT root journal/envelope a source walk skips.

    Same coordination-ownership principle as F1 (Codex). Only for a
    project-scoped coordination (no Git, or a Git subdirectory), whose journal
    lives at the transient root container. Admission requires, through the
    canonical validators: the container is the owner's private coordination;
    the LIVE envelope (``load_envelope``) is pending (an active composite
    update) and names the metadata step with exactly this plan identity; the
    journal validates against that identity (``_load_journal``: schema,
    record identity, project and plan binding). Never by name: any other
    container entry stays visible to the walk (and blocks), and a foreign or
    substituted container/journal/envelope refuses.

    ``completed`` (PARTIAL planning only, design §4.2; the caller passes it
    only under the metadata owner's APPLIED predecessor link): NO envelope
    exists yet, and the journal must be the ORIGINAL owner's COMPLETED
    placement with exactly this plan identity (``completed_metadata_placement``:
    canonical decoder, completion marker, recorded nodes of the journal, the
    placed ``litai`` and every record). Only the journal is then excluded.

    Returns ``(prefixes, nodes)``: the excluded relative subtrees and the
    native directory nodes the caller re-proves at every scan boundary. A Git
    toplevel coordination lives outside the project root: nothing to exclude.
    """
    from literate_ai.adapters.exclusive_directory import directory_node
    from literate_ai.adapters.project_layout_migration import (
        _load_journal,
        _require_private_coordination,
        layout_coordination,
    )
    from literate_ai.adapters.project_layout_update_envelope import (
        envelope_path,
        load_envelope,
    )

    root = Path(root)
    if type(plan_identity) is not str:
        _fail("metadata journal admission needs the owner's plan identity")
    if completed is not True and completed is not False:
        _fail("metadata journal admission mode must be a bool")
    coordination = layout_coordination(root)
    if not coordination.project_scoped:
        return (), ()
    from literate_ai.adapters.project_layout_migration import protected_coordination

    # §7.3 A3 (protecting roots ONLY): the plan's own journal coordinate.
    coordination, _retention = protected_coordination(root, coordination, plan_identity)

    def refuse(message):
        raise ProjectLayoutPlanError(
            "foreign_state", f"metadata coordination: {message}"
        )

    container = coordination.container
    journal, intent = _load_journal(coordination, plan_identity)
    envelope_directory = envelope_path(coordination)
    if completed:
        from literate_ai.adapters.project_layout_migration import (
            completed_metadata_placement,
        )

        if os.path.lexists(envelope_directory):
            refuse("a completed-placement admission found a live envelope")
        custody = completed_metadata_placement(root)
        if custody is None or custody["plan_identity"] != plan_identity:
            refuse("the journal is not this completed metadata placement")
    owned = (
        (container, journal) if completed else (container, journal, envelope_directory)
    )
    # ORIGINAL owner-issued native custody first, before any exclusion: the
    # metadata journal's recorded container and journal nodes and the
    # envelope's own recorded node. A same-text copy has other nodes.
    if not all(os.path.lexists(path) for path in owned):
        refuse("an owner coordination directory is missing")
    try:
        actual = [list(directory_node(path)) for path in owned]
    except (OSError, ValueError):
        refuse("coordination directory is redirected")
    if (
        journal != coordination.journal
        or intent.get("container_node") is None
        or actual[0] != intent["container_node"]
        or intent.get("journal_node") is None
        or actual[1] != intent["journal_node"]
    ):
        refuse("container or journal is not the owner-recorded native node")
    try:
        _require_private_coordination(container)
    except ProjectLayoutPlanError as exc:
        raise ProjectLayoutPlanError(
            "foreign_state", "metadata coordination container is not the owner's"
        ) from exc
    retired = _preserved_compensated(coordination, root, plan_identity)
    if completed:
        record = (journal / "intent.json").lstat()
        nodes = (
            tuple(tuple(node) for node in actual)
            + ((record.st_dev, record.st_ino, record.st_mode, record.st_size),)
            + tuple(tuple(directory_node(path)) for path in retired)
        )
        return (
            journal.relative_to(root).as_posix(),
            *(path.relative_to(root).as_posix() for path in retired),
        ), nodes
    envelope = load_envelope(coordination, root)
    if (
        envelope is None
        or envelope.get("node") != actual[2]
        or envelope["state"] != "pending"
        or {"owner": "metadata", "plan_identity": plan_identity}
        not in envelope["steps"]
    ):
        refuse("no active update envelope names this metadata step")
    directories = (container, journal, envelope_directory)
    nodes = tuple(tuple(node) for node in actual)
    record = (journal / "intent.json").lstat()
    nodes += ((record.st_dev, record.st_ino, record.st_mode, record.st_size),)
    nodes += tuple(tuple(directory_node(path)) for path in retired)
    prefixes = tuple(
        path.relative_to(root).as_posix() for path in (*directories[1:], *retired)
    )
    return prefixes, nodes


def _preserved_compensated(coordination, root: Path, plan_identity: str) -> list:
    """THIS completed placement's own retained COMPENSATED envelopes (earlier
    PARTIAL attempts): each decoded by the envelope owner's decoder at its
    named inode and binding exactly this metadata step as its PRESERVED
    predecessor. Any other container entry stays visible (and blocks)."""
    from literate_ai.adapters.project_layout_update_envelope import (
        COMPENSATED_PREFIX,
        require_retired_compensated,
    )

    container = coordination.container
    retired = []
    from literate_ai.adapters.project_layout_historical_scope import (
        retained_excluded,
    )

    for name in sorted(os.listdir(container)):
        if not name.startswith(COMPENSATED_PREFIX):
            continue
        if retained_excluded(container / name):
            continue  # A4 (§7.3): exactly a protecting U's Q row
        value = require_retired_compensated(coordination, root, name)
        if (value.get("preserved_predecessors") or [])[:1] == ["metadata"] and {
            "owner": "metadata",
            "plan_identity": plan_identity,
        } in value["steps"]:
            retired.append(container / name)
    return retired


_OWNER_LOCK_DECISION = "recorded owner lock custody"


def normalize_owner_lock_inventory(inventory: dict, observations, contents) -> tuple:
    """The ONE declared lock normalization of a native contained inventory.

    A native observation taken with ``lock_custody`` admits the metadata
    owner's decoder-validated, live-checked lock coordinates as custody rows
    (``owner_lock_custody``); the predecessor's prospective view never has
    them (they are created on demand). Remove EXACTLY those coordinates: each
    member row must carry the custody decision, each listed path must be such
    a member or a topology directory, nothing else changes, and the canonical
    inventory identity is RECOMPUTED (never waived). Returns
    ``(inventory, observations, contents)``; without custody all are returned
    as is.
    """
    locks = inventory.get("owner_lock_custody")
    if locks is None:
        return inventory, observations, contents
    if type(locks) is not list or any(type(path) is not str for path in locks):
        _fail("owner lock custody record is malformed")
    declared = set(locks)
    members, removed = [], set()
    for row in inventory["members"]:
        if row["path"] in declared:
            if row.get("decision") != _OWNER_LOCK_DECISION:
                _fail(f"owner lock coordinate is not a custody row: {row['path']}")
            removed.add(row["path"])
            continue
        members.append(row)
    topology = []
    for row in inventory.get("topology", ()):
        if row["path"] in declared:
            if row.get("kind") != "directory":
                _fail(f"owner lock parent is not a directory: {row['path']}")
            removed.add(row["path"])
            continue
        topology.append(row)
    if removed != declared:
        _fail("owner lock custody names coordinates the inventory lacks")
    result = {
        key: value
        for key, value in inventory.items()
        if key not in {"owner_lock_custody", "plan_identity"}
    }
    result["members"] = members
    if "topology" in inventory:
        result["topology"] = topology
    result["plan_identity"] = canonical_identity(result).uri
    return (
        result,
        {path: row for path, row in observations.items() if path not in declared},
        {path: data for path, data in contents.items() if path not in declared},
    )

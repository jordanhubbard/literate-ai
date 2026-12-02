"""The content owner's predecessor-bound reader (PROJECT-LAYOUT-001 S6, §5.2).

``PredecessorUpdateObservation`` implements the existing
``FilesystemProjectUpdateAdapter(_observation=)`` reader protocol over the
namespace an ISSUED ``PlannedPredecessor`` chain will produce, without any
write, copy or scratch tree:

- the planned framework subtree (``litai/``) comes from ONE capture by the
  shared capture owner (``observe_project_layout(predecessor=)``), which
  proves the chain current, its sources bound and its destinations absent;
- a coordinate outside that subtree is answered from the chain itself
  (created -> planned bytes; removed -> absent) or, when no link touches it,
  by a bounded direct live read whose native stamp is bound and re-proved;
- every read re-proves the root's native custody and the planned framework
  directory's absence; ``close`` re-proves the whole chain (the issuing
  owners' own inputs) and every bound live stamp.

It grants nothing: a plan made through it is marked prospective, and the
content mutator refuses it (S6 constraint 2). Owner-planning gaps refuse with
``project.update_predecessor_unsupported`` instead of a live probe that would
answer for the legacy namespace.
"""

from __future__ import annotations

import json
import os
import stat
from pathlib import Path, PurePosixPath

from literate_ai._filesystem import stat_is_link_or_reparse
from literate_ai.adapters.initialized_records import (
    _MAXIMUM_UPDATE_INPUT_BYTES,
    ProjectUpdateError,
)

_LIVE_STAMP = ("st_dev", "st_ino", "st_mode", "st_size", "st_mtime_ns", "st_ctime_ns")
# ONE shared bound on every live node this reader opens, lists or stat's
# (distinct nodes, charged once, BEFORE the I/O; G3 ``framework_read_budget``
# semantics). Re-proving an already charged node at close is not a new node.
_MAX_LIVE_NODES = 4096


def _unsupported(message: str):
    raise ProjectUpdateError("project.update_predecessor_unsupported", message)


def _changed(message: str):
    raise ProjectUpdateError("project.update_local_changed", message)


def _stamp(node) -> tuple:
    return tuple(getattr(node, name) for name in _LIVE_STAMP)


class PredecessorUpdateObservation:
    """Read the content owner's inputs as the predecessor chain plans them."""

    def __init__(self, predecessor):
        from literate_ai.adapters.exclusive_directory import directory_node
        from literate_ai.adapters.project_layout_planning import (
            observe_project_layout,
            require_observation_predecessor,
        )
        from literate_ai.adapters.project_layout_predecessor import (
            require_original_predecessor,
        )

        require_original_predecessor(predecessor)
        self._predecessor = predecessor
        self.root = Path(predecessor.root)
        self._snapshot = predecessor.snapshot
        self._context = predecessor.context
        if self._context.root != self.root or self._snapshot.root != self.root:
            _unsupported("predecessor context belongs to another project root")
        prefix = self._context.framework_root.relative_to(self.root).as_posix()
        if prefix in {".", ""}:
            _unsupported("predecessor does not plan a contained framework root")
        self._prefix = prefix
        if tuple(directory_node(self.root)) != tuple(predecessor.root_node):
            _changed("project root custody changed before content planning")
        # PARTIAL continuation (design §4.2): under the metadata owner's
        # APPLIED link the framework directory is NATIVE, never planned. Its
        # native node is taken ONCE through that link's token (which
        # re-proves the completed journal custody current first) and every
        # read re-proves it is still that node; ``close`` re-proves the whole
        # chain. Under a prospective chain it must stay ABSENT, as before.
        from literate_ai.adapters.project_layout_predecessor import (
            applied_root,
            planned_directory_token,
            predecessor_retained_shared,
        )

        self._native = None
        if prefix in predecessor_retained_shared(predecessor):
            # §7.3 A5 (protecting root ONLY): the framework directory is a
            # RETAINED Q-ancestor, neither planned-absent nor the applied
            # link's native node. The retained token re-validates its Q row,
            # every Q row and the child-set rule live; the layout capture
            # below hides ONLY exact Q rows (A4) and keeps the chain's planned
            # rows, so every read inside it answers the planned namespace.
            # Each read re-proves the live node is still the Q node; ``close``
            # re-proves the whole chain (P_meta re-validates Q). Empty
            # elsewhere: no change.
            token = planned_directory_token(predecessor, prefix, retained=True)
            if type(token) is not dict or "retained" not in token:
                _unsupported("retained framework token is not the Q node token")
            self._native = tuple(token["node"])
        if applied_root(predecessor) is not None:
            token = planned_directory_token(predecessor, prefix)
            if type(token) is not list:
                _unsupported("applied predecessor framework token is not native")
            self._native = tuple(token)
        observed = observe_project_layout(self.root, predecessor=predecessor)
        if require_observation_predecessor(observed) is not predecessor:
            _unsupported("observation is not bound to this predecessor")
        self._observed = observed
        rows = dict(observed.observations)
        self._rows = rows
        self._contents = dict(observed.contents)
        self._live: dict[str, tuple] = {}
        self._charged: set[str] = set()
        self._listings: dict[str, tuple | None] = {}
        # Canonical existence/alias facts this reader answered from live disk;
        # every one is re-proved at close.
        self._facts: dict[tuple[str, str], bool] = {}
        self._json: set[tuple[str, int]] = set()

    # -- protocol helpers -------------------------------------------------

    def planned_context(self):
        """The predecessor's OWN planned context (never rediscovered live)."""
        return self._context

    def _inside(self, relative: str) -> bool:
        return relative == self._prefix or relative.startswith(self._prefix + "/")

    def _require_custody(self) -> None:
        from literate_ai.adapters.exclusive_directory import directory_node

        if tuple(directory_node(self.root)) != tuple(self._predecessor.root_node):
            _changed("project root custody changed during content planning")
        if self._native is not None:
            from literate_ai._filesystem import stat_identity_value

            try:
                live = tuple(
                    stat_identity_value(value)
                    for value in directory_node(self.root / self._prefix)
                )
            except (OSError, ValueError):
                live = None
            if live != self._native:
                _changed("native framework directory changed during content planning")
            return
        if os.path.lexists(self.root / self._prefix):
            _changed("planned framework directory appeared during content planning")

    def _relative(self, value) -> str:
        from literate_ai.contracts.paths import canonical_relative_posix_path

        if isinstance(value, Path):
            if not value.is_absolute():
                value = self.root / value
            try:
                value = value.relative_to(self.root).as_posix()
            except ValueError:
                _unsupported("content input lies outside the planned project")
        relative = canonical_relative_posix_path(
            value, label="content input"
        ).as_posix()
        if relative.split("/", 1)[0] == ".git":
            _unsupported("content input names Git administration")
        return relative

    def _chain(self, relative: str):
        """``("created", bytes|None)``, ``("removed", None)`` or None (untouched)."""
        link = self._predecessor
        while link is not None:
            if relative in link.created:
                if link.created[relative]["kind"] != "file":
                    return "directory", None
                return "created", link.contents[relative]
            if relative in link.removed:
                return "removed", None
            if relative in link.renamed or any(
                row["source"] == relative for row in link.renamed.values()
            ):
                _unsupported(f"renamed predecessor coordinate: {relative}")
            link = link.previous
        return None

    def _charge(self, relative: str) -> None:
        """Charge one live node to the shared bound before touching it."""
        if relative in self._charged:
            return
        # The operation's SHARED G3 ledger first (design §9): the same node
        # charged once there, before the I/O; an exhausted ledger refuses
        # before this reader records or touches it. The content owner plans
        # inside ``framework_read_budget`` (content step ``plan_after``).
        from literate_ai.adapters.project_layout_framework_observation import (
            _OPERATION,
            _charge_framework_read,
        )

        state = _OPERATION.get()
        if state is not None:
            _charge_framework_read(state, Path(self.root), relative)
        if len(self._charged) >= _MAX_LIVE_NODES:
            _unsupported(
                f"content planning exceeds its shared live read bound of "
                f"{_MAX_LIVE_NODES} nodes (stopped at {relative})"
            )
        self._charged.add(relative)

    def _live_read(self, relative: str) -> bytes | None:
        from literate_ai.adapters.initialized_records import _project_path

        self._charge(relative)
        path = _project_path(self.root, relative)
        try:
            before = path.lstat()
        except FileNotFoundError:
            stamp, content = None, None
        else:
            if (
                stat_is_link_or_reparse(before)
                or not stat.S_ISREG(before.st_mode)
                or before.st_nlink != 1
            ):
                raise ProjectUpdateError(
                    "project.update_path_unsafe",
                    f"content input is not a direct regular file: {relative}",
                )
            if before.st_size > _MAXIMUM_UPDATE_INPUT_BYTES:
                raise ProjectUpdateError(
                    "project.update_file_oversized",
                    f"content input exceeds the size limit: {relative}",
                )
            # Core's safe open (``project_layout_filesystem._read``): a node
            # substituted between the lstat and the open (a FIFO or device)
            # never blocks the opener; the descriptor must be a regular file
            # whose stamp (node included) equals the observed one.
            flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
            flags |= getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0)
            flags |= getattr(os, "O_BINARY", 0)
            descriptor = os.open(path, flags)
            try:
                opened = os.fstat(descriptor)
                if not stat.S_ISREG(opened.st_mode) or _stamp(opened) != _stamp(before):
                    _changed(f"content input changed while opened: {relative}")
                if hasattr(os, "set_blocking"):
                    os.set_blocking(descriptor, True)
                # Unbuffered, exact requests (G3-A discipline, as core's
                # readers): no read(2) asks beyond the observed size, then ONE
                # one-byte growth probe.
                limit = min(before.st_size, _MAXIMUM_UPDATE_INPUT_BYTES)
                chunks, seen = [], 0
                while seen < limit:
                    chunk = os.read(descriptor, min(1024 * 1024, limit - seen))
                    if not chunk:
                        break
                    chunks.append(chunk)
                    seen += len(chunk)
                if seen == limit and os.read(descriptor, 1):
                    _changed(f"content input grew while read: {relative}")
                content = b"".join(chunks)
            finally:
                os.close(descriptor)
            stamp = _stamp(before)
            if _stamp(path.lstat()) != stamp or len(content) != before.st_size:
                _changed(f"content input changed while read: {relative}")
        bound = self._live.get(relative)
        if bound is not None and bound != (stamp, content):
            _changed(f"content input changed during planning: {relative}")
        self._live[relative] = (stamp, content)
        return content

    # -- the FilesystemProjectUpdateAdapter reader protocol ----------------

    def read(self, relative, *, optional=False):
        relative = self._relative(relative)
        self._require_custody()
        if self._inside(relative):
            row = self._rows.get(relative)
            if row is not None and row.get("kind") != "file":
                raise ProjectUpdateError(
                    "project.update_path_unsafe",
                    f"planned content input is not a regular file: {relative}",
                )
            content = self._contents.get(relative)
            if row is not None and content is None:
                _unsupported(f"planned content input has no captured bytes: {relative}")
        else:
            fact = self._chain(relative)
            if fact is None:
                content = self._live_read(relative)
            elif fact[0] == "directory":
                raise ProjectUpdateError(
                    "project.update_path_unsafe",
                    f"planned content input is a directory: {relative}",
                )
            else:
                content = fact[1]
        if content is None and not optional:
            raise ProjectUpdateError(
                "project.update_file_unreadable",
                f"planned content input is absent: {relative}",
            )
        return content

    def json_value(self, content, label):
        if len(content) > _MAXIMUM_UPDATE_INPUT_BYTES:
            raise ProjectUpdateError(
                "project.update_evidence_oversized", f"{label} exceeds its bound"
            )
        return json.loads(content)

    def project(self, selected):
        from literate_ai.projects import LoadedProject, ProjectError

        selected = Path(selected)
        if not selected.is_absolute() or os.path.abspath(selected) != str(self.root):
            raise ProjectError(
                "project.not_found", "planning must select the exact planned project"
            )
        self._require_custody()
        return LoadedProject(
            self.root, self._snapshot.definition, _snapshot=self._snapshot
        )

    def bases(self):
        from literate_ai.adapters.update_merge import CHECKPOINT, UpdateBases

        coordinate = self._context.framework_path(CHECKPOINT)
        content = self.read(coordinate.relative_to(self.root).as_posix(), optional=True)
        return UpdateBases.from_observed(
            self.root, content, maximum_entries=8192, context=self._context
        )

    def paths_beneath(self, directory):
        relative = self._relative(Path(directory))
        self._require_custody()
        if self._inside(relative):
            names = {
                name
                for name in self._rows
                if self._rows[name].get("kind") == "file"
                and (name == relative or name.startswith(relative + "/"))
            }
        else:
            names = set(self._live_listing(relative))
            link = self._predecessor
            produced, gone = set(), set()
            while link is not None:
                for name, row in link.created.items():
                    if row["kind"] == "file" and name not in gone:
                        produced.add(name)
                gone.update(name for name in link.removed if name not in produced)
                if link.renamed:
                    _unsupported("renamed predecessor coordinates are not planned")
                link = link.previous
            names = (names - gone) | {
                name for name in produced if name.startswith(relative + "/")
            }
        return tuple(self.root / name for name in sorted(names))

    def direct_files(self, directory) -> tuple[Path, ...]:
        """Direct regular-file children of ``directory`` in the planned
        namespace (``Path.glob`` of a direct pattern), without walking the
        subtree: one bounded listing, bound for close."""
        relative = self._relative(Path(directory))
        self._require_custody()
        if self._inside(relative):
            names = {
                name
                for name, row in self._rows.items()
                if row.get("kind") == "file" and name.rsplit("/", 1)[0] == relative
            }
        else:
            names = set(self._live_listing(relative, recursive=False))
            link = self._predecessor
            produced, gone = set(), set()
            while link is not None:
                for name, row in link.created.items():
                    if row["kind"] == "file" and name not in gone:
                        produced.add(name)
                gone.update(name for name in link.removed if name not in produced)
                if link.renamed:
                    _unsupported("renamed predecessor coordinates are not planned")
                link = link.previous
            names = (names - gone) | {
                name for name in produced if name.rsplit("/", 1)[0] == relative
            }
        return tuple(self.root / name for name in sorted(names))

    def _live_listing(self, relative: str, *, recursive=True) -> tuple[str, ...]:
        """A bounded native walk; every directory listing is bound for close."""
        from literate_ai.adapters.initialized_records import _project_path

        found: list[str] = []
        pending = [relative]
        while pending:
            current = pending.pop()
            self._charge(current)
            path = _project_path(self.root, current)
            try:
                node = path.lstat()
            except FileNotFoundError:
                if self._listings.get(current, None) is not None:
                    _changed(f"catalog directory vanished during planning: {current}")
                self._listings[current] = None
                continue
            if stat_is_link_or_reparse(node) or not stat.S_ISDIR(node.st_mode):
                raise ProjectUpdateError(
                    "project.update_path_unsafe",
                    f"catalog root is not a direct directory: {current}",
                )
            entries = []
            with os.scandir(path) as listing:
                for entry in listing:
                    entries.append(entry.name)
                    child = f"{current}/{entry.name}"
                    self._charge(child)
                    item = entry.stat(follow_symlinks=False)
                    if stat_is_link_or_reparse(item):
                        raise ProjectUpdateError(
                            "project.update_path_unsafe",
                            f"catalog member is a link: {child}",
                        )
                    if stat.S_ISDIR(item.st_mode):
                        if recursive:
                            pending.append(child)
                    elif stat.S_ISREG(item.st_mode):
                        found.append(child)
            listing_fact = (_stamp(node), tuple(sorted(entries)))
            if current in self._listings and self._listings[current] != listing_fact:
                _changed(f"catalog directory changed during planning: {current}")
            self._listings[current] = listing_fact
        return tuple(found)

    def component_paths(self, directory):
        return tuple(
            path
            for path in self.paths_beneath(directory)
            if path.name == "component.md"
        )

    def skill_sources(self, project):
        from literate_ai.application.agent_skill_catalog import AgentSkillCatalog

        documents = {}
        for directory in project.roots("skill"):
            for path in self.paths_beneath(directory):
                name = path.relative_to(self.root).as_posix()
                documents[PurePosixPath(name)] = self.read(name)
        name = self._relative(project.agent_skill)
        documents[PurePosixPath(name)] = self.read(name)
        return {
            str(path): documents[path]
            for path in AgentSkillCatalog.manifest_paths_from_documents(documents)
        }

    def template_text(self, relative):
        from literate_ai.adapters.project_initialization import _template_text

        return _template_text(relative)

    def reserve_merge(self, base, ours, theirs):
        return _MAXIMUM_UPDATE_INPUT_BYTES

    def _exists(self, relative: str) -> bool:
        """Whether ``relative`` exists in the PLANNED namespace (any kind)."""
        relative = self._relative(relative)
        if self._inside(relative):
            return relative in self._rows or any(
                name.startswith(relative + "/") for name in self._rows
            )
        fact = self._chain(relative)
        if fact is not None:
            return fact[0] != "removed"
        self._charge(relative)
        return self._fact("exists", relative)

    def node_kind(self, relative) -> str | None:
        """The node kind at ``relative`` in the PLANNED namespace.

        ``"file"`` (direct regular, single link), ``"directory"``, ``"link"``
        (link or reparse point), ``"other"`` or None (absent). Inside the
        planned framework subtree it is answered by the one capture; outside
        it by the chain (created/removed, including a removed ancestor), else
        by ONE live ``lstat`` charged before the I/O and bound as a canonical
        fact re-proved at ``close``."""
        relative = self._relative(relative)
        self._require_custody()
        if self._inside(relative):
            row = self._rows.get(relative)
            if row is not None:
                kind = row.get("kind")
                return (
                    "file"
                    if kind == "file"
                    else ("directory" if kind in {"directory", "dir"} else "other")
                )
            if relative == self._prefix or any(
                name.startswith(relative + "/") for name in self._rows
            ):
                return "directory"
            return None
        fact = self._chain(relative)
        if fact is not None:
            return {"created": "file", "directory": "directory"}.get(fact[0])
        parts = relative.split("/")
        for index in range(1, len(parts)):
            above = self._chain("/".join(parts[:index]))
            if above is not None and above[0] == "removed":
                return None
        if self._produced_beneath(relative):
            return "directory"
        self._charge(relative)
        return self._fact("kind", relative)

    def _produced_beneath(self, relative: str) -> bool:
        link = self._predecessor
        while link is not None:
            if any(name.startswith(relative + "/") for name in link.created):
                return True
            link = link.previous
        return False

    def _produced_only(self, relative: str) -> bool:
        """A directory that exists only because the chain creates beneath it."""
        if not self._produced_beneath(relative):
            return False
        self._charge(relative)
        return self._fact("exists", relative) is False and self._produced_beneath(
            relative
        )

    def is_planned_file(self, relative) -> bool:
        return self.node_kind(relative) == "file"

    def is_planned_directory(self, relative) -> bool:
        """A direct directory whose every ancestor is a direct directory."""
        relative = self._relative(relative)
        parts = relative.split("/")
        return all(
            self.node_kind("/".join(parts[:index])) == "directory"
            for index in range(1, len(parts) + 1)
        )

    def retained_view(self):
        """The retained-layout readers' observation protocol over the PLANNED
        namespace (framework-relative ``read``, root-relative
        ``read_coordinate``, the predecessor's own snapshot/context pair)."""
        return _RetainedPlannedView(self)

    def _fact(self, kind: str, relative: str):
        """Answer (and bind) one live existence, kind or alias fact."""
        if kind == "exists":
            value = os.path.lexists(self.root / relative)
        elif kind == "kind":
            try:
                node = os.lstat(self.root / relative)
            except FileNotFoundError:
                value = None
            else:
                if stat_is_link_or_reparse(node):
                    value = "link"
                elif stat.S_ISDIR(node.st_mode):
                    value = "directory"
                elif stat.S_ISREG(node.st_mode) and node.st_nlink == 1:
                    value = "file"
                else:
                    value = "other"
        else:
            from literate_ai.adapters.retained_layout import (
                original_source_occupies_coordinate,
            )

            value = original_source_occupies_coordinate(self.root, relative)
        key = (kind, relative)
        if key in self._facts and self._facts[key] != value:
            _changed(f"content input {kind} fact changed during planning: {relative}")
        self._facts[key] = value
        return value

    def _framework_read(self, relative: str) -> bytes | None:
        return self.read(f"{self._prefix}/{relative}", optional=True)

    def catalog_coordinates(self) -> dict[str, str]:
        """``contained_catalog_coordinates`` for the PLANNED project.

        The same decisions as ``projects._contained_catalog_coordinates``,
        each read answered by the planned namespace: the planned manifest's
        roots, the planned import provenance parsed by the import owner's own
        parser, the planned initialization pair, and planned existence of every
        old-root coordinate (a removed source is absent; a live untouched one
        is checked live and charged).
        """
        from literate_ai.adapters.catalog_import import (
            CatalogImportError,
            _parse_provenance,
        )
        from literate_ai.adapters.initialized_records import _parse_contract_bytes
        from literate_ai.contracts import (
            CatalogImportsFile,
            ProjectInitializationBaseline,
            ProjectInitializationOrigin,
        )
        from literate_ai.projects import (
            CATALOG_PLACEMENT_ROOTS,
            ProjectError,
            catalog_placement_root,
        )

        definition = self._snapshot.definition
        if definition.framework_directory != self._prefix:
            _unsupported("planned manifest names another framework directory")

        def names():
            for kind, primary in CATALOG_PLACEMENT_ROOTS.items():
                for name in (primary, "samples") if kind == "component" else (primary,):
                    yield kind, name

        enabled = {
            name
            for kind, name in names()
            if f"litai/{name}" in getattr(definition, f"{kind}_roots")
        }
        if not enabled:
            return {}
        origin_bytes = self._framework_read(".literate/initialization-origin.json")
        imports_bytes = self._framework_read(CatalogImportsFile.PATH)
        for relative, content in (
            (".literate/initialization-origin.json", origin_bytes),
            (CatalogImportsFile.PATH, imports_bytes),
        ):
            if content is None and self._exists(relative):
                raise ProjectError(
                    "catalog.provenance_missing",
                    "catalog provenance is absent from its declared location",
                )
        imports = None
        if imports_bytes is not None:
            try:
                imports = _parse_provenance(
                    (origin_bytes, imports_bytes), contained=True
                )[1]
            except CatalogImportError as exc:
                raise ProjectError(exc.code, str(exc)) from exc
        imported_paths = (
            {row.path for entry in imports.imports for row in entry.files}
            if imports is not None
            else set()
        )
        mixed = {
            name
            for kind, name in names()
            if name in enabled and name in getattr(definition, f"{kind}_roots")
        }
        coordinates: dict[str, str] = {}
        baseline_bytes = self._framework_read(".literate/initialization-baseline.json")
        if mixed and baseline_bytes is not None:
            if origin_bytes is None:
                raise ProjectError(
                    "project.skill_placement_conflict",
                    "initialized catalog evidence disappeared during coordinate read",
                )
            origin = _parse_contract_bytes(
                origin_bytes,
                ".literate/initialization-origin.json",
                ProjectInitializationOrigin,
            )
            baseline = _parse_contract_bytes(
                baseline_bytes,
                ".literate/initialization-baseline.json",
                ProjectInitializationBaseline,
            )
            if baseline.origin_identity != origin.identity:
                raise ProjectError(
                    "project.skill_placement_conflict",
                    "initialized catalog origin and baseline differ",
                )
            for item in baseline.files:
                if item.path in imported_paths or not item.path.startswith("litai/"):
                    continue
                logical = item.path.removeprefix("litai/")
                if logical.split("/", 1)[0] not in mixed:
                    continue
                if logical in coordinates or self._exists(logical):
                    raise ProjectError(
                        "project.skill_placement_conflict",
                        f"old-root or duplicate initialized catalog file: {logical}",
                    )
                coordinates[logical] = item.path
        if imports is None:
            if coordinates or all(
                name not in getattr(definition, f"{kind}_roots")
                for kind, name in names()
                if name in enabled
            ):
                return coordinates
            raise ProjectError(
                "project.skill_placement_missing",
                "contained Skill import authority is absent",
            )
        for entry in imports.imports:
            touched = {
                catalog_placement_root(entry.kind, row.path)
                for row in entry.files
                if row.path.startswith("litai/")
            }
            if not touched.intersection(enabled):
                continue
            if len(touched) != 1:
                raise ProjectError(
                    "project.skill_placement_conflict",
                    f"catalog has multiple placement roots: {entry.name}",
                )
            name = next(iter(touched))
            prefix = f"litai/{name}/{entry.name}"
            if any(
                row.path != prefix and not row.path.startswith(prefix + "/")
                for row in entry.files
            ):
                raise ProjectError(
                    "project.skill_placement_conflict",
                    f"catalog has mixed import ownership: {entry.name}",
                )
            for item in entry.files:
                logical = item.path.removeprefix("litai/")
                if logical in coordinates or self._exists(logical):
                    raise ProjectError(
                        "project.skill_placement_conflict",
                        "old-root or duplicate catalog file shadows authority: "
                        + logical,
                    )
                coordinates[logical] = item.path
        return coordinates

    def catalog_path(self, uri: str, kind: str) -> Path:
        """``configured_catalog_path(root, root, uri, kind=)`` for the planned
        project: the same decisions over the planned coordinates."""
        from literate_ai.projects import ProjectError

        configured = self.root / uri
        if (
            kind
            not in {
                "specification-to-source-skill",
                "agent-skill",
                "source-to-specification-skill",
                "workflow",
                "routing-policy",
            }
            or Path(uri).is_absolute()
        ):
            return configured
        old = Path(os.path.abspath(configured))
        if not old.is_relative_to(self.root):
            return configured
        relative = old.relative_to(self.root).as_posix()
        if not relative.startswith(
            ("skills/", "litai/skills/", "workflows/", "routing/")
        ):
            return configured
        coordinates = self.catalog_coordinates()
        # base == boundary: the "./flavor.md" sibling rule never applies here.
        destination = coordinates.get(relative)
        if destination is None:
            root_name = relative.split("/", 1)[0]
            field = {
                "skills": "skill_roots",
                "workflows": "workflow_roots",
                "routing": "routing_roots",
            }.get(root_name)
            if field is not None:
                declared = getattr(self._snapshot.definition, field)
                if f"litai/{root_name}" in declared and root_name not in declared:
                    if self._occupied(relative):
                        raise ProjectError(
                            "project.skill_placement_conflict",
                            "old-root source shadows an explicitly contained "
                            "catalog reference",
                        )
                    destination = f"litai/{relative}"
            if destination is None:
                return configured
        if not self._inside(destination):
            _unsupported(f"placed catalog selector leaves the planned root: {uri}")
        return self.root / destination

    def _planned_names(self, directory: str) -> set[str]:
        """Direct child names of ``directory`` ("" = root) in the PLANNED
        namespace: the capture inside the framework subtree; outside it ONE
        bounded live listing (bound for close) adjusted by the chain's
        created and removed coordinates."""
        prefix = directory + "/" if directory else ""

        def child(name):
            if not name.startswith(prefix):
                return None
            rest = name[len(prefix) :]
            return rest.split("/", 1)[0] if rest else None

        if directory and self._inside(directory):
            return {c for c in map(child, self._rows) if c is not None}
        names = set()
        if directory == "":
            names.update(
                entry for entry in self._root_listing() if entry != self._prefix
            )
            names.add(self._prefix)
        else:
            kind = self.node_kind(directory)
            if kind != "directory":
                return set()
            if self._chain(directory) is None and not self._produced_only(directory):
                self._live_listing(directory, recursive=False)
                fact = self._listings.get(directory)
                if fact is not None:
                    names.update(fact[1])
        link, produced, gone = self._predecessor, set(), set()
        while link is not None:
            for name in link.created:
                if name not in gone:
                    produced.add(name)
            gone.update(name for name in link.removed if name not in produced)
            link = link.previous
        names -= {c for c in map(child, gone) if c is not None and prefix + c in gone}
        names |= {c for c in map(child, produced) if c is not None}
        return names

    def _root_listing(self) -> tuple[str, ...]:
        fact = self._listings.get(".")
        if fact is None:
            self._charge(".")
            node = os.lstat(self.root)
            entries = tuple(sorted(os.listdir(self.root)))
            self._listings["."] = (_stamp(node), entries)
            fact = self._listings["."]
        return fact[1]

    def _occupied(self, relative: str) -> bool:
        """``original_source_occupies_coordinate`` in the PLANNED namespace:
        the same per-component portable-alias decision over planned names."""
        import unicodedata

        from literate_ai.contracts.paths import canonical_relative_posix_path

        parts = canonical_relative_posix_path(
            relative, label="framework authority reservation"
        ).parts
        current = ""
        for index, part in enumerate(parts):
            alias = unicodedata.normalize("NFC", part.casefold())
            matches = [
                name
                for name in self._planned_names(current)
                if unicodedata.normalize("NFC", name.casefold()) == alias
            ]
            if not matches:
                return False
            if len(matches) != 1 or matches[0] != part:
                return True
            current = part if not current else f"{current}/{part}"
            if index == len(parts) - 1:
                return True
            if self.node_kind(current) != "directory":
                return True
        return False

    # -- closing boundary ----------------------------------------------------

    def close(self) -> None:
        """Re-prove the chain (issuing owners' inputs) and every bound read."""
        self._predecessor.require_current()
        self._require_custody()
        for relative in sorted(self._listings):
            if relative == ".":
                bound = self._listings["."]
                if (
                    _stamp(os.lstat(self.root)),
                    tuple(sorted(os.listdir(self.root))),
                ) != bound:
                    _changed("project root listing changed during planning")
                continue
            # Every walked directory holds its own listing fact.
            self._live_listing(relative, recursive=False)
        for kind, relative in sorted(self._facts):
            self._fact(kind, relative)
        for relative, bound in sorted(self._live.items()):
            if self._live_read(relative) is None and bound[0] is not None:
                _changed(f"content input disappeared during planning: {relative}")


class _RetainedPlannedView:
    """``retained_layout``/``retained_scaffold_coordinates`` reader protocol
    answered by one ``PredecessorUpdateObservation``; it grants nothing and
    shares that reader's bound, facts and closing re-proof."""

    __slots__ = ("_observation",)

    def __init__(self, observation):
        self._observation = observation

    @property
    def root(self):
        return self._observation.root

    def project_context(self):
        observation = self._observation
        return observation._snapshot, observation._context

    def read(self, relative, *, optional=False):
        observation = self._observation
        return observation.read(f"{observation._prefix}/{relative}", optional=optional)

    def read_coordinate(self, relative, *, optional=False):
        return self._observation.read(relative, optional=optional)

    def json_value(self, content, label):
        return self._observation.json_value(content, label)

    def paths_beneath(self, directory):
        return self._observation.paths_beneath(directory)


__all__ = ["PredecessorUpdateObservation"]

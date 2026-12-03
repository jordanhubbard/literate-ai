"""Read-only containment decisions for older initialized projects.

This is a consumer of producer provenance, not a migration writer. Historical
membership and matching bytes describe provenance; neither grants move authority.
"""

from __future__ import annotations

import hashlib
import json
import os
import stat
import unicodedata
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType
from typing import Any

from literate_ai._filesystem import (
    cross_api_ctime_ns,
    require_safe_directory,
    stat_is_link_or_reparse,
)
from literate_ai.adapters.builders._process import run_bounded_process
from literate_ai.adapters.project_layout_held_controls import held_read
from literate_ai.adapters.project_layout_observation import observed as _owner
from literate_ai.adapters.project_layout_observation import observed_call as _owner_call
from literate_ai.adapters.update_merge import UpdateBases
from literate_ai.contracts import (
    CatalogImportsFile,
    ContentIdentity,
    ProjectInitializationBaseline,
    ProjectInitializationOrigin,
    canonical_identity,
)
from literate_ai.contracts.catalog_imports import CATALOG_IMPORTS_SCHEMA
from literate_ai.contracts.paths import canonical_relative_posix_path
from literate_ai.projects import ProjectConfigurationStore

PLAN_SCHEMA = "literate-ai/project-layout-plan@1"
_MAX_ENTRIES = 8192
_MAX_FILE_BYTES = 16 * 1024 * 1024
_MAX_TOTAL_BYTES = 64 * 1024 * 1024
_ROOT_ADAPTERS = frozenset(
    {"AGENTS.md", "CLAUDE.md", ".cursor/rules/literate-ai.mdc", "agents/openai.yaml"}
)
_SHARED = _ROOT_ADAPTERS | {".gitignore", "CHANGELOG.md", "README.md", "Makefile"}
_ROOT_FIELDS = (
    "component_roots",
    "flavor_roots",
    "skill_roots",
    "workflow_roots",
    "routing_roots",
    "mcp_roots",
    "documentation_roots",
)
_PRODUCERS = {
    "initialization-origin.json": "initialization",
    "initialization-baseline.json": "initialization",
    "imports.json": "catalog import",
    "update-bases.json": "template/catalog update",
    "repository-parent.json": "repository lineage",
    "repository-lineage.json": "repository lineage",
    "conversion-authority.json": "conversion authority",
    "harness-inventory.json": "native harness inventory",
    "legacy-harness-baseline.json": "native harness baseline",
    "legacy-wrapper-parity.json": "retained parity",
    "legacy-lift-shift.json": "retained layout",
}
# Producer records that only conversion writes. Their absence, together with an
# origin/baseline pair that binds each other, is the generated partition; their
# partial presence is neither profile and stays blocked.
_CONVERSION_RECORDS = frozenset(
    {
        "conversion-authority.json",
        "harness-inventory.json",
        "legacy-harness-baseline.json",
        "legacy-wrapper-parity.json",
        "legacy-lift-shift.json",
    }
)

# Coordinates only the converting initializer records in its baseline. Any of
# them in the origin-bound initialization baseline is positive converted
# provenance, whatever later happened to the live conversion records.
CONVERSION_INITIALIZED = frozenset(
    {
        *(".literate/" + name for name in _CONVERSION_RECORDS),
        "litai.harness.mk",
        "components/legacy-project-wrapper/component.md",
        "flavors/legacy-project-shim/flavor.md",
        "skills/specification-to-source/legacy-project-shim/SKILL.md",
        "workflows/legacy-adoption/workflow.md",
        "routing/legacy-adoption.json",
    }
)

# Legacy-root framework locations (design §3.1, §3.2). These are observation
# scopes and audit coordinates only; membership never authorizes an effect.
LEGACY_FRAMEWORK_FILES = (
    "SKILL.md",
    "literate.project.json",
    "literate.release.json",
    "literate.test.example.json",
    "literate.workers.example.json",
    "literate.test.json",
    "literate.workers.json",
    "literate.worker-observations.json",
    "litai.harness.mk",
    "scripts/bootstrap_litai.py",
    "scripts/_bootstrap_processes.py",
    ".literate.project.json.write.lock",
)
LEGACY_FRAMEWORK_DIRECTORIES = (".literate", "verification")
# Owned runtime/output roots are censused as whole nodes and never read: their
# owners move or retire them (§3.2 rows 22-26).
LEGACY_OUTPUT_SCOPES = (
    "_build",
    "generated",
    "logs",
    ".codegraph",
    "codegraph.db",
    "codegraph.db-wal",
    "codegraph.db-shm",
    "codegraph.lock",
    "errors.log",
)


# Old lock-coordinate roots (§3.2 row 26). They hold no project content and
# their owners recreate them on demand, so a plan never binds their nodes:
# acquiring the composer's own L2 creates one. They are retired by their lock
# owners and counted by the containment audit.
LEGACY_LOCK_ROOTS = (".litai-locks", ".litai-cache-locks")

# Transient layout coordination at the application root. It is created by its
# owners during apply (the lease lock and the project-scoped journal of §4.3),
# so a name census excludes it; owners validate it by native identity instead.
ROOT_LAYOUT_COORDINATION = (".literate-layout.write.lock", ".literate-layout-migration")


# Writer coordination the metadata owner reserves at the old root (L2-L4 of
# design §8). Its owners create it on demand, so it is not application name
# custody; each owner validates it by native identity.
ROOT_LOCK_COORDINATION = (
    ".litai-locks",
    ".literate.project.json.write.lock",
    ".literate/conversion-authority.lock",
    ".literate/repository-lineage.lock",
)


def census_excluded(directory: str, name: str) -> bool:
    """Return whether a parent census excludes this transient coordinate."""
    path = name if directory == "." else f"{directory}/{name}"
    return path in ROOT_LOCK_COORDINATION or (
        directory == "." and name in ROOT_LAYOUT_COORDINATION
    )


def census_identity(names) -> str:
    return (
        "sha256:" + hashlib.sha256("\0".join(sorted(names)).encode("utf-8")).hexdigest()
    )


def legacy_framework_scopes(
    definition,
    *,
    provenance: frozenset[str] = frozenset(),
    application_subtrees: tuple[str, ...] = (),
) -> tuple[tuple[str, ...], tuple[str, ...]]:
    """Return (scopes, opaque scopes) for a legacy root observation (G3).

    Scopes are the finite framework locations, the declared catalog roots, the
    shared root integrations and the ``litai`` target. A documentation root
    may mix product and framework documents, so only its members with
    recorded framework provenance are scoped; the rest is visible only by
    name in its parents' censuses. ``application_subtrees`` (the resolved
    retained implementation) are recorded as whole nodes and never descended.
    Application coordinates outside the scopes are never opened.
    """
    scopes = {
        *LEGACY_FRAMEWORK_FILES,
        *LEGACY_FRAMEWORK_DIRECTORIES,
        *LEGACY_OUTPUT_SCOPES,
        *_SHARED,
        "litai",
        definition.agent_skill,
    }
    documentation = tuple(definition.documentation_roots)
    for field in _ROOT_FIELDS:
        if field != "documentation_roots":
            scopes.update(getattr(definition, field))
    scopes.update(
        path
        for path in provenance
        if any(path.startswith(root + "/") for root in documentation)
    )
    if definition.test_receipt is not None:
        scopes.add(definition.test_receipt)
    for scope in (*scopes, *application_subtrees):
        canonical_relative_posix_path(scope, label="legacy layout scope")
    opaque = tuple(sorted({*LEGACY_OUTPUT_SCOPES, *application_subtrees}))
    return tuple(sorted(scopes)), opaque


@_owner("planning.legacy_provenance")
def _legacy_provenance(
    root: Path, definition
) -> tuple[frozenset[str], str | None, dict[str, dict[str, Any]]]:
    """Read the small producer closure first, to prune the scoped capture.

    Returns every coordinate with recorded framework provenance (baseline,
    update bases, imports) and the retained implementation directory from the
    existing structural resolver. Only ``.literate`` is read here. The third
    value is that read set's exact observation (bytes identity, mode and
    native stamp); the caller binds the main capture to it before using the
    projected scopes (see ``_require_pruning_inputs``).
    """
    observed, contents = _capture(root, selected_scopes=(".literate",))
    baseline = ProjectInitializationBaseline.from_dict(
        _json(contents, ".literate/initialization-baseline.json")
    )
    paths = {row.path for row in baseline.files}
    if ".literate/update-bases.json" in contents:
        bases = UpdateBases.from_observed(
            root, contents[".literate/update-bases.json"], observe_once=True
        )
        for scope in bases.scopes.values():
            paths.update(scope)
    if CatalogImportsFile.PATH in contents:
        imports = CatalogImportsFile.from_dict(_json(contents, CatalogImportsFile.PATH))
        paths.update(row.path for item in imports.imports for row in item.files)
    implementation = None
    if ".literate/legacy-lift-shift.json" in contents:
        from literate_ai.adapters.retained_layout import resolve_structural_layout

        implementation = resolve_structural_layout(
            root, _json(contents, ".literate/legacy-lift-shift.json")
        ).implementation_directory
    for path in paths:
        canonical_relative_posix_path(path, label="recorded provenance")
    return frozenset(paths), implementation, observed


def _require_pruning_inputs(initial: dict, observed: dict) -> None:
    """Bind the main capture to the producer read set that pruned it.

    Every ``.literate`` member must keep its exact kind, mode, native stamp
    (device, inode, size, mtime, ctime, link count) and content identity,
    and no member may appear or disappear. A producer replaced or rewritten
    between the two reads refuses instead of consuming stale scopes.
    """
    current = {
        path: row
        for path, row in observed.items()
        if path == ".literate" or path.startswith(".literate/")
    }
    if current != initial:
        _fail(
            "capture_changed",
            "producer records changed between scope pruning and capture",
        )


class ProjectLayoutPlanError(ValueError):
    def __init__(self, suffix: str, message: str) -> None:
        self.code = "project.layout." + suffix
        self.message = message
        super().__init__(message)


def _fail(suffix: str, message: str) -> None:
    raise ProjectLayoutPlanError(suffix, message)


def _stamp(value: os.stat_result) -> tuple[int, ...]:
    return (
        value.st_dev,
        value.st_ino,
        value.st_mode,
        value.st_size,
        value.st_mtime_ns,
        cross_api_ctime_ns(value),
        value.st_nlink,
    )


def _require_selected_directory(selected: Path) -> None:
    """The selected start's directory custody (one read owner)."""
    require_safe_directory(selected if selected.is_dir() else selected.parent)


_CAPTURE_CHARGE = ContextVar("project_layout_capture_charge", default=None)


@contextmanager
def charged_captures(charge):
    """Charge EVERY node the capture owner scans or stats (including nested
    captures such as chain-currentness re-plans) to ``charge(root, relative)``
    BEFORE the read, while this context is active (the operation's shared read
    budget R). Outside it captures are unchanged.

    Nested contexts COMPOSE, never replace: an inner charge chains to every
    active outer charge, outermost first, so a nested owner's capture still
    charges every enclosing ledger before the read, and an exhausted outer
    ledger refuses the read before the inner one records it."""
    outer = _CAPTURE_CHARGE.get()
    if outer is not None:
        inner = charge

        def charge(root, path):
            outer(root, path)
            inner(root, path)

    token = _CAPTURE_CHARGE.set(charge)
    try:
        yield
    finally:
        _CAPTURE_CHARGE.reset(token)


@_owner("planning.capture")
def _capture(
    root: Path,
    *,
    selected_scopes: tuple[str, ...] | None = None,
    opaque_scopes: tuple[str, ...] = (),
    census: dict[str, tuple[str, ...]] | None = None,
    unread: frozenset[str] = frozenset(),
    predecessor=None,
) -> tuple[dict[str, dict[str, Any]], dict[str, bytes]]:
    """Bound a no-follow observation, including unknown and special members.

    ``predecessor`` (S6): an ISSUED ``PlannedPredecessor``. The live capture
    also covers its bound source coordinates, then the result is turned into
    its prospective view (``project_layout_predecessor.prospective_view``):
    removed/renamed sources must equal their bound native rows, created
    coordinates must be absent live and carry planned bytes and mode, never a
    native binding. Without it this function is unchanged.

    ``opaque_scopes`` are recorded as whole nodes (kind ``opaque``) without
    descending or reading them. ``census`` receives every scanned directory's
    complete, bounded entry-name list, so a scoped observation still proves
    the name custody of each parent it visits (design §9).

    ``unread`` names direct files that are censused (type, links, size, stamp)
    but never opened: a caller's own held Windows byte-range lock files, whose
    locked byte no second handle may read. Their ``identity`` is ``None`` and
    they are absent from the returned contents.
    """
    if predecessor is not None:
        from literate_ai.adapters.project_layout_predecessor import (
            _predecessor_sources,
            prospective_view,
            require_original_predecessor,
        )

        require_original_predecessor(predecessor)
        prospective_scopes = selected_scopes
        if selected_scopes is not None:
            selected_scopes = tuple(
                sorted({*selected_scopes, *_predecessor_sources(predecessor)})
            )
        observations, contents = _capture(
            root,
            selected_scopes=selected_scopes,
            opaque_scopes=opaque_scopes,
            census=census,
            unread=unread,
        )
        prospective_view(predecessor, root, observations, contents, census)
        if prospective_scopes is not None:
            keep = {
                path
                for path in observations
                if any(
                    path == scope
                    or path.startswith(scope + "/")
                    or scope.startswith(path + "/")
                    for scope in prospective_scopes
                )
            }
            observations = {k: v for k, v in observations.items() if k in keep}
            contents = {k: v for k, v in contents.items() if k in keep}
        return observations, contents
    if selected_scopes is not None:
        for scope in selected_scopes:
            canonical_relative_posix_path(scope, label="curated layout scope")

    def selected(relative):
        return selected_scopes is None or any(
            relative == scope
            or relative.startswith(scope + "/")
            or scope.startswith(relative + "/")
            for scope in selected_scopes
        )

    observations: dict[str, dict[str, Any]] = {}
    contents: dict[str, bytes] = {}
    total = 0
    charge = _CAPTURE_CHARGE.get()
    if charge is not None:
        charge(root, ".")
    device = root.lstat().st_dev
    pending = [root]
    while pending:
        directory = pending.pop()
        # int12 (DEV cProfile prof4, first 300 s checkpoint of one S1 plan,
        # instrumented: 778k pathlib ``relative_to`` calls from here, ~70 s
        # inclusive): the directory's root-relative POSIX prefix is computed ONCE
        # per scanned directory; each member's coordinate is that prefix plus
        # its single scandir name (identical string; every read, stat, link,
        # device, alias, bound and stamp check below is unchanged).
        base = "" if directory == root else directory.relative_to(root).as_posix() + "/"
        if charge is not None and directory != root:
            charge(root, base[:-1])
        require_safe_directory(directory)
        if charge is not None and selected_scopes is not None and directory != root:
            # The nested Git-boundary probe is a real read: charged first.
            charge(root, directory.relative_to(root).as_posix() + "/.git")
        if (
            selected_scopes is not None
            and directory != root
            and os.path.lexists(directory / ".git")
        ):
            relative = directory.relative_to(root).as_posix()
            observations[relative]["kind"] = "git-boundary"
            observations[relative]["git_marker_stamp"] = _stamp(
                (directory / ".git").lstat()
            )
            continue
        before = directory.lstat()
        with os.scandir(directory) as entries:
            children = []
            aliases: set[str] = set()
            scanned = 0
            names: list[str] = []
            for entry in entries:
                names.append(entry.name)
                scanned += 1
                if selected_scopes is not None and scanned > _MAX_ENTRIES:
                    _fail("entry_limit", "curated directory census exceeds entry limit")
                if len(observations) + len(children) >= _MAX_ENTRIES:
                    _fail("entry_limit", "containment observation exceeds entry limit")
                alias = unicodedata.normalize("NFC", entry.name.casefold())
                if alias in aliases:
                    _fail("path_alias", "containment paths have a portable alias")
                aliases.add(alias)
                if directory == root and entry.name == ".git":
                    if charge is not None:
                        charge(root, ".git")  # charged before its stat
                    if stat_is_link_or_reparse(entry.stat(follow_symlinks=False)):
                        _fail("path_unsafe", "Git administration is redirected")
                    continue
                relative = base + entry.name
                if selected(relative):
                    children.append(entry.name)
        if census is not None:
            key = "." if directory == root else directory.relative_to(root).as_posix()
            census[key] = tuple(sorted(names))
        for name in sorted(children):
            path = directory / name
            relative = base + name
            canonical_relative_posix_path(relative, label="containment member")
            if charge is not None:
                charge(root, relative)
            named = path.lstat()
            if stat_is_link_or_reparse(named) or named.st_dev != device:
                _fail("path_unsafe", f"containment member is redirected: {relative}")
            record: dict[str, Any] = {
                "kind": "directory" if stat.S_ISDIR(named.st_mode) else "file",
                "mode": stat.S_IMODE(named.st_mode),
                "stamp": _stamp(named),
            }
            if relative in opaque_scopes:
                if not (stat.S_ISDIR(named.st_mode) or stat.S_ISREG(named.st_mode)):
                    _fail("path_unsafe", f"unsupported output topology: {relative}")
                record.update(
                    kind="opaque",
                    node_kind="directory" if stat.S_ISDIR(named.st_mode) else "file",
                    size=None if stat.S_ISDIR(named.st_mode) else named.st_size,
                )
            elif stat.S_ISDIR(named.st_mode):
                pending.append(path)
            elif stat.S_ISREG(named.st_mode) and named.st_nlink == 1:
                if (
                    named.st_size > _MAX_FILE_BYTES
                    or total + named.st_size > _MAX_TOTAL_BYTES
                ):
                    _fail("byte_limit", "containment observation exceeds byte limit")
                if relative in unread:
                    record.update(size=named.st_size, identity=None)
                    observations[relative] = record
                    continue
                if os.name == "nt":
                    # A lock byte this process holds is readable only through
                    # its holder's descriptor (mandatory Windows locks).
                    held = held_read(path)
                    if held is not None:
                        if held[0]["node"][:2] != [named.st_dev, named.st_ino]:
                            _fail(
                                "capture_changed",
                                f"containment member changed: {relative}",
                            )
                        total += len(held[1])
                        contents[relative] = held[1]
                        record.update(size=len(held[1]), identity=held[0]["identity"])
                        observations[relative] = record
                        continue
                fd = os.open(
                    path,
                    os.O_RDONLY
                    | getattr(os, "O_NOFOLLOW", 0)
                    | getattr(os, "O_NONBLOCK", 0)
                    | getattr(os, "O_BINARY", 0),
                )
                try:
                    opened = os.fstat(fd)
                    if not stat.S_ISREG(opened.st_mode) or opened.st_nlink != 1:
                        _fail(
                            "path_unsafe",
                            f"containment member is not direct: {relative}",
                        )
                    # Unbuffered, exact requests (G3-A, c67dd842b): every
                    # read(2) asks for at most what remains of the observed
                    # size (never beyond ``_MAX_FILE_BYTES``), then ONE
                    # one-byte growth probe. A buffered stream would read
                    # ahead past the reservation before refusing.
                    limit = min(named.st_size, _MAX_FILE_BYTES)
                    chunks, seen = [], 0
                    while seen < limit:
                        chunk = os.read(fd, min(1024 * 1024, limit - seen))
                        if not chunk:
                            break
                        chunks.append(chunk)
                        seen += len(chunk)
                    if seen == limit and os.read(fd, 1):
                        _fail(
                            "capture_changed",
                            f"containment member grew while reading: {relative}",
                        )
                    content = b"".join(chunks)
                    after = os.fstat(fd)
                    closing = path.lstat()
                    if (
                        _stamp(opened) != _stamp(after)
                        or _stamp(named) != _stamp(closing)
                        or (
                            opened.st_dev,
                            opened.st_ino,
                            opened.st_size,
                            opened.st_mtime_ns,
                        )
                        != (
                            named.st_dev,
                            named.st_ino,
                            named.st_size,
                            named.st_mtime_ns,
                        )
                        or len(content) != named.st_size
                    ):
                        _fail(
                            "capture_changed", f"containment member changed: {relative}"
                        )
                finally:
                    os.close(fd)
                total += len(content)
                contents[relative] = content
                record.update(
                    size=len(content),
                    identity="sha256:" + hashlib.sha256(content).hexdigest(),
                )
            else:
                _fail("path_unsafe", f"unsupported member topology: {relative}")
            observations[relative] = record
        if _stamp(before) != _stamp(directory.lstat()):
            _fail("capture_changed", "containment directory changed during capture")
    return observations, contents


def _json(contents: dict[str, bytes], relative: str) -> dict[str, Any]:
    if relative not in contents:
        _fail("provenance_missing", f"required producer record is missing: {relative}")
    try:

        def unique(pairs):
            result = {}
            for key, value in pairs:
                if key in result:
                    raise ValueError("duplicate JSON key")
                result[key] = value
            return result

        value = json.loads(contents[relative], object_pairs_hook=unique)
        if not isinstance(value, dict):
            raise ValueError("producer record must be an object")
        return value
    except (ValueError, UnicodeError) as exc:
        raise ProjectLayoutPlanError(
            "provenance_invalid", f"invalid producer record: {relative}"
        ) from exc


@_owner("planning.git_state")
def _git_state(root: Path, *, pathspec: str | None = None) -> dict[str, str] | None:
    # Git itself resolves the applicable worktree. A canonical project may be
    # nested in a larger repository; absence of a local marker is not absence
    # of index authority. Refuse an unreadable/redirected marker, rather than
    # treating failed discovery as an unversioned project.
    marker_found = False
    original_device = root.lstat().st_dev
    for ancestor in (root, *root.parents):
        # The sanitized Git environment below uses its default mount boundary.
        # An ancestor outside that discovery namespace cannot supply authority.
        if ancestor.lstat().st_dev != original_device:
            break
        try:
            marker = (ancestor / ".git").lstat()
        except FileNotFoundError:
            continue
        if stat_is_link_or_reparse(marker) or not (
            stat.S_ISREG(marker.st_mode) or stat.S_ISDIR(marker.st_mode)
        ):
            _fail("git_unavailable", "Git administration is redirected or unsafe")
        marker_found = True
        break
    if not marker_found:
        return None
    environment = {
        key: value for key, value in os.environ.items() if not key.startswith("GIT_")
    }
    environment.update(
        GIT_CONFIG_GLOBAL=os.devnull,
        GIT_CONFIG_NOSYSTEM="1",
        GIT_OPTIONAL_LOCKS="0",
        GIT_ALLOW_PROTOCOL="",
        GIT_NO_LAZY_FETCH="1",
        GIT_NO_REPLACE_OBJECTS="1",
    )
    result = {}
    for label, arguments in (
        ("head", ["rev-parse", "--verify", "HEAD"]),
        (
            "index",
            ["ls-files", "--stage", "-z"]
            + ([] if pathspec is None else ["--", pathspec]),
        ),
    ):
        process = run_bounded_process(
            [
                "git",
                "--no-optional-locks",
                "-c",
                "core.fsmonitor=false",
                "-c",
                "core.untrackedCache=false",
                "-C",
                str(root),
                *arguments,
            ],
            cwd=root,
            environment=environment,
            timeout_seconds=15,
            stdout_limit_bytes=8 * 1024 * 1024,
            stderr_limit_bytes=8192,
            error_prefix="layout_git",
            trace=False,
            terminate_descendants=True,
        )
        if process.returncode != 0:
            _fail("git_unavailable", "Git HEAD/index authority could not be inspected")
        result[label] = "sha256:" + hashlib.sha256(process.stdout).hexdigest()
    return result


@dataclass(frozen=True, slots=True)
class ProjectLayoutObservation:
    snapshot: object
    context: object
    inventory: dict
    observations: object
    contents: object
    update_bases: object | None = None
    # S6: the ISSUED ``PlannedPredecessor`` this observation was planned
    # against (``observe_project_layout(predecessor=)``), else None. A
    # consumer in predecessor mode requires ``snapshot is predecessor.snapshot``
    # and ``context is predecessor.context`` (``require_observation_predecessor``).
    predecessor: object | None = None


def require_observation_predecessor(observation):
    """The observation's issued predecessor (or None), bound to its objects.

    A predecessor-mode consumer uses exactly the predecessor's OWN snapshot
    and context objects; any other pairing, or an unissued/forged
    predecessor, refuses ``predecessor_invalid``.
    """
    if type(observation) is not ProjectLayoutObservation:
        _fail("predecessor_invalid", "original project observation required")
    value = observation.predecessor
    if value is None:
        return None
    from literate_ai.adapters.project_layout_predecessor import (
        require_original_predecessor,
    )

    require_original_predecessor(value)
    if observation.snapshot is not value.snapshot or (
        observation.context is not value.context
    ):
        _fail(
            "predecessor_invalid",
            "observation snapshot/context are not the predecessor's own",
        )
    return value


def plan_project_layout(start: Path) -> dict[str, Any]:
    """Return the public observation; captured bytes stay private."""
    return observe_project_layout(start).inventory


def _curated_canonical_scopes(snapshot, context, contents):
    # These are observation scopes ONLY, never ownership or permission to move.
    # Do not walk unrelated application output simply because litai exists.
    prefix = context.framework_root.relative_to(snapshot.root).as_posix()
    scopes = {prefix, *_SHARED, ".github/workflows", snapshot.definition.agent_skill}
    for field in _ROOT_FIELDS:
        scopes.update(getattr(snapshot.definition, field))
    protected = set()
    layout_path = prefix + "/.literate/legacy-lift-shift.json"
    harness_path = prefix + "/.literate/harness-inventory.json"
    implementation = None
    if layout_path in contents:
        from literate_ai.adapters.harness_tree import _validated_scope
        from literate_ai.adapters.retained_layout import resolve_structural_layout

        layout = resolve_structural_layout(snapshot.root, _json(contents, layout_path))
        implementation = layout.implementation_directory
        if harness_path not in contents:
            _fail("provenance_missing", "retained source scope is unavailable")
        paths, _excluded = _validated_scope(
            _json(contents, harness_path).get("source_scope")
        )
        for path in paths:
            physical = path if implementation == "." else implementation + "/" + path
            canonical_relative_posix_path(physical, label="retained application member")
            scopes.add(physical)
            protected.add(physical)
    for scope in scopes:
        canonical_relative_posix_path(scope, label="curated layout scope")
    return tuple(sorted(scopes)), frozenset(protected), implementation


def predecessor_created(predecessor):
    """Every coordinate the issued chain CREATES (the latest link wins)."""
    chain = []
    link = predecessor
    while link is not None:
        chain.append(link)
        link = link.previous
    created = {}
    for link in reversed(chain):
        for path in link.removed:
            created.pop(path, None)
        created.update(link.created)
    return created


def _prospective_framework_git_state(root: Path, git_state):
    """The framework directory's Git state once a predecessor CREATES it.

    The metadata owner never touches the index (``_guard_git``) and its
    ``litai/`` nodes are untracked new copies, so ``git -C litai`` reports the
    same HEAD and an empty stage list. That holds only when the index names
    nothing under ``litai/`` today; otherwise the prediction is refused.
    """
    if git_state is None:
        return None
    if _git_state(root, pathspec="litai") != {
        "head": git_state["head"],
        "index": "sha256:" + hashlib.sha256(b"").hexdigest(),
    }:
        _fail(
            "capture_changed",
            "the Git index already names the planned framework directory",
        )
    return dict(git_state, index="sha256:" + hashlib.sha256(b"").hexdigest())


def _observed_directory_topology(root, context, prefix, modes, observed):
    topology = [{"path": ".", "kind": "directory", "mode": modes[0]}]
    if context.framework_root != root:
        topology.append(
            {
                "path": prefix.rstrip("/"),
                "kind": "directory",
                "mode": modes[1],
            }
        )
    topology.extend(
        [
            {"path": path, "mode": value["mode"], "kind": "directory"}
            for path, value in sorted(observed.items())
            if value["kind"] == "directory"
        ]
    )
    return topology


def observe_project_layout(
    start: Path, *, predecessor=None, lock_custody: Path | None = None
) -> ProjectLayoutObservation:
    """Return prospective file decisions; never acquire a writer lock or fetch.

    ``predecessor`` (S6): an ISSUED ``PlannedPredecessor``. The observation
    then carries the predecessor's OWN snapshot/context objects (so every
    downstream ``is`` pairing binds them), captures through the prospective
    view, takes the planned framework directory policy instead of a live
    binding, and re-proves the predecessor chain current instead of
    re-discovering live context. Without it this function is unchanged.

    ``lock_custody`` (F1, Codex decision a): the metadata owner's applied
    journal directory, passed by the composite context that just ran that
    owner. Its custody-recorded FINITE lock coordinates are classified as
    coordination (never framework-owned content, no blocker) only after the
    canonical journal-bound decoder and live native/type/mode/security checks
    (``admit_metadata_owner_locks``); substituted or unknown records refuse.
    Without it this function is unchanged.
    """
    if lock_custody is not None and predecessor is not None:
        _fail(
            "predecessor_invalid",
            "a prospective observation has no applied owner lock custody",
        )
    selected = Path(start).absolute()
    _owner_call("planning.require_selected", _require_selected_directory, selected)
    native_framework = False
    retained_framework = False
    if predecessor is not None:
        from literate_ai.adapters.project_layout_predecessor import (
            require_original_predecessor,
        )

        require_original_predecessor(predecessor)
        predecessor.require_current()
        snapshot, context = predecessor.snapshot, predecessor.context
        if selected != snapshot.root:
            _fail("predecessor_invalid", "predecessor belongs to another project")
        from literate_ai.adapters.project_layout_predecessor import applied_root

        native_framework = applied_root(predecessor) is not None
        from literate_ai.adapters.project_layout_predecessor import (
            predecessor_retained_shared,
        )

        # §7.3 A5: a RETAINED-SHARED ``litai`` (protecting root) is accepted
        # here ONLY through its live re-validation (Q row, child-set rule,
        # U's anchors) in ``prospective_view``; never as a creation.
        retained_framework = "litai" in predecessor_retained_shared(predecessor)
        if context.framework_root != snapshot.root / "litai" or (
            "litai" not in predecessor_created(predecessor)
            and not retained_framework
            and not (
                native_framework
                and _owner_call(
                    "projects.context", ProjectConfigurationStore.context, snapshot.root
                ).framework_root
                == context.framework_root
            )
        ):
            _fail("predecessor_invalid", "predecessor does not create litai/")
    else:
        snapshot = _owner_call(
            "projects.discover", ProjectConfigurationStore.discover, selected
        )
    if snapshot is None:
        _fail("project_missing", "no project authority found")
    root = snapshot.root
    if predecessor is None:
        context = _owner_call(
            "projects.context", ProjectConfigurationStore.context, root
        )

    def capture_git():
        state = _git_state(root)
        if predecessor is not None and not native_framework and retained_framework:
            # The retained ``litai`` holds only untracked Q and the planned
            # untracked copies: the same empty-index prediction, proved the
            # same way (refuses when the index names anything under it).
            return state, _prospective_framework_git_state(root, state)
        if predecessor is not None and not native_framework:
            return state, _prospective_framework_git_state(root, state)
        return (
            state,
            _git_state(context.framework_root)
            if context.framework_root != root
            else None,
        )

    def context_current():
        if predecessor is not None:
            predecessor.require_current()
            return True
        return (
            _owner_call("projects.context", ProjectConfigurationStore.context, root)
            == context
        )

    git_state, framework_git_state = capture_git()
    prefix = context.framework_root.relative_to(root).as_posix()
    prefix = "" if prefix == "." else prefix + "/"

    curated_scopes = None
    protected_application = frozenset()
    curated_implementation = None
    legacy_scopes = legacy_opaque = None
    legacy_application: tuple[str, ...] = ()
    parent_census: dict[str, tuple[str, ...]] = {}
    if context.framework_root == root:
        # Scoped legacy observation (G3): framework locations only, with
        # bounded parent name censuses instead of a whole-root capture.
        provenance, retained, pruning_inputs = _legacy_provenance(
            root, snapshot.definition
        )
        legacy_scopes, legacy_opaque = legacy_framework_scopes(
            snapshot.definition,
            provenance=provenance,
            application_subtrees=() if retained in {None, "."} else (retained,),
        )
        legacy_application = () if retained in {None, "."} else (retained,)

    def capture():
        if legacy_scopes is not None:
            # Each capture owner call fills its OWN empty census (the owner
            # only writes it), then the DERIVE takes it over. Re-passing one
            # dict across calls made every later capture's out-argument a
            # node already seen in an earlier outcome: unobservable, so the
            # metadata observation could never be reused. The takeover runs
            # in ``finally``: a refused capture leaves exactly the partial
            # census it always left.
            parent_census.clear()
            census: dict[str, tuple[str, ...]] = {}
            try:
                return _capture(
                    root,
                    selected_scopes=legacy_scopes,
                    opaque_scopes=legacy_opaque,
                    census=census,
                )
            finally:
                parent_census.update(census)
        if curated_scopes is not None:
            return _capture(
                root, selected_scopes=curated_scopes, predecessor=predecessor
            )
        if predecessor is not None:
            # The whole planned framework subtree, as the prospective view.
            return _capture(
                root, selected_scopes=(prefix.rstrip("/"),), predecessor=predecessor
            )
        nodes, data = _capture(context.framework_root)
        return (
            {prefix + path: value for path, value in nodes.items()},
            {prefix + path: value for path, value in data.items()},
        )

    observed, contents = capture()
    if legacy_scopes is not None:
        _require_pruning_inputs(pruning_inputs, observed)
    manifest = snapshot.manifest_path.relative_to(root).as_posix()
    if contents.get(manifest) != snapshot.content:
        _fail("capture_changed", "project authority changed during capture")
    baseline_path = prefix + ".literate/initialization-baseline.json"
    origin_path = prefix + ".literate/initialization-origin.json"
    baseline = ProjectInitializationBaseline.from_dict(_json(contents, baseline_path))
    origin = ProjectInitializationOrigin.from_dict(_json(contents, origin_path))
    if baseline.origin_identity != origin.identity:
        _fail("provenance_invalid", "initialization origin and baseline disagree")
    if context.framework_root != root and baseline.profile != "native":
        curated_scopes, protected_application, curated_implementation = (
            _curated_canonical_scopes(snapshot, context, contents)
        )
        initial_producers = (contents[baseline_path], contents[origin_path])
        observed, contents = capture()
        if (
            contents.get(manifest) != snapshot.content
            or (contents.get(baseline_path), contents.get(origin_path))
            != initial_producers
        ):
            _fail(
                "capture_changed", "contained authority changed before curated capture"
            )
    if predecessor is not None and not native_framework:
        # The root is live (bound by the predecessor's root custody); the
        # framework directory is CREATED with the predecessor's planned mode.
        modes = (
            stat.S_IMODE(_owner_call("os.lstat", os.lstat, root).st_mode),
            (
                predecessor_retained_shared(predecessor)["litai"]["mode"]
                if retained_framework
                else predecessor_created(predecessor)["litai"]["mode"]
            ),
        )
    else:
        binding = context.directory_binding
        if native_framework:
            # The applied link's context carries no binding (chain
            # convention); the LIVE binding is the one its currentness just
            # re-proved equal to the completed placement's.
            predecessor.require_current()
            binding = _owner_call(
                "projects.context", ProjectConfigurationStore.context, root
            ).directory_binding
        if binding is None:
            _fail("capture_changed", "project directory binding is unavailable")
        modes = (
            stat.S_IMODE(binding[0][2]),
            stat.S_IMODE(binding[1][2]) if context.framework_root != root else None,
        )
    topology = _observed_directory_topology(root, context, prefix, modes, observed)
    if context.framework_root != root and baseline.profile == "native":
        closing, _ = capture()
        if (
            observed != closing
            or not context_current()
            or capture_git() != (git_state, framework_git_state)
        ):
            _fail("capture_changed", "contained native inputs changed during planning")
        result = {
            "schema": PLAN_SCHEMA,
            "mode": "read-only",
            "project_id": snapshot.definition.project_id,
            "profile": "native",
            "framework_directory": "litai",
            "target": "litai",
            "manifest": manifest,
            "git_state": git_state,
            "framework_git_state": framework_git_state,
            "producer_identities": {
                path: observed[path]["identity"]
                for path in (manifest, baseline_path, origin_path)
            },
            "members": [
                {
                    "path": path,
                    "decision": "keep",
                    "role": "existing native profile member",
                    "mode": value["mode"],
                    "size": value["size"],
                    "identity": value["identity"],
                    "target": None,
                    "provenance": None,
                    "renewal": None,
                }
                for path, value in sorted(observed.items())
                if value["kind"] == "file"
            ],
            "reference_edits": [],
            "topology": topology,
            "producer_coordinates": [],
            "blockers": [],
            "apply_supported": False,
            "writes": False,
            "qualification": False,
            "planning_complete": True,
            "scope": "already-contained native profile; no legacy relocation proposed",
        }
        result["plan_identity"] = canonical_identity(result).uri
        return ProjectLayoutObservation(
            snapshot,
            context,
            result,
            MappingProxyType(observed),
            MappingProxyType(contents),
            None,
            predecessor,
        )
    initialized = {item.path: item for item in baseline.files}
    blockers: list[dict[str, str]] = []
    owner_locks: tuple[str, ...] = ()
    if lock_custody is not None:
        from literate_ai.adapters.project_layout_predecessor import (
            admit_metadata_owner_locks,
        )

        if context.framework_root == root:
            _fail("foreign_state", "owner lock custody needs the contained layout")
        owner_locks = _owner_call(
            "predecessor.admit_metadata_owner_locks",
            admit_metadata_owner_locks,
            root,
            Path(lock_custody),
            observed,
            within=prefix or None,
        )

    def block(path: str, owner: str, reason: str) -> None:
        item = {"path": path, "owner": owner, "reason": reason}
        if item not in blockers:
            blockers.append(item)

    imports_path = prefix + CatalogImportsFile.PATH
    imported: dict[str, list[dict[str, str]]] = {}
    if imports_path in contents:
        value = _json(contents, imports_path)
        if value.get("schema") != CATALOG_IMPORTS_SCHEMA or not isinstance(
            value.get("imports"), list
        ):
            _fail(
                "provenance_invalid", "catalog import record has an unsupported shape"
            )
        imports = CatalogImportsFile.from_dict(value)
        for item in imports.imports:
            for file in item.files:
                canonical_relative_posix_path(file.path, label="catalog destination")
                ContentIdentity.parse_uri(file.identity)
                imported.setdefault(file.path, []).append(
                    {
                        "identity": file.identity,
                        "source_project": item.source.project_id,
                        "source_project_identity": item.source.project_identity,
                    }
                )
    bases_path = prefix + ".literate/update-bases.json"
    if predecessor is not None:
        # Planned bytes of the checkpoint the predecessor creates.
        bases = _owner_call(
            "update_merge.bases_from_observed",
            UpdateBases.from_observed,
            root,
            contents.get(bases_path),
            maximum_entries=8192,
            context=context,
            observe_once=True,
        )
    else:
        bases = _owner_call("update_merge.bases", UpdateBases, root, observe_once=True)
    if bases.original != contents.get(bases_path):
        _fail("capture_changed", "update provenance changed during capture")
    catalog_bases = bases.scopes["catalog"]
    framework_bases = bases.scopes["framework"]
    layout_path = prefix + ".literate/legacy-lift-shift.json"
    implementation = None
    if layout_path in contents:
        from literate_ai.adapters.retained_layout import resolve_structural_layout

        layout = _owner_call(
            "retained_layout.resolve_structural_layout",
            resolve_structural_layout,
            root,
            _json(contents, layout_path),
        )
        implementation = layout.implementation_directory
    contained = context.framework_root != root
    native = baseline.profile == "native"
    conversion_records = sorted(
        name for name in _CONVERSION_RECORDS if prefix + ".literate/" + name in contents
    )
    # Generated admission (G2) is POSITIVE: the origin-bound initialization
    # baseline must record a generated initializer (no converter-owned
    # coordinate) and no conversion producer record may remain. A test
    # receipt policy is generic project policy, not conversion evidence.
    # Absence of live conversion records alone never selects this partition:
    # a converted project that lost them stays converted and refuses (its
    # parity stays mandatory).
    converted_provenance = sorted(
        path
        for path in (row.path for row in baseline.files)
        if path in CONVERSION_INITIALIZED
    )
    generated_partition = (
        not native
        and implementation is None
        and not conversion_records
        and not converted_provenance
    )
    from literate_ai.adapters.project_layout_historical_scope import (
        retained_excluded,
    )

    # A4 (§7.3, protecting root ONLY): an observed member under ``litai`` that
    # is EXACTLY a protecting U's Q row is not an occupant of the target (A3
    # proved ``litai/`` holds only Q, Q-ancestors and U's anchored
    # candidates). Without the scope this filter is empty.
    retained = {
        path
        for path in observed
        if path.split("/", 1)[0] == "litai" and retained_excluded(root / path)
    }
    if not contained and any(
        unicodedata.normalize("NFC", name.casefold()) == "litai"
        for name in {path.split("/", 1)[0] for path in observed if path not in retained}
    ):
        _fail("target_occupied", "the litai target is already occupied or aliased")
    # The opening capture as observed (Q included): the closing stability
    # check compares RAW captures, so a changed Q member also refuses here.
    opening = observed
    if retained:
        # Invisible to ownership (never a member, blocker or residue);
        # visible only to the I3 change detector that A3 already ran.
        observed = {k: v for k, v in observed.items() if k not in retained}
        contents = {k: v for k, v in contents.items() if k not in retained}
        # Topology describes the same logical owner inputs as members. Keep
        # the raw opening capture above for the unchanged closing check.
        topology = _observed_directory_topology(root, context, prefix, modes, observed)
    if contained and not native:
        block(
            manifest,
            "project context",
            "catalog/reference continuation requires its explicit reviewed transaction",
        )
    if not native and implementation is None and converted_provenance:
        block(
            manifest,
            "conversion authority",
            "converted initialization provenance has lost its conversion producer "
            "records; restore them through their owner",
        )
    if not native and implementation is None and not generated_partition:
        block(
            manifest,
            "retained layout",
            "profile has no supported retained application partition",
        )
    members = []
    roots = tuple(
        path for field in _ROOT_FIELDS for path in getattr(snapshot.definition, field)
    )
    for path, observation in sorted(observed.items()):
        if observation["kind"] == "opaque" and path in legacy_application:
            # The resolved retained implementation: application, never opened.
            members.append(
                {
                    "path": path,
                    "role": "application",
                    "decision": "keep",
                    "target": None,
                    "mode": observation["mode"],
                    "size": None,
                    "identity": None,
                    "provenance": None,
                    "renewal": None,
                }
            )
            continue
        if observation["kind"] in {"opaque", "git-boundary"}:
            output = observation["kind"] == "opaque"
            members.append(
                {
                    "path": path,
                    "role": "framework output" if output else "nested project",
                    "decision": "owner move or retirement required"
                    if output
                    else "opaque; never descended",
                    "target": None,
                    "mode": observation["mode"],
                    "size": observation.get("size"),
                    "identity": None,
                    "provenance": None,
                    "renewal": "output owner" if output else None,
                }
            )
            block(
                path,
                "output owner" if output else "git_boundary",
                "owned runtime/output moves or retires only through its owner"
                if output
                else "independent nested project in a framework location",
            )
            continue
        if observation["kind"] != "file":
            continue
        if path in owner_locks:
            # The predecessor owner's own recorded lock: coordination only.
            # Its bytes belong to the lock owner and are not bound as content.
            members.append(
                {
                    "path": path,
                    "role": "coordination",
                    "decision": "recorded owner lock custody",
                    "target": None,
                    "mode": observation["mode"],
                    "size": None,
                    "identity": None,
                    "provenance": None,
                    "renewal": None,
                }
            )
            continue
        provenance = {
            "initialization": initialized[path].identity.uri
            if path in initialized
            else None,
            "framework_base": framework_bases.get(path),
            "catalog_base": catalog_bases.get(path),
            "imports": imported.get(path, []),
        }
        target = None
        renewal = None
        if path in protected_application or (
            implementation not in {None, "."}
            and (path == implementation or path.startswith(implementation + "/"))
        ):
            role, decision = "application", "keep"
        elif path in _SHARED:
            role, decision = "shared integration", "owner decision required"
            block(
                path,
                "host repository",
                "partition custom text and establish the minimal external adapter",
            )
        elif path.rsplit("/", 1)[-1].startswith(".component.") and path.endswith(
            ".write.lock"
        ):
            role, decision = "coordination candidate", "writer fencing required"
            renewal = "Component writer"
            block(
                path,
                renewal,
                "named coordination file does not prove active ownership; "
                "reserve both writer coordinates",
            )
        elif (
            path.rsplit("/", 1)[-1]
            in {"component.lock.json", "component.resolution-audit.json"}
            or (
                path.rsplit("/", 1)[-1].startswith("component.resolution-audit.")
                and path.endswith(".json")
            )
            or b"<!-- literate-ai:authority-reviewed " in contents[path]
        ):
            role, decision = "producer evidence", "producer transition required"
            renewal = (
                "documentation authority"
                if b"<!-- literate-ai:authority-reviewed " in contents[path]
                else "Component resolution"
            )
            block(
                path,
                renewal,
                "path-bound evidence requires fresh producer review; "
                "preserve historical bytes",
            )
        elif path.startswith(prefix + ".literate/"):
            name = path.rsplit("/", 1)[-1]
            if name.endswith(".lock"):
                role, decision = "coordination", "writer fencing required"
                renewal = "reserve old and new producer lock coordinates"
            else:
                role, decision = "producer record", "producer transition required"
                renewal = _PRODUCERS.get(name, "unresolved producer")
            block(
                path,
                renewal or "producer",
                "preserve historical record; transition through its producing owner",
            )
        elif (
            path == manifest
            or path == snapshot.definition.agent_skill
            or (
                path.rsplit("/", 1)[-1]
                in {
                    "component.md",
                    "flavor.md",
                    "SKILL.md",
                    "workflow.md",
                    "routing.md",
                }
                and any(
                    path == catalog or path.startswith(catalog + "/")
                    for catalog in roots
                )
                and (
                    path in initialized
                    or path in imported
                    or path in catalog_bases
                    or path in framework_bases
                )
            )
        ):
            role, decision = "framework authority", "prospective whole-file relocation"
            target = path if contained else "litai/" + path
            if path != manifest:
                block(
                    path,
                    "authority references",
                    "typed and embedded references require owner review "
                    "before relocation",
                )
        elif (
            generated_partition
            and any(
                path.startswith(documentation + "/")
                for documentation in snapshot.definition.documentation_roots
            )
            and not any(
                (
                    provenance["initialization"],
                    provenance["framework_base"],
                    provenance["catalog_base"],
                    provenance["imports"],
                )
            )
        ):
            role, decision = "application", "keep"
        else:
            role, decision = "unresolved", "owner decision required"
            block(
                path,
                "host repository",
                "producer provenance does not establish semantic ownership",
            )
        members.append(
            {
                "path": path,
                "role": role,
                "decision": decision,
                "target": target,
                "mode": observation["mode"],
                "size": observation["size"],
                "identity": observation["identity"],
                "provenance": provenance,
                "renewal": renewal,
            }
        )
    edits = []
    producer_coordinates = []
    if snapshot.definition.test_receipt is not None:
        producer_coordinates.append(
            {
                "field": "test_receipt",
                "path": snapshot.definition.test_receipt,
                "owner": "test receipt",
                "disposition": "renew through producer after relocation",
            }
        )
    if snapshot.definition.source_cache is not None:
        for cache in snapshot.definition.source_cache.targets:
            producer_coordinates.append(
                {
                    "field": "source_cache",
                    "target_id": cache.target_id,
                    "root_kind": cache.root_kind,
                    "reference": cache.root_reference,
                    "disposition": "not a project path"
                    if cache.root_kind == "operator-bound"
                    else "producer-owned coordinate; explicit transition required",
                }
            )
    if not contained:
        edits.append({"field": "framework_directory", "from": None, "to": "litai"})
        for field in (*_ROOT_FIELDS, "agent_skill"):
            old = getattr(snapshot.definition, field)
            values = (old,) if isinstance(old, str) else old
            targets = ["litai/" + value for value in values]
            known_agent = next(
                (
                    member["target"]
                    for member in members
                    if field == "agent_skill" and member["path"] == old
                ),
                None,
            )
            edits.append(
                {
                    "field": field,
                    "from": old,
                    "to": known_agent
                    if isinstance(old, str)
                    else []
                    if not targets
                    else None,
                    "status": "requires member and reference resolution",
                }
            )
        block(
            manifest,
            "migration transaction",
            "old/new writer fencing, durable journal and producer renewal "
            "remain required",
        )
    closing, _ = capture()
    if (
        opening != closing
        or not context_current()
        or capture_git() != (git_state, framework_git_state)
    ):
        _fail("capture_changed", "containment inputs changed during planning")
    if lock_custody is not None and (
        _owner_call(
            "predecessor.admit_metadata_owner_locks",
            admit_metadata_owner_locks,
            root,
            Path(lock_custody),
            closing,
            within=prefix or None,
        )
        != owner_locks
    ):
        _fail("capture_changed", "owner lock custody changed during planning")
    result = {
        "schema": PLAN_SCHEMA,
        "mode": "read-only",
        "project_id": snapshot.definition.project_id,
        "scope": "legacy containment planning; unresolved transitions block migration",
        "profile": baseline.profile,
        "application_partition": "generated"
        if generated_partition
        else "native"
        if native
        else "converted"
        if implementation is not None
        else "unsupported",
        "framework_directory": snapshot.definition.framework_directory,
        "target": "litai",
        "manifest": manifest,
        "git_state": git_state,
        "framework_git_state": framework_git_state,
        "producer_identities": {
            path: observed[path]["identity"]
            for path in sorted(contents)
            if path
            in {
                manifest,
                baseline_path,
                origin_path,
                imports_path,
                bases_path,
                layout_path,
            }
        },
        "members": members,
        "topology": topology,
        "producer_coordinates": producer_coordinates,
        "reference_edits": edits,
        "blockers": sorted(
            blockers, key=lambda item: (item["path"], item["owner"], item["reason"])
        ),
        "apply_supported": False,
        "writes": False,
        "qualification": False,
        "planning_complete": contained and native and not blockers,
    }
    if lock_custody is not None:
        result["owner_lock_custody"] = list(owner_locks)
    if legacy_scopes is not None:
        result.update(
            inventory_scope="scoped-legacy-framework",
            observed_scopes=list(legacy_scopes),
            opaque_scopes=list(legacy_opaque),
            parent_census={
                name: census_identity(
                    item for item in names if not census_excluded(name, item)
                )
                for name, names in sorted(parent_census.items())
            },
        )
    if curated_scopes is not None:
        result.update(
            inventory_scope="curated-contained-canonical",
            observed_scopes=list(curated_scopes),
            protected_application_members=sorted(protected_application),
            retained_implementation=curated_implementation,
            opaque_git_boundaries=sorted(
                name for name, row in observed.items() if row["kind"] == "git-boundary"
            ),
            reference_documents=sorted(
                name
                for name in contents
                if name == snapshot.definition.agent_skill
                or (
                    name.endswith(".md")
                    and any(
                        name.startswith(path + "/")
                        for path in snapshot.definition.documentation_roots
                    )
                )
            ),
        )
    result["plan_identity"] = canonical_identity(result).uri
    return ProjectLayoutObservation(
        snapshot,
        context,
        result,
        MappingProxyType(observed),
        MappingProxyType(contents),
        bases,
        predecessor,
    )


def plan_contained_catalog_continuation(
    start: Path,
    references: tuple[str, ...] = (),
    *,
    predecessor=None,
    lock_custody: Path | None = None,
):
    """Plan the SAME captured contained authority; return no live writer grant.

    Public data contains identities/modes/paths only. Exact observed and rewritten
    bytes stay private for the original migration writer's fresh revalidation.

    ``predecessor`` (S6): an ISSUED ``PlannedPredecessor``. The observation is
    its prospective view (own snapshot/context); the selection is PROSPECTIVE
    (marked, so the writer refuses it) and its closing check re-proves the
    predecessor chain current instead of a live framework directory.
    ``lock_custody``: the applied metadata journal whose decoder-validated
    owner locks the native observation admits (never with ``predecessor``).
    """
    from literate_ai.adapters.project_layout_catalog_continuation import (
        select_contained_catalog_continuation,
    )
    from literate_ai.contracts import RepositoryLineage, RepositoryParentSelection

    observation = observe_project_layout(
        start, predecessor=predecessor, lock_custody=lock_custody
    )
    if require_observation_predecessor(observation) is not predecessor:
        _fail("predecessor_invalid", "observation is not the predecessor's own")
    snapshot, context = observation.snapshot, observation.context
    prefix = context.framework_root.relative_to(snapshot.root).as_posix() + "/"
    imports = CatalogImportsFile.from_dict(
        _json(observation.contents, prefix + CatalogImportsFile.PATH)
    )
    baseline = ProjectInitializationBaseline.from_dict(
        _json(observation.contents, prefix + ".literate/initialization-baseline.json")
    )
    parent = RepositoryParentSelection.from_dict(
        _json(observation.contents, prefix + ".literate/repository-parent.json")
    )
    lineage = RepositoryLineage.from_dict(
        _json(observation.contents, prefix + ".literate/repository-lineage.json")
    )
    if lineage.selection != parent:
        _fail("provenance_invalid", "current parent and lineage disagree")
    from literate_ai.adapters.project_layout_component_transition import (
        capture_component_layout_transitions,
        require_current_component_transition,
    )

    transitions = capture_component_layout_transitions(observation, imports, lineage)
    inventory, observations, contents = (
        observation.inventory,
        observation.observations,
        observation.contents,
    )
    if lock_custody is not None:
        # The metadata owner's custody-admitted lock coordinates are NOT
        # catalog inputs (a predecessor's prospective view never has them):
        # the ONE declared normalization removes exactly them and recomputes
        # the inventory identity, so the native plan equals the bound one.
        from literate_ai.adapters.project_layout_predecessor import (
            normalize_owner_lock_inventory,
        )

        inventory, observations, contents = normalize_owner_lock_inventory(
            dict(inventory), dict(observations), dict(contents)
        )
    selection = select_contained_catalog_continuation(
        snapshot,
        context,
        inventory,
        contents=contents,
        observations=observations,
        imports=imports,
        lineage=lineage,
        baseline=baseline,
        update_bases=observation.update_bases,
        approved_references=references,
        component_transitions=transitions,
    )
    for transition in transitions:
        require_current_component_transition(transition)
    if predecessor is None:
        git_pair = (_git_state(snapshot.root), _git_state(context.framework_root))
    else:
        # The framework directory is the predecessor's CREATED coordinate:
        # its Git state is the observation owner's prediction, and the whole
        # chain re-proves its inputs current at this closing boundary.
        predecessor.require_current()
        state = _git_state(snapshot.root)
        git_pair = (state, _prospective_framework_git_state(snapshot.root, state))
    if git_pair != (
        observation.inventory["git_state"],
        observation.inventory["framework_git_state"],
    ):
        _fail("capture_changed", "original Git state changed during catalog selection")
    if predecessor is not None:
        from literate_ai.adapters.project_layout_predecessor import mark_prospective

        # S6 constraint 2: a predecessor-bound selection never applies.
        mark_prospective(selection, predecessor)
    return selection.public_plan, selection

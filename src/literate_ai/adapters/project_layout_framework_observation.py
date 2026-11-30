"""Bounded original no-follow source observation, never a move/cleanup grant.

Excluded outputs and private state remain native and unopened. Opaque source
members are explicit missing closure facts, never a serialized completeness bit.
"""

from __future__ import annotations

import hashlib
import os
import posixpath
import re
import stat
import unicodedata
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from urllib.parse import unquote, urlsplit

from literate_ai._filesystem import require_safe_directory, stat_is_link_or_reparse
from literate_ai.adapters.harness_tree import EXCLUDED_DIRECTORY_NAMES
from literate_ai.adapters.project_layout_planning import ProjectLayoutPlanError, _stamp
from literate_ai.contracts.paths import canonical_relative_posix_path

_MAX_ENTRIES = 8192
_MAX_BYTES = 64 * 1024**2
_MAX_FILE = 16 * 1024**2
_MAX_DEPTH = 64
# Read scope only: none of these names grants move, deletion or unique-data use.
_OUTPUTS = EXCLUDED_DIRECTORY_NAMES | {
    "litai",
    ".codegraph",
    ".litai-locks",
    ".litai-cache-locks",
}
_PRIVATE = frozenset(
    {
        ".env",
        ".netrc",
        ".npmrc",
        ".pypirc",
        "credentials.json",
        "id_rsa",
        "id_ed25519",
        ".ssh",
        ".aws",
        ".azure",
        ".gnupg",
    }
)
_MARKDOWN = (".md", ".mdc")
_OUTPUT_POLICY = "original source output policy; no disposal permission"


@dataclass(frozen=True, slots=True)
class LiteralConsumerCensus:
    """The scoped walk's literal-consumer census: a typed NON-PATH closure fact.

    ``digest`` binds every streamed literal candidate (canonical coordinate
    plus full native stamp, in walk order); ``candidates`` counts them. It is
    returned beside (never inside) the held coordinate rows, and a closing
    capture must reproduce it exactly.
    """

    digest: str
    candidates: int

    def __post_init__(self):
        if (
            type(self.digest) is not str
            or not self.digest.startswith("sha256:")
            or len(self.digest) != 71
            or type(self.candidates) is not int
            or self.candidates < 0
        ):
            _fail("typed literal consumer census required")


_PRIVATE_SUFFIXES = (".sqlite", ".sqlite3", ".db", ".sock")


def _fail(message):
    raise ProjectLayoutPlanError("framework_source_changed", message)


def _identity(value):
    return value.st_dev, value.st_ino, value.st_mode


@contextmanager
def _windows_directory(path, expected):
    """Original native no-reparse/delete-denial directory chain, read only."""
    from literate_ai._cache_lock import _default_windows_kernel32

    kernel = _default_windows_kernel32()
    handles = []
    primary = None
    try:
        for ancestor in (*reversed(path.parents), path):
            before = ancestor.lstat()
            if stat_is_link_or_reparse(before) or not stat.S_ISDIR(before.st_mode):
                _fail("source directory ancestry redirected")
            handle = kernel.open_reparse_aware(
                str(ancestor), share_delete=False, share_write=True
            )
            handles.append(handle)
            if _identity(ancestor.lstat()) != _identity(before):
                _fail("source directory ancestry replaced")
        if _identity(path.lstat()) != expected:
            _fail("original source directory replaced")
        yield path
        if _identity(path.lstat()) != expected:
            _fail("source directory changed while observed")
    except BaseException as exc:
        primary = exc
        raise
    finally:
        cleanup = None
        for handle in reversed(handles):
            try:
                kernel.close(handle)
            except BaseException as exc:
                if cleanup is None:
                    cleanup = exc
        if cleanup is not None:
            if primary is None:
                raise cleanup
            try:
                BaseException.add_note(
                    primary, "Source directory handle cleanup also refused"
                )
            except BaseException:
                pass


@contextmanager
def _root_cursor(root, expected):
    if os.name == "nt":
        with _windows_directory(root, expected) as current:
            yield current
        return
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
    descriptor = os.open(root.anchor, flags)
    try:
        for part in root.parts[1:]:
            child = os.open(part, flags, dir_fd=descriptor)
            os.close(descriptor)
            descriptor = child
        if _identity(os.fstat(descriptor)) != expected:
            _fail("original source root replaced")
        yield descriptor
        if _identity(os.fstat(descriptor)) != expected:
            _fail("original source root changed")
    finally:
        os.close(descriptor)


@contextmanager
def _child_cursor(parent, name, path, expected):
    if os.name == "nt":
        with _windows_directory(path, expected) as current:
            yield current
        return
    descriptor = os.open(
        name,
        os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0),
        dir_fd=parent,
    )
    try:
        if _identity(os.fstat(descriptor)) != expected:
            _fail("source directory replaced before entry")
        yield descriptor
        if _identity(os.fstat(descriptor)) != expected:
            _fail("source directory replaced while observed")
    finally:
        os.close(descriptor)


def _named(cursor, name):
    return (
        os.lstat(cursor / name)
        if os.name == "nt"
        else os.stat(name, dir_fd=cursor, follow_symlinks=False)
    )


_OPERATION: ContextVar = ContextVar("framework_read_operation", default=None)


@contextmanager
def framework_read_budget():
    """ONE read set R for a whole framework observation operation (design §9).

    Every node the operation opens or stat's (source-scope captures, closing
    re-observation, reference-target probes, including probes of absent
    names) is charged once to a shared budget of ``_MAX_ENTRIES``. A nested
    entry reuses the active budget.
    """
    state = _OPERATION.get()
    if state is not None:
        yield state
        return
    state = {"charged": set(), "exhausted": []}
    token = _OPERATION.set(state)
    try:
        yield state
    finally:
        _OPERATION.reset(token)


def _budget():
    state = _OPERATION.get()
    return state if state is not None else {"charged": set(), "exhausted": []}


def _charge_framework_read(state, root, path):
    """Charge one framework-side read (closing, reference targets)."""
    key = (str(root), path)
    if key in state["charged"]:
        return
    if len(state["charged"]) >= _MAX_ENTRIES:
        if state["exhausted"]:
            raise ProjectLayoutPlanError(
                "reference_consumers_unresolved",
                "reference consumers unresolved: application consumers used the "
                f"operation's read bound of {_MAX_ENTRIES} opened or stat'ed "
                f"nodes (stopped at {state['exhausted'][0]}); the framework "
                f"read of {path} is not performed",
            )
        _fail("bounded source read set exceeded")
    state["charged"].add(key)


def _read(cursor, name, path, before):
    # Parent directory handles/fds remain held. Windows additionally denies leaf
    # replacement with the original no-reparse handle before the CRT open.
    kernel = handle = descriptor = None
    try:
        if os.name == "nt":
            from literate_ai._cache_lock import _default_windows_kernel32

            kernel = _default_windows_kernel32()
            handle = kernel.open_reparse_aware(
                str(path), share_delete=False, share_write=True
            )
            if _stamp(_named(cursor, name)) != _stamp(before):
                _fail("source leaf replaced before read")
        flags = (
            os.O_RDONLY
            | getattr(os, "O_NOFOLLOW", 0)
            | getattr(os, "O_NONBLOCK", 0)
            | getattr(os, "O_BINARY", 0)
        )
        descriptor = (
            os.open(path, flags)
            if os.name == "nt"
            else os.open(name, flags, dir_fd=cursor)
        )
        opened = os.fstat(descriptor)
        if not stat.S_ISREG(opened.st_mode) or _stamp(opened) != _stamp(before):
            _fail("source leaf changed while opening")
        with os.fdopen(descriptor, "rb", closefd=False) as stream:
            content = stream.read(_MAX_FILE + 1)
        if (
            len(content) != before.st_size
            or _stamp(os.fstat(descriptor)) != _stamp(before)
            or _stamp(_named(cursor, name)) != _stamp(before)
        ):
            _fail("source leaf changed while reading")
        return content
    finally:
        if descriptor is not None:
            os.close(descriptor)
        if handle is not None:
            kernel.close(handle)


def capture_framework_source_scope(
    snapshot, context, *, predecessor=None, owner_scope=None
):
    """Capture current local source inputs without following any observed alias.

    The original caller brackets this with current context/Git/resource owners.
    No scripts, Git tools, worker tools, mounts or service operations execute here.

    ``predecessor`` (S6): the observation's ISSUED predecessor, whose own
    snapshot/context these are. Its framework directory is a CREATED
    coordinate, so the context has no live binding; the walk is bound to the
    predecessor's recorded live root node instead. This returns the LIVE
    walk (for the caller's closing proof); ``prospective_framework_source_scope``
    derives the planned view from it.

    ``owner_scope`` (G3 for the framework owner): ``(logicals, producers)``,
    the resource owner's finite framework coordinates and the SAME capture's
    producer records (``{path: bytes}``). The walk is then scoped to the
    owner's framework scopes and recorded provenance
    (``framework_owner_scopes``) plus the relevant-reference frontier of the
    in-scope documents. Outside the scopes the walk keeps the incoming
    reference consumers: directories, Markdown documents (link consumers,
    captured) and every other regular file as a literal-consumer candidate,
    stream-scanned for the exact bytes of every scoped file coordinate (the
    selector's ``literal_moved`` semantics) and captured only on a match.
    Empty files are never opened; nothing unmatched is hashed or retained;
    one census digest of every candidate's full native stamp binds
    currentness. A candidate beyond the owner's byte bounds is held
    ``unresolved-consumer`` (a typed blocker), never skipped. A boundary name
    is held ``unscoped-source`` (opaque to completeness decisions, never
    labelled application). The scoped form returns
    ``(nodes, contents, held, LiteralConsumerCensus)``: the census is a typed
    non-path fact, never a held coordinate row.
    No bound changes and nothing is truncated: an in-scope census that
    exceeds a bound still refuses.
    """
    root = snapshot.root
    if predecessor is not None:
        from literate_ai.adapters.project_layout_predecessor import (
            require_original_predecessor,
        )

        require_original_predecessor(predecessor)
        if (
            context.root != root
            or predecessor.snapshot is not snapshot
            or predecessor.context is not context
            or predecessor.root != root
            or context.directory_binding is not None
        ):
            _fail("original source context witness unavailable")
        expected = tuple(predecessor.root_node[:3])
    else:
        if (
            context.root != root
            or context.directory_binding != snapshot.directory_binding
            or context.directory_binding is None
        ):
            _fail("original source context witness unavailable")
        expected = context.directory_binding[0][:3]
    if owner_scope is None:
        return _capture_bound_source_scope(root, expected)
    subtrees, exact = framework_owner_scopes(
        snapshot, context, owner_scope, predecessor=predecessor
    )
    # Pass 1: the scoped capture (and unscoped Markdown link consumers).
    captured = _capture_bound_source_scope(
        root, expected, owner_scopes=(subtrees, exact)
    )
    # The relevant-reference frontier: referenced coordinates outside the
    # scopes are observed exactly (ancestors censused, the node itself
    # captured) so the owner's reference checks resolve them as before.
    frontier = _reference_frontier(captured, subtrees, exact)
    # Literal consumers (the selector's ``literal_moved``): every captured
    # scoped file coordinate is a possible moved path; pass 2 stream-scans
    # each unscoped non-Markdown regular file for those exact bytes.
    literals = _consumer_literals(captured, subtrees, exact)
    final = _capture_bound_source_scope(
        root,
        expected,
        owner_scopes=(subtrees, tuple(sorted({*exact, *frontier}))),
        consumer_literals=literals,
    )
    if any(row["kind"] == "read-bound" for row in final[2]):
        # The read bound was reached by reference consumers before some
        # framework members were observed: the typed unresolved/read-bound
        # rows block the plan; no completeness is inferred from this pass.
        return final
    if (
        any(
            final[1].get(path) != content
            for path, content in captured[1].items()
            if _scoped(path, subtrees, exact)
        )
        or _reference_frontier(final, subtrees, exact) != frontier
        or _consumer_literals(final, subtrees, exact) != literals
    ):
        _fail("framework reference frontier changed during capture")
    return final


def _consumer_literals(captured, subtrees, exact):
    return tuple(sorted(path for path in captured[1] if _scoped(path, subtrees, exact)))


def framework_owner_scopes(snapshot, context, owner_scope, *, predecessor=None):
    """The framework owner's finite read scopes (G3), never a whole-root walk.

    Returns ``(subtrees, exact)``. Subtrees: the finite legacy framework
    locations, the declared catalog/skill/flavor/... roots, the shared root
    integrations, the agent skill, the test receipt, documentation members
    with recorded framework provenance (``legacy_framework_scopes``) and the
    resource owner's framework coordinates and the root layout coordination
    (``ROOT_LAYOUT_COORDINATION``). Exact: every coordinate the
    recorded provenance names (initialization baseline, update bases,
    imports) and, in predecessor mode, every live coordinate the chain binds.
    Scopes derive ONLY from the owner's declarations and the producer bytes
    of the same capture; a producer change refuses through the caller's
    closing comparison (``_require_pruning_inputs`` pattern).
    """
    import json

    from literate_ai.adapters.project_layout_planning import (
        ROOT_LAYOUT_COORDINATION,
        CatalogImportsFile,
        ProjectInitializationBaseline,
        UpdateBases,
        legacy_framework_scopes,
    )

    if (
        type(owner_scope) is not tuple
        or len(owner_scope) != 2
        or type(owner_scope[0]) is not tuple
        or len(owner_scope[0]) > _MAX_ENTRIES
        or any(type(path) is not str for path in owner_scope[0])
        or type(owner_scope[1]) is not dict
        or any(
            type(path) is not str or type(content) is not bytes
            for path, content in owner_scope[1].items()
        )
    ):
        _fail("original framework owner scope inputs required")
    logicals, producers = owner_scope
    root = snapshot.root
    prefix = context.framework_root.relative_to(root).as_posix()
    prefix = "" if prefix == "." else prefix + "/"
    provenance = set()
    try:
        baseline = producers.get(prefix + ".literate/initialization-baseline.json")
        if baseline is not None:
            provenance.update(
                row.path
                for row in ProjectInitializationBaseline.from_dict(
                    json.loads(baseline)
                ).files
            )
        bases = producers.get(prefix + ".literate/update-bases.json")
        if bases is not None:
            for scope in UpdateBases.from_observed(
                root, bases, context=context
            ).scopes.values():
                provenance.update(scope)
        imports = producers.get(prefix + CatalogImportsFile.PATH)
        if imports is not None:
            catalog = CatalogImportsFile.from_dict(json.loads(imports))
            provenance.update(
                row.path
                for item in (*catalog.imports, *catalog.decisions)
                for row in item.files
            )
    except (KeyError, TypeError, ValueError) as exc:
        raise ProjectLayoutPlanError(
            "framework_source_changed", "framework owner provenance is invalid"
        ) from exc
    scopes, _opaque = legacy_framework_scopes(
        snapshot.definition, provenance=frozenset(provenance)
    )
    # The framework's own transient root coordination stays visible (an
    # unknown container entry blocks; only its owner's admission skips it).
    subtrees = {*scopes, *logicals, *ROOT_LAYOUT_COORDINATION}
    exact = set(provenance)
    if predecessor is not None:
        from literate_ai.adapters.project_layout_predecessor import (
            _predecessor_sources,
        )

        exact.update(_predecessor_sources(predecessor))
    for path in (*subtrees, *exact):
        canonical_relative_posix_path(path, label="framework owner scope")
    if len(subtrees) + len(exact) > _MAX_ENTRIES:
        _fail("framework owner scope exceeds the original bound")
    return tuple(sorted(subtrees)), tuple(sorted(exact - subtrees))


def _reference_frontier(captured, subtrees, exact):
    """Local reference subjects of in-scope documents outside the scopes.

    Only the scoped documents' own markdown links count (the owner's
    reference checks consume exactly these); nothing is followed further.
    """
    from literate_ai.documentation import extract_markdown_links

    contents = captured[1]
    frontier = set()
    for path, content in contents.items():
        if not path.endswith((".md", ".mdc")) or not _scoped(path, subtrees, exact):
            continue
        try:
            links = extract_markdown_links(content.decode("utf-8"))
        except ValueError:
            continue
        for link in links:
            target = urlsplit(link.destination)
            if target.scheme or target.netloc or not target.path:
                continue
            subject = posixpath.normpath(
                posixpath.join(posixpath.dirname(path), unquote(target.path))
            )
            if subject.startswith(("../", "/")) or subject == ".":
                continue
            try:
                canonical_relative_posix_path(subject, label="reference frontier")
            except (TypeError, ValueError):
                continue
            head = subject.split("/", 1)[0]
            if head in _OUTPUTS or head == ".git" or _scoped(subject, subtrees, exact):
                continue
            frontier.add(subject)
            if len(frontier) > _MAX_ENTRIES:
                _fail("framework reference frontier exceeds the original bound")
    return tuple(sorted(frontier))


def _scoped(path, subtrees, exact):
    """In a subtree scope, or an ancestor of one, or an exact coordinate."""
    return any(
        path == scope or path.startswith(scope + "/") or scope.startswith(path + "/")
        for scope in subtrees
    ) or any(path == scope or scope.startswith(path + "/") for scope in exact)


def prospective_framework_source_scope(predecessor, snapshot, context, live):
    """The source walk's view once the predecessor's declared effects exist.

    ``live`` is the scoped ``capture_framework_source_scope(...,
    predecessor=, owner_scope=)`` result; its typed census passes through
    unchanged. The
    predecessor's prospective view re-proves the issuing owners' FULL
    currentness at this boundary and requires removed and rewritten sources
    to be their exact bound native rows (``prospective_view``). The created
    framework directory is never walked natively (output policy), so its
    planned subtree is dropped and it is held exactly as the native walk
    holds an existing one. A live member below it refuses.
    """
    from literate_ai.adapters.project_layout_predecessor import prospective_view

    if (
        type(live) is not tuple
        or len(live) != 4
        or type(live[3]) is not LiteralConsumerCensus
    ):
        _fail("scoped live source capture with its typed census required")
    nodes, contents, held, census = live
    nodes, contents = dict(nodes), dict(contents)
    prospective_view(predecessor, snapshot.root, nodes, contents, None)
    framework = context.framework_root.relative_to(snapshot.root).as_posix()
    # The issued CHAIN creates the framework directory (P_meta), also when a
    # later link (P_cat) extends it: the latest link creating it wins.
    link, created = predecessor, None
    while link is not None and created is None:
        created = link.created.get(framework)
        link = link.previous
    if (
        created is None
        or created["kind"] != "directory"
        or any(
            row["path"] == framework or row["path"].startswith(framework + "/")
            for row in held
        )
    ):
        _fail("planned framework directory is not the predecessor's creation")
    for path in [
        path for path in nodes if path == framework or path.startswith(framework + "/")
    ]:
        if "planned" not in nodes[path]:
            _fail("live member below the planned framework directory")
        nodes.pop(path)
        contents.pop(path, None)
    held = (
        *held,
        {
            "path": framework,
            "kind": "unopened-output",
            "reason": _OUTPUT_POLICY,
            "source": False,
        },
    )
    return (
        nodes,
        contents,
        tuple(sorted(held, key=lambda row: (row["path"], row["kind"]))),
        census,
    )


def _capture_bound_source_scope(
    root,
    expected,
    *,
    required_paths=None,
    excluded_roots=(),
    owner_scopes=None,
    consumer_literals=None,
):
    """Internal original native-root capture; never synthesize ProjectContext.

    Optional exact retained paths select READ scope only. Original producer scope
    and live root/metadata custody must already be admitted by its original owner.
    Unknown ordinary namespace remains an explicit missing closure fact.
    """
    if (
        type(expected) is not tuple
        or len(expected) not in {3, 5}
        or any(type(value) is not int for value in expected)
    ):
        _fail("original native source-root witness required")
    if required_paths is not None and (
        type(required_paths) is not tuple or len(required_paths) > _MAX_ENTRIES
    ):
        _fail("bounded exact original retained scope required")
    if type(excluded_roots) is not tuple or len(excluded_roots) > _MAX_ENTRIES:
        _fail("bounded original exclusion scope required")
    if owner_scopes is not None:
        if (
            required_paths is not None
            or type(owner_scopes) is not tuple
            or len(owner_scopes) != 2
            or any(type(value) is not tuple for value in owner_scopes)
            or sum(len(value) for value in owner_scopes) > _MAX_ENTRIES
        ):
            _fail("bounded framework owner scope required")
        for path in (*owner_scopes[0], *owner_scopes[1]):
            canonical_relative_posix_path(path, label="framework owner scope")
    for path in (*(required_paths or ()), *excluded_roots):
        canonical_relative_posix_path(path, label="original retained source path")
    if consumer_literals is not None and (
        owner_scopes is None
        or type(consumer_literals) is not tuple
        or len(consumer_literals) > _MAX_ENTRIES
        or any(type(path) is not str for path in consumer_literals)
    ):
        _fail("bounded consumer literal set required")
    require_safe_directory(root)
    nodes, contents, held = {}, {}, []
    total = entries = scanned = candidates = 0
    census = hashlib.sha256()
    pattern = (
        re.compile(
            b"|".join(
                re.escape(path.encode("utf-8"))
                for path in sorted(consumer_literals, key=len, reverse=True)
            )
        )
        if consumer_literals
        else None
    )

    def hold(path, kind, reason, *, source=True):
        held.append({"path": path, "kind": kind, "reason": reason, "source": source})

    # Design §9: the read set R is every node this capture opened OR stat'ed,
    # bounded by ``_MAX_ENTRIES``. Every such node is charged once. A
    # framework-scope node beyond the bound refuses (as before). Below the
    # owner's scopes (reference consumers), reaching the bound STOPS the
    # consumer observation: one typed ``unresolved-consumer`` blocker names
    # where it stopped and nothing later there is opened or stat'ed. The
    # consumer closure is then explicitly incomplete, never assumed.
    state = _budget()
    charged: set = state["charged"]
    exhausted: list = state["exhausted"]
    # Per capture: whether THIS walk stopped its consumer observation. A
    # currentness re-capture re-reads only already-charged nodes (charged
    # once per operation) and stops at the same first uncharged consumer.
    stopped: list = []

    def charge(path, *, consumer):
        path = (str(root), path)
        if path in charged:
            return True
        if len(charged) >= _MAX_ENTRIES:
            if not consumer:
                if not exhausted:
                    _fail("bounded source read set exceeded")
                # The bound was already reached by reference consumers: this
                # framework member stays unobserved and the plan is blocked
                # by that typed unresolved row (never silently complete).
                hold(
                    path[1],
                    "read-bound",
                    "not observed: the read set bound was already reached",
                )
                return False
            if not stopped:
                stopped.append(path[1])
                if not exhausted:
                    exhausted.append(path[1])
                hold(
                    path[1],
                    "unresolved-consumer",
                    "reference consumers unresolved: the read set reached the "
                    f"owner's bound of {_MAX_ENTRIES} opened or stat'ed nodes at "
                    f"{path[1]}; later application members were not opened or "
                    "stat'ed, so incoming references to moved framework paths "
                    "cannot be excluded",
                )
            return False
        charged.add(path)
        return True

    def visit(cursor, relative, depth, markdown=False):
        # ``markdown``: an unscoped directory below the owner's scopes. Its
        # directories and Markdown documents (link consumers) are observed
        # and charged; every other member is a literal-consumer candidate:
        # never charged (the documentation reference owner's rule), skipped
        # in pass 1, and in pass 2 stat'ed and stream-scanned (``_scan``)
        # for the moved-path bytes only when non-empty.
        nonlocal total, entries, scanned, candidates
        before = os.stat(cursor) if os.name == "nt" else os.fstat(cursor)
        with os.scandir(cursor) as directory:
            names, directories = [], set()
            for entry in directory:
                if owner_scopes is not None:
                    try:
                        is_directory = entry.is_dir(follow_symlinks=False)
                    except OSError:
                        is_directory = False
                    if is_directory:
                        directories.add(entry.name)
                    elif (
                        markdown
                        and consumer_literals is None
                        and not entry.name.endswith(_MARKDOWN)
                    ):
                        continue
                names.append(entry.name)
                if (
                    markdown
                    and entry.name not in directories
                    and not entry.name.endswith(_MARKDOWN)
                ):
                    continue  # streamed literal candidate: never charged
                entries += 1
                if entries > _MAX_ENTRIES:
                    _fail("bounded source census entry limit exceeded")
        if relative and ".git" in names:
            hold(
                relative, "independent-git", "original independent repository boundary"
            )
            return
        aliases = {}
        for name in names:
            aliases.setdefault(
                unicodedata.normalize("NFC", name.casefold()), []
            ).append(name)

        def consumer_side(name):
            path = name if not relative else relative + "/" + name
            return owner_scopes is not None and (
                markdown or not _scoped(path, *owner_scopes)
            )

        # Scoped (framework) members are observed and charged BEFORE the
        # reference-consumer members of the same directory, so a consumer
        # read bound never starves the framework observation here.
        for name in sorted(names, key=lambda item: (consumer_side(item), item)):
            path = name if not relative else relative + "/" + name
            retained_litai = (
                name == "litai"
                and required_paths is not None
                and any(
                    target == path or target.startswith(path + "/")
                    for target in required_paths
                )
            )
            if name == ".git" or (name in _OUTPUTS and not retained_litai):
                hold(path, "unopened-output", _OUTPUT_POLICY, source=False)
                continue
            private_name = name.casefold()
            private_base = private_name
            for suffix in ("-wal", "-shm", "-journal"):
                if private_base.endswith(suffix):
                    private_base = private_base.removesuffix(suffix)
                    break
            if (
                private_name in _PRIVATE
                or private_name.startswith(".env.")
                or private_base.endswith(_PRIVATE_SUFFIXES)
            ):
                explicitly_excluded = any(
                    path == value or path.startswith(value + "/")
                    for value in excluded_roots
                )
                hold(
                    path,
                    "private-state",
                    "private/session state stays unopened",
                    source=not explicitly_excluded,
                )
                continue
            try:
                canonical_relative_posix_path(path, label="source observation member")
            except (TypeError, ValueError):
                hold(
                    path,
                    "nonportable-name",
                    "native member stays outside portable placement",
                )
                continue
            if len(aliases[unicodedata.normalize("NFC", name.casefold())]) != 1:
                hold(path, "portable-alias", "ambiguous source namespace")
                continue
            if any(
                path == value or path.startswith(value + "/")
                for value in excluded_roots
            ):
                hold(
                    path,
                    "original-excluded",
                    "original retained exclusion; no disposal permission",
                    source=False,
                )
                continue
            if required_paths is not None and not any(
                target == path or target.startswith(path + "/")
                for target in required_paths
            ):
                hold(
                    path,
                    "undeclared-source",
                    "ordinary source outside original retained scope remains unopened",
                )
                continue
            unscoped = owner_scopes is not None and (
                markdown or not _scoped(path, *owner_scopes)
            )
            if unscoped and not markdown:
                # The scope boundary: the name stays censused (and opaque to
                # every completeness decision) in its scoped parent.
                hold(
                    path,
                    "unscoped-source",
                    "outside the framework owner's scopes; only reference "
                    "consumers below it are observed; no ownership asserted",
                )
            if unscoped and name not in directories and not name.endswith(_MARKDOWN):
                if consumer_literals is None:
                    continue  # pass 1: literal consumers are pass 2's
                # A literal-consumer candidate: native facts only, then a
                # bounded stream scan for the exact moved-path bytes. Empty
                # files cannot hold one and are never opened. Nothing is
                # hashed or retained unless it matches (then it is captured
                # like any source and the selector's consumer check runs).
                if stopped or not charge(path, consumer=True):
                    continue
                named = _named(cursor, name)
                if stat_is_link_or_reparse(named):
                    hold(path, "alias", "source link/reparse target never opened")
                    continue
                if not stat.S_ISREG(named.st_mode) or named.st_nlink != 1:
                    hold(path, "special", "non-direct regular source member not opened")
                    continue
                if named.st_dev != expected[0]:
                    hold(path, "mount", "foreign device not entered")
                    continue
                candidates += 1
                census.update(
                    canonical_relative_posix_path(path, label="consumer")
                    .as_posix()
                    .encode("utf-8")
                    + b"\0"
                    + repr(_stamp(named)).encode("ascii")
                    + b"\n"
                )
                if not named.st_size:
                    continue
                if named.st_size > _MAX_FILE or scanned + named.st_size > _MAX_BYTES:
                    hold(
                        path,
                        "unresolved-consumer",
                        "reference consumers unresolved: application file beyond "
                        "the owner's byte bound was not scanned",
                    )
                    continue
                scanned += named.st_size
                if not pattern or not _scan(cursor, name, root / path, named, pattern):
                    continue
                if total + named.st_size > _MAX_BYTES:
                    hold(
                        path,
                        "byte-bound",
                        "opaque source member not opened beyond bound",
                    )
                    continue
                content = _read(cursor, name, root / path, named)
                contents[path] = content
                total += len(content)
                nodes[path] = {
                    "kind": "file",
                    "mode": stat.S_IMODE(named.st_mode),
                    "stamp": _stamp(named),
                    "identity": "sha256:" + hashlib.sha256(content).hexdigest(),
                    "size": len(content),
                }
                continue
            if stopped and unscoped:
                continue  # consumer observation stopped at the read bound
            if not charge(path, consumer=bool(unscoped)):
                continue
            named = _named(cursor, name)
            row = {
                "kind": "directory" if stat.S_ISDIR(named.st_mode) else "file",
                "mode": stat.S_IMODE(named.st_mode),
                "stamp": _stamp(named),
            }
            if stat_is_link_or_reparse(named):
                hold(path, "alias", "source link/reparse target never opened")
                continue
            if named.st_dev != expected[0]:
                hold(path, "mount", "foreign device not entered")
                continue
            nodes[path] = row
            if stat.S_ISDIR(named.st_mode):
                if depth >= _MAX_DEPTH:
                    hold(path, "depth-bound", "source subtree not entered beyond bound")
                    continue
                with _child_cursor(
                    cursor, name, root / path, _identity(named)
                ) as child:
                    visit(child, path, depth + 1, unscoped)
                if _stamp(_named(cursor, name)) != _stamp(named):
                    _fail("source directory inventory changed")
            elif stat.S_ISREG(named.st_mode) and named.st_nlink == 1:
                if named.st_size > _MAX_FILE or total + named.st_size > _MAX_BYTES:
                    hold(
                        path,
                        "byte-bound",
                        "opaque source member not opened beyond bound",
                    )
                    continue
                content = _read(cursor, name, root / path, named)
                contents[path] = content
                total += len(content)
                row.update(
                    identity="sha256:" + hashlib.sha256(content).hexdigest(),
                    size=len(content),
                )
            else:
                hold(path, "special", "non-direct regular source member not opened")
        after = os.stat(cursor) if os.name == "nt" else os.fstat(cursor)
        if _stamp(after) != _stamp(before):
            _fail("source directory changed during census")

    charge(".", consumer=False)
    with _root_cursor(root, expected[:3]) as cursor:
        if len(expected) == 5:
            opened = os.stat(cursor) if os.name == "nt" else os.fstat(cursor)
            if (*_identity(opened), opened.st_uid, opened.st_gid) != expected:
                _fail("original source-root ownership changed")
        visit(cursor, "", 0)
        if len(expected) == 5:
            closing = os.stat(cursor) if os.name == "nt" else os.fstat(cursor)
            if (*_identity(closing), closing.st_uid, closing.st_gid) != expected:
                _fail("original source-root ownership changed while captured")
    result = (
        nodes,
        contents,
        tuple(sorted(held, key=lambda row: (row["path"], row["kind"]))),
    )
    if consumer_literals is None:
        return result
    # Currentness of every streamed literal candidate (path + full native
    # stamp): a typed non-path fact the caller's closing capture compares.
    return (
        *result,
        LiteralConsumerCensus("sha256:" + census.hexdigest(), candidates),
    )


def _scan(cursor, name, path, before, pattern):
    """Stream one candidate for the literal pattern; bounded, never retained.

    Same leaf protocol as ``_read`` (no-follow open under the held parent,
    stamp equal before, during and after); chunks overlap by the longest
    literal so a match across a chunk boundary is found.
    """
    kernel = handle = descriptor = None
    width = max(len(item) for item in pattern.pattern.split(b"|")) + 8
    try:
        if os.name == "nt":
            from literate_ai._cache_lock import _default_windows_kernel32

            kernel = _default_windows_kernel32()
            handle = kernel.open_reparse_aware(
                str(path), share_delete=False, share_write=True
            )
            if _stamp(_named(cursor, name)) != _stamp(before):
                _fail("source leaf replaced before scan")
        flags = (
            os.O_RDONLY
            | getattr(os, "O_NOFOLLOW", 0)
            | getattr(os, "O_NONBLOCK", 0)
            | getattr(os, "O_BINARY", 0)
        )
        descriptor = (
            os.open(path, flags)
            if os.name == "nt"
            else os.open(name, flags, dir_fd=cursor)
        )
        opened = os.fstat(descriptor)
        if not stat.S_ISREG(opened.st_mode) or _stamp(opened) != _stamp(before):
            _fail("source leaf changed while opening")
        found, tail, seen = False, b"", 0
        while seen <= before.st_size:
            chunk = os.read(descriptor, 1024 * 1024)
            if not chunk:
                break
            seen += len(chunk)
            window = tail + chunk
            if pattern.search(window):
                found = True
                break
            tail = window[-width:]
        if (
            (not found and seen != before.st_size)
            or _stamp(os.fstat(descriptor)) != _stamp(before)
            or _stamp(_named(cursor, name)) != _stamp(before)
        ):
            _fail("source leaf changed while scanning")
        return found
    finally:
        if descriptor is not None:
            os.close(descriptor)
        if handle is not None:
            kernel.close(handle)


def _close_bound_source_nodes(root, expected, nodes, *, metadata_directories=False):
    """Close original native facts AFTER all foreign owner callbacks, no payload.

    This is not admission or a baseline: the original live owner supplies ONLY
    the exact facts from its already closed capture. Leaf bytes were freshly
    hashed at this boundary; inode/full-stamp checks close subsequent drift.
    """
    children = {}
    for path, row in nodes.items():
        parent, _separator, name = path.rpartition("/")
        if parent and (parent not in nodes or nodes[parent]["kind"] != "directory"):
            _fail("original closing source ancestry is incomplete")
        children.setdefault(parent, []).append((name, path, row))

    def same(native, row):
        if stat_is_link_or_reparse(native):
            return False
        observed = _stamp(native)
        original = row["stamp"]
        if row["kind"] == "directory" and metadata_directories:
            return observed[:3] == original[:3]
        return observed == original

    state = _budget()

    def visit(cursor, relative):
        for name, path, row in sorted(children.get(relative, ())):
            _charge_framework_read(state, root, path)
            native = _named(cursor, name)
            if not same(native, row):
                _fail("original selected native input changed at closing")
            if row["kind"] == "directory":
                with _child_cursor(
                    cursor, name, root / path, _identity(native)
                ) as child:
                    visit(child, path)
            if not same(_named(cursor, name), row):
                _fail("original selected native input changed during closing")

    with _root_cursor(root, expected[:3]) as cursor:
        visit(cursor, "")
        if len(expected) == 5:
            native = os.stat(cursor) if os.name == "nt" else os.fstat(cursor)
            if (*_identity(native), native.st_uid, native.st_gid) != expected:
                _fail("original source-root ownership changed at closing")


def capture_framework_reference_targets(root, expected, coordinates):
    """Observe finite public reference names, never their payload or ownership."""
    if (
        type(coordinates) is not tuple
        or len(coordinates) > _MAX_ENTRIES
        or any(type(path) is not str for path in coordinates)
        or len(set(coordinates)) != len(coordinates)
        or sum(len(path.encode("utf-8")) for path in coordinates) > _MAX_BYTES
    ):
        _fail("bounded original reference coordinates required")
    trie = {}
    for path in coordinates:
        try:
            canonical_relative_posix_path(path, label="framework reference target")
        except (TypeError, ValueError):
            continue
        parts = path.split("/")
        if (
            len(parts) < 3
            or len(parts) > _MAX_DEPTH
            or parts[0] != "litai"
            or parts[1]
            not in {
                "components",
                "samples",
                "flavors",
                "skills",
                "workflows",
                "routing",
            }
            or any(
                part.casefold() in _PRIVATE
                or part.casefold().startswith(".env.")
                or part.casefold().endswith(_PRIVATE_SUFFIXES)
                or part in _OUTPUTS
                or part.casefold() in {".git", ".literate"}
                for part in parts[1:]
            )
        ):
            continue
        branch = trie
        for part in parts:
            branch = branch.setdefault(part, {})
        branch[""] = None
    if not trie:
        return {}
    nodes = {}
    scanned = 0

    state = _budget()

    def visit(cursor, relative, branches):
        nonlocal scanned
        before = os.stat(cursor) if os.name == "nt" else os.fstat(cursor)
        if relative:
            try:
                _charge_framework_read(state, root, relative + "/.git")
                _named(cursor, ".git")
            except FileNotFoundError:
                pass
            else:
                _fail("reference target enters an independent Git namespace")
        wanted = {name: children for name, children in branches.items() if name}
        if not wanted:
            return
        aliases = {unicodedata.normalize("NFC", name.casefold()): [] for name in wanted}
        with os.scandir(cursor) as entries:
            for entry in entries:
                scanned += 1
                if scanned > _MAX_ENTRIES:
                    _fail("reference target ancestry census exceeds original bound")
                alias = unicodedata.normalize("NFC", entry.name.casefold())
                if alias in aliases:
                    aliases[alias].append(entry.name)
        for name, children in sorted(wanted.items()):
            matches = aliases[unicodedata.normalize("NFC", name.casefold())]
            if not matches:
                continue
            if matches != [name]:
                _fail("reference target has a portable alias")
            path = relative + "/" + name if relative else name
            _charge_framework_read(state, root, path)
            named = _named(cursor, name)
            if stat_is_link_or_reparse(named) or named.st_dev != expected[0]:
                _fail("reference target ancestry is redirected or on a foreign device")
            if stat.S_ISDIR(named.st_mode):
                nodes[path] = {
                    "kind": "directory",
                    "mode": stat.S_IMODE(named.st_mode),
                    "stamp": _identity(named),
                }
                with _child_cursor(
                    cursor, name, root / path, _identity(named)
                ) as child:
                    visit(child, path, children)
                if _identity(_named(cursor, name)) != _identity(named):
                    _fail("reference target directory replaced during capture")
            elif "" in children and stat.S_ISREG(named.st_mode) and named.st_nlink == 1:
                nodes[path] = {
                    "kind": "file",
                    "mode": stat.S_IMODE(named.st_mode),
                    "stamp": _stamp(named),
                }
                if _stamp(_named(cursor, name)) != _stamp(named):
                    _fail("reference target replaced during capture")
            else:
                _fail("reference target is not an original direct regular member")
            if len(nodes) > _MAX_ENTRIES:
                _fail("reference target native facts exceed original bound")
        after = os.stat(cursor) if os.name == "nt" else os.fstat(cursor)
        if _stamp(after) != _stamp(before):
            _fail("reference target parent changed during capture")

    with _root_cursor(root, expected[:3]) as cursor:
        if len(expected) == 5:
            native = os.stat(cursor) if os.name == "nt" else os.fstat(cursor)
            if (*_identity(native), native.st_uid, native.st_gid) != expected:
                _fail("original reference root ownership changed")
        visit(cursor, "", trie)
        if len(expected) == 5:
            native = os.stat(cursor) if os.name == "nt" else os.fstat(cursor)
            if (*_identity(native), native.st_uid, native.st_gid) != expected:
                _fail("original reference root ownership changed at closing")
    return nodes


def _bind_reference_target_capture(function):
    namespace = globals()
    missing = object()
    names = (
        "_root_cursor",
        "_child_cursor",
        "_windows_directory",
        "_named",
        "_identity",
        "_stamp",
        "_fail",
        "stat_is_link_or_reparse",
        "canonical_relative_posix_path",
        "_MAX_ENTRIES",
        "_MAX_BYTES",
        "_MAX_DEPTH",
        "_PRIVATE",
        "_PRIVATE_SUFFIXES",
        "_OUTPUTS",
        "os",
        "stat",
        "unicodedata",
        "ProjectLayoutPlanError",
    )
    bindings = tuple((namespace, name, namespace[name]) for name in names)
    bindings += tuple(
        (vars(module), name, vars(module).get(name, missing))
        for module, fields in (
            (
                os,
                (
                    "open",
                    "close",
                    "stat",
                    "lstat",
                    "fstat",
                    "scandir",
                    "name",
                    "O_RDONLY",
                    "O_DIRECTORY",
                    "O_NOFOLLOW",
                    "O_CLOEXEC",
                ),
            ),
            (stat, ("S_ISREG", "S_ISDIR", "S_IMODE")),
            (unicodedata, ("normalize",)),
        )
        for name in fields
    )
    reparse_globals = stat_is_link_or_reparse.__globals__
    path_globals = canonical_relative_posix_path.__globals__
    bindings += (
        tuple(
            (reparse_globals, name, reparse_globals[name])
            for name in ("stat", "_WINDOWS_REPARSE_POINT")
        )
        + tuple(
            (path_globals, name, path_globals[name])
            for name in (
                "unicodedata",
                "PurePosixPath",
                "PureWindowsPath",
                "_WINDOWS_DEVICE_NAMES",
                "_WINDOWS_DRIVE_PREFIX",
                "_WINDOWS_FORBIDDEN_CHARACTERS",
            )
        )
        + ((vars(stat), "S_ISLNK", stat.S_ISLNK),)
    )
    error_type = ProjectLayoutPlanError
    functions = [function]
    for name in names:
        value = namespace[name]
        if hasattr(value, "__code__"):
            functions.append(value)
            if hasattr(value, "__wrapped__"):
                functions.append(value.__wrapped__)
    seals = tuple(
        (
            value,
            value.__code__,
            value.__defaults__,
            value.__kwdefaults__,
            tuple((value.__kwdefaults__ or {}).items()),
        )
        for value in functions
    )
    outputs = frozenset(_OUTPUTS)

    def check():
        if (
            any(
                where.get(name, missing) is not value for where, name, value in bindings
            )
            or any(
                fn.__code__ is not code
                or fn.__defaults__ is not defaults
                or fn.__kwdefaults__ is not keywords
                or len(fn.__kwdefaults__ or {}) != len(items)
                or any(type(key) is not str for key in (fn.__kwdefaults__ or {}))
                or any(
                    (fn.__kwdefaults__ or {}).get(key) is not value
                    for key, value in items
                )
                for fn, code, defaults, keywords, items in seals
            )
            or any(type(value) is not str for value in _OUTPUTS)
            or frozenset(_OUTPUTS) != outputs
        ):
            raise error_type(
                "framework_source_changed",
                "original reference observation delegate changed",
            )

    code = check.__code__

    def capture(root, expected, coordinates):
        if (
            check.__code__ is not code
            or check.__defaults__ is not None
            or check.__kwdefaults__ is not None
        ):
            raise error_type(
                "framework_source_changed", "original reference checker changed"
            )
        check()
        result = function(root, expected, coordinates)
        if (
            check.__code__ is not code
            or check.__defaults__ is not None
            or check.__kwdefaults__ is not None
        ):
            raise error_type(
                "framework_source_changed", "original reference checker changed"
            )
        check()
        return result

    return capture


capture_framework_reference_targets = _bind_reference_target_capture(
    capture_framework_reference_targets
)

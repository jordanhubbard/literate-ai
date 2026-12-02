"""§7.3 historical-ladder compatibility (PROJECT-LAYOUT-001).

Design: pl-hist-factory/SECTION-7.3-COMPAT-DESIGN.md rev10. Candidate-owned
code only: it never executes old code, never writes historical-format records,
never admits observed members as owner residue, never rebaselines a journal and
never claims creation security.

IMPLEMENTED (each fails closed with a typed refusal):

* held-descriptor I/O: every leaf is opened ``O_NOFOLLOW`` relative to a held
  parent descriptor; bytes, security and ``fstat`` come from the SAME open
  descriptor and are bracketed by ``fstat`` before and after (the discipline
  of ``project_layout_filesystem._read`` and
  ``native_security_identity_of_handle``); leaf names and coordinates are
  validated (no separator, ``..``, NUL or absolute path);
* the private host ANCHOR root (§2): environment-only resolution,
  terminal-root separation N1/N2/N3, read-only chain validation (never chmod),
  suffix creation relative to HELD ancestor descriptors (never a path-based
  ``mkdir`` after validation);
* anchor RECORDS (§3): attempts, exclusive anchors, full object/control
  identity, legal two-phase coordinate transitions whose ``done`` path is
  re-verified live (a done record is not a live verdict);
* the retained set Q change detector and the child-set rule (rev3/rev4);
* declared-rename ctime-only normalization and per-row transfer resume (§6.3);
* the closed HISTORICAL SHAPES (L3, L4, L5a, L5b) and the owner-issued
  read-only PROJECTION (§6.7) that ``orphan_recovery_plan`` binds into U:
  the metadata journal's ``original/`` slots verified by recorded node,
  identity and mode; the rev7 produced-copy transfer rows (L3/L4/L5b); the
  §6.2 complete public joins decoded by the candidate owners (L5a); the
  retained set Q; ``source_projection_refused`` before any effect.

* the scoped historical RECOVERY (handoff steps 3-4; ``recover_historical``,
  called by the composer's ``--recover`` on a historical U):
  - private anchors: ``S/<project-key>/<d(U)>/planned.json`` (the complete
    planned U and projection, so the user-visible U stays stable across
    progress: ``historical_anchor_state`` reports the ANCHORED U while a
    recovery is active), bounded attempts ``attempt-<n>.json``, per-attempt
    anchors under ``a<n>/``; every candidate object (progress journals
    ``litai/.literate/<owner>-recovery-<d(U,n)>``, the metadata-recovery
    journal and H in the Git administration) is prepared, fsynced and
    anchored BEFORE any effect (``opened-<n>.json``); unopened attempts are
    preserved and listed, never adopted;
  - A1: the candidate framework/catalog owners recover in their own
    internal order (renewals inside F4/C3); their historical ``rolled-back``
    marker writes are replaced, through ``project_layout_historical_scope``,
    by staged -> anchored -> published terminal records in the progress
    journal; the Q check runs as an owner fence before every owner effect;
  - Q subtracts the A1-proven coordinates decoded by the owners
    (``_a1_effects``); directories on an effect path are child-checked
    (rev4 §4: live ⊆ P ∪ E ∪ N, P − E ⊆ live);
  - M1-a (M0/M1 checks, M3, M4; M2/M6 not performed; M5 -> terminal record);
  - the fresh selection with closure equality (``refuse_prospective``) and
    the declared-rename transfers into H, witnessed in S (prepare, rename,
    post-move facts, done) with per-row resume;
  - ``recovery-complete.json``;
* H archival under V (§7; ``archive_historical``: H1-H4, two-phase
  transitions) ending in the typed §7.5 conflict.

DEPARTURE (stated for review): no update ENVELOPE is published for the
historical recovery (rev10 §3.1 lists one). Its bootstrap role is taken by the
host anchors in S, which are independent of every project-held record; the
completion record binds the attempt, H and the metadata-recovery journal.

The fresh update V on a PROTECTING root: ``project_layout_historical_
retention`` (Q re-validation, A4 exact-row exclusion, A5 disjointness with
the child-set rule, the A3 coordinate and classification, V's witnessed
history directory, no anchor retirement). Detection reports the root LEGACY
with protected retention; V's metadata planning refuses
``historical_retained_update_owners`` after A3's checks, at the issued
predecessor contract (see that module and ``UNRESOLVED``).

UNRESOLVED items (``UNRESOLVED``) are explicit typed refusals, never waived.
"""

from __future__ import annotations

import contextvars
import errno
import hashlib
import json
import os
import stat
from collections.abc import Iterator, Mapping
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
from pathlib import Path

from literate_ai.adapters import project_layout_historical_native as _native
from literate_ai.adapters.project_layout_planning import ProjectLayoutPlanError
from literate_ai.contracts import canonical_identity, canonical_json_bytes

ANCHOR_SCHEMA = "literate-ai/layout-recovery-anchor@2"
ATTEMPT_SCHEMA = "literate-ai/layout-recovery-attempt@1"
MOVE_SCHEMA = "literate-ai/layout-recovery-move@1"
PROJECTION_SCHEMA = "literate-ai/layout-historical-projection@1"
ANCHOR_DIRECTORY = "layout-recovery"
MAX_ATTEMPTS = 8
MAX_ANCHOR_BYTES = 64 * 1024
MAX_FILE_BYTES = 16 * 1024 * 1024  # project_layout_planning._MAX_FILE_BYTES
MAX_DIRECTORY_ENTRIES = 4096
MAX_RETAINED_ROWS = 20000
_CTIME = 5  # index of the cross-API ctime in project_layout_planning._stamp

_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)
_DIRECTORY_FLAGS = (
    os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | _O_NOFOLLOW | _O_CLOEXEC
)
_FILE_FLAGS = (
    os.O_RDONLY
    | _O_NOFOLLOW
    | getattr(os, "O_NONBLOCK", 0)
    | _O_CLOEXEC
    | getattr(os, "O_BINARY", 0)
)

# Explicit UNRESOLVED design items (rev10). Each is a typed refusal with a
# named code; none is waived or treated as accepted.
UNRESOLVED = {
    "historical_source_unproven": (
        "a ddbd8640f metadata copy has no complete public ownership join "
        "(rev10 §6.4); it stays retained and blocks its fresh target"
    ),
    "historical_copy_node_unrecorded": (
        "ddbd8640f records no placed_node for produced metadata copies (B3); "
        "only the public-source route (§6) may apply"
    ),
    "historical_fact_unverified": (
        "a producer fact the design marks [verify] has not been confirmed"
    ),
    "historical_coordination_scope": (
        "the four authentic producers journal in the Git administration "
        "directory of a worktree toplevel; no historical chain journals at a "
        "project-scoped coordinate, so no anchor binding is defined for it"
    ),
    "historical_retained_update_owners": (
        "the issued predecessor chain holds litai as RETAINED-SHARED (a "
        "protected Q-ancestor V did not create; never a creation claim), but "
        "this owner's closure proof or apply still binds a CREATED or APPLIED "
        "framework directory (successors: planned_directory_token without "
        "retained=True) or the metadata owner's A3 journal coordinate and A5 "
        "member-wise placement are not implemented; refused before any write"
    ),
    "historical_platform_native": (
        "the historical anchors, their custody and their privacy proofs are "
        "implemented for POSIX (held directory descriptors, owner euid, mode "
        "0700/0600, no POSIX ACL entries) and native Windows "
        "(project_layout_historical_native: held handles without delete "
        "sharing, owner SID and DACL from the node's own handle, birth below "
        "a privacy-proven parent re-proved through the child's handle). Any "
        "OTHER platform neither creates nor reads anchors; refused before any "
        "write"
    ),
}

# [verify] facts the design relies on, each with its confirmation. A fact
# absent here is UNVERIFIED and refuses ``historical_fact_unverified`` at the
# point that relies on it (``require_fact``).
FACTS = {
    # rev10 §6.2/§6.4: at ddbd8640f only the manifest is rewritten. Confirmed
    # from git objects: ddbd8640f project_layout_migration.py has exactly one
    # ``rewritten[...] =`` assignment (:420, PROJECT_FILENAME); :426 is the row
    # read ``"to": _identity(rewritten[path])``.
    "ddbd_rewrites_only_manifest": "ddbd8640f migration.py:420 (sole assignment)",
    # rev10 §6.4: update-bases is not rewritten at ddbd8640f (same evidence).
    "ddbd_update_bases_not_rewritten": "ddbd8640f migration.py:420 (sole assignment)",
    # rev10 §2.1: no dotenv/.envrc loader in src/literate_ai (grep for
    # dotenv|.envrc|load_dotenv over the candidate at 279ea9527: none).
    "no_project_environment_loader": "grep dotenv|.envrc|load_dotenv: none",
    # The metadata apply moves each original into ``journal/original/<path>``
    # (ddbd8640f migration.py:913-917; the same shape at every later producer)
    # and, for reference edits, root -> ``original/`` then ``edited/`` -> root
    # (ddbd8640f :921-925).
    "original_slots": "ddbd8640f migration.py:913-925",
    # rev10 §6.3 step 2: ``refuse_prospective`` is the candidate's
    # project_layout_predecessor.refuse_prospective (imported at
    # project_update_apply.py:202 and repository_updates.py:861).
    "refuse_prospective_location": "project_layout_predecessor.refuse_prospective",
    # rev10 §2.3 "no ACL entries [platform verify]": POSIX ACL xattrs are read
    # from the HELD descriptor (``_posix_acl_attributes``). Off POSIX the
    # check is unverified and refuses.
    "anchor_acl_posix": "native_security_identity_of_handle (POSIX)",
}


class HistoricalRecoveryError(ProjectLayoutPlanError):
    """Typed refusal; ``code`` is ``project.layout.<suffix>``."""


def _fail(suffix: str, message: str) -> None:
    raise HistoricalRecoveryError(suffix, message)


def refuse_unresolved(item: str, detail: str = "") -> None:
    """Raise the named UNRESOLVED refusal (never a pass)."""
    if item not in UNRESOLVED:
        _fail("historical_unknown_item", f"unknown unresolved item {item!r}")
    _fail(item, UNRESOLVED[item] + (f": {detail}" if detail else ""))


def require_fact(name: str) -> str:
    """The confirmation of a [verify] fact, or the typed refusal."""
    value = FACTS.get(name)
    if not value:
        refuse_unresolved("historical_fact_unverified", name)
    return value


# ---------------------------------------------------------------------------
# Names and held-descriptor I/O (Codex repair 1)
# ---------------------------------------------------------------------------


def leaf_name(name, *, code: str = "coordinate_invalid") -> str:
    """One directory entry name: no separator, ``.``/``..``, NUL or empty."""
    if (
        type(name) is not str
        or not name
        or name in (".", "..")
        or "/" in name
        or "\\" in name
        or "\0" in name
        or len(name.encode("utf-8", "surrogateescape")) > 255
    ):
        _fail(code, f"invalid coordinate name {name!r}")
    return name


def relative_parts(relative, *, code: str = "coordinate_invalid") -> tuple[str, ...]:
    """A canonical relative POSIX coordinate as validated leaf names."""
    from literate_ai.contracts.paths import canonical_relative_posix_path

    try:
        value = canonical_relative_posix_path(relative, label="coordinate")
    except (TypeError, ValueError) as exc:
        raise HistoricalRecoveryError(code, f"invalid coordinate {relative!r}") from exc
    return tuple(leaf_name(part, code=code) for part in value.parts)


def _stamp(info) -> list:
    from literate_ai.adapters.project_layout_planning import _stamp as owner_stamp

    return list(owner_stamp(info))


def _security(descriptor) -> dict:
    if isinstance(descriptor, _native.Held):
        return _native.security(descriptor)
    from literate_ai.adapters.project_layout_native_security import (
        native_security_identity_of_handle,
    )

    return native_security_identity_of_handle(descriptor)


# Platform dispatch of the held primitives: a POSIX directory DESCRIPTOR
# (int), or a held Windows node (``project_layout_historical_native.Held``:
# a handle without delete sharing, so no held component can be renamed,
# deleted or substituted). The POSIX branches are the original code.


def _close(descriptor) -> None:
    if isinstance(descriptor, _native.Held):
        _native.close(descriptor)
    else:
        os.close(descriptor)


def _fstat(descriptor, code: str = "anchor_invalid"):
    if isinstance(descriptor, _native.Held):
        return _native.stat_of(descriptor, code=code)
    return os.fstat(descriptor)


def _mkdir_at(directory, name: str) -> None:
    """Exclusive child directory relative to the HELD parent (``FileExistsError``
    propagates). POSIX: ``mkdirat`` mode 0700 (umask is checked by the
    caller's privacy proof, never corrected). Windows: created below the
    held, privacy-proven parent (inherited DACL), proven by the caller."""
    if isinstance(directory, _native.Held):
        _native.make_directory(directory, leaf_name(name))
    else:
        os.mkdir(name, 0o700, dir_fd=directory)


def _sync_directory(directory) -> None:
    if not isinstance(directory, _native.Held):
        os.fsync(directory)


def _create_at(
    directory,
    name: str,
    data: bytes,
    *,
    code: str,
    private: bool = True,
    on_created=None,
) -> None:
    """Exclusive private leaf relative to the HELD parent holding EVERY byte
    of ``data`` (short writes continue, EINTR retries, a 0-byte write
    refuses), fsynced; ``FileExistsError`` propagates. Windows: an anchor
    record's (``private``) privacy is proven through the new leaf's own
    handle before any byte is written; a project-side control leaf (POSIX:
    created 0600, never privacy-checked) is identity-anchored instead.

    ``on_created((dev, ino))``: called with the new leaf's node as soon as the
    exclusive create succeeded (POSIX: from the new descriptor; Windows: from
    the new native handle; both before the first byte, any flush or close),
    so a later failure in this call still leaves the creator the proof of
    what it created."""
    leaf_name(name, code=code)
    if isinstance(directory, _native.Held):
        # The witness comes from the ORIGINAL new native handle, before any
        # byte, flush or close (``create_file``), as POSIX reads it from the
        # new descriptor.
        _native.create_file(
            directory, name, data, code=code, private=private, on_created=on_created
        )
        return
    handle = os.open(
        name,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | _O_NOFOLLOW | _O_CLOEXEC,
        0o600,
        dir_fd=directory,
    )
    try:
        if on_created is not None:
            info = os.fstat(handle)
            on_created((info.st_dev, info.st_ino))
        view, written = memoryview(data), 0
        while written < len(data):
            try:
                count = os.write(handle, view[written:])
            except InterruptedError:
                continue
            if type(count) is not int or count <= 0 or count > len(data) - written:
                _fail(code, f"short write of {name}")
            written += count
        if os.fstat(handle).st_size != len(data):
            _fail(code, f"incomplete write of {name}")
        os.fsync(handle)
    finally:
        os.close(handle)


def _require_private_leaf(security: dict, name: str) -> None:
    """An anchor file's privacy: POSIX owner euid and mode 0600; Windows the
    NT owner/DACL decision (``project_layout_historical_native``)."""
    if security.get("kind") == "nt" and _native.windows():
        _native.require_private(security, code="anchor_invalid", label=name)
        return
    if (
        security.get("kind") != "posix"
        or security.get("uid") != os.geteuid()
        or security.get("mode") != 0o600
    ):
        _fail("anchor_invalid", f"unsafe anchor file: {name}")


def _open_directory(name: str, parent, code: str):
    if _native.windows():
        path = (
            Path(name) if parent is None else parent.path / leaf_name(name, code=code)
        )
        return _native.open_node(path, directory=True, code=code)
    try:
        if parent is None:
            return os.open(name, _DIRECTORY_FLAGS)
        return os.open(leaf_name(name, code=code), _DIRECTORY_FLAGS, dir_fd=parent)
    except OSError as exc:
        if exc.errno in (errno.ELOOP, errno.ENOTDIR, errno.EMLINK):
            raise HistoricalRecoveryError(
                code, f"link or non-directory at {name!r}"
            ) from exc
        raise


@contextmanager
def held_directory(
    base, parts=(), *, code: str = "coordinate_invalid"
) -> Iterator[int]:
    """Hold ``base`` (its terminal opened no-follow) and each ``part`` below it
    opened no-follow relative to its HELD parent; yield the last descriptor.
    Every descriptor stays open for the duration (ancestor custody)."""
    base = os.fspath(base)
    if not os.path.isabs(base):
        _fail(code, f"coordinate base is not absolute: {base!r}")
    with ExitStack() as stack:
        descriptor = _open_directory(base, None, code)
        stack.callback(_close, descriptor)
        for part in parts:
            descriptor = _open_directory(part, descriptor, code)
            stack.callback(_close, descriptor)
        yield descriptor


@dataclass(frozen=True)
class HeldFile:
    node: list  # [dev, ino, st_mode]
    stamp: list  # project_layout_planning._stamp
    security: dict
    sha256: str
    content: bytes

    def facts(self) -> dict:
        return {"stamp": self.stamp, "security": self.security, "sha256": self.sha256}


def read_held_file(
    directory: int,
    name: str,
    *,
    maximum: int = MAX_FILE_BYTES,
    code: str = "source_changed",
) -> HeldFile:
    """Read ONE regular single-link leaf through ONE no-follow descriptor
    opened relative to the held ``directory``: ``fstat`` before, exact
    bounded reads plus a one-byte growth probe, security from the same
    descriptor, ``fstat`` after, and the name re-bound to the same node.
    Windows: the same discipline through one READ-shared handle
    (``project_layout_historical_native.read_file``)."""
    leaf_name(name, code=code)
    if isinstance(directory, _native.Held):
        named, content, security = _native.read_file(
            directory, name, maximum=maximum, code=code
        )
        return HeldFile(
            [named.st_dev, named.st_ino, named.st_mode],
            _stamp(named),
            security,
            hashlib.sha256(content).hexdigest(),
            content,
        )
    try:
        descriptor = os.open(name, _FILE_FLAGS, dir_fd=directory)
    except OSError as exc:
        if exc.errno in (errno.ELOOP, errno.EMLINK, errno.ENXIO):
            raise HistoricalRecoveryError(code, f"not a direct file: {name}") from exc
        raise
    try:
        before = os.fstat(descriptor)
        if (
            not stat.S_ISREG(before.st_mode)
            or before.st_nlink != 1
            or before.st_size > maximum
        ):
            _fail(code, f"not a bounded regular single-link file: {name}")
        chunks, seen = [], 0
        while seen < before.st_size:
            chunk = os.read(descriptor, min(1024 * 1024, before.st_size - seen))
            if not chunk:
                break
            chunks.append(chunk)
            seen += len(chunk)
        if seen != before.st_size or os.read(descriptor, 1):
            _fail(code, f"file changed size during observation: {name}")
        security = _security(descriptor)
        after = os.fstat(descriptor)
        named = os.stat(name, dir_fd=directory, follow_symlinks=False)
    finally:
        os.close(descriptor)
    if _stamp(before) != _stamp(after) or _stamp(named) != _stamp(before):
        _fail(code, f"file changed during observation: {name}")
    content = b"".join(chunks)
    return HeldFile(
        [before.st_dev, before.st_ino, before.st_mode],
        _stamp(before),
        security,
        hashlib.sha256(content).hexdigest(),
        content,
    )


def observe_held_directory(
    descriptor: int,
    *,
    code: str = "retained_member_changed",
    maximum: int = MAX_DIRECTORY_ENTRIES,
) -> dict:
    """Node, security and the bounded child list of a HELD directory."""
    before = _fstat(descriptor, code)
    if not stat.S_ISDIR(before.st_mode):
        _fail(code, "not a directory")
    children = []
    if isinstance(descriptor, _native.Held):
        # Streamed one entry at a time; refusing at the first entry past the
        # budget closes the search (nothing past ``maximum + 1`` is read).
        stream = _native.children(descriptor, code=code)
        try:
            for name in stream:
                children.append(name)
                if len(children) > maximum:
                    _fail(code, "directory exceeds its entry budget")
        finally:
            stream.close()
    else:
        with os.scandir(descriptor) as entries:
            for entry in entries:
                children.append(entry.name)
                if len(children) > maximum:
                    _fail(code, "directory exceeds its entry budget")
    security = _security(descriptor)
    after = _fstat(descriptor, code)
    if _stamp(before) != _stamp(after):
        _fail(code, "directory changed during observation")
    return {
        "node": [before.st_dev, before.st_ino, before.st_mode],
        "security": security,
        "children": sorted(children),
    }


def _split(path) -> tuple[Path, str]:
    path = Path(os.path.abspath(path))
    return path.parent, leaf_name(path.name)


def _entry(directory, name: str):
    if isinstance(directory, _native.Held):
        return _native.entry(directory, name)
    try:
        return os.stat(name, dir_fd=directory, follow_symlinks=False)
    except FileNotFoundError:
        return None


def file_facts(path, *, code: str = "source_changed") -> dict:
    parent, name = _split(path)
    with held_directory(parent, code=code) as directory:
        return read_held_file(directory, name, code=code).facts()


# ---------------------------------------------------------------------------
# Anchor root (rev10 §2)
# ---------------------------------------------------------------------------


def resolve_anchor_root(environment: Mapping[str, str] | None = None) -> Path:
    """``state_root/layout-recovery`` from the PROCESS environment only.

    W ``resolve_user_paths`` reads only the mapping it is given (process
    environment by default) and never the working directory or any project
    file; this function never passes project-derived values."""
    from literate_ai.adapters.user_paths import resolve_user_paths

    require_fact("no_project_environment_loader")
    paths = resolve_user_paths(
        environment=dict(os.environ if environment is None else environment)
    )
    return Path(paths.state_root) / ANCHOR_DIRECTORY


def node_chain(path: Path) -> list[tuple[int, int]]:
    """(dev, ino) of every EXISTING component from ``/`` to ``path``.

    The path is made real first. The walk then opens each component with
    ``O_NOFOLLOW|O_DIRECTORY`` relative to its HELD parent, so any symlink
    that appears below the resolved start refuses (N3). Stops at the first
    missing component."""
    real = Path(os.path.realpath(path))
    chain = []
    with ExitStack() as stack:
        # Windows: the walk starts at the drive or share root (``anchor``).
        start = real.anchor if _native.windows() else "/"
        descriptor = _open_directory(start, None, "anchor_root_unsafe")
        stack.callback(_close, descriptor)
        info = _fstat(descriptor, "anchor_root_unsafe")
        chain.append((info.st_dev, info.st_ino))
        for part in real.parts[1:]:
            try:
                descriptor = _open_directory(part, descriptor, "anchor_root_unsafe")
            except FileNotFoundError:
                break
            stack.callback(_close, descriptor)
            info = _fstat(descriptor, "anchor_root_unsafe")
            chain.append((info.st_dev, info.st_ino))
    return chain


def _terminal(path: Path) -> tuple[int, int] | None:
    chain = node_chain(path)
    if len(chain) != len(Path(os.path.realpath(path)).parts):
        return None  # the terminal does not exist
    return chain[-1]


def separation_problems(anchor_root: Path, project_root: Path, git_admin: Path | None):
    """N1/N2 over TERMINAL custody roots only (rev10 §2.2). Common ancestors
    such as ``/`` or the home directory never refuse."""
    problems = []
    s_chain = node_chain(anchor_root)
    s_terminal = _terminal(anchor_root)
    for label, other in (
        ("project root", project_root),
        ("git administration", git_admin),
    ):
        if other is None:
            continue
        terminal = _terminal(other)
        if terminal is None:
            problems.append(f"{label} is unavailable")
            continue
        if terminal in s_chain:  # N1: S inside or aliased into R/A
            problems.append(f"anchor root is inside or aliased into the {label}")
        if s_terminal is not None and s_terminal in node_chain(other):  # N2
            problems.append(f"the {label} is inside or aliased into the anchor root")
    return problems


def require_anchor_separation(anchor_root, project_root, git_admin) -> None:
    problems = separation_problems(anchor_root, project_root, git_admin)
    if problems:
        _fail("anchor_root_unsafe", "; ".join(problems))


def _require_private_directory(descriptor, label) -> None:
    if isinstance(descriptor, _native.Held):
        # Windows: owner SID is this user's and the DACL grants no other
        # principal (SYSTEM/Administrators aside), read from the held
        # handle; never repaired.
        info = _fstat(descriptor, "anchor_root_unsafe")
        if not stat.S_ISDIR(info.st_mode):
            _fail("anchor_root_unsafe", f"unsafe anchor directory {label}")
        _native.require_private(
            _security(descriptor), code="anchor_root_unsafe", label=label
        )
        return
    info = os.fstat(descriptor)
    if (
        not stat.S_ISDIR(info.st_mode)
        or info.st_uid != os.geteuid()
        or stat.S_IMODE(info.st_mode) != 0o700
    ):
        _fail("anchor_root_unsafe", f"unsafe anchor directory {label}")
    security = _security(descriptor)
    if security.get("kind") != "posix":
        refuse_unresolved("historical_fact_unverified", "anchor ACL check off POSIX")
    require_fact("anchor_acl_posix")
    if any(value is not None for value in security.get("acl", {}).values()):
        _fail("anchor_root_unsafe", f"anchor directory carries ACL entries: {label}")


def _anchor_walk(state_root: Path, target: Path, *, create: bool):
    """Walk ``state_root`` -> ``target`` holding every directory descriptor.
    Returns (stack, terminal descriptor or None, missing paths)."""
    state_root, target = Path(state_root), Path(target)
    try:
        relative = target.relative_to(state_root)
    except ValueError:
        _fail("anchor_root_unsafe", "anchor directory escapes the state root")
    parts = tuple(leaf_name(part, code="anchor_root_unsafe") for part in relative.parts)
    every = [
        state_root,
        *(state_root / Path(*parts[: i + 1]) for i in range(len(parts))),
    ]
    stack = ExitStack()
    try:
        try:
            descriptor = _open_directory(
                os.fspath(state_root), None, "anchor_root_unsafe"
            )
        except FileNotFoundError:
            if create:
                _fail("anchor_root_unsafe", "the state root does not exist")
            stack.close()
            return None, None, every
        stack.callback(_close, descriptor)
        _require_private_directory(descriptor, state_root)
        for index, part in enumerate(parts, start=1):
            try:
                child = _open_directory(part, descriptor, "anchor_root_unsafe")
            except FileNotFoundError:
                if not create:
                    stack.close()
                    return None, None, every[index:]
                try:
                    _mkdir_at(descriptor, part)
                except FileExistsError:
                    pass  # a race: re-validated below, never repaired
                child = _open_directory(part, descriptor, "anchor_root_unsafe")
            stack.callback(_close, child)
            descriptor = child
            _require_private_directory(descriptor, every[index])
        return stack, descriptor, []
    except BaseException:
        stack.close()
        raise


def validate_anchor_chain(state_root: Path, target: Path) -> list[Path]:
    """READ-ONLY validation of every existing component from ``state_root`` to
    ``target`` (held, no-follow, owned by the effective uid, mode 0700, no
    ACL entries). Returns the missing suffix. Never chmods, creates or
    removes anything (rev10 §2.3)."""
    stack, _descriptor, missing = _anchor_walk(state_root, target, create=False)
    if stack is not None:
        stack.close()
    return missing


@contextmanager
def anchor_directory(state_root: Path, target: Path) -> Iterator[int]:
    """Hold the validated anchor directory, creating only MISSING components
    relative to the HELD parent descriptor (``mkdirat`` mode 0700; an existing
    component is re-validated, never repaired; umask is checked, not
    corrected)."""
    require_posix_anchors("anchor directory")
    stack, descriptor, _missing = _anchor_walk(state_root, target, create=True)
    with stack:
        yield descriptor


def require_posix_anchors(detail: str) -> None:
    """The platform gate of every anchor read or write (rev10 §2.3): POSIX
    held descriptors, or the native Windows custody
    (``project_layout_historical_native``); any other platform refuses."""
    if os.name != "posix" and not _native.windows():
        refuse_unresolved("historical_platform_native", detail)


def create_anchor_suffix(state_root: Path, target: Path) -> None:
    require_posix_anchors("anchor creation")
    with anchor_directory(state_root, target):
        pass


def project_key(project_root: Path, git_admin: Path | None) -> str:
    def node(path):
        with held_directory(Path(os.path.realpath(path))) as descriptor:
            info = _fstat(descriptor)
            return [info.st_dev, info.st_ino]

    value = {
        "root": os.path.realpath(project_root),
        "root_node": node(project_root),
        "git_admin": None if git_admin is None else os.path.realpath(git_admin),
        "git_admin_node": None if git_admin is None else node(git_admin),
    }
    return canonical_identity(value).digest


def plan_digest(*parts) -> str:
    return hashlib.sha256(canonical_json_bytes(list(parts))).hexdigest()


# ---------------------------------------------------------------------------
# Anchor records (rev10 §3)
# ---------------------------------------------------------------------------


_CREATED: contextvars.ContextVar = contextvars.ContextVar(
    "historical_anchor_creations", default=None
)


@contextmanager
def creation_witness():
    """Collect THIS writer's own anchor creations inside the block: each
    ``_write_exclusive`` that exclusively CREATED its leaf appends
    ``{"directory", "name", "identity", "node"}`` (the new leaf's (dev, ino)
    from its own new descriptor) right after the exclusive create, before
    any byte, leaf fsync or directory flush, so a failure after creation
    still leaves the writer the exact proof of what it created. A leaf the
    writer did not create (``anchor_conflict``) is never collected."""
    rows: list[dict] = []
    token = _CREATED.set(rows)
    try:
        yield rows
    finally:
        _CREATED.reset(token)


def _write_exclusive(directory, name: str, value: dict) -> dict:
    leaf_name(name, code="anchor_invalid")
    record = {**value}
    record.pop("identity", None)
    record["identity"] = canonical_identity(record).uri
    data = canonical_json_bytes(record) + b"\n"
    if len(data) > MAX_ANCHOR_BYTES:
        _fail("anchor_invalid", "anchor record exceeds its bound")
    collector = _CREATED.get()

    def witness(node):
        if collector is not None:
            collector.append(
                {
                    "directory": str(directory),
                    "name": name,
                    "identity": record["identity"],
                    "node": [node[0], node[1]],
                }
            )

    with held_directory(Path(directory), code="anchor_invalid") as directory_fd:
        try:
            _create_at(
                directory_fd, name, data, code="anchor_invalid", on_created=witness
            )
        except FileExistsError:
            _fail("anchor_conflict", f"anchor already exists: {name}")
        _sync_directory(directory_fd)
    return record


def read_anchor(directory, name: str) -> dict:
    """Validate a private anchor file before ANY use, through ONE held
    descriptor: regular, owner uid, mode 0600, a single link, bounded BEFORE
    and DURING the read, canonical identity."""
    leaf_name(name, code="anchor_invalid")
    with held_directory(Path(directory), code="anchor_invalid") as directory_fd:
        if _entry(directory_fd, name) is None:
            _fail("recovery_unanchored", f"anchor missing: {name}")
        held = read_held_file(
            directory_fd, name, maximum=MAX_ANCHOR_BYTES, code="anchor_invalid"
        )
    _require_private_leaf(held.security, name)
    try:
        record = json.loads(held.content)
        identity = record.pop("identity")
    except (ValueError, KeyError, AttributeError, TypeError) as exc:
        raise HistoricalRecoveryError(
            "anchor_invalid", f"unreadable anchor: {name}"
        ) from exc
    if canonical_identity(record).uri != identity:
        _fail("anchor_invalid", f"anchor identity differs: {name}")
    record["identity"] = identity
    return record


def allocate_attempt(directory: Path, binding: dict) -> int:
    """Exclusively create ``attempt-<n>.json`` for the smallest free n."""
    for number in range(MAX_ATTEMPTS):
        name = f"attempt-{number}.json"
        with held_directory(Path(directory), code="anchor_invalid") as descriptor:
            present = _entry(descriptor, name) is not None
        if present:
            read_anchor(directory, name)  # an existing attempt must be valid
            continue
        _write_exclusive(
            directory, name, {"schema": ATTEMPT_SCHEMA, **binding, "n": number}
        )
        return number
    _fail("recovery_attempts_exhausted", f"{MAX_ATTEMPTS} attempts recorded")


def observe_object(path: Path, controls: tuple[str, ...]) -> dict:
    """Full identity through the HELD directory: its node and security, and
    each control child's node, security and sha256 read from ONE descriptor
    per child (rev10 §3.3)."""
    with held_directory(
        Path(os.path.abspath(path)), code="anchor_object_changed"
    ) as fd:
        directory = observe_held_directory(fd, code="anchor_object_changed")
        result = {
            "directory": {"node": directory["node"], "security": directory["security"]},
            "controls": {},
        }
        for name in controls:
            held = read_held_file(fd, name, code="anchor_object_changed")
            # The ctime joins the node: a same-bytes replacement can reuse a
            # freed inode number, which node identity alone cannot see.
            result["controls"][name] = {
                "node": held.node,
                "ctime": held.stamp[_CTIME],
                "security": held.security,
                "sha256": held.sha256,
            }
    return result


def anchor_object(directory, name, *, binding, kind, coordinates, path, controls):
    """Write the object's anchor AFTER it is fully prepared and fsynced, and
    BEFORE it is published or any payload effect depends on it."""
    leaf_name(kind, code="anchor_invalid")
    return _write_exclusive(
        directory,
        name,
        {
            "schema": ANCHOR_SCHEMA,
            **binding,
            "kind": kind,
            "coordinates": {
                "initial": str(path),
                "legal": [str(c) for c in coordinates],
            },
            **observe_object(path, controls),
        },
    )


def verify_object(record: dict, live: Path) -> None:
    """The live object at ``live`` equals its anchor: directory node and
    security, and every anchored control child's node, security and sha256."""
    try:
        observed = observe_object(live, tuple(record["controls"]))
    except FileNotFoundError as exc:
        raise HistoricalRecoveryError(
            "anchor_object_changed", f"anchored object missing at {live}"
        ) from exc
    if observed["directory"] != record["directory"]:
        _fail("anchor_object_changed", f"anchored directory differs at {live}")
    for name, row in record["controls"].items():
        if observed["controls"].get(name) != row:
            _fail("anchor_object_changed", f"anchored control {name} differs at {live}")


# Coordinate transitions (rev10 §3.4): prepare -> exclusive rename -> done.


def _move_names(kind: str, index: int) -> tuple[str, str]:
    leaf_name(kind, code="anchor_invalid")
    if type(index) is not int or index < 0:
        _fail("anchor_invalid", f"invalid transition index {index!r}")
    return f"move-{kind}-{index}.prepare.json", f"move-{kind}-{index}.done.json"


def _node_at(path) -> tuple[int, int] | None:
    """(dev, ino) of the entry at ``path``, read relative to its HELD parent,
    or None when the parent or the entry is absent."""
    parent, name = _split(path)
    try:
        with held_directory(parent, code="anchor_coordinate_lost") as descriptor:
            info = _entry(descriptor, name)
    except FileNotFoundError:
        return None
    return None if info is None else (info.st_dev, info.st_ino)


def prepare_move(directory, kind, index, *, source, target, node, legal):
    prepare, _done = _move_names(kind, index)
    if [str(source), str(target)] not in [
        [str(a), str(b)] for a, b in zip(legal, legal[1:], strict=False)
    ]:
        _fail(
            "anchor_coordinate_lost",
            f"{kind}: {source} -> {target} is not a legal transition",
        )
    return _write_exclusive(
        directory,
        prepare,
        {
            "schema": MOVE_SCHEMA,
            "kind": kind,
            "index": index,
            "from": str(source),
            "to": str(target),
            "node": list(node),
            "legal": [str(c) for c in legal],
        },
    )


def _prepared(directory, kind, index) -> dict:
    prepare, _done = _move_names(kind, index)
    record = read_anchor(directory, prepare)
    legal = record.get("legal")
    if (
        record.get("schema") != MOVE_SCHEMA
        or record.get("kind") != kind
        or record.get("index") != index
        or type(legal) is not list
        or [record.get("from"), record.get("to")]
        not in [[a, b] for a, b in zip(legal, legal[1:], strict=False)]
        or type(record.get("node")) is not list
        or len(record["node"]) < 2
    ):
        _fail("anchor_invalid", f"{kind}: prepared transition record does not bind it")
    return record


def _require_at_target(prepared: dict) -> None:
    node = tuple(prepared["node"][:2])
    if _node_at(prepared["to"]) != node or _node_at(prepared["from"]) == node:
        _fail(
            "anchor_coordinate_lost",
            f"{prepared['kind']}: anchored node is not at exactly its final coordinate",
        )


def complete_move(directory, kind, index, *, observed_node):
    prepared = _prepared(directory, kind, index)
    _prepare, done = _move_names(kind, index)
    if list(observed_node)[:2] != prepared["node"][:2]:
        _fail(
            "anchor_coordinate_lost", f"{kind}: observed node is not the prepared node"
        )
    _require_at_target(prepared)
    return _write_exclusive(
        directory,
        done,
        {
            "schema": MOVE_SCHEMA,
            "kind": kind,
            "index": index,
            "prepare": prepared["identity"],
            "node": list(prepared["node"]),
        },
    )


def resume_move(directory, kind, index) -> str:
    """Return ``redo`` / ``record-done`` / ``done``. The anchored node is
    looked up ONLY at the prepared ``from``/``to``; anything else refuses. A
    done record is NOT a live verdict: it must bind this kind, index and
    prepared record, and the anchored node must be at the final coordinate
    (and not at the source)."""
    prepared = _prepared(directory, kind, index)
    _prepare, done_name = _move_names(kind, index)
    with held_directory(Path(directory), code="anchor_invalid") as descriptor:
        has_done = _entry(descriptor, done_name) is not None
    if has_done:
        done = read_anchor(directory, done_name)
        if (
            done.get("schema") != MOVE_SCHEMA
            or done.get("kind") != kind
            or done.get("index") != index
            or done.get("prepare") != prepared["identity"]
            or done.get("node") != prepared["node"]
        ):
            _fail("anchor_invalid", f"{kind}: done record does not bind its prepare")
        _require_at_target(prepared)
        return "done"
    node = tuple(prepared["node"][:2])
    at_from = _node_at(prepared["from"]) == node
    at_to = _node_at(prepared["to"]) == node
    if at_from and not at_to:
        return "redo"
    if at_to and not at_from:
        return "record-done"
    _fail(
        "anchor_coordinate_lost",
        f"{kind}: anchored node is not at exactly one legal coordinate",
    )


# ---------------------------------------------------------------------------
# Retained set Q (rev3 I1-I4; rev4 §4)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class RetainedRow:
    path: str
    kind: str
    node: tuple
    digest: str  # sha256 for files; canonical child list digest for directories
    security: dict
    # Files only: the cross-API ctime, so a same-bytes replacement that reuses
    # a freed inode number is still detected. Directories carry None (their
    # ctime moves with permitted child-set changes, rev4 §4).
    ctime: int | None = None

    def to_dict(self) -> dict:
        return {
            "path": self.path,
            "kind": self.kind,
            "node": list(self.node),
            "digest": self.digest,
            "security": self.security,
            "ctime": self.ctime,
        }


def _observe_in(directory: int, name: str, relative: str) -> RetainedRow:
    info = _entry(directory, name)
    if info is None:
        raise FileNotFoundError(relative)
    if stat.S_ISDIR(info.st_mode):
        child = _open_directory(name, directory, "retained_member_changed")
        try:
            observed = observe_held_directory(child)
        finally:
            _close(child)
        if observed["node"][:2] != [info.st_dev, info.st_ino]:
            _fail("retained_member_changed", f"retained directory changed: {relative}")
        return RetainedRow(
            relative,
            "directory",
            tuple(observed["node"]),
            plan_digest(observed["children"]),
            observed["security"],
        )
    if stat.S_ISREG(info.st_mode):
        held = read_held_file(directory, name, code="retained_member_changed")
        return RetainedRow(
            relative,
            "file",
            tuple(held.node),
            held.sha256,
            held.security,
            held.stamp[_CTIME],
        )
    _fail(
        "retained_member_changed",
        f"retained member is not a file or directory: {relative}",
    )


def observe_retained(root: Path, relative: str) -> RetainedRow:
    parts = relative_parts(relative, code="retained_member_changed")
    with held_directory(Path(root), parts[:-1], code="retained_member_changed") as fd:
        return _observe_in(fd, parts[-1], relative)


def retained_changes(root: Path, rows, *, child_checked=frozenset()) -> list[str]:
    """I3: every recorded row equals the live member. Directories whose
    children are governed by the child-set rule skip only the child digest."""
    problems = []
    for row in rows:
        try:
            live = observe_retained(root, row.path)
        except (FileNotFoundError, HistoricalRecoveryError):
            problems.append(f"retained member missing or unsafe: {row.path}")
            continue
        fields = ("kind", "node", "security", "ctime") + (
            () if row.path in child_checked else ("digest",)
        )
        for field in fields:
            if getattr(live, field) != getattr(row, field):
                problems.append(f"retained member {field} changed: {row.path}")
    return problems


def require_retained_unchanged(root, rows, *, child_checked=frozenset()) -> None:
    problems = retained_changes(root, rows, child_checked=child_checked)
    if problems:
        _fail("retained_member_changed", "; ".join(problems))


def child_set_problems(
    live_children, *, protected, moved_out, returned, created
) -> list[str]:
    """rev4 §4: children(D) == (P - X) ∪ R ∪ N exactly."""
    expected = (set(protected) - set(moved_out)) | set(returned) | set(created)
    live = set(live_children)
    problems = [f"foreign child {name}" for name in sorted(live - expected)]
    problems += [f"missing child {name}" for name in sorted(expected - live)]
    return problems


def retained_census(
    base: Path, prefix: str, *, excluded=frozenset(), budget: list | None = None
) -> list[RetainedRow]:
    """Every member below the HELD directory ``base`` (reported under
    ``prefix``) except the ``excluded`` relative paths, walked through held
    descriptors; bounded by ``MAX_RETAINED_ROWS``."""
    budget = [MAX_RETAINED_ROWS] if budget is None else budget
    rows: list[RetainedRow] = []

    def walk(descriptor: int, relative: str) -> None:
        for name in observe_held_directory(descriptor)["children"]:
            leaf_name(name, code="retained_member_changed")
            path = f"{relative}/{name}" if relative else name
            if path in excluded:
                continue
            budget[0] -= 1
            if budget[0] < 0:
                _fail("retained_member_changed", "the retained set exceeds its bound")
            row = _observe_in(descriptor, name, path)
            rows.append(row)
            if row.kind == "directory":
                child = _open_directory(name, descriptor, "retained_member_changed")
                try:
                    walk(child, path)
                finally:
                    _close(child)

    with held_directory(Path(base), code="retained_member_changed") as descriptor:
        walk(descriptor, prefix)
    return rows


# ---------------------------------------------------------------------------
# Declared-rename normalization and transfer resume (rev10 §6.3)
# ---------------------------------------------------------------------------


def without_ctime(stamp) -> tuple:
    values = list(stamp)
    values[_CTIME] = None
    return tuple(values)


def renamed_equal(before: dict, after: dict) -> bool:
    """A journal-declared rename keeps every field and drops ONLY the ctime of
    its stamp on both sides (W project_layout_predecessor ``_without_ctime``;
    IMPLEMENTATION-CONSTRAINTS:19). Security and sha256 stay strict."""
    return (
        without_ctime(before["stamp"]) == without_ctime(after["stamp"])
        and before["security"] == after["security"]
        and before["sha256"] == after["sha256"]
    )


def transfer_state(source: Path, target: Path, fresh: dict, done: dict | None) -> str:
    """Per-row resume: ``pending`` / ``record-done`` / ``done``; else refuse."""
    at_source = _node_at(source) is not None
    at_target = _node_at(target) is not None
    if at_source and not at_target and done is None:
        if file_facts(source) != fresh:
            _fail("source_changed", f"selected source changed: {source}")
        return "pending"
    if at_target and not at_source:
        live = file_facts(target)
        if done is not None:
            if live != done:
                _fail("source_changed", f"transferred member changed: {target}")
            return "done"
        if not renamed_equal(fresh, live):
            _fail(
                "source_changed", f"transferred member differs beyond ctime: {target}"
            )
        return "record-done"
    _fail(
        "anchor_coordinate_lost",
        f"transfer row is not at exactly one coordinate: {source}",
    )


# ---------------------------------------------------------------------------
# Produced-copy predicates (rev7 §2; L3/L4/L5b)
# ---------------------------------------------------------------------------


def content_identity(content: bytes) -> str:
    """The metadata owner's content identity (``project_layout_migration.
    _identity``; the same function at every pinned producer)."""
    from literate_ai.adapters.project_layout_migration import _identity

    return _identity(content)


def produced_copy_problems(held: HeldFile, row: dict) -> list[str]:
    """O1/O2 over ONE held observation: the node equals the recorded
    ``placed_node``, the content identity equals the planned ``to`` and the
    mode equals the recorded mode. A row without ``placed_node`` (ddbd8640f,
    B3) raises ``historical_copy_node_unrecorded`` here."""
    placed = row.get("placed_node")
    if placed is None:
        refuse_unresolved("historical_copy_node_unrecorded")
    problems = []
    if held.node != list(placed):
        problems.append("node differs from placed_node")
    if content_identity(held.content) != row.get("to"):
        problems.append("content differs from the planned after-content")
    if stat.S_IMODE(held.node[2]) != row.get("mode"):
        problems.append("mode differs from the recorded mode")
    return problems


# ---------------------------------------------------------------------------
# Closed historical shapes (handoff step 2)
# ---------------------------------------------------------------------------

_FRAMEWORK_V2 = "literate-ai/project-layout-framework-authority-journal@2"
_FRAMEWORK_V3 = "literate-ai/project-layout-framework-authority-journal@3"
_FRAMEWORK_V4 = "literate-ai/project-layout-framework-authority-journal@4"
_CATALOG_V2 = "literate-ai/project-layout-catalog-continuation-journal@2"
_FRAMEWORK_RENEWAL_V1 = "literate-ai/project-layout-framework-producer-renewal@1"
_CATALOG_RENEWAL_V2 = "literate-ai/catalog-producer-renewal@2"
# ddbd8640f ``_journal`` writes exactly these keys (migration.py:687-693);
# e525a0b14/b887c3aec/0d6fc7b4b add future_nodes, container_node and
# journal_node (e525 :1428-1440; b887 = 0d6fc :1546-1558).
_DDBD_INTENT_KEYS = frozenset({"schema", "edits", "plan", "files", "future_node"})
_PLACED_INTENT_KEYS = frozenset(
    {
        "schema",
        "edits",
        "plan",
        "files",
        "future_node",
        "future_nodes",
        "container_node",
        "journal_node",
    }
)

# The four authentic cases (W tests/critical/test_update_layout_owner_recovery
# ``_HISTORICAL_CASES``; FACTORY-NOTES): placing schemas (the ``_SCHEMA`` each
# producer writes: ddbd ``_JOURNAL_V2``, e525 ``_JOURNAL_V3``, b887 = 0d6fc
# ``_JOURNAL_V4``; catalog @2 when unbound, 0d6fc continuation.py:1288), the
# exact renewal journals, and the metadata journal shape.
HISTORICAL_SHAPES = {
    "L3": {
        "producer": "0d6fc7b4b",
        "framework": _FRAMEWORK_V4,
        "catalog": _CATALOG_V2,
        "renewals": (("catalog", _CATALOG_RENEWAL_V2),),
        "metadata": "placed",
    },
    "L4": {
        "producer": "b887c3aec",
        "framework": _FRAMEWORK_V4,
        "catalog": None,
        "renewals": (("framework", _FRAMEWORK_RENEWAL_V1),),
        "metadata": "placed",
    },
    "L5a": {
        "producer": "ddbd8640f",
        "framework": _FRAMEWORK_V2,
        "catalog": None,
        "renewals": (),
        "metadata": "ddbd",
    },
    "L5b": {
        "producer": "e525a0b14",
        "framework": _FRAMEWORK_V3,
        "catalog": None,
        "renewals": (),
        "metadata": "placed",
    },
}


def _metadata_shape(intent: dict) -> str | None:
    keys = set(intent) - {"identity"}
    rows = list(intent.get("files", {}).values())
    if keys == _DDBD_INTENT_KEYS and all("placed_node" not in row for row in rows):
        return "ddbd"
    if keys == _PLACED_INTENT_KEYS and all("placed_node" in row for row in rows):
        return "placed"
    return None


def classify_historical_shape(
    intent: dict, framework: dict | None, catalog: dict | None, renewals
) -> str | None:
    """The authentic case whose closed shape matches EXACTLY, else None.
    ``renewals`` lists (owner, schema) for every renewal journal present."""
    observed = {
        "framework": None if framework is None else framework["schema"],
        "catalog": None if catalog is None else catalog["schema"],
        "renewals": tuple(sorted(renewals)),
        "metadata": _metadata_shape(intent),
    }
    if any(
        custody is not None and (custody["bound"] or custody["rolled_back"])
        for custody in (framework, catalog)
    ):
        return None  # the producers wrote unbound journals, never rolled back
    for case, expected in HISTORICAL_SHAPES.items():
        wanted = {**expected, "renewals": tuple(sorted(expected["renewals"]))}
        if all(observed[key] == wanted[key] for key in observed):
            return case
    return None


# ---------------------------------------------------------------------------
# Owner-issued read-only projection (§6.7; handoff step 1)
# ---------------------------------------------------------------------------


def _metadata_owner():
    from literate_ai.adapters import project_layout_migration as owner

    return owner


def _slot(journal: Path, area: str, path: str) -> HeldFile:
    parts = relative_parts(path, code="source_projection_refused")
    with held_directory(
        journal, (area, *parts[:-1]), code="source_projection_refused"
    ) as directory:
        return read_held_file(directory, parts[-1], code="source_projection_refused")


def _live(root: Path, path: str) -> HeldFile | None:
    parts = relative_parts(path, code="source_projection_refused")
    try:
        with held_directory(root, parts[:-1], code="source_projection_refused") as fd:
            if _entry(fd, parts[-1]) is None:
                return None
            return read_held_file(fd, parts[-1], code="source_projection_refused")
    except FileNotFoundError:
        return None


def _occupied(root: Path, path: str) -> bool:
    parts = relative_parts(path, code="source_projection_refused")
    try:
        with held_directory(root, parts[:-1], code="source_projection_refused") as fd:
            return _entry(fd, parts[-1]) is not None
    except FileNotFoundError:
        return False


def _project_root_view(root: Path, journal: Path, intent: dict, refused: list) -> dict:
    """The projected post-M4 root rows from the OLD ``original/`` slots, each
    verified by the recorded original node, ``from`` identity and mode; edits
    projected the same way, with the live edited node verified."""
    require_fact("original_slots")
    view, slots = {}, {}
    for path, row in sorted(intent["files"].items()):
        try:
            held = _slot(journal, "original", path)
        except (FileNotFoundError, HistoricalRecoveryError) as exc:
            refused.append(f"{path}: original slot unavailable ({exc})")
            continue
        if (
            held.node != list(row["node"])
            or content_identity(held.content) != row["from"]
            or stat.S_IMODE(held.node[2]) != row["mode"]
        ):
            refused.append(
                f"{path}: original slot differs from its recorded node/from/mode"
            )
            continue
        if _occupied(root, path):
            refused.append(f"{path}: the root coordinate M4 restores is occupied")
            continue
        view[path] = {
            "slot_node": held.node,
            "identity": row["from"],
            "mode": row["mode"],
            "facts": held.facts(),
        }
        slots[path] = held
    for path, row in sorted(intent.get("edits", {}).items()):
        try:
            held = _slot(journal, "original", path)
            live = _live(root, path)
        except (FileNotFoundError, HistoricalRecoveryError) as exc:
            refused.append(f"{path}: edit slot unavailable ({exc})")
            continue
        if (
            held.node != list(row["node"])
            or content_identity(held.content) != row["from"]
            or stat.S_IMODE(held.node[2]) != row["mode"]
        ):
            refused.append(f"{path}: edit original slot differs from its record")
            continue
        if (
            live is None
            or live.node != list(row["edited_node"])
            or content_identity(live.content) != row["to"]
        ):
            refused.append(f"{path}: the live edited document is not the recorded one")
            continue
        view[path] = {
            "slot_node": held.node,
            "identity": row["from"],
            "mode": row["mode"],
            "edited_node": live.node,
            "facts": held.facts(),
        }
        slots[path] = held
    return {"view": view, "slots": slots}


def _transfer_selection(root: Path, intent: dict, refused: list) -> dict:
    """L3/L4/L5b: the rev7 transfer rows; every produced copy at
    ``litai/<path>`` checked against ``placed_node``, ``to`` and ``mode``
    over one held observation."""
    selection = {}
    for path, row in sorted(intent["files"].items()):
        target = "litai/" + path
        held = _live(root, target)
        if held is None:
            refused.append(f"{target}: produced copy missing")
            continue
        problems = produced_copy_problems(held, row)
        if problems:
            refused.append(f"{target}: " + ", ".join(problems))
            continue
        selection[target] = {**held.facts(), "node": held.node, "join": ["placed_node"]}
    return selection


def _decode_json(content: bytes):
    from literate_ai.adapters.project_layout_continuation import _unique

    return json.loads(content.decode("utf-8"), object_pairs_hook=_unique)


def _l5a_selection(root: Path, intent: dict, slots: dict, refused: list) -> dict:
    """§6.2: the complete public joins over the ``litai/`` copies of
    ``_SOURCES`` as a whole, each decoded by its candidate owner and
    cross-checked against the PROJECTED root originals. A file outside
    ``_SOURCES`` has no public join: ``historical_source_unproven``."""
    from literate_ai.adapters.catalog_import import _contained_catalog_records
    from literate_ai.adapters.update_merge import UpdateBases
    from literate_ai.contracts import (
        ProjectInitializationBaseline,
        ProjectInitializationOrigin,
        RepositoryLineage,
        RepositoryParentSelection,
    )
    from literate_ai.projects import PROJECT_FILENAME, parse_project_configuration

    owner = _metadata_owner()
    require_fact("ddbd_rewrites_only_manifest")
    files = intent["files"]
    unjoined = sorted(set(files) - set(owner._SOURCES))
    if unjoined:
        refuse_unresolved(
            "historical_source_unproven",
            "no public join (and no recorded placed_node, B3) for "
            + ", ".join("litai/" + path for path in unjoined),
        )
    stray = sorted(owner._CONVERSION_SOURCES & set(files))
    if stray:
        refused.append("stray conversion records: " + ", ".join(stray))
        return {}
    required = owner._required_sources(files)
    if required != owner._GENERATED_REQUIRED_SOURCES or not required <= set(files):
        refused.append("the copy set is not the generated closure")
        return {}
    copies, joins = {}, {}
    for path in sorted(set(files) & set(owner._SOURCES)):
        held = _live(root, "litai/" + path)
        if held is None:
            refused.append(f"litai/{path}: copy missing")
            continue
        if content_identity(held.content) != files[path]["to"]:
            refused.append(f"litai/{path}: content differs from the recorded to")
            continue
        if path != PROJECT_FILENAME and held.sha256 != slots[path].sha256:
            refused.append(f"litai/{path}: copy differs from its root original")
            continue
        copies[path] = held
        joins[path] = ["content_equals_to"]
    if refused:
        return {}

    def join(path, name, check):
        try:
            holds = check(copies[path].content)
        except Exception as exc:  # noqa: BLE001 - every owner refusal fails the join
            refused.append(f"litai/{path}: join {name} refused ({type(exc).__name__})")
            return
        if holds is not True:
            refused.append(f"litai/{path}: join {name} failed")
            return
        joins[path].append(name)

    def manifest(content):
        copy = parse_project_configuration(content)
        original = parse_project_configuration(slots[PROJECT_FILENAME].content)
        return (
            copy.project_id == original.project_id
            and copy.framework_directory == "litai"
        )

    origin_path = ".literate/initialization-origin.json"
    baseline_path = ".literate/initialization-baseline.json"

    def origin_baseline(_content):
        origin = ProjectInitializationOrigin.from_dict(
            _decode_json(copies[origin_path].content)
        )
        baseline = ProjectInitializationBaseline.from_dict(
            _decode_json(copies[baseline_path].content)
        )
        return (
            baseline.origin_identity == origin.identity and baseline.profile != "native"
        )

    parent_path = ".literate/repository-parent.json"
    lineage_path = ".literate/repository-lineage.json"

    def lineage(_content):
        # FilesystemRepositoryLineageStore.load: each contract decoded by its
        # own type, and the resolved lineage binds the authored selection.
        selection = RepositoryParentSelection.from_dict(
            _decode_json(copies[parent_path].content)
        )
        resolved = RepositoryLineage.from_dict(
            _decode_json(copies[lineage_path].content)
        )
        return resolved.selection == selection

    present = {path for path in (parent_path, lineage_path) if path in copies}
    if present and len(present) != 2:
        refused.append("repository lineage records are incomplete")
    checks = {
        PROJECT_FILENAME: ("project_manifest", manifest),
        origin_path: ("origin_baseline", origin_baseline),
        baseline_path: ("origin_baseline", origin_baseline),
        ".literate/imports.json": (
            "catalog_imports",
            lambda content: (
                _contained_catalog_records(_decode_json(content)) is not None
            ),
        ),
        ".literate/update-bases.json": (
            "update_bases",
            lambda content: (
                require_fact("ddbd_update_bases_not_rewritten") is not None
                and UpdateBases.from_observed(root, content, observe_once=True)
                is not None
            ),
        ),
        parent_path: ("repository_lineage", lineage),
        lineage_path: ("repository_lineage", lineage),
    }
    for path in sorted(copies):
        if path in checks:
            join(path, *checks[path])
    unjoined_copies = sorted(path for path, names in joins.items() if len(names) < 2)
    if unjoined_copies:
        refused.append("copies without an owner join: " + ", ".join(unjoined_copies))
    return {
        "litai/" + path: {
            **held.facts(),
            "node": held.node,
            "join": sorted(joins[path]),
        }
        for path, held in copies.items()
    }


def _ancestors(path: str) -> list[str]:
    parts = path.split("/")
    return ["/".join(parts[:index]) for index in range(1, len(parts))]


def _governed(effects) -> dict:
    """{directory: names} for every proper ancestor directory of an effect
    coordinate: the names an owner may move into or out of that directory
    (rev4 §4 X(D) and R(D), fixed from the decoded records at U)."""
    governed: dict[str, set] = {}
    for path in effects:
        for ancestor in ["", *_ancestors(path)]:
            rest = path[len(ancestor) + 1 :] if ancestor else path
            governed.setdefault(ancestor, set()).add(rest.split("/", 1)[0])
    return {key: sorted(value) for key, value in governed.items()}


def _q_rows(
    base: Path,
    prefix: str,
    effects,
    extra_checked=(),
    budget=None,
    *,
    include_base: bool = False,
):
    """Q for one custody tree (paths reported under ``prefix``): the census
    minus every effect coordinate (and its subtree). Each directory on an
    effect's path, and each directory in ``extra_checked``, is CHILD-CHECKED:
    its row keeps its protected child list P(D) and the governed names E(D)
    in place of a strict child digest (rev4 §4)."""
    effects = sorted(set(effects))
    governed = _governed(effects)
    rows = []
    observed = retained_census(base, prefix, excluded=set(effects), budget=budget)
    if include_base:
        observed.insert(0, observe_retained(base.parent, base.name))
    for row in observed:
        value = row.to_dict()
        if row.kind == "directory" and (
            row.path in governed or row.path in extra_checked
        ):
            relative = row.path[len(prefix) :].lstrip("/") if prefix else row.path
            parts = (
                relative_parts(relative, code="retained_member_changed")
                if relative
                else ()
            )
            with held_directory(
                base, parts, code="retained_member_changed"
            ) as descriptor:
                value["children"] = observe_held_directory(descriptor)["children"]
            value["governed"] = governed.get(row.path, [])
        rows.append(value)
    return rows


def _a1_effects(root: Path, framework_identity, catalog_identity) -> list[str]:
    """The coordinates the A1 owner recoveries act on, from the records the
    candidate owners' canonical decoders return (never a walk): published
    destinations, ``before``/``after``/``directories``/``coordination``
    payload slots, created directories, archived source namespaces
    (``retired-source/<slot>``; the closure RECORD ``<slot>.json`` stays in
    Q, B1), renewal coordinates and slots. Read-only."""
    effects: set[str] = set()

    def rel(path: Path) -> str:
        return Path(path).relative_to(root).as_posix()

    def placing(journal: Path, intent: dict):
        j = rel(journal)
        for _source, row in intent["entries"].items():
            effects.add(row["destination"])
            effects.add(f"{j}/before/{row['slot']}")
            effects.add(f"{j}/after/{row['slot']}")
        for path, row in intent["new_directories"].items():
            effects.add(path)
            effects.add(f"{j}/directories/{row['slot']}")
        for row in intent.get("coordination", {}).values():
            effects.add(f"{j}/coordination/{row['slot']}")
        if "retired-source" in intent.get("journal_directories", {}) or intent.get(
            "schema", ""
        ).endswith(("@2", "@3", "@4")):
            for component in intent.get("components", ()):
                slot = canonical_identity(
                    {
                        "source_root": component["source_root"],
                        "plan_identity": intent["plan"]["plan_identity"],
                    }
                ).digest
                effects.add(f"{j}/retired-source/{slot}")

    def renewal(journal: Path, record: dict):
        j = rel(journal)
        for coordinate, row in record["entries"].items():
            effects.add(coordinate)
            effects.add(f"{j}/before/{row['slot']}")
            effects.add(f"{j}/after/{row['slot']}")

    if framework_identity is not None:
        from literate_ai.adapters import project_layout_framework_renewal as renewals
        from literate_ai.adapters import project_layout_framework_transaction as owner

        journal, intent = owner._decode(root, framework_identity)
        placing(journal, intent)
        for component, target in renewals._expected_pairs(intent):
            path = renewals._path(
                root, framework_identity, component["source_root"], target
            )
            if os.path.lexists(path):
                found, record = renewals._decode(
                    root, framework_identity, component, target, intent
                )
                renewal(found, record)
    if catalog_identity is not None:
        from literate_ai.adapters import project_layout_catalog_renewal as renewals
        from literate_ai.adapters import project_layout_continuation as owner

        journal, intent = owner._decode_intent(root, catalog_identity)
        placing(journal, intent)
        for component, target in renewals._pairs(intent):
            path = renewals._path(root, intent, component, target)
            if os.path.lexists(path):
                found, record = renewals._decode(root, intent, component, target)
                renewal(found, record)
    for path in effects:
        relative_parts(path, code="source_projection_refused")
    return sorted(effects)


def historical_projection(
    root: Path, journal: Path, intent: dict, case: str, chain: Mapping | None = None
) -> dict:
    """The owner-issued, READ-ONLY projection U binds (§6.7). Refuses
    ``source_projection_refused`` naming every failing file before any
    anchor, attempt record or effect exists.

    ``chain`` names the framework/catalog plan identities of the historical
    chain; their A1 effect coordinates (decoded by the candidate owners) are
    SUBTRACTED from Q, so the A1-proven members are owner-governed and Q is
    exactly what no step may touch (rev3 I1; handoff limitation)."""
    root, journal = Path(root), Path(journal)
    chain = dict(chain or {})
    refused: list[str] = []
    projected = _project_root_view(root, journal, intent, refused)
    selection = {}
    if not refused:
        if case == "L5a":
            selection = _l5a_selection(root, intent, projected["slots"], refused)
        else:
            selection = _transfer_selection(root, intent, refused)
    try:
        a1 = _a1_effects(root, chain.get("framework"), chain.get("catalog"))
    except HistoricalRecoveryError:
        raise
    except (ProjectLayoutPlanError, OSError, KeyError, TypeError, ValueError) as exc:
        refused.append(f"A1 owner records do not decode ({getattr(exc, 'code', exc)})")
        a1 = []
    if refused:
        _fail("source_projection_refused", "; ".join(refused))
    # Q (rev3 I1-I4): every member of the placed directory and of the
    # historical metadata journal that no step is proven to act on. The
    # selected copies leave Q only through U's transfer set; the original
    # slots (M3/M4) and the A1 effect coordinates are owner-governed.
    outside = sorted(path for path in a1 if not path.startswith("litai/"))
    litai_effects = sorted({*selection, *(p for p in a1 if p.startswith("litai/"))})
    retained = _q_rows(
        root / "litai",
        "litai",
        litai_effects,
        extra_checked=("litai", "litai/.literate"),
        include_base=True,
    )
    journal_effects = sorted(
        {"original/" + path for path in projected["view"]}
        | {"edited/" + path for path in intent.get("edits", {})}
    )
    retained_journal = _q_rows(
        journal, "", journal_effects, budget=[MAX_RETAINED_ROWS - len(retained)]
    )
    view = projected["view"]
    binding = {
        "schema": PROJECTION_SCHEMA,
        "case": case,
        "producer": HISTORICAL_SHAPES[case]["producer"],
        "projection_identity": canonical_identity(view).uri,
        "selection": dict(sorted(selection.items())),
        "joins_identity": canonical_identity(
            {path: row["join"] for path, row in selection.items()}
        ).uri,
        "a1_effects_identity": canonical_identity(a1).uri,
        "a1_root_effects": outside,
        "retained_identity": canonical_identity(
            {"litai": retained, "journal": retained_journal}
        ).uri,
        "retained_count": len(retained) + len(retained_journal),
    }
    return {
        "binding": binding,
        "view": view,
        "retained": retained,
        "retained_journal": retained_journal,
        "a1_effects": a1,
    }


def historical_route(
    root: Path,
    coordination,
    metadata_identity: str,
    framework: dict | None,
    catalog: dict | None,
    renewals,
    refusal: Exception,
) -> dict:
    """Composer hook (handoff step 2). Classify the envelope-less chain
    against the CLOSED historical shapes. Anything unclassified, or any
    classification read that fails, re-raises the ORIGINAL typed refusal
    (``legacy_ladder_unproven`` / ``owner_recovery_ambiguous``) unchanged:
    those stay separate negatives. A classified case returns the projection
    U binds, or refuses typed (``source_projection_refused`` / UNRESOLVED)."""
    owner = _metadata_owner()
    try:
        _journal, intent = owner._load_journal(coordination, metadata_identity)
        case = classify_historical_shape(intent, framework, catalog, renewals)
    except Exception:  # noqa: BLE001 - classification never widens a refusal
        raise refusal from None
    if case is None:
        raise refusal
    chain = {
        owner: None if custody is None else custody["plan_identity"]
        for owner, custody in (("framework", framework), ("catalog", catalog))
    }
    return historical_projection(root, coordination.journal, intent, case, chain)


# ---------------------------------------------------------------------------
# Live Q check (rev3 I3 + rev4 §4 child-set rule)
# ---------------------------------------------------------------------------


def q_problems(
    root: Path,
    journal: Path,
    planned: Mapping,
    created: Mapping = None,
    *,
    left: frozenset = frozenset(),
) -> list[str]:
    """Every planned Q row against the live member. A child-checked directory
    D must satisfy ``live ⊆ P ∪ E ∪ N`` and ``P − E − left ⊆ live`` where P is
    its protected child list at U, E the governed names fixed at U, N the
    candidate-created names (``created``) and ``left`` the rows that left Q
    only through U's own transfer set. Nothing is adopted or rebaselined."""
    created = dict(created or {})
    problems = []
    for base, rows in (
        (Path(root), planned["retained"]),
        (Path(journal), planned["retained_journal"]),
    ):
        for row in rows:
            path = row["path"]
            try:
                live = observe_retained(base, path)
            except (FileNotFoundError, NotADirectoryError, HistoricalRecoveryError):
                problems.append(f"retained member missing or unsafe: {path}")
                continue
            for field in ("kind", "security", "ctime"):
                if getattr(live, field) != row[field]:
                    problems.append(f"retained member {field} changed: {path}")
            if list(live.node) != list(row["node"]):
                problems.append(f"retained member node changed: {path}")
            if "children" not in row:
                if live.digest != row["digest"]:
                    problems.append(f"retained member digest changed: {path}")
                continue
            parts = relative_parts(path, code="retained_member_changed")
            with held_directory(base, parts, code="retained_member_changed") as fd:
                names = set(observe_held_directory(fd)["children"])
            protected, governed = set(row["children"]), set(row["governed"])
            extra = set(created.get(path, ()))
            for name in sorted(names - protected - governed - extra):
                problems.append(f"foreign child {path}/{name}")
            for name in sorted(protected - governed - names):
                if f"{path}/{name}" not in left:
                    problems.append(f"missing protected child {path}/{name}")
    return problems


def require_q(root, journal, planned, created=None, *, left=frozenset()) -> None:
    problems = q_problems(root, journal, planned, created, left=left)
    if problems:
        _fail("retained_member_changed", "; ".join(problems[:20]))


# ---------------------------------------------------------------------------
# Scoped historical recovery driver (handoff steps 3-4)
# ---------------------------------------------------------------------------

PROGRESS_SCHEMA = "literate-ai/layout-historical-progress@1"
PLANNED_SCHEMA = "literate-ai/layout-historical-planned@1"
TERMINAL_SCHEMA = "literate-ai/layout-historical-terminal@1"
SELECTION_SCHEMA = "literate-ai/layout-historical-selection@1"
FACTS_SCHEMA = "literate-ai/layout-historical-transfer@1"
COMPLETE_SCHEMA = "literate-ai/layout-historical-recovery-complete@1"
OPENED_SCHEMA = "literate-ai/layout-historical-opened@1"
PLANNED_NAME = "planned.json"
COMPLETE_NAME = "recovery-complete.json"
_PROGRESS_OWNERS = {
    "framework": "framework",
    "framework-renewal": "framework",
    "catalog": "catalog",
    "catalog-renewal": "catalog",
    "metadata": "metadata",
}


def attempt_digest(update_plan_identity: str, number: int) -> str:
    return plan_digest("layout-historical-attempt", update_plan_identity, number)


@dataclass(frozen=True)
class Coordinates:
    """Every candidate coordinate of attempt (U, n): derived, never scanned."""

    root: Path
    git_admin: Path
    digest: str

    def progress(self, owner: str) -> Path:
        if owner == "metadata":
            return self.git_admin / f"literate-layout-migration-recovery-{self.digest}"
        return self.root / "litai/.literate" / f"{owner}-recovery-{self.digest}"

    @property
    def held(self) -> Path:
        return self.git_admin / f"literate-layout-migration-held-{self.digest}"

    @property
    def history(self) -> Path:
        return self.root / "litai/.literate/history"

    def archived(self, kind: str) -> Path:
        name = {"held": "held", "metadata": "metadata-recovery"}[kind]
        return self.history / f"{name}-{self.digest}"


def _read_planned(directory: Path, name: str = PLANNED_NAME) -> dict:
    leaf_name(name, code="anchor_invalid")
    with held_directory(Path(directory), code="anchor_invalid") as fd:
        if _entry(fd, name) is None:
            _fail("recovery_unanchored", f"anchor missing: {name}")
        held = read_held_file(fd, name, maximum=MAX_FILE_BYTES, code="anchor_invalid")
    _require_private_leaf(held.security, name)
    try:
        record = json.loads(held.content)
        identity = record.pop("identity")
    except (ValueError, KeyError, AttributeError, TypeError) as exc:
        raise HistoricalRecoveryError(
            "anchor_invalid", f"unreadable anchor: {name}"
        ) from exc
    if canonical_identity(record).uri != identity:
        _fail("anchor_invalid", f"anchor identity differs: {name}")
    record["identity"] = identity
    return record


def _write_planned(directory: Path, value: dict) -> dict:
    """``planned.json``: the full planned U (the orphan body and the complete
    projection: Q rows, view, selection, A1 coordinates) in the TCB, so U
    stays the user-visible identity across progress (rev10 §3.1/§3.6)."""
    record = {**value}
    record.pop("identity", None)
    record["identity"] = canonical_identity(record).uri
    data = canonical_json_bytes(record) + b"\n"
    if len(data) > MAX_FILE_BYTES:
        _fail("anchor_invalid", "the planned record exceeds its bound")
    with held_directory(Path(directory), code="anchor_invalid") as fd:
        try:
            _create_at(fd, PLANNED_NAME, data, code="anchor_invalid")
        except FileExistsError:
            _fail("anchor_conflict", "planned record already exists")
        _sync_directory(fd)
    return record


def _exists_in(directory: Path, name: str) -> bool:
    try:
        with held_directory(Path(directory), code="anchor_invalid") as fd:
            return _entry(fd, name) is not None
    except FileNotFoundError:
        return False


def _key_directory(root: Path, coordination, environment=None):
    require_posix_anchors("project anchor key")
    if coordination.scope != "git-toplevel":
        refuse_unresolved(
            "historical_coordination_scope",
            f"the metadata journal coordinate is {coordination.scope}",
        )
    anchor_root = resolve_anchor_root(environment)
    git_admin = Path(coordination.container)
    return anchor_root, git_admin, anchor_root / project_key(root, git_admin)


def historical_anchor_state(root: Path, coordination, environment=None) -> dict | None:
    """READ-ONLY: the host-anchored historical recovery state of this project,
    or None when the anchor root holds nothing for it. ``active`` is the
    planned record of a U whose recovery has not completed (the user-visible
    U is THAT identity while progress exists); ``protecting`` lists completed
    U records whose Q stays protected (rev10 §3.6). Two active U refuse
    ``anchor_conflict``."""
    if getattr(coordination, "scope", None) != "git-toplevel":
        return None  # no Git-administration anchor binding (see _key_directory)
    if os.name != "posix" and not _native.windows():
        # A host that never held an anchor root has nothing anchored (every
        # other root unchanged); an anchor root this platform cannot prove
        # refuses typed rather than being ignored.
        try:
            anchor_root = resolve_anchor_root(environment)
        except (ValueError, OSError):
            return None
        if not os.path.lexists(anchor_root):
            return None
        require_posix_anchors("an anchor root exists on this host")
    try:
        anchor_root, git_admin, key = _key_directory(root, coordination, environment)
    except (ValueError, OSError):
        return None  # no resolvable host state root: nothing can be anchored
    if not os.path.lexists(key):
        return None
    require_anchor_separation(anchor_root, root, git_admin)
    if validate_anchor_chain(anchor_root.parent, key):
        return None
    active, protecting = [], []
    with held_directory(key, code="anchor_invalid") as fd:
        names = observe_held_directory(fd, code="anchor_invalid")["children"]
    for name in names:
        directory = key / leaf_name(name, code="anchor_invalid")
        if validate_anchor_chain(anchor_root.parent, directory):
            _fail("anchor_invalid", f"anchor directory vanished: {name}")
        if not _exists_in(directory, PLANNED_NAME):
            continue  # a crash before the planned record: nothing anchored
        planned = _read_planned(directory)
        if plan_digest(planned["orphan"]["update_plan_identity"]) != name:
            _fail(
                "anchor_invalid", f"planned record is not at its U coordinate: {name}"
            )
        if _exists_in(directory, COMPLETE_NAME):
            complete = read_anchor(directory, COMPLETE_NAME)
            if complete.get("U") != planned["orphan"]["update_plan_identity"]:
                _fail("anchor_invalid", "recovery-complete does not bind its U")
            protecting.append(
                {"planned": planned, "complete": complete, "directory": str(directory)}
            )
        else:
            active.append({"planned": planned, "directory": str(directory)})
    if len(active) > 1:
        _fail("anchor_conflict", "more than one historical recovery is active")
    return {
        "active": active[0] if active else None,
        "protecting": protecting,
        "key": str(key),
        "anchor_root": str(anchor_root),
        "git_admin": str(git_admin),
    }


class _Attempt:
    """Attempt n of U: its anchor directory ``S/<key>/<d(U)>/a<n>/`` and its
    candidate coordinates."""

    def __init__(
        self, udir: Path, number: int, coordinates: Coordinates, binding: dict
    ):
        self.udir, self.number, self.coordinates = udir, number, coordinates
        self.directory = udir / f"a{number}"
        self.binding = binding

    def anchor_name(self, kind: str) -> str:
        return f"obj-{leaf_name(kind, code='anchor_invalid')}.json"


def _prepare_progress(attempt: _Attempt, owner: str) -> None:
    """Prepare (exclusive directory + intent + fsync) then anchor one progress
    journal; an already-anchored journal is re-verified, never re-created."""
    path = attempt.coordinates.progress(owner)
    name = attempt.anchor_name(f"progress-{owner}")
    if _exists_in(attempt.directory, name):
        verify_object(read_anchor(attempt.directory, name), path)
        return
    parent, leaf = _split(path)
    intent = (
        canonical_json_bytes(
            {
                "schema": PROGRESS_SCHEMA,
                "owner": owner,
                **attempt.binding,
                "n": attempt.number,
            }
        )
        + b"\n"
    )
    with held_directory(parent, code="anchor_invalid") as fd:
        _mkdir_at(fd, leaf)  # exclusive: EEXIST propagates
        child = _open_directory(leaf, fd, "anchor_invalid")
        try:
            _mkdir_at(child, "staging")
            _create_at(
                child, "intent.json", intent, code="anchor_invalid", private=False
            )
            _sync_directory(child)
        finally:
            _close(child)
        _sync_directory(fd)
    anchor_object(
        attempt.directory,
        name,
        binding=attempt.binding,
        kind=f"progress-{owner}",
        coordinates=_legal(attempt, owner),
        path=path,
        controls=("intent.json",),
    )


def _legal(attempt: _Attempt, owner: str) -> list:
    path = attempt.coordinates.progress(owner)
    if owner == "metadata":
        return [path, attempt.coordinates.archived("metadata")]
    return [path]


def _prepare_held(attempt: _Attempt) -> None:
    path = attempt.coordinates.held
    name = attempt.anchor_name("held")
    if _exists_in(attempt.directory, name):
        record = read_anchor(attempt.directory, name)
        if record["directory"]["node"][:2] != list(_node_at(path) or ())[:2] and (
            _node_at(attempt.coordinates.archived("held")) is None
        ):
            _fail("anchor_object_changed", "holding area is not its anchored node")
        return
    parent, leaf = _split(path)
    with held_directory(parent, code="anchor_invalid") as fd:
        _mkdir_at(fd, leaf)
        _sync_directory(fd)
    anchor_object(
        attempt.directory,
        name,
        binding=attempt.binding,
        kind="held",
        coordinates=[path, attempt.coordinates.archived("held")],
        path=path,
        controls=(),
    )


def _terminal_name(owner: str, journal: Path) -> str:
    return f"done-{owner}-{plan_digest(owner, Path(journal).name)[:40]}.json"


def record_terminal(attempt: _Attempt, owner: str, journal: Path) -> None:
    """The candidate's witnessed terminal record (replaces F7/C6/renewal/M5
    markers, rev5 §1.6). Staged leaf -> its own anchor -> exclusive publish
    (rev10 §3.2). Idempotent: an anchored, published leaf is re-verified."""
    progress = attempt.coordinates.progress(_PROGRESS_OWNERS[owner])
    name = _terminal_name(owner, journal)
    anchor = attempt.anchor_name("leaf-" + name[:-5])
    if not _exists_in(attempt.directory, anchor):
        content = (
            canonical_json_bytes(
                {
                    "schema": TERMINAL_SCHEMA,
                    "owner": owner,
                    "journal": Path(journal).name,
                    **attempt.binding,
                    "n": attempt.number,
                }
            )
            + b"\n"
        )
        staged = name + "." + os.urandom(8).hex()
        with held_directory(progress, ("staging",), code="anchor_invalid") as fd:
            _create_at(fd, staged, content, code="anchor_invalid", private=False)
            _sync_directory(fd)
            held = read_held_file(fd, staged, code="anchor_invalid")
        _write_exclusive(
            attempt.directory,
            anchor,
            {
                "schema": ANCHOR_SCHEMA,
                **attempt.binding,
                "kind": "leaf",
                "staged": staged,
                "name": name,
                "node": held.node,
                "ctime": held.stamp[_CTIME],
                "security": held.security,
                "sha256": held.sha256,
            },
        )
    record = read_anchor(attempt.directory, anchor)
    staged_path = progress / "staging" / record["staged"]
    final = progress / record["name"]
    done = attempt.anchor_name("leafdone-" + name[:-5])
    if not _exists_in(attempt.directory, done):
        if _node_at(final) is None:
            from literate_ai.adapters.exclusive_directory import (
                directory_node,
                move_file_between_owned_parents_exclusive,
            )

            if _node_at(staged_path) != tuple(record["node"][:2]):
                _fail("anchor_coordinate_lost", f"terminal leaf lost: {name}")
            move_file_between_owned_parents_exclusive(
                staged_path,
                final,
                expected_source=tuple(record["node"]),
                expected_source_parent=directory_node(staged_path.parent),
                expected_destination_parent=directory_node(progress),
            )
            with held_directory(progress, code="anchor_invalid") as fd:
                _sync_directory(fd)
        with held_directory(progress, code="anchor_object_changed") as fd:
            held = read_held_file(fd, name, code="anchor_object_changed")
        # The publish is a declared rename: every fact but ctime is strict.
        if [held.node, held.security, held.sha256] != [
            record["node"],
            record["security"],
            record["sha256"],
        ] or _node_at(staged_path) is not None:
            _fail("anchor_object_changed", f"published terminal record differs: {name}")
        _write_exclusive(
            attempt.directory,
            done,
            {
                "schema": ANCHOR_SCHEMA,
                **attempt.binding,
                "kind": "leafdone",
                "prepare": record["identity"],
                "node": held.node,
                "ctime": held.stamp[_CTIME],
                "security": held.security,
                "sha256": held.sha256,
            },
        )
    if not verify_terminal(attempt, owner, journal):
        _fail("anchor_object_changed", f"terminal record not verified: {name}")


def verify_terminal(attempt: _Attempt, owner: str, journal: Path) -> bool:
    """True iff the terminal leaf is anchored, published and equal to its
    anchor (node, ctime, security, sha256); a present but changed leaf
    refuses."""
    name = _terminal_name(owner, journal)
    anchor = attempt.anchor_name("leafdone-" + name[:-5])
    if not _exists_in(attempt.directory, anchor):
        return False
    record = read_anchor(attempt.directory, anchor)
    progress = attempt.coordinates.progress(_PROGRESS_OWNERS[owner])
    with held_directory(progress, code="anchor_object_changed") as fd:
        if _entry(fd, name) is None:
            _fail("anchor_coordinate_lost", f"anchored terminal record missing: {name}")
        held = read_held_file(fd, name, code="anchor_object_changed")
    if [held.node, held.stamp[_CTIME], held.security, held.sha256] != [
        record["node"],
        record["ctime"],
        record["security"],
        record["sha256"],
    ]:
        _fail("anchor_object_changed", f"terminal record changed: {name}")
    return True


def _placing_name(owner: str, identity: str) -> str:
    prefix = "framework-placement-" if owner == "framework" else "catalog-placement-"
    return prefix + canonical_identity({"layout_plan": identity}).digest


def _attempt_for(udir: Path, binding: dict, coordinates_for) -> tuple[_Attempt, list]:
    """Resume the newest OPENED attempt; else allocate a fresh one. Attempts
    that never opened (no complete set of anchored objects) are PRESERVED,
    never decoded, adopted or deleted, and reported (rev10 §3.5)."""
    opened, preserved = None, []
    for number in range(MAX_ATTEMPTS):
        if not _exists_in(udir, f"attempt-{number}.json"):
            break
        record = read_anchor(udir, f"attempt-{number}.json")
        if record.get("n") != number or record.get("U") != binding["U"]:
            _fail("anchor_invalid", f"attempt-{number} does not bind U")
        if _exists_in(udir, f"opened-{number}.json"):
            opened = number
        else:
            preserved.append(number)
    if opened is not None:
        preserved = [number for number in preserved if number < opened]
        number = opened
    else:
        number = allocate_attempt(udir, binding)
    attempt = _Attempt(udir, number, coordinates_for(number), binding)
    with held_directory(udir, code="anchor_invalid") as fd:
        try:
            _mkdir_at(fd, attempt.directory.name)
            _sync_directory(fd)
        except FileExistsError:
            pass  # re-validated below, never repaired
        child = _open_directory(attempt.directory.name, fd, "anchor_root_unsafe")
        try:
            _require_private_directory(child, attempt.directory)
        finally:
            _close(child)
    return attempt, preserved


def _open_attempt(attempt: _Attempt, owners: list[str]) -> None:
    """Prepare and anchor EVERY candidate object of the attempt before any
    effect (rev10 §3.2 step 4), then record the attempt as opened."""
    if _exists_in(attempt.udir, f"opened-{attempt.number}.json"):
        for owner in owners:
            verify_object(
                read_anchor(
                    attempt.directory, attempt.anchor_name(f"progress-{owner}")
                ),
                attempt.coordinates.progress(owner),
            )
        return
    for owner in owners:
        _prepare_progress(attempt, owner)
    _prepare_held(attempt)
    _write_exclusive(
        attempt.udir,
        f"opened-{attempt.number}.json",
        {
            "schema": OPENED_SCHEMA,
            **attempt.binding,
            "n": attempt.number,
            "owners": owners,
        },
    )


def _created_names(root: Path, udir: Path, binding: dict, owners) -> dict:
    """N(D): candidate-created names in Q directories, derived from the VALID
    attempt records only (exact coordinates, never a name pattern)."""
    names = []
    for number in range(MAX_ATTEMPTS):
        if not _exists_in(udir, f"attempt-{number}.json"):
            break
        digest = attempt_digest(binding["U"], number)
        names += [
            f"{owner}-recovery-{digest}" for owner in owners if owner != "metadata"
        ]
    history = []
    return {"litai/.literate": [*names, *history]}


def _metadata_m1a(root: Path, journal: Path, intent: dict, check) -> None:
    """M1-a (rev6 §2.2): M0 guards and M1 checks unchanged; M2 (whole placed
    directory) NOT performed; M3 edits and M4 files in ``_ordered_sources``
    from the same ``original/`` slots by the owner's own exclusive mover;
    M5 replaced by the candidate terminal record (caller); M6 NOT performed."""
    from literate_ai.adapters.exclusive_directory import directory_node

    owner = _metadata_owner()
    plan, files = intent["plan"], intent["files"]
    edits = intent.get("edits", {})
    owner._guard_git(root, plan)  # M0
    owner._require_worktree_members(root, (*files, *edits))
    if list(directory_node(root / "litai")) != intent["future_node"]:  # M1
        _fail("recovery_conflict", "contained directory has foreign custody")
    for path, item in files.items():
        old, backup = root / path, journal / "original" / path
        if os.path.lexists(old) == os.path.lexists(backup):
            _fail("recovery_conflict", f"cannot select one original at {path}")
        node, data, mode = owner._file(old if os.path.lexists(old) else backup)
        if (node, owner._identity(data), mode) != (
            item["node"],
            item["from"],
            item["mode"],
        ):
            _fail("recovery_conflict", f"original producer record changed: {path}")
    for path, item in edits.items():
        live, backup, edited = (
            root / path,
            journal / "original" / path,
            journal / "edited" / path,
        )
        original = backup if os.path.lexists(backup) else live
        node, data, mode = owner._file(original)
        if (node, owner._identity(data), mode) != (
            item["node"],
            item["from"],
            item["mode"],
        ):
            _fail("recovery_conflict", f"original reference changed: {path}")
        node, data, mode = owner._file(edited if os.path.lexists(edited) else live)
        if (node, owner._identity(data), mode) != (
            item["edited_node"],
            item["to"],
            item["mode"],
        ):
            _fail("recovery_conflict", f"edited reference changed: {path}")
    for path, item in edits.items():  # M3
        live, backup, edited = (
            root / path,
            journal / "original" / path,
            journal / "edited" / path,
        )
        if os.path.lexists(backup):
            if os.path.lexists(live):
                check()
                owner._move_file(live, edited, item, edited=True)
            check()
            owner._move_file(backup, live, item)
    for path in owner._ordered_sources(files):  # M4
        backup = journal / "original" / path
        if os.path.lexists(backup):
            check()
            owner._move_file(backup, root / path, files[path])
    owner._guard_git(root, plan)


def _fresh_selection(root: Path, intent: dict, planned: dict) -> dict:
    """§6.3 step 2 / §6.7: the FRESH native selection after M4, with COMPLETE
    closure equality against U's projection: restored root files equal by the
    declared-rename rule (M4 is a journal-declared rename), litai copies
    strictly (ctime included), the same joins. Any difference is a foreign
    change after planning: ``source_changed`` before the first transfer."""
    from literate_ai.adapters.project_layout_predecessor import refuse_prospective

    case = planned["binding"]["case"]
    problems, slots = [], {}
    for path, row in sorted(planned["view"].items()):
        live = _live(root, path)
        if (
            live is None
            or not renamed_equal(row["facts"], live.facts())
            or (live.node != row["slot_node"])
        ):
            problems.append(f"{path}: restored original differs from its projection")
            continue
        slots[path] = live
    refused: list[str] = []
    if not problems:
        fresh = (
            _l5a_selection(root, intent, slots, refused)
            if case == "L5a"
            else _transfer_selection(root, intent, refused)
        )
        problems += refused
    if not problems and dict(sorted(fresh.items())) != planned["binding"]["selection"]:
        problems.append("the fresh selection is not closure-equal to U's projection")
    if problems:
        _fail("source_changed", "; ".join(problems))
    require_fact("refuse_prospective_location")
    refuse_prospective(fresh)
    return dict(sorted(fresh.items()))


def _transfer(
    attempt: _Attempt, index: int, source: Path, target: Path, fresh: dict, check
) -> dict:
    """One declared rename ``litai/<p>`` -> ``H/<area>/<p>`` (rev7 §2 / §6.3),
    witnessed in S (prepare -> exclusive rename -> facts -> done). Resume per
    row by §6.3's table."""
    from literate_ai.adapters.exclusive_directory import (
        directory_node,
        move_file_between_owned_parents_exclusive,
    )

    kind, facts_name = "transfer", f"transfer-{index}.facts.json"
    facts = {key: fresh[key] for key in ("stamp", "security", "sha256")}
    prepare, done = _move_names(kind, index)
    if _exists_in(attempt.directory, facts_name):
        record = read_anchor(attempt.directory, facts_name)
        if resume_move(attempt.directory, kind, index) != "done":
            _fail("anchor_invalid", f"transfer {index} facts without its done record")
        if transfer_state(source, target, facts, record["post"]) != "done":
            _fail("source_changed", f"transferred member changed: {target}")
        return record["post"]
    if not _exists_in(attempt.directory, prepare):
        check()
        if transfer_state(source, target, facts, None) != "pending":
            _fail("source_changed", f"selected source is not pending: {source}")
        held = attempt.coordinates.held
        parts = Path(target).relative_to(held).parts
        with held_directory(held, code="anchor_invalid") as fd:
            descriptor, opened = fd, []
            try:
                for part in parts[:-1]:
                    try:
                        _mkdir_at(descriptor, leaf_name(part))
                    except FileExistsError:
                        pass  # created by an earlier declared row of THIS H
                    descriptor = _open_directory(part, descriptor, "anchor_invalid")
                    opened.append(descriptor)
            finally:
                for item in opened:
                    _close(item)
        prepare_move(
            attempt.directory,
            kind,
            index,
            source=source,
            target=target,
            node=fresh["node"],
            legal=[source, target],
        )
        state = "redo"
    else:
        state = resume_move(attempt.directory, kind, index)
    if state == "redo":
        check()
        if transfer_state(source, target, facts, None) != "pending":
            _fail("source_changed", f"selected source changed: {source}")
        move_file_between_owned_parents_exclusive(
            source,
            target,
            expected_source=tuple(fresh["node"]),
            expected_source_parent=directory_node(source.parent),
            expected_destination_parent=directory_node(target.parent),
        )
        with held_directory(target.parent, code="anchor_invalid") as fd:
            _sync_directory(fd)
        with held_directory(source.parent, code="anchor_invalid") as fd:
            _sync_directory(fd)
    # ``state == "done"``: a crash after the DURABLE done record and before
    # the facts record. ``resume_move`` has validated the EXISTING prepare and
    # done (binding, node exactly at the target and not at the source); the
    # live member must still equal the fresh facts under the declared-rename
    # rule (every fact but ctime, security and sha256 included). The done
    # record is never re-written or re-signed; only the missing facts record
    # is published, exclusively.
    if transfer_state(source, target, facts, None) != "record-done":
        _fail("source_changed", f"transfer row is not complete: {target}")
    post = file_facts(target)
    if state != "done":
        complete_move(attempt.directory, kind, index, observed_node=fresh["node"])
    _write_exclusive(
        attempt.directory,
        facts_name,
        {
            "schema": FACTS_SCHEMA,
            **attempt.binding,
            "index": index,
            "from": str(source),
            "to": str(target),
            "node": fresh["node"],
            "post": post,
            "creation_custody": "not-claimed",
            "security_attested": False,
        },
    )
    return post


def recover_historical(
    root: Path, orphan: dict, coordination, *, environment=None
) -> dict:
    """``--recover`` on a historical U (handoff steps 3-4): the A1 scoped
    owner recoveries in reverse chain order with candidate progress journals
    and private anchors, M1-a, the fresh selection and the transfers into H,
    then ``recovery-complete.json``. Every refusal is typed; nothing is
    reported recovered unless every step verified."""
    root = Path(root)
    expected = orphan["update_plan_identity"]
    anchor_root, git_admin, key = _key_directory(root, coordination, environment)
    require_anchor_separation(anchor_root, root, git_admin)
    state = historical_anchor_state(root, coordination, environment)
    udir = key / plan_digest(expected)
    if state is not None:
        active = state["active"]
        if (
            active is not None
            and active["planned"]["orphan"]["update_plan_identity"] != expected
        ):
            _fail(
                "anchor_conflict",
                "another historical recovery is active for this project",
            )
        for row in state["protecting"]:
            if row["planned"]["orphan"]["update_plan_identity"] == expected:
                return {
                    "status": "recovered",
                    "already": True,
                    "recovery_complete": row["complete"]["identity"],
                }
        if state["protecting"]:
            _fail(
                "anchor_conflict",
                "a completed historical recovery protects this project",
            )
    with anchor_directory(anchor_root.parent, udir):
        pass
    if not _exists_in(udir, PLANNED_NAME):
        projection = orphan.get("historical")
        if projection is None:
            _fail("recovery_unanchored", "no planned record and no live projection")
        body = {
            key_: value
            for key_, value in orphan.items()
            if key_ not in ("historical", "observed")
        }
        _write_planned(
            udir, {"schema": PLANNED_SCHEMA, "orphan": body, "projection": projection}
        )
    planned = _read_planned(udir)
    body = dict(planned["orphan"])
    identity = body.pop("update_plan_identity")
    if identity != expected or canonical_identity(body).uri != expected:
        _fail("anchor_invalid", "the planned record does not bind U")
    projection = planned["projection"]
    if projection["binding"] != body.get("compatibility"):
        _fail("anchor_invalid", "the planned projection is not U's")
    binding = {
        "project_key": key.name,
        "U": expected,
        "root_node": list(_node_at(root) or ()),
        "git_admin_node": list(_node_at(git_admin) or ()),
    }
    chain = {owner: value for owner, value in body["chain"]}
    owners = [row["owner"] for row in body["recoveries"] if row["owner"] != "metadata"]
    attempt, preserved = _attempt_for(
        udir,
        binding,
        lambda number: Coordinates(root, git_admin, attempt_digest(expected, number)),
    )
    _open_attempt(attempt, [*owners, "metadata"])
    journal = Path(coordination.journal)
    created = _created_names(root, udir, binding, owners)

    def check():
        require_q(root, journal, projection, created)

    check()
    from literate_ai.adapters import project_layout_continuation as continuation
    from literate_ai.adapters import project_layout_historical_scope as scope

    steps = []
    for owner in owners:  # A1, reverse chain order (framework, then catalog)
        identity_ = chain[owner]
        name = Path(_placing_name(owner, identity_))
        if verify_terminal(attempt, owner, name):
            steps.append({"owner": owner, "status": "already_recovered"})
            continue
        token = scope.enter(lambda who, path: record_terminal(attempt, who, path))
        fences = continuation._FENCES.set((*continuation._FENCES.get(), check))
        try:
            if owner == "framework":
                from literate_ai.adapters.project_layout_framework_transaction import (
                    recover_framework_authority,
                )

                recover_framework_authority(root, identity_)
            else:
                from literate_ai.adapters.project_layout_continuation import (
                    recover_catalog_continuation,
                )

                recover_catalog_continuation(root, identity_)
        finally:
            continuation._FENCES.reset(fences)
            scope.leave(token)
        if not verify_terminal(attempt, owner, name):
            _fail("recovery_conflict", f"the {owner} owner did not record completion")
        check()
        steps.append({"owner": owner, "status": "recovered", "scope": "historical-A1"})
    _owner_journal, intent = _metadata_owner()._load_journal(
        coordination, chain["metadata"]
    )
    if not verify_terminal(attempt, "metadata", journal):
        _metadata_m1a(root, journal, intent, check)
        record_terminal(attempt, "metadata", journal)
    check()
    steps.append(
        {
            "owner": "metadata",
            "status": "recovered",
            "scope": "historical-M1-a",
            "departures": ["M2 not performed", "M6 not performed"],
        }
    )
    if _exists_in(attempt.directory, "selection.json"):
        recorded = read_anchor(attempt.directory, "selection.json")
        selection = recorded["selection"]
    else:
        selection = _fresh_selection(root, intent, projection)
        _write_exclusive(
            attempt.directory,
            "selection.json",
            {
                "schema": SELECTION_SCHEMA,
                **binding,
                "n": attempt.number,
                "selection": selection,
            },
        )
    if selection != projection["binding"]["selection"]:
        _fail("anchor_invalid", "the anchored selection is not U's")
    area = "sources" if projection["binding"]["case"] == "L5a" else "copies"
    transfers = []
    for index, (path, row) in enumerate(sorted(selection.items())):
        source = root / path
        target = attempt.coordinates.held / area / Path(path).relative_to("litai")
        post = _transfer(attempt, index, source, target, row, check)
        transfers.append(
            {"from": path, "to": str(target), "node": row["node"], "post": post}
        )
    check()
    complete = _write_exclusive(
        udir,
        COMPLETE_NAME,
        {
            "schema": COMPLETE_SCHEMA,
            **binding,
            "n": attempt.number,
            "transfers": canonical_identity(transfers).uri,
            "held": str(attempt.coordinates.held),
            "metadata_progress": str(attempt.coordinates.progress("metadata")),
        },
    )
    return {
        "status": "recovered",
        "steps": steps,
        "transfers": transfers,
        "attempt": attempt.number,
        "preserved_attempts": preserved,
        "recovery_complete": complete["identity"],
    }


# ---------------------------------------------------------------------------
# §7 archival of H and the candidate metadata-recovery journal under V
# ---------------------------------------------------------------------------


def _held_membership(held: Path, transfers: list) -> list[str]:
    """H2: H's COMPLETE membership is exactly the recorded transfer rows (and
    their candidate-created parents), each equal to its recorded post-move
    facts. Returns the problems."""
    expected_files = {
        Path(row["to"]).relative_to(held).as_posix(): row for row in transfers
    }
    expected_dirs = {
        ancestor for path in expected_files for ancestor in _ancestors(path)
    }
    problems = []
    observed = retained_census(
        held, "", budget=[len(expected_files) + len(expected_dirs) + 1]
    )
    seen = set()
    for row in observed:
        seen.add(row.path)
        if row.path in expected_dirs:
            if row.kind != "directory":
                problems.append(f"H member is not a directory: {row.path}")
            continue
        record = expected_files.get(row.path)
        if record is None:
            problems.append(f"foreign H member: {row.path}")
            continue
        parent, name = _split(held / row.path)
        with held_directory(parent, code="anchor_object_changed") as fd:
            live = read_held_file(fd, name, code="anchor_object_changed").facts()
        if live != record["post"]:
            problems.append(f"H member changed: {row.path}")
    problems += [
        f"H member missing: {path}"
        for path in sorted((set(expected_files) | expected_dirs) - seen)
    ]
    return problems


def archive_historical(
    root: Path, coordination, *, v_committed: bool, v_history_node, environment=None
) -> dict:
    """§7.2-§7.4: inside V's committed boundary, the candidate METADATA owner
    moves H and its metadata-recovery journal, whole, to their declared
    history coordinates (two-phase, witnessed in S), after H1-H4. The private
    anchors stay in the state root. The historical metadata journal (Q) is
    never moved: under the §7.5 clarification it may remain ONLY in the Git
    administration directory as exactly its anchored Q
    (``require_git_admin_retention``); otherwise this refuses typed."""
    from literate_ai.adapters.exclusive_directory import (
        directory_node,
        publish_directory_between_owned_parents_exclusive,
    )

    root = Path(root)
    state = historical_anchor_state(root, coordination, environment)
    if state is None or not state["protecting"]:
        _fail("recovery_unanchored", "no completed historical recovery to archive")
    if not v_committed:  # H4
        _fail("historical_archival_premature", "V is not committed")
    results = []
    for row in state["protecting"]:
        complete, udir = row["complete"], Path(row["directory"])
        number = complete["n"]
        git_admin = Path(state["git_admin"])
        coordinates = Coordinates(
            root, git_admin, attempt_digest(complete["U"], number)
        )
        attempt = _Attempt(
            udir,
            number,
            coordinates,
            {
                key: complete[key]
                for key in ("project_key", "U", "root_node", "git_admin_node")
            },
        )
        projection = row["planned"]["projection"]
        # H4 (§7.3): no Q ROW changed (I3): every row strict, every protected
        # child present, and the retained singleton's complete top level. V's
        # own members are present by now, so foreign-child admission belongs
        # to V's closing child-set check, not to this archival.
        from literate_ai.adapters import (
            project_layout_historical_retention as retention_,
        )

        retention_.rows_unchanged(
            retention_.load_retention(root, coordination, environment)
        )
        transfers = []
        for index in range(len(projection["binding"]["selection"])):
            transfers.append(
                read_anchor(attempt.directory, f"transfer-{index}.facts.json")
            )
        history = coordinates.history
        if (
            v_history_node is None
            or list(_node_at(history) or ())[:2] != list(v_history_node)[:2]
        ):
            _fail(
                "historical_archival_refused", "history/ is not V's created directory"
            )
        for _index, (kind, source) in enumerate(
            (
                ("held", coordinates.held),
                ("metadata", coordinates.progress("metadata")),
            )
        ):
            target = coordinates.archived(kind)
            anchor = read_anchor(
                attempt.directory,
                attempt.anchor_name("held" if kind == "held" else "progress-metadata"),
            )
            legal = anchor["coordinates"]["legal"]
            move_kind = f"archive-{kind}"
            prepare, _done = _move_names(move_kind, 0)
            if _exists_in(attempt.directory, prepare):
                state_ = resume_move(attempt.directory, move_kind, 0)
                if state_ == "done":
                    results.append({"archived": str(target), "kind": kind})
                    continue
            else:
                state_ = None
            if state_ is None:
                verify_object(anchor, source)  # H1
                if kind == "held":
                    problems = _held_membership(source, transfers)  # H2
                    if problems:
                        _fail("historical_archival_refused", "; ".join(problems))
                if _node_at(target) is not None:  # H3
                    _fail("historical_archival_refused", f"target occupied: {target}")
                prepare_move(
                    attempt.directory,
                    move_kind,
                    0,
                    source=source,
                    target=target,
                    node=anchor["directory"]["node"],
                    legal=legal,
                )
                state_ = "redo"
            if state_ == "redo":
                publish_directory_between_owned_parents_exclusive(
                    source,
                    target,
                    expected_source=tuple(anchor["directory"]["node"]),
                    expected_source_parent=directory_node(source.parent),
                    expected_destination_parent=directory_node(target.parent),
                )
            verify_object(anchor, target)
            complete_move(
                attempt.directory,
                move_kind,
                0,
                observed_node=anchor["directory"]["node"],
            )
            results.append({"archived": str(target), "kind": kind})
    # §7.5 as clarified (DESIGN-AMENDMENT-7.5-historical-git-admin-retention):
    # the PREEXISTING historical metadata journal is U's protected Q, never a
    # V-created or completed journal. It may stay ONLY in the Git
    # administration directory, exactly its anchored Q; a root-visible or
    # changed one refuses typed (nonzero), never a clean result.
    retained = retention_.require_git_admin_retention(
        retention_.load_retention(root, coordination, environment)
    )
    return {"archived": results, "retained": retained}

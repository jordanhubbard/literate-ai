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

NOT IMPLEMENTED (the composer refuses ``historical_recovery_not_integrated``
at ``--recover`` BEFORE any write, after U is re-derived and matched):

* A1 scoped owner recoveries, candidate progress journals and their anchors;
* M1-a metadata (M3/M4), the fresh selection with closure equality and the
  transfers into H;
* A3-A5, C1 and H archival under V's commit.

UNRESOLVED items (``UNRESOLVED``) are explicit typed refusals, never waived.
"""

from __future__ import annotations

import errno
import hashlib
import json
import os
import stat
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Iterator, Mapping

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
_DIRECTORY_FLAGS = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | _O_NOFOLLOW | _O_CLOEXEC
_FILE_FLAGS = (
    os.O_RDONLY | _O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0) | _O_CLOEXEC
    | getattr(os, "O_BINARY", 0)
)

# Explicit UNRESOLVED design items (rev10). Each is a typed refusal with a
# named code; none is waived or treated as accepted.
UNRESOLVED = {
    "historical_metadata_journal_retained": (
        "the historical metadata journal holds unproven control members and "
        "cannot be moved; DESIGN.md:241 requires the completed metadata journal "
        "to be archived into history (rev10 §7.5)"
    ),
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
    "historical_recovery_not_integrated": (
        "the composer does not yet carry out the historical compatibility "
        "recovery (A1 scoped owner recoveries, M1-a, transfers into H, A3-A5, "
        "C1, H archival); nothing was written"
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


def require_historical_recovery_integrated(step: str = "") -> None:
    refuse_unresolved("historical_recovery_not_integrated", step)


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


def _security(descriptor: int) -> dict:
    from literate_ai.adapters.project_layout_native_security import (
        native_security_identity_of_handle,
    )

    return native_security_identity_of_handle(descriptor)


def _open_directory(name: str, parent: int | None, code: str) -> int:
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
def held_directory(base, parts=(), *, code: str = "coordinate_invalid") -> Iterator[int]:
    """Hold ``base`` (its terminal opened no-follow) and each ``part`` below it
    opened no-follow relative to its HELD parent; yield the last descriptor.
    Every descriptor stays open for the duration (ancestor custody)."""
    base = os.fspath(base)
    if not os.path.isabs(base):
        _fail(code, f"coordinate base is not absolute: {base!r}")
    with ExitStack() as stack:
        descriptor = _open_directory(base, None, code)
        stack.callback(os.close, descriptor)
        for part in parts:
            descriptor = _open_directory(part, descriptor, code)
            stack.callback(os.close, descriptor)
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


def read_held_file(directory: int, name: str, *, maximum: int = MAX_FILE_BYTES,
                   code: str = "source_changed") -> HeldFile:
    """Read ONE regular single-link leaf through ONE no-follow descriptor
    opened relative to the held ``directory``: ``fstat`` before, exact
    bounded reads plus a one-byte growth probe, security from the same
    descriptor, ``fstat`` after, and the name re-bound to the same node."""
    leaf_name(name, code=code)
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


def observe_held_directory(descriptor: int, *, code: str = "retained_member_changed",
                           maximum: int = MAX_DIRECTORY_ENTRIES) -> dict:
    """Node, security and the bounded child list of a HELD directory."""
    before = os.fstat(descriptor)
    if not stat.S_ISDIR(before.st_mode):
        _fail(code, "not a directory")
    children = []
    with os.scandir(descriptor) as entries:
        for entry in entries:
            children.append(entry.name)
            if len(children) > maximum:
                _fail(code, "directory exceeds its entry budget")
    security = _security(descriptor)
    after = os.fstat(descriptor)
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


def _entry(directory: int, name: str):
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
        descriptor = _open_directory("/", None, "anchor_root_unsafe")
        stack.callback(os.close, descriptor)
        info = os.fstat(descriptor)
        chain.append((info.st_dev, info.st_ino))
        for part in real.parts[1:]:
            try:
                descriptor = _open_directory(part, descriptor, "anchor_root_unsafe")
            except FileNotFoundError:
                break
            stack.callback(os.close, descriptor)
            info = os.fstat(descriptor)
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
    for label, other in (("project root", project_root), ("git administration", git_admin)):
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


def _require_private_directory(descriptor: int, label) -> None:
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
    every = [state_root, *(state_root / Path(*parts[: i + 1]) for i in range(len(parts)))]
    stack = ExitStack()
    try:
        try:
            descriptor = _open_directory(os.fspath(state_root), None, "anchor_root_unsafe")
        except FileNotFoundError:
            if create:
                _fail("anchor_root_unsafe", "the state root does not exist")
            stack.close()
            return None, None, every
        stack.callback(os.close, descriptor)
        _require_private_directory(descriptor, state_root)
        for index, part in enumerate(parts, start=1):
            try:
                child = _open_directory(part, descriptor, "anchor_root_unsafe")
            except FileNotFoundError:
                if not create:
                    stack.close()
                    return None, None, every[index:]
                try:
                    os.mkdir(part, 0o700, dir_fd=descriptor)
                except FileExistsError:
                    pass  # a race: re-validated below, never repaired
                child = _open_directory(part, descriptor, "anchor_root_unsafe")
            stack.callback(os.close, child)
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
    stack, descriptor, _missing = _anchor_walk(state_root, target, create=True)
    with stack:
        yield descriptor


def create_anchor_suffix(state_root: Path, target: Path) -> None:
    with anchor_directory(state_root, target):
        pass


def project_key(project_root: Path, git_admin: Path | None) -> str:
    def node(path):
        with held_directory(Path(os.path.realpath(path))) as descriptor:
            info = os.fstat(descriptor)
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


def _write_exclusive(directory, name: str, value: dict) -> dict:
    leaf_name(name, code="anchor_invalid")
    record = {**value}
    record.pop("identity", None)
    record["identity"] = canonical_identity(record).uri
    data = canonical_json_bytes(record) + b"\n"
    if len(data) > MAX_ANCHOR_BYTES:
        _fail("anchor_invalid", "anchor record exceeds its bound")
    with held_directory(Path(directory), code="anchor_invalid") as directory_fd:
        try:
            fd = os.open(
                name,
                os.O_WRONLY | os.O_CREAT | os.O_EXCL | _O_NOFOLLOW | _O_CLOEXEC,
                0o600,
                dir_fd=directory_fd,
            )
        except FileExistsError:
            _fail("anchor_conflict", f"anchor already exists: {name}")
        try:
            view = memoryview(data)
            while view:
                view = view[os.write(fd, view):]
            os.fsync(fd)
        finally:
            os.close(fd)
        os.fsync(directory_fd)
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
    security = held.security
    if (
        security.get("kind") != "posix"
        or security.get("uid") != os.geteuid()
        or security.get("mode") != 0o600
    ):
        _fail("anchor_invalid", f"unsafe anchor file: {name}")
    try:
        record = json.loads(held.content)
        identity = record.pop("identity")
    except (ValueError, KeyError, AttributeError, TypeError) as exc:
        raise HistoricalRecoveryError("anchor_invalid", f"unreadable anchor: {name}") from exc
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
        _write_exclusive(directory, name, {"schema": ATTEMPT_SCHEMA, **binding, "n": number})
        return number
    _fail("recovery_attempts_exhausted", f"{MAX_ATTEMPTS} attempts recorded")


def observe_object(path: Path, controls: tuple[str, ...]) -> dict:
    """Full identity through the HELD directory: its node and security, and
    each control child's node, security and sha256 read from ONE descriptor
    per child (rev10 §3.3)."""
    with held_directory(Path(os.path.abspath(path)), code="anchor_object_changed") as fd:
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
                "node": held.node, "ctime": held.stamp[_CTIME],
                "security": held.security, "sha256": held.sha256,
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
            "coordinates": {"initial": str(path), "legal": [str(c) for c in coordinates]},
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
    if [str(source), str(target)] not in [[str(a), str(b)] for a, b in zip(legal, legal[1:])]:
        _fail("anchor_coordinate_lost", f"{kind}: {source} -> {target} is not a legal transition")
    return _write_exclusive(
        directory,
        prepare,
        {"schema": MOVE_SCHEMA, "kind": kind, "index": index, "from": str(source),
         "to": str(target), "node": list(node), "legal": [str(c) for c in legal]},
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
        not in [[a, b] for a, b in zip(legal, legal[1:])]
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
        _fail("anchor_coordinate_lost", f"{kind}: observed node is not the prepared node")
    _require_at_target(prepared)
    return _write_exclusive(
        directory,
        done,
        {"schema": MOVE_SCHEMA, "kind": kind, "index": index,
         "prepare": prepared["identity"], "node": list(prepared["node"])},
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
    _fail("anchor_coordinate_lost", f"{kind}: anchored node is not at exactly one legal coordinate")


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
        return {"path": self.path, "kind": self.kind, "node": list(self.node),
                "digest": self.digest, "security": self.security, "ctime": self.ctime}


def _observe_in(directory: int, name: str, relative: str) -> RetainedRow:
    info = _entry(directory, name)
    if info is None:
        raise FileNotFoundError(relative)
    if stat.S_ISDIR(info.st_mode):
        child = _open_directory(name, directory, "retained_member_changed")
        try:
            observed = observe_held_directory(child)
        finally:
            os.close(child)
        if observed["node"][:2] != [info.st_dev, info.st_ino]:
            _fail("retained_member_changed", f"retained directory changed: {relative}")
        return RetainedRow(relative, "directory", tuple(observed["node"]),
                           plan_digest(observed["children"]), observed["security"])
    if stat.S_ISREG(info.st_mode):
        held = read_held_file(directory, name, code="retained_member_changed")
        return RetainedRow(relative, "file", tuple(held.node), held.sha256, held.security,
                           held.stamp[_CTIME])
    _fail("retained_member_changed", f"retained member is not a file or directory: {relative}")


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


def child_set_problems(live_children, *, protected, moved_out, returned, created) -> list[str]:
    """rev4 §4: children(D) == (P - X) ∪ R ∪ N exactly."""
    expected = (set(protected) - set(moved_out)) | set(returned) | set(created)
    live = set(live_children)
    problems = [f"foreign child {name}" for name in sorted(live - expected)]
    problems += [f"missing child {name}" for name in sorted(expected - live)]
    return problems


def retained_census(base: Path, prefix: str, *, excluded=frozenset(),
                    budget: list | None = None) -> list[RetainedRow]:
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
                    os.close(child)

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
            _fail("source_changed", f"transferred member differs beyond ctime: {target}")
        return "record-done"
    _fail("anchor_coordinate_lost", f"transfer row is not at exactly one coordinate: {source}")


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
    {"schema", "edits", "plan", "files", "future_node", "future_nodes",
     "container_node", "journal_node"}
)

# The four authentic cases (W tests/critical/test_update_layout_owner_recovery
# ``_HISTORICAL_CASES``; FACTORY-NOTES): placing schemas (the ``_SCHEMA`` each
# producer writes: ddbd ``_JOURNAL_V2``, e525 ``_JOURNAL_V3``, b887 = 0d6fc
# ``_JOURNAL_V4``; catalog @2 when unbound, 0d6fc continuation.py:1288), the
# exact renewal journals, and the metadata journal shape.
HISTORICAL_SHAPES = {
    "L3": {"producer": "0d6fc7b4b", "framework": _FRAMEWORK_V4, "catalog": _CATALOG_V2,
           "renewals": (("catalog", _CATALOG_RENEWAL_V2),), "metadata": "placed"},
    "L4": {"producer": "b887c3aec", "framework": _FRAMEWORK_V4, "catalog": None,
           "renewals": (("framework", _FRAMEWORK_RENEWAL_V1),), "metadata": "placed"},
    "L5a": {"producer": "ddbd8640f", "framework": _FRAMEWORK_V2, "catalog": None,
            "renewals": (), "metadata": "ddbd"},
    "L5b": {"producer": "e525a0b14", "framework": _FRAMEWORK_V3, "catalog": None,
            "renewals": (), "metadata": "placed"},
}


def _metadata_shape(intent: dict) -> str | None:
    keys = set(intent) - {"identity"}
    rows = list(intent.get("files", {}).values())
    if keys == _DDBD_INTENT_KEYS and all("placed_node" not in row for row in rows):
        return "ddbd"
    if keys == _PLACED_INTENT_KEYS and all("placed_node" in row for row in rows):
        return "placed"
    return None


def classify_historical_shape(intent: dict, framework: dict | None,
                              catalog: dict | None, renewals) -> str | None:
    """The authentic case whose closed shape matches EXACTLY, else None.
    ``renewals`` lists (owner, schema) for every renewal journal present."""
    observed = {
        "framework": None if framework is None else framework["schema"],
        "catalog": None if catalog is None else catalog["schema"],
        "renewals": tuple(sorted(renewals)),
        "metadata": _metadata_shape(intent),
    }
    if any(custody is not None and (custody["bound"] or custody["rolled_back"])
           for custody in (framework, catalog)):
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
    with held_directory(journal, (area, *parts[:-1]),
                        code="source_projection_refused") as directory:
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
            refused.append(f"{path}: original slot differs from its recorded node/from/mode")
            continue
        if _occupied(root, path):
            refused.append(f"{path}: the root coordinate M4 restores is occupied")
            continue
        view[path] = {"slot_node": held.node, "identity": row["from"], "mode": row["mode"]}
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
        view[path] = {"slot_node": held.node, "identity": row["from"], "mode": row["mode"],
                      "edited_node": live.node}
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
        return copy.project_id == original.project_id and copy.framework_directory == "litai"

    origin_path = ".literate/initialization-origin.json"
    baseline_path = ".literate/initialization-baseline.json"

    def origin_baseline(_content):
        origin = ProjectInitializationOrigin.from_dict(
            _decode_json(copies[origin_path].content))
        baseline = ProjectInitializationBaseline.from_dict(
            _decode_json(copies[baseline_path].content))
        return baseline.origin_identity == origin.identity and baseline.profile != "native"

    parent_path = ".literate/repository-parent.json"
    lineage_path = ".literate/repository-lineage.json"

    def lineage(_content):
        # FilesystemRepositoryLineageStore.load: each contract decoded by its
        # own type, and the resolved lineage binds the authored selection.
        selection = RepositoryParentSelection.from_dict(
            _decode_json(copies[parent_path].content))
        resolved = RepositoryLineage.from_dict(_decode_json(copies[lineage_path].content))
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
            lambda content: _contained_catalog_records(_decode_json(content)) is not None,
        ),
        ".literate/update-bases.json": (
            "update_bases",
            lambda content: require_fact("ddbd_update_bases_not_rewritten") is not None
            and UpdateBases.from_observed(root, content, observe_once=True) is not None,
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
        "litai/" + path: {**held.facts(), "node": held.node, "join": sorted(joins[path])}
        for path, held in copies.items()
    }


def historical_projection(root: Path, journal: Path, intent: dict, case: str) -> dict:
    """The owner-issued, READ-ONLY projection U binds (§6.7). Refuses
    ``source_projection_refused`` naming every failing file before any
    anchor, attempt record or effect exists."""
    root, journal = Path(root), Path(journal)
    refused: list[str] = []
    projected = _project_root_view(root, journal, intent, refused)
    selection = {}
    if not refused:
        if case == "L5a":
            selection = _l5a_selection(root, intent, projected["slots"], refused)
        else:
            selection = _transfer_selection(root, intent, refused)
    if refused:
        _fail("source_projection_refused", "; ".join(refused))
    # Q: every member of the placed directory and of the historical metadata
    # journal that is not proven here. The selected copies leave Q only
    # through U's transfer set; the original slots are proven by their
    # recorded nodes. Members the A1 scoped owner recoveries would prove are
    # NOT subtracted yet (A1 is not implemented; recover refuses first).
    retained = retained_census(root / "litai", "litai", excluded=set(selection))
    retained += retained_census(
        journal, "", excluded={"original/" + path for path in projected["view"]},
        budget=[MAX_RETAINED_ROWS - len(retained)],
    )
    retained_rows = [row.to_dict() for row in retained]
    view = projected["view"]
    binding = {
        "schema": PROJECTION_SCHEMA,
        "case": case,
        "producer": HISTORICAL_SHAPES[case]["producer"],
        "projection_identity": canonical_identity(view).uri,
        "selection": dict(sorted(selection.items())),
        "joins_identity": canonical_identity(
            {path: row["join"] for path, row in selection.items()}).uri,
        "retained_identity": canonical_identity(retained_rows).uri,
        "retained_count": len(retained_rows),
    }
    return {"binding": binding, "view": view, "retained": retained_rows}


def historical_route(root: Path, coordination, metadata_identity: str,
                     framework: dict | None, catalog: dict | None, renewals,
                     refusal: Exception) -> dict:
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
    return historical_projection(root, coordination.journal, intent, case)


def refuse_historical_effects(orphan: dict) -> None:
    """``--recover`` on a historical U: the plan was re-derived and matched;
    the scoped owner recoveries (A1), M1-a, the transfers into H, A3-A5, C1
    and H archival are not implemented, so refuse typed BEFORE any write."""
    case = orphan.get("compatibility", {}).get("case")
    require_historical_recovery_integrated(
        f"case {case}: the A1 scoped owner recoveries (handoff step 3) are not implemented"
    )

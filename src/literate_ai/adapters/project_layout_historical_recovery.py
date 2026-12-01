"""§7.3 historical-ladder compatibility primitives (PROJECT-LAYOUT-001).

Design: pl-hist-factory/SECTION-7.3-COMPAT-DESIGN.md rev10. This module holds
the candidate-owned primitives that design specifies. It never executes old
code and never writes historical-format records. Nothing here admits observed
members as owner residue, rebaselines a journal or claims creation security.

Implemented here (each fails closed with a typed refusal):

* the private host ANCHOR root: environment-only resolution, terminal-root
  separation from the project and its Git administration directory
  (N1/N2/N3), read-only chain validation (never chmod), exclusive suffix
  creation;
* anchor RECORDS: attempts, exclusive anchors, full object/control identity,
  fixed coordinate transitions (prepare -> rename -> done);
* the retained set Q change detector and the retained-directory child-set rule;
* declared-rename ctime-only normalization and per-row transfer resume
  classification;
* the EXPLICIT unresolved refusals (``UNRESOLVED``).

NOT implemented here, so the composer does not reach this path yet:

* wiring into ``orphan_recovery_plan`` / ``recover_update_layout``;
* the owner-issued pre-effect projection;
* the scoped owner recoveries (A1/A2), A3-A5;
* H archival under V's commit.

``require_historical_recovery_integrated`` refuses typed until that lands.
"""

from __future__ import annotations

import errno
import hashlib
import json
import os
import re
import stat
from dataclasses import dataclass
from pathlib import Path
from typing import Mapping

from literate_ai.adapters.project_layout_planning import ProjectLayoutPlanError
from literate_ai.contracts import canonical_identity, canonical_json_bytes

ANCHOR_SCHEMA = "literate-ai/layout-recovery-anchor@2"
ATTEMPT_SCHEMA = "literate-ai/layout-recovery-attempt@1"
MOVE_SCHEMA = "literate-ai/layout-recovery-move@1"
ANCHOR_DIRECTORY = "layout-recovery"
MAX_ATTEMPTS = 8
MAX_ANCHOR_BYTES = 64 * 1024
_CTIME = 5  # index of the cross-API ctime in project_layout_planning._stamp
_NAME = re.compile(r"[A-Za-z0-9._-]{1,128}\Z")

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
        "the composer does not yet route envelope-less historical chains "
        "through this compatibility path"
    ),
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


def require_historical_recovery_integrated() -> None:
    refuse_unresolved("historical_recovery_not_integrated")


# ---------------------------------------------------------------------------
# Anchor root (rev10 §2)
# ---------------------------------------------------------------------------


def resolve_anchor_root(environment: Mapping[str, str] | None = None) -> Path:
    """``state_root/layout-recovery`` from the PROCESS environment only.

    W ``resolve_user_paths`` reads only the mapping it is given (process
    environment by default) and never the working directory or any project
    file; this function never passes project-derived values."""
    from literate_ai.adapters.user_paths import resolve_user_paths

    paths = resolve_user_paths(
        environment=dict(os.environ if environment is None else environment)
    )
    return Path(paths.state_root) / ANCHOR_DIRECTORY


def node_chain(path: Path) -> list[tuple[int, int]]:
    """(dev, ino) of every EXISTING component from ``/`` to ``path``.

    The path is made real first. The walk then opens each component with
    ``O_NOFOLLOW|O_DIRECTORY`` relative to its parent, so any symlink that
    appears below the resolved start refuses (N3). Stops at the first
    missing component."""
    real = Path(os.path.realpath(path))
    chain = []
    flags = os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_NOFOLLOW", 0)
    descriptor = os.open("/", flags)
    try:
        info = os.fstat(descriptor)
        chain.append((info.st_dev, info.st_ino))
        for part in real.parts[1:]:
            try:
                child = os.open(part, flags, dir_fd=descriptor)
            except FileNotFoundError:
                break
            except OSError as exc:
                if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                    _fail("anchor_root_unsafe", f"symlink or non-directory at {part!r}")
                raise
            os.close(descriptor)
            descriptor = child
            info = os.fstat(descriptor)
            chain.append((info.st_dev, info.st_ino))
    finally:
        os.close(descriptor)
    return chain


def _terminal(path: Path) -> tuple[int, int] | None:
    try:
        info = os.stat(os.path.realpath(path))
    except FileNotFoundError:
        return None
    return info.st_dev, info.st_ino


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


def validate_anchor_chain(state_root: Path, target: Path) -> list[Path]:
    """READ-ONLY validation of every existing component from ``state_root`` to
    ``target``: a real directory owned by the effective uid with mode 0700.
    Returns the missing suffix. Never chmods, creates or removes anything
    (rev10 §2.3: W ``prepare_user_directory`` chmods existing directories and
    must not be used here)."""
    state_root, target = Path(state_root), Path(target)
    try:
        relative = target.relative_to(state_root)
    except ValueError:
        _fail("anchor_root_unsafe", "anchor directory escapes the state root")
    missing, current = [], state_root
    for candidate in [state_root, *(state_root / Path(*relative.parts[: i + 1])
                                    for i in range(len(relative.parts)))]:
        current = candidate
        try:
            info = os.lstat(current)
        except FileNotFoundError:
            missing.append(current)
            continue
        if missing:
            _fail("anchor_root_unsafe", f"existing member below a missing one: {current}")
        if (
            not stat.S_ISDIR(info.st_mode)
            or stat.S_ISLNK(info.st_mode)
            or info.st_uid != os.geteuid()
            or stat.S_IMODE(info.st_mode) != 0o700
        ):
            _fail("anchor_root_unsafe", f"unsafe anchor directory {current}")
    return missing


def create_anchor_suffix(missing: list[Path]) -> None:
    """Create only the MISSING components, exclusively, mode 0700. An existing
    component (race) is re-validated, never repaired."""
    for path in missing:
        try:
            os.mkdir(path, 0o700)
        except FileExistsError:
            pass
        info = os.lstat(path)
        if (
            not stat.S_ISDIR(info.st_mode)
            or info.st_uid != os.geteuid()
            or stat.S_IMODE(info.st_mode) != 0o700
        ):
            _fail("anchor_root_unsafe", f"created anchor directory is unsafe: {path}")


def project_key(project_root: Path, git_admin: Path | None) -> str:
    from literate_ai.adapters.exclusive_directory import directory_node

    value = {
        "root": os.path.realpath(project_root),
        "root_node": list(directory_node(Path(project_root)))[:2],
        "git_admin": None if git_admin is None else os.path.realpath(git_admin),
        "git_admin_node": None
        if git_admin is None
        else list(directory_node(Path(git_admin)))[:2],
    }
    return canonical_identity(value).digest


def plan_digest(*parts) -> str:
    return hashlib.sha256(canonical_json_bytes(list(parts))).hexdigest()


# ---------------------------------------------------------------------------
# Anchor records (rev10 §3)
# ---------------------------------------------------------------------------


def _write_exclusive(directory: Path, name: str, value: dict) -> dict:
    if not _NAME.fullmatch(name):
        _fail("anchor_invalid", f"anchor name {name!r}")
    record = {**value}
    record.pop("identity", None)
    record["identity"] = canonical_identity(record).uri
    data = canonical_json_bytes(record) + b"\n"
    if len(data) > MAX_ANCHOR_BYTES:
        _fail("anchor_invalid", "anchor record exceeds its bound")
    directory_fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_NOFOLLOW", 0))
    try:
        try:
            fd = os.open(
                name,
                os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0),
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
    finally:
        os.close(directory_fd)
    return record


def read_anchor(directory: Path, name: str) -> dict:
    """Validate a private anchor file before ANY use: regular, owner uid,
    mode 0600, a single link, bounded, canonical identity."""
    path = Path(directory) / name
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        _fail("recovery_unanchored", f"anchor missing: {name}")
    if (
        not stat.S_ISREG(info.st_mode)
        or info.st_uid != os.geteuid()
        or stat.S_IMODE(info.st_mode) != 0o600
        or info.st_nlink != 1
        or info.st_size > MAX_ANCHOR_BYTES
    ):
        _fail("anchor_invalid", f"unsafe anchor file: {name}")
    try:
        record = json.loads(path.read_bytes())
        identity = record.pop("identity")
    except (ValueError, KeyError, AttributeError) as exc:
        raise HistoricalRecoveryError("anchor_invalid", f"unreadable anchor: {name}") from exc
    if canonical_identity(record).uri != identity:
        _fail("anchor_invalid", f"anchor identity differs: {name}")
    record["identity"] = identity
    return record


def allocate_attempt(directory: Path, binding: dict) -> int:
    """Exclusively create ``attempt-<n>.json`` for the smallest free n."""
    for number in range(MAX_ATTEMPTS):
        name = f"attempt-{number}.json"
        if os.path.lexists(Path(directory) / name):
            read_anchor(directory, name)  # an existing attempt must be valid
            continue
        _write_exclusive(directory, name, {"schema": ATTEMPT_SCHEMA, **binding, "n": number})
        return number
    _fail("recovery_attempts_exhausted", f"{MAX_ATTEMPTS} attempts recorded")


def observe_object(path: Path, controls: tuple[str, ...]) -> dict:
    """Full identity: the directory node and security, and each control child's
    node, security and sha256 (rev10 §3.3)."""
    from literate_ai.adapters.exclusive_directory import directory_node
    from literate_ai.adapters.project_layout_native_security import (
        native_security_identity,
    )

    path = Path(path)
    result = {
        "directory": {
            "node": list(directory_node(path)),
            "security": native_security_identity(path),
        },
        "controls": {},
    }
    for name in controls:
        child = path / name
        info = os.lstat(child)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            _fail("anchor_object_changed", f"control child is not a single-link file: {name}")
        result["controls"][name] = {
            "node": [info.st_dev, info.st_ino, info.st_mode],
            "security": native_security_identity(child),
            "sha256": hashlib.sha256(child.read_bytes()).hexdigest(),
        }
    return result


def anchor_object(directory, name, *, binding, kind, coordinates, path, controls):
    """Write the object's anchor AFTER it is fully prepared and fsynced, and
    BEFORE it is published or any payload effect depends on it."""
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
    observed = observe_object(live, tuple(record["controls"]))
    if observed["directory"] != record["directory"]:
        _fail("anchor_object_changed", f"anchored directory differs at {live}")
    for name, row in record["controls"].items():
        if observed["controls"].get(name) != row:
            _fail("anchor_object_changed", f"anchored control {name} differs at {live}")


# Coordinate transitions (rev10 §3.4): prepare -> exclusive rename -> done.


def prepare_move(directory, kind, index, *, source, target, node, legal):
    if [str(source), str(target)] not in [[str(a), str(b)] for a, b in zip(legal, legal[1:])]:
        _fail("anchor_coordinate_lost", f"{kind}: {source} -> {target} is not a legal transition")
    return _write_exclusive(
        directory,
        f"move-{kind}-{index}.prepare.json",
        {"schema": MOVE_SCHEMA, "kind": kind, "from": str(source), "to": str(target),
         "node": list(node)},
    )


def complete_move(directory, kind, index, *, observed_node):
    return _write_exclusive(
        directory,
        f"move-{kind}-{index}.done.json",
        {"schema": MOVE_SCHEMA, "kind": kind, "node": list(observed_node)},
    )


def resume_move(directory, kind, index) -> str:
    """Return ``redo`` / ``record-done`` / ``done``. The anchored node is
    looked up ONLY at the prepared ``from``/``to``; anything else refuses."""
    prepared = read_anchor(directory, f"move-{kind}-{index}.prepare.json")
    if os.path.lexists(Path(directory) / f"move-{kind}-{index}.done.json"):
        read_anchor(directory, f"move-{kind}-{index}.done.json")
        return "done"
    node = prepared["node"]
    at = {
        side: (info.st_dev, info.st_ino) == tuple(node[:2])
        for side in ("from", "to")
        if (info := _lstat_or_none(prepared[side])) is not None
    }
    if at.get("from") and not at.get("to"):
        return "redo"
    if at.get("to") and not at.get("from"):
        return "record-done"
    _fail("anchor_coordinate_lost", f"{kind}: anchored node is not at exactly one legal coordinate")


def _lstat_or_none(path):
    try:
        return os.lstat(path)
    except FileNotFoundError:
        return None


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


def observe_retained(root: Path, relative: str) -> RetainedRow:
    from literate_ai.adapters.project_layout_native_security import (
        native_security_identity,
    )

    path = Path(root) / relative
    info = os.lstat(path)
    if stat.S_ISDIR(info.st_mode):
        kind = "directory"
        digest = plan_digest(sorted(os.listdir(path)))
    elif stat.S_ISREG(info.st_mode):
        kind = "file"
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
    else:
        _fail("retained_member_changed", f"retained member is not a file or directory: {relative}")
    return RetainedRow(
        relative, kind, (info.st_dev, info.st_ino, info.st_mode), digest,
        native_security_identity(path),
    )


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
        fields = ("kind", "node", "security") + (() if row.path in child_checked else ("digest",))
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


def file_facts(path: Path) -> dict:
    from literate_ai.adapters.project_layout_native_security import (
        native_security_identity,
    )
    from literate_ai.adapters.project_layout_planning import _stamp

    info = os.lstat(path)
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        _fail("source_changed", f"not a regular single-link file: {path}")
    return {
        "stamp": list(_stamp(info)),
        "security": native_security_identity(path),
        "sha256": hashlib.sha256(Path(path).read_bytes()).hexdigest(),
    }


def transfer_state(source: Path, target: Path, fresh: dict, done: dict | None) -> str:
    """Per-row resume: ``pending`` / ``record-done`` / ``done``; else refuse."""
    at_source, at_target = os.path.lexists(source), os.path.lexists(target)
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
# Produced-copy transfer predicates (rev7 §2; L3/L4/L5b) and L5a joins (§6)
# ---------------------------------------------------------------------------


def produced_copy_problems(path: Path, row: dict, to_identity_of) -> list[str]:
    """O1/O2: the live node equals the recorded ``placed_node`` (regular, single
    link), its content identity equals the planned ``to`` and its mode equals
    the recorded mode. ``row`` is the decoded historical metadata files row;
    ``to_identity_of(bytes)`` is the owner's content identity function."""
    problems = []
    placed = row.get("placed_node")
    if placed is None:
        problems.append("no recorded placed_node (B3)")
        return problems
    info = os.lstat(path)
    if (info.st_dev, info.st_ino, info.st_mode) != tuple(placed):
        problems.append("node differs from placed_node")
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        problems.append("not a regular single-link file")
    if to_identity_of(Path(path).read_bytes()) != row.get("to"):
        problems.append("content differs from the planned after-content")
    if stat.S_IMODE(info.st_mode) != row.get("mode"):
        problems.append("mode differs from the recorded mode")
    return problems


def l5a_source_join_problems(joins: Mapping[str, bool]) -> list[str]:
    """§6.2: every named join must hold for the file. A missing join is a
    failure. Bytes alone never suffice."""
    required = ("content_equals_to", "owner_decoder", "cross_checked_root_original")
    return [f"join {name} failed" for name in required if joins.get(name) is not True]

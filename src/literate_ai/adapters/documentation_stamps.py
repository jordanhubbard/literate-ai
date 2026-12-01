"""Stamp catalogs: decide an unchanged ``P_D`` without opening its inputs.

ADR 0081 requires that a changed participant invalidates reuse WITHOUT opening
unrelated siblings. Deriving ``P_D``'s content pin needs every documentation
byte, so a selection that derives it is a full scan. A stamp catalog replaces
that scan for the unchanged case:

* **Capture** happens inside the documentation observer's ONE capability
  lifetime, between two successful rechecks of the held closure (see
  ``observe_project_documentation_unit(stamp_catalog=True)``). Each coordinate
  the unit consumed is observed by ONE no-follow ``lstat``: no open, no read,
  no listing.
* **Verification** ``lstat``s exactly the catalogued coordinates and compares
  each role's fields (``STAMP_ROLES``). It opens, reads and lists nothing; each
  observation is recorded as ``stat``. Any difference, an absence that changed,
  an anchor whose identity changed, or ANY racy entry means NOT current, and
  the participant runs.

Why equal stamps imply equal inputs: every write to a file or a directory
listing updates its ctime, which an unprivileged writer cannot set; a full
stamp captured at least ``STAMP_RACY_MARGIN_NS`` after its last change cannot
be equal after a later change. A replaced, renamed-in or retyped component has
a different identity or kind. Resetting the wall clock and privileged raw
device writes are the stated residuals.
"""

from __future__ import annotations

import errno
import os
import posixpath
import stat as stat_module
import time
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path

from literate_ai.contracts.documentation_composition import (
    FULL_STAMP_ROLES,
    STAMP_ANCHORS,
    STAMP_CATALOG_SCHEMA,
    STAMP_RACY_MARGIN_NS,
    STAMP_ROLES,
)
from literate_ai.contracts.identity import canonical_identity

# Strongest role first: when one coordinate is added under several roles the
# catalog keeps the one that compares the most fields.
_ROLE_STRENGTH = ("content", "listing", "definition", "unit", "runtime", "target")

Record = Callable[[str, str, int], None]


def _wall_clock_ns() -> int:
    """The capture clock (wall time, comparable with file timestamps)."""

    return time.time_ns()


class StampUnavailable(Exception):
    """A catalog cannot be built or checked; the participant must run."""

    def __init__(self, reason: str) -> None:
        self.reason = reason
        super().__init__(reason)


def _kind(mode: int) -> str:
    if stat_module.S_ISREG(mode):
        return "file"
    if stat_module.S_ISDIR(mode):
        return "directory"
    if stat_module.S_ISLNK(mode):
        return "link"
    return "other"


@dataclass(frozen=True, slots=True)
class StampEntry:
    anchor: str
    path: str
    role: str
    kind: str
    device: int = 0
    inode: int = 0
    mode: int = 0
    size: int = 0
    mtime_ns: int = 0
    ctime_ns: int = 0

    @property
    def coordinate(self) -> str:
        return f"{self.anchor}:{self.path}"

    def compared(self) -> tuple:
        if self.kind == "absent":
            return ("absent",)
        return tuple(getattr(self, name) for name in STAMP_ROLES[self.role])

    def to_list(self) -> list[object]:
        return [
            self.anchor,
            self.path,
            self.role,
            self.kind,
            self.device,
            self.inode,
            self.mode,
            self.size,
            self.mtime_ns,
            self.ctime_ns,
        ]


@dataclass(frozen=True, slots=True)
class StampCatalog:
    entries: tuple[StampEntry, ...]
    captured_ns: int
    racy: tuple[str, ...]

    def to_document(self) -> dict[str, object]:
        return {
            "schema": STAMP_CATALOG_SCHEMA,
            "captured_ns": self.captured_ns,
            "racy_margin_ns": STAMP_RACY_MARGIN_NS,
            "entries": [item.to_list() for item in self.entries],
            "racy": list(self.racy),
        }

    @property
    def identity(self) -> str:
        return canonical_identity(self.to_document()).uri

    @property
    def usable(self) -> bool:
        return not self.racy and bool(self.entries)

    def coordinates(self) -> tuple[str, ...]:
        return tuple(item.coordinate for item in self.entries)


@dataclass(frozen=True, slots=True)
class StampVerdict:
    current: bool
    reason: str
    changed: str | None = None
    observations: int = 0


def _relative(path: str) -> str:
    if type(path) is not str:
        raise StampUnavailable("coordinate_invalid")
    if path in ("", "."):
        return ""
    if path.startswith("/") or "\\" in path or "\0" in path:
        raise StampUnavailable("coordinate_invalid")
    normal = posixpath.normpath(path)
    if normal == ".." or normal.startswith("../") or normal != path.rstrip("/"):
        raise StampUnavailable("coordinate_outside_anchor")
    return normal


def _observe(anchor: Path, relative: str) -> tuple:
    target = os.path.join(anchor, relative) if relative else os.fspath(anchor)
    try:
        value = os.lstat(target)
    except OSError as exc:
        if exc.errno in (errno.ENOENT, errno.ENOTDIR):
            return ("absent", 0, 0, 0, 0, 0, 0)
        code = errno.errorcode.get(exc.errno or 0, "?")
        raise StampUnavailable(f"observe_failed:{code}") from exc
    return (
        _kind(value.st_mode),
        value.st_dev,
        value.st_ino,
        value.st_mode,
        value.st_size,
        value.st_mtime_ns,
        value.st_ctime_ns,
    )


class StampCatalogBuilder:
    """Collect the coordinates one observation consumed, then stamp them once."""

    def __init__(
        self,
        anchors: Mapping[str, Path],
        *,
        clock_ns: Callable[[], int] | None = None,
    ) -> None:
        if not anchors or any(name not in STAMP_ANCHORS for name in anchors):
            raise StampUnavailable("anchor_invalid")
        self._anchors = {
            name: Path(os.path.abspath(value)) for name, value in anchors.items()
        }
        self._clock_ns = _wall_clock_ns if clock_ns is None else clock_ns
        self._roles: dict[tuple[str, str], str] = {}

    def _put(self, anchor: str, relative: str, role: str) -> None:
        key = (anchor, relative)
        current = self._roles.get(key)
        if current is None:
            self._roles[key] = role
        elif role != "component" and (
            current == "component"
            or _ROLE_STRENGTH.index(role) < _ROLE_STRENGTH.index(current)
        ):
            self._roles[key] = role

    def add(self, anchor: str, path: str, role: str) -> None:
        if anchor not in self._anchors:
            raise StampUnavailable("anchor_unknown")
        if role not in STAMP_ROLES or role == "component":
            raise StampUnavailable("role_invalid")
        relative = _relative(path)
        parts = relative.split("/") if relative else []
        self._put(anchor, "", "component")
        for index in range(1, len(parts)):
            self._put(anchor, "/".join(parts[:index]), "component")
        self._put(anchor, relative, role)

    def add_all(self, anchor: str, paths: Iterable[str], role: str) -> None:
        for path in paths:
            self.add(anchor, path, role)

    def capture(self, record: Record | None = None) -> StampCatalog:
        started = self._clock_ns()
        threshold = started - STAMP_RACY_MARGIN_NS
        entries: list[StampEntry] = []
        racy: list[str] = []
        observed_entries: dict[tuple[str, str], StampEntry] = {}

        def observe(anchor: str, relative: str, role: str) -> StampEntry:
            observed = _observe(self._anchors[anchor], relative)
            if record is not None:
                record("stat", f"{anchor}:{relative}", 0)
            entry = StampEntry(anchor, relative, role, *observed)
            if role == "listing" and entry.kind not in ("directory", "absent"):
                raise StampUnavailable("listing_not_directory")
            observed_entries[(anchor, relative)] = entry
            return entry

        for (anchor, relative), role in sorted(self._roles.items()):
            observe(anchor, relative, role)
        # An absence is current only while no entry appears: the nearest
        # existing ancestor of every absent coordinate is upgraded to a full
        # listing stamp (its mtime and ctime move when an entry is created).
        for (anchor, relative), entry in sorted(observed_entries.items()):
            if entry.kind != "absent" or not relative:
                continue
            parent = posixpath.dirname(relative)
            while parent and observed_entries[(anchor, parent)].kind == "absent":
                parent = posixpath.dirname(parent)
            if observed_entries[(anchor, parent)].role != "listing":
                self._roles[(anchor, parent)] = "listing"
                observe(anchor, parent, "listing")
        for key in sorted(observed_entries):
            entry = observed_entries[key]
            entries.append(entry)
            if (
                entry.role in FULL_STAMP_ROLES
                and entry.kind != "absent"
                and (entry.mtime_ns >= threshold or entry.ctime_ns >= threshold)
            ):
                racy.append(entry.coordinate)
        return StampCatalog(tuple(entries), started, tuple(racy))


def verify_stamp_catalog(
    catalog: StampCatalog,
    anchors: Mapping[str, Path],
    *,
    record: Record | None = None,
) -> StampVerdict:
    """``lstat`` exactly the catalogued coordinates; open, read and list nothing.

    Stops at the first difference (fewer observations); every observation made
    is recorded as ``stat``.
    """

    if type(catalog) is not StampCatalog:
        return StampVerdict(False, "catalog_invalid")
    if catalog.racy:
        return StampVerdict(False, "catalog_racy", catalog.racy[0])
    if not catalog.entries:
        return StampVerdict(False, "catalog_empty")
    used = {item.anchor for item in catalog.entries}
    if set(anchors) != used:
        return StampVerdict(False, "anchors_mismatch")
    resolved = {name: Path(os.path.abspath(value)) for name, value in anchors.items()}
    observations = 0
    for entry in catalog.entries:
        try:
            observed = _observe(resolved[entry.anchor], entry.path)
        except StampUnavailable as exc:
            return StampVerdict(False, exc.reason, entry.coordinate, observations)
        observations += 1
        if record is not None:
            record("stat", entry.coordinate, 0)
        now = StampEntry(entry.anchor, entry.path, entry.role, *observed)
        if (now.kind == "absent") != (entry.kind == "absent") or (
            now.compared() != entry.compared()
        ):
            return StampVerdict(False, "stamp_changed", entry.coordinate, observations)
    return StampVerdict(True, "stamps_equal", None, observations)


def documentation_link_coordinates(source: str, destination: str) -> str:
    """The lexical configured path ``resolve_link_target`` observes."""

    if not destination:
        return _relative(source)
    return _relative(
        posixpath.normpath(posixpath.join(posixpath.dirname(source), destination))
    )


__all__ = [
    "StampCatalog",
    "StampCatalogBuilder",
    "StampEntry",
    "StampUnavailable",
    "StampVerdict",
    "documentation_link_coordinates",
    "verify_stamp_catalog",
]

"""Typed Windows path preflight for layout effects; data checks, never a writer.

``canonical_relative_posix_path`` already refuses Windows-hostile names with an
untyped ``ValueError``. Layout planning needs the typed
``project.layout.windows_path`` result for every target before any write, and
it needs the absolute-length limit that only applies on the host that will
perform the moves. The length check uses the full absolute Windows spelling:
``MAX_PATH`` (260 UTF-16 code units, including the terminating NUL) for files
and ``CreateDirectoryW``'s 248 for directories, unless the running process is
long-path aware (``RtlAreLongPathsEnabled``: process manifest AND machine
policy). Other tools that later read the tree may not be, so callers that need
a portable tree pass ``long_paths=False`` explicitly.
"""

from __future__ import annotations

import os
import unicodedata
from collections.abc import Iterable
from pathlib import PurePosixPath, PureWindowsPath

from literate_ai.adapters.project_layout_planning import ProjectLayoutPlanError
from literate_ai.contracts.paths import (
    _WINDOWS_DEVICE_NAMES,
    _WINDOWS_FORBIDDEN_CHARACTERS,
    canonical_relative_posix_path,
)

WINDOWS_PATH_CODE = "project.layout.windows_path"
MAX_PATH = 260
MAX_DIRECTORY_PATH = MAX_PATH - 12


def windows_long_paths_enabled() -> bool:
    """Return whether THIS process may exceed MAX_PATH; False off Windows."""
    if os.name != "nt":
        return False
    try:
        import ctypes

        function = ctypes.WinDLL("ntdll").RtlAreLongPathsEnabled
    except (AttributeError, OSError):
        return False
    function.argtypes = []
    function.restype = ctypes.c_ubyte
    return bool(function())


def _name_reason(part: str) -> str | None:
    if part.endswith((" ", ".")):
        return "trailing dot or space"
    if any(c in _WINDOWS_FORBIDDEN_CHARACTERS or ord(c) < 32 for c in part):
        return "reserved character"
    if part.split(".", 1)[0].rstrip(" ").casefold() in _WINDOWS_DEVICE_NAMES:
        return "reserved device name"
    return None


def _units(text: str) -> int:
    # Win32 limits count UTF-16 code units, not Python code points.
    return len(text.encode("utf-16-le")) // 2


def windows_layout_path_blockers(
    root: str | os.PathLike[str],
    coordinates: Iterable[str],
    *,
    directories: Iterable[str] = (),
    windows: bool | None = None,
    long_paths: bool | None = None,
) -> list[dict[str, str]]:
    """Return one typed blocker row per refused coordinate, in input order.

    ``coordinates`` are root-relative POSIX spellings of every effect target,
    including owner journal and archive coordinates. Name rules apply on every
    host. The absolute-length rule applies only when ``windows`` (default: the
    running host) and the root is then read as a Windows path.
    """
    windows = os.name == "nt" if windows is None else windows
    if long_paths is None:
        long_paths = windows_long_paths_enabled() if windows else False
    directories = set(directories)
    root_text = str(PureWindowsPath(os.fspath(root))) if windows else os.fspath(root)
    blockers: list[dict[str, str]] = []
    aliases: dict[str, str] = {}
    for coordinate in (*coordinates, *sorted(directories)):
        if any(row["path"] == coordinate for row in blockers):
            continue
        reason = None
        if not isinstance(coordinate, str) or not coordinate:
            reason = "empty or non-text coordinate"
        else:
            for part in PurePosixPath(coordinate).parts:
                reason = _name_reason(part)
                if reason is not None:
                    break
        if reason is None:
            try:
                canonical_relative_posix_path(coordinate, label="layout target")
            except (TypeError, ValueError) as error:
                reason = str(error)
        if reason is None:
            alias = unicodedata.normalize("NFC", coordinate.casefold())
            previous = aliases.setdefault(alias, coordinate)
            if previous != coordinate:
                reason = f"case or normalization alias of {previous}"
        if reason is None and windows and not long_paths:
            limit = MAX_DIRECTORY_PATH if coordinate in directories else MAX_PATH
            absolute = str(PureWindowsPath(root_text, *coordinate.split("/")))
            # The limit includes the terminating NUL.
            if _units(absolute) + 1 > limit:
                reason = (
                    f"absolute path is {_units(absolute)} characters; "
                    f"limit {limit - 1} without long-path awareness"
                )
        if reason is not None:
            blockers.append(
                {"path": coordinate, "code": WINDOWS_PATH_CODE, "reason": reason}
            )
    return blockers


def require_windows_layout_paths(
    root: str | os.PathLike[str],
    coordinates: Iterable[str],
    **options,
) -> None:
    """Raise the typed blocker for the first refused coordinate, before writes."""
    blockers = windows_layout_path_blockers(root, coordinates, **options)
    if blockers:
        first = blockers[0]
        raise ProjectLayoutPlanError(
            "windows_path", f"{first['path']}: {first['reason']}"
        )


__all__ = [
    "MAX_DIRECTORY_PATH",
    "MAX_PATH",
    "WINDOWS_PATH_CODE",
    "require_windows_layout_paths",
    "windows_layout_path_blockers",
    "windows_long_paths_enabled",
]

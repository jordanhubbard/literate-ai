"""Normalize a shared initialized template before it is reused as another root.

Initialization holds the project lifecycle lock for its initial Component
locks, which leaves that root's lifecycle-lock coordinate on disk. A fixture
that copies one initialized template to other roots would carry a coordinate
for the template's root, not theirs. This is a test-fixture artifact only.

Removal is exact: only the template root's known coordinate, only a regular
file of exactly one NUL byte that no process holds, and then only parent
directories that are now empty. That nothing waits for it is a precondition
of a private fixture whose initialization has returned; it is not checked.
Anything else under ``.litai-locks`` is left in place and stays visible to
every observer.
Production stale or foreign coordinates are never touched by this helper.
"""

from __future__ import annotations

import os
import stat
from pathlib import Path

from literate_ai._cache_lock import CacheLockError, exclusive_cache_lock
from literate_ai.adapters.lifecycle_lock import project_lifecycle_lock_path


def normalize_initialized_template_lock(root: Path) -> Path | None:
    """Remove the template's own init-time coordinate; return it, or None."""
    coordinate = project_lifecycle_lock_path(Path(root))
    try:
        metadata = coordinate.lstat()
    except FileNotFoundError:
        return None
    if not stat.S_ISREG(metadata.st_mode) or coordinate.read_bytes() != b"\0":
        raise AssertionError(f"unexpected init-time lock coordinate: {coordinate}")
    try:
        # A nonblocking acquisition shows no process holds it now. It proves
        # nothing about waiters: no waiter is a precondition of this private
        # fixture after initialization has returned.
        with exclusive_cache_lock(coordinate, timeout_seconds=0, existing_only=True):
            pass
    except CacheLockError as error:
        raise AssertionError("init-time lock coordinate is still held") from error
    observed = coordinate.lstat()
    if (observed.st_dev, observed.st_ino) != (metadata.st_dev, metadata.st_ino):
        raise AssertionError("init-time lock coordinate changed while checked")
    coordinate.unlink()
    for directory in (coordinate.parent, coordinate.parent.parent):
        try:
            os.rmdir(directory)
        except OSError:
            break  # not empty: a foreign entry stays in place
    return coordinate

"""Check Git-visible path names against the existing Windows path policy."""

from __future__ import annotations

import sys
from pathlib import Path, PurePosixPath

from literate_ai.adapters.project_layout_windows_paths import (
    windows_layout_path_blockers,
)
from scripts.check_repository_layout import visible_checkout_paths


def checkout_path_blockers(root: Path) -> list[dict[str, str]]:
    paths = visible_checkout_paths(root)
    directories = {
        parent.as_posix()
        for path in paths
        for parent in PurePosixPath(path).parents
        if parent.parts
    }
    # A CI checkout's absolute path cannot prove the deployment host's limits.
    # Check the portable names here and leave length checks with the native owner.
    return windows_layout_path_blockers(
        root, paths, directories=directories, windows=False
    )


def main() -> int:
    blockers = checkout_path_blockers(Path.cwd())
    for blocker in blockers:
        print(f"{blocker['path']}: {blocker['reason']}", file=sys.stderr)
    return int(bool(blockers))


if __name__ == "__main__":
    raise SystemExit(main())

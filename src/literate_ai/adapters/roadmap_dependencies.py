"""Read prospective roadmap authority before any supported write commits it."""

from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path

from literate_ai.application.roadmap_dependencies import validate_project_roadmap

_UNSELECTED = object()


def require_project_roadmap_acyclic(
    root: Path,
    proposed: Mapping[str, bytes | None] | None = None,
    *,
    additional_queue: str | None = None,
    _observation=None,
    framework_directory: str | None | object = _UNSELECTED,
) -> None:
    """Validate an in-memory overlay, without creating or modifying any file.

    Selection and validation belong to ``validate_project_roadmap``; this adapter
    supplies only the overlay, observation and filesystem read port.
    """
    from literate_ai.projects import ProjectConfigurationStore

    proposed = proposed or {}
    if framework_directory is _UNSELECTED:
        context = ProjectConfigurationStore.context(root)
        relative = context.framework_root.relative_to(context.root).as_posix()
        framework_directory = None if relative == "." else relative

    def read(relative: str) -> bytes | None:
        if relative in proposed:
            return proposed[relative]
        if _observation is not None:
            return _observation.read(relative, optional=True)
        path = root / relative
        return path.read_bytes() if path.exists() else None

    validate_project_roadmap(
        read,
        framework_directory=framework_directory,
        additional_queue=additional_queue,
        parse_json=(
            None
            if _observation is None
            else lambda content, label: _observation.json_value(content, label)
        ),
    )

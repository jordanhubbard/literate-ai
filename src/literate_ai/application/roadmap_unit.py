"""Restricted Linux form of roadmap read selection for standalone unit execution.

This is the read-selection step of ``validate_project_roadmap`` with one deliberate
refinement: coordinate safety uses POSIX string checks instead of ``PurePath``.
On Linux ``PurePath`` is ``PurePosixPath``, whose absolute test is a leading ``/``
and whose ``..`` test is a ``/``-separated ``..`` segment, so both forms give the
same outcome for every string coordinate. A coordinate that is not a string has no
portable reproduction of the platform ``PurePath`` error message; this form refuses
it as unsupported instead of guessing, so its caller reports Unknown.

A JSON syntax error is refused the same way. The unit runs with the pure-Python
JSON decoder, whose error messages are not guaranteed to equal those of the
native decoder the canonical gate may use (they differ for control characters
on some runtimes), so the unit never reports its own decode-error message.

Policy and goal manifest bytes always decode with ``json.loads``. The canonical
in-package gate stays authoritative; this module is the semantic unit that the
fresh-only standalone runner executes and compares with that gate. See ADR 0077.
"""

from __future__ import annotations

import json
from collections.abc import Callable

from literate_ai.application.roadmap_dependencies import (
    RoadmapDependencyError,
    validate_roadmap_dependencies,
)
from literate_ai.application.roadmap_paths import RoadmapPaths


class RoadmapUnitUnsupported(Exception):
    """The unit form cannot reproduce the canonical outcome for this input."""

    def __init__(self, reason: str) -> None:
        self.reason = reason
        super().__init__(reason)


def posix_coordinate_unsafe(relative: str) -> bool:
    """POSIX equivalent of ``PurePosixPath(relative)`` absolute-or-``..`` checks."""

    return relative.startswith("/") or ".." in relative.split("/")


def _json_value(content: bytes) -> object:
    try:
        return json.loads(content)
    except json.JSONDecodeError as exc:
        raise RoadmapUnitUnsupported("json_decode_message") from exc


def validate_posix_project_roadmap(
    read: Callable[[str], bytes | None],
    *,
    framework_directory: str | None,
    additional_queue: str | None = None,
) -> None:
    """Select and validate a project's roadmap queues through a read port.

    Selection order, error codes and messages are those of
    ``validate_project_roadmap`` with the default ``json.loads`` decoder.
    """
    namespace = RoadmapPaths.for_framework(framework_directory)
    policy_coordinate = namespace.release_policy
    conventional_queue = namespace.queue

    def selected(relative: str) -> bytes | None:
        if type(relative) is not str:
            raise RoadmapUnitUnsupported("non_string_coordinate")
        if posix_coordinate_unsafe(relative):
            raise RoadmapDependencyError(
                "roadmap.dependency_path_invalid", f"unsafe roadmap path: {relative}"
            )
        return read(relative)

    try:
        policy_bytes = selected(policy_coordinate)
        manifest_path = None
        if policy_bytes is not None:
            policy = _json_value(policy_bytes)
            manifest_path = policy.get("contributions", {}).get("roadmap_goal_manifest")
        manifest = None
        queue = conventional_queue
        if manifest_path is not None:
            raw = selected(manifest_path)
            if raw is None:
                raise ValueError(f"missing release goal manifest: {manifest_path}")
            manifest = _json_value(raw)
            queue = manifest["roadmap"]
        raw_queue = selected(queue)
        if raw_queue is None:
            if manifest is not None:
                raise ValueError(f"missing roadmap: {queue}")
        else:
            validate_roadmap_dependencies(raw_queue.decode("utf-8"), manifest)
        # The work CLI's conventional queue can coexist with a custom release queue.
        if queue != conventional_queue:
            conventional = selected(conventional_queue)
            if conventional is not None:
                validate_roadmap_dependencies(conventional.decode("utf-8"))
        if additional_queue is not None and additional_queue not in {
            queue,
            conventional_queue,
        }:
            additional = selected(additional_queue)
            if additional is not None:
                validate_roadmap_dependencies(additional.decode("utf-8"))
    except RoadmapDependencyError:
        raise
    except (OSError, ValueError, TypeError, KeyError, AttributeError) as exc:
        raise RoadmapDependencyError(
            "roadmap.dependency_authority_invalid", f"cannot validate roadmap: {exc}"
        ) from exc

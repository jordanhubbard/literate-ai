"""Seed Component locks the way a cooperating writer must: under the lifecycle lock.

Direct store mutation for a Component of a discoverable project requires the
live lifecycle owner. Fixtures that seed locks therefore hold, or borrow, the
project lock; standalone Component data takes nothing.
"""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

from literate_ai.adapters.lifecycle_lock import hold_project_lifecycle_lock
from literate_ai.projects import discover_project


@contextmanager
def cooperating_component_writer(component: Path) -> Iterator[None]:
    project = discover_project(Path(component))
    if project is None:
        yield
        return
    with hold_project_lifecycle_lock(project.root, operation="test-fixture"):
        yield

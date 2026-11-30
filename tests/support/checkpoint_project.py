"""A declared checkpoint project for dependency-coverage probes."""

from __future__ import annotations

import subprocess
from dataclasses import replace
from pathlib import Path

from literate_ai.adapters.project_lifecycle_driver import (
    lifecycle_driver_implementation_identity,
)
from literate_ai.projects import LoadedProject, ProjectConfigurationStore

SOURCE = Path(__file__).resolve().parents[2]


def git(root: Path, *arguments: str) -> None:
    subprocess.run(
        ("git", "-C", str(root), *arguments),
        check=True,
        capture_output=True,
        timeout=60,
    )


def declare_checkpoint_project(
    root: Path, *, source_cache_reference: str | None = None, commit: bool = True
) -> None:
    """A Git project whose lifecycle driver authority is one fixture file."""

    from literate_ai.contracts.generation_cache import (
        SourceCacheConfiguration,
        SourceCacheMode,
        SourceCacheRootKind,
        SourceCacheTarget,
    )

    source = ProjectConfigurationStore(SOURCE).read().definition
    (root / "driver.py").write_text("# Immutable fixture driver authority.\n")
    (root / "SKILL.md").write_text(
        "---\nname: checkpoint-inputs\ndescription: Exercise inputs.\n---\n"
    )
    (root / "docs").mkdir(exist_ok=True)
    driver = replace(source.lifecycle_driver, implementation_paths=("driver.py",))
    cache = (
        None
        if source_cache_reference is None
        else SourceCacheConfiguration(
            mode=SourceCacheMode.READ_ONLY,
            targets=(
                SourceCacheTarget(
                    "accepted",
                    SourceCacheRootKind.PROJECT_RELATIVE,
                    source_cache_reference,
                ),
            ),
        )
    )
    definition = replace(
        source,
        project_id="checkpoint-inputs",
        agent_skill="SKILL.md",
        component_roots=(),
        flavor_roots=(),
        skill_roots=(),
        workflow_roots=(),
        routing_roots=(),
        mcp_roots=(),
        documentation_roots=("docs",),
        test_receipt=None,
        test_receipt_policy=None,
        default_flavor_selectors=(),
        component_flavor_selectors={},
        lifecycle_driver=driver,
        source_cache=cache,
    )
    identity = lifecycle_driver_implementation_identity(
        LoadedProject(root.resolve(), definition), driver
    )
    ProjectConfigurationStore(root).create(
        replace(
            definition,
            lifecycle_driver=replace(driver, implementation_identity=identity),
        )
    )
    git(root, "init", "-q")
    if commit:
        git(root, "add", "-A")
        git(
            root,
            "-c",
            "user.name=Fixture",
            "-c",
            "user.email=fixture@example.test",
            "commit",
            "-qm",
            "fixture",
        )

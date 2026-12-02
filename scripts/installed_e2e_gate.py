#!/usr/bin/env python3
"""Run the installed-CLI end-to-end proof against one exact committed subject.

Installing ``litai`` and driving a real project through its deterministic command-worker
lane is the only offline check that exercises the packaging, launcher, and installed-
runtime path without requiring coding-agent credentials. The separately named
``installed-project-e2e`` target retains the authenticated generation/build/test/run
proof.

Every invocation executes the proof. There is no result reuse: the run reads the
interpreter, toolchain, installed dependency closure, environment, host state and test
policy, and nothing here enforces or verifies those reads, so a source hash cannot show
that an earlier result is still current (TEST-CACHE-001). A legacy
``.literate-ai-installed-e2e.json`` sentinel in the build root is never read, written or
removed.

The subject is the committed HEAD, resolved once to a full commit and exported
detached; uncommitted edits are never tested. The evidence node records that commit,
its tree and the observed source match. ``clean`` requires a clean status and the
repository HEAD equal to the exported commit both before and after the run. A change
during the run fails the gate. ``--require-clean-source`` (set by ``make
release-check``) also refuses a dirty tree before execution. A metadata stamp of every
Git-visible path (``literate_ai.gate_attempts.work_tree_observation``) is also taken
before and after, so a change reverted during the run is seen for those paths; a stamp
that cannot be observed is ``unknown`` and refuses. One consumer holds the build root's
``installed-e2e`` workspace at a time: a second concurrent invocation refuses with
status 75 before it touches the workspace (TEST-CACHE-001 row 6). These are
before/after observations, not an atomic mutation guard: inputs outside Git, ignored
files, and a revert on a filesystem whose timestamps cannot tell two writes apart
remain unqualified. A passing run is an observation under unknown coverage, never
qualification or candidate acceptance.

Usage:
    installed_e2e_gate.py --repository <root> [--build-root <dir>]
                          [--require-clean-source] [--force]
"""

from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

from literate_ai.evidence_ledger import (
    EvidenceNode,
    attach_run,
    retained_directory,
)
from literate_ai.gate_attempts import (
    CONSUMER_BUSY_STATUS,
    SOURCE_UNKNOWN_PREFIX,
    CheckpointConsumerBusy,
    checkpoint_consumer,
    work_tree_observation,
)
from literate_ai.gate_attempts import source_match as stamp_match


class _WorkspaceFailure(Exception):
    def __init__(self, status: int, reason: str) -> None:
        super().__init__(reason)
        self.status = status
        self.reason = reason


class _Facts:
    """Publishes observed facts to the actual ``installed/e2e`` evidence node."""

    def __init__(self, node: object | None) -> None:
        self._node = node if isinstance(node, EvidenceNode) else None

    def add(self, **values: object) -> None:
        if self._node is not None:
            self._node.add_pins(**values)


def _git(repository: Path, *arguments: str) -> str:
    """Return Git's output; any failure refuses rather than becoming a fact."""

    try:
        completed = subprocess.run(
            ("git", "-C", str(repository), *arguments),
            capture_output=True,
            text=True,
            check=False,
        )
    except OSError as exc:
        raise _WorkspaceFailure(2, f"git {arguments[0]} could not run: {exc}") from exc
    if completed.returncode != 0:
        raise _WorkspaceFailure(
            2,
            f"git {' '.join(arguments)} failed: {completed.stderr.strip()}",
        )
    return completed.stdout


def _head(repository: Path) -> str:
    return _git(repository, "rev-parse", "--verify", "HEAD^{commit}").strip()


def _status(repository: Path) -> str:
    return _git(repository, "status", "--porcelain=v1", "--untracked-files=all")


def _execute(
    *,
    repository: Path,
    build_root: Path,
    require_clean: bool,
    facts: _Facts,
) -> int:
    facts.add(
        reuse="none",
        coverage="unqualified",
        tested_subject="committed-head-export",
        require_clean_source=require_clean,
        execution="not-started",
    )
    # The lock is taken before any source probe and held through the closing
    # observation, so its own file is part of both observations.
    try:
        with checkpoint_consumer(build_root / "installed-e2e"):
            return _execute_held(
                repository=repository,
                build_root=build_root,
                require_clean=require_clean,
                facts=facts,
            )
    except CheckpointConsumerBusy as busy:
        facts.add(consumer="busy")
        raise _WorkspaceFailure(CONSUMER_BUSY_STATUS, str(busy)) from busy


def _execute_held(
    *,
    repository: Path,
    build_root: Path,
    require_clean: bool,
    facts: _Facts,
) -> int:
    subject = _head(repository)
    tree = _git(repository, "rev-parse", "--verify", f"{subject}^{{tree}}").strip()
    status_before = _status(repository)
    facts.add(subject_commit=subject, subject_tree=tree)
    print(f"installed E2E    : subject {subject} (tree {tree})")
    if status_before:
        if require_clean:
            facts.add(source_match="dirty")
            raise _WorkspaceFailure(
                2,
                "working tree differs from HEAD; a clean committed source is required",
            )
        print("note             : working tree differs from HEAD; proving HEAD only")
    stamps_before = work_tree_observation(repository)
    if stamps_before.startswith(SOURCE_UNKNOWN_PREFIX):
        facts.add(source_match="unknown", work_tree_stamps_before=stamps_before)
        raise _WorkspaceFailure(
            2, f"the work tree cannot be observed ({stamps_before}); refusing"
        )

    workspace = build_root / "installed-e2e"
    if workspace.exists():
        shutil.rmtree(workspace, ignore_errors=True)
    workspace.mkdir(parents=True, exist_ok=True)
    smoke_status: int | None = None
    with retained_directory(
        workspace,
        node_path="installed/e2e/workspace",
        operation="installed.e2e.workspace",
        role="installed-e2e-workspace",
    ):
        # The build backend refuses a dirty checkout, untracked files included,
        # because a wheel built from one would carry a provenance claim it cannot
        # honour. Export the resolved commit into a clean worktree and install from
        # that. Exporting the full commit, not the name HEAD, keeps the exported
        # subject the one recorded even if the branch advances meanwhile.
        export = workspace / "head"
        _git(repository, "worktree", "add", "--detach", str(export), subject)
        try:
            exported = _head(export)
            if exported != subject:
                raise _WorkspaceFailure(
                    2, f"exported worktree is at {exported}, not subject {subject}"
                )
            print(f"installed E2E    : proving {subject} via a PREFIX in {workspace}")

            # Point the exported smoke run at the build root rather than the system
            # temp directory, without depending on a flag that the subject's copy
            # may not carry.
            run_root = workspace / "run"
            run_root.mkdir(parents=True, exist_ok=True)
            facts.add(execution="attempted")
            completed = subprocess.run(
                (
                    sys.executable,
                    str(export / "scripts" / "installed_project_smoke.py"),
                    "--repository",
                    str(export),
                ),
                env={
                    **os.environ,
                    "TMPDIR": str(run_root),
                    "LITAI_NO_SELF_UPDATE": "1",
                },
                check=False,
            )
            smoke_status = completed.returncode
            facts.add(execution="completed", smoke_exit_status=smoke_status)
        finally:
            subprocess.run(
                (
                    "git",
                    "-C",
                    str(repository),
                    "worktree",
                    "remove",
                    "--force",
                    str(export),
                ),
                capture_output=True,
                check=False,
            )
        if smoke_status != 0:
            raise _WorkspaceFailure(
                1, f"installed smoke exited with status {smoke_status}"
            )

    # Closing observation: every other probe runs first, so the last fact read is
    # HEAD. A HEAD that moves during the status probe is therefore still seen. This
    # is a before/after observation, not an atomic guard against mutation. The
    # metadata stamps (no ``git status``) come first: a write reverted during the
    # run leaves the status and bytes equal but not the stamps.
    stamps_after = work_tree_observation(repository)
    stamps = stamp_match(stamps_before, stamps_after)
    if stamps == "unknown":
        facts.add(source_match="unknown", work_tree_stamps_after=stamps_after)
        raise _WorkspaceFailure(
            1,
            f"the work tree cannot be observed after the run ({stamps_after}); "
            "the result is not bound to one source state",
        )
    if stamps == "changed-during-run":
        facts.add(source_match="changed-during-run", work_tree_stamps="changed")
        raise _WorkspaceFailure(
            1,
            "a Git-visible path was written during the run (even if its bytes were "
            "restored); the result is not bound to one source state",
        )
    status_after = _status(repository)
    head_after = _head(repository)
    if head_after != subject or status_after != status_before:
        facts.add(source_match="changed-during-run", head_after=head_after)
        raise _WorkspaceFailure(
            1,
            "the repository HEAD or working tree changed during the run; "
            "the result is not bound to one source state",
        )
    source_match = "dirty" if status_before else "clean"
    facts.add(source_match=source_match)
    print(
        f"installed E2E    : passed for {subject} (source {source_match}); "
        "an observation under unqualified coverage, not qualification"
    )
    return 0


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repository", type=Path, required=True)
    parser.add_argument(
        "--build-root",
        type=Path,
        help="workspace root for the temporary PREFIX; defaults to <repo>/_build",
    )
    parser.add_argument(
        "--require-clean-source",
        action="store_true",
        help="refuse a dirty working tree before execution",
    )
    parser.add_argument(
        "--force",
        action="store_true",
        help="no effect: every invocation executes; retained for compatibility",
    )
    return parser


def _run(arguments: argparse.Namespace, node: object | None) -> int:
    repository = arguments.repository.resolve()
    build_root = (arguments.build_root or repository / "_build").resolve()
    facts = _Facts(node)
    try:
        return _execute(
            repository=repository,
            build_root=build_root,
            require_clean=arguments.require_clean_source,
            facts=facts,
        )
    except _WorkspaceFailure as failure:
        print(f"installed E2E    : FAILED; {failure.reason}", file=sys.stderr)
        if isinstance(node, EvidenceNode):
            node.fail(failure.reason)
        return failure.status


def main(argv: list[str] | None = None) -> int:
    # Parse before any evidence node exists, so a refused invocation (including the
    # removed --status) cannot leave a node behind, passed or otherwise.
    arguments = _parser().parse_args(argv)
    run = attach_run()
    if run is None:
        return _run(arguments, None)
    context: Any = run.node(
        "installed/e2e",
        operation="installed.e2e",
        parent=os.environ.get("LITAI_EVIDENCE_PARENT"),
    )
    with context as node:
        # Every nonzero status fails this node inside _run; success alone passes it.
        return _run(arguments, node)


if __name__ == "__main__":
    raise SystemExit(main())

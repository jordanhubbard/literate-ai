"""The lifecycle lock's live original owner, and what does not inherit it.

Ownership is proved only by the original acquisition in this process, thread
and context, with its unique active token and still-held OS descriptor. Process
controls are real: a forked child without exec, and an execed Python child.
"""

from __future__ import annotations

import contextvars
import json
import os
import subprocess
import sys
import tempfile
import threading
import unittest
from argparse import Namespace
from copy import copy
from pathlib import Path
from unittest.mock import patch

from literate_ai.adapters import lifecycle_lock
from literate_ai.adapters.lifecycle_lock import (
    LifecycleLockOwner,
    ProjectLifecycleLockError,
    borrow_project_lifecycle_lock,
    current_lifecycle_owner,
    project_lifecycle_lock,
    project_lifecycle_lock_path,
    require_lifecycle_owner,
)

_PROBE = r"""
import json, sys
from pathlib import Path
from literate_ai.adapters.lifecycle_lock import (
    ProjectLifecycleLockError, current_lifecycle_owner, project_lifecycle_lock,
)
root = Path(sys.argv[1])
result = {"owner": current_lifecycle_owner(root) is not None}
try:
    with project_lifecycle_lock(root, operation="probe"):
        result["acquired"] = True
except ProjectLifecycleLockError as exc:
    result["acquired"] = False
    result["code"] = exc.code
print(json.dumps(result))
"""


_FORK_PARENT = r"""
import os, sys, time
from pathlib import Path
from literate_ai.adapters.lifecycle_lock import (
    current_lifecycle_owner, project_lifecycle_lock,
)
root, control = Path(sys.argv[1]), Path(sys.argv[2])
scope = project_lifecycle_lock(root, operation="rebuild")
scope.__enter__()
pid = os.fork()
if pid == 0:
    owned = current_lifecycle_owner(root) is not None
    (control / "child-owned").write_text("1" if owned else "0")
    deadline = time.monotonic() + 60
    while not (control / "release").exists() and time.monotonic() < deadline:
        time.sleep(0.05)
    (control / "child-done").write_text("1")
    os._exit(0)
while not (control / "child-owned").exists():
    time.sleep(0.01)
os._exit(0)  # die holding the lock, without any release
"""


def _wait_for(path: Path, seconds: float = 60) -> None:
    import time

    deadline = time.monotonic() + seconds
    while not path.exists():
        if time.monotonic() > deadline:
            raise AssertionError(f"timed out waiting for {path}")
        time.sleep(0.05)


def _probe(root: Path) -> dict[str, object]:
    """Ask an independent execed process whether it can take the lock."""
    completed = subprocess.run(
        [sys.executable, "-c", _PROBE, str(root)],
        capture_output=True,
        text=True,
        check=True,
        timeout=60,
    )
    return json.loads(completed.stdout)


class LifecycleLockOwnerTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve() / "project"
        self.other = Path(temporary.name).resolve() / "other"
        self.root.mkdir()
        self.other.mkdir()

    def test_original_acquisition_is_the_only_live_owner(self):
        self.assertIsNone(current_lifecycle_owner(self.root))
        with self.assertRaises(ProjectLifecycleLockError) as caught:
            require_lifecycle_owner(self.root)
        self.assertEqual(caught.exception.code, "lifecycle.owner_required")
        with project_lifecycle_lock(self.root, operation="rebuild"):
            owner = require_lifecycle_owner(self.root)
            self.assertEqual(owner.lock_path, project_lifecycle_lock_path(self.root))
            self.assertEqual(owner.operation, "rebuild")
            custody = lifecycle_lock._ACTIVE_CUSTODY[owner._token]
            self.assertFalse(os.get_inheritable(custody.descriptor))
            # Another project has no owner from this acquisition.
            self.assertIsNone(current_lifecycle_owner(self.other))
        self.assertIsNone(current_lifecycle_owner(self.root))

    def test_forged_copied_and_stale_owners_grant_nothing(self):
        with project_lifecycle_lock(self.root, operation="rebuild"):
            owner = require_lifecycle_owner(self.root)
            forged = LifecycleLockOwner(
                owner.lock_path,
                owner.operation,
                owner.pid,
                owner.thread,
                owner._token,
            )
            self.assertFalse(lifecycle_lock._owner_live(forged))
            self.assertFalse(lifecycle_lock._owner_live(copy(owner)))
            self.assertTrue(lifecycle_lock._owner_live(owner))
            # A record pushed into the context without acquisition grants nothing.
            token = lifecycle_lock._CONTEXT_OWNERS.set((forged,))
            try:
                self.assertIsNone(current_lifecycle_owner(self.root))
            finally:
                lifecycle_lock._CONTEXT_OWNERS.reset(token)
        # The retired original owner is stale after release.
        self.assertFalse(lifecycle_lock._owner_live(owner))
        token = lifecycle_lock._CONTEXT_OWNERS.set((owner,))
        try:
            self.assertIsNone(current_lifecycle_owner(self.root))
        finally:
            lifecycle_lock._CONTEXT_OWNERS.reset(token)

    def test_exception_exit_retires_the_owner_and_releases_the_lock(self):
        with self.assertRaises(RuntimeError):
            with project_lifecycle_lock(self.root, operation="rebuild"):
                owner = require_lifecycle_owner(self.root)
                raise RuntimeError("operation failed")
        self.assertFalse(lifecycle_lock._owner_live(owner))
        self.assertEqual(lifecycle_lock._ACTIVE_CUSTODY, {})
        self.assertTrue(_probe(self.root)["acquired"])

    def test_failing_on_locked_callback_installs_no_owner(self):
        def fail():
            raise RuntimeError("callback failed")

        with self.assertRaises(RuntimeError):
            with project_lifecycle_lock(self.root, operation="rebuild", on_locked=fail):
                self.fail("the body must not run")
        self.assertEqual(lifecycle_lock._ACTIVE_CUSTODY, {})
        self.assertIsNone(current_lifecycle_owner(self.root))

    def test_copied_context_in_another_thread_is_not_the_owner(self):
        observed = []
        with project_lifecycle_lock(self.root, operation="rebuild"):
            context = contextvars.copy_context()

            def other_thread():
                observed.append(
                    context.run(current_lifecycle_owner, self.root) is not None
                )

            thread = threading.Thread(target=other_thread)
            thread.start()
            thread.join(timeout=30)
            self.assertIsNotNone(require_lifecycle_owner(self.root))
        self.assertEqual(observed, [False])

    def test_execed_cooperating_child_neither_owns_nor_acquires(self):
        with project_lifecycle_lock(self.root, operation="rebuild"):
            result = _probe(self.root)
        self.assertEqual(
            result,
            {"owner": False, "acquired": False, "code": "lifecycle.project_locked"},
        )
        self.assertTrue(_probe(self.root)["acquired"])

    @unittest.skipUnless(hasattr(os, "fork"), "fork without exec is POSIX-only")
    def test_forked_child_neither_owns_nor_keeps_a_dead_parents_lock(self):
        # P acquires, forks C, then dies WITHOUT unlocking. C stays alive.
        control = self.root.parent / "fork-control"
        control.mkdir()
        # The surviving grandchild must not hold the test's output pipes open.
        with (control / "parent.err").open("wb") as errors:
            completed = subprocess.run(
                [sys.executable, "-c", _FORK_PARENT, str(self.root), str(control)],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=errors,
                timeout=60,
                check=False,
            )
        self.assertEqual(completed.returncode, 0, (control / "parent.err").read_text())
        try:
            self.assertEqual((control / "child-owned").read_text(), "0")
            self.assertFalse((control / "child-done").exists())
            # The original owner is gone; its forked child must not keep the lock.
            self.assertTrue(_probe(self.root)["acquired"])
        finally:
            (control / "release").write_text("1")
            _wait_for(control / "child-done")

    @unittest.skipUnless(hasattr(os, "fork"), "fork without exec is POSIX-only")
    def test_forked_child_unwinding_the_held_scope_does_not_release_the_parent(self):
        ready_read, ready_write = os.pipe()
        scope = project_lifecycle_lock(self.root, operation="rebuild")
        scope.__enter__()
        try:
            pid = os.fork()
            if pid == 0:  # pragma: no cover - child
                status = 0
                try:
                    os.close(ready_read)
                    # The inherited scope's own release path runs in the child.
                    scope.__exit__(None, None, None)
                except BaseException:
                    status = 3
                finally:
                    os.write(ready_write, b"1")
                    os._exit(status)
            os.close(ready_write)
            os.read(ready_read, 1)
            os.close(ready_read)
            _, status = os.waitpid(pid, 0)
            self.assertEqual(os.waitstatus_to_exitcode(status), 0)
            self.assertEqual(_probe(self.root)["code"], "lifecycle.project_locked")
            self.assertIsNotNone(require_lifecycle_owner(self.root))
        finally:
            scope.__exit__(None, None, None)
        self.assertTrue(_probe(self.root)["acquired"])


_PEER = r"""
import sys, time
from pathlib import Path
from literate_ai.adapters.lifecycle_lock import project_lifecycle_lock
root, control = Path(sys.argv[1]), Path(sys.argv[2])
try:
    with project_lifecycle_lock(root, operation="independent-peer"):
        (control / "peer-locked").write_text("1")
        deadline = time.monotonic() + 60
        while not (control / "peer-release").exists() and time.monotonic() < deadline:
            time.sleep(0.02)
except Exception as exc:
    (control / "peer-refused").write_text(getattr(exc, "code", type(exc).__name__))
"""

# The original process forks inside one custody window and then dies without
# any unlock. The child stays alive until released.
_FORK_IN_WINDOW = r"""
import os, sys, time
from pathlib import Path
from literate_ai.adapters import lifecycle_lock
root, control, window = Path(sys.argv[1]), Path(sys.argv[2]), sys.argv[3]

def fork_and_die():
    if os.fork() == 0:
        (control / "child-ready").write_text("1")
        deadline = time.monotonic() + 60
        while not (control / "release").exists() and time.monotonic() < deadline:
            time.sleep(0.05)
        (control / "child-done").write_text("1")
        os._exit(0)
    while not (control / "child-ready").exists():
        time.sleep(0.01)
    os._exit(0)  # the original owner dies holding the lock, never unlocking

if window == "acquisition":
    # After flock, before the owner record exists: the public on_locked callback.
    with lifecycle_lock.project_lifecycle_lock(
        root, operation="rebuild", on_locked=fork_and_die
    ):
        pass
else:
    # After the record is retired, before the descriptor is unlocked or closed.
    from literate_ai import _cache_lock

    _cache_lock._release = lambda _descriptor: fork_and_die()
    with lifecycle_lock.project_lifecycle_lock(root, operation="rebuild"):
        pass
"""


def _lock_references(lock_path: Path) -> list[int]:
    """Every descriptor in this process that refers to the lock file's inode."""
    target = lock_path.stat()
    found = []
    for descriptor in range(3, 4096):
        try:
            metadata = os.fstat(descriptor)
        except OSError:
            continue
        if (metadata.st_dev, metadata.st_ino) == (target.st_dev, target.st_ino):
            found.append(descriptor)
    return found


def _recycle(descriptor: int, lock_path: Path) -> None:
    """Close one reference and reopen the same inode on the same number, unlocked."""
    os.close(descriptor)
    replacement = os.open(lock_path, os.O_RDWR | getattr(os, "O_CLOEXEC", 0))
    if replacement != descriptor:
        os.dup2(replacement, descriptor, inheritable=False)
        os.close(replacement)


class LifecycleLockCustodyTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        base = Path(temporary.name).resolve()
        self.root = base / "project"
        self.root.mkdir()
        self.control = base / "control"
        self.control.mkdir()

    def start_peer(self) -> subprocess.Popen:
        return subprocess.Popen(
            [sys.executable, "-c", _PEER, str(self.root), str(self.control)],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )

    def peer_outcome(self) -> str:
        _wait_for_any(self.control / "peer-locked", self.control / "peer-refused")
        if (self.control / "peer-locked").exists():
            return "locked"
        return (self.control / "peer-refused").read_text()

    def test_owner_record_is_immutable_and_exposes_no_descriptor(self):
        from dataclasses import FrozenInstanceError

        with project_lifecycle_lock(self.root, operation="rebuild"):
            owner = require_lifecycle_owner(self.root)
            with self.assertRaises(FrozenInstanceError):
                owner.pid = 1
            self.assertFalse(hasattr(owner, "descriptor"))

    @unittest.skipUnless(os.name == "posix", "POSIX descriptor recycling control")
    def test_recycling_one_reference_neither_releases_nor_forges_custody(self):
        with project_lifecycle_lock(self.root, operation="rebuild"):
            owner = require_lifecycle_owner(self.root)
            custody = lifecycle_lock._ACTIVE_CUSTODY[owner._token].descriptor
            references = _lock_references(owner.lock_path)
            originals = [item for item in references if item != custody]
            self.assertEqual(len(originals), 1, references)
            _recycle(originals[0], owner.lock_path)
            peer = self.start_peer()
            try:
                # The original description is still referenced, so still locked.
                self.assertEqual(self.peer_outcome(), "lifecycle.project_locked")
            finally:
                peer.wait(timeout=60)
            self.assertIs(require_lifecycle_owner(self.root), owner)

    @unittest.skipUnless(os.name == "posix", "POSIX descriptor recycling control")
    def test_lost_description_with_a_peer_holding_the_lock_grants_nothing(self):
        with project_lifecycle_lock(self.root, operation="rebuild"):
            owner = require_lifecycle_owner(self.root)
            for descriptor in _lock_references(owner.lock_path):
                _recycle(descriptor, owner.lock_path)
            peer = self.start_peer()
            try:
                # Every reference to the original description is gone; an
                # independent peer really acquires and holds the lock.
                self.assertEqual(self.peer_outcome(), "locked")
                self.assertIsNone(current_lifecycle_owner(self.root))
                with self.assertRaises(ProjectLifecycleLockError) as caught:
                    require_lifecycle_owner(self.root)
                self.assertEqual(caught.exception.code, "lifecycle.owner_required")
                with self.assertRaises(ProjectLifecycleLockError):
                    with borrow_project_lifecycle_lock(self.root, operation="sdk"):
                        self.fail("a lost owner must not lend the lock")
            finally:
                (self.control / "peer-release").write_text("1")
                peer.wait(timeout=60)

    def test_borrow_validates_the_live_owner_and_never_releases(self):
        with self.assertRaises(ProjectLifecycleLockError) as caught:
            with borrow_project_lifecycle_lock(self.root, operation="sdk"):
                self.fail("a non-owner must not borrow")
        self.assertEqual(caught.exception.code, "lifecycle.owner_required")
        with project_lifecycle_lock(self.root, operation="rebuild"):
            owner = require_lifecycle_owner(self.root)
            with borrow_project_lifecycle_lock(self.root, operation="sdk") as lent:
                self.assertIs(lent, owner)
            # Borrowing released nothing: the original owner still holds it.
            self.assertEqual(_probe(self.root)["code"], "lifecycle.project_locked")
            self.assertIs(require_lifecycle_owner(self.root), owner)
            refused = []

            def other_thread():
                try:
                    with borrow_project_lifecycle_lock(self.root, operation="sdk"):
                        refused.append(False)
                except ProjectLifecycleLockError as exc:
                    refused.append(exc.code)

            thread = threading.Thread(
                target=contextvars.copy_context().run, args=(other_thread,)
            )
            thread.start()
            thread.join(timeout=30)
            self.assertEqual(refused, ["lifecycle.owner_required"])
        self.assertTrue(_probe(self.root)["acquired"])

    @unittest.skipUnless(os.name == "posix", "POSIX descriptor recycling control")
    def test_borrow_refuses_at_exit_when_the_owner_is_lost_during_it(self):
        with project_lifecycle_lock(self.root, operation="rebuild"):
            with self.assertRaises(ProjectLifecycleLockError) as caught:
                with borrow_project_lifecycle_lock(self.root, operation="sdk") as lent:
                    for descriptor in _lock_references(lent.lock_path):
                        _recycle(descriptor, lent.lock_path)
            self.assertEqual(caught.exception.code, "lifecycle.owner_lost")

    @unittest.skipUnless(hasattr(os, "fork"), "fork without exec is POSIX-only")
    def test_fork_in_each_custody_window_keeps_no_dead_owners_lock(self):
        for window in ("acquisition", "retirement"):
            with self.subTest(window=window):
                control = self.control / window
                control.mkdir()
                root = self.root.parent / f"project-{window}"
                root.mkdir()
                completed = subprocess.run(
                    [
                        sys.executable,
                        "-c",
                        _FORK_IN_WINDOW,
                        str(root),
                        str(control),
                        window,
                    ],
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    timeout=60,
                    check=False,
                )
                try:
                    self.assertEqual(completed.returncode, 0)
                    self.assertTrue((control / "child-ready").exists())
                    self.assertFalse((control / "child-done").exists())
                    # The original owner died; its live child must not hold it.
                    self.assertTrue(_probe(root)["acquired"])
                finally:
                    (control / "release").write_text("1")
                    _wait_for(control / "child-done")


def _wait_for_any(*paths: Path, seconds: float = 60) -> None:
    import time

    deadline = time.monotonic() + seconds
    while not any(path.exists() for path in paths):
        if time.monotonic() > deadline:
            raise AssertionError(f"timed out waiting for {paths}")
        time.sleep(0.02)


class LifecycleCoordinateTests(unittest.TestCase):
    """A self-computed coordinate is borrowed when this context holds it."""

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve() / "project"
        self.root.mkdir()

    def test_exact_held_coordinate_is_borrowed_never_reacquired_or_released(self):
        from literate_ai.adapters.lifecycle_lock import hold_lifecycle_lock_coordinate

        with project_lifecycle_lock(self.root, operation="rebuild"):
            owner = require_lifecycle_owner(self.root)
            with hold_lifecycle_lock_coordinate(
                owner.lock_path, operation="layout.continuation"
            ) as lent:
                self.assertIs(lent, owner)
            self.assertIs(require_lifecycle_owner(self.root), owner)
            self.assertEqual(_probe(self.root)["code"], "lifecycle.project_locked")
        self.assertTrue(_probe(self.root)["acquired"])

    def test_unheld_coordinate_is_acquired_as_an_owner_and_released(self):
        from literate_ai.adapters.lifecycle_lock import hold_lifecycle_lock_coordinate

        path = project_lifecycle_lock_path(self.root)
        with hold_lifecycle_lock_coordinate(
            path, operation="layout.migration"
        ) as owner:
            self.assertIs(require_lifecycle_owner(self.root), owner)
            self.assertEqual(_probe(self.root)["code"], "lifecycle.project_locked")
        self.assertIsNone(current_lifecycle_owner(self.root))
        self.assertTrue(_probe(self.root)["acquired"])

    def test_coordinate_held_by_another_process_refuses_without_waiting(self):
        from literate_ai._cache_lock import CacheLockError
        from literate_ai.adapters.lifecycle_lock import hold_lifecycle_lock_coordinate

        control = self.root.parent / "control"
        control.mkdir()
        holder = subprocess.Popen(
            [sys.executable, "-c", _PEER, str(self.root), str(control)],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        try:
            _wait_for(control / "peer-locked")
            with self.assertRaises(CacheLockError):
                with hold_lifecycle_lock_coordinate(
                    project_lifecycle_lock_path(self.root), operation="layout.migration"
                ):
                    self.fail("a coordinate held elsewhere must not be granted")
            self.assertIsNone(current_lifecycle_owner(self.root))
        finally:
            (control / "peer-release").write_text("1")
            holder.wait(timeout=60)


class NestedSdkAcquisitionTests(unittest.TestCase):
    """The multi-root member path validates the outer owner; it never reacquires."""

    def setUp(self):
        from literate_ai.adapters.standard_lifecycle_binding import (
            ResolvedStandardProjectLifecycleDriver,
        )
        from tests.e2e.test_standard_root_provider_mutation import (
            DISTRIBUTION,
            DRIVER,
            POLICY,
        )

        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        from literate_ai.adapters.project_initialization import initialize_project
        from literate_ai.contracts import RepositoryParentSelection

        self.root = Path(temporary.name).resolve() / "project"
        initialize_project(
            self.root,
            parent_selection=RepositoryParentSelection.root(),
            source_intelligence_provider="none",
            flavor_selectors=("+python", "+bazel", "+macos"),
        )
        self.binding = ResolvedStandardProjectLifecycleDriver(
            DRIVER, DISTRIBUTION, POLICY, lambda: DISTRIBUTION, lambda: POLICY
        )

    def run_member(self):
        from types import SimpleNamespace

        from literate_ai.cli import rebuild as cli
        from literate_ai.projects import load_project

        project = load_project(self.root)
        acquired = []

        class Stop(Exception):
            pass

        class Preparation:
            def __init__(self, **kwargs):
                self.builder = kwargs["native_sdk_builder"]

        class Application:
            def __init__(self, preparation):
                self.preparation = preparation

            def prepare(self, _request):
                node = SimpleNamespace(
                    revision=SimpleNamespace(repository_sources=("source",))
                )
                snapshot = SimpleNamespace(
                    authority=SimpleNamespace(lock=SimpleNamespace(nodes=(node,)))
                )
                self.preparation.builder(snapshot)
                raise Stop

        def acquisition(_policy=None, **_kwargs):
            def acquire(snapshot):
                acquired.append(current_lifecycle_owner(self.root) is not None)

            return acquire

        args = Namespace(flavor=[], allow_host_execution=True, target="host")
        with (
            patch.object(
                cli, "FilesystemLockedGenerationPreparationAdapter", Preparation
            ),
            patch.object(
                cli, "FilesystemLockedGenerationApplicationAdapter", Application
            ),
            patch.object(cli, "NativeSdkProjectAcquisition", acquisition),
        ):
            with self.assertRaises(Stop):
                cli._standard_rebuild_one_component(
                    project,
                    self.binding,
                    args,
                    project.framework_root / "samples" / "hello-component",
                    "litai/samples/hello-component",
                    update_receipt=False,
                    write_candidate=False,
                    hold_lock=False,
                )
        return acquired

    def test_outer_owner_is_validated_and_the_lock_is_not_reacquired(self):
        with project_lifecycle_lock(self.root, operation="rebuild"):
            self.assertEqual(self.run_member(), [True])

    def test_member_without_an_outer_owner_refuses(self):
        from literate_ai.cli.errors import CliFailure

        with self.assertRaises(CliFailure) as caught:
            self.run_member()
        self.assertEqual(caught.exception.code, "lifecycle.owner_required")


if __name__ == "__main__":
    unittest.main()

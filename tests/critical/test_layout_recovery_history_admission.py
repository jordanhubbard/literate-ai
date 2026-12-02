"""Recovery history admission: exact owner-recorded members, never a prefix.

``retained_recovery_history`` returns only the EXACT files a compensated
update's owners recorded: the compensated envelope's record and marker, the
rolled-back metadata journal's intent and marker, each placed after-image
and edited reference at its recorded node/bytes/mode, and the names the
successor owners' registered residue decoders admit in the preserved
``future``. ``recovery_history_member`` (the framework consumer census)
skips a candidate only when it is exactly such a member.

- INVALID containers: owner-named entries no decoder accepts admit nothing.
- GENUINE history (the registered core chain compensated after
  output/config) is admitted, and then (a) an extra foreign child, (b) a
  foreign reference document and (c) a replaced child (create-while-exists,
  distinct node) each stay visible to the census and are preserved.
- BUDGET: the container is streamed and every entry is charged to the
  ORIGINAL framework read ledger before any decoder read; a ledger refusal
  propagates and no decoder runs.

CURRENT-source fixture with the modeled framework resource origin; DEV.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from literate_ai.adapters.project_layout_planning import ProjectLayoutPlanError

_MOVED = json.dumps({"schema": "forged", "path": "docs/user/bootstrap.md"}).encode()


def _inode_named(container: Path, prefix: str) -> Path:
    staging = container / f"{prefix}staging"
    staging.mkdir(mode=0o700)
    named = container / f"{prefix}{staging.lstat().st_ino}"
    os.rename(staging, named)
    return named


def _files(root: Path) -> dict:
    return {
        path.relative_to(root).as_posix(): path.read_bytes()
        for path in sorted(root.rglob("*"))
        if path.is_file() and not path.is_symlink()
    }


def _member(history, root: Path, relative: str) -> bool:
    from literate_ai.adapters.project_layout_framework_selection import (
        recovery_history_member,
    )

    content = (root / relative).read_bytes()
    identity = "sha256:" + hashlib.sha256(content).hexdigest()
    return recovery_history_member(
        history, relative, content, {"kind": "file", "identity": identity}
    )


def _foreign_container(test) -> Path:
    from literate_ai.adapters.project_layout_migration import layout_coordination

    directory = tempfile.TemporaryDirectory()
    test.addCleanup(directory.cleanup)
    root = Path(directory.name).resolve() / "project"
    root.mkdir()
    coordination = layout_coordination(root)
    test.assertTrue(coordination.project_scoped)
    container = coordination.container
    container.mkdir(mode=0o700)
    # Wrong inode in the name.
    wrong = container / "compensated-update-1"
    wrong.mkdir(mode=0o700)
    (wrong / "envelope.json").write_bytes(_MOVED)
    (wrong / "compensated").write_bytes(b"sha256:" + b"0" * 64 + b"\n")
    # Real inode in the name, but no record the decoders accept.
    envelope = _inode_named(container, "compensated-update-")
    (envelope / "envelope.json").write_bytes(_MOVED)
    (envelope / "compensated").write_bytes(b"sha256:" + b"0" * 64 + b"\n")
    journal = _inode_named(container, "rolled-back-")
    (journal / "intent.json").write_bytes(_MOVED)
    (journal / "rolled-back").write_bytes(b"rolled back\n")
    (journal / "future").mkdir(mode=0o700)
    (journal / "future" / "after.json").write_bytes(_MOVED)
    return root


@unittest.skipUnless(os.name == "posix", "POSIX fixture")
class ForeignRecoveryHistoryTests(unittest.TestCase):
    def test_foreign_history_with_owner_names_admits_nothing(self):
        from literate_ai.adapters.project_layout_migration import (
            retained_recovery_history,
        )

        root = _foreign_container(self)
        before = _files(root)
        self.assertEqual(retained_recovery_history(root), {})
        # Read-only: every foreign byte is still there.
        self.assertEqual(_files(root), before)


@unittest.skipUnless(os.name == "posix", "POSIX fixture")
class RecoveryHistoryBudgetTests(unittest.TestCase):
    def test_every_entry_is_charged_before_any_decoder_and_refusal_propagates(self):
        """A modelled one-node ORIGINAL ledger: the container node is charged,
        the first streamed entry exceeds the bound, the ledger refusal
        propagates (never an ordinary decoder rejection), and no decoder
        reads anything."""
        from literate_ai.adapters import project_layout_framework_observation as fo
        from literate_ai.adapters import project_layout_framework_selection as fs
        from literate_ai.adapters import project_layout_migration as migration
        from literate_ai.adapters import project_layout_update_envelope as envelope

        root = _foreign_container(self)
        before = _files(root)
        with (
            mock.patch.object(
                envelope, "require_retired_compensated", side_effect=AssertionError
            ) as compensated,
            mock.patch.object(
                migration, "_require_rolled_back", side_effect=AssertionError
            ) as rolled_back,
            mock.patch.object(fo, "_MAX_ENTRIES", 1),
            fo.framework_read_budget() as state,
        ):
            with self.assertRaises(ProjectLayoutPlanError):
                fs._recovery_history(root)
            # The root node, held first, is the only charge: the container
            # itself refuses before it is opened.
            self.assertEqual(state["charged"], {(str(root), ".")})
        self.assertEqual((compensated.call_count, rolled_back.call_count), (0, 0))
        self.assertEqual(_files(root), before)

    def test_streamed_entry_bound_refuses_typed(self):
        """Without a ledger the stream keeps its own ceiling: each entry is
        charged before it is examined, and the bound refuses typed."""
        from literate_ai.adapters.project_layout_migration import (
            retained_recovery_history,
        )

        root = _foreign_container(self)
        charged = []
        with self.assertRaises(ProjectLayoutPlanError) as raised:
            retained_recovery_history(root, charged.append, limit=2)
        self.assertEqual(
            raised.exception.code, "project.layout.reference_consumers_unresolved"
        )
        # The bound counts every walked node (top-level entries AND their
        # descendants): the root and the container, then exactly ``limit``
        # nodes are charged; the next node refuses before it is charged or
        # read.
        self.assertEqual(charged[:2], [".", ".literate-layout-migration"], charged)
        self.assertEqual(len(charged), 2 + 2, charged)

    def test_a_link_in_history_is_never_descended(self):
        """A symlink inside a history entry pointing OUTSIDE is recorded as a
        link, never descended: nothing beyond it is charged, read or
        admitted, and both the link and its target stay."""
        from literate_ai.adapters.project_layout_migration import (
            retained_recovery_history,
        )

        root = _foreign_container(self)
        outside = root.parent / "outside"
        outside.mkdir()
        (outside / "FOREIGN-OUTSIDE.txt").write_bytes(_MOVED)
        (journal,) = [
            path
            for path in (root / ".literate-layout-migration").iterdir()
            if path.name.startswith("rolled-back-")
        ]
        link = journal / "future" / "linked"
        link.symlink_to(outside, target_is_directory=True)
        charged = []
        self.assertEqual(retained_recovery_history(root, charged.append), {})
        relative = link.relative_to(root).as_posix()
        self.assertIn(relative, charged)
        self.assertEqual(
            [path for path in charged if path.startswith(relative + "/")], []
        )
        self.assertTrue(link.is_symlink())
        self.assertEqual((outside / "FOREIGN-OUTSIDE.txt").read_bytes(), _MOVED)


@unittest.skipUnless(os.name == "posix", "metadata owner fixture")
class GenuineRecoveryHistoryTests(unittest.TestCase):
    """The registered core chain compensated after output/config leaves
    GENUINE history (compensated envelope, rolled-back metadata journal with
    the framework and output/config residue in its ``future``)."""

    @classmethod
    def setUpClass(cls):
        from literate_ai.adapters.project_scaffold_placement import ScaffoldLayout
        from tests.support.fixtures_test_repository_initialization_e2e import (
            initialize_root,
        )

        temporary = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temporary.cleanup)
        cls.template = Path(temporary.name).resolve() / "template"
        initialize_root(cls.template, _layout=ScaffoldLayout.LEGACY_ROOT_FIXTURE)

    def setUp(self):
        from literate_ai.adapters import project_layout_update as composer
        from literate_ai.adapters.project_layout_content_step import content_step
        from tests.critical.test_update_layout_compensation_census import _DECISIONS
        from tests.critical.test_update_layout_content import _origin
        from tests.critical.test_update_layout_framework_predecessor import (
            modeled_origin,
        )

        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve() / "project"
        shutil.copytree(self.template, self.root)
        modeled = modeled_origin()
        modeled.__enter__()
        self.addCleanup(modeled.__exit__, None, None, None)
        registered = composer.default_steps()
        origin = _origin(self.root)
        steps = (*registered[:-1], content_step(origin_provider=lambda: origin))
        plan = composer.plan_update_layout(self.root, _DECISIONS, steps=steps)
        self.assertTrue(plan["applicable"], plan["blockers"])

        def boom(owner):
            if owner == "output/config":
                raise ValueError("injected after the last core owner")

        result = composer.apply_update_layout(
            self.root,
            plan["update_plan_identity"],
            _DECISIONS,
            steps=steps,
            audit=lambda *_a, **_k: (),
            after_step=boom,
        )
        self.assertEqual(result["status"], "compensated", result.get("compensation"))
        self.history = self.genuine()

    def genuine(self) -> dict:
        """The positive: genuine history is admitted member by member."""
        from literate_ai.adapters.project_layout_migration import (
            retained_recovery_history,
        )

        history = retained_recovery_history(self.root)
        keys = sorted(history)
        self.assertTrue(
            any(
                "/compensated-update-" in key and key.endswith("/envelope.json")
                for key in keys
            ),
            keys,
        )
        self.assertTrue(
            any(
                "/rolled-back-" in key and key.endswith("/intent.json") for key in keys
            ),
            keys,
        )
        # Placed after-images at their recorded node and bytes.
        self.assertTrue(
            any("/future/" in key and history[key] is not None for key in keys), keys
        )
        # Successor residue admitted by the successors' own decoders.
        self.assertTrue(
            any("/future/.literate/" in key and history[key] is None for key in keys),
            keys,
        )
        for key in keys:
            self.assertTrue((self.root / key).is_file(), key)
            self.assertTrue(_member(history, self.root, key), key)
        return history

    def journal(self) -> Path:
        # The metadata owner's rolled-back journal directly in the container
        # (successor residue in its future may carry its own intent.json).
        (key,) = [
            key
            for key in self.history
            if key.count("/") == 2
            and key.startswith(".literate-layout-migration/rolled-back-")
            and key.endswith("/intent.json")
        ]
        return self.root / key.removesuffix("/intent.json")

    def assert_visible(self, relative: str, content: bytes) -> None:
        from literate_ai.adapters.project_layout_migration import (
            retained_recovery_history,
        )

        history = retained_recovery_history(self.root)
        self.assertNotIn(relative, history)
        self.assertFalse(_member(history, self.root, relative))
        self.assertEqual((self.root / relative).read_bytes(), content)

    def test_extra_foreign_child_stays_visible(self):
        foreign = self.journal() / "future" / "FOREIGN.json"
        foreign.write_bytes(_MOVED)
        self.assert_visible(foreign.relative_to(self.root).as_posix(), _MOVED)

    def test_foreign_reference_document_stays_visible(self):
        content = b"# Foreign\n\n[Bootstrap](user/bootstrap.md)\n"
        foreign = self.journal() / "future" / "docs" / "FOREIGN-REFERENCE.md"
        foreign.parent.mkdir(parents=True, exist_ok=True)
        foreign.write_bytes(content)
        self.assert_visible(foreign.relative_to(self.root).as_posix(), content)

    def test_replaced_child_stays_visible(self):
        """Create-while-exists then replace: the same bytes at a DISTINCT
        node are not the owner's record (a placed after-image and a
        successor residue member)."""
        placed = sorted(
            key
            for key, value in self.history.items()
            if "/future/" in key and value is not None
        )
        residue = sorted(
            key
            for key, value in self.history.items()
            if "/future/.literate/" in key and value is None
        )
        for relative in (placed[0], residue[0]):
            with self.subTest(member=relative):
                target = self.root / relative
                content = target.read_bytes()
                original = target.lstat()
                staged = target.with_name(target.name + ".replacement")
                descriptor = os.open(
                    staged, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600
                )
                try:
                    os.write(descriptor, content)
                finally:
                    os.close(descriptor)
                os.chmod(staged, original.st_mode & 0o7777)
                self.assertNotEqual(staged.lstat().st_ino, original.st_ino)
                os.replace(staged, target)
                replaced = target.lstat()
                self.assertNotEqual(replaced.st_ino, original.st_ino)
                self.assert_visible(relative, content)
                self.assertEqual(target.lstat().st_ino, replaced.st_ino)

    def test_every_path_the_decoders_read_is_charged_first(self):
        """Charge coverage, asserted AT THE MOMENT OF ACCESS inside the
        ORIGINAL framework read ledger: every path-based ``open`` /
        ``os.scandir`` / ``os.listdir`` below the root (audit events) and
        every path-based ``os.stat`` / ``os.lstat`` below the coordination
        container is already charged when it happens. Coverage limit: the
        walk's own fd-relative accesses (openat/fstatat/scandir on a held
        fd) emit no mappable event; they are charged by construction
        immediately before each access. Stat probes OUTSIDE the container
        (the root, its ``.git`` marker, decoders' lock-coordinate probes)
        are not asserted here."""
        import sys

        from literate_ai.adapters import project_layout_framework_observation as fo
        from literate_ai.adapters import project_layout_framework_selection as fs

        root = self.root
        container = root / ".literate-layout-migration"
        violations, observed = [], []
        state_box = {}

        def charged_now(path) -> bool:
            relative = Path(path).relative_to(root).as_posix()
            return (str(root), relative) in state_box["state"]["charged"]

        def check(kind, target, scope):
            if target is None or isinstance(target, int):
                return
            path = os.fsdecode(os.fspath(target))
            if not os.path.isabs(path):
                violations.append((kind, "relative", path))
                return
            if not Path(path).is_relative_to(scope):
                return
            observed.append((kind, path))
            if not charged_now(path):
                violations.append((kind, "uncharged", path))

        active = [False]

        def audit(event, arguments):
            if not active[0] or event not in {"open", "os.scandir", "os.listdir"}:
                return
            target = arguments[0] if arguments else None
            flags = arguments[2] if event == "open" and len(arguments) > 2 else None
            if isinstance(flags, int) and flags & getattr(os, "O_DIRECTORY", 0):
                return  # fd-relative component opens: charged by construction
            check(event, target, root)

        real_stat, real_lstat = os.stat, os.lstat

        def stat_probe(path, *args, dir_fd=None, follow_symlinks=True):
            if active[0] and dir_fd is None:
                check("stat", path, container)
            return real_stat(
                path, *args, dir_fd=dir_fd, follow_symlinks=follow_symlinks
            )

        def lstat_probe(path, *args, dir_fd=None):
            if active[0] and dir_fd is None:
                check("lstat", path, container)
            return real_lstat(path, *args, dir_fd=dir_fd)

        sys.addaudithook(audit)
        with (
            fo.framework_read_budget() as state,
            mock.patch.object(os, "stat", stat_probe),
            mock.patch.object(os, "lstat", lstat_probe),
        ):
            state_box["state"] = state
            active[0] = True
            try:
                history = fs._recovery_history(root)
            finally:
                active[0] = False
        self.assertEqual(sorted(history), sorted(self.history))
        self.assertTrue(
            any("/future/.literate/" in path for _kind, path in observed), observed
        )
        self.assertEqual(violations, [], len(observed))

    def test_node_added_after_the_walk_refuses_typed(self):
        """A node that appears after the custody walk (here: while the
        successor decoders run) is never admitted: the walk is re-verified
        after the decoders and the drift refuses typed; the node stays."""
        from literate_ai.adapters import project_layout_migration as migration

        original = migration._successor_residue
        added = []

        def decoder(root, future, successors):
            if not added:
                late = Path(future) / "LATE.json"
                late.write_bytes(_MOVED)
                added.append(late)
            return original(root, future, successors)

        with mock.patch.object(migration, "_successor_residue", decoder):
            with self.assertRaises(ProjectLayoutPlanError) as raised:
                migration.retained_recovery_history(self.root)
        self.assertEqual(
            raised.exception.code, "project.layout.framework_source_changed"
        )
        self.assertEqual(added[0].read_bytes(), _MOVED)

    def test_directory_swapped_for_a_link_refuses_typed(self):
        """A history directory swapped for a symlink to OUTSIDE between its
        listing and its descent: the no-follow open refuses typed; nothing
        outside is charged, read or admitted; the outside file, the link and
        the moved-away directory all stay."""
        import literate_ai._filesystem as filesystem
        from literate_ai.adapters.project_layout_migration import (
            retained_recovery_history,
        )

        outside = self.root.parent / "outside"
        outside.mkdir()
        (outside / "FOREIGN-OUTSIDE.txt").write_bytes(_MOVED)
        future = self.journal() / "future"
        moved = future.with_name("future-moved-away")
        real = filesystem._open_readonly_directory_component
        swapped = []

        def opener(parent, name):
            if name == "future" and not swapped:
                os.rename(future, moved)
                future.symlink_to(outside, target_is_directory=True)
                swapped.append(True)
            return real(parent, name)

        charged = []
        with mock.patch.object(
            filesystem, "_open_readonly_directory_component", opener
        ):
            with self.assertRaises(ProjectLayoutPlanError) as raised:
                retained_recovery_history(self.root, charged.append)
        self.assertEqual(
            raised.exception.code, "project.layout.framework_source_changed"
        )
        self.assertTrue(swapped)
        relative = future.relative_to(self.root).as_posix()
        self.assertEqual(
            [path for path in charged if path.startswith(relative + "/")], []
        )
        self.assertTrue(future.is_symlink())
        self.assertTrue(moved.is_dir())
        self.assertEqual((outside / "FOREIGN-OUTSIDE.txt").read_bytes(), _MOVED)

    def test_budget_refusal_inside_a_successor_decoder_propagates(self):
        """A ledger refusal raised by a read INSIDE a successor residue decoder
        (through the read hook) is the refusal the caller sees: never
        swallowed as unproven residue, never rewrapped by the decoder."""
        from literate_ai.adapters import project_layout_migration as migration

        refusal = ProjectLayoutPlanError(
            "reference_consumers_unresolved", "modelled ledger bound reached"
        )
        inside = [False]
        raised_inside = []
        original = migration._successor_residue

        def decoder(*args, **kwargs):
            inside[0] = True
            try:
                return original(*args, **kwargs)
            finally:
                inside[0] = False

        def charge(relative):
            if inside[0]:
                raised_inside.append(relative)
                raise refusal

        before = _files(self.root)
        with mock.patch.object(migration, "_successor_residue", decoder):
            with self.assertRaises(ProjectLayoutPlanError) as raised:
                migration.retained_recovery_history(self.root, charge)
        self.assertIs(raised.exception, refusal)
        self.assertTrue(raised_inside, "the decoder read through the ledger")
        self.assertEqual(_files(self.root), before)


if __name__ == "__main__":
    unittest.main()

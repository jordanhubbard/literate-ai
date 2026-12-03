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
import stat
import tempfile
import unittest
from collections import Counter
from contextlib import contextmanager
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


class _AccessAudit:
    """Asserts charge-before-access AT THE MOMENT OF ACCESS: every path-based
    ``open`` / ``os.scandir`` / ``os.listdir`` below ``root`` (audit events,
    raised before the syscall) and every path-based ``os.stat`` /
    ``os.lstat`` below the coordination container (and anywhere below
    ``root`` while the decoders run inside ``charging_reads``) must already
    be charged (``charged_now(path)``) when it happens. fd-relative accesses
    (the custody walk's ``openat``/``fstatat``/``scandir(fd)``, O_DIRECTORY
    component opens) emit no mappable path and are charged by construction
    immediately before each access. Stat probes below ``root`` but outside
    the container that happen OUTSIDE the decoders (the caller's own
    ``layout_coordination``: the root and its ``.git`` marker) are counted in
    ``unasserted`` and are NOT asserted (stated limit)."""

    def __init__(self, root: Path, charged_now):
        self.root, self.container = root, root / ".literate-layout-migration"
        self.charged_now = charged_now
        self.observed: list = []
        self.violations: list = []
        self.unasserted: list = []
        self.active = False

    def _check(self, kind, target, *, stat_probe=False):
        from literate_ai.adapters import project_layout_filesystem as pfs

        if target is None or isinstance(target, int):
            return
        path = os.fsdecode(os.fspath(target))
        if not os.path.isabs(path):
            self.violations.append((kind, "relative", path))
            return
        if not Path(path).is_relative_to(self.root):
            return
        decoding = pfs._READ_CHARGE.get() is not None
        if (
            stat_probe
            and not decoding
            and not Path(path).is_relative_to(self.container)
        ):
            self.unasserted.append((kind, path))
            return
        self.observed.append((kind, path))
        if not self.charged_now(path):
            self.violations.append((kind, "uncharged", path))

    @contextmanager
    def watching(self):
        import sys

        def audit(event, arguments):
            if not self.active or event not in {"open", "os.scandir", "os.listdir"}:
                return
            target = arguments[0] if arguments else None
            flags = arguments[2] if event == "open" and len(arguments) > 2 else None
            if isinstance(flags, int) and flags & getattr(os, "O_DIRECTORY", 0):
                return  # fd-relative component opens: charged by construction
            self.active = False
            try:
                self._check(event, target)
            finally:
                self.active = True

        real_stat, real_lstat = os.stat, os.lstat

        def stat_probe(path, *args, dir_fd=None, follow_symlinks=True):
            if self.active and dir_fd is None:
                self.active = False
                try:
                    self._check("stat", path, stat_probe=True)
                finally:
                    self.active = True
            return real_stat(
                path, *args, dir_fd=dir_fd, follow_symlinks=follow_symlinks
            )

        def lstat_probe(path, *args, dir_fd=None):
            if self.active and dir_fd is None:
                self.active = False
                try:
                    self._check("lstat", path, stat_probe=True)
                finally:
                    self.active = True
            return real_lstat(path, *args, dir_fd=dir_fd)

        sys.addaudithook(audit)  # permanent; inert once ``active`` is False
        with (
            mock.patch.object(os, "stat", stat_probe),
            mock.patch.object(os, "lstat", lstat_probe),
        ):
            self.active = True
            try:
                yield self
            finally:
                self.active = False

    def summary(self, limit: int = 12) -> str:
        """A BOUNDED report: counts per access kind (observed / uncharged),
        the unasserted count, and the first ``limit`` uncharged accesses."""
        observed = Counter(kind for kind, _path in self.observed)
        uncharged = Counter(kind for kind, _why, _path in self.violations)
        first = [
            (kind, why, os.path.relpath(path, self.root))
            for kind, why, path in self.violations[:limit]
        ]
        return (
            f"observed={dict(sorted(observed.items()))} "
            f"uncharged={dict(sorted(uncharged.items()))} "
            f"total_uncharged={len(self.violations)} "
            f"unasserted_outside_decoders={len(self.unasserted)} "
            f"first={first}"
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


class _Refused(Exception):
    """The modelled ledger's bound."""


class ChargedEnumerationTests(unittest.TestCase):
    """Under an ACTIVE ledger, enumeration STREAMS and charges each entry
    before the next one is consumed (no materialized read-ahead): with a
    small budget and a large directory, at most budget+1 entries are ever
    consumed before the refusal. ``os.listdir`` / ``os.walk`` (which
    materialize or classify ahead of the caller) are never used then."""

    BUDGET = 3

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.top = Path(directory.name).resolve() / "large"
        self.top.mkdir()
        for index in range(64):
            (self.top / f"f{index:02d}").write_bytes(b"x")
        for index in range(8):
            nested = self.top / f"d{index}"
            nested.mkdir()
            for leaf in range(8):
                (nested / f"g{leaf}").write_bytes(b"y")

    def _run(self, consume):
        from literate_ai.adapters import project_layout_filesystem as pfs

        consumed, charged = [0], []
        real_scandir = os.scandir

        class Stream:
            def __init__(self, path):
                self.inner = real_scandir(path)

            def __enter__(self):
                return self

            def __exit__(self, *exc):
                self.inner.close()

            def __iter__(self):
                return self

            def __next__(self):
                entry = next(self.inner)
                consumed[0] += 1
                return entry

        def ledger(path):
            if len(charged) >= self.BUDGET:
                raise _Refused(str(path))
            charged.append(Path(path))

        forbidden = AssertionError("materializing enumeration under a ledger")
        with (
            mock.patch.object(os, "scandir", Stream),
            mock.patch.object(os, "listdir", side_effect=forbidden),
            mock.patch.object(os, "walk", side_effect=forbidden),
            pfs.charging_reads(ledger),
        ):
            with self.assertRaises(_Refused):
                consume(self.top)
        self.assertEqual(len(charged), self.BUDGET)
        self.assertEqual(charged[0], self.top)  # the directory, before listing
        self.assertLessEqual(consumed[0], self.BUDGET + 1)
        return consumed[0]

    def test_charged_listdir_streams_and_refuses_at_the_budget(self):
        from literate_ai.adapters.project_layout_filesystem import charged_listdir

        self._run(charged_listdir)

    def test_charged_walk_streams_and_refuses_at_the_budget(self):
        from literate_ai.adapters.project_layout_filesystem import charged_walk

        self._run(lambda top: list(charged_walk(top)))

    def test_without_a_ledger_the_original_listing_is_unchanged(self):
        from literate_ai.adapters.project_layout_filesystem import (
            charged_listdir,
            charged_walk,
        )

        self.assertEqual(
            sorted(charged_listdir(self.top)), sorted(os.listdir(self.top))
        )
        expected = sorted(
            Path(current) / name
            for current, directories, files in os.walk(self.top)
            for name in (*directories, *files)
        )
        self.assertEqual(sorted(charged_walk(self.top)), expected)


@unittest.skipUnless(os.name == "posix", "POSIX symlinks; POSIX-backed NT model")
class ChargedTraversalCustodyTests(unittest.TestCase):
    """Every ledger-mode traversal entrypoint (``charged_walk``,
    ``charged_listdir`` / ``charged_entries``) is held and no-follow: a
    directory swapped for a symlink mid-walk, or an NT junction that reports
    S_IFDIR with the reparse attribute, refuses or is skipped WITHOUT
    descending; nothing outside (or below the swapped or junction
    coordinate) is charged, opened or read."""

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        base = Path(directory.name).resolve()
        self.top = base / "history"
        self.outside = base / "outside"
        self.outside.mkdir()
        (self.outside / "FOREIGN-OUTSIDE.txt").write_bytes(_MOVED)
        self.top.mkdir()
        (self.top / "f").write_bytes(b"x")
        for index in range(4):
            (self.top / f"d{index}").mkdir()
            (self.top / f"d{index}" / "g").write_bytes(b"y")
        self.charged: list[Path] = []

    def ledger(self, path):
        self.charged.append(Path(path))

    def assert_nothing_beyond(self, coordinate: Path):
        for path in self.charged:
            self.assertFalse(path.is_relative_to(self.outside), path)
            self.assertFalse(path.is_relative_to(coordinate) and path != coordinate)
        self.assertEqual((self.outside / "FOREIGN-OUTSIDE.txt").read_bytes(), _MOVED)

    def swapping(self, name: str):
        import literate_ai._filesystem as filesystem

        real = filesystem._open_readonly_directory_component
        swapped = []
        target = self.top / name

        def opener(parent, component):
            if component == name and not swapped:
                os.rename(target, target.with_name(name + "-moved"))
                target.symlink_to(self.outside, target_is_directory=True)
                swapped.append(True)
            return real(parent, component)

        return mock.patch.object(
            filesystem, "_open_readonly_directory_component", opener
        ), swapped

    def test_posix_directory_swapped_for_a_link_mid_walk_refuses(self):
        from literate_ai.adapters import project_layout_filesystem as pfs

        patcher, swapped = self.swapping("d2")
        with patcher, pfs.charging_reads(self.ledger):
            with self.assertRaises(ProjectLayoutPlanError) as raised:
                list(pfs.charged_walk(self.top))
        self.assertTrue(swapped)
        self.assertEqual(raised.exception.code, "project.layout.path_unsafe")
        self.assert_nothing_beyond(self.top / "d2")
        self.assertTrue((self.top / "d2").is_symlink())
        self.assertTrue((self.top / "d2-moved" / "g").is_file())

    def test_posix_listing_swapped_for_a_link_refuses(self):
        from literate_ai.adapters import project_layout_filesystem as pfs

        patcher, swapped = self.swapping("d1")
        with patcher, pfs.charging_reads(self.ledger):
            with self.assertRaises(ProjectLayoutPlanError) as raised:
                pfs.charged_listdir(self.top / "d1")
        self.assertTrue(swapped)
        self.assertEqual(raised.exception.code, "project.layout.path_unsafe")
        self.assert_nothing_beyond(self.top / "d1")

    def test_posix_walk_never_descends_a_symlink(self):
        from literate_ai.adapters import project_layout_filesystem as pfs

        link = self.top / "linked"
        link.symlink_to(self.outside, target_is_directory=True)
        with pfs.charging_reads(self.ledger):
            walked = list(pfs.charged_walk(self.top))
        self.assertIn(link, walked)
        self.assertIn(link, self.charged)
        self.assert_nothing_beyond(link)

    def test_modelled_nt_junction_reporting_a_directory_is_never_descended(self):
        from types import SimpleNamespace

        from literate_ai.adapters import project_layout_filesystem as pfs
        from literate_ai.adapters import project_layout_historical_native as native
        from tests.critical.test_layout_historical_recovery import (
            _ModelledWindowsKernel,
        )

        junction = self.top / "junction"
        junction.symlink_to(self.outside, target_is_directory=True)
        kernel = _ModelledWindowsKernel()
        opened, searched = [], []
        real_open, real_find = kernel.open, kernel.find_first

        def open_(path, *, directory):
            opened.append(Path(path))
            return real_open(path, directory=directory)

        def find_first(directory):
            searched.append(Path(directory))
            return real_find(directory)

        kernel.open, kernel.find_first = open_, find_first
        real_entry = native.entry

        def entry(held, name):
            info = real_entry(held, name)
            if name == "junction":
                # NT lstat of a junction: S_IFDIR plus the reparse attribute.
                return SimpleNamespace(
                    st_mode=stat.S_IFDIR | 0o700,
                    st_file_attributes=0x400,
                    st_dev=info.st_dev,
                    st_ino=info.st_ino,
                    st_size=0,
                    st_mtime_ns=info.st_mtime_ns,
                )
            return info

        with (
            mock.patch.object(native, "entry", entry),
            native.modelled(kernel),
            pfs.charging_reads(self.ledger),
        ):
            walked = list(pfs.charged_walk(self.top))
            self.assertIn(junction, walked)
            with self.assertRaises(ProjectLayoutPlanError):
                pfs.charged_listdir(junction)
        for path in (*opened, *searched):
            self.assertFalse(path.is_relative_to(self.outside), path)
            self.assertFalse(path.is_relative_to(junction) and path != junction)
        self.assertNotIn(junction, searched)
        self.assert_nothing_beyond(junction)
        self.assertEqual(kernel.handles, {})


@unittest.skipUnless(os.name == "posix", "POSIX-backed model of the NT kernel")
class WindowsModelledRecoveryHistoryTests(unittest.TestCase):
    """MODELLED Windows (``project_layout_historical_native.modelled``, the
    seam the native module's own controls use): the custody walk runs
    through the held NT namespace and STREAMED children, never a POSIX-only
    primitive (``openat``/``fstatat``/``scandir(fd)``). Native Windows
    acceptance is separate."""

    def setUp(self):
        from literate_ai.adapters import project_layout_historical_native as native
        from literate_ai.adapters import project_layout_migration as migration
        from tests.critical.test_layout_historical_recovery import (
            _ModelledWindowsKernel,
        )

        self.kernel = _ModelledWindowsKernel()
        self.real_posix_walk = migration._walk_recovery_history_posix
        posix = mock.patch.object(
            migration,
            "_walk_recovery_history_posix",
            side_effect=AssertionError("POSIX-only walk on Windows"),
        )
        self.posix = posix.start()
        self.addCleanup(posix.stop)
        self.native = native

    def test_no_history_root_admits_nothing_without_posix_primitives(self):
        """An ordinary root with NO coordination container: the root is held
        natively, the absent container is ``{}``, nothing is enumerated and
        every handle is closed."""
        from literate_ai.adapters.project_layout_migration import (
            retained_recovery_history,
        )

        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        root = Path(directory.name).resolve() / "project"
        root.mkdir()
        (root / "README.md").write_bytes(b"# ordinary\n")
        charged = []
        with self.native.modelled(self.kernel):
            self.assertEqual(retained_recovery_history(root, charged.append), {})
        self.assertEqual(charged, [".", ".literate-layout-migration"])
        self.assertEqual(self.posix.call_count, 0)
        self.assertEqual(self.kernel.opened, 1)  # the root, held
        self.assertEqual(self.kernel.enumerated, 0)
        self.assertEqual(self.kernel.handles, {})

    def test_history_walk_runs_through_the_held_namespace(self):
        """A history container (owner names no decoder accepts, plus a link
        to OUTSIDE): the modelled NT walk charges exactly the nodes the POSIX
        walk charges, streams every entry once per walk (first and closing),
        records the link without descending it, admits nothing, and leaves
        no handle or search open."""
        from literate_ai.adapters import project_layout_migration as migration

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
        before = _files(root)
        # The POSIX control run (the real walker, outside the model).
        posix_charged = []
        with mock.patch.object(
            migration, "_walk_recovery_history_posix", self.real_posix_walk
        ):
            self.assertEqual(
                migration.retained_recovery_history(root, posix_charged.append), {}
            )
        nt_charged = []
        with self.native.modelled(self.kernel):
            self.assertEqual(
                migration.retained_recovery_history(root, nt_charged.append), {}
            )
        self.assertEqual(self.posix.call_count, 0)
        walked = [path for path in posix_charged if path.startswith(".literate")]
        self.assertEqual(
            sorted(set(path for path in nt_charged if path.startswith(".literate"))),
            sorted(set(walked)),
        )
        relative = link.relative_to(root).as_posix()
        self.assertIn(relative, nt_charged)
        self.assertEqual(
            [path for path in nt_charged if path.startswith(relative + "/")], []
        )
        # Every node below the container streamed once per walk (the first
        # and the closing walk); the link is listed, never descended.
        below = sum(
            len(directories) + len(files)
            for _current, directories, files in os.walk(
                root / ".literate-layout-migration"
            )
        )
        self.assertEqual(self.kernel.enumerated, 2 * below)
        self.assertEqual(self.kernel.handles, {})
        self.assertEqual(getattr(self.kernel, "searches", 0), 0)
        self.assertEqual(_files(root), before)
        self.assertTrue(link.is_symlink())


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
        steps = tuple(
            content_step(origin_provider=lambda: origin)
            if step.name == "content"
            else step
            for step in registered
        )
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
        ORIGINAL framework read ledger (``_AccessAudit``): every path-based
        open / listing below the root and every path-based stat / lstat below
        the coordination container (anywhere below the root while the
        decoders run), ABSENT-name probes included, is already charged when
        it happens. The failure message is a bounded summary (counts per
        access kind and the first uncharged paths). Coverage limits are
        stated in ``_AccessAudit``; the caller's own pre-walk
        ``layout_coordination`` probes are counted, not asserted."""
        from literate_ai.adapters import project_layout_framework_observation as fo
        from literate_ai.adapters import project_layout_framework_selection as fs

        root = self.root
        state_box = {}

        def charged_now(path) -> bool:
            relative = Path(path).relative_to(root).as_posix()
            return (str(root), relative) in state_box["state"]["charged"]

        audit = _AccessAudit(root, charged_now)
        with fo.framework_read_budget() as state:
            state_box["state"] = state
            with audit.watching():
                history = fs._recovery_history(root)
        self.assertEqual(sorted(history), sorted(self.history))
        self.assertTrue(
            any("/future/.literate/" in path for _kind, path in audit.observed),
            audit.summary(),
        )
        # Absent-name probes are observed AND charged (the catalog chain
        # probes a placement journal the fixture never wrote).
        self.assertTrue(
            any(
                kind == "lstat" and not os.path.lexists(path)
                for kind, path in audit.observed
            ),
            audit.summary(),
        )
        self.assertEqual(len(audit.violations), 0, audit.summary())

    def test_node_added_after_the_walk_refuses_typed(self):
        """A node that appears after the custody walk (here: while the
        successor decoders run, inside the output/config journal's
        ``custody`` area that its decoder lists and then stats member by
        member) is CHARGED BEFORE ANY ACCESS to it: asserted inside the
        access callback (``_AccessAudit``), and the decoder's own access to
        it is observed. It is never admitted: the walk is re-verified after
        the decoders and the drift refuses typed; the node stays."""
        from literate_ai.adapters import project_layout_migration as migration

        (custody,) = [
            path
            for path in (self.journal() / "future" / ".literate").glob("*/custody")
            if path.is_dir()
        ]
        late = custody / "LATE.json"
        original = migration._successor_residue
        added = []

        def decoder(root, future, successors):
            if not added:
                # The concurrent writer's own creation is not a decoder
                # access: it happens with the audit paused.
                audit.active = False
                try:
                    late.write_bytes(_MOVED)
                finally:
                    audit.active = True
                added.append(late)
            return original(root, future, successors)

        charged: set[str] = set()

        def ledger(relative):
            charged.add(relative)

        audit = _AccessAudit(
            self.root,
            lambda path: Path(path).relative_to(self.root).as_posix() in charged,
        )
        with (
            mock.patch.object(migration, "_successor_residue", decoder),
            audit.watching(),
        ):
            with self.assertRaises(ProjectLayoutPlanError) as raised:
                migration.retained_recovery_history(self.root, ledger)
        self.assertEqual(
            raised.exception.code, "project.layout.framework_source_changed"
        )
        self.assertEqual(added, [late])
        # The late node was accessed by a decoder (not only by the closing
        # walk's fd-relative probes), and charged before each such access.
        self.assertIn(
            str(late), [path for _kind, path in audit.observed], audit.summary()
        )
        self.assertEqual(len(audit.violations), 0, audit.summary())
        self.assertEqual(late.read_bytes(), _MOVED)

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

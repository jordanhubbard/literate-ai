"""Windows provider bundle: broker-CREATED, broker-HELD directory custody (ADR
0082 §12).

UNQUALIFIED: mock ports and a Linux dir-fd MODEL of the Win32 ports only.
Nothing here executed on Windows. The model maps: held directory handle ->
O_DIRECTORY|O_NOFOLLOW descriptor; relative NtCreateFile(FILE_CREATE) ->
mkdirat / openat(O_CREAT|O_EXCL|O_NOFOLLOW); FILE_ID_INFO -> (st_dev, st_ino);
reparse attribute -> S_ISLNK of the enumerated entry; ACE by handle -> a grant
table keyed by the held descriptor's identity. It CANNOT model Windows share
modes (a held Windows handle without DELETE sharing forbids the rename used
below), so these counters are strictly harder than the native case.

Includes Codex's redirection counter
(B/codex-c2-win32-private-bundle-redirection-counter.json): replacing
``bundle/lib`` with a link to an outside directory after creation and before
inventory must REFUSE with no grant on anything."""

from __future__ import annotations

import os
import stat
import tempfile
import unittest
from pathlib import Path

from literate_ai import source_intelligence_broker as sb
from literate_ai import source_intelligence_windows as win
from literate_ai.project_source_index import ProjectSourceIntelligenceError


class _CountingClock:
    def __init__(self):
        self.now = 0.0

    def __call__(self):
        self.now += 1.0
        return self.now


def _deadline(calls: float = 1e9):
    """A deadline that expires after about ``calls`` clock reads."""
    return sb.Deadline(calls, clock=_CountingClock())


class LinuxModelPorts:
    """Filesystem-backed MODEL of the bundle-custody Win32 ports (Linux)."""

    def __init__(self):
        self.events: list[tuple] = []
        self.grants: dict[tuple, int] = {}
        self.open: set[int] = set()
        self.cursors: dict[int, object] = {}
        self.rows_fetched = 0
        self.hook = None
        self.fail_grant_at = None
        self.fail_revoke = False
        self.writers: dict[int, int] = {}
        self.file_sddls: dict[str, str] = {}
        self.sealed_sddls: dict[str, str] = {}

    def user_sid(self):
        return "S-1-5-21-1-2-3-1001"

    def logon_sid(self):
        return "S-1-5-5-0-424242"

    def _id(self, fd):
        meta = os.fstat(fd)
        return (meta.st_dev, meta.st_ino)

    def _hold(self, fd):
        self.open.add(fd)
        return fd, self._id(fd)

    def create_stage_directory(self, parent, name, sddl):
        self.events.append(("create_stage", name, sddl))
        parent_fd = os.open(parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.mkdir(
                name, 0o700, dir_fd=parent_fd
            )  # FILE_CREATE: refuses an existing name or link
            return self._hold(
                os.open(
                    name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent_fd
                )
            )
        finally:
            os.close(parent_fd)

    def create_directory_at(self, parent, name, sddl):
        self.events.append(("create_dir", name))
        os.mkdir(name, 0o700, dir_fd=parent)
        return self._hold(
            os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
        )

    def create_file_at(self, parent, name, data, sddl):
        """MODEL: the returned descriptor stands for the SECURITY hold; a
        separate writer is
                kept until ``seal_file`` (the model cannot represent share
                modes)."""
        self.events.append(("create_file", name))
        self.file_sddls[name] = sddl
        writer = os.open(
            name,
            os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
            0o600,
            dir_fd=parent,
        )
        os.write(writer, data)
        security = os.open(name, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=parent)
        self.writers[security] = writer
        return self._hold(security)

    def entry_info(self, handle):
        return self._id(handle), 0  # a held descriptor is never a link

    def enumerate_batch(self, directory, restart, limit):
        if self.hook is not None:
            hook, self.hook = self.hook, None
            hook()
        if restart:
            self.cursors[directory] = os.scandir(directory)
        cursor = self.cursors[directory]
        rows = []
        for item in cursor:
            meta = os.stat(item.name, dir_fd=directory, follow_symlinks=False)
            reparse = (
                win.FILE_ATTRIBUTE_REPARSE_POINT if stat.S_ISLNK(meta.st_mode) else 0
            )
            rows.append((item.name, (meta.st_dev, meta.st_ino), reparse))
            self.rows_fetched += 1
            if len(rows) >= limit:
                break
        return rows

    def grant_restricted_by_handle(self, handle, expected):
        if self._id(handle) != expected:
            raise OSError(1, "not the held entry")
        if self.fail_grant_at is not None and len(self.grants) == self.fail_grant_at:
            raise OSError(5, "denied")
        self.events.append(("grant", expected))
        self.grants[expected] = self.grants.get(expected, 0) + 1

    def revoke_restricted_by_handle(self, handle, expected):
        self.events.append(("revoke", expected))
        if self.fail_revoke:
            raise OSError(5, "denied")
        self.grants.pop(expected)

    def seal_file(self, parent, name, security, expected, sddl):
        """MODEL of the Q7 seal: the sealed DACL is recorded through the security
        hold, the
                read-only data hold is opened while the writer is still open,
                then the writer closes."""
        self.events.append(("seal", name))
        self.sealed_sddls[name] = sddl
        writer = self.writers[security]
        hold = os.open(name, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=parent)
        if self._id(hold) != expected:
            os.close(hold)
            raise OSError(1, "the sealed file is not the created one")
        self.open.add(hold)
        del self.writers[security]
        os.close(writer)  # only after the data hold exists: custody is continuous
        return hold

    def close(self, handle):
        writer = self.writers.pop(handle, None)
        if writer is not None:
            os.close(writer)
        self.open.discard(handle)
        os.close(handle)


def _members():
    return (
        win.BundleMember(("lib",), "dir"),
        win.BundleMember(("lib", "index.js"), "file", b"module.exports = 1;\n"),
        win.BundleMember(("lib", "native"), "dir"),
        win.BundleMember(("lib", "native", "addon.node"), "file", b"\x7fELF-model"),
        win.BundleMember(("package.json",), "file", b"{}"),
    )


class BundleCustodyModelTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.base = Path(temporary.name).resolve()
        (self.base / "work").mkdir()
        self.outside = self.base / "outside"
        self.outside.mkdir()
        (self.outside / "foreign.js").write_bytes(b"outside")
        self.outside_id = (
            os.lstat(self.outside / "foreign.js").st_dev,
            os.lstat(self.outside / "foreign.js").st_ino,
        )
        self.ports = LinuxModelPorts()

    def stage(self, **kw):
        return win.stage_bundle(
            self.ports,
            str(self.base / "work"),
            "bundle",
            _members(),
            kw.pop("deadline", _deadline()),
            **kw,
        )

    def assert_nothing_held_or_granted(self):
        self.assertEqual(self.ports.open, set())
        self.assertEqual(self.ports.grants, {})
        self.assertNotIn(
            self.outside_id, [e[1] for e in self.ports.events if e[0] == "grant"]
        )

    def test_created_held_inventoried_and_granted_by_handle_then_revoked(self):
        bundle = self.stage()
        self.assertIs(win.admit_bundle(self.ports, bundle), bundle)
        self.assertEqual(len(bundle.entries), 6)
        self.assertEqual(set(self.ports.grants), {e.file_id for e in bundle.entries})
        self.assertEqual(set(self.ports.grants.values()), {1})
        self.assertEqual(
            (self.base / "work" / "bundle" / "lib" / "index.js").read_bytes(),
            b"module.exports = 1;\n",
        )
        plan = win.plan_launch(self.ports, ["node"], {}, {}, (1, 2, 3), bundle=bundle)
        self.assertEqual(
            plan.inherited, (1, 2, 3)
        )  # the bundle is not an inherited handle
        win.release_bundle(self.ports, bundle)
        self.assert_nothing_held_or_granted()
        self.assertTrue(
            (self.base / "work" / "bundle").is_dir()
        )  # retained, never deleted by name
        with self.assertRaises(ProjectSourceIntelligenceError):
            win.plan_launch(self.ports, ["node"], {}, {}, (1, 2, 3), bundle=bundle)

    @unittest.skipUnless(os.name == "posix", "POSIX dir-fd model")
    def test_q7_files_are_sealed_with_a_read_only_data_hold_and_no_writer_survives(
        self,
    ):
        """Q7 image-load repair (two holds, never DELETE): after staging no
        writer survives,
                each file has a read-only data hold, release revokes every
                grant by the security hold,
                and the stage (files included) is retained."""
        import fcntl  # POSIX only: Windows test discovery must not import it

        bundle = self.stage()
        files = [e for e in bundle.entries if e.kind == "file"]
        self.assertEqual(
            [e[1] for e in self.ports.events if e[0] == "seal"],
            ["index.js", "addon.node", "package.json"],
        )
        self.assertEqual(self.ports.writers, {})
        for entry in files:
            self.assertIsNotNone(entry.data_handle)
            self.assertEqual(
                fcntl.fcntl(entry.data_handle, fcntl.F_GETFL) & os.O_ACCMODE,
                os.O_RDONLY,
            )
        self.assertTrue(
            all(e.data_handle is None for e in bundle.entries if e.kind == "dir")
        )
        kinds = [e[0] for e in self.ports.events]
        self.assertLess(
            max(i for i, k in enumerate(kinds) if k == "grant"), kinds.index("seal")
        )
        self.assertIs(win.admit_bundle(self.ports, bundle), bundle)
        win.release_bundle(self.ports, bundle)
        self.assertEqual(
            len([e for e in self.ports.events if e[0] == "revoke"]), len(bundle.entries)
        )
        self.assert_nothing_held_or_granted()
        self.assertTrue(
            (self.base / "work" / "bundle" / "lib" / "index.js").exists()
        )  # retained

    def test_q7_a_substituted_file_refuses_at_seal(self):
        stage = self.base / "work" / "bundle"
        real = self.ports.seal_file

        def substituted(parent, name, security, expected, sddl):
            if name == "index.js":
                os.rename(stage / "lib" / "index.js", stage / "lib" / "index.moved")
                (stage / "lib" / "index.js").write_bytes(b"foreign")
            return real(parent, name, security, expected, sddl)

        self.ports.seal_file = substituted
        with self.assertRaises(OSError):
            self.stage()
        self.assert_nothing_held_or_granted()

    def test_q7_sealed_dacl_grants_no_write_delete_or_security_rights(
        self,
    ):
        sddl = win.bundle_file_sddl("S-1-5-21-1-2-3-1001")
        self.assertEqual(
            sddl,
            "D:P(A;;RC;;;OW)(A;;FRFX;;;S-1-5-21-1-2-3-1001)(A;;0x120089;;;S-1-5-12)",
        )
        for right in ("FW", "FA", "WD", "WO", "SD"):
            self.assertNotIn(right, sddl)
        self.stage()
        user = self.ports.user_sid()
        self.assertEqual(
            set(self.ports.sealed_sddls.values()), {win.bundle_file_sddl(user)}
        )
        self.assertEqual(
            set(self.ports.file_sddls.values()), {win.bundle_entry_sddl(user)}
        )  # pre-seal (writer opens)
        self.assertEqual(
            set(self.ports.sealed_sddls), {"index.js", "addon.node", "package.json"}
        )

    def test_codex_redirection_counter_refuses_with_no_grant(self):
        """Codex counter: bundle/lib replaced by a link to an outside directory
        after creation, before inventory."""

        stage = self.base / "work" / "bundle"

        def redirect():
            os.rename(stage / "lib", stage / "lib.moved")
            os.symlink(self.outside, stage / "lib")

        self.ports.hook = redirect
        with self.assertRaises(ProjectSourceIntelligenceError) as raised:
            self.stage()
        self.assertIn("reparse point", raised.exception.message)
        self.assertNotIn("grant", [e[0] for e in self.ports.events])
        self.assert_nothing_held_or_granted()

    def test_a_replaced_directory_refuses_by_file_id(self):
        stage = self.base / "work" / "bundle"

        def replace_directory():
            os.rename(stage / "lib", stage / "lib.moved")
            os.mkdir(stage / "lib")

        self.ports.hook = replace_directory
        with self.assertRaises(ProjectSourceIntelligenceError) as raised:
            self.stage()
        self.assertRegex(
            raised.exception.message, "replaced|unknown entry|foreign entry"
        )
        self.assert_nothing_held_or_granted()

    def test_a_preplanted_stage_link_refuses_before_any_member(self):
        os.symlink(self.outside, self.base / "work" / "bundle")
        with self.assertRaises(OSError):
            self.stage()
        self.assertEqual([e[0] for e in self.ports.events], ["create_stage"])
        self.assert_nothing_held_or_granted()
        self.assertEqual(sorted(os.listdir(self.outside)), ["foreign.js"])

    def test_a_foreign_entry_refuses(self):
        self.ports.hook = lambda: (
            self.base / "work" / "bundle" / "lib" / "planted.js"
        ).write_bytes(b"x")
        with self.assertRaises(ProjectSourceIntelligenceError) as raised:
            self.stage()
        self.assertRegex(raised.exception.message, "foreign entry|unknown entry")
        self.assert_nothing_held_or_granted()

    def test_an_enumeration_flood_is_charged_during_enumeration(self):
        flood = self.base / "work" / "bundle"

        def plant():
            for index in range(2000):
                (flood / f"f{index:04d}").write_bytes(b"")

        self.ports.hook = plant
        with self.assertRaises(ProjectSourceIntelligenceError):
            self.stage(batch=8)
        # Refused at the first excess entry: never the whole 2000-entry list.
        self.assertLessEqual(self.ports.rows_fetched, 8)
        self.assert_nothing_held_or_granted()

    def test_the_original_deadline_expires_during_enumeration(self):
        # Enough budget to create all six entries, not to finish the inventory.
        with self.assertRaises(ProjectSourceIntelligenceError) as raised:
            self.stage(deadline=_deadline(14))
        self.assertEqual(raised.exception.code, win.DEADLINE_EXPIRED)
        self.assertIn("inventory", raised.exception.message)
        self.assertNotIn("grant", [e[0] for e in self.ports.events])
        self.assert_nothing_held_or_granted()

    def test_the_deadline_is_charged_before_each_create(self):
        with self.assertRaises(ProjectSourceIntelligenceError) as raised:
            self.stage(deadline=_deadline(9))
        self.assertIn("create", raised.exception.message)
        self.assertLess(
            len([e for e in self.ports.events if e[0].startswith("create")]), 6
        )
        self.assert_nothing_held_or_granted()

    def test_limits_and_names_refuse_before_any_create(self):
        cases = [
            dict(entry_limit=3),
            dict(byte_limit=4),
        ]
        for kw in cases:
            with self.assertRaises(ProjectSourceIntelligenceError):
                self.stage(**kw)
        for bad in (("CON",), ("lib", ".."), ("a:b",), ("trail.",), ("x", "y")):
            members = (win.BundleMember(bad, "file", b""),)
            with self.assertRaises(ProjectSourceIntelligenceError):
                win.stage_bundle(
                    self.ports, str(self.base / "work"), "bundle", members, _deadline()
                )
        self.assertEqual(self.ports.events, [])

    def test_a_failed_grant_revokes_the_granted_and_closes_every_handle(self):
        self.ports.fail_grant_at = 3
        with self.assertRaises(OSError):
            self.stage()
        self.assertEqual(len([e for e in self.ports.events if e[0] == "revoke"]), 3)
        self.assert_nothing_held_or_granted()

    def test_a_failed_revocation_is_typed_after_every_handle_is_closed(self):
        bundle = self.stage()
        self.ports.fail_revoke = True
        with self.assertRaises(ProjectSourceIntelligenceError) as raised:
            win.release_bundle(self.ports, bundle)
        self.assertIn("could not be removed by handle", raised.exception.message)
        self.assertEqual(self.ports.open, set())
        with self.assertRaises(ProjectSourceIntelligenceError):
            win.admit_bundle(
                self.ports, bundle
            )  # retired even when a revocation failed

    def test_forged_substituted_foreign_and_released_bundles_refuse_before_launch(self):
        """Codex receipt codex-c2-win-held-bundle-admission-and-input-bound-counter."""
        import dataclasses

        forged = [
            win.HeldBundle("OUTSIDE-NOT-CREATED", (object(),), "sha256:0"),
            win.HeldBundle("OUTSIDE-NOT-CREATED", (), "sha256:0"),
        ]
        bundle = self.stage()
        forged.append(
            dataclasses.replace(bundle, path=str(self.outside))
        )  # same fields, not the issued object
        forged.append(dataclasses.replace(bundle))
        for value in forged:
            with self.assertRaises(ProjectSourceIntelligenceError):
                win.plan_launch(self.ports, ["node"], {}, {}, (1, 2, 3), bundle=value)
        with self.assertRaises(
            ProjectSourceIntelligenceError
        ):  # a foreign owner (other ports)
            win.plan_launch(
                LinuxModelPorts(), ["node"], {}, {}, (1, 2, 3), bundle=bundle
            )
        object.__setattr__(
            bundle, "entries", bundle.entries[:1]
        )  # in-place tuple substitution
        with self.assertRaises(ProjectSourceIntelligenceError):
            win.plan_launch(self.ports, ["node"], {}, {}, (1, 2, 3), bundle=bundle)
        self.assertNotIn("open_held", [e[0] for e in self.ports.events])

    def test_admission_rechecks_the_held_identity_and_the_original_deadline(self):
        bundle = self.stage(deadline=_deadline(60))
        info = self.ports.entry_info
        self.ports.entry_info = lambda handle: (
            ((0, 0), 0) if handle == bundle.entries[-1].handle else info(handle)
        )
        with self.assertRaises(ProjectSourceIntelligenceError):
            win.admit_bundle(self.ports, bundle)
        self.ports.entry_info = info
        for _ in range(100):  # exhaust the ORIGINAL deadline
            try:
                win.admit_bundle(self.ports, bundle)
            except ProjectSourceIntelligenceError as exc:
                self.assertEqual(exc.code, win.DEADLINE_EXPIRED)
                break
        else:
            self.fail("admission never charged the original deadline")
        win.release_bundle(self.ports, bundle)

    def test_members_are_consumed_lazily_under_the_cap(self):
        consumed = []

        def members():
            yield win.BundleMember(("d",), "dir")
            for index in range(100):
                consumed.append(index)
                yield win.BundleMember(("d", f"f{index}"), "file", b"x")

        with self.assertRaises(ProjectSourceIntelligenceError):
            win.stage_bundle(
                self.ports,
                str(self.base / "work"),
                "bundle",
                members(),
                _deadline(),
                entry_limit=3,
            )
        self.assertLessEqual(len(consumed), 2)
        self.assertEqual(self.ports.events, [])

    def test_a_dot_only_enumeration_is_still_charged_per_batch(self):
        calls = []

        def dots(directory, restart, limit):
            calls.append(restart)
            return [(".", (0, 0), 0), ("..", (0, 0), 0)]

        self.ports.enumerate_batch = dots
        with self.assertRaises(ProjectSourceIntelligenceError) as raised:
            self.stage(deadline=_deadline(40))
        self.assertEqual(raised.exception.code, win.DEADLINE_EXPIRED)
        self.assertLess(len(calls), 40)
        self.assert_nothing_held_or_granted()

    def test_the_entry_dacl_grants_the_user_no_security_rights(self):
        sddl = win.bundle_entry_sddl("S-1-5-21-1-2-3-1001")
        self.assertTrue(sddl.startswith("D:P"))
        self.assertIn("(A;;RC;;;OW)", sddl)
        self.assertIn("(A;;FRFWFX;;;S-1-5-21-1-2-3-1001)", sddl)
        for right in ("FA", "WD", "WO", "GA", "SD"):
            self.assertNotIn(f";{right};", sddl)
        self.assertNotIn("FA", sddl)


class ShareRuleReplay(unittest.TestCase):
    """Codex counter codex-c2-bundle-seal-delete-sharing-counter: the EXACT
    access/share
        arguments of the old and new flows through the pure Windows share
        rule. Model only; the
        native control is W13-bundle-image-load."""

    OLD_CREATOR = (
        0x00020000 | 0x00040000 | 0x00100000 | 0x80 | 0x80000000 | 0x40000000,
        win.FILE_SHARE_READ,
    )
    OLD_SEAL = (
        0x80000000 | 0x00010000 | 0x00020000 | 0x00100000 | 0x80,
        win.FILE_SHARE_READ | win.FILE_SHARE_WRITE,
    )

    def test_the_old_flow_reproduces_sharing_violation_32(self):
        self.assertTrue(
            win.share_violation([self.OLD_CREATOR], *self.OLD_SEAL)
        )  # DELETE vs share READ
        self.assertTrue(
            win.share_violation([self.OLD_CREATOR], *win.IMAGE_LOADER_OPEN)
        )  # write held

    def test_the_new_flow_passes_with_continuous_custody(self):
        security, writer, hold = (
            win.BUNDLE_FILE_SECURITY,
            win.BUNDLE_FILE_WRITER,
            win.BUNDLE_FILE_HOLD,
        )
        self.assertFalse(win.share_violation([], *security))
        self.assertFalse(win.share_violation([security], *writer))
        self.assertFalse(
            win.share_violation([security, writer], *hold)
        )  # opened BEFORE the writer closes
        self.assertFalse(
            win.share_violation([security, hold], *win.IMAGE_LOADER_OPEN)
        )  # node.exe / addon load
        for access, _ in (security, writer, hold):
            self.assertFalse(access & 0x00010000)  # no handle ever asks for DELETE

    def test_peers_and_regressions_under_the_new_holds(self):
        security, hold = win.BUNDLE_FILE_SECURITY, win.BUNDLE_FILE_HOLD
        self.assertTrue(
            win.share_violation([security, hold], 0x00010000, 7)
        )  # a peer DELETE: 32
        self.assertTrue(
            win.share_violation([security, win.BUNDLE_FILE_WRITER], *self.OLD_SEAL)
        )  # DELETE never fits
        self.assertTrue(
            win.share_violation([security, win.BUNDLE_FILE_WRITER], 0x40000000, 7)
        )  # a second writer
        # a peer write open passes the SHARE rule (the hold shares WRITE); the sealed
        # DACL refuses it (5)
        self.assertFalse(win.share_violation([security, hold], 0x40000000, 7))
        self.assertNotIn("FW", win.bundle_file_sddl("S-1-5-21-9"))

    def test_the_rule_itself(self):
        self.assertFalse(
            win.share_violation([(0x00020000 | 0x00040000, 0)], 0x80000000, 0)
        )  # no data access
        self.assertTrue(
            win.share_violation([(0x80000000, 0)], 0x80000000, 7)
        )  # existing shares nothing
        self.assertTrue(
            win.share_violation([(0x80000000, 7)], 0x80000000, 0)
        )  # new shares nothing
        self.assertFalse(win.share_violation([(0x80000000, 1)], 0x80000000, 1))


class BundleCustodyOrderingTests(unittest.TestCase):
    """Mock ports: ordering only (no filesystem)."""

    def test_order_is_create_then_inventory_then_grant_and_paths_never_reach_a_grant(
        self,
    ):
        events = []

        class Ports:
            ids = iter(range(1, 100))

            def user_sid(self):
                return "S-1-5-21-9"

            def _new(self, kind, *args):
                identity = (7, next(self.ids))
                events.append(
                    (kind, args[-2] if kind != "create_stage" else args[1], identity)
                )
                return 1000 + identity[1], identity

            def create_stage_directory(self, parent, name, sddl):
                return self._new("create_stage", parent, name, sddl)

            def create_directory_at(self, parent, name, sddl):
                return self._new("create_dir", parent, name, sddl)

            def create_file_at(self, parent, name, data, sddl):
                return self._new("create_file", parent, name, sddl)

            def entry_info(self, handle):
                return (7, handle - (2000 if handle >= 2000 else 1000)), 0

            listings = {}

            def enumerate_batch(self, directory, restart, limit):
                events.append(("enumerate", directory, restart))
                if not restart:
                    return []
                return self.listings.get(directory, [])

            def grant_restricted_by_handle(self, handle, expected):
                events.append(("grant", handle, expected))

            def revoke_restricted_by_handle(self, handle, expected):
                events.append(("revoke", handle, expected))

            def seal_file(self, parent, name, security, expected, sddl):
                events.append(("seal", parent, name, security, expected))
                return (
                    2000 + expected[1]
                )  # the read-only data hold; the security hold is kept

            def close(self, handle):
                events.append(("close", handle))

        ports = Ports()
        ports.listings = {1001: [("d", (7, 2), 0)], 1002: [("only.js", (7, 3), 0)]}
        members = (
            win.BundleMember(("d",), "dir"),
            win.BundleMember(("d", "only.js"), "file", b"1"),
        )
        bundle = win.stage_bundle(ports, "C:\\run", "bundle", members, _deadline())
        kinds = [e[0] for e in events]
        last_create = max(i for i, k in enumerate(kinds) if k.startswith("create"))
        first_enumerate = kinds.index("enumerate")
        first_grant = kinds.index("grant")
        self.assertLess(last_create, first_enumerate)
        self.assertLess(
            max(i for i, k in enumerate(kinds) if k == "enumerate"), first_grant
        )
        self.assertEqual([e[1] for e in events if e[0] == "grant"], [1001, 1002, 1003])
        self.assertTrue(all(isinstance(e[1], int) for e in events if e[0] == "grant"))
        # Q7 seal: after EVERY grant, each FILE's creating handle (1003) is replaced,
        # relative
        # to its held parent (1002), by a read-only hold (2003); directories keep
        # theirs.
        seals = [e for e in events if e[0] == "seal"]
        self.assertEqual(seals, [("seal", 1002, "only.js", 1003, (7, 3))])
        self.assertLess(
            max(i for i, k in enumerate(kinds) if k == "grant"), kinds.index("seal")
        )
        self.assertEqual(
            [(e.handle, e.data_handle) for e in bundle.entries],
            [(1001, None), (1002, None), (1003, 2003)],
        )
        self.assertIs(win.admit_bundle(ports, bundle), bundle)
        win.release_bundle(ports, bundle)
        self.assertEqual(
            [e[1] for e in events if e[0] == "revoke"], [1003, 1002, 1001]
        )  # by the security hold
        self.assertEqual(
            [e[1] for e in events if e[0] == "close"], [2003, 1003, 1002, 1001]
        )

    def test_a_path_bundle_still_refuses_typed_before_anything_is_opened(self):
        with self.assertRaises(ProjectSourceIntelligenceError) as raised:
            win.plan_launch(
                object(), ["node"], {}, {}, (1, 2, 3), bundle="C:\\stage\\bundle"
            )
        self.assertIn("directory custody", raised.exception.message)


def _record(name: str, file_id: int, attributes: int = 0, last: bool = False) -> bytes:
    encoded = name.encode("utf-16-le")
    size = (88 + len(encoded) + 7) // 8 * 8
    raw = bytearray(size)
    raw[0:4] = (0 if last else size).to_bytes(4, "little")
    raw[56:60] = attributes.to_bytes(4, "little")
    raw[60:64] = len(encoded).to_bytes(4, "little")
    raw[72:88] = file_id.to_bytes(16, "little")
    raw[88 : 88 + len(encoded)] = encoded
    return bytes(raw)


class NativeEnumerationParserTests(unittest.TestCase):
    """Codex receipt codex-c2-win-native-enumeration-row-bound-counter (model
    scope; the native call is faked, nothing executed on Windows)."""

    def chain(self, names):
        raw = b"".join(
            _record(n, i + 1, last=(i == len(names) - 1)) for i, n in enumerate(names)
        )
        return raw + bytes(1200 - len(raw))

    def test_three_compact_records_parse_exactly(self):
        rows = win.parse_id_extd_directory_info(self.chain(["a", "b", "c"]), 7)
        self.assertEqual([r[0] for r in rows], ["a", "b", "c"])
        self.assertEqual(rows[0][1], (7, (1).to_bytes(16, "little").hex()))

    def test_malformed_chains_refuse_typed(self):
        good = bytearray(self.chain(["a", "b"]))
        cases = []
        bad = bytearray(good)
        bad[60:64] = (3).to_bytes(4, "little")
        cases.append(bad)  # odd name length
        bad = bytearray(good)
        bad[60:64] = (5000).to_bytes(4, "little")
        cases.append(bad)  # past the buffer
        bad = bytearray(good)
        bad[60:64] = (0).to_bytes(4, "little")
        cases.append(bad)  # empty name
        bad = bytearray(good)
        bad[0:4] = (4).to_bytes(4, "little")
        cases.append(bad)  # unaligned/backward
        bad = bytearray(good)
        bad[0:4] = (1192).to_bytes(4, "little")
        cases.append(bad)  # next record outside
        bad = bytearray(good)
        bad[0:4] = (8).to_bytes(4, "little")
        cases.append(bad)  # overlaps its own name
        for raw in cases:
            with self.assertRaises(OSError):
                win.parse_id_extd_directory_info(bytes(raw), 7)
        with self.assertRaises(OSError):
            win.parse_id_extd_directory_info(b"\0" * 40, 7)

    def test_overflow_rows_are_kept_not_dropped_and_the_cursor_never_restarts(self):
        ports = object.__new__(win.Win32Ports)
        calls = []
        native = [
            win.parse_id_extd_directory_info(self.chain(["a", "b", "c"]), 7),
            None,
        ]

        def batch(directory, restart):
            calls.append(restart)
            return native.pop(0)

        ports._native_directory_batch = batch
        self.assertEqual([r[0] for r in ports.enumerate_batch(5, True, 2)], ["a", "b"])
        self.assertEqual([r[0] for r in ports.enumerate_batch(5, False, 2)], ["c"])
        self.assertEqual(ports.enumerate_batch(5, False, 2), [])
        self.assertEqual(ports.enumerate_batch(5, False, 2), [])
        self.assertEqual(
            calls, [True, False]
        )  # one restart only; overflow served from the queue
        with self.assertRaises(OSError):
            ports.enumerate_batch(6, False, 2)  # never continued without a restart


class CandidateCConfinementTests(unittest.TestCase):
    """Input confinement candidate (c): DESIGN + planning only, UNQUALIFIED,
    not wired (plan_launch keeps the 2a set; production refuses typed)."""

    user = "S-1-5-21-1-2-3-1001"

    def test_the_token_restricts_to_restricted_only_with_a_narrow_default_dacl(self):
        token = win.candidate_c_token(self.user)
        self.assertEqual(token["restricting"], ["S-1-5-12"])
        self.assertNotIn(win.USERS_SID, str(token))
        self.assertNotIn("S-1-5-5-", str(token))
        self.assertEqual(
            token["default_dacl"], f"D:P(A;;GA;;;{self.user})(A;;GA;;;S-1-5-12)"
        )
        self.assertEqual(
            win.candidate_c_refusals(
                token,
                win.candidate_c_desktop("r1", self.user),
                user_sid=self.user,
                run_name="r1",
            ),
            [],
        )
        for bad in ("S-1-5-5-0-1", "S-1-5-18", "", None):
            with self.assertRaises(ProjectSourceIntelligenceError):
                win.candidate_c_token(bad)

    def test_the_desktop_is_private_and_never_the_logon_or_interactive_one(self):
        desktop = win.candidate_c_desktop("r1", self.user)
        self.assertEqual(desktop["lp_desktop"], "litai-si-r1\\provider")
        self.assertTrue(desktop["creation_flags"] & win.DETACHED_PROCESS)
        self.assertTrue(desktop["creation_flags"] & win.CREATE_NO_WINDOW)
        self.assertNotIn(
            "S-1-5-5-", desktop["window_station_sddl"] + desktop["desktop_sddl"]
        )
        with self.assertRaises(ProjectSourceIntelligenceError):
            win.candidate_c_desktop("CON", self.user)

    def test_every_broad_admission_is_reported(self):
        token = win.candidate_c_token(self.user)
        desktop = win.candidate_c_desktop("r1", self.user)
        cases = [
            (
                dict(token, restricting=list(win.restricting_sids("S-1-5-5-0-7"))),
                desktop,
            ),  # 2a
            (
                dict(token, restricting=["S-1-5-12", "S-1-5-5-0-7"]),
                desktop,
            ),  # refuted (a)
            (
                dict(token, default_dacl=token["default_dacl"] + "(A;;GR;;;S-1-1-0)"),
                desktop,
            ),
            (token, dict(desktop, lp_desktop="WinSta0\\Default")),
            (
                token,
                dict(
                    desktop,
                    desktop_sddl=desktop["desktop_sddl"] + "(A;;GA;;;S-1-5-5-0-7)",
                ),
            ),
            (token, dict(desktop, creation_flags=win.CREATE_NO_WINDOW)),
            # Codex counter codex-c2-win-candidate-c-policy-admission-counter:
            (
                dict(token, default_dacl=token["default_dacl"] + "(A;;GA;;;WD)"),
                desktop,
            ),  # World alias
            (
                token,
                dict(desktop, desktop_sddl=desktop["desktop_sddl"] + "(A;;GA;;;BU)"),
            ),  # Users alias
            (
                token,
                dict(
                    desktop,
                    desktop_sddl=desktop["desktop_sddl"] + "(A;;GA;;;S-1-5-32-545)",
                ),
            ),
            (dict(token, default_dacl=""), desktop),  # empty default DACL
            (dict(token, extra=1), desktop),
            (
                token,
                dict(
                    desktop,
                    window_station_sddl=desktop["window_station_sddl"].replace(
                        "0x102", "0x37f"
                    ),
                ),
            ),
            (win.candidate_c_token("S-1-5-21-9-9-9-9"), desktop),  # another user's plan
            (token, win.candidate_c_desktop("r2", self.user)),  # another run's desktop
            ([], desktop),
        ]
        for case_token, case_desktop in cases:
            self.assertTrue(
                win.candidate_c_refusals(
                    case_token, case_desktop, user_sid=self.user, run_name="r1"
                ),
                (case_token, case_desktop),
            )

    def test_only_winerror_5_is_a_denial_and_the_verdict_needs_every_row(self):
        self.assertEqual(win.classify_w12(5), "denied")
        self.assertEqual(win.classify_w12(None), "allowed")
        for code in (2, 3, 32, 1314):
            self.assertEqual(win.classify_w12(code), "error")
        rows = {k: 5 for k in win.W12_NEGATIVES} | {k: None for k in win.W12_POSITIVES}
        self.assertEqual(win.w12_verdict(rows), "CANDIDATE-C-CONTROLS-HELD")
        self.assertEqual(
            win.w12_verdict(dict(rows, **{"logon-read": 3})), "FAIL-NEGATIVE"
        )
        self.assertEqual(
            win.w12_verdict(dict(rows, **{"users-read": None})), "FAIL-NEGATIVE"
        )
        self.assertEqual(
            win.w12_verdict(dict(rows, **{"system-dll-closure": 5})), "FAIL-POSITIVE"
        )
        rows.pop("interactive-desktop")
        self.assertEqual(win.w12_verdict(rows), "INCOMPLETE")

    def test_candidate_c_is_not_wired(self):
        ports = _WinPortsForPlan()
        plan = win.plan_launch(ports, ["node"], {}, {}, (1, 2, 3))
        self.assertEqual(len(plan.token["restricting"]), 3)  # 2a unchanged


class _WinPortsForPlan:
    def user_sid(self):
        return "S-1-5-21-1-2-3-1001"

    def logon_sid(self):
        return "S-1-5-5-0-424242"


if __name__ == "__main__":
    unittest.main()

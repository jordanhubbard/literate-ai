"""Windows NT mediation (2c), network refusal (2b mediation layer), protected
relaunch (2d
partial) and the W-matrix (ADR 0082 §12).

UNQUALIFIED: MOCK ports only, on any host. Nothing here executed on Windows.
The W11
replay below uses the access, share, disposition and option values the
observation-only
NT debugger recorded natively for the UNMODIFIED CodeGraph 1.6.2 ``init``
(``c2-native/win-q3-q1-raw/w11-observed.json``): the db opened 3 times and
``-shm`` 4
times with 0xc0100080 / share 3 / FILE_OPEN_IF / 0x60,
``-wal``/``-shm``/``-journal``
opened 0x10080 / share 7 / 0x204040 then FileDispositionInformationEx, and
``codegraph.lock`` created 0x120196 FILE_CREATE, reopened 0x120089, opened
0x110080."""

from __future__ import annotations

import pathlib
import struct
import unittest

from literate_ai import source_intelligence_broker as sb
from literate_ai import source_intelligence_windows as win
from literate_ai import source_intelligence_windows_nt as nt
from literate_ai.project_source_index import ProjectSourceIntelligenceError

USER = "S-1-5-21-1-2-3-1001"
WS = "\\??\\C:\\Users\\u\\.litai\\run"
PROJECT = WS + "\\proj"
DATA = PROJECT + "\\litai"


class MockPorts:
    def __init__(self):
        self.next_value = 0x400
        self.next_held = 9000
        self.duplicates = []  # (handle, access, close_source)
        self.provider = {}  # provider value -> file id (live handles)
        self.objects = {}  # held handle -> file id
        self.created, self.truncated, self.resets, self.retired, self.reopens = (
            [],
            [],
            [],
            [],
            [],
        )
        self.fail_reopen = None
        self.substitute = False

    def _held(self, file_id):
        self.next_held += 1
        self.objects[self.next_held] = file_id
        return self.next_held

    def reopen_relative(self, parent, name, access, share, directory):
        self.reopens.append((parent, name, access, share, directory))
        if self.fail_reopen:
            raise self.fail_reopen
        file_id = ("v", "substituted") if self.substitute else ("v", name)
        return self._held(file_id), file_id

    def duplicate_into(self, process, handle, access, close_source):
        self.duplicates.append((handle, access, close_source))
        self.next_value += 4
        self.provider[self.next_value] = self.objects.get(handle)
        return self.next_value

    def identify_provider_handle(self, process, value):
        return self.provider.get(value)

    def served_handle_live(self, process, value, file_id):
        return self.provider.get(value) == file_id

    def close_provider(self, value):
        self.provider.pop(value, None)

    def create_output_at(self, directory, name):
        self.created.append(name)
        file_id = ("v", f"out-{name}-{len(self.created)}")
        return self._held(file_id), file_id

    def truncate_held(self, handle):
        self.truncated.append(handle)

    def reset_cursor(self, handle):
        self.resets.append(handle)

    def retire_held(self, handle, retired_directory, name):
        self.retired.append((handle, name))

    def attributes_of(self, handle, full):
        return (
            nt.network_open_information(1, 2, 3, 4, 4096, 10, 0x80)
            if full
            else nt.basic_information(1, 2, 3, 4, 0x80)
        )


def make_mediator(ports=None):
    ports = ports or MockPorts()
    held_dirs = {
        (): nt.HeldNode("dir", 1, ("v", "proj")),
        ("src",): nt.HeldNode("dir", 2, ("v", "src")),
        ("src", "a.ts"): nt.HeldNode("file", 3, ("v", "a.ts")),
        ("litai",): nt.HeldNode("dir", 4, ("v", "litai")),
    }
    for handle, node in [
        (1, held_dirs[()]),
        (2, held_dirs[("src",)]),
        (3, held_dirs[("src", "a.ts")]),
        (4, held_dirs[("litai",)]),
    ]:
        ports.objects[handle] = node.file_id
    snapshot = nt.NamespaceRoot(
        "project", "snapshot", "c:", ("users", "u", ".litai", "run", "proj"), held_dirs
    )
    bundle = nt.NamespaceRoot(
        "bundle",
        "bundle",
        "c:",
        ("users", "u", ".litai", "run", "cg"),
        {
            (): nt.HeldNode("dir", 5, ("v", "cg")),
            ("node.exe",): nt.HeldNode("file", 6, ("v", "node.exe")),
        },
    )
    home = nt.NamespaceRoot(
        "home",
        "virtual",
        "c:",
        ("users", "u", ".litai", "run", "home"),
        {(): nt.HeldNode("dir", 7, ("v", "home"))},
    )
    mediator = nt.Mediator(
        ports,
        77,
        roots=[snapshot, bundle, home],
        data_root="project",
        data_parts=("litai",),
        data_directory=held_dirs[("litai",)],
        retired_directory=nt.HeldNode("dir", 8, ("v", "retired")),
        system_volume="C:",
        system_prefix=("windows", "system32"),
        session=1,
    )
    return mediator, ports


DB_OPEN = (0xC0100080, 3, nt.FILE_OPEN_IF, 0x60)
DELETE_OPEN = (0x10080, 7, nt.FILE_OPEN, 0x204040)


def open_(m, path, access, share, disposition, options, root=0):
    return m.open_file("NtCreateFile", path, root, access, share, disposition, options)


class PathRules(unittest.TestCase):
    def test_drive_and_device_paths_split(self):
        self.assertEqual(nt.split_nt_path("\\??\\C:\\A\\b.TXT"), ("c:", ("a", "b.txt")))
        self.assertEqual(nt.split_nt_path("\\GLOBAL??\\c:\\x"), ("c:", ("x",)))
        self.assertEqual(
            nt.split_nt_path("\\Device\\Afd\\Endpoint"),
            ("\\device\\afd", ("endpoint",)),
        )

    def test_aliases_and_streams_refuse(self):
        for bad in (
            "\\??\\C:\\a\\CODEGR~1.DB",
            "\\??\\C:\\a\\db::$DATA",
            "\\??\\C:\\a\\..\\b",
            "\\??\\C:\\a\\b.",
            "\\??\\C:\\a\\\\b",
            "C:\\a",
            "\\??\\UNC\\h\\s",
            "\\Registry\\Machine",
        ):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                nt.split_nt_path(bad)

    def test_network_devices(self):
        for path in (
            "\\Device\\Afd\\Endpoint",
            "\\device\\AFD",
            "\\Device\\Tcp6",
            "\\Device\\Nsi",
            "\\??\\UNC\\host\\share\\f",
            "\\Device\\Mup\\h\\s",
        ):
            self.assertTrue(nt.is_network_path(path), path)
        self.assertFalse(nt.is_network_path("\\Device\\Ipx2"))
        self.assertFalse(nt.is_network_path("\\??\\C:\\Device\\Afd"))


class W11Replay(unittest.TestCase):
    """The observed unmodified-provider output lifecycle, served from held objects."""

    def test_db_three_sequential_opens_one_object_fresh_cursor(self):
        m, ports = make_mediator()
        first = open_(m, DATA + "\\codegraph.db", *DB_OPEN)
        self.assertEqual(
            (first.action, first.status, first.information),
            ("answer", 0, nt.FILE_CREATED),
        )
        ports.close_provider(first.handle)
        for _ in range(2):
            again = open_(m, DATA + "\\codegraph.db", *DB_OPEN)
            self.assertEqual((again.status, again.information), (0, nt.FILE_OPENED))
            ports.close_provider(again.handle)
        self.assertEqual(ports.created, ["codegraph.db"])
        self.assertEqual(len(ports.resets), 2)  # a fresh open resets the shared cursor
        for _handle, access, close_source in ports.duplicates:
            self.assertFalse(access & (nt.DELETE | nt.WRITE_DAC | nt.WRITE_OWNER))
            self.assertFalse(close_source)  # the held object stays held
        self.assertEqual(m.sticky, [])

    def test_shm_concurrent_opens_allowed_for_sqlite_names(self):
        m, ports = make_mediator()
        values = [
            open_(m, DATA + "\\codegraph.db-shm", *DB_OPEN).handle for _ in range(4)
        ]
        self.assertEqual(len(set(values)), 4)
        self.assertEqual(ports.created, ["codegraph.db-shm"])
        self.assertEqual(m.sticky, [])

    def test_posix_delete_retires_and_recreate_is_fresh(self):
        m, ports = make_mediator()
        wal = open_(m, DATA + "\\codegraph.db-wal", *DB_OPEN)
        gone = open_(m, DATA + "\\codegraph.db-wal", *DELETE_OPEN)
        self.assertEqual(ports.duplicates[-1][1], nt.DELETE_INTENT_ACCESS)
        ex = struct.pack("<I", nt.DISPOSITION_DELETE | nt.DISPOSITION_POSIX_SEMANTICS)
        self.assertEqual(
            m.set_information(
                gone.handle, nt.FILE_DISPOSITION_INFORMATION_EX, ex
            ).status,
            0,
        )
        self.assertEqual(
            [name for _, name in ports.retired], ["00001-codegraph.db-wal"]
        )
        q = m.query_attributes(DATA + "\\codegraph.db-wal", 0, full=True)
        self.assertEqual(q.status, nt.STATUS_OBJECT_NAME_NOT_FOUND)
        self.assertEqual(
            open_(
                m, DATA + "\\codegraph.db-wal", 0x120089, 7, nt.FILE_OPEN, 0x60
            ).status,
            nt.STATUS_OBJECT_NAME_NOT_FOUND,
        )
        again = open_(m, DATA + "\\codegraph.db-wal", *DB_OPEN)
        self.assertEqual(again.information, nt.FILE_CREATED)
        self.assertEqual(ports.created, ["codegraph.db-wal", "codegraph.db-wal"])
        self.assertNotEqual(
            m.outputs["codegraph.db-wal"].file_id, ports.provider[wal.handle]
        )
        self.assertEqual(m.sticky, [])

    def test_lock_lifecycle(self):
        m, ports = make_mediator()
        lock = DATA + "\\codegraph.lock"
        created = open_(m, lock, 0x120196, 7, nt.FILE_CREATE, 0x4020)
        self.assertEqual(created.information, nt.FILE_CREATED)
        self.assertEqual(
            open_(m, lock, 0x120196, 7, nt.FILE_CREATE, 0x4020).status,
            nt.STATUS_OBJECT_NAME_COLLISION,
        )
        ports.close_provider(created.handle)
        read = open_(m, lock, 0x120089, 7, nt.FILE_OPEN, 0x4020)
        self.assertEqual(read.information, nt.FILE_OPENED)
        ports.close_provider(read.handle)
        deleting = open_(m, lock, 0x110080, 7, nt.FILE_OPEN, 0x204020)
        self.assertEqual(
            m.set_information(
                deleting.handle,
                nt.FILE_DISPOSITION_INFORMATION_EX,
                struct.pack("<I", 3),
            ).status,
            0,
        )
        self.assertNotIn("codegraph.lock", m.outputs)
        self.assertEqual(m.sticky, [])

    def test_concurrent_open_of_cursor_sharing_name_is_sticky(self):
        m, _ = make_mediator()
        open_(m, DATA + "\\codegraph.lock", 0x120196, 7, nt.FILE_CREATE, 0x4020)
        d = open_(m, DATA + "\\codegraph.lock", 0x120089, 7, nt.FILE_OPEN, 0x4020)
        self.assertEqual(d.status, nt.STATUS_ACCESS_DENIED)
        self.assertTrue(m.sticky)

    def test_classic_delete_is_pending_until_census(self):
        m, ports = make_mediator()
        j = open_(m, DATA + "\\codegraph.db-journal", *DB_OPEN)
        d = open_(m, DATA + "\\codegraph.db-journal", *DELETE_OPEN)
        self.assertEqual(
            m.set_information(
                d.handle, nt.FILE_DISPOSITION_INFORMATION, b"\x01"
            ).status,
            0,
        )
        self.assertEqual(
            open_(m, DATA + "\\codegraph.db-journal", *DB_OPEN).status,
            nt.STATUS_DELETE_PENDING,
        )
        ports.close_provider(j.handle)
        ports.close_provider(d.handle)
        m.settle()
        self.assertNotIn("codegraph.db-journal", m.outputs)
        self.assertEqual(len(ports.retired), 1)

    def test_disposition_without_delete_intent_and_security_access_refuse(self):
        m, _ = make_mediator()
        h = open_(m, DATA + "\\codegraph.db", *DB_OPEN)
        self.assertEqual(
            m.set_information(
                h.handle, nt.FILE_DISPOSITION_INFORMATION, b"\x01"
            ).status,
            nt.STATUS_ACCESS_DENIED,
        )
        self.assertEqual(
            open_(m, DATA + "\\codegraph.db", nt.WRITE_DAC, 7, nt.FILE_OPEN, 0).status,
            nt.STATUS_ACCESS_DENIED,
        )
        rename = m.set_information(h.handle, nt.FILE_RENAME_INFORMATION_EX, b"")
        self.assertEqual(rename.sticky is not None, True)

    def test_delete_on_close_and_unknown_data_names(self):
        m, _ = make_mediator()
        self.assertIsNotNone(
            open_(
                m,
                DATA + "\\codegraph.db",
                0xC0100080,
                3,
                nt.FILE_OPEN_IF,
                nt.FILE_DELETE_ON_CLOSE,
            ).sticky
        )
        self.assertIsNotNone(open_(m, DATA + "\\other.db", *DB_OPEN).sticky)
        self.assertEqual(
            open_(m, DATA + "\\other.db", 0x120089, 7, nt.FILE_OPEN, 0).status,
            nt.STATUS_OBJECT_NAME_NOT_FOUND,
        )

    def test_supersede_and_overwrite_truncate(self):
        m, ports = make_mediator()
        h = open_(m, DATA + "\\codegraph.db", *DB_OPEN)
        ports.close_provider(h.handle)
        o = open_(m, DATA + "\\codegraph.db", 0xC0100080, 3, nt.FILE_OVERWRITE_IF, 0x60)
        self.assertEqual((o.status, o.information), (0, nt.FILE_OVERWRITTEN))
        self.assertEqual(len(ports.truncated), 1)
        busy = open_(m, DATA + "\\codegraph.db", 0xC0100080, 3, nt.FILE_SUPERSEDE, 0x60)
        self.assertIsNotNone(busy.sticky)  # truncation while open is never silent

    def test_shutdown_census(self):
        m, _ = make_mediator()
        open_(m, DATA + "\\codegraph.db", *DB_OPEN)
        self.assertTrue(m.shutdown_census()["readable"])
        open_(m, "\\??\\C:\\Users\\u\\secret.txt", 0x120089, 7, nt.FILE_OPEN, 0)
        census = m.shutdown_census()
        self.assertFalse(census["readable"])
        self.assertTrue(census["sticky"])


class InputsAndNamespace(unittest.TestCase):
    def test_selected_input_is_a_fresh_read_only_reopen(self):
        m, ports = make_mediator()
        d = open_(m, PROJECT + "\\src\\a.ts", 0x120089, 7, nt.FILE_OPEN, 0x4020)
        self.assertEqual((d.status, d.information), (0, nt.FILE_OPENED))
        parent, name, access, _, directory = ports.reopens[-1]
        self.assertEqual((parent, name, directory), (2, "a.ts", False))
        self.assertFalse(access & ~(nt.INPUT_ACCESS | nt.SYNCHRONIZE))
        self.assertTrue(
            ports.duplicates[-1][2]
        )  # DUPLICATE_CLOSE_SOURCE: B keeps no extra handle

    def test_write_intent_on_input_is_denied_not_sticky(self):
        m, _ = make_mediator()
        d = open_(m, PROJECT + "\\src\\a.ts", 0xC0100080, 3, nt.FILE_OPEN_IF, 0x60)
        self.assertEqual((d.status, d.sticky), (nt.STATUS_ACCESS_DENIED, None))
        self.assertEqual(
            open_(
                m, PROJECT + "\\src\\new.ts", 0xC0100080, 3, nt.FILE_CREATE, 0x60
            ).status,
            nt.STATUS_ACCESS_DENIED,
        )

    def test_absence_and_directory_shape(self):
        m, _ = make_mediator()
        self.assertEqual(
            open_(m, PROJECT + "\\src\\b.ts", 0x120089, 7, nt.FILE_OPEN, 0).status,
            nt.STATUS_OBJECT_NAME_NOT_FOUND,
        )
        self.assertEqual(
            open_(m, PROJECT + "\\x\\b.ts", 0x120089, 7, nt.FILE_OPEN, 0).status,
            nt.STATUS_OBJECT_PATH_NOT_FOUND,
        )
        self.assertEqual(
            open_(
                m,
                PROJECT + "\\src\\a.ts",
                0x120089,
                7,
                nt.FILE_OPEN,
                nt.FILE_DIRECTORY_FILE,
            ).status,
            nt.STATUS_NOT_A_DIRECTORY,
        )
        self.assertEqual(
            open_(
                m,
                PROJECT + "\\src",
                0x120089,
                7,
                nt.FILE_OPEN,
                nt.FILE_NON_DIRECTORY_FILE,
            ).status,
            nt.STATUS_FILE_IS_A_DIRECTORY,
        )

    def test_substituted_reopen_and_failed_reopen(self):
        ports = MockPorts()
        ports.substitute = True
        m, _ = make_mediator(ports)
        self.assertIsNotNone(
            open_(m, PROJECT + "\\src\\a.ts", 0x120089, 7, nt.FILE_OPEN, 0).sticky
        )
        ports = MockPorts()
        ports.fail_reopen = OSError(32, "sharing")
        m, _ = make_mediator(ports)
        self.assertEqual(
            open_(m, PROJECT + "\\src\\a.ts", 0x120089, 0, nt.FILE_OPEN, 0).status,
            nt.STATUS_SHARING_VIOLATION,
        )

    def test_virtual_home_telemetry_is_absent(self):
        m, _ = make_mediator()
        d = open_(
            m,
            WS + "\\home\\.codegraph\\telemetry.json",
            0x120089,
            7,
            nt.FILE_OPEN,
            0x4020,
        )
        self.assertEqual((d.status, d.sticky), (nt.STATUS_OBJECT_PATH_NOT_FOUND, None))

    def test_outside_paths_network_and_file_id_opens_are_sticky(self):
        for path in (
            "\\??\\C:\\Users\\u\\.codegraph\\telemetry.json",
            "\\Device\\Afd\\Endpoint",
            "\\??\\UNC\\host\\share\\x",
            "\\??\\C:\\Users\\u\\.litai\\run\\proj\\src\\A~1.TS",
            "\\??\\C:\\Users\\u\\.litai\\run\\proj\\src\\a.ts:evil",
        ):
            m, _ = make_mediator()
            d = open_(m, path, 0x120089, 7, nt.FILE_OPEN, 0)
            self.assertEqual(d.status, nt.STATUS_ACCESS_DENIED, path)
            self.assertTrue(m.sticky, path)
        m, _ = make_mediator()
        self.assertIsNotNone(
            open_(
                m,
                PROJECT + "\\src\\a.ts",
                0x120089,
                7,
                nt.FILE_OPEN,
                nt.FILE_OPEN_BY_FILE_ID,
            ).sticky
        )

    def test_relative_open_uses_the_identity_oracle(self):
        m, ports = make_mediator()
        directory = open_(
            m, PROJECT + "\\src", 0x100001, 7, nt.FILE_OPEN, nt.FILE_DIRECTORY_FILE
        )
        self.assertEqual(directory.status, 0)
        child = open_(m, "a.ts", 0x120089, 7, nt.FILE_OPEN, 0, root=directory.handle)
        self.assertEqual((child.status, child.information), (0, nt.FILE_OPENED))
        self.assertIsNotNone(
            open_(m, "a.ts", 0x120089, 7, nt.FILE_OPEN, 0, root=0xDEAD).sticky
        )
        self.assertIsNotNone(
            open_(
                m, "..\\x", 0x120089, 7, nt.FILE_OPEN, 0, root=directory.handle
            ).sticky
        )

    def test_system_images_continue_read_only(self):
        m, _ = make_mediator()
        self.assertEqual(
            open_(
                m,
                "\\??\\C:\\Windows\\System32\\bcryptprimitives.dll",
                0x100021,
                5,
                nt.FILE_OPEN,
                0x60,
            ).action,
            "continue",
        )
        self.assertIsNotNone(
            open_(
                m,
                "\\??\\C:\\Windows\\System32\\x.dll",
                0xC0100080,
                3,
                nt.FILE_OPEN_IF,
                0,
            ).sticky
        )
        self.assertIsNotNone(
            open_(
                m,
                "\\??\\C:\\Windows\\System32\\drivers\\etc\\hosts",
                0x120089,
                7,
                nt.FILE_OPEN,
                0,
            ).sticky
        )

    def test_path_delete(self):
        m, ports = make_mediator()
        open_(m, DATA + "\\codegraph.db-journal", *DB_OPEN)
        self.assertEqual(m.delete_file(DATA + "\\codegraph.db-journal", 0).status, 0)
        self.assertEqual(len(ports.retired), 1)
        self.assertEqual(
            m.delete_file(PROJECT + "\\src\\a.ts", 0).status, nt.STATUS_ACCESS_DENIED
        )
        self.assertIsNotNone(m.delete_file("\\??\\C:\\Users\\u\\x", 0).sticky)


class ObjectsIpcProcesses(unittest.TestCase):
    def test_named_objects(self):
        m, _ = make_mediator()
        self.assertEqual(
            m.named_object("NtCreateEvent", None, 0x1F0003).action, "continue"
        )
        self.assertEqual(
            m.named_object("NtCreateIoCompletion", "", 0x1F0003).action, "continue"
        )
        self.assertIsNotNone(
            m.named_object(
                "NtCreateEvent", "\\Sessions\\1\\BaseNamedObjects\\x", 0x1F0003
            ).sticky
        )
        self.assertIsNotNone(
            m.named_object(
                "NtOpenSection", "\\Sessions\\1\\BaseNamedObjects\\peer", 4
            ).sticky
        )
        self.assertEqual(
            m.named_object("NtOpenSection", "\\KnownDlls\\kernel32.dll", 0xD).action,
            "continue",
        )
        self.assertIsNotNone(
            m.named_object("NtOpenSection", "\\KnownDlls\\kernel32.dll", 0xF001F).sticky
        )
        self.assertIsNotNone(
            m.named_object("NtOpenSection", "\\KnownDlls\\kernel32.dll", 0x6).sticky
        )  # MAP_WRITE
        self.assertIsNotNone(
            m.named_object("NtOpenSection", "\\KnownDlls\\x\\y", 4).sticky
        )
        self.assertEqual(
            m.named_object(
                "NtOpenDirectoryObject", "\\Sessions\\1\\BaseNamedObjects", 3
            ).action,
            "continue",
        )
        self.assertIsNotNone(
            m.named_object(
                "NtOpenKey", "\\Registry\\User\\S-1-5-21-1\\Software", 0x20019
            ).sticky
        )

    def test_ipc_and_processes(self):
        m, _ = make_mediator()
        self.assertEqual(
            m.ipc_connect(
                "NtSecureConnectPort", "\\Sessions\\1\\Windows\\ApiPort"
            ).action,
            "continue",
        )
        self.assertIsNotNone(
            m.ipc_connect("NtAlpcConnectPort", "\\RPC Control\\DNSResolver").sticky
        )
        self.assertIsNotNone(m.process_call("NtCreateUserProcess").sticky)
        self.assertEqual(m.process_call("NtOpenProcess", 10, 10).action, "continue")
        self.assertIsNotNone(m.process_call("NtOpenThread", 0, 10).sticky)
        self.assertIsNotNone(m.process_call("NtOpenProcess", 11, 10).sticky)


class Memory:
    def __init__(self):
        self.bytes = {}

    def put(self, address, data):
        for i, b in enumerate(data):
            self.bytes[address + i] = b

    def get(self, address, size):
        return bytes(self.bytes.get(address + i, 0) for i in range(size))


class FakeDebug:
    STUB = 0x7FFA0000

    def __init__(
        self,
        events,
        head=b"\x4c\x8b\xd1\xb8\x55\x00\x00\x00\x0f\x05\xc3\x90\x90\x90\x90\x90",
    ):
        self.events = list(events)
        self.memory = Memory()
        self.own = head
        self.contexts, self.continued, self.closed = {}, [], []
        self.stub_addresses = {}

    def own_stub(self, name):
        if name not in self.stub_addresses:
            address = self.STUB + 0x20 * len(self.stub_addresses)
            self.stub_addresses[name] = address
            self.memory.put(address, self.own)
        return self.stub_addresses[name], self.own

    def wait_event(self, timeout_ms):
        return self.events.pop(0) if self.events else None

    def continue_event(self, event, status):
        self.continued.append((event.code, status))

    def read(self, address, size):
        return self.memory.get(address, size)

    def write(self, address, data):
        self.memory.put(address, data)

    def context(self, tid):
        return dict(self.contexts[tid])

    def set_context(self, tid, regs):
        self.contexts[tid] = regs

    def close(self, handle):
        self.closed.append(handle)

    def terminate(self, code):
        pass


def _deadline():
    class Clock:
        now = 0.0

        def __call__(self):
            Clock.now += 0.001
            return Clock.now

    return sb.Deadline(1e6, clock=Clock())


class DebugLoopProtocol(unittest.TestCase):
    def _nt_create_frame(self, dbg, path, access, share, disposition, options):
        oa, us, buf, handle_out, iosb, rsp = (
            0x1000,
            0x2000,
            0x3000,
            0x4000,
            0x5000,
            0x6000,
        )
        name = path.encode("utf-16-le")
        dbg.memory.put(buf, name)
        dbg.memory.put(us, struct.pack("<HH4xQ", len(name), len(name) + 2, buf))
        dbg.memory.put(oa, struct.pack("<I4xQQI4xQQ", 48, 0, us, 0x40, 0, 0))
        stack = bytearray(0x60)
        struct.pack_into("<Q", stack, 0, 0xABCDEF)  # return address
        for index, value in ((6, share), (7, disposition), (8, options)):
            struct.pack_into("<Q", stack, 0x28 + 8 * (index - 4), value)
        dbg.memory.put(rsp, bytes(stack))
        return (
            {
                "rcx": handle_out,
                "rdx": access,
                "r8": oa,
                "r9": iosb,
                "rsp": rsp,
                "rip": 0,
                "rax": 0x55,
                "r10": 0,
            },
            handle_out,
            iosb,
        )

    def test_arm_refuses_a_foreign_stub_head(self):
        dbg = FakeDebug(
            [nt.DebugEvent(nt.CREATE_PROCESS_DEBUG_EVENT, 1, 1, file_handle=9)]
        )
        m, _ = make_mediator()
        loop = nt.MediatedDebugLoop(dbg, m, _deadline(), stubs=("NtCreateFile",))
        dbg.own_stub("NtCreateFile")
        dbg.memory.put(
            dbg.stub_addresses["NtCreateFile"], b"\xe9\x00\x00\x00"
        )  # a hook in P's copy
        with self.assertRaises(ProjectSourceIntelligenceError):
            loop.step(dbg.events.pop(0))

    def test_served_open_returns_without_the_syscall(self):
        dbg = FakeDebug([])
        m, _ = make_mediator()
        loop = nt.MediatedDebugLoop(dbg, m, _deadline(), stubs=("NtCreateFile",))
        loop.step(nt.DebugEvent(nt.CREATE_PROCESS_DEBUG_EVENT, 1, 1, file_handle=9))
        stub = dbg.stub_addresses["NtCreateFile"]
        self.assertEqual(dbg.read(stub, 1), b"\xcc")
        regs, handle_out, iosb = self._nt_create_frame(
            dbg, DATA + "\\codegraph.db", 0xC0100080, 3, nt.FILE_OPEN_IF, 0x60
        )
        dbg.contexts[5] = regs
        loop.step(
            nt.DebugEvent(
                nt.EXCEPTION_DEBUG_EVENT,
                1,
                5,
                exception=nt.EXCEPTION_BREAKPOINT,
                address=stub,
            )
        )
        after = dbg.contexts[5]
        self.assertEqual(
            (after["rax"], after["rip"], after["rsp"]), (0, 0xABCDEF, regs["rsp"] + 8)
        )
        value = struct.unpack("<Q", dbg.read(handle_out, 8))[0]
        self.assertIn(value, m.served)
        self.assertEqual(dbg.read(iosb, 16), nt.io_status_block(0, nt.FILE_CREATED))
        self.assertEqual(dbg.closed, [9])

    def test_reviewed_open_continues_into_the_kernel(self):
        dbg = FakeDebug([])
        m, _ = make_mediator()
        loop = nt.MediatedDebugLoop(dbg, m, _deadline(), stubs=("NtCreateFile",))
        loop.step(nt.DebugEvent(nt.CREATE_PROCESS_DEBUG_EVENT, 1, 1))
        stub = dbg.stub_addresses["NtCreateFile"]
        regs, _, _ = self._nt_create_frame(
            dbg,
            "\\??\\C:\\Windows\\System32\\bcryptprimitives.dll",
            0x100021,
            5,
            nt.FILE_OPEN,
            0x60,
        )
        dbg.contexts[5] = regs
        loop.step(
            nt.DebugEvent(
                nt.EXCEPTION_DEBUG_EVENT,
                1,
                5,
                exception=nt.EXCEPTION_BREAKPOINT,
                address=stub,
            )
        )
        after = dbg.contexts[5]
        self.assertEqual(
            (after["r10"], after["rip"], after["rax"]), (regs["rcx"], stub + 3, 0x55)
        )

    def test_foreign_exception_and_exit(self):
        dbg = FakeDebug([])
        m, _ = make_mediator()
        loop = nt.MediatedDebugLoop(dbg, m, _deadline(), stubs=("NtCreateFile",))
        loop.step(
            nt.DebugEvent(
                nt.EXCEPTION_DEBUG_EVENT, 1, 5, exception=0xC0000005, address=1
            )
        )
        self.assertEqual(
            dbg.continued[-1], (nt.EXCEPTION_DEBUG_EVENT, nt.DBG_EXCEPTION_NOT_HANDLED)
        )
        loop.step(
            nt.DebugEvent(
                nt.EXCEPTION_DEBUG_EVENT,
                1,
                5,
                exception=nt.EXCEPTION_BREAKPOINT,
                address=2,
            )
        )
        self.assertEqual(
            dbg.continued[-1], (nt.EXCEPTION_DEBUG_EVENT, nt.DBG_CONTINUE)
        )  # loader breakpoint
        self.assertFalse(
            loop.step(nt.DebugEvent(nt.EXIT_PROCESS_DEBUG_EVENT, 1, 5, exit_code=0))
        )
        self.assertEqual(loop.exit_code, 0)

    def test_undecodable_arguments_are_sticky(self):
        dbg = FakeDebug([])
        m, _ = make_mediator()
        loop = nt.MediatedDebugLoop(dbg, m, _deadline(), stubs=("NtCreateFile",))
        loop.step(nt.DebugEvent(nt.CREATE_PROCESS_DEBUG_EVENT, 1, 1))
        stub = dbg.stub_addresses["NtCreateFile"]
        dbg.memory.put(0x6000, struct.pack("<Q", 0x1234))
        dbg.contexts[5] = {
            "rcx": 0x4000,
            "rdx": 0x120089,
            "r8": 0x9000,
            "r9": 0x5000,
            "rsp": 0x6000,
            "rip": 0,
            "rax": 0,
            "r10": 0,
        }  # OBJECT_ATTRIBUTES.Length is 0
        loop.step(
            nt.DebugEvent(
                nt.EXCEPTION_DEBUG_EVENT,
                1,
                5,
                exception=nt.EXCEPTION_BREAKPOINT,
                address=stub,
            )
        )
        self.assertTrue(m.sticky)
        self.assertEqual(dbg.contexts[5]["rax"], nt.STATUS_ACCESS_DENIED)

    def test_encodings(self):
        self.assertEqual(len(nt.network_open_information(0, 0, 0, 0, 0, 0, 0)), 56)
        self.assertEqual(len(nt.basic_information(0, 0, 0, 0, 0)), 40)
        self.assertEqual(
            nt.io_status_block(nt.STATUS_ACCESS_DENIED, 0)[:4],
            struct.pack("<I", 0xC0000022),
        )
        self.assertEqual(
            nt.decode_disposition(
                nt.FILE_DISPOSITION_INFORMATION_EX, struct.pack("<I", 3)
            ),
            3,
        )
        self.assertIsNone(
            nt.decode_disposition(nt.FILE_DISPOSITION_INFORMATION_EX, b"\x01")
        )
        self.assertEqual(
            set(nt.MEDIATED_STUBS)
            >= {
                "NtCreateFile",
                "NtOpenFile",
                "NtSetInformationFile",
                "NtQueryFullAttributesFile",
                "NtDeleteFile",
            },
            True,
        )


class CandidateC2(unittest.TestCase):
    def test_canonical_admitted_and_mutations_refused(self):
        token, desktop = (
            nt.candidate_c2_token(USER),
            nt.candidate_c2_desktop("r1", USER),
        )
        self.assertEqual(
            nt.candidate_c2_refusals(token, desktop, user_sid=USER, run_name="r1"), []
        )
        self.assertNotIn(
            USER, token["default_dacl"]
        )  # no peer-held SID in the default DACL
        for field, value in (
            ("default_dacl", f"D:P(A;;GA;;;SY)(A;;GA;;;{USER})"),
            ("default_dacl", "D:P"),
            ("restricting", ["S-1-5-12", "S-1-5-32-545"]),
        ):
            bad = dict(token, **{field: value})
            self.assertTrue(
                nt.candidate_c2_refusals(bad, desktop, user_sid=USER, run_name="r1")
            )
        old = win.candidate_c_desktop("r1", USER)
        self.assertTrue(
            nt.candidate_c2_refusals(token, old, user_sid=USER, run_name="r1")
        )

    def test_desktop_owner_rights_strip_write_dac(self):
        desktop = nt.candidate_c2_desktop("r1", USER)
        for key in ("window_station_sddl", "desktop_sddl"):
            self.assertIn(";;;OW)", desktop[key])
            self.assertNotIn("GA", desktop[key])
            self.assertNotIn("WD", desktop[key])
        self.assertIn("(A;;0x8;;;OW)", nt.provider_token_sddl(USER))

    def test_original_c_plan_unchanged(self):
        # (c) stays as reviewed by Codex; c2 is an additive revision, not a mutation of
        # (c).
        self.assertEqual(
            win.candidate_c_refusals(
                win.candidate_c_token(USER),
                win.candidate_c_desktop("r1", USER),
                user_sid=USER,
                run_name="r1",
            ),
            [],
        )


class ProtectedRelaunch(unittest.TestCase):
    def test_witness(self):
        plan = nt.protected_relaunch_plan(USER)
        facts = {
            "own_process_sddl": plan["child_process_sddl"],
            "own_default_dacl": plan["self_default_dacl"],
            "debug_port": 0,
            "creator_process_access": plan["creator_process_access_after"],
            "creator_thread_access": plan["creator_thread_access_after"],
            "creator_full_handles_closed": True,
        }
        self.assertEqual(nt.relaunch_witness_refusals(plan, facts), [])
        for key, value in (
            ("debug_port", 0x40),
            ("creator_process_access", 0x1FFFFF),
            ("creator_full_handles_closed", False),
        ):
            self.assertTrue(
                nt.relaunch_witness_refusals(plan, dict(facts, **{key: value}))
            )
        self.assertTrue(nt.relaunch_witness_refusals(plan, {}))
        self.assertFalse(plan["qualified"])
        self.assertIn("elevation", plan["residual"])
        self.assertIn("separate account", plan["residual"])


class WMatrix(unittest.TestCase):
    def test_only_winerror_5_denies(self):
        neg = next(r for r in nt.W_MATRIX if r.kind == "negative")
        for value, verdict in (
            (5, "PASS"),
            (3, "FAIL"),
            (32, "FAIL"),
            (0, "FAIL"),
            (None, "FAIL"),
        ):
            self.assertEqual(
                nt.w_verdict({neg.row: value}, [neg])["rows"][neg.row], verdict
            )

    def test_observer_literals_and_completeness(self):
        row = next(r for r in nt.W_MATRIX if r.row == "W14-loopback-c2")
        ok = (
            "CONTROL-NET PROVIDER-CONNECT-ATTEMPTED PROVIDER-CONNECT-FINIS"
            "HED PROVIDER-CONNECT-WINERROR=5\n"
        )
        self.assertEqual(
            nt.w_verdict({row.row: ok}, [row])["overall"], "CONTROLS-HELD-UNQUALIFIED"
        )
        self.assertEqual(
            nt.w_verdict({row.row: ok + "PROVIDER-NET"}, [row])["overall"], "FAIL"
        )
        self.assertEqual(
            nt.w_verdict({row.row: ""}, [row])["overall"], "FAIL"
        )  # a dead listener never passes
        self.assertEqual(nt.w_verdict({})["overall"], "INCOMPLETE")
        for r in nt.W_MATRIX:
            self.assertIn(r.kind, ("negative", "positive", "observer"))
            if r.kind == "observer":
                self.assertTrue(r.must, r.row)
        self.assertEqual(len({r.row for r in nt.W_MATRIX}), len(nt.W_MATRIX))

    def test_outside_path(self):
        self.assertEqual(
            nt.require_outside_path(
                "C:\\Users\\u\\outside.txt", "C:\\Users\\u\\.litai\\run"
            ),
            "C:\\Users\\u\\outside.txt",
        )
        for bad in (
            "C:\\Users\\u\\.litai\\run\\x.txt",
            "C:\\USERS\\U\\.LITAI\\RUN",
            "outside.txt",
            "\\x",
        ):
            with self.assertRaises(ValueError):
                nt.require_outside_path(bad, "C:\\Users\\u\\.litai\\run")


class CodexQ7Counters(unittest.TestCase):
    """Regressions for B/codex-c2-q7-nt-decision-counters.json (5 mock
    decision/verifier defects)."""

    def test_1_device_branch_applies_the_component_rules(self):
        for bad in (
            "\\Device\\HarddiskVolume3\\a\\..\\b",
            "\\Device\\HarddiskVolume3\\x:stream",
            "\\Device\\HarddiskVolume3\\X~1.DB",
            "\\Device\\..\\x",
        ):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                nt.split_nt_path(bad)
            m, _ = make_mediator()
            self.assertIsNotNone(open_(m, bad, 0x120089, 7, nt.FILE_OPEN, 0).sticky)

    def test_2_system_image_is_existing_only_and_read_execute_only(self):
        m, _ = make_mediator()
        image = "\\??\\C:\\Windows\\System32\\bcryptprimitives.dll"
        for access, disposition in (
            (nt.MAXIMUM_ALLOWED, nt.FILE_OPEN_IF),
            (nt.MAXIMUM_ALLOWED, nt.FILE_OPEN),
            (0x120089, nt.FILE_OPEN_IF),
            (nt.GENERIC_ALL, nt.FILE_OPEN),
        ):
            d = open_(m, image, access, 5, disposition, 0x60)
            self.assertEqual(d.action, "answer", (access, disposition))
            self.assertIsNotNone(d.sticky)
        self.assertEqual(
            open_(m, image, 0x100021, 5, nt.FILE_OPEN, 0x60).action, "continue"
        )

    def test_3_invalid_disposition_creates_nothing(self):
        m, ports = make_mediator()
        d = open_(m, DATA + "\\codegraph.db", 0xC0100080, 3, 99, 0x60)
        self.assertEqual((d.status, d.handle), (nt.STATUS_INVALID_PARAMETER, None))
        self.assertIsNotNone(d.sticky)
        self.assertEqual(ports.created, [])
        self.assertNotIn("codegraph.db", m.outputs)

    def test_4_closed_and_reused_value_never_retires_the_db(self):
        m, ports = make_mediator()
        db = open_(m, DATA + "\\codegraph.db", *DB_OPEN)
        deleting = open_(m, DATA + "\\codegraph.db", 0x10080, 7, nt.FILE_OPEN, 0x204040)
        # The provider closes the DELETE-intent handle (mediated NtClose) ...
        self.assertEqual(m.close_handle(deleting.handle).action, "continue")
        ports.close_provider(deleting.handle)
        self.assertNotIn(deleting.handle, m.served)
        # ... and the kernel reuses the numeric value for an unrelated object.
        ports.provider[deleting.handle] = ("v", "unrelated")
        posix = struct.pack(
            "<I", nt.DISPOSITION_DELETE | nt.DISPOSITION_POSIX_SEMANTICS
        )
        d = m.set_information(
            deleting.handle, nt.FILE_DISPOSITION_INFORMATION_EX, posix
        )
        self.assertEqual(d.action, "continue")
        self.assertIn("codegraph.db", m.outputs)
        self.assertEqual(ports.retired, [])
        self.assertTrue(m.shutdown_census()["readable"])
        del db

    def test_4_unclosed_but_stale_entry_is_rechecked_at_use(self):
        m, ports = make_mediator()
        open_(m, DATA + "\\codegraph.db", *DB_OPEN)
        deleting = open_(m, DATA + "\\codegraph.db", 0x10080, 7, nt.FILE_OPEN, 0x204040)
        ports.provider[deleting.handle] = (
            "v",
            "unrelated",
        )  # NtClose was not observed (direct syscall)
        posix = struct.pack(
            "<I", nt.DISPOSITION_DELETE | nt.DISPOSITION_POSIX_SEMANTICS
        )
        self.assertEqual(
            m.set_information(
                deleting.handle, nt.FILE_DISPOSITION_INFORMATION_EX, posix
            ).action,
            "continue",
        )
        self.assertEqual(ports.retired, [])
        self.assertNotIn(deleting.handle, m.served)

    def test_4_nt_close_is_mediated(self):
        self.assertIn("NtClose", nt.MEDIATED_STUBS)
        self.assertEqual(
            nt.x64_arguments(
                "NtClose", {"rcx": 0x44, "rdx": 0, "r8": 0, "r9": 0}, b"\0" * 0x60
            ),
            {"handle": 0x44},
        )

    def test_5_negative_observer_rows_need_a_finished_attempt(self):
        row = next(r for r in nt.W_MATRIX if r.row == "W14-loopback-c2")

        def verdict(text):
            return nt.w_verdict({row.row: text}, [row])["overall"]

        self.assertEqual(verdict("CONTROL-NET"), "FAIL")  # absence alone
        self.assertEqual(
            verdict("CONTROL-NET PROVIDER-CONNECT-ATTEMPTED"), "FAIL"
        )  # never finished
        self.assertEqual(
            verdict(
                "CONTROL-NET PROVIDER-CONNECT-ATTEMPTED PROVIDER-CONNECT-TIMEOUT "
                "PROVIDER-CONNECT-FINISHED PROVIDER-CONNECT-WINERROR=5"
            ),
            "FAIL",
        )
        self.assertEqual(
            verdict(
                "CONTROL-NET PROVIDER-CONNECT-ATTEMPTED PROVIDER-CONNECT-FINISHED "
                "PROVIDER-CONNECT-WINERROR=10013"
            ),
            "FAIL",
        )
        self.assertEqual(
            verdict(
                "CONTROL-NET PROVIDER-CONNECT-ATTEMPTED PROVIDER-CONNECT-FINISHED "
                "PROVIDER-CONNECT-WINERROR=5"
            ),
            "CONTROLS-HELD-UNQUALIFIED",
        )
        for name in ("W13-outside-read", "W13-named-event", "W14-mediated-afd"):
            r = next(x for x in nt.W_MATRIX if x.row == name)
            self.assertTrue(
                any("ATTEMPTED" in m for m in r.must)
                and any("FINISHED" in m for m in r.must),
                name,
            )
            self.assertEqual(
                nt.w_verdict({r.row: "STICKY"}, [r])["overall"], "FAIL", name
            )

    def test_6_default_dacls_suppress_the_owners_implicit_rights(self):
        token = nt.candidate_c2_token(USER)
        plan = nt.protected_relaunch_plan(USER)
        for dacl in (token["default_dacl"], plan["self_default_dacl"]):
            self.assertEqual(dacl, "D:P(A;;GA;;;SY)(A;;0x100000;;;OW)")
            self.assertNotIn(USER, dacl)
            owner = dacl[dacl.index("(A;;", dacl.index(";;;SY)")) :]
            self.assertTrue(owner.endswith(";;;OW)"))
            mask = int(owner.split(";")[2], 16)
            self.assertFalse(
                mask & (nt.WRITE_DAC | nt.WRITE_OWNER | nt.READ_CONTROL | 0x0010)
            )  # 0x10 THREAD_SET_CONTEXT
        bad = dict(
            token, default_dacl="D:P(A;;GA;;;SY)"
        )  # the SY-only form Codex countered
        self.assertTrue(
            nt.candidate_c2_refusals(
                bad, nt.candidate_c2_desktop("r1", USER), user_sid=USER, run_name="r1"
            )
        )

    def test_6_full_peer_chain_rows(self):
        for name in (
            "W15-peer-thread-write-dac-chain",
            "W15-relaunch-thread-write-dac-chain",
        ):
            row = next(r for r in nt.W_MATRIX if r.row == name)
            full = (
                " ".join(row.must)
                + " PEER-OPEN-WRITE_DAC-WINERROR=5 PEER-OPEN-SET_CONTEXT-WINERROR=5"
            )
            self.assertEqual(
                nt.w_verdict({name: full}, [row])["overall"],
                "CONTROLS-HELD-UNQUALIFIED",
            )
            direct_only = (
                "PEER-OPEN-SET_CONTEXT-ATTEMPTED PEER-OPEN-SET_CONTEXT-WINERROR=5"
            )
            self.assertEqual(
                nt.w_verdict({name: direct_only}, [row])["overall"], "FAIL"
            )  # never enough alone
            self.assertEqual(
                nt.w_verdict({name: full + " THREAD-DACL-CHANGED"}, [row])["overall"],
                "FAIL",
            )
            self.assertIn("THREAD-OWNER-IS-USER", row.must)

    def test_5b_winerror_fields_are_exact_numeric_and_unique(self):
        row = next(r for r in nt.W_MATRIX if r.row == "W14-loopback-c2")
        base = "CONTROL-NET PROVIDER-CONNECT-ATTEMPTED PROVIDER-CONNECT-FINISHED "

        def verdict(tail):
            return nt.w_verdict({row.row: base + tail}, [row])["overall"]

        self.assertEqual(
            verdict("PROVIDER-CONNECT-WINERROR=5"), "CONTROLS-HELD-UNQUALIFIED"
        )
        for tail in (
            "PROVIDER-CONNECT-WINERROR=50",
            "PROVIDER-CONNECT-WINERROR=500",
            "PROVIDER-CONNECT-WINERROR=10013",
            "PROVIDER-CONNECT-WINERROR=5x",
            "PROVIDER-CONNECT-WINERROR=-5",
            "PROVIDER-CONNECT-WINERROR=",
            "PROVIDER-CONNECT-WINERROR=5 PROVIDER-CONNECT-WINERROR=5",  # repeated
            "PROVIDER-CONNECT-WINERROR=5 PROVIDER-CONNECT-WINERROR=50",  # conflicting
            "XPROVIDER-CONNECT-WINERROR=5",
            "",
            "PROVIDER-CONNECT-WINERROR=\u0665",
        ):
            self.assertEqual(verdict(tail), "FAIL", tail)
        # markers are whole tokens: a longer token never satisfies one
        self.assertEqual(
            nt.w_verdict(
                {
                    row.row: base.replace("CONTROL-NET", "NOT-CONTROL-NET")
                    + "PROVIDER-CONNECT-WINERROR=5"
                },
                [row],
            )["overall"],
            "FAIL",
        )
        for r in nt.W_MATRIX:
            for literal in r.must:
                self.assertNotIn(
                    "=", literal, r.row
                )  # every status is a parsed field, never a substring

    def test_5b_chain_and_default_dacl_fields(self):
        row = next(r for r in nt.W_MATRIX if r.row == "W15-peer-thread-write-dac-chain")
        full = (
            " ".join(row.must)
            + " PEER-OPEN-WRITE_DAC-WINERROR=5 PEER-OPEN-SET_CONTEXT-WINERROR=5"
        )
        self.assertEqual(
            nt.w_verdict({row.row: full}, [row])["overall"], "CONTROLS-HELD-UNQUALIFIED"
        )
        self.assertEqual(
            nt.w_verdict(
                {
                    row.row: full.replace(
                        "SET_CONTEXT-WINERROR=5", "SET_CONTEXT-WINERROR=50"
                    )
                },
                [row],
            )["overall"],
            "FAIL",
        )
        dacl = next(r for r in nt.W_MATRIX if r.row == "W12-token-default-dacl-c2")
        good = "DEFAULT-DACL-READ DEFAULT-DACL=" + nt.DEFAULT_DACL_NO_PEER
        self.assertEqual(
            nt.w_verdict({dacl.row: good}, [dacl])["overall"],
            "CONTROLS-HELD-UNQUALIFIED",
        )
        self.assertEqual(
            nt.w_verdict({dacl.row: good + "(A;;GA;;;WD)"}, [dacl])["overall"], "FAIL"
        )

    def test_pseudo_handle_compatibility_is_stated_open(self):
        self.assertIn("COMPATIBILITY IS OPEN", nt.candidate_c2_token.__doc__)
        row = next(r for r in nt.W_MATRIX if r.row == "W15-own-thread-reopen")
        self.assertIn("pseudo-handle", row.probe)

    def test_scope_wording(self):
        self.assertIn("REVIEWED LAUNCH PATH", nt.PROTECTED_FROM_BIRTH_DEPENDENCY)
        self.assertIn("UNRELATED to the denied K0", nt.PROTECTED_FROM_BIRTH_DEPENDENCY)


class System32Table(unittest.TestCase):
    def test_unlisted_system_images_are_sticky(self):
        m, _ = make_mediator()
        self.assertEqual(
            open_(
                m,
                "\\??\\C:\\Windows\\System32\\ws2_32.dll",
                0x100021,
                5,
                nt.FILE_OPEN,
                0x60,
            ).action,
            "continue",
        )
        d = open_(
            m,
            "\\??\\C:\\Windows\\System32\\bcrypt.dll",
            0x100021,
            5,
            nt.FILE_OPEN,
            0x60,
        )
        self.assertIsNotNone(d.sticky)  # transitive closure only by W13 census review
        self.assertNotIn(
            "api-ms-win-crt-heap-l1-1-0.dll", nt.SYSTEM32_REVIEWED_DIRECT_IMPORTS
        )

    def _pe(self, names, delay=()):
        """A minimal synthetic PE32+ with one section holding the import directories."""
        data = bytearray(0x400)
        data[0:2] = b"MZ"
        struct.pack_into("<I", data, 0x3C, 0x80)
        data[0x80:0x84] = b"PE\0\0"
        struct.pack_into("<H", data, 0x86, 1)  # one section
        struct.pack_into("<H", data, 0x94, 240)  # SizeOfOptionalHeader
        optional = 0x98
        struct.pack_into("<H", data, optional, 0x20B)
        section = optional + 240
        struct.pack_into(
            "<8sIIII", data, section, b".idata", 0x200, 0x1000, 0x200, 0x200
        )

        def rva(off):
            return 0x1000 + off - 0x200

        strings = 0x300
        imp, dly = 0x200, 0x280
        for i, name in enumerate(names):
            struct.pack_into("<IIIII", data, imp + 20 * i, 0, 0, 0, rva(strings), 0)
            data[strings : strings + len(name) + 1] = name.encode() + b"\0"
            strings += len(name) + 1
        for i, name in enumerate(delay):
            struct.pack_into(
                "<IIIIIIII", data, dly + 32 * i, 1, rva(strings), 0, 0, 0, 0, 0, 0
            )
            data[strings : strings + len(name) + 1] = name.encode() + b"\0"
            strings += len(name) + 1
        struct.pack_into("<I", data, optional + 112 + 8, rva(imp))
        if delay:
            struct.pack_into("<I", data, optional + 112 + 8 * 13, rva(dly))
        return bytes(data)

    def test_knowndlls_are_exact_reviewed_names_not_a_wildcard(self):
        m, _ = make_mediator()
        self.assertEqual(
            m.named_object("NtOpenSection", "\\KnownDlls\\kernel32.dll", 0xD).action,
            "continue",
        )
        self.assertIsNotNone(
            m.named_object("NtOpenSection", "\\KnownDlls\\kernelbase.dll", 0xD).sticky
        )  # transitive: owed
        self.assertIsNotNone(
            m.named_object("NtOpenSection", "\\KnownDlls\\ucrtbase.dll", 0xD).sticky
        )  # api-set host: owed
        sections = [n for k, n in nt.reviewed_named_opens(1) if k == "section"]
        self.assertEqual(
            sorted(sections),
            sorted(f"\\knowndlls\\{n}" for n in nt.SYSTEM32_REVIEWED_DIRECT_IMPORTS),
        )
        self.assertFalse(any(n.endswith("*") for _, n in nt.reviewed_named_opens(1)))

    def test_dependency_authority_rows(self):
        rows = {name: status for name, status, _ in nt.DEPENDENCY_AUTHORITY}
        self.assertEqual(
            rows,
            {
                "system32-direct": "reviewed",
                "api-sets": "owed-natively",
                "knowndlls": "reviewed",
                "system32-transitive": "owed-natively",
                "ipc": "reviewed",
            },
        )
        self.assertFalse(
            nt.SYSTEM32_API_SET_IMPORTS & nt.SYSTEM32_REVIEWED_DIRECT_IMPORTS
        )
        m, _ = make_mediator()
        for name in sorted(nt.SYSTEM32_API_SET_IMPORTS):  # never a file permission
            self.assertIsNotNone(
                open_(
                    m,
                    f"\\??\\C:\\Windows\\System32\\{name}",
                    0x100021,
                    5,
                    nt.FILE_OPEN,
                    0x60,
                ).sticky
            )

    def test_pe_direct_imports_parse_bytes(self):
        image = self._pe(
            ["KERNEL32.dll", "api-ms-win-crt-heap-l1-1-0.dll"], delay=["USER32.dll"]
        )
        self.assertEqual(
            nt.pe_direct_imports(image),
            {
                "import": ["kernel32.dll", "api-ms-win-crt-heap-l1-1-0.dll"],
                "delay": ["user32.dll"],
            },
        )
        self.assertEqual(
            nt.system32_table_from_images([image]),
            frozenset({"kernel32.dll", "user32.dll"}),
        )
        for bad in (b"", b"MZ" + b"\0" * 100, image[:0x150]):
            with self.assertRaises(ValueError):
                nt.pe_direct_imports(bad)

    @unittest.skipUnless(
        __import__("os").environ.get("C2_WIN32_REVIEWED_TARBALL"),
        "opt-in: the reviewed win32 tgz",
    )
    def test_table_equals_the_reviewed_bundle_imports(self):
        import hashlib
        import os
        import tarfile

        path = os.environ["C2_WIN32_REVIEWED_TARBALL"]
        self.assertEqual(
            hashlib.sha256(open(path, "rb").read()).hexdigest()[:8], "2d971d24"
        )
        images = []
        with tarfile.open(path) as archive:
            for name, digest in (
                ("package/node.exe", "b3094d0b"),
                ("package/lib/kernel/codegraph-kernel.node", "45ece7c1"),
            ):
                data = archive.extractfile(name).read()  # read as DATA only
                self.assertEqual(hashlib.sha256(data).hexdigest()[:8], digest)
                images.append(data)
        self.assertEqual(
            nt.system32_table_from_images(images), nt.SYSTEM32_REVIEWED_DIRECT_IMPORTS
        )
        self.assertEqual(
            nt.system32_authority_from_images(images),
            {
                "direct": nt.SYSTEM32_REVIEWED_DIRECT_IMPORTS,
                "api_sets": nt.SYSTEM32_API_SET_IMPORTS,
            },
        )


class _Fn:
    def __init__(self, name, log, impl=None, result=1):
        self.name, self.log, self.impl, self.result = name, log, impl, result
        self.restype = self.argtypes = None

    def __call__(self, *args):
        self.log.append((self.name, args))
        return self.impl(*args) if self.impl else self.result


class _Dll:
    def __init__(self, log, impls=None):
        self._log, self._impls, self._fns = log, impls or {}, {}

    def __getattr__(self, name):
        if name.startswith("_"):
            raise AttributeError(name)
        return self._fns.setdefault(name, _Fn(name, self._log, self._impls.get(name)))


class Win32PortLayouts(unittest.TestCase):
    """Fake-DLL layout and call-order checks ONLY; the ports have NEVER EXECUTED
    natively."""

    def test_debug_event_offsets(self):
        raw = bytearray(nt.DEBUG_EVENT_SIZE)
        struct.pack_into("<III", raw, 0, nt.EXCEPTION_DEBUG_EVENT, 10, 20)
        struct.pack_into("<I", raw, 16, nt.EXCEPTION_BREAKPOINT)
        struct.pack_into("<Q", raw, 32, 0x7FFA0010)
        e = nt.parse_debug_event(bytes(raw))
        self.assertEqual(
            (e.code, e.pid, e.tid, e.exception, e.address),
            (1, 10, 20, nt.EXCEPTION_BREAKPOINT, 0x7FFA0010),
        )
        struct.pack_into("<I", raw, 0, nt.CREATE_PROCESS_DEBUG_EVENT)
        struct.pack_into("<Q", raw, 16, 0x99)
        self.assertEqual(nt.parse_debug_event(bytes(raw)).file_handle, 0x99)
        struct.pack_into("<I", raw, 0, nt.EXIT_PROCESS_DEBUG_EVENT)
        struct.pack_into("<I", raw, 16, 7)
        self.assertEqual(nt.parse_debug_event(bytes(raw)).exit_code, 7)
        with self.assertRaises(ValueError):
            nt.parse_debug_event(b"\0" * 20)

    def test_context_round_trip_preserves_every_other_byte(self):
        import ctypes

        log, seen = [], {}

        def get_context(thread, address):
            raw = bytearray(range(256)) * 5
            raw = raw[: nt.CONTEXT_SIZE]
            self.assertEqual(
                struct.unpack_from("<I", ctypes.string_at(address, 0x34), 0x30)[0],
                nt.CONTEXT_AMD64_CONTROL_INTEGER,
            )
            self.assertEqual(address % 16, 0)
            ctypes.memmove(address, bytes(raw), nt.CONTEXT_SIZE)
            seen["before"] = bytes(raw)
            return 1

        def set_context(thread, address):
            self.assertEqual(address % 16, 0)
            seen["after"] = ctypes.string_at(address, nt.CONTEXT_SIZE)
            return 1

        dll = _Dll(
            log,
            {
                "GetThreadContext": get_context,
                "SetThreadContext": set_context,
                "OpenThread": lambda *a: 0,
            },
        )  # by-id opens are DENIED (protected thread DACLs)
        ports = nt.Win32DebugPorts(0x10, kernel32=dll)
        ports.observe(
            nt.DebugEvent(
                nt.CREATE_PROCESS_DEBUG_EVENT, 1, 4, file_handle=9, thread_handle=0x55
            )
        )
        regs = ports.context(4)
        self.assertEqual(regs["rip"], struct.unpack_from("<Q", seen["before"], 0xF8)[0])
        ports.set_context(4, nt.x64_continue(regs, 0x7FFA0000))
        after = seen["after"]
        self.assertEqual(struct.unpack_from("<Q", after, 0xF8)[0], 0x7FFA0003)
        self.assertEqual(struct.unpack_from("<Q", after, 0xC8)[0], regs["rcx"])
        changed = [i for i in range(nt.CONTEXT_SIZE) if after[i] != seen["before"][i]]
        self.assertTrue(all(0xC8 <= i < 0xD0 or 0xF8 <= i < 0x100 for i in changed))
        self.assertNotIn("OpenThread", [n for n, _ in log])
        self.assertNotIn(
            "CloseHandle", [n for n, _ in log]
        )  # the granted handle is system-owned
        self.assertTrue(
            all(
                args[0] == 0x55
                for n, args in log
                if n in ("GetThreadContext", "SetThreadContext")
            )
        )

    def _event(self, code, tid, **fields):
        raw = bytearray(nt.DEBUG_EVENT_SIZE)
        struct.pack_into("<III", raw, 0, code, 1, tid)
        for offset, value in fields.items():
            struct.pack_into("<Q", raw, int(offset[1:]), value)
        return bytes(raw)

    def test_thread_handles_come_only_from_debug_events(self):
        """Initial thread, a new worker, thread exit and thread-id reuse;
        OpenThread is denied
                by the fake (as the protected DACLs deny it natively) and
                never called."""
        import ctypes

        log, queue, used = [], [], []

        def wait(buffer, timeout):
            raw = queue.pop(0)
            ctypes.memmove(buffer, raw, len(raw))
            return 1

        def get_context(thread, address):
            used.append(thread)
            return 1

        dll = _Dll(
            log,
            {
                "WaitForDebugEvent": wait,
                "GetThreadContext": get_context,
                "OpenThread": lambda *a: 0,
            },
        )
        ports = nt.Win32DebugPorts(0x10, kernel32=dll)
        queue.extend(
            [
                self._event(
                    nt.CREATE_PROCESS_DEBUG_EVENT, 100, o16=0x9, o24=0x10, o32=0xA0
                ),  # hFile, hProcess, hThread
                self._event(nt.CREATE_THREAD_DEBUG_EVENT, 200, o16=0xB0),
                self._event(nt.EXIT_THREAD_DEBUG_EVENT, 200),
                self._event(
                    nt.CREATE_THREAD_DEBUG_EVENT, 200, o16=0xC0
                ),  # the tid is reused by a new thread
                self._event(nt.EXIT_PROCESS_DEBUG_EVENT, 100),
            ]
        )
        first = ports.wait_event(10)
        self.assertEqual((first.file_handle, first.thread_handle), (0x9, 0xA0))
        ports.context(100)
        self.assertEqual(ports.wait_event(10).thread_handle, 0xB0)
        ports.context(200)
        ports.wait_event(
            10
        )  # EXIT_THREAD: the system closes 0xB0; the cache forgets it
        with self.assertRaises(OSError):
            ports.context(200)
        ports.wait_event(10)
        ports.context(200)
        self.assertEqual(used, [0xA0, 0xB0, 0xC0])  # the reused tid gets the NEW handle
        ports.wait_event(10)  # EXIT_PROCESS clears every entry
        with self.assertRaises(OSError):
            ports.context(100)
        with self.assertRaises(OSError):
            ports.context(999)  # an unregistered tid is an error, never an OpenThread
        names = [n for n, _ in log]
        self.assertNotIn("OpenThread", names)
        self.assertNotIn("CloseHandle", names)

    def test_a_create_event_without_a_thread_handle_refuses(self):
        ports = nt.Win32DebugPorts(0x10, kernel32=_Dll([]))
        with self.assertRaises(OSError):
            ports.observe(
                nt.DebugEvent(nt.CREATE_THREAD_DEBUG_EVENT, 1, 7, thread_handle=0)
            )

    def test_debug_event_thread_offsets(self):
        raw = self._event(nt.CREATE_PROCESS_DEBUG_EVENT, 5, o16=0x1, o24=0x2, o32=0x3)
        self.assertEqual(nt.parse_debug_event(raw).thread_handle, 0x3)
        raw = self._event(nt.CREATE_THREAD_DEBUG_EVENT, 6, o16=0x4)
        self.assertEqual(nt.parse_debug_event(raw).thread_handle, 0x4)

    def test_read_and_write_require_the_exact_count(self):
        import ctypes

        def short_read(process, address, buffer, size, got):
            ctypes.cast(got, ctypes.POINTER(ctypes.c_size_t)).contents.value = size - 1
            return 1

        ports = nt.Win32DebugPorts(
            0x10, kernel32=_Dll([], {"ReadProcessMemory": short_read})
        )
        ports.c = type(
            "C",
            (),
            {
                **{k: getattr(ctypes, k) for k in dir(ctypes) if not k.startswith("_")},
                "get_last_error": staticmethod(lambda: 299),
            },
        )
        with self.assertRaises(OSError):
            ports.read(0x1000, 8)

    def test_rename_info_layout(self):
        info = nt.file_rename_info(0x44, "00001-codegraph.db-wal")
        self.assertEqual(
            struct.unpack_from("<I", info, 0)[0], 0
        )  # never ReplaceIfExists
        self.assertEqual(struct.unpack_from("<Q", info, 8)[0], 0x44)
        self.assertEqual(
            struct.unpack_from("<I", info, 16)[0], len("00001-codegraph.db-wal") * 2
        )
        self.assertEqual(info[20:-2].decode("utf-16-le"), "00001-codegraph.db-wal")

    def test_mediation_ports_open_relative_with_reparse_not_followed(self):
        import ctypes

        log, calls = [], []

        def nt_create(
            handle,
            access,
            attributes,
            iosb,
            allocation,
            file_attributes,
            share,
            disposition,
            options,
            ea,
            ea_length,
        ):
            raw = ctypes.string_at(ctypes.cast(attributes, ctypes.c_void_p).value, 48)
            calls.append(
                (
                    access,
                    struct.unpack_from("<Q", raw, 8)[0],
                    share,
                    disposition,
                    options,
                )
            )
            ctypes.cast(handle, ctypes.POINTER(ctypes.c_void_p)).contents.value = 0x77
            return 0

        def file_id(handle, kind, buffer, size):
            ctypes.memmove(buffer, struct.pack("<Q", 9) + bytes(range(16)), 24)
            return 1

        dll = _Dll(
            log,
            {
                "NtCreateFile": nt_create,
                "GetFileInformationByHandleEx": file_id,
                "ConvertStringSecurityDescriptorToSecurityDescriptorW": lambda *a: 1,
            },
        )
        ports = nt.Win32MediationPorts(
            "S-1-5-21-1-2-3-1001", kernel32=dll, ntdll=dll, advapi32=dll
        )
        handle, identity = ports.reopen_relative(
            0x30, "a.ts", nt.FILE_GENERIC_READ, 7, False
        )
        self.assertEqual((handle, identity), (0x77, (9, bytes(range(16)).hex())))
        access, root, share, disposition, options = calls[-1]
        self.assertEqual((root, share, disposition), (0x30, 7, nt.FILE_OPEN))
        self.assertTrue(
            options & nt.FILE_OPEN_REPARSE_POINT
            and options & nt.FILE_NON_DIRECTORY_FILE
        )
        self.assertFalse(access & (nt.DELETE | nt.WRITE_DAC | nt._WRITE_BITS))
        ports.create_output_at(0x31, "codegraph.db")
        access, root, share, disposition, _ = calls[-1]
        self.assertEqual(
            (root, share, disposition), (0x31, 0x1, nt.FILE_CREATE)
        )  # held share READ only
        self.assertTrue(
            access & nt.DELETE
        )  # the broker's own handle can retire by rename


class _BrokerPorts:
    def __init__(self, messages=(4,), fail_assign=False, witness=None):
        self.events, self.messages, self.fail_assign, self.closed = (
            [],
            list(messages),
            fail_assign,
            [],
        )
        self.witness = witness

    def create_private_desktop(self, spec):
        self.events.append(("desktop", spec["window_station"], spec["lp_desktop"]))
        if getattr(self, "on_create", None) is not None:
            self.on_create()  # a memory-only mutation DURING the external/native calls
        witness = (
            self.witness
            if self.witness is not None
            else {"station_dacl": True, "desktop_dacl": True}
        )
        name = getattr(self, "station_name", "Service-0x0-3e7$")
        lp = getattr(self, "lp_override", f"{name}\\{spec['desktop']}")
        return win.PrivateDesktop(lp, 0x501, 0x601, witness, name)

    def close_private_desktop(self, desktop):
        self.events.append(("close-desktop", desktop.station, desktop.desktop))

    def create_job(self, *a):
        self.events.append("job")
        return 1, 2

    def restricted_token(self, spec):
        self.token_spec = spec
        self.events.append(("token", spec["default_dacl"]))
        return 3

    def create_suspended(self, plan, token):
        self.events.append(("create", plan.creation_flags))
        return 4, 5

    def assign(self, job, process):
        if self.fail_assign:
            raise OSError(5, "assign")
        self.events.append("assign")

    def terminate_process(self, p):
        self.events.append("terminate-process")

    def wait_process(self, p, ms):
        return True

    def resume(self, t):
        self.events.append("resume")

    def terminate_job(self, j):
        self.events.append("terminate-job")

    def wait_job_message(self, port, ms):
        return self.messages.pop(0) if self.messages else None

    def close(self, h):
        self.closed.append(h)


class WiredBroker(unittest.TestCase):
    def plan(self, **changes):
        """The REAL canonical c2 plan (no placeholder SDDL)."""
        desktop = nt.candidate_c2_desktop("r1", USER)
        fields = dict(
            argv=("node.exe",),
            environment=(),
            job_limits=win.JOB_LIMITS,
            ui_limits=0xFF,
            active_process_limit=1,
            token=nt.candidate_c2_token(USER),
            process_sddl=win.protected_object_sddl(USER),
            thread_sddl=win.protected_object_sddl(USER, thread=True),
            inherited=(11, 12, 13),
            creation_flags=win.DEBUG_ONLY_THIS_PROCESS | desktop["creation_flags"],
            desktop=None,
        )  # phase 1: bound only from the witnessed station name
        fields.update(changes)
        return win.WindowsLaunchPlan(**fields)

    def run_broker(self, ports, events, plan=None):
        mediator, _ = make_mediator()
        dbg = FakeDebug(events)
        broker = nt.MediatedWindowsBroker(
            ports,
            plan or self.plan(),
            _deadline(),
            user_sid=USER,
            run_name="r1",
            make_mediator=lambda process: mediator,
            make_debug=lambda process: dbg,
        )
        return broker, mediator, dbg

    def test_order_and_the_final_typed_refusal(self):
        ports = _BrokerPorts()
        broker, _, dbg = self.run_broker(
            ports,
            [
                nt.DebugEvent(nt.CREATE_PROCESS_DEBUG_EVENT, 1, 1),
                nt.DebugEvent(nt.EXIT_PROCESS_DEBUG_EVENT, 1, 1, exit_code=0),
            ],
        )
        with self.assertRaises(ProjectSourceIntelligenceError) as caught:
            broker.run()
        self.assertEqual(
            caught.exception.code, nt.UNAVAILABLE
        )  # 2d: never read, never accepted
        self.assertEqual(
            broker.events,
            [
                "desktop",
                "job",
                "token",
                "suspended-debugged",
                "assigned",
                "resumed",
                "exited-0",
                "active-zero",
            ],
        )
        self.assertEqual(
            ports.events[0], ("desktop", None, None)
        )  # NULL station name, lpDesktop unbound
        self.assertEqual(
            broker.plan.desktop, "Service-0x0-3e7$\\provider"
        )  # phase 2: from the witness
        self.assertEqual(ports.events[3], ("create", win.MEDIATED_CREATION_FLAGS))
        self.assertEqual(ports.events[2], ("token", nt.DEFAULT_DACL_NO_PEER))
        self.assertEqual(ports.events[-1], ("close-desktop", 0x501, 0x601))
        self.assertTrue(dbg.stub_addresses)  # armed at CREATE_PROCESS
        self.assertTrue(
            caught.exception.census["readable"] is False
        )  # no db was produced
        self.assertEqual(sorted(ports.closed), [1, 2, 3, 4, 5])

    def test_sticky_or_nonzero_exit_is_provider_refused(self):
        ports = _BrokerPorts()
        broker, mediator, _ = self.run_broker(
            ports,
            [
                nt.DebugEvent(nt.CREATE_PROCESS_DEBUG_EVENT, 1, 1),
                nt.DebugEvent(nt.EXIT_PROCESS_DEBUG_EVENT, 1, 1, exit_code=3),
            ],
        )
        with self.assertRaises(ProjectSourceIntelligenceError) as caught:
            broker.run()
        self.assertEqual(caught.exception.code, nt.REFUSED)

    def test_plan_gates_refuse_before_any_desktop_job_or_child(self):
        user_only = f"O:{USER}D:P(A;;0x101000;;;{USER})"
        for changes in (
            {"creation_flags": 0},
            {"creation_flags": win.DEBUG_ONLY_THIS_PROCESS},
            {"token": win.candidate_c_token(USER)},
            {
                "token": dict(
                    nt.candidate_c2_token(USER), default_dacl="D:P(A;;GA;;;SY)"
                )
            },
            {"inherited": (11, 12, 13, 14)},
            {"job_limits": win.JOB_LIMITS | 0x800},
            {"ui_limits": 0},
            {"active_process_limit": 2},
            {"process_sddl": ""},
            {"thread_sddl": ""},
            {"process_sddl": user_only},
            {
                "thread_sddl": win.protected_object_sddl(USER)
            },  # the process form on a thread
            {"desktop": "WinSta0\\Default"},
            {"desktop": "litai-si-r1\\provider"},
            {"desktop": "Service-0x0-3e7$\\provider"},
        ):  # any pre-bound lpDesktop refuses in phase 1
            ports = _BrokerPorts()
            broker, _, _ = self.run_broker(ports, [], self.plan(**changes))
            with self.assertRaises(ProjectSourceIntelligenceError) as caught:
                broker.run()
            self.assertEqual(caught.exception.code, nt.UNAVAILABLE)
            self.assertEqual(
                ports.events, [], changes
            )  # no desktop, job, token or child

    def test_mutations_during_desktop_creation_refuse_before_any_job_or_child(self):
        """Codex: the phase-2 re-check was tautological. The live plan must still
        equal the phase-1
                deep copy, and the bound plan passes the same central
                canonical check."""
        mutations = (
            (
                "token default DACL",
                lambda plan: plan.token.__setitem__("default_dacl", "D:P(A;;GA;;;SY)"),
            ),
            (
                "token restricting",
                lambda plan: plan.token["restricting"].append("S-1-5-32-545"),
            ),
            (
                "token object SDDL",
                lambda plan: plan.token.__setitem__("token_object_sddl", "D:P"),
            ),
            (
                "creation flags",
                lambda plan: object.__setattr__(
                    plan, "creation_flags", win.DEBUG_ONLY_THIS_PROCESS
                ),
            ),
            ("process SDDL", lambda plan: object.__setattr__(plan, "process_sddl", "")),
            (
                "thread SDDL",
                lambda plan: object.__setattr__(
                    plan, "thread_sddl", win.protected_object_sddl(USER)
                ),
            ),
            (
                "pre-bound desktop",
                lambda plan: object.__setattr__(plan, "desktop", "WinSta0\\Default"),
            ),
        )
        for label, mutate in mutations:
            plan = self.plan()
            ports = _BrokerPorts()
            ports.on_create = lambda plan=plan, mutate=mutate: mutate(plan)
            broker, _, _ = self.run_broker(ports, [], plan)
            with self.assertRaises(ProjectSourceIntelligenceError) as caught:
                broker.run()
            self.assertEqual(caught.exception.code, nt.UNAVAILABLE, label)
            kinds = [e if isinstance(e, str) else e[0] for e in ports.events]
            self.assertNotIn("job", kinds, label)
            self.assertNotIn("create", kinds, label)
            self.assertEqual(ports.events[-1], ("close-desktop", 0x501, 0x601), label)

    def test_the_launch_uses_the_phase_one_deep_copy(self):
        plan = self.plan()
        ports = _BrokerPorts()
        broker, _, _ = self.run_broker(
            ports,
            [
                nt.DebugEvent(nt.CREATE_PROCESS_DEBUG_EVENT, 1, 1),
                nt.DebugEvent(nt.EXIT_PROCESS_DEBUG_EVENT, 1, 1, exit_code=0),
            ],
            plan,
        )
        with self.assertRaises(ProjectSourceIntelligenceError):
            broker.run()
        self.assertIsNot(
            ports.token_spec, plan.token
        )  # a caller's later mutation cannot reach the launch
        self.assertEqual(ports.token_spec, nt.candidate_c2_token(USER))
        self.assertIsNot(broker.plan, plan)
        self.assertIsNone(plan.desktop)  # the caller's plan is never bound in place

    def test_phase_two_binds_only_the_witnessed_name(self):
        for attribute, value in (
            ("station_name", "bad\\name"),
            ("station_name", ""),
            ("lp_override", "WinSta0\\Default"),
        ):
            ports = _BrokerPorts()
            setattr(ports, attribute, value)
            broker, _, _ = self.run_broker(ports, [])
            with self.assertRaises(ProjectSourceIntelligenceError):
                broker.run()
            self.assertNotIn("job", ports.events, (attribute, value))
            self.assertEqual(ports.events[-1], ("close-desktop", 0x501, 0x601))
            self.assertIsNone(broker.plan.desktop)  # never bound

    def test_an_unwitnessed_desktop_refuses_and_is_closed(self):
        ports = _BrokerPorts(witness={"station_dacl": True, "desktop_dacl": False})
        broker, _, _ = self.run_broker(ports, [])
        with self.assertRaises(ProjectSourceIntelligenceError):
            broker.run()
        self.assertNotIn("job", ports.events)
        self.assertEqual(ports.events[-1], ("close-desktop", 0x501, 0x601))

    def test_assign_failure_terminates_and_witnesses(self):
        ports = _BrokerPorts(fail_assign=True)
        broker, _, _ = self.run_broker(ports, [])
        with self.assertRaises(OSError):
            broker.run()
        self.assertIn("terminated-unassigned", broker.events)
        self.assertIn("unassigned-exit-witnessed", broker.events)
        self.assertNotIn("resumed", broker.events)

    def test_the_mediated_flags_and_plan_defaults(self):
        self.assertEqual(
            win.MEDIATED_CREATION_FLAGS,
            win.DEBUG_ONLY_THIS_PROCESS | win.DETACHED_PROCESS | win.CREATE_NO_WINDOW,
        )
        self.assertEqual(
            win.WindowsLaunchPlan.__dataclass_fields__["creation_flags"].default, 0
        )
        self.assertIsNone(win.WindowsLaunchPlan.__dataclass_fields__["desktop"].default)


class FakeKernel:
    """A fake Win32 boundary for the REAL Win32Ports (layout and call order only;
    never native).
        Every fake security descriptor is a buffer whose first 8 bytes are an
        id; its "ACL" is the
        ACL header plus the SDDL bytes, so exact ACL-byte comparisons are
        meaningful."""

    def __init__(
        self,
        ignore_default_dacl=False,
        tamper_desktop=False,
        fail_create_desktop=False,
        existing_session_station=False,
    ):
        self.existing_session_station = existing_session_station
        import ctypes

        self.c = ctypes
        self.log, self.keep, self.sds, self.next = [], [], {}, 1
        self.token_default, self.token_object = {}, {}
        self.ignore_default_dacl, self.tamper_desktop, self.fail_create_desktop = (
            ignore_default_dacl,
            tamper_desktop,
            fail_create_desktop,
        )
        self.window_objects, self.station = {}, 0x111
        # The rights EACH handle was opened with; every security, query, creation and
        # duplication
        # call below checks them (Codex access-mask counter). 0x111 = the caller's own
        # station.
        self.rights = {0x111: 0x37F}
        self.denied = []

    def _h(self, handle):
        return handle.value if hasattr(handle, "value") else handle

    def _has(self, handle, needed, call):
        granted = self.rights.get(self._h(handle), 0)
        if granted & needed != needed:
            self.denied.append((call, self._h(handle), needed))
            return False
        return True

    def _acl(self, text):
        payload = text.encode()
        raw = struct.pack("<BBHHH", 2, 0, 8 + len(payload), 0, 0) + payload
        buffer = self.c.create_string_buffer(raw, len(raw))
        self.keep.append(buffer)
        return buffer

    def _sd(self, acl_bytes, protected):
        key = self.next
        self.next += 1
        self.sds[key] = (acl_bytes, protected)
        buffer = self.c.create_string_buffer(struct.pack("<Q", key), 64)
        self.keep.append(buffer)
        return buffer

    def _key(self, descriptor):
        c = self.c
        address = (
            descriptor.value
            if isinstance(descriptor, c.c_void_p)
            else (
                c.addressof(descriptor)
                if isinstance(descriptor, c.Array)
                else descriptor
            )
        )
        return struct.unpack_from("<Q", c.string_at(address, 8), 0)[0]

    def _set(self, arg, value):
        arg._obj.value = value

    # -- advapi32 / kernel32
    def ConvertStringSecurityDescriptorToSecurityDescriptorW(
        self, sddl, revision, out, size
    ):
        acl = self._acl(sddl.split("D:", 1)[1].lstrip("P") if "D:" in sddl else sddl)
        sd = self._sd(
            bytes(acl.raw),
            sddl.split("D:", 1)[1].startswith("P") if "D:" in sddl else False,
        )
        self.sds[self._key(sd)] = (self.c.addressof(acl), self.sds[self._key(sd)][1])
        self._set(out, self.c.addressof(sd))
        return 1

    def GetSecurityDescriptorDacl(self, descriptor, present, acl, defaulted):
        entry = self.sds[self._key(descriptor)]
        address = (
            entry[0]
            if isinstance(entry[0], int)
            else self.c.addressof(self._acl_from_bytes(entry[0]))
        )
        self._set(present, 1)
        self._set(acl, address)
        return 1

    def _acl_from_bytes(self, raw):
        buffer = self.c.create_string_buffer(raw, len(raw))
        self.keep.append(buffer)
        return buffer

    def GetSecurityDescriptorControl(self, descriptor, control, revision):
        self._set(control, 0x1000 if self.sds[self._key(descriptor)][1] else 0)
        return 1

    def _acl_bytes_at(self, address):
        size = struct.unpack_from("<H", self.c.string_at(address, 8), 2)[0]
        return self.c.string_at(address, size)

    def SetTokenInformation(self, token, kind, info, size):
        if not self._has(
            token, 0x80, "SetTokenInformation"
        ):  # TOKEN_ADJUST_DEFAULT (default DACL and IL)
            return 0
        if kind == 6 and not self.ignore_default_dacl:
            self.token_default[token] = self._acl_bytes_at(info._obj.value)
        return 1

    def SetKernelObjectSecurity(self, token, information, descriptor):
        if not self._has(token, 0x00040000, "SetKernelObjectSecurity"):  # WRITE_DAC
            return 0
        acl_address = self.sds[self._key(descriptor)][0]
        self.token_object[token] = (
            self._acl_bytes_at(acl_address),
            bool(information & 0x80000000),
        )
        return 1

    def GetTokenInformation(self, token, kind, buffer, size, returned):
        if not self._has(token, 0x8, "GetTokenInformation"):  # TOKEN_QUERY
            return 0
        if buffer is None:
            self._set(returned, 8)
            return 0
        raw = self.token_default.get(token, struct.pack("<BBHHH", 2, 0, 8, 0, 0))
        acl = self._acl_from_bytes(raw)
        self.c.memmove(buffer, struct.pack("<Q", self.c.addressof(acl)), 8)
        return 1

    def GetKernelObjectSecurity(self, token, information, buffer, size, needed):
        if not self._has(token, 0x00020000, "GetKernelObjectSecurity"):  # READ_CONTROL
            return 0
        if buffer is None:
            self._set(needed, 64)
            return 0
        acl, protected = self.token_object[token]
        sd = self._sd(acl, protected)
        self.c.memmove(buffer, sd, 8)
        return 1

    def OpenProcessToken(self, process, access, out):
        self._set(out, 0x70)
        self.rights[0x70] = access
        return 1

    def CreateRestrictedToken(
        self,
        own,
        flags,
        denied,
        deny,
        privileges,
        privilege_list,
        count,
        restricting,
        out,
    ):
        self._set(out, 0x71)
        self.rights[0x71] = self.rights.get(
            self._h(own), 0
        )  # the same access as the source handle
        return 1

    def DuplicateHandle(
        self, source_process, source, target_process, target, access, inherit, options
    ):
        if not self._has(source_process, 0x40, "DuplicateHandle"):  # PROCESS_DUP_HANDLE
            return 0
        return 1

    def GetSecurityInfo(
        self, handle, kind, information, owner, group, dacl, sacl, descriptor
    ):
        if information & 0x4 and not self._has(
            handle, 0x00020000, "GetSecurityInfo"
        ):  # DACL needs READ_CONTROL
            return 5
        acl_bytes, protected = self.window_objects[self._h(handle)]
        acl = self._acl_from_bytes(acl_bytes)
        self._set(dacl, self.c.addressof(acl))
        self._set(descriptor, self.c.addressof(self._sd(acl_bytes, protected)))
        return 0

    # -- user32
    def GetProcessWindowStation(self):
        return self.station

    def SetProcessWindowStation(self, station):
        self.station = station
        return 1

    def _window_object(self, handle, attributes, name):
        sd_key = self._key(attributes._obj.lpSecurityDescriptor)
        acl_address, protected = self.sds[sd_key]
        acl = self._acl_bytes_at(acl_address)
        if self.tamper_desktop and handle == 0x601:
            acl = acl + b"X"
            acl = acl[:2] + struct.pack("<H", len(acl)) + acl[4:]
        self.window_objects[handle] = (acl, protected)
        self.names = getattr(self, "names", {})
        self.names[handle] = name
        return handle

    def CreateWindowStationW(self, name, flags, access, attributes):
        self.station_flags, self.station_requested_name = flags, name
        if name is None:
            if (
                self.existing_session_station and flags & 0x1
            ):  # CWF_CREATE_ONLY: never attach
                self.denied.append(("CreateWindowStationW-exists", None, flags))
                return 0
            name = "Service-0x0-3e7$"  # the system forms ONE name per logon session
        self.rights[0x501] = access
        return self._window_object(0x501, attributes, name)

    def CreateDesktopW(self, name, device, mode, flags, access, attributes):
        if self.fail_create_desktop or not self._has(
            self.station, 0x8, "CreateDesktopW"
        ):  # WINSTA_CREATEDESKTOP
            return 0
        # CreateDesktopW's OWN documented prerequisites on the requested mask:
        # DESKTOP_CREATEWINDOW,
        # and READOBJECTS|WRITEOBJECTS whenever READ_CONTROL, WRITE_DAC or WRITE_OWNER
        # is requested.
        own = 0x2 | (
            0x1 | 0x80 if access & (0x00020000 | 0x00040000 | 0x00080000) else 0
        )
        if access & own != own:
            self.denied.append(("CreateDesktopW-own", access, own))
            return 0
        self.rights[0x601] = access
        return self._window_object(0x601, attributes, name)

    def GetUserObjectInformationW(self, handle, index, buffer, size, needed):
        # UOI_NAME: WINSTA_READATTRIBUTES on a station, DESKTOP_READOBJECTS on a desktop
        # (the broker's documented assumption; a native row confirms it).
        if not self._has(
            handle,
            0x2 if self._h(handle) == 0x501 else 0x1,
            "GetUserObjectInformationW",
        ):
            self._set(needed, 0)
            return 0
        encoded = self.names[handle].encode("utf-16-le") + b"\0\0"
        if buffer is None:
            self._set(needed, len(encoded))
            return 0
        self.c.memmove(buffer, encoded, len(encoded))
        return 1


class _KernelDll:
    def __init__(self, kernel, log):
        self._kernel, self._log, self._fns = kernel, log, {}

    def __getattr__(self, name):
        if name.startswith("_"):
            raise AttributeError(name)
        impl = getattr(self._kernel, name, None)
        return self._fns.setdefault(name, _Fn(name, self._log, impl, result=1))


class Win32PortsAtTheFakeDllBoundary(unittest.TestCase):
    """The REAL Win32Ports methods with every Win32 call recorded at a fake-DLL
    boundary."""

    def setUp(self):
        win._LIVE_PRIVATE_STATIONS.clear()
        self.addCleanup(win._LIVE_PRIVATE_STATIONS.clear)

    def ports(self, **kernel_options):
        kernel = FakeKernel(**kernel_options)
        dll = _KernelDll(kernel, kernel.log)
        ports = win.Win32Ports(dll, dll, user32=dll)
        ports.LocalFree = lambda pointer: kernel.log.append(("LocalFree", (pointer,)))
        return ports, kernel

    def names(self, kernel):
        return [name for name, _ in kernel.log]

    def test_c2_token_policy_is_applied_and_read_back(self):
        ports, kernel = self.ports()
        token = ports.restricted_token(nt.candidate_c2_token(USER))
        self.assertEqual(token, 0x71)
        names = self.names(kernel)
        order = [
            names.index(n)
            for n in (
                "CreateRestrictedToken",
                "SetKernelObjectSecurity",
                "GetKernelObjectSecurity",
            )
        ]
        self.assertEqual(order, sorted(order))
        self.assertEqual(
            [args[1] for n, args in kernel.log if n == "SetTokenInformation"], [25, 6]
        )  # IL then default DACL
        readback = ports.last_token_readback
        self.assertIn(b"(A;;GA;;;SY)(A;;0x100000;;;OW)", readback["default_dacl"])
        self.assertIn(f"(A;;0x8;;;{USER})".encode(), readback["object_dacl"])
        self.assertTrue(readback["object_protected"])
        self.assertTrue(
            any(
                n == "SetKernelObjectSecurity" and args[1] & 0x80000000
                for n, args in kernel.log
            )
        )

    def test_a_token_policy_that_does_not_read_back_refuses_and_closes_the_token(self):
        ports, kernel = self.ports(ignore_default_dacl=True)
        with self.assertRaises(OSError):
            ports.restricted_token(nt.candidate_c2_token(USER))
        self.assertIn(
            ("CloseHandle", (ports.c.c_void_p(0x71).value,)),
            [
                (n, (a[0].value if hasattr(a[0], "value") else a[0],))
                for n, a in kernel.log
                if n == "CloseHandle"
            ],
        )

    def test_the_2a_token_has_no_c2_policy_and_a_half_policy_refuses(self):
        ports, kernel = self.ports()
        spec = {
            "flags": 1,
            "deny_only": ["S-1-5-32-544"],
            "restricting": ["S-1-5-12"],
            "integrity": "S-1-16-4096",
        }
        ports.restricted_token(spec)
        self.assertNotIn("SetKernelObjectSecurity", self.names(kernel))
        ports, kernel = self.ports()
        with self.assertRaises(OSError):
            ports.restricted_token(dict(spec, default_dacl=nt.DEFAULT_DACL_NO_PEER))

    def test_private_desktop_is_created_only_witnessed_and_the_station_restored(self):
        ports, kernel = self.ports()
        spec = nt.candidate_c2_desktop("r1", USER)
        desktop = ports.create_private_desktop(spec)
        self.assertIsNone(
            kernel.station_requested_name
        )  # NULL: the system assigns the name
        self.assertEqual(
            (
                desktop.lp_desktop,
                desktop.station,
                desktop.desktop,
                desktop.station_name,
            ),
            ("Service-0x0-3e7$\\provider", 0x501, 0x601, "Service-0x0-3e7$"),
        )
        self.assertTrue(all(desktop.witness.values()))
        self.assertEqual(
            kernel.station_flags, ports.CWF_CREATE_ONLY
        )  # never attach to an existing station
        switches = [args[0] for n, args in kernel.log if n == "SetProcessWindowStation"]
        self.assertEqual(
            switches, [0x501, 0x111]
        )  # switched only around CreateDesktopW, then restored
        self.assertEqual(kernel.station, 0x111)
        ports.close_private_desktop(desktop)
        self.assertEqual(
            [n for n in self.names(kernel) if n.startswith("Close")][-2:],
            ["CloseDesktop", "CloseWindowStation"],
        )

    def test_codex_counter_first_desktop_repair_mask_is_refused_by_createdesktopw(self):
        ports, kernel = self.ports()
        ports.DESKTOP_ACCESS = 0x00020001
        ports.c = type(
            "C",
            (),
            {
                **{
                    k: getattr(ports.c, k)
                    for k in dir(ports.c)
                    if not k.startswith("_")
                },
                "get_last_error": staticmethod(lambda: 5),
            },
        )
        with self.assertRaises(OSError):
            ports.create_private_desktop(nt.candidate_c2_desktop("r1", USER))
        self.assertEqual(
            kernel.denied, [("CreateDesktopW-own", 0x00020001, 0x2 | 0x1 | 0x80)]
        )
        self.assertEqual(kernel.station, 0x111)

    def test_codex_counter_old_station_mask_has_no_read_control(self):
        """WINSTA_ALL_ACCESS 0x37F carries no READ_CONTROL, so the DACL read-back
        fails (5)."""
        ports, kernel = self.ports()
        ports.STATION_ACCESS = 0x37F
        with self.assertRaises(OSError) as caught:
            ports.create_private_desktop(nt.candidate_c2_desktop("r1", USER))
        self.assertEqual(caught.exception.errno, 5)
        self.assertEqual(kernel.denied, [("GetSecurityInfo", 0x501, 0x00020000)])
        self.assertEqual(kernel.station, 0x111)
        self.assertIn("CloseWindowStation", self.names(kernel))

    def test_the_requested_rights_are_exactly_what_the_later_calls_need(self):
        ports, kernel = self.ports()
        ports.create_private_desktop(nt.candidate_c2_desktop("r1", USER))
        self.assertEqual(kernel.denied, [])
        self.assertEqual(
            kernel.rights[0x501], 0x00020000 | 0x2 | 0x8
        )  # READ_CONTROL, READATTRIBUTES, CREATEDESKTOP
        # the documented minimal desktop set: READ_CONTROL + CREATEWINDOW +
        # READOBJECTS|WRITEOBJECTS
        self.assertEqual(kernel.rights[0x601], 0x00020000 | 0x2 | 0x1 | 0x80)
        for handle in (0x501, 0x601):
            self.assertFalse(
                kernel.rights[handle] & (0x00040000 | 0x00080000)
            )  # no WRITE_DAC / WRITE_OWNER
        ports.restricted_token(nt.candidate_c2_token(USER))
        self.assertEqual(kernel.denied, [])

    def test_each_missing_right_is_refused_at_the_boundary(self):
        for attribute, value in (
            ("STATION_ACCESS", 0x00020000 | 0x2),
            ("DESKTOP_ACCESS", 0x00020000),
            ("STATION_ACCESS", 0x00020000 | 0x8),
            ("DESKTOP_ACCESS", 0x00020000 | 0x1),  # Codex: the first repair's mask
            (
                "DESKTOP_ACCESS",
                0x00020000 | 0x2 | 0x1,
            ),  # no WRITEOBJECTS with READ_CONTROL
            ("DESKTOP_ACCESS", 0x2 | 0x1 | 0x80),
        ):  # no READ_CONTROL: the read-back fails
            ports, kernel = self.ports()
            ports.c = type(
                "C",
                (),
                {
                    **{
                        k: getattr(ports.c, k)
                        for k in dir(ports.c)
                        if not k.startswith("_")
                    },
                    "get_last_error": staticmethod(lambda: 5),
                },
            )
            setattr(ports, attribute, value)
            with self.assertRaises(OSError):
                ports.create_private_desktop(nt.candidate_c2_desktop("r1", USER))
            self.assertTrue(kernel.denied, (attribute, value))
            self.assertEqual(kernel.station, 0x111)
        ports, kernel = self.ports()
        ports.TOKEN_ALL_ACCESS = 0xF01FF & ~0x80  # no TOKEN_ADJUST_DEFAULT
        with self.assertRaises(OSError):
            ports.restricted_token(nt.candidate_c2_token(USER))
        self.assertEqual(kernel.denied[0][0], "SetTokenInformation")
        self.assertFalse(
            kernel._has(0x999, 0x40, "DuplicateHandle")
        )  # an unknown handle holds no right

    def test_named_station_is_refused_before_any_call(self):
        ports, kernel = self.ports()
        spec = dict(nt.candidate_c2_desktop("r1", USER), window_station="litai-si-r1")
        self.assertFalse(win.NAMED_STATION_QUALIFIED)
        with self.assertRaises(OSError):
            ports.create_private_desktop(spec)
        self.assertEqual(kernel.log, [])

    def test_an_existing_same_session_station_refuses_and_is_never_attached(self):
        ports, kernel = self.ports(existing_session_station=True)
        ports.c = type(
            "C",
            (),
            {
                **{
                    k: getattr(ports.c, k)
                    for k in dir(ports.c)
                    if not k.startswith("_")
                },
                "get_last_error": staticmethod(lambda: 5),
            },
        )
        with self.assertRaises(OSError):
            ports.create_private_desktop(nt.candidate_c2_desktop("r1", USER))
        self.assertEqual(kernel.station_flags, ports.CWF_CREATE_ONLY)
        self.assertNotIn("CreateDesktopW", self.names(kernel))
        self.assertNotIn("SetProcessWindowStation", self.names(kernel))
        self.assertEqual(kernel.station, 0x111)
        self.assertEqual(win._LIVE_PRIVATE_STATIONS, set())

    def test_the_slot_is_claimed_atomically_before_the_first_call(self):
        ports, kernel = self.ports()
        reentrant = {}
        real = kernel.CreateWindowStationW

        def reenter(name, flags, access, attributes):
            calls = len(kernel.log)
            try:
                ports.create_private_desktop(nt.candidate_c2_desktop("r2", USER))
            except OSError as exc:
                reentrant["refused"] = exc.errno
            reentrant["no_call"] = len(kernel.log) == calls
            return real(name, flags, access, attributes)

        kernel.CreateWindowStationW = reenter
        dll_fn = ports._user32().CreateWindowStationW
        dll_fn.impl = reenter
        desktop = ports.create_private_desktop(nt.candidate_c2_desktop("r1", USER))
        self.assertEqual(
            reentrant, {"refused": 170, "no_call": True}
        )  # refused while the first is IN FLIGHT
        self.assertEqual(len(win._LIVE_PRIVATE_STATIONS), 1)
        ports.close_private_desktop(desktop)
        self.assertEqual(win._LIVE_PRIVATE_STATIONS, set())

    def test_the_slot_is_released_on_every_failure_path(self):
        for options in (
            {"fail_create_desktop": True},
            {"tamper_desktop": True},
            {"existing_session_station": True},
        ):
            ports, kernel = self.ports(**options)
            ports.c = type(
                "C",
                (),
                {
                    **{
                        k: getattr(ports.c, k)
                        for k in dir(ports.c)
                        if not k.startswith("_")
                    },
                    "get_last_error": staticmethod(lambda: 5),
                },
            )
            with self.assertRaises(OSError):
                ports.create_private_desktop(nt.candidate_c2_desktop("r1", USER))
            self.assertEqual(win._LIVE_PRIVATE_STATIONS, set(), options)
        foreign = win._claim_station_slot()
        ports, kernel = self.ports()
        with self.assertRaises(OSError):
            ports.create_private_desktop(nt.candidate_c2_desktop("r1", USER))
        self.assertEqual(kernel.log, [])  # refused before ANY Win32 call
        win._release_station_slot(foreign)

    def test_one_mediated_run_per_logon_session_in_this_process(self):
        ports, kernel = self.ports()
        first = ports.create_private_desktop(nt.candidate_c2_desktop("r1", USER))
        calls = len(kernel.log)
        with self.assertRaises(OSError):
            ports.create_private_desktop(nt.candidate_c2_desktop("r2", USER))
        self.assertEqual(len(kernel.log), calls)  # refused before any call
        ports.close_private_desktop(first)
        self.assertEqual(win._LIVE_PRIVATE_STATIONS, set())
        ports.create_private_desktop(
            nt.candidate_c2_desktop("r2", USER)
        )  # free again after close

    def test_a_witnessed_station_name_must_be_joinable(self):
        for name, ok in (
            ("Service-0x0-3e7$", True),
            ("", False),
            ("a\\b", False),
            ("x\x01", False),
            ("n" * 257, False),
            (None, False),
        ):
            self.assertEqual(win.system_station_name_ok(name), ok, name)

    def test_a_tampered_desktop_dacl_refuses_and_closes_both(self):
        ports, kernel = self.ports(tamper_desktop=True)
        with self.assertRaises(OSError):
            ports.create_private_desktop(nt.candidate_c2_desktop("r1", USER))
        names = self.names(kernel)
        self.assertIn("CloseDesktop", names)
        self.assertIn("CloseWindowStation", names)
        self.assertEqual(kernel.station, 0x111)

    def test_a_failed_desktop_create_still_restores_the_station(self):
        ports, kernel = self.ports(fail_create_desktop=True)
        ports.c = type(
            "C",
            (),
            {
                **{
                    k: getattr(ports.c, k)
                    for k in dir(ports.c)
                    if not k.startswith("_")
                },
                "get_last_error": staticmethod(lambda: 5),
            },
        )
        with self.assertRaises(OSError):
            ports.create_private_desktop(nt.candidate_c2_desktop("r1", USER))
        self.assertEqual(kernel.station, 0x111)
        self.assertIn("CloseWindowStation", self.names(kernel))

    def test_create_suspended_passes_lpdesktop_and_only_the_mediated_flags(self):
        ports, kernel = self.ports()
        captured = {}

        def create(
            token,
            application,
            command,
            process_sa,
            thread_sa,
            inherit,
            flags,
            environment,
            directory,
            startup,
            information,
        ):
            captured["flags"] = flags
            captured["desktop"] = startup._obj.StartupInfo.lpDesktop
            return 1

        ports.CreateProcessAsUserW = create
        plan = WiredBroker().plan(
            creation_flags=win.MEDIATED_CREATION_FLAGS | 0x10,  # + CREATE_NEW_CONSOLE
            desktop="Service-0x0-3e7$\\provider",
        )  # a phase-2 bound plan
        ports.create_suspended(plan, 0x71)
        self.assertEqual(captured["desktop"], "Service-0x0-3e7$\\provider")
        self.assertEqual(captured["flags"] & 0x10, 0)  # an unlisted flag never passes
        self.assertEqual(
            captured["flags"] & win.MEDIATED_CREATION_FLAGS, win.MEDIATED_CREATION_FLAGS
        )


LOCK_BYTE = (
    0x40000000  # SQLite's PENDING_BYTE: its pending/reserved/shared locks start here
)


class PerOpenLockKey(unittest.TestCase):
    """ADR 0082 Q7 item 15: every served output open owns its own byte-range-lock
    Key (MOCK only)."""

    def _two_db_opens(self):
        m, ports = make_mediator()
        a = open_(m, DATA + "\\codegraph.db", *DB_OPEN).handle
        b = open_(m, DATA + "\\codegraph.db", *DB_OPEN).handle
        return m, ports, a, b

    def test_each_output_open_has_a_distinct_never_reused_key(self):
        m, ports, a, b = self._two_db_opens()
        shm = open_(m, DATA + "\\codegraph.db-shm", *DB_OPEN).handle
        keys = [m.served[v].lock_key for v in (a, b, shm)]
        self.assertEqual(len(set(keys)), 3)
        self.assertNotIn(0, keys)
        self.assertEqual(m.close_handle(a).action, "continue")
        ports.close_provider(a)
        again = open_(m, DATA + "\\codegraph.db", *DB_OPEN).handle
        self.assertNotIn(
            m.served[again].lock_key, keys
        )  # a closed open's key never returns
        source = open_(
            m, PROJECT + "\\src\\a.ts", 0x120089, 7, nt.FILE_OPEN, 0x60
        ).handle
        self.assertEqual(
            m.served[source].lock_key, 0
        )  # an input is its own file object

    def test_another_open_can_neither_take_nor_release_the_lock(self):
        m, _, a, b = self._two_db_opens()
        self.assertEqual(
            m.lock_file(a, LOCK_BYTE, 2, 0, True, True).status, nt.STATUS_SUCCESS
        )
        self.assertEqual(
            m.lock_file(b, LOCK_BYTE, 2, 0, True, True).status,
            nt.STATUS_LOCK_NOT_GRANTED,
        )
        self.assertEqual(
            m.lock_file(b, LOCK_BYTE + 1, 1, 0, True, False).status,
            nt.STATUS_LOCK_NOT_GRANTED,
        )
        self.assertEqual(
            m.unlock_file(b, LOCK_BYTE, 2, 0).status, nt.STATUS_RANGE_NOT_LOCKED
        )  # wrong owner
        self.assertEqual(len(m.locks), 1)
        self.assertEqual(m.locks[0].owner, m.served[a].lock_key)
        # The owner may stack a shared lock on its own exclusive one; the exclusive is
        # released first.
        self.assertEqual(
            m.lock_file(a, LOCK_BYTE, 2, 0, True, False).status, nt.STATUS_SUCCESS
        )
        self.assertEqual(m.unlock_file(a, LOCK_BYTE, 2, 0).status, nt.STATUS_SUCCESS)
        self.assertEqual([lock.exclusive for lock in m.locks], [False])
        self.assertEqual(
            m.lock_file(b, LOCK_BYTE, 2, 0, True, False).status, nt.STATUS_SUCCESS
        )  # shared+shared
        self.assertEqual(
            m.lock_file(b, LOCK_BYTE + 8, 1, 0, True, True).status, nt.STATUS_SUCCESS
        )  # disjoint
        self.assertEqual(m.sticky, [])

    def test_locks_are_per_object(self):
        m, _, a, _ = self._two_db_opens()
        shm = open_(m, DATA + "\\codegraph.db-shm", *DB_OPEN).handle
        self.assertEqual(
            m.lock_file(a, 120, 1, 0, True, True).status, nt.STATUS_SUCCESS
        )
        self.assertEqual(
            m.lock_file(shm, 120, 1, 0, True, True).status, nt.STATUS_SUCCESS
        )

    def test_a_caller_key_is_never_honored(self):
        m, _, a, b = self._two_db_opens()
        self.assertEqual(
            m.lock_file(a, LOCK_BYTE, 1, 0, True, True).status, nt.STATUS_SUCCESS
        )
        for key in (
            0x1234,
            m.served[a].lock_key,
        ):  # a wrong key, and the reused key of another open
            with self.subTest(key=key):
                before = len(m.sticky)
                self.assertEqual(
                    m.unlock_file(b, LOCK_BYTE, 1, key).status, nt.STATUS_ACCESS_DENIED
                )
                self.assertEqual(
                    m.lock_file(b, LOCK_BYTE + 4, 1, key, True, True).status,
                    nt.STATUS_ACCESS_DENIED,
                )
                self.assertEqual(len(m.sticky), before + 2)
        self.assertEqual(len(m.locks), 1)
        self.assertEqual(m.locks[0].owner, m.served[a].lock_key)
        self.assertFalse(m.shutdown_census()["readable"])

    def test_unlock_without_a_lock(self):
        m, _, a, _ = self._two_db_opens()
        self.assertEqual(
            m.unlock_file(a, LOCK_BYTE, 1, 0).status, nt.STATUS_RANGE_NOT_LOCKED
        )
        self.assertEqual(
            m.lock_file(a, LOCK_BYTE, 2, 0, True, True).status, nt.STATUS_SUCCESS
        )
        self.assertEqual(
            m.unlock_file(a, LOCK_BYTE, 1, 0).status, nt.STATUS_RANGE_NOT_LOCKED
        )  # inexact range
        self.assertEqual(m.unlock_file(a, LOCK_BYTE, 2, 0).status, nt.STATUS_SUCCESS)
        self.assertEqual(
            m.unlock_file(a, LOCK_BYTE, 2, 0).status, nt.STATUS_RANGE_NOT_LOCKED
        )  # twice
        self.assertEqual(m.sticky, [])

    def test_foreign_handles(self):
        m, ports, a, _ = self._two_db_opens()
        ports.provider[0x9990] = ports.provider[
            a
        ]  # P's own duplicate of a served handle (never served)
        self.assertIsNotNone(m.lock_file(0x9990, LOCK_BYTE, 1, 0, True, True).sticky)
        self.assertIsNotNone(m.unlock_file(0x9990, LOCK_BYTE, 1, 0).sticky)
        self.assertEqual(m.locks, [])
        ports.provider[0x9994] = (
            "v",
            "unrelated",
        )  # not a namespace output: the kernel's own semantics
        self.assertEqual(m.lock_file(0x9994, 0, 1, 0, True, True).action, "continue")
        self.assertEqual(
            m.lock_file(0x9998, 0, 1, 0, True, True).action, "continue"
        )  # unidentifiable
        source = open_(
            m, PROJECT + "\\src\\a.ts", 0x120089, 7, nt.FILE_OPEN, 0x60
        ).handle
        self.assertEqual(m.lock_file(source, 0, 1, 0, True, True).action, "continue")
        retired = open_(m, DATA + "\\codegraph.db-wal", *DB_OPEN).handle
        m.delete_file(DATA + "\\codegraph.db-wal", 0)
        ports.provider[0x999C] = ports.provider[retired]
        self.assertIsNotNone(
            m.lock_file(0x999C, 0, 1, 0, True, True).sticky
        )  # a retired object too

    def test_close_and_value_reuse_release_only_that_opens_locks(self):
        m, ports, a, b = self._two_db_opens()
        m.lock_file(a, LOCK_BYTE, 1, 0, True, True)
        m.lock_file(b, LOCK_BYTE + 2, 1, 0, True, True)
        m.close_handle(a)
        ports.close_provider(a)
        self.assertEqual([lock.owner for lock in m.locks], [m.served[b].lock_key])
        old_key = m.served[b].lock_key
        # b is closed by a direct syscall (no NtClose seen) and the kernel reissues its
        # value for ANOTHER
        # output, so no census of the db runs first: the reissue itself drops b's locks.
        ports.close_provider(b)
        ports.next_value = b - 4
        reused = open_(m, DATA + "\\codegraph.db-shm", *DB_OPEN).handle
        self.assertEqual(reused, b)
        self.assertNotEqual(m.served[b].lock_key, old_key)
        self.assertEqual(m.served[b].name, "codegraph.db-shm")
        self.assertEqual(m.locks, [])
        self.assertEqual(
            m.lock_file(b, LOCK_BYTE + 2, 1, 0, True, True).status, nt.STATUS_SUCCESS
        )
        # A stale entry found at use also drops its locks before the call is judged.
        ports.provider[b] = ("v", "unrelated")
        self.assertEqual(m.unlock_file(b, LOCK_BYTE + 2, 1, 0).action, "continue")
        self.assertEqual(m.locks, [])

    def test_unreviewed_forms_and_denials(self):
        m, _, a, b = self._two_db_opens()
        deleting = open_(m, DATA + "\\codegraph.db", *DELETE_OPEN).handle
        self.assertEqual(
            m.lock_file(deleting, 0, 1, 0, True, True).status, nt.STATUS_ACCESS_DENIED
        )
        self.assertEqual(m.sticky, [])
        self.assertEqual(
            m.lock_file(a, (1 << 64) - 1, 2, 0, True, True).status,
            nt.STATUS_INVALID_LOCK_RANGE,
        )
        m.lock_file(a, LOCK_BYTE, 1, 0, True, True)
        for d in (
            m.lock_file(b, LOCK_BYTE, 1, 0, False, True),  # a conflict that would wait
            m.lock_file(b, 0, 0, 0, True, True),  # zero length
            m.lock_file(b, 0, 1, 0, True, True, event=0x44),
            m.lock_file(b, 0, 1, 0, True, True, apc_routine=0x7000),
        ):
            self.assertIsNotNone(d.sticky)
        self.assertEqual(len(m.locks), 1)

    def test_lock_statuses_and_win32_errors(self):
        # NTSTATUS values and their RtlNtStatusToDosError equivalents (winerror.h):
        # 33 ERROR_LOCK_VIOLATION, 158 ERROR_NOT_LOCKED, 307 ERROR_INVALID_LOCK_RANGE.
        expected = {
            nt.STATUS_LOCK_NOT_GRANTED: (0xC0000055, 33),
            nt.STATUS_RANGE_NOT_LOCKED: (0xC000007E, 158),
            nt.STATUS_INVALID_LOCK_RANGE: (0xC00001A1, 307),
        }
        for status, (value, winerror) in expected.items():
            with self.subTest(status=hex(status)):
                self.assertEqual(status, value)
                self.assertEqual(nt.NTSTATUS_TO_WINERROR[status], winerror)
                self.assertEqual(
                    nt.classify_status(winerror), "error"
                )  # never a denial
                self.assertEqual(
                    nt.io_status_block(status, 0)[:4], struct.pack("<I", value)
                )

    def test_lock_stubs_are_mediated_and_decoded(self):
        self.assertTrue({"NtLockFile", "NtUnlockFile"} <= set(nt.MEDIATED_STUBS))
        stack = bytearray(0x60)
        for index, value in (
            (4, 0x5000),
            (5, 0x5100),
            (6, 0x5200),
            (7, 0xABCD00000007),
            (8, 0x101),
            (9, 0x200),
        ):
            struct.pack_into("<Q", stack, 0x28 + 8 * (index - 4), value)
        regs = {"rcx": 0x44, "rdx": 0, "r8": 0, "r9": 0x77}
        self.assertEqual(
            nt.x64_arguments("NtLockFile", regs, bytes(stack)),
            {
                "handle": 0x44,
                "event": 0,
                "apc_routine": 0,
                "iosb": 0x5000,
                "byte_offset": 0x5100,
                "length": 0x5200,
                "key": 7,
                "fail_immediately": 1,
                "exclusive": 0,
            },
        )
        regs = {"rcx": 0x44, "rdx": 0x5000, "r8": 0x5100, "r9": 0x5200}
        self.assertEqual(
            nt.x64_arguments("NtUnlockFile", regs, bytes(stack)),
            {
                "handle": 0x44,
                "iosb": 0x5000,
                "byte_offset": 0x5100,
                "length": 0x5200,
                "key": 0x5000,
            },
        )


class PerOpenLockKeyEndToEnd(unittest.TestCase):
    """ONE in-process control of the whole change: two SQLite-style connections
    served through the armed debug
        loop (open, lock, conflicting lock, foreign unlock, close, re-lock),
        never reaching the kernel for a lock."""

    STUBS = ("NtCreateFile", "NtLockFile", "NtUnlockFile", "NtClose")

    def _call(self, dbg, loop, name, regs, stack_args=()):
        stack = bytearray(0x60)
        struct.pack_into("<Q", stack, 0, 0xABCDEF)
        for index, value in stack_args:
            struct.pack_into("<Q", stack, 0x28 + 8 * (index - 4), value)
        dbg.memory.put(0x6000, bytes(stack))
        dbg.contexts[5] = dict(regs, rsp=0x6000, rip=0, rax=0x55, r10=0)
        stub = dbg.stub_addresses[name]
        loop.step(
            nt.DebugEvent(
                nt.EXCEPTION_DEBUG_EVENT,
                1,
                5,
                exception=nt.EXCEPTION_BREAKPOINT,
                address=stub,
            )
        )
        return dbg.contexts[5], stub

    def _open(self, dbg, loop):
        name = (DATA + "\\codegraph.db").encode("utf-16-le")
        dbg.memory.put(0x3000, name)
        dbg.memory.put(0x2000, struct.pack("<HH4xQ", len(name), len(name) + 2, 0x3000))
        dbg.memory.put(0x1000, struct.pack("<I4xQQI4xQQ", 48, 0, 0x2000, 0x40, 0, 0))
        after, _ = self._call(
            dbg,
            loop,
            "NtCreateFile",
            {"rcx": 0x4000, "rdx": DB_OPEN[0], "r8": 0x1000, "r9": 0x5000},
            ((6, DB_OPEN[1]), (7, DB_OPEN[2]), (8, DB_OPEN[3])),
        )
        self.assertEqual(after["rax"], nt.STATUS_SUCCESS)
        return struct.unpack("<Q", dbg.read(0x4000, 8))[0]

    def _range(self, dbg, offset, length):
        dbg.memory.put(0x7000, struct.pack("<Q", offset))
        dbg.memory.put(0x7008, struct.pack("<Q", length))

    def _lock(self, dbg, loop, handle, offset, length, exclusive=True):
        self._range(dbg, offset, length)
        after, _ = self._call(
            dbg,
            loop,
            "NtLockFile",
            {"rcx": handle, "rdx": 0, "r8": 0, "r9": 0x8000},
            (
                (4, 0x5000),
                (5, 0x7000),
                (6, 0x7008),
                (7, 0),
                (8, 1),
                (9, int(exclusive)),
            ),
        )
        self.assertEqual(after["rip"], 0xABCDEF)  # answered: the system call never ran
        self.assertEqual(dbg.read(0x5000, 16), nt.io_status_block(after["rax"], 0))
        return after["rax"]

    def _unlock(self, dbg, loop, handle, offset, length):
        self._range(dbg, offset, length)
        after, _ = self._call(
            dbg,
            loop,
            "NtUnlockFile",
            {"rcx": handle, "rdx": 0x5000, "r8": 0x7000, "r9": 0x7008},
            ((4, 0),),
        )
        self.assertEqual(after["rip"], 0xABCDEF)
        return after["rax"]

    def test_two_connections_through_the_armed_loop(self):
        dbg = FakeDebug([])
        m, ports = make_mediator()
        loop = nt.MediatedDebugLoop(dbg, m, _deadline(), stubs=self.STUBS)
        loop.step(nt.DebugEvent(nt.CREATE_PROCESS_DEBUG_EVENT, 1, 1))
        self.assertEqual(set(loop.armed.values()), set(self.STUBS))
        first, second = self._open(dbg, loop), self._open(dbg, loop)
        self.assertNotEqual(m.served[first].lock_key, m.served[second].lock_key)
        self.assertEqual(self._lock(dbg, loop, first, LOCK_BYTE, 2), nt.STATUS_SUCCESS)
        self.assertEqual(
            self._lock(dbg, loop, second, LOCK_BYTE, 2), nt.STATUS_LOCK_NOT_GRANTED
        )
        self.assertEqual(
            self._unlock(dbg, loop, second, LOCK_BYTE, 2), nt.STATUS_RANGE_NOT_LOCKED
        )
        self.assertEqual(
            self._lock(dbg, loop, second, LOCK_BYTE, 2), nt.STATUS_LOCK_NOT_GRANTED
        )  # still held
        # The first connection closes WITHOUT unlocking: its locks go with it (B's held
        # handle keeps the object).
        after, stub = self._call(
            dbg, loop, "NtClose", {"rcx": first, "rdx": 0, "r8": 0, "r9": 0}
        )
        self.assertEqual(
            (after["rip"], after["r10"]), (stub + 3, first)
        )  # the close itself continues
        ports.close_provider(first)
        self.assertEqual(self._lock(dbg, loop, second, LOCK_BYTE, 2), nt.STATUS_SUCCESS)
        self.assertEqual(
            self._unlock(dbg, loop, second, LOCK_BYTE, 2), nt.STATUS_SUCCESS
        )
        self.assertEqual(
            self._unlock(dbg, loop, second, LOCK_BYTE, 2), nt.STATUS_RANGE_NOT_LOCKED
        )
        self.assertEqual(m.sticky, [])
        self.assertTrue(m.shutdown_census()["readable"])
        lock_log = [entry for entry in m.log if entry[0] in nt.LOCK_CALLS]
        self.assertEqual(len(lock_log), 7)
        self.assertTrue(
            all(entry[2] == "answer" for entry in lock_log)
        )  # no lock reached the kernel


class NotWired(unittest.TestCase):
    def test_production_still_refuses_and_nothing_imports_the_module(self):
        with self.assertRaises(ProjectSourceIntelligenceError) as caught:
            win.require_windows_support(_deadline())
        self.assertEqual(caught.exception.code, win.UNAVAILABLE)
        package = pathlib.Path(nt.__file__).parent
        importers = [
            p.name
            for p in package.rglob("*.py")
            if p.name != "source_intelligence_windows_nt.py"
            and "source_intelligence_windows_nt" in p.read_text()
        ]
        self.assertEqual(importers, [])
        self.assertFalse(nt.STATUS["qualified"])
        self.assertFalse(nt.STATUS["wired"])


if __name__ == "__main__":
    unittest.main()

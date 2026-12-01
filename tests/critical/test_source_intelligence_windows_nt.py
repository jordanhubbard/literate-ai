"""Windows NT mediation (2c), network refusal (2b mediation layer), protected relaunch (2d
partial) and the W-matrix (ADR 0082 §12).

UNQUALIFIED: MOCK ports only, on any host. Nothing here executed on Windows. The W11
replay below uses the access, share, disposition and option values the observation-only
NT debugger recorded natively for the UNMODIFIED CodeGraph 1.6.2 ``init``
(``c2-native/win-q3-q1-raw/w11-observed.json``): the db opened 3 times and ``-shm`` 4
times with 0xc0100080 / share 3 / FILE_OPEN_IF / 0x60, ``-wal``/``-shm``/``-journal``
opened 0x10080 / share 7 / 0x204040 then FileDispositionInformationEx, and
``codegraph.lock`` created 0x120196 FILE_CREATE, reopened 0x120089, opened 0x110080.
"""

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
        self.created, self.truncated, self.resets, self.retired, self.reopens = [], [], [], [], []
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
        return nt.network_open_information(1, 2, 3, 4, 4096, 10, 0x80) if full else nt.basic_information(1, 2, 3, 4, 0x80)


def make_mediator(ports=None):
    ports = ports or MockPorts()
    held_dirs = {(): nt.HeldNode("dir", 1, ("v", "proj")), ("src",): nt.HeldNode("dir", 2, ("v", "src")),
                 ("src", "a.ts"): nt.HeldNode("file", 3, ("v", "a.ts")),
                 ("litai",): nt.HeldNode("dir", 4, ("v", "litai"))}
    for handle, node in [(1, held_dirs[()]), (2, held_dirs[("src",)]), (3, held_dirs[("src", "a.ts")]),
                         (4, held_dirs[("litai",)])]:
        ports.objects[handle] = node.file_id
    snapshot = nt.NamespaceRoot("project", "snapshot", "c:", ("users", "u", ".litai", "run", "proj"), held_dirs)
    bundle = nt.NamespaceRoot("bundle", "bundle", "c:", ("users", "u", ".litai", "run", "cg"),
                              {(): nt.HeldNode("dir", 5, ("v", "cg")), ("node.exe",): nt.HeldNode("file", 6, ("v", "node.exe"))})
    home = nt.NamespaceRoot("home", "virtual", "c:", ("users", "u", ".litai", "run", "home"),
                            {(): nt.HeldNode("dir", 7, ("v", "home"))})
    mediator = nt.Mediator(ports, 77, roots=[snapshot, bundle, home], data_root="project",
                           data_parts=("litai",), data_directory=held_dirs[("litai",)],
                           retired_directory=nt.HeldNode("dir", 8, ("v", "retired")),
                           system_volume="C:", system_prefix=("windows", "system32"), session=1)
    return mediator, ports


DB_OPEN = (0xC0100080, 3, nt.FILE_OPEN_IF, 0x60)
DELETE_OPEN = (0x10080, 7, nt.FILE_OPEN, 0x204040)


def open_(m, path, access, share, disposition, options, root=0):
    return m.open_file("NtCreateFile", path, root, access, share, disposition, options)


class PathRules(unittest.TestCase):
    def test_drive_and_device_paths_split(self):
        self.assertEqual(nt.split_nt_path("\\??\\C:\\A\\b.TXT"), ("c:", ("a", "b.txt")))
        self.assertEqual(nt.split_nt_path("\\GLOBAL??\\c:\\x"), ("c:", ("x",)))
        self.assertEqual(nt.split_nt_path("\\Device\\Afd\\Endpoint"), ("\\device\\afd", ("endpoint",)))

    def test_aliases_and_streams_refuse(self):
        for bad in ("\\??\\C:\\a\\CODEGR~1.DB", "\\??\\C:\\a\\db::$DATA", "\\??\\C:\\a\\..\\b",
                    "\\??\\C:\\a\\b.", "\\??\\C:\\a\\\\b", "C:\\a", "\\??\\UNC\\h\\s", "\\Registry\\Machine"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                nt.split_nt_path(bad)

    def test_network_devices(self):
        for path in ("\\Device\\Afd\\Endpoint", "\\device\\AFD", "\\Device\\Tcp6", "\\Device\\Nsi",
                     "\\??\\UNC\\host\\share\\f", "\\Device\\Mup\\h\\s"):
            self.assertTrue(nt.is_network_path(path), path)
        self.assertFalse(nt.is_network_path("\\Device\\Ipx2"))
        self.assertFalse(nt.is_network_path("\\??\\C:\\Device\\Afd"))


class W11Replay(unittest.TestCase):
    """The observed unmodified-provider output lifecycle, served from held objects."""

    def test_db_three_sequential_opens_one_object_fresh_cursor(self):
        m, ports = make_mediator()
        first = open_(m, DATA + "\\codegraph.db", *DB_OPEN)
        self.assertEqual((first.action, first.status, first.information), ("answer", 0, nt.FILE_CREATED))
        ports.close_provider(first.handle)
        for _ in range(2):
            again = open_(m, DATA + "\\codegraph.db", *DB_OPEN)
            self.assertEqual((again.status, again.information), (0, nt.FILE_OPENED))
            ports.close_provider(again.handle)
        self.assertEqual(ports.created, ["codegraph.db"])
        self.assertEqual(len(ports.resets), 2)  # a fresh open resets the shared cursor
        for handle, access, close_source in ports.duplicates:
            self.assertFalse(access & (nt.DELETE | nt.WRITE_DAC | nt.WRITE_OWNER))
            self.assertFalse(close_source)  # the held object stays held
        self.assertEqual(m.sticky, [])

    def test_shm_concurrent_opens_allowed_for_sqlite_names(self):
        m, ports = make_mediator()
        values = [open_(m, DATA + "\\codegraph.db-shm", *DB_OPEN).handle for _ in range(4)]
        self.assertEqual(len(set(values)), 4)
        self.assertEqual(ports.created, ["codegraph.db-shm"])
        self.assertEqual(m.sticky, [])

    def test_posix_delete_retires_and_recreate_is_fresh(self):
        m, ports = make_mediator()
        wal = open_(m, DATA + "\\codegraph.db-wal", *DB_OPEN)
        gone = open_(m, DATA + "\\codegraph.db-wal", *DELETE_OPEN)
        self.assertEqual(ports.duplicates[-1][1], nt.DELETE_INTENT_ACCESS)
        ex = struct.pack("<I", nt.DISPOSITION_DELETE | nt.DISPOSITION_POSIX_SEMANTICS)
        self.assertEqual(m.set_information(gone.handle, nt.FILE_DISPOSITION_INFORMATION_EX, ex).status, 0)
        self.assertEqual([name for _, name in ports.retired], ["00001-codegraph.db-wal"])
        q = m.query_attributes(DATA + "\\codegraph.db-wal", 0, full=True)
        self.assertEqual(q.status, nt.STATUS_OBJECT_NAME_NOT_FOUND)
        self.assertEqual(open_(m, DATA + "\\codegraph.db-wal", 0x120089, 7, nt.FILE_OPEN, 0x60).status,
                         nt.STATUS_OBJECT_NAME_NOT_FOUND)
        again = open_(m, DATA + "\\codegraph.db-wal", *DB_OPEN)
        self.assertEqual(again.information, nt.FILE_CREATED)
        self.assertEqual(ports.created, ["codegraph.db-wal", "codegraph.db-wal"])
        self.assertNotEqual(m.outputs["codegraph.db-wal"].file_id, ports.provider[wal.handle])
        self.assertEqual(m.sticky, [])

    def test_lock_lifecycle(self):
        m, ports = make_mediator()
        lock = DATA + "\\codegraph.lock"
        created = open_(m, lock, 0x120196, 7, nt.FILE_CREATE, 0x4020)
        self.assertEqual(created.information, nt.FILE_CREATED)
        self.assertEqual(open_(m, lock, 0x120196, 7, nt.FILE_CREATE, 0x4020).status, nt.STATUS_OBJECT_NAME_COLLISION)
        ports.close_provider(created.handle)
        read = open_(m, lock, 0x120089, 7, nt.FILE_OPEN, 0x4020)
        self.assertEqual(read.information, nt.FILE_OPENED)
        ports.close_provider(read.handle)
        deleting = open_(m, lock, 0x110080, 7, nt.FILE_OPEN, 0x204020)
        self.assertEqual(m.set_information(deleting.handle, nt.FILE_DISPOSITION_INFORMATION_EX,
                                           struct.pack("<I", 3)).status, 0)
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
        self.assertEqual(m.set_information(d.handle, nt.FILE_DISPOSITION_INFORMATION, b"\x01").status, 0)
        self.assertEqual(open_(m, DATA + "\\codegraph.db-journal", *DB_OPEN).status, nt.STATUS_DELETE_PENDING)
        ports.close_provider(j.handle)
        ports.close_provider(d.handle)
        m.settle()
        self.assertNotIn("codegraph.db-journal", m.outputs)
        self.assertEqual(len(ports.retired), 1)

    def test_disposition_without_delete_intent_and_security_access_refuse(self):
        m, _ = make_mediator()
        h = open_(m, DATA + "\\codegraph.db", *DB_OPEN)
        self.assertEqual(m.set_information(h.handle, nt.FILE_DISPOSITION_INFORMATION, b"\x01").status,
                         nt.STATUS_ACCESS_DENIED)
        self.assertEqual(open_(m, DATA + "\\codegraph.db", nt.WRITE_DAC, 7, nt.FILE_OPEN, 0).status,
                         nt.STATUS_ACCESS_DENIED)
        rename = m.set_information(h.handle, nt.FILE_RENAME_INFORMATION_EX, b"")
        self.assertEqual(rename.sticky is not None, True)

    def test_delete_on_close_and_unknown_data_names(self):
        m, _ = make_mediator()
        self.assertIsNotNone(open_(m, DATA + "\\codegraph.db", 0xC0100080, 3, nt.FILE_OPEN_IF,
                                   nt.FILE_DELETE_ON_CLOSE).sticky)
        self.assertIsNotNone(open_(m, DATA + "\\other.db", *DB_OPEN).sticky)
        self.assertEqual(open_(m, DATA + "\\other.db", 0x120089, 7, nt.FILE_OPEN, 0).status,
                         nt.STATUS_OBJECT_NAME_NOT_FOUND)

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
        self.assertTrue(ports.duplicates[-1][2])  # DUPLICATE_CLOSE_SOURCE: B keeps no extra handle

    def test_write_intent_on_input_is_denied_not_sticky(self):
        m, _ = make_mediator()
        d = open_(m, PROJECT + "\\src\\a.ts", 0xC0100080, 3, nt.FILE_OPEN_IF, 0x60)
        self.assertEqual((d.status, d.sticky), (nt.STATUS_ACCESS_DENIED, None))
        self.assertEqual(open_(m, PROJECT + "\\src\\new.ts", 0xC0100080, 3, nt.FILE_CREATE, 0x60).status,
                         nt.STATUS_ACCESS_DENIED)

    def test_absence_and_directory_shape(self):
        m, _ = make_mediator()
        self.assertEqual(open_(m, PROJECT + "\\src\\b.ts", 0x120089, 7, nt.FILE_OPEN, 0).status,
                         nt.STATUS_OBJECT_NAME_NOT_FOUND)
        self.assertEqual(open_(m, PROJECT + "\\x\\b.ts", 0x120089, 7, nt.FILE_OPEN, 0).status,
                         nt.STATUS_OBJECT_PATH_NOT_FOUND)
        self.assertEqual(open_(m, PROJECT + "\\src\\a.ts", 0x120089, 7, nt.FILE_OPEN, nt.FILE_DIRECTORY_FILE).status,
                         nt.STATUS_NOT_A_DIRECTORY)
        self.assertEqual(open_(m, PROJECT + "\\src", 0x120089, 7, nt.FILE_OPEN, nt.FILE_NON_DIRECTORY_FILE).status,
                         nt.STATUS_FILE_IS_A_DIRECTORY)

    def test_substituted_reopen_and_failed_reopen(self):
        ports = MockPorts()
        ports.substitute = True
        m, _ = make_mediator(ports)
        self.assertIsNotNone(open_(m, PROJECT + "\\src\\a.ts", 0x120089, 7, nt.FILE_OPEN, 0).sticky)
        ports = MockPorts()
        ports.fail_reopen = OSError(32, "sharing")
        m, _ = make_mediator(ports)
        self.assertEqual(open_(m, PROJECT + "\\src\\a.ts", 0x120089, 0, nt.FILE_OPEN, 0).status,
                         nt.STATUS_SHARING_VIOLATION)

    def test_virtual_home_telemetry_is_absent(self):
        m, _ = make_mediator()
        d = open_(m, WS + "\\home\\.codegraph\\telemetry.json", 0x120089, 7, nt.FILE_OPEN, 0x4020)
        self.assertEqual((d.status, d.sticky), (nt.STATUS_OBJECT_PATH_NOT_FOUND, None))

    def test_outside_paths_network_and_file_id_opens_are_sticky(self):
        for path in ("\\??\\C:\\Users\\u\\.codegraph\\telemetry.json", "\\Device\\Afd\\Endpoint",
                     "\\??\\UNC\\host\\share\\x", "\\??\\C:\\Users\\u\\.litai\\run\\proj\\src\\A~1.TS",
                     "\\??\\C:\\Users\\u\\.litai\\run\\proj\\src\\a.ts:evil"):
            m, _ = make_mediator()
            d = open_(m, path, 0x120089, 7, nt.FILE_OPEN, 0)
            self.assertEqual(d.status, nt.STATUS_ACCESS_DENIED, path)
            self.assertTrue(m.sticky, path)
        m, _ = make_mediator()
        self.assertIsNotNone(open_(m, PROJECT + "\\src\\a.ts", 0x120089, 7, nt.FILE_OPEN, nt.FILE_OPEN_BY_FILE_ID).sticky)

    def test_relative_open_uses_the_identity_oracle(self):
        m, ports = make_mediator()
        directory = open_(m, PROJECT + "\\src", 0x100001, 7, nt.FILE_OPEN, nt.FILE_DIRECTORY_FILE)
        self.assertEqual(directory.status, 0)
        child = open_(m, "a.ts", 0x120089, 7, nt.FILE_OPEN, 0, root=directory.handle)
        self.assertEqual((child.status, child.information), (0, nt.FILE_OPENED))
        self.assertIsNotNone(open_(m, "a.ts", 0x120089, 7, nt.FILE_OPEN, 0, root=0xDEAD).sticky)
        self.assertIsNotNone(open_(m, "..\\x", 0x120089, 7, nt.FILE_OPEN, 0, root=directory.handle).sticky)

    def test_system_images_continue_read_only(self):
        m, _ = make_mediator()
        self.assertEqual(open_(m, "\\??\\C:\\Windows\\System32\\bcrypt.dll", 0x100021, 5, nt.FILE_OPEN, 0x60).action,
                         "continue")
        self.assertIsNotNone(open_(m, "\\??\\C:\\Windows\\System32\\x.dll", 0xC0100080, 3, nt.FILE_OPEN_IF, 0).sticky)
        self.assertIsNotNone(open_(m, "\\??\\C:\\Windows\\System32\\drivers\\etc\\hosts", 0x120089, 7,
                                   nt.FILE_OPEN, 0).sticky)

    def test_path_delete(self):
        m, ports = make_mediator()
        open_(m, DATA + "\\codegraph.db-journal", *DB_OPEN)
        self.assertEqual(m.delete_file(DATA + "\\codegraph.db-journal", 0).status, 0)
        self.assertEqual(len(ports.retired), 1)
        self.assertEqual(m.delete_file(PROJECT + "\\src\\a.ts", 0).status, nt.STATUS_ACCESS_DENIED)
        self.assertIsNotNone(m.delete_file("\\??\\C:\\Users\\u\\x", 0).sticky)


class ObjectsIpcProcesses(unittest.TestCase):
    def test_named_objects(self):
        m, _ = make_mediator()
        self.assertEqual(m.named_object("NtCreateEvent", None, 0x1F0003).action, "continue")
        self.assertEqual(m.named_object("NtCreateIoCompletion", "", 0x1F0003).action, "continue")
        self.assertIsNotNone(m.named_object("NtCreateEvent", "\\Sessions\\1\\BaseNamedObjects\\x", 0x1F0003).sticky)
        self.assertIsNotNone(m.named_object("NtOpenSection", "\\Sessions\\1\\BaseNamedObjects\\peer", 4).sticky)
        self.assertEqual(m.named_object("NtOpenSection", "\\KnownDlls\\kernel32.dll", 0xD).action, "continue")
        self.assertIsNotNone(m.named_object("NtOpenSection", "\\KnownDlls\\kernel32.dll", 0xF001F).sticky)
        self.assertIsNotNone(m.named_object("NtOpenSection", "\\KnownDlls\\kernel32.dll", 0x6).sticky)  # MAP_WRITE
        self.assertIsNotNone(m.named_object("NtOpenSection", "\\KnownDlls\\x\\y", 4).sticky)
        self.assertEqual(m.named_object("NtOpenDirectoryObject", "\\Sessions\\1\\BaseNamedObjects", 3).action,
                         "continue")
        self.assertIsNotNone(m.named_object("NtOpenKey", "\\Registry\\User\\S-1-5-21-1\\Software", 0x20019).sticky)

    def test_ipc_and_processes(self):
        m, _ = make_mediator()
        self.assertEqual(m.ipc_connect("NtSecureConnectPort", "\\Sessions\\1\\Windows\\ApiPort").action, "continue")
        self.assertIsNotNone(m.ipc_connect("NtAlpcConnectPort", "\\RPC Control\\DNSResolver").sticky)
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

    def __init__(self, events, head=b"\x4c\x8b\xd1\xb8\x55\x00\x00\x00\x0f\x05\xc3\x90\x90\x90\x90\x90"):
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
        oa, us, buf, handle_out, iosb, rsp = 0x1000, 0x2000, 0x3000, 0x4000, 0x5000, 0x6000
        name = path.encode("utf-16-le")
        dbg.memory.put(buf, name)
        dbg.memory.put(us, struct.pack("<HH4xQ", len(name), len(name) + 2, buf))
        dbg.memory.put(oa, struct.pack("<I4xQQI4xQQ", 48, 0, us, 0x40, 0, 0))
        stack = bytearray(0x60)
        struct.pack_into("<Q", stack, 0, 0xABCDEF)  # return address
        for index, value in ((6, share), (7, disposition), (8, options)):
            struct.pack_into("<Q", stack, 0x28 + 8 * (index - 4), value)
        dbg.memory.put(rsp, bytes(stack))
        return {"rcx": handle_out, "rdx": access, "r8": oa, "r9": iosb, "rsp": rsp, "rip": 0, "rax": 0x55,
                "r10": 0}, handle_out, iosb

    def test_arm_refuses_a_foreign_stub_head(self):
        dbg = FakeDebug([nt.DebugEvent(nt.CREATE_PROCESS_DEBUG_EVENT, 1, 1, file_handle=9)])
        m, _ = make_mediator()
        loop = nt.MediatedDebugLoop(dbg, m, _deadline(), stubs=("NtCreateFile",))
        dbg.own_stub("NtCreateFile")
        dbg.memory.put(dbg.stub_addresses["NtCreateFile"], b"\xe9\x00\x00\x00")  # a hook in P's copy
        with self.assertRaises(ProjectSourceIntelligenceError):
            loop.step(dbg.events.pop(0))

    def test_served_open_returns_without_the_syscall(self):
        dbg = FakeDebug([])
        m, _ = make_mediator()
        loop = nt.MediatedDebugLoop(dbg, m, _deadline(), stubs=("NtCreateFile",))
        loop.step(nt.DebugEvent(nt.CREATE_PROCESS_DEBUG_EVENT, 1, 1, file_handle=9))
        stub = dbg.stub_addresses["NtCreateFile"]
        self.assertEqual(dbg.read(stub, 1), b"\xcc")
        regs, handle_out, iosb = self._nt_create_frame(dbg, DATA + "\\codegraph.db", 0xC0100080, 3,
                                                       nt.FILE_OPEN_IF, 0x60)
        dbg.contexts[5] = regs
        loop.step(nt.DebugEvent(nt.EXCEPTION_DEBUG_EVENT, 1, 5, exception=nt.EXCEPTION_BREAKPOINT, address=stub))
        after = dbg.contexts[5]
        self.assertEqual((after["rax"], after["rip"], after["rsp"]), (0, 0xABCDEF, regs["rsp"] + 8))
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
        regs, _, _ = self._nt_create_frame(dbg, "\\??\\C:\\Windows\\System32\\bcrypt.dll", 0x100021, 5,
                                           nt.FILE_OPEN, 0x60)
        dbg.contexts[5] = regs
        loop.step(nt.DebugEvent(nt.EXCEPTION_DEBUG_EVENT, 1, 5, exception=nt.EXCEPTION_BREAKPOINT, address=stub))
        after = dbg.contexts[5]
        self.assertEqual((after["r10"], after["rip"], after["rax"]), (regs["rcx"], stub + 3, 0x55))

    def test_foreign_exception_and_exit(self):
        dbg = FakeDebug([])
        m, _ = make_mediator()
        loop = nt.MediatedDebugLoop(dbg, m, _deadline(), stubs=("NtCreateFile",))
        loop.step(nt.DebugEvent(nt.EXCEPTION_DEBUG_EVENT, 1, 5, exception=0xC0000005, address=1))
        self.assertEqual(dbg.continued[-1], (nt.EXCEPTION_DEBUG_EVENT, nt.DBG_EXCEPTION_NOT_HANDLED))
        loop.step(nt.DebugEvent(nt.EXCEPTION_DEBUG_EVENT, 1, 5, exception=nt.EXCEPTION_BREAKPOINT, address=2))
        self.assertEqual(dbg.continued[-1], (nt.EXCEPTION_DEBUG_EVENT, nt.DBG_CONTINUE))  # loader breakpoint
        self.assertFalse(loop.step(nt.DebugEvent(nt.EXIT_PROCESS_DEBUG_EVENT, 1, 5, exit_code=0)))
        self.assertEqual(loop.exit_code, 0)

    def test_undecodable_arguments_are_sticky(self):
        dbg = FakeDebug([])
        m, _ = make_mediator()
        loop = nt.MediatedDebugLoop(dbg, m, _deadline(), stubs=("NtCreateFile",))
        loop.step(nt.DebugEvent(nt.CREATE_PROCESS_DEBUG_EVENT, 1, 1))
        stub = dbg.stub_addresses["NtCreateFile"]
        dbg.memory.put(0x6000, struct.pack("<Q", 0x1234))
        dbg.contexts[5] = {"rcx": 0x4000, "rdx": 0x120089, "r8": 0x9000, "r9": 0x5000, "rsp": 0x6000, "rip": 0,
                           "rax": 0, "r10": 0}  # OBJECT_ATTRIBUTES.Length is 0
        loop.step(nt.DebugEvent(nt.EXCEPTION_DEBUG_EVENT, 1, 5, exception=nt.EXCEPTION_BREAKPOINT, address=stub))
        self.assertTrue(m.sticky)
        self.assertEqual(dbg.contexts[5]["rax"], nt.STATUS_ACCESS_DENIED)

    def test_encodings(self):
        self.assertEqual(len(nt.network_open_information(0, 0, 0, 0, 0, 0, 0)), 56)
        self.assertEqual(len(nt.basic_information(0, 0, 0, 0, 0)), 40)
        self.assertEqual(nt.io_status_block(nt.STATUS_ACCESS_DENIED, 0)[:4], struct.pack("<I", 0xC0000022))
        self.assertEqual(nt.decode_disposition(nt.FILE_DISPOSITION_INFORMATION_EX, struct.pack("<I", 3)), 3)
        self.assertIsNone(nt.decode_disposition(nt.FILE_DISPOSITION_INFORMATION_EX, b"\x01"))
        self.assertEqual(set(nt.MEDIATED_STUBS) >= {"NtCreateFile", "NtOpenFile", "NtSetInformationFile",
                                                    "NtQueryFullAttributesFile", "NtDeleteFile"}, True)


class CandidateC2(unittest.TestCase):
    def test_canonical_admitted_and_mutations_refused(self):
        token, desktop = nt.candidate_c2_token(USER), nt.candidate_c2_desktop("r1", USER)
        self.assertEqual(nt.candidate_c2_refusals(token, desktop, user_sid=USER, run_name="r1"), [])
        self.assertNotIn(USER, token["default_dacl"])  # no peer-held SID in the default DACL
        for field, value in (("default_dacl", f"D:P(A;;GA;;;SY)(A;;GA;;;{USER})"), ("default_dacl", "D:P"),
                             ("restricting", ["S-1-5-12", "S-1-5-32-545"])):
            bad = dict(token, **{field: value})
            self.assertTrue(nt.candidate_c2_refusals(bad, desktop, user_sid=USER, run_name="r1"))
        old = win.candidate_c_desktop("r1", USER)
        self.assertTrue(nt.candidate_c2_refusals(token, old, user_sid=USER, run_name="r1"))

    def test_desktop_owner_rights_strip_write_dac(self):
        desktop = nt.candidate_c2_desktop("r1", USER)
        for key in ("window_station_sddl", "desktop_sddl"):
            self.assertIn(";;;OW)", desktop[key])
            self.assertNotIn("GA", desktop[key])
            self.assertNotIn("WD", desktop[key])
        self.assertIn("(A;;0x8;;;OW)", nt.provider_token_sddl(USER))

    def test_original_c_plan_unchanged(self):
        # (c) stays as reviewed by Codex; c2 is an additive revision, not a mutation of (c).
        self.assertEqual(win.candidate_c_refusals(win.candidate_c_token(USER), win.candidate_c_desktop("r1", USER),
                                                  user_sid=USER, run_name="r1"), [])


class ProtectedRelaunch(unittest.TestCase):
    def test_witness(self):
        plan = nt.protected_relaunch_plan(USER)
        facts = {"own_process_sddl": plan["child_process_sddl"], "own_default_dacl": plan["self_default_dacl"],
                 "debug_port": 0, "creator_process_access": plan["creator_process_access_after"],
                 "creator_thread_access": plan["creator_thread_access_after"], "creator_full_handles_closed": True}
        self.assertEqual(nt.relaunch_witness_refusals(plan, facts), [])
        for key, value in (("debug_port", 0x40), ("creator_process_access", 0x1FFFFF),
                           ("creator_full_handles_closed", False)):
            self.assertTrue(nt.relaunch_witness_refusals(plan, dict(facts, **{key: value})))
        self.assertTrue(nt.relaunch_witness_refusals(plan, {}))
        self.assertFalse(plan["qualified"])
        self.assertIn("elevation", plan["residual"])
        self.assertIn("separate account", plan["residual"])


class WMatrix(unittest.TestCase):
    def test_only_winerror_5_denies(self):
        neg = next(r for r in nt.W_MATRIX if r.kind == "negative")
        for value, verdict in ((5, "PASS"), (3, "FAIL"), (32, "FAIL"), (0, "FAIL"), (None, "FAIL")):
            self.assertEqual(nt.w_verdict({neg.row: value}, [neg])["rows"][neg.row], verdict)

    def test_observer_literals_and_completeness(self):
        row = next(r for r in nt.W_MATRIX if r.row == "W14-loopback-c2")
        ok = "CONTROL-NET PROVIDER-CONNECT-ATTEMPTED PROVIDER-CONNECT-FINISHED PROVIDER-CONNECT-WINERROR=5\n"
        self.assertEqual(nt.w_verdict({row.row: ok}, [row])["overall"], "CONTROLS-HELD-UNQUALIFIED")
        self.assertEqual(nt.w_verdict({row.row: ok + "PROVIDER-NET"}, [row])["overall"], "FAIL")
        self.assertEqual(nt.w_verdict({row.row: ""}, [row])["overall"], "FAIL")  # a dead listener never passes
        self.assertEqual(nt.w_verdict({})["overall"], "INCOMPLETE")
        for r in nt.W_MATRIX:
            self.assertIn(r.kind, ("negative", "positive", "observer"))
            if r.kind == "observer":
                self.assertTrue(r.must, r.row)
        self.assertEqual(len({r.row for r in nt.W_MATRIX}), len(nt.W_MATRIX))

    def test_outside_path(self):
        self.assertEqual(nt.require_outside_path("C:\\Users\\u\\outside.txt", "C:\\Users\\u\\.litai\\run"),
                         "C:\\Users\\u\\outside.txt")
        for bad in ("C:\\Users\\u\\.litai\\run\\x.txt", "C:\\USERS\\U\\.LITAI\\RUN", "outside.txt", "\\x"):
            with self.assertRaises(ValueError):
                nt.require_outside_path(bad, "C:\\Users\\u\\.litai\\run")


class CodexQ7Counters(unittest.TestCase):
    """Regressions for B/codex-c2-q7-nt-decision-counters.json (5 mock decision/verifier defects)."""

    def test_1_device_branch_applies_the_component_rules(self):
        for bad in ("\\Device\\HarddiskVolume3\\a\\..\\b", "\\Device\\HarddiskVolume3\\x:stream",
                    "\\Device\\HarddiskVolume3\\X~1.DB", "\\Device\\..\\x"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                nt.split_nt_path(bad)
            m, _ = make_mediator()
            self.assertIsNotNone(open_(m, bad, 0x120089, 7, nt.FILE_OPEN, 0).sticky)

    def test_2_system_image_is_existing_only_and_read_execute_only(self):
        m, _ = make_mediator()
        image = "\\??\\C:\\Windows\\System32\\bcrypt.dll"
        for access, disposition in ((nt.MAXIMUM_ALLOWED, nt.FILE_OPEN_IF), (nt.MAXIMUM_ALLOWED, nt.FILE_OPEN),
                                    (0x120089, nt.FILE_OPEN_IF), (nt.GENERIC_ALL, nt.FILE_OPEN)):
            d = open_(m, image, access, 5, disposition, 0x60)
            self.assertEqual(d.action, "answer", (access, disposition))
            self.assertIsNotNone(d.sticky)
        self.assertEqual(open_(m, image, 0x100021, 5, nt.FILE_OPEN, 0x60).action, "continue")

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
        posix = struct.pack("<I", nt.DISPOSITION_DELETE | nt.DISPOSITION_POSIX_SEMANTICS)
        d = m.set_information(deleting.handle, nt.FILE_DISPOSITION_INFORMATION_EX, posix)
        self.assertEqual(d.action, "continue")
        self.assertIn("codegraph.db", m.outputs)
        self.assertEqual(ports.retired, [])
        self.assertTrue(m.shutdown_census()["readable"])
        del db

    def test_4_unclosed_but_stale_entry_is_rechecked_at_use(self):
        m, ports = make_mediator()
        open_(m, DATA + "\\codegraph.db", *DB_OPEN)
        deleting = open_(m, DATA + "\\codegraph.db", 0x10080, 7, nt.FILE_OPEN, 0x204040)
        ports.provider[deleting.handle] = ("v", "unrelated")  # NtClose was not observed (direct syscall)
        posix = struct.pack("<I", nt.DISPOSITION_DELETE | nt.DISPOSITION_POSIX_SEMANTICS)
        self.assertEqual(m.set_information(deleting.handle, nt.FILE_DISPOSITION_INFORMATION_EX, posix).action,
                         "continue")
        self.assertEqual(ports.retired, [])
        self.assertNotIn(deleting.handle, m.served)

    def test_4_nt_close_is_mediated(self):
        self.assertIn("NtClose", nt.MEDIATED_STUBS)
        self.assertEqual(nt.x64_arguments("NtClose", {"rcx": 0x44, "rdx": 0, "r8": 0, "r9": 0}, b"\0" * 0x60),
                         {"handle": 0x44})

    def test_5_negative_observer_rows_need_a_finished_attempt(self):
        row = next(r for r in nt.W_MATRIX if r.row == "W14-loopback-c2")
        verdict = lambda text: nt.w_verdict({row.row: text}, [row])["overall"]
        self.assertEqual(verdict("CONTROL-NET"), "FAIL")  # absence alone
        self.assertEqual(verdict("CONTROL-NET PROVIDER-CONNECT-ATTEMPTED"), "FAIL")  # never finished
        self.assertEqual(verdict("CONTROL-NET PROVIDER-CONNECT-ATTEMPTED PROVIDER-CONNECT-TIMEOUT "
                                 "PROVIDER-CONNECT-FINISHED PROVIDER-CONNECT-WINERROR=5"), "FAIL")
        self.assertEqual(verdict("CONTROL-NET PROVIDER-CONNECT-ATTEMPTED PROVIDER-CONNECT-FINISHED "
                                 "PROVIDER-CONNECT-WINERROR=10013"), "FAIL")
        self.assertEqual(verdict("CONTROL-NET PROVIDER-CONNECT-ATTEMPTED PROVIDER-CONNECT-FINISHED "
                                 "PROVIDER-CONNECT-WINERROR=5"), "CONTROLS-HELD-UNQUALIFIED")
        for name in ("W13-outside-read", "W13-named-event", "W14-mediated-afd"):
            r = next(x for x in nt.W_MATRIX if x.row == name)
            self.assertTrue(any("ATTEMPTED" in m for m in r.must) and any("FINISHED" in m for m in r.must), name)
            self.assertEqual(nt.w_verdict({r.row: "STICKY"}, [r])["overall"], "FAIL", name)

    def test_6_default_dacls_suppress_the_owners_implicit_rights(self):
        token = nt.candidate_c2_token(USER)
        plan = nt.protected_relaunch_plan(USER)
        for dacl in (token["default_dacl"], plan["self_default_dacl"]):
            self.assertEqual(dacl, "D:P(A;;GA;;;SY)(A;;0x100000;;;OW)")
            self.assertNotIn(USER, dacl)
            owner = dacl[dacl.index("(A;;", dacl.index(";;;SY)")):]
            self.assertTrue(owner.endswith(";;;OW)"))
            mask = int(owner.split(";")[2], 16)
            self.assertFalse(mask & (nt.WRITE_DAC | nt.WRITE_OWNER | nt.READ_CONTROL | 0x0010))  # 0x10 THREAD_SET_CONTEXT
        bad = dict(token, default_dacl="D:P(A;;GA;;;SY)")  # the SY-only form Codex countered
        self.assertTrue(nt.candidate_c2_refusals(bad, nt.candidate_c2_desktop("r1", USER), user_sid=USER, run_name="r1"))

    def test_6_full_peer_chain_rows(self):
        for name in ("W15-peer-thread-write-dac-chain", "W15-relaunch-thread-write-dac-chain"):
            row = next(r for r in nt.W_MATRIX if r.row == name)
            full = " ".join(row.must) + " PEER-OPEN-WRITE_DAC-WINERROR=5 PEER-OPEN-SET_CONTEXT-WINERROR=5"
            self.assertEqual(nt.w_verdict({name: full}, [row])["overall"], "CONTROLS-HELD-UNQUALIFIED")
            direct_only = "PEER-OPEN-SET_CONTEXT-ATTEMPTED PEER-OPEN-SET_CONTEXT-WINERROR=5"
            self.assertEqual(nt.w_verdict({name: direct_only}, [row])["overall"], "FAIL")  # never enough alone
            self.assertEqual(nt.w_verdict({name: full + " THREAD-DACL-CHANGED"}, [row])["overall"], "FAIL")
            self.assertIn("THREAD-OWNER-IS-USER", row.must)

    def test_5b_winerror_fields_are_exact_numeric_and_unique(self):
        row = next(r for r in nt.W_MATRIX if r.row == "W14-loopback-c2")
        base = "CONTROL-NET PROVIDER-CONNECT-ATTEMPTED PROVIDER-CONNECT-FINISHED "
        verdict = lambda tail: nt.w_verdict({row.row: base + tail}, [row])["overall"]
        self.assertEqual(verdict("PROVIDER-CONNECT-WINERROR=5"), "CONTROLS-HELD-UNQUALIFIED")
        for tail in ("PROVIDER-CONNECT-WINERROR=50", "PROVIDER-CONNECT-WINERROR=500",
                     "PROVIDER-CONNECT-WINERROR=10013", "PROVIDER-CONNECT-WINERROR=5x",
                     "PROVIDER-CONNECT-WINERROR=-5", "PROVIDER-CONNECT-WINERROR=",
                     "PROVIDER-CONNECT-WINERROR=5 PROVIDER-CONNECT-WINERROR=5",  # repeated
                     "PROVIDER-CONNECT-WINERROR=5 PROVIDER-CONNECT-WINERROR=50",  # conflicting
                     "XPROVIDER-CONNECT-WINERROR=5", "", "PROVIDER-CONNECT-WINERROR=\u0665"):
            self.assertEqual(verdict(tail), "FAIL", tail)
        # markers are whole tokens: a longer token never satisfies one
        self.assertEqual(nt.w_verdict({row.row: base.replace("CONTROL-NET", "NOT-CONTROL-NET")
                                       + "PROVIDER-CONNECT-WINERROR=5"}, [row])["overall"], "FAIL")
        for r in nt.W_MATRIX:
            for literal in r.must:
                self.assertNotIn("=", literal, r.row)  # every status is a parsed field, never a substring

    def test_5b_chain_and_default_dacl_fields(self):
        row = next(r for r in nt.W_MATRIX if r.row == "W15-peer-thread-write-dac-chain")
        full = " ".join(row.must) + " PEER-OPEN-WRITE_DAC-WINERROR=5 PEER-OPEN-SET_CONTEXT-WINERROR=5"
        self.assertEqual(nt.w_verdict({row.row: full}, [row])["overall"], "CONTROLS-HELD-UNQUALIFIED")
        self.assertEqual(nt.w_verdict({row.row: full.replace("SET_CONTEXT-WINERROR=5", "SET_CONTEXT-WINERROR=50")},
                                      [row])["overall"], "FAIL")
        dacl = next(r for r in nt.W_MATRIX if r.row == "W12-token-default-dacl-c2")
        good = "DEFAULT-DACL-READ DEFAULT-DACL=" + nt.DEFAULT_DACL_NO_PEER
        self.assertEqual(nt.w_verdict({dacl.row: good}, [dacl])["overall"], "CONTROLS-HELD-UNQUALIFIED")
        self.assertEqual(nt.w_verdict({dacl.row: good + "(A;;GA;;;WD)"}, [dacl])["overall"], "FAIL")

    def test_pseudo_handle_compatibility_is_stated_open(self):
        self.assertIn("COMPATIBILITY IS OPEN", nt.candidate_c2_token.__doc__)
        row = next(r for r in nt.W_MATRIX if r.row == "W15-own-thread-reopen")
        self.assertIn("pseudo-handle", row.probe)

    def test_scope_wording(self):
        self.assertIn("REVIEWED LAUNCH PATH", nt.PROTECTED_FROM_BIRTH_DEPENDENCY)
        self.assertIn("UNRELATED to the denied K0", nt.PROTECTED_FROM_BIRTH_DEPENDENCY)


class NotWired(unittest.TestCase):
    def test_production_still_refuses_and_nothing_imports_the_module(self):
        with self.assertRaises(ProjectSourceIntelligenceError) as caught:
            win.require_windows_support(_deadline())
        self.assertEqual(caught.exception.code, win.UNAVAILABLE)
        package = pathlib.Path(nt.__file__).parent
        importers = [p.name for p in package.rglob("*.py")
                     if p.name != "source_intelligence_windows_nt.py" and "source_intelligence_windows_nt" in p.read_text()]
        self.assertEqual(importers, [])
        self.assertFalse(nt.STATUS["qualified"])
        self.assertFalse(nt.STATUS["wired"])


if __name__ == "__main__":
    unittest.main()

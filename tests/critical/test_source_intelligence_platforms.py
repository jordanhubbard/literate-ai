"""Platform profiles of the closed provider broker (ADR 0082 §12).

COMPILED / UNIT-ONLY. Nothing here executes on x86_64, Windows or macOS:
there are no workers and no dispatch is authorized. Most x86_64 fixtures are
SYNTHETIC ELF images, ld.so.caches and bundle trees with SYNTHETIC rows. The
REVIEWED x86_64 1.6.2 row is exercised against the REAL published tarball
only when ``C2_X86_REVIEWED_TARBALL`` names it (members are copied as data
from memory, never executed). The Windows and macOS ports are mocks. Every
native positive stays OPEN; the x86_64 profile stays unqualified.
"""

from __future__ import annotations

import ctypes
import ctypes.util
import errno
import hashlib
import json
import os
import shutil
import stat
import struct
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from literate_ai import protected_owner as po
from literate_ai import source_intelligence_arch as arch
from literate_ai import source_intelligence_binding as binding
from literate_ai import source_intelligence_broker as sb
from literate_ai import source_intelligence_darwin as darwin
from literate_ai import source_intelligence_windows as win
from literate_ai.project_source_index import ProjectSourceIntelligenceError

X = arch.X86_64
A = arch.AARCH64
COOKIE = 0x0123456789ABCDEF
# The aarch64 F1/F2/policy bytes P2-P11 exercised (captured before the
# profile refactor; c2-platform-logs/aarch64-policy-before.json).
AARCH64_F1_ZERO = "a6ea4137311757967e132be6f56d275e77997809a74b6f0d20ade9f47620f97b"
AARCH64_F1_COOKIE = "641e4b66f6052c4585001e5f6a65ca5c88179fb537b4f2f5cf6b39c0f4f1d436"
AARCH64_F2 = "c77d8cd1c4b70cca2f52fde720332587c96b6ade4fe36bb26b4e3089846183cd"
AARCH64_POLICY = (
    "sha256:f94c3910a539c207511bc54fe2c9ef6b99d42ba86e177a8f7897d3d22f19581f"
)


def run_bpf(program: bytes, data: bytes) -> int:
    """Classic BPF subset the compiler emits: ld abs w, jeq k, jge k, ret k."""
    rows = [struct.unpack_from("<HBBI", program, i) for i in range(0, len(program), 8)]
    pc, accumulator = 0, 0
    for _ in range(100_000):
        code, jt, jf, k = rows[pc]
        if code == 0x20:
            (accumulator,) = struct.unpack_from("<I", data, k)
            pc += 1
        elif code == 0x15:
            pc += 1 + (jt if accumulator == k else jf)
        elif code == 0x35:
            pc += 1 + (jt if accumulator >= k else jf)
        elif code == 0x06:
            return k
        else:
            raise AssertionError(f"opcode {code:#x}")
    raise AssertionError("no return")


def seccomp_data(audit, number, args=()):
    values = list(args) + [0] * (6 - len(args))
    return struct.pack("<iIQ6Q", number, audit, 0, *values)


def expected(profile, name, args):
    """The reviewed table semantics, independent of the compiler (P10 model)."""
    a = list(args) + [0] * (6 - len(args))
    n = profile.syscalls
    if name in sb.KERNEL_ALLOWED + profile.kernel_allowed_extra + sb.STAGE_ONLY:
        return sb.RET_ALLOW
    if (
        name in sb.REFUSED_EPERM + profile.refused_eperm_extra
        or n[name] in profile.xattr_numbers
    ):
        return sb.RET_ERRNO | errno.EPERM
    if name in sb.REFUSED_ENOSYS + profile.refused_enosys_extra:
        return sb.RET_ERRNO | errno.ENOSYS
    if name in sb.SIGNAL_CHECKED:
        return sb.RET_TRACE | n[name]
    if name == "clone":
        return (
            sb.RET_ALLOW
            if a[0] == sb.THREAD_CLONE_FLAGS
            else sb.RET_ERRNO | errno.EPERM
        )
    checked = {
        "ioctl": (1, sb.IOCTL_ALLOWED, errno.ENOTTY),
        "fcntl": (1, sb.FCNTL_ALLOWED, errno.EINVAL),
        "prctl": (0, sb.PRCTL_ALLOWED, errno.EPERM),
        "socketpair": (0, (1,), errno.EPERM),
    }
    checked.update(
        {
            row[0]: ((row[1] - 16) // 8, row[2], row[3])
            for row in profile.argument_checked_extra
        }
    )
    if name in checked:
        index, allowed, denial = checked[name]
        return sb.RET_ALLOW if a[index] in allowed else sb.RET_ERRNO | denial
    if name == "prlimit64":
        return sb.RET_ALLOW if a[0] == 0 else sb.RET_ERRNO | errno.EPERM
    if name in sb.NULL_PATH_FORMS:
        if a[5] == COOKIE:
            return sb.RET_ALLOW if a[1] == 0 else sb.RET_ERRNO | errno.EPERM
        return sb.RET_TRACE | n[name]
    if name in sb.DESCRIPTOR_SERVED:
        return sb.RET_TRACE | n[name]
    if name in sb.PATH_SERVED + profile.legacy_served:
        return sb.RET_USER_NOTIF if a[5] == COOKIE else sb.RET_TRACE | n[name]
    return sb.RET_TRACE | sb.DEFAULT_TRACE_DATA


class X86PolicyTests(unittest.TestCase):
    """The x86_64 F1/F2 compiled from the profile, checked by an independent
    interpreter and model (P10 discipline). COMPILED, NOT EXECUTED."""

    def test_aarch64_policy_bytes_are_unchanged_by_the_profile_refactor(self):
        self.assertEqual(hashlib.sha256(sb.compile_f1(0)).hexdigest(), AARCH64_F1_ZERO)
        self.assertEqual(
            hashlib.sha256(sb.compile_f1(COOKIE)).hexdigest(), AARCH64_F1_COOKIE
        )
        self.assertEqual(hashlib.sha256(sb.compile_f2()).hexdigest(), AARCH64_F2)
        self.assertEqual(sb.policy_identity(), AARCH64_POLICY)
        self.assertNotEqual(sb.policy_identity(X), AARCH64_POLICY)

    def test_every_x86_64_name_and_argument_variant_matches_the_model(self):
        program = sb.compile_f1(COOKIE, X)
        variants = (
            [0] * 6,
            [sb.THREAD_CLONE_FLAGS],
            [0x4000000],
            [0, 0, 0, 0, 0, COOKIE],
            [3, 0, 0, 0, 0, COOKIE],
            [3, 0x5421],
            [0, 15],
            [arch.ARCH_SET_FS],
            [arch.ARCH_GET_FS],
            [0x1001],
            [7, 1030],
            [2**64 - 1] * 6,
        )
        mismatches, rows = [], 0
        for name, number in X.syscalls.items():
            for args in variants:
                rows += 1
                got = run_bpf(program, seccomp_data(X.audit_arch, number, args))
                if got != expected(X, name, args):
                    mismatches.append((name, args, hex(got)))
        self.assertEqual(mismatches, [])
        self.assertGreater(rows, 2000)
        known = set(X.syscalls.values())
        for number in range(0, 600):
            if number not in known:
                self.assertEqual(
                    run_bpf(program, seccomp_data(X.audit_arch, number)),
                    sb.RET_TRACE | sb.DEFAULT_TRACE_DATA,
                )

    def test_x32_and_foreign_architectures_are_killed(self):
        program = sb.compile_f1(COOKIE, X)
        read = X.syscalls["read"]
        self.assertEqual(
            run_bpf(program, seccomp_data(X.audit_arch, arch.X32_SYSCALL_BIT | read)),
            sb.RET_KILL_PROCESS,
        )
        self.assertEqual(
            run_bpf(program, seccomp_data(X.audit_arch, 0x7FFFFFFF)),
            sb.RET_KILL_PROCESS,
        )
        for foreign in (arch.AUDIT_ARCH_AARCH64, 0x40000003):  # aarch64, i386
            self.assertEqual(
                run_bpf(program, seccomp_data(foreign, read)), sb.RET_KILL_PROCESS
            )
        # and the aarch64 program kills x86_64
        self.assertEqual(
            run_bpf(
                sb.compile_f1(COOKIE), seccomp_data(X.audit_arch, A.syscalls["read"])
            ),
            sb.RET_KILL_PROCESS,
        )

    def test_legacy_path_calls_are_served_never_continued(self):
        program = sb.compile_f1(COOKIE, X)
        for name in X.legacy_served:
            number = X.syscalls[name]
            self.assertEqual(
                run_bpf(program, seccomp_data(X.audit_arch, number)),
                sb.RET_TRACE | number,
            )
            self.assertEqual(
                run_bpf(
                    program, seccomp_data(X.audit_arch, number, [0, 0, 0, 0, 0, COOKIE])
                ),
                sb.RET_USER_NOTIF,
            )
            self.assertNotIn(name, sb.KERNEL_ALLOWED + X.kernel_allowed_extra)

    def test_f2_refuses_the_hand_over_calls_on_x86_64(self):
        program = sb.compile_f2(X)
        for name in sb.STAGE_ONLY:
            self.assertEqual(
                run_bpf(program, seccomp_data(X.audit_arch, X.syscalls[name])),
                sb.RET_ERRNO | errno.EPERM,
            )
        self.assertEqual(
            run_bpf(program, seccomp_data(X.audit_arch, X.syscalls["read"])),
            sb.RET_ALLOW,
        )

    @unittest.skipUnless(
        ctypes.util.find_library("seccomp"), "libseccomp (the P10 reference) is absent"
    )
    def test_both_tables_equal_libseccomp(self):
        library = ctypes.CDLL(ctypes.util.find_library("seccomp"))
        resolve = library.seccomp_syscall_resolve_name_arch
        resolve.argtypes = [ctypes.c_uint32, ctypes.c_char_p]
        resolve.restype = ctypes.c_int
        for profile in (A, X):
            wrong = {
                name: (number, resolve(profile.audit_arch, name.encode()))
                for name, number in profile.syscalls.items()
                if resolve(profile.audit_arch, name.encode()) != number
            }
            self.assertEqual(wrong, {}, profile.name)
        self.assertEqual(
            X.xattr_numbers,
            tuple(
                resolve(X.audit_arch, n.encode())
                for n in (
                    "setxattr",
                    "lsetxattr",
                    "fsetxattr",
                    "getxattr",
                    "lgetxattr",
                    "fgetxattr",
                    "listxattr",
                    "llistxattr",
                    "flistxattr",
                    "removexattr",
                    "lremovexattr",
                    "fremovexattr",
                )
            ),
        )


# ----------------------------------------------------------------------------
# x86_64 registers, rewind and re-entry (stubbed ports; no kernel)


class _X86Ports(sb.Ports):
    def __init__(self, registers):
        super().__init__(arch=X)
        self.calls: list[tuple] = []
        self._registers = registers
        self._operation = sb.OP_EXIT

    def registers(self, tid):
        return list(self._registers[tid])

    def set_registers(self, tid, registers):
        self.calls.append(("set_registers", tid, tuple(registers)))
        self._registers[tid] = list(registers)

    def set_number(self, tid, number):
        self.calls.append(("set_number", tid, number))
        self._registers[tid][X.nr] = number & 0xFFFFFFFFFFFFFFFF

    def resume(self, tid, signal_number=0):
        self.calls.append(("resume", tid, signal_number))

    def step_syscall(self, tid):
        self.calls.append(("step_syscall", tid))

    def kill(self):
        self.calls.append(("kill",))

    def operation(self, tid):
        return self._operation

    def event_message(self, tid):
        return 0


def x86_registers(number, args, rip=0x401000, rax=None):
    registers = [0] * X.regset_words
    X.place_arguments(registers, args)
    registers[X.nr] = number
    registers[X.result] = (-errno.ENOSYS) & 0xFFFFFFFFFFFFFFFF if rax is None else rax
    registers[X.pc] = rip
    return registers


def x86_broker(registers):
    ports = _X86Ports({7: registers})
    broker = sb.Broker.__new__(sb.Broker)
    broker.arch, broker.sys = X, X.syscalls
    broker.deadline = sb.Deadline(60)
    broker.ports = ports
    broker.sticky, broker.pending, broker.deferred = [], {}, []
    broker.tids, broker.busy, broker.leader, broker.cookie = {7}, None, 7, COOKIE
    broker.counters = {
        k: 0
        for k in (
            "trace_stops",
            "copy_out",
            "copy_in_chunks",
            "copy_in_bytes",
            "addfd",
            "rewrites",
            "reentries_validated",
            "deferred",
            "oracle",
            "listing_entries",
            "listing_bytes",
            "injected",
        )
    }
    broker.served, broker.refused = {}, {}
    broker.namespace = broker.outputs = None  # the copy-out stage needs neither
    broker.cwd = "/"
    reader, writer = os.pipe()
    broker.co_r = reader
    broker._test_pipe = (reader, writer)
    return broker, ports


class X86RegisterTests(unittest.TestCase):
    """x86_64 ``user_regs_struct``: the number in orig_rax, the result in
    rax, arguments in rdi rsi rdx r10 r8 r9 (cookie r9), rewind rip -= 2 with
    rax reloaded. Stubbed ports: helper-level, not a kernel claim."""

    def tearDown(self):
        for fd in getattr(self, "_fds", ()):
            os.close(fd)

    def broker(self, registers):
        broker, ports = x86_broker(registers)
        self._fds = broker._test_pipe
        return broker, ports

    def test_layout_constants(self):
        self.assertEqual((X.nr, X.result, X.pc, X.rewind), (15, 10, 16, 2))
        self.assertEqual(X.args, (14, 13, 12, 7, 9, 8))
        self.assertEqual(X.regset_words * 8, 216)
        self.assertEqual(
            (A.nr, A.result, A.pc, A.rewind, A.regset_words * 8), (8, 0, 32, 4, 272)
        )

    def test_legacy_open_copies_its_path_out_through_x86_argument_registers(self):
        pointer = 0x7FFF0010
        saved = x86_registers(X.syscalls["open"], [pointer, os.O_RDONLY, 0])
        broker, ports = self.broker(saved)
        broker._seccomp(7, X.syscalls["open"])
        self.assertEqual(broker.served.get("legacy:open"), 1)
        set_registers = [c for c in ports.calls if c[0] == "set_registers"][0][2]
        self.assertEqual(
            [set_registers[i] for i in X.args[:3]],
            [sb.FD_COPY_OUT, pointer, sb.PAGE - (pointer & (sb.PAGE - 1))],
        )
        self.assertIn(("set_number", 7, X.syscalls["write"]), ports.calls)
        self.assertEqual(ports.calls[-1], ("step_syscall", 7))
        # The injected write faults: the ORIGINAL open is answered EFAULT in
        # rax at its exit stop, every argument register restored.
        exit_registers = list(ports._registers[7])
        exit_registers[X.result] = (-errno.EFAULT) & 0xFFFFFFFFFFFFFFFF
        ports._registers[7] = exit_registers
        ports.calls.clear()
        broker._on_syscall_stop(7)
        final = [c for c in ports.calls if c[0] == "set_registers"][-1][2]
        self.assertEqual(sb._signed(final[X.result]), -errno.EFAULT)
        self.assertEqual([final[i] for i in X.args], X.arguments(saved))
        self.assertEqual(final[X.pc], saved[X.pc])
        self.assertEqual(ports.calls[-1], ("resume", 7, 0))
        self.assertNotIn(7, broker.pending)

    def test_legacy_canonical_views(self):
        self.assertEqual(
            X.canonical("open", [1, 2, 3, 0, 0, 0])[:2],
            ("openat", [arch.AT_FDCWD, 1, 2, 3, 0, 0]),
        )
        self.assertEqual(
            X.canonical("lstat", [1, 2, 0, 0, 0, 0])[:2],
            ("newfstatat", [arch.AT_FDCWD, 1, 2, arch.AT_SYMLINK_NOFOLLOW, 0, 0]),
        )
        self.assertEqual(
            X.canonical("rmdir", [9, 0, 0, 0, 0, 0])[1][2], arch.AT_REMOVEDIR
        )
        self.assertEqual(
            X.canonical("rename", [1, 2, 0, 0, 0, 0])[1],
            [arch.AT_FDCWD, 1, arch.AT_FDCWD, 2, 0, 0],
        )
        self.assertEqual(
            A.canonical("openat", [1, 2, 3, 4, 5, 6]),
            ("openat", [1, 2, 3, 4, 5, 6], False),
        )

    def test_continue_rewinds_two_bytes_and_reloads_rax(self):
        saved = x86_registers(X.syscalls["fstat"], [3, 0x7000], rip=0x401002)
        broker, ports = self.broker(saved)
        broker.pending[7] = sb._Pending("gen", saved, at="exit")
        broker._answer(7, ("continue",))
        rewound = [c for c in ports.calls if c[0] == "set_registers"][-1][2]
        self.assertEqual(rewound[X.pc], 0x401000)
        self.assertEqual(
            rewound[X.result], X.syscalls["fstat"]
        )  # the syscall insn reads rax
        self.assertEqual(
            broker.pending[7].expect,
            (X.syscalls["fstat"], tuple(X.arguments(saved)), 0x401002),
        )

    def test_descriptor_answer_puts_the_cookie_in_r9(self):
        saved = x86_registers(
            X.syscalls["openat"],
            [arch.AT_FDCWD & 0xFFFFFFFFFFFFFFFF, 0x7000, 0],
            rip=0x401002,
        )
        broker, ports = self.broker(saved)
        broker.pending[7] = sb._Pending("gen", saved, at="exit")
        broker._answer(7, ("fd", 99, os.O_RDONLY, 0))
        rewound = [c for c in ports.calls if c[0] == "set_registers"][-1][2]
        self.assertEqual(rewound[8], COOKIE)  # r9 = args[5]
        self.assertEqual(rewound[X.pc], 0x401000)
        number, arguments, pointer = broker.pending[7].expect
        self.assertEqual(
            (number, arguments[5], pointer), (X.syscalls["openat"], COOKIE, 0x401002)
        )

    def test_reentry_mismatch_on_orig_rax_is_refused_without_pt_cont(self):
        saved = x86_registers(X.syscalls["fstat"], [3, 0x7000], rip=0x401002)
        observed = list(saved)
        observed[X.nr] = X.syscalls["openat"]
        broker, ports = self.broker(observed)
        broker.pending[7] = sb._Pending(
            "reentry",
            saved,
            expect=(saved[X.nr], tuple(X.arguments(saved)), saved[X.pc]),
        )
        broker.busy = 7
        broker._seccomp(7, X.syscalls["openat"])
        self.assertIn(("set_number", 7, -1), ports.calls)
        self.assertIn(("kill",), ports.calls)
        self.assertFalse([c for c in ports.calls if c[0] in ("resume", "step_syscall")])
        self.assertTrue(
            any(s.startswith("reentry_mismatch:fstat->openat") for s in broker.sticky)
        )

    def test_reentry_with_a_changed_r9_or_rip_is_refused(self):
        saved = x86_registers(X.syscalls["fstat"], [3, 0x7000], rip=0x401002)
        for index, value in ((8, 1), (X.pc, 0x401004)):
            observed = list(saved)
            observed[index] = value
            broker, ports = self.broker(observed)
            broker.pending[7] = sb._Pending(
                "reentry",
                saved,
                expect=(saved[X.nr], tuple(X.arguments(saved)), saved[X.pc]),
            )
            broker._seccomp(7, X.syscalls["fstat"])
            self.assertIn(("kill",), ports.calls)
            self.assertNotIn(("resume", 7, 0), ports.calls)
            os.close(broker._test_pipe[0]), os.close(broker._test_pipe[1])
        self._fds = ()

    def test_exact_reentry_is_resumed(self):
        saved = x86_registers(X.syscalls["fstat"], [3, 0x7000], rip=0x401002)
        broker, ports = self.broker(list(saved))
        broker.pending[7] = sb._Pending(
            "reentry",
            saved,
            expect=(saved[X.nr], tuple(X.arguments(saved)), saved[X.pc]),
        )
        broker._seccomp(7, X.syscalls["fstat"])
        self.assertEqual(ports.calls, [("resume", 7, 0)])

    def test_notification_of_a_foreign_audit_arch_is_refused(self):
        saved = x86_registers(
            X.syscalls["openat"], [0, 0x7000, 0, 0, 0, COOKIE], rip=0x401002
        )
        broker, ports = self.broker(saved)
        broker.listener = 5
        pending = sb._Pending("fd", saved, descriptor=(0, os.O_RDONLY, 0))
        sent = []

        def ioctl(fd, request, payload):
            if request == sb.NOTIF_RECV:
                raw = struct.pack(
                    "<QIIiIQ",
                    1,
                    7,
                    0,
                    X.syscalls["openat"],
                    arch.AUDIT_ARCH_AARCH64,
                    0x401002,
                )
                return raw + struct.pack("<6Q", *X.arguments(saved))
            sent.append(request)
            return payload

        poller = SimpleNamespace(register=lambda *a: None, poll=lambda *a: [(5, 1)])
        with (
            patch.object(sb, "_ioctl", ioctl),
            patch.object(sb.select, "poll", lambda: poller),
        ):
            broker._serve_notification(7, pending)
        self.assertIn("notification_mismatch", broker.sticky)
        self.assertNotIn(sb.NOTIF_ADDFD, sent)

    def test_stat_answers_use_the_x86_64_struct_stat(self):
        status = ("file", 0o100444, 12345, 77)
        packed = X.pack_stat(status, 1000, 1000)
        self.assertEqual(len(packed), 144)
        dev, ino, nlink, mode = struct.unpack_from("<QQQI", packed)
        self.assertEqual((ino, nlink, mode), (77, 1, 0o100444))
        self.assertEqual(struct.unpack_from("<q", packed, 48)[0], 12345)  # st_size
        self.assertEqual(len(A.pack_stat(status, 1000, 1000)), 128)


class X86PortsTests(unittest.TestCase):
    """``Ports`` on x86_64: 216-byte NT_PRSTATUS; the number is orig_rax
    (no NT_ARM_SYSTEM_CALL). A fake ptrace emulates the regset I/O."""

    def test_set_number_writes_orig_rax_only(self):
        state = list(range(100, 127))

        class Fake(sb.Ports):
            requests = []

            def ptrace(self, request, tid, address=None, data=None):
                self.requests.append((request, address))
                vector = (ctypes.c_uint64 * 2).from_address(data)
                buffer = (ctypes.c_uint64 * X.regset_words).from_address(vector[0])
                if request == sb.PT_GETREGSET:
                    for i, value in enumerate(state):
                        buffer[i] = value
                    vector[1] = X.regset_words * 8
                else:
                    state[:] = list(buffer)
                return 0

        ports = Fake(arch=X)
        ports.set_number(7, -1)
        self.assertEqual(state[X.nr], 0xFFFFFFFFFFFFFFFF)
        self.assertEqual(
            [v for i, v in enumerate(state) if i != X.nr],
            [v for i, v in enumerate(range(100, 127)) if i != X.nr],
        )
        self.assertNotIn(
            arch.NT_ARM_SYSTEM_CALL, [address for _r, address in Fake.requests]
        )
        with self.assertRaises(ValueError):
            ports.set_registers(7, [0] * A.regset_words)


class X86GatingTests(unittest.TestCase):
    """Implemented-but-unqualified x86_64 refuses typed BEFORE any execution."""

    def test_require_support_refuses_unqualified_x86_64_before_any_probe(self):
        forks = []
        with (
            patch.object(sb.platform, "machine", lambda: "x86_64"),
            patch.object(sb.sys, "platform", "linux"),
            patch.object(
                sb.os,
                "fork",
                lambda: (
                    forks.append(1) or (_ for _ in ()).throw(AssertionError("forked"))
                ),
            ),
        ):
            with self.assertRaises(ProjectSourceIntelligenceError) as raised:
                sb.require_support(sb.Deadline(30))
        self.assertEqual(raised.exception.code, sb.UNAVAILABLE)
        self.assertIn("never executed natively", raised.exception.message)
        self.assertEqual(forks, [])
        self.assertNotIn("x86_64", sb.SUPPORTED_ARCHITECTURES)

    def test_an_unqualified_profile_never_launches(self):
        broker = sb.Broker.__new__(sb.Broker)
        broker.arch, broker.deadline = X, sb.Deadline(30)
        with patch.object(
            sb.os, "fork", lambda: (_ for _ in ()).throw(AssertionError("forked"))
        ):
            with self.assertRaises(ProjectSourceIntelligenceError) as raised:
                broker.launch()
        self.assertEqual(raised.exception.code, sb.UNAVAILABLE)

    def test_protected_owner_x86_64_entry_is_implemented_but_refuses(self):
        calls = []
        with (
            patch.object(po.platform, "machine", lambda: "x86_64"),
            patch.object(po.sys, "platform", "linux"),
            patch.object(po, "_ENTRY_SEEN", False),
            patch.object(po, "_WITNESS", None),
            patch.dict(os.environ, {}, clear=False),
            patch.object(po, "_libc", lambda: calls.append("libc")),
            patch.object(po, "_ENTRY_FAILURE", None),
        ):
            os.environ.pop(po.ENVIRONMENT, None)
            po.reexec_protected([])
            failure = po._ENTRY_FAILURE
        self.assertIn("implemented but unqualified", failure)
        self.assertEqual(calls, [])
        self.assertEqual(po._NR["x86_64"], {"close_range": 436, "execveat": 322})


# ----------------------------------------------------------------------------
# x86_64 binding fixtures (SYNTHETIC ELF64 images and ld.so.cache)


def elf(machine, interpreter=None, needed=()):
    """A minimal little-endian ELF64 with PT_LOAD (whole file at vaddr 0),
    optional PT_INTERP and a PT_DYNAMIC with DT_STRTAB/DT_NEEDED."""
    strings = b"\0" + b"".join(name.encode() + b"\0" for name in needed)
    offsets, cursor = [], 1
    for name in needed:
        offsets.append(cursor)
        cursor += len(name) + 1
    headers = 3
    interp = (interpreter.encode() + b"\0") if interpreter else b""
    base = 64 + 56 * headers
    interp_at, strings_at = base, base + len(interp)
    dynamic_at = (strings_at + len(strings) + 7) & ~7
    dynamic = (
        b"".join(struct.pack("<qQ", 1, o) for o in offsets)
        + struct.pack("<qQ", 5, strings_at)
        + struct.pack("<qQ", 0, 0)
    )
    total = dynamic_at + len(dynamic)
    header = (
        b"\x7fELF"
        + bytes([2, 1, 1])
        + bytes(9)
        + struct.pack(
            "<HHIQQQIHHHHHH", 3, machine, 1, 0, 64, 0, 0, 64, 56, headers, 64, 0, 0
        )
    )
    programs = struct.pack("<IIQQQQQQ", 1, 5, 0, 0, 0, total, total, 0x1000)
    programs += struct.pack(
        "<IIQQQQQQ",
        3 if interp else 6,
        4,
        interp_at,
        interp_at,
        interp_at,
        len(interp),
        len(interp),
        1,
    )
    programs += struct.pack(
        "<IIQQQQQQ",
        2,
        6,
        dynamic_at,
        dynamic_at,
        dynamic_at,
        len(dynamic),
        len(dynamic),
        8,
    )
    body = header + programs + interp + strings
    return body + bytes(dynamic_at - len(body)) + dynamic


def ld_cache(entries):
    """A new-format glibc ld.so.cache: (flags, soname, path) entries."""
    head = b"glibc-ld.so.cache1.1" + struct.pack("<I", len(entries)) + bytes(24)
    table_end = 48 + 24 * len(entries)
    strings, rows = b"", b""
    for flags, key, value in entries:
        key_at = table_end + len(strings)
        strings += key.encode() + b"\0"
        value_at = table_end + len(strings)
        strings += value.encode() + b"\0"
        rows += struct.pack("<iIIIQ", flags, key_at, value_at, 0, 0)
    return head + rows + strings


class X86BindingTests(unittest.TestCase):
    """The x86_64 profile's binding machinery on SYNTHETIC fixtures."""

    def setUp(self):
        self.base = Path(tempfile.mkdtemp(prefix="c2-x86-binding-"))
        self.addCleanup(shutil.rmtree, self.base, True)

    def test_elf_machine_check_refuses_a_foreign_image(self):
        image = self.base / "node"
        image.write_bytes(
            elf(arch.EM_X86_64, "/lib64/ld-linux-x86-64.so.2", ["libc.so.6"])
        )
        parsed = binding._elf(str(image), arch.EM_X86_64)
        self.assertEqual(
            parsed,
            {"interpreter": "/lib64/ld-linux-x86-64.so.2", "needed": ["libc.so.6"]},
        )
        with self.assertRaises(ProjectSourceIntelligenceError) as raised:
            binding._elf(str(image), arch.EM_AARCH64)
        self.assertEqual(raised.exception.code, binding.SHAPE)

    def test_ld_cache_selects_only_the_profile_flags(self):
        cache = self.base / "ld.so.cache"
        cache.write_bytes(
            ld_cache(
                [
                    (A.ld_cache_flags, "libc.so.6", "/lib/aarch64-linux-gnu/libc.so.6"),
                    (X.ld_cache_flags, "libc.so.6", "/lib/x86_64-linux-gnu/libc.so.6"),
                    (0x0003, "libc.so.6", "/lib/i386/libc.so.6"),
                ]
            )
        )
        self.assertEqual(
            binding._ld_cache(str(cache), X.ld_cache_flags),
            {"libc.so.6": "/lib/x86_64-linux-gnu/libc.so.6"},
        )
        self.assertEqual(
            binding._ld_cache(str(cache), A.ld_cache_flags),
            {"libc.so.6": "/lib/aarch64-linux-gnu/libc.so.6"},
        )
        broken = self.base / "broken"
        broken.write_bytes(
            b"glibc-ld.so.cache1.1" + struct.pack("<I", 1000) + bytes(24)
        )
        with self.assertRaises(ProjectSourceIntelligenceError):
            binding._ld_cache(str(broken), X.ld_cache_flags)

    def test_a_profile_without_a_reviewed_row_refuses_unreviewed_before_any_read(self):
        reads = []
        aarch64_only = {
            key: row
            for key, row in binding.REVIEWED_SHAPES.items()
            if key[0] == "aarch64"
        }
        with (
            patch.dict(binding.REVIEWED_SHAPES, aarch64_only, clear=True),
            patch.object(binding, "read_finite", lambda *a, **k: reads.append(a)),
            patch.object(binding.shutil, "which", lambda *a, **k: reads.append(a)),
        ):
            with self.assertRaises(ProjectSourceIntelligenceError) as raised:
                binding.derive_case_c(
                    "codegraph", machine="x86_64", deadline=sb.Deadline(30)
                )
        self.assertEqual(raised.exception.code, binding.PROFILE_UNREVIEWED)
        self.assertEqual(reads, [])

    def test_the_reviewed_x86_64_row_is_the_anchored_review(self):
        row = binding.REVIEWED_SHAPES[("x86_64", "1.6.2")]
        arm = binding.REVIEWED_SHAPES[("aarch64", "1.6.2")]
        self.assertEqual(
            binding.PACKAGES["x86_64"], "@colbymchenry/codegraph-linux-x64"
        )
        self.assertEqual(row["launcher"], arm["launcher"])  # byte-identical launcher
        self.assertEqual(
            row["shim"], arm["shim"]
        )  # the arch-independent installed shim
        self.assertEqual(row["interpreter"], "/lib64/ld-linux-x86-64.so.2")
        self.assertEqual(set(binding.BUNDLE_PINS) - set(row), set())
        self.assertEqual(
            set(binding.BUNDLE_PINS) & set(arm), set()
        )  # aarch64 row unchanged
        anchor = binding.ACQUISITION_ANCHORS[("x86_64", "1.6.2")]
        self.assertEqual(anchor["shasum"], "7fca3d49db06571846ca98bca778c4ee6e83553c")
        self.assertTrue(anchor["integrity"].startswith("sha512-DJWizz1q"))
        self.assertFalse(arch.X86_64.qualified)  # bound and reviewed is NOT qualified

    def test_an_unqualified_profile_blocks_planning_without_binding(self):
        with (
            patch.object(sb.platform, "machine", lambda: "x86_64"),
            patch.object(sb.sys, "platform", "linux"),
        ):
            with self.assertRaises(ProjectSourceIntelligenceError) as raised:
                sb.require_qualified_profile()
        self.assertEqual(raised.exception.code, sb.UNAVAILABLE)
        sb.require_qualified_profile("aarch64")  # the qualified profile passes

    def bundle(self, pins=False):
        """A SYNTHETIC installed x86_64 CodeGraph tree (never real bytes)."""
        prefix = self.base / "prefix"
        installed = prefix / "lib" / "node_modules" / "@colbymchenry" / "codegraph"
        platform_dir = (
            installed / "node_modules" / "@colbymchenry" / "codegraph-linux-x64"
        )
        (platform_dir / "bin").mkdir(parents=True)
        (platform_dir / "lib" / "kernel").mkdir(parents=True)
        (platform_dir / "lib" / "dist" / "bin").mkdir(parents=True)
        shim = installed / "npm-shim.js"
        shim.write_text("#!/usr/bin/env node\n// SYNTHETIC test shim\n")
        (installed / "package.json").write_text(
            json.dumps(
                {
                    "name": "@colbymchenry/codegraph",
                    "version": "9.9.9-synthetic",
                    "bin": {"codegraph": "npm-shim.js"},
                    "optionalDependencies": {
                        "@colbymchenry/codegraph-linux-x64": "9.9.9-synthetic"
                    },
                }
            )
        )
        launcher = platform_dir / "bin" / "codegraph"
        launcher.write_text(
            "#!/bin/sh\n"
            + "\n".join(binding.LAUNCHER_ASSIGNMENTS)
            + "\n"
            + binding.LAUNCHER_EXEC
            + "\n"
        )
        keys = {
            "cpu": ["x64"],
            "description": "s",
            "files": ["*"],
            "license": "MIT",
            "name": "@colbymchenry/codegraph-linux-x64",
            "os": ["linux"],
            "repository": "r",
            "version": "9.9.9-synthetic",
        }
        (platform_dir / "package.json").write_text(json.dumps(keys))
        loader = self.base / "ld-linux-x86-64.so.2"
        loader.write_bytes(elf(arch.EM_X86_64))
        library = self.base / "libsynthetic.so.1"
        library.write_bytes(elf(arch.EM_X86_64))
        (platform_dir / "node").write_bytes(
            elf(arch.EM_X86_64, str(loader), ["libsynthetic.so.1"])
        )
        (platform_dir / "lib" / "kernel" / "codegraph-kernel.node").write_bytes(
            elf(arch.EM_X86_64, None, ["libsynthetic.so.1"])
        )
        (platform_dir / "lib" / "dist" / "bin" / "codegraph.js").write_text(
            "// synthetic\n"
        )
        cache = self.base / "ld.so.cache"
        cache.write_bytes(
            ld_cache([(X.ld_cache_flags, "libsynthetic.so.1", str(library))])
        )
        bindir = self.base / "bin"
        bindir.mkdir()
        (bindir / "codegraph").symlink_to(shim)
        os.chmod(bindir / "codegraph", 0o755)
        os.chmod(shim, 0o755)
        row = {
            "installed_package": "@colbymchenry/codegraph",
            "platform_package_keys": tuple(sorted(keys)),
            "shim": "sha256:" + hashlib.sha256(shim.read_bytes()).hexdigest(),
            "launcher": "sha256:" + hashlib.sha256(launcher.read_bytes()).hexdigest(),
        }
        if pins:

            def digest(path):
                return "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest()

            lib = platform_dir / "lib"
            row.update(
                platform_package=digest(platform_dir / "package.json"),
                node=digest(platform_dir / "node"),
                addon=digest(lib / "kernel" / "codegraph-kernel.node"),
                interpreter=str(loader),
                lib_tree=binding.lib_tree_digest(
                    (p.relative_to(lib).as_posix(), digest(p))
                    for p in lib.rglob("*")
                    if p.is_file()
                ),
            )
        self.platform_dir = platform_dir
        return bindir, cache, loader, library, row

    def test_a_synthetic_reviewed_x86_64_row_binds_the_whole_chain(self):
        bindir, cache, loader, library, row = self.bundle()
        with (
            patch.dict(binding.REVIEWED_SHAPES, {("x86_64", "9.9.9-synthetic"): row}),
            patch.object(binding, "LD_CACHE_HOST", str(cache)),
        ):
            bound = binding.derive_case_c(
                "codegraph",
                search_path=str(bindir),
                machine="x86_64",
                deadline=sb.Deadline(30),
            )
        self.assertEqual(bound.loader.host, str(loader))
        self.assertEqual(bound.loader.mode, 0o100)
        keys = {item.key for item in bound.files}
        self.assertIn(str(library), keys)
        self.assertIn(binding.ENTRY, keys)
        self.assertIn(binding.LD_CACHE, keys)
        self.assertEqual(bound.argv_prefix[0], str(loader))
        self.assertFalse(bound.case_a["executed"])

    def test_a_synthetic_x86_64_row_refuses_an_aarch64_library_in_the_closure(self):
        bindir, cache, _loader, library, row = self.bundle()
        library.write_bytes(elf(arch.EM_AARCH64))
        with (
            patch.dict(binding.REVIEWED_SHAPES, {("x86_64", "9.9.9-synthetic"): row}),
            patch.object(binding, "LD_CACHE_HOST", str(cache)),
        ):
            with self.assertRaises(ProjectSourceIntelligenceError) as raised:
                binding.derive_case_c(
                    "codegraph",
                    search_path=str(bindir),
                    machine="x86_64",
                    deadline=sb.Deadline(30),
                )
        self.assertEqual(raised.exception.code, binding.SHAPE)

    def test_a_synthetic_x86_64_row_refuses_an_aarch64_cache_entry(self):
        bindir, cache, _loader, library, row = self.bundle()
        cache.write_bytes(
            ld_cache([(A.ld_cache_flags, "libsynthetic.so.1", str(library))])
        )
        with (
            patch.dict(binding.REVIEWED_SHAPES, {("x86_64", "9.9.9-synthetic"): row}),
            patch.object(binding, "LD_CACHE_HOST", str(cache)),
        ):
            with self.assertRaises(ProjectSourceIntelligenceError) as raised:
                binding.derive_case_c(
                    "codegraph",
                    search_path=str(bindir),
                    machine="x86_64",
                    deadline=sb.Deadline(30),
                )
        self.assertIn("not resolvable through ld.so.cache", raised.exception.message)

    def derive_synthetic(self, bindir, cache, row, machine="x86_64"):
        with (
            patch.dict(binding.REVIEWED_SHAPES, {(machine, "9.9.9-synthetic"): row}),
            patch.object(binding, "LD_CACHE_HOST", str(cache)),
        ):
            return binding.derive_case_c(
                "codegraph",
                search_path=str(bindir),
                machine=machine,
                deadline=sb.Deadline(30),
            )

    def test_every_whole_bundle_pin_refuses_a_one_byte_change(self):
        bindir, cache, _loader, _library, row = self.bundle(pins=True)
        self.derive_synthetic(bindir, cache, row)  # the pinned synthetic bundle binds
        for relative in (
            "node",
            "lib/kernel/codegraph-kernel.node",
            "lib/dist/bin/codegraph.js",
            "package.json",
        ):
            with self.subTest(member=relative):
                path = self.platform_dir / relative
                original = path.read_bytes()
                changed = bytearray(original)
                if relative == "package.json":  # stay valid JSON: one value byte
                    changed[original.index(b'"description": "s"') + 16] = ord("t")
                else:
                    changed[-2] ^= 0x01
                path.write_bytes(bytes(changed))
                try:
                    with self.assertRaises(ProjectSourceIntelligenceError) as raised:
                        self.derive_synthetic(bindir, cache, row)
                    self.assertEqual(raised.exception.code, binding.SHAPE)
                finally:
                    path.write_bytes(original)
        wrong = dict(row, interpreter="/lib64/other-loader.so")
        with self.assertRaises(ProjectSourceIntelligenceError):
            self.derive_synthetic(bindir, cache, wrong)

    def test_x86_64_images_under_the_aarch64_profile_refuse(self):
        bindir, cache, _loader, _library, row = self.bundle()
        # the same synthetic x86_64 images presented as an aarch64 bundle
        arm_dir = self.platform_dir.parent / "codegraph-linux-arm64"
        self.platform_dir.rename(arm_dir)
        meta = json.loads((arm_dir / "package.json").read_text())
        meta.update(name="@colbymchenry/codegraph-linux-arm64", cpu=["arm64"])
        (arm_dir / "package.json").write_text(json.dumps(meta))
        installed = arm_dir.parent.parent.parent
        package = json.loads((installed / "package.json").read_text())
        package["optionalDependencies"] = {
            "@colbymchenry/codegraph-linux-arm64": "9.9.9-synthetic"
        }
        (installed / "package.json").write_text(json.dumps(package))
        with self.assertRaises(ProjectSourceIntelligenceError) as raised:
            self.derive_synthetic(bindir, cache, row, machine="aarch64")
        self.assertEqual(raised.exception.code, binding.SHAPE)
        self.assertIn("ELF machine", raised.exception.message)

    def test_protected_owner_interpreter_machine_check(self):
        image = self.base / "python"
        image.write_bytes(elf(arch.EM_X86_64, "/lib64/ld-linux-x86-64.so.2"))
        self.assertEqual(
            po.interpreter_of(str(image), "x86_64"), "/lib64/ld-linux-x86-64.so.2"
        )
        self.assertIsNone(po.interpreter_of(str(image), "aarch64"))


_REVIEWED_TARBALL = os.environ.get("C2_X86_REVIEWED_TARBALL", "")
_INSTALLED_SHIM = "/usr/local/lib/node_modules/@colbymchenry/codegraph"


@unittest.skipUnless(
    _REVIEWED_TARBALL
    and os.path.isfile(_REVIEWED_TARBALL)
    and os.path.isdir(_INSTALLED_SHIM),
    "C2_X86_REVIEWED_TARBALL (the published linux-x64 1.6.2 tarball) and th"
    "e installed shim",
)
class X86ReviewedBytesTests(unittest.TestCase):
    """The REVIEWED x86_64 1.6.2 row against the REAL published bytes. Members
    are read from the tarball in memory and written as plain data files (no
    extraction API, no install, no execution); only the PT_INTERP loader and
    the system libraries are synthetic (this host is aarch64)."""

    @classmethod
    def setUpClass(cls):
        import io
        import tarfile

        raw = Path(_REVIEWED_TARBALL).read_bytes()
        anchor = binding.ACQUISITION_ANCHORS[("x86_64", "1.6.2")]
        import base64

        assert (
            "sha512-" + base64.b64encode(hashlib.sha512(raw).digest()).decode()
            == anchor["integrity"]
        )
        cls.base = Path(tempfile.mkdtemp(prefix="c2-x86-reviewed-"))
        prefix = (
            cls.base / "prefix" / "lib" / "node_modules" / "@colbymchenry" / "codegraph"
        )
        prefix.mkdir(parents=True)
        for name in ("npm-shim.js", "package.json"):
            shutil.copyfile(os.path.join(_INSTALLED_SHIM, name), prefix / name)
        cls.platform_dir = (
            prefix / "node_modules" / "@colbymchenry" / "codegraph-linux-x64"
        )
        with tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz") as archive:
            for member in archive.getmembers():
                if not member.isfile():
                    continue
                relative = Path(member.name)
                if (
                    relative.parts[0] != "package"
                    or ".." in relative.parts
                    or relative.is_absolute()
                ):
                    raise AssertionError(f"unexpected member {member.name}")
                target = cls.platform_dir.joinpath(*relative.parts[1:])
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(archive.extractfile(member).read())
                os.chmod(
                    target, 0o755 if target.name in ("node", "codegraph") else 0o644
                )
        cls.loader = cls.base / "ld-linux-x86-64.so.2"
        cls.loader.write_bytes(elf(arch.EM_X86_64))
        entries = []
        for soname in (
            "libdl.so.2",
            "libstdc++.so.6",
            "libm.so.6",
            "libgcc_s.so.1",
            "libpthread.so.0",
            "libc.so.6",
        ):
            library = cls.base / soname
            library.write_bytes(elf(arch.EM_X86_64))
            entries.append((X.ld_cache_flags, soname, str(library)))
        entries.append((X.ld_cache_flags, "ld-linux-x86-64.so.2", str(cls.loader)))
        cls.cache = cls.base / "ld.so.cache"
        cls.cache.write_bytes(ld_cache(entries))
        cls.bindir = cls.base / "bin"
        cls.bindir.mkdir()
        (cls.bindir / "codegraph").symlink_to(prefix / "npm-shim.js")
        os.chmod(prefix / "npm-shim.js", 0o755)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.base, True)

    def derive(self, machine="x86_64"):
        real = os.path.realpath
        loader = str(self.loader)

        def realpath(path, *a, **k):  # this aarch64 host has no x86_64 loader
            return (
                loader if path == "/lib64/ld-linux-x86-64.so.2" else real(path, *a, **k)
            )

        with (
            patch.object(binding, "LD_CACHE_HOST", str(self.cache)),
            patch.object(binding.os.path, "realpath", realpath),
        ):
            return binding.derive_case_c(
                "codegraph",
                search_path=str(self.bindir),
                machine=machine,
                deadline=sb.Deadline(120),
            )

    def test_the_reviewed_bundle_binds_and_each_one_byte_change_refuses(self):
        bound = self.derive()
        self.assertEqual(bound.version, "1.6.2")
        digests = {item.key: item.digest for item in bound.files}
        row = binding.REVIEWED_SHAPES[("x86_64", "1.6.2")]
        self.assertEqual(digests[binding.BUNDLE + "/node"], row["node"])
        self.assertEqual(
            digests[binding.BUNDLE + "/lib/kernel/codegraph-kernel.node"], row["addon"]
        )
        self.assertEqual(bound.launcher_digest, row["launcher"])
        for relative in ("bin/codegraph", "node", "lib/kernel/codegraph-kernel.node"):
            with self.subTest(member=relative):
                path = self.platform_dir / relative
                with open(path, "r+b") as stream:
                    stream.seek(-2, os.SEEK_END)
                    original = stream.read(1)
                    stream.seek(-2, os.SEEK_END)
                    stream.write(bytes([original[0] ^ 0x01]))
                try:
                    with self.assertRaises(ProjectSourceIntelligenceError) as raised:
                        self.derive()
                    self.assertEqual(raised.exception.code, binding.SHAPE)
                finally:
                    with open(path, "r+b") as stream:
                        stream.seek(-2, os.SEEK_END)
                        stream.write(original)
        self.derive()  # restored bytes bind again

    def test_the_reviewed_x86_64_bundle_never_binds_as_aarch64(self):
        with self.assertRaises(ProjectSourceIntelligenceError) as raised:
            self.derive(machine="aarch64")
        self.assertEqual(raised.exception.code, binding.SHAPE)


# ----------------------------------------------------------------------------
# Windows (mocked ports; UNQUALIFIED design)


def _stat(mode=stat.S_IFREG | 0o644, attributes=0):
    return SimpleNamespace(st_mode=mode, st_file_attributes=attributes)


class _WinPorts:
    def __init__(self, reparse=(), active_zero=True, assign_fails=False, swap=None):
        self.events, self.closed, self.handles = [], [], iter(range(100, 1000))
        self.reparse, self.active_zero, self.assign_fails, self.swap = (
            set(reparse),
            active_zero,
            assign_fails,
            swap,
        )
        self.ids = {}

    def user_sid(self):
        return "S-1-5-21-1-2-3-1001"

    logon = "S-1-5-5-0-424242"

    def logon_sid(self):
        self.events.append(("logon_sid",))
        return self.logon

    def grant_restricted(self, path, expected):
        self.events.append(("grant", path, expected))
        if path == getattr(self, "fail_grant", None):
            raise OSError(5, "denied")

    def lstat(self, path):
        if path in self.reparse:
            return _stat(stat.S_IFDIR, win.FILE_ATTRIBUTE_REPARSE_POINT)
        return _stat(stat.S_IFREG if path.endswith(".py") else stat.S_IFDIR | 0o755)

    def open_held(self, path, share):
        self.events.append(("open_held", path, share))
        handle = next(self.handles)
        self.ids[handle] = (1, handle)
        return handle, (1, handle)

    def file_id(self, handle):
        return (9, 9) if self.swap == handle else self.ids[handle]

    def create_job(self, limits, ui, active):
        self.events.append(("job", limits, ui, active))
        return next(self.handles), next(self.handles)

    def restricted_token(self, spec):
        self.events.append(("token", spec["integrity"]))
        return next(self.handles)

    def create_suspended(self, plan, token):
        self.events.append(("suspended", plan.inherited))
        return next(self.handles), next(self.handles)

    def assign(self, job, process):
        self.events.append(("assign",))
        if self.assign_fails:
            raise OSError(5, "denied")

    def resume(self, thread):
        self.events.append(("resume",))

    def wait_job_message(self, port, timeout_ms):
        self.events.append(("wait", timeout_ms))
        return win.JOB_OBJECT_MSG_ACTIVE_PROCESS_ZERO if self.active_zero else 0

    def terminate_job(self, job):
        self.events.append(("terminate",))

    def terminate_process(self, process):
        self.events.append(("terminate_process", process))

    def wait_process(self, process, timeout_ms):
        self.events.append(("wait_process", process))
        return True

    def close(self, handle):
        self.closed.append(handle)

    def create_output(self, path, share, sddl):
        self.events.append(("create_output", path, share, sddl))
        if path.endswith(getattr(self, "fail_output", "\0")):
            raise OSError(80, "exists")
        handle = next(self.handles)
        self.ids[handle] = (2, handle)
        self.data = getattr(self, "data", {})
        self.data[handle] = b""
        return handle, (2, handle)

    def duplicate_into(self, process, handle, access):
        self.events.append(("duplicate", process, handle, access))
        return 0x400 + handle

    def read_held(self, handle, limit):
        return self.data[handle][:limit]


class WindowsOutputObjectTests(unittest.TestCase):
    """Broker-owned output objects (ADR 0082 §12): created and held share-READ
    with a protected DACL, duplicated into the provider with read/write only,
    read back through the held handle. UNQUALIFIED; no mediation exists."""

    root = os.path.abspath(os.sep + "run")

    def test_outputs_are_created_share_read_with_the_protected_dacl(self):
        ports = _WinPorts()
        held = win.hold_outputs(
            ports, self.root, win.OUTPUT_NAMES, "S-1-5-21-1-2-3-1001"
        )
        made = [e for e in ports.events if e[0] == "create_output"]
        self.assertEqual([os.path.basename(e[1]) for e in made], list(win.OUTPUT_NAMES))
        self.assertEqual({e[2] for e in made}, {win.FILE_SHARE_READ})
        self.assertTrue(
            all(
                e[3].startswith("O:S-1-5-21-1-2-3-1001D:P(") and "OW)" in e[3]
                for e in made
            )
        )
        self.assertNotIn("0x12019f", made[0][3])  # never generic write in the DACL
        granted = win.grant_outputs(ports, 77, held)
        self.assertEqual(set(granted), set(win.OUTPUT_NAMES))
        self.assertEqual(
            {e[3] for e in ports.events if e[0] == "duplicate"}, {win.OUTPUT_ACCESS}
        )
        self.assertFalse(win.OUTPUT_ACCESS & 0x00010000)  # no DELETE
        ports.data[held[0].handle] = b"P" * 10
        self.assertEqual(win.read_output(ports, held[0], 10), b"P" * 10)
        with self.assertRaises(ProjectSourceIntelligenceError):
            win.read_output(ports, held[0], 9)

    def test_a_failed_create_releases_every_held_output(self):
        ports = _WinPorts()
        ports.fail_output = "codegraph.db-shm"
        with self.assertRaises(OSError):
            win.hold_outputs(ports, self.root, win.OUTPUT_NAMES, "S-1-5-21-1-2-3-1001")
        self.assertEqual(sorted(ports.closed), sorted(ports.ids))
        self.assertEqual(len(ports.closed), 2)

    def test_a_substituted_output_refuses_and_releases(self):
        ports = _WinPorts()
        ports.swap = 100
        with self.assertRaises(ProjectSourceIntelligenceError):
            win.hold_outputs(ports, self.root, ("codegraph.db",), "S-1-5-21-1-2-3-1001")
        self.assertEqual(ports.closed, [100])

    def test_a_name_with_a_separator_refuses(self):
        with self.assertRaises(ProjectSourceIntelligenceError):
            win.hold_outputs(_WinPorts(), self.root, ("../x",), "S-1-5-21-1-2-3-1001")

    def test_production_still_refuses(self):
        with self.assertRaises(ProjectSourceIntelligenceError) as raised:
            win.require_windows_support(sb_deadline())
        self.assertIn("mediation", raised.exception.message)


def sb_deadline():
    from literate_ai.source_intelligence_broker import Deadline

    return Deadline(30)


class WindowsDesignTests(unittest.TestCase):
    """Ordering and refusal invariants of the UNQUALIFIED Windows design."""

    root = os.path.abspath(os.sep + "run")

    def inputs(self):
        return {
            "/proj/a.py": os.path.join(self.root, "a.py"),
            "/proj/b.py": os.path.join(self.root, "b.py"),
        }

    def test_inputs_are_held_share_read_only_and_bound_by_file_id(self):
        ports = _WinPorts()
        plan = win.plan_launch(ports, ["node"], {"A": "1"}, self.inputs(), (1, 2, 3))
        shares = {event[2] for event in ports.events if event[0] == "open_held"}
        self.assertEqual(shares, {win.FILE_SHARE_READ})
        self.assertEqual(len(plan.inputs), 2)
        self.assertEqual(
            plan.inherited, (1, 2, 3) + tuple(item.handle for item in plan.inputs)
        )
        self.assertEqual(plan.token["integrity"], win.LOW_INTEGRITY_SID)
        self.assertIsNone(plan.token["app_container"])
        self.assertFalse(plan.job_limits & win.FORBIDDEN_JOB_LIMITS)

    def test_a_sid_lookup_failure_after_the_held_opens_releases_every_input(self):
        """Codex receipt codex-c2-win32-repair-source-and-token-scope-review:
        user_sid() raising AFTER the opens leaked every held input."""
        ports = _WinPorts()

        def broken():
            raise OSError(1312, "no logon session")

        ports.user_sid = broken
        with self.assertRaises(OSError):
            win.plan_launch(ports, ["node"], {}, self.inputs(), (1, 2, 3))
        opened = [e for e in ports.events if e[0] == "open_held"]
        self.assertEqual(len(opened), 2)
        self.assertEqual(sorted(ports.closed), sorted(ports.ids))

    def test_a_reparse_component_refuses_and_releases_every_held_input(self):
        ports = _WinPorts(reparse={self.root})
        with self.assertRaises(ProjectSourceIntelligenceError) as raised:
            win.plan_launch(ports, ["node"], {}, self.inputs(), (1, 2, 3))
        self.assertIn("reparse point", raised.exception.message)
        self.assertEqual([e for e in ports.events if e[0] == "open_held"], [])

    def test_the_protected_object_descriptor_removes_implicit_owner_rights(self):
        sddl = win.protected_object_sddl("S-1-5-21-1-2-3-1001")
        self.assertIn("D:P(", sddl)
        self.assertIn(";;;OW)", sddl)
        mask = int(sddl.split("(A;;")[1].split(";")[0], 16)
        self.assertEqual(mask, win.SYNCHRONIZE | win.PROCESS_QUERY_LIMITED_INFORMATION)
        for forbidden in (
            0x40000,
            0x20000,
            0x0010,
            0x0020,
            0x0040,
            0x0008,
        ):  # WRITE_DAC, READ_CONTROL, VM_*, VM_OPERATION
            self.assertFalse(mask & forbidden)

    def test_the_run_orders_job_assign_resume_witness_and_never_reads_output(self):
        ports = _WinPorts()
        plan = win.plan_launch(ports, ["node"], {}, self.inputs(), (1, 2, 3))
        broker = win.WindowsBroker(ports, plan, sb.Deadline(30))
        with self.assertRaises(ProjectSourceIntelligenceError) as raised:
            broker.run()
        self.assertIn("unresolved", raised.exception.message)
        self.assertEqual(
            broker.events,
            ["job", "token", "suspended", "assigned", "resumed", "active-zero"],
        )
        held = {item.handle for item in plan.inputs}
        self.assertTrue(held <= set(ports.closed))

    def test_a_failed_job_assignment_never_resumes(self):
        ports = _WinPorts(assign_fails=True)
        plan = win.plan_launch(ports, ["node"], {}, self.inputs(), (1, 2, 3))
        with self.assertRaises(OSError):
            win.WindowsBroker(ports, plan, sb.Deadline(30)).run()
        self.assertNotIn(("resume",), ports.events)

    def test_deadline_without_the_witness_terminates_the_job_typed(self):
        clock = [0.0]
        deadline = sb.Deadline(1, clock=lambda: clock[0])
        ports = _WinPorts(active_zero=False)
        original = ports.wait_job_message

        def wait(port, timeout_ms):
            clock[0] += 2
            return original(port, timeout_ms)

        ports.wait_job_message = wait
        plan = win.plan_launch(ports, ["node"], {}, self.inputs(), (1, 2, 3))
        with self.assertRaises(ProjectSourceIntelligenceError) as raised:
            win.WindowsBroker(ports, plan, deadline).run()
        self.assertEqual(raised.exception.code, win.DEADLINE_EXPIRED)
        self.assertIn(("terminate",), ports.events)

    def test_an_extra_inherited_handle_or_breakaway_refuses_before_any_job(self):
        ports = _WinPorts()
        plan = win.plan_launch(ports, ["node"], {}, self.inputs(), (1, 2, 3))
        import dataclasses

        for bad in (
            dataclasses.replace(plan, inherited=plan.inherited + (555,)),
            dataclasses.replace(
                plan, job_limits=plan.job_limits | win.JOB_OBJECT_LIMIT_BREAKAWAY_OK
            ),
        ):
            events = len(ports.events)
            with self.assertRaises(ProjectSourceIntelligenceError):
                win.WindowsBroker(ports, bad, sb.Deadline(30)).run()
            self.assertFalse([e for e in ports.events[events:] if e[0] == "job"])

    def test_a_held_input_changing_identity_refuses(self):
        ports = _WinPorts()
        plan = win.plan_launch(ports, ["node"], {}, self.inputs(), (1, 2, 3))
        ports.swap = plan.inputs[0].handle
        with self.assertRaises(ProjectSourceIntelligenceError) as raised:
            win.WindowsBroker(ports, plan, sb.Deadline(30)).run()
        self.assertIn("changed identity", raised.exception.message)

    def test_the_production_entry_refuses_typed(self):
        with self.assertRaises(ProjectSourceIntelligenceError) as raised:
            win.require_windows_support(sb.Deadline(30))
        self.assertEqual(raised.exception.code, win.UNAVAILABLE)
        self.assertIn("UNQUALIFIED", raised.exception.message)
        with patch.object(sb.sys, "platform", "win32"):
            with self.assertRaises(ProjectSourceIntelligenceError) as raised:
                sb.require_support(sb.Deadline(30))
        self.assertIn("Windows", raised.exception.message)
        self.assertFalse(win.STATUS["qualified"])


class _FakeFunction:
    def __init__(self, name, log, results):
        self.name, self.log, self.results = name, log, results
        self.restype = self.argtypes = "UNSET"

    def __call__(self, *arguments):
        self.log.append((self.name, arguments))
        queue = self.results.get(self.name)
        if isinstance(queue, list):
            return queue.pop(0) if queue else 1
        return 1 if queue is None else queue


class _FakeDLL:
    def __init__(self, log, results):
        self._log, self._results, self._functions = log, results, {}

    def __getattr__(self, name):
        if name.startswith("_"):
            raise AttributeError(name)
        return self._functions.setdefault(
            name, _FakeFunction(name, self._log, self._results)
        )


class Win32PortsRepairTests(unittest.TestCase):
    """Codex counter codex-c2-win32-backend-buffer-and-cleanup-counter (four
    findings), checked with typed structures and fake DLLs on this host; the
    native positive is the windows-11 qualification run."""

    def ports(self, **results):
        import ctypes

        self.log = []
        return win.Win32Ports(
            _FakeDLL(self.log, results), _FakeDLL(self.log, results)
        ), ctypes

    def names(self):
        return [name for name, _args in self.log]

    @unittest.skipUnless(
        __import__("ctypes").sizeof(__import__("ctypes").c_void_p) == 8, "x64 layout"
    )
    def test_structures_match_the_documented_x64_sdk_layout(self):
        import ctypes

        S = win.win32_structures(ctypes)
        basic = S.JOBOBJECT_BASIC_LIMIT_INFORMATION
        self.assertEqual(
            (
                basic.LimitFlags.offset,
                basic.ActiveProcessLimit.offset,
                ctypes.sizeof(basic),
            ),
            (16, 40, 64),
        )
        self.assertEqual(ctypes.sizeof(S.JOBOBJECT_EXTENDED_LIMIT_INFORMATION), 144)
        self.assertEqual(
            (ctypes.sizeof(S.STARTUPINFOW), ctypes.sizeof(S.STARTUPINFOEXW)), (104, 112)
        )
        self.assertEqual(
            (S.STARTUPINFOW.dwFlags.offset, S.STARTUPINFOW.hStdInput.offset), (60, 80)
        )
        self.assertEqual(S.STARTUPINFOEXW.lpAttributeList.offset, 104)
        for name, size in (
            ("SECURITY_ATTRIBUTES", 24),
            ("PROCESS_INFORMATION", 24),
            ("FILE_ID_INFO", 24),
            ("JOBOBJECT_ASSOCIATE_COMPLETION_PORT", 16),
            ("TOKEN_MANDATORY_LABEL", 16),
            ("JOBOBJECT_BASIC_ACCOUNTING_INFORMATION", 48),
        ):
            self.assertEqual(ctypes.sizeof(getattr(S, name)), size, name)

    def test_create_job_writes_the_active_process_limit_into_its_field(self):
        ports, ctypes = self.ports(CreateJobObjectW=0x10, CreateIoCompletionPort=0x20)
        captured = []
        real = ports.SetInformationJobObject

        def capture(job, kind, pointer, size):
            if kind == ports.JOB_EXTENDED_LIMITS:
                info = ctypes.cast(
                    pointer,
                    ctypes.POINTER(ports.S.JOBOBJECT_EXTENDED_LIMIT_INFORMATION),
                ).contents
                captured.append(
                    (
                        info.BasicLimitInformation.LimitFlags,
                        info.BasicLimitInformation.ActiveProcessLimit,
                        info.BasicLimitInformation.MinimumWorkingSetSize,
                        size,
                    )
                )
            return real(job, kind, pointer, size)

        ports.SetInformationJobObject = capture
        self.assertEqual(
            ports.create_job(win.JOB_LIMITS, win.JOB_OBJECT_UILIMIT_ALL, 1),
            (0x10, 0x20),
        )
        self.assertEqual(
            captured,
            [
                (
                    win.JOB_LIMITS,
                    1,
                    0,
                    ctypes.sizeof(ports.S.JOBOBJECT_EXTENDED_LIMIT_INFORMATION),
                )
            ],
        )

    def test_every_api_declares_argtypes_and_a_pointer_sized_handle_restype(self):
        ports, ctypes = self.ports()
        self.assertGreaterEqual(len(ports.declared), 25)
        for name, function in ports.declared.items():
            self.assertNotEqual(function.restype, "UNSET", name)
            self.assertIsInstance(function.argtypes, list, name)
        for name in (
            "CreateFileW",
            "CreateJobObjectW",
            "CreateIoCompletionPort",
            "GetCurrentProcess",
        ):
            self.assertIs(ports.declared[name].restype, ctypes.c_void_p, name)
        self.assertEqual(ports.INVALID_HANDLE_VALUE, ctypes.c_void_p(-1).value)
        self.assertGreater(
            ports.INVALID_HANDLE_VALUE,
            0xFFFFFFFF if ctypes.sizeof(ctypes.c_void_p) == 8 else 0,
        )

    def test_inheritance_is_granted_to_exactly_the_allowlist_only_around_creation(self):
        ports, _ctypes = self.ports()
        plan = win.WindowsLaunchPlan(
            ("node",),
            (),
            win.JOB_LIMITS,
            0xFF,
            1,
            {},
            "O:S-1D:P",
            "O:S-1D:P",
            (11, 12, 13, 21),
        )
        ports.create_suspended(plan, 99)
        calls = [
            (n, a)
            for n, a in self.log
            if n in ("SetHandleInformation", "CreateProcessAsUserW")
        ]
        created = [i for i, (n, _a) in enumerate(calls) if n == "CreateProcessAsUserW"][
            0
        ]
        before = [(a[0], a[2]) for n, a in calls[:created]]
        after = [(a[0], a[2]) for n, a in calls[created + 1 :]]
        self.assertEqual(
            before, [(h, ports.HANDLE_FLAG_INHERIT) for h in (11, 12, 13, 21)]
        )
        self.assertEqual(after, [(h, 0) for h in (11, 12, 13, 21)])
        self.assertIn("DeleteProcThreadAttributeList", self.names())

    def test_open_held_is_not_inheritable_and_closes_on_a_file_id_failure(self):
        ports, _ctypes = self.ports(CreateFileW=0x30, GetFileInformationByHandleEx=0)
        with self.assertRaises(OSError):
            ports.open_held("C:/run/a.py", win.FILE_SHARE_READ)
        create = [a for n, a in self.log if n == "CreateFileW"][0]
        self.assertIsNone(
            create[3]
        )  # no SECURITY_ATTRIBUTES: never inheritable at open
        self.assertIn(("CloseHandle", (0x30,)), self.log)
        ports, _ctypes = self.ports(CreateFileW=ports.INVALID_HANDLE_VALUE)
        with self.assertRaises(OSError):
            ports.open_held("C:/run/a.py", win.FILE_SHARE_READ)

    def test_create_job_unwinds_every_partial_acquisition(self):
        ports, _ctypes = self.ports(
            CreateJobObjectW=0x10, SetInformationJobObject=[1, 0]
        )
        with self.assertRaises(OSError):
            ports.create_job(win.JOB_LIMITS, 0xFF, 1)
        self.assertEqual([a for n, a in self.log if n == "CloseHandle"], [(0x10,)])
        ports, _ctypes = self.ports(
            CreateJobObjectW=0x10,
            CreateIoCompletionPort=0x20,
            SetInformationJobObject=[1, 1, 0],
        )
        with self.assertRaises(OSError):
            ports.create_job(win.JOB_LIMITS, 0xFF, 1)
        self.assertEqual(
            sorted(a for n, a in self.log if n == "CloseHandle"), [(0x10,), (0x20,)]
        )

    def test_restricted_token_frees_sids_and_closes_tokens_on_failure(self):
        ports, _ctypes = self.ports(SetTokenInformation=0)
        with self.assertRaises(OSError):
            ports.restricted_token(
                {
                    "flags": 1,
                    "deny_only": ["S-1-5-32-544"],
                    "integrity": "S-1-16-4096",
                    "restricting": list(win.restricting_sids("S-1-5-5-0-7")),
                }
            )
        # the deny-only SID, the three restricting SIDs and the integrity SID
        self.assertEqual(self.names().count("LocalFree"), 5)
        self.assertEqual(
            self.names().count("CloseHandle"), 1
        )  # own token (the restricted one is None here)

    def test_a_failed_assignment_terminates_and_witnesses_the_unassigned_child(self):
        ports = _WinPorts(assign_fails=True)
        plan = win.plan_launch(ports, ["node"], {}, {}, (1, 2, 3))
        broker = win.WindowsBroker(ports, plan, sb.Deadline(30))
        with self.assertRaises(OSError):
            broker.run()
        names = [event[0] for event in ports.events]
        self.assertLess(names.index("assign"), names.index("terminate_process"))
        self.assertLess(names.index("terminate_process"), names.index("wait_process"))
        self.assertNotIn("resume", names)
        self.assertIn("unassigned-exit-witnessed", broker.events)


class WindowsRestrictedSidTests(unittest.TestCase):
    """2a (UNQUALIFIED, mock/unit only; never executed natively): the provider
    token restricts to EXACTLY {RESTRICTED, Users, logon}, and the broker adds
    a RESTRICTED ACE on exactly its held staged inputs (bound to their held
    file ids) and the provider bundle tree. Network confinement (2b), NT
    mediation (2c) and a broker protected from birth (2d) stay open."""

    root = os.path.abspath(os.sep + "run")

    def inputs(self):
        return {
            "/proj/a.py": os.path.join(self.root, "a.py"),
            "/proj/b.py": os.path.join(self.root, "b.py"),
        }

    def test_the_token_restricts_to_the_exact_set(self):
        ports = _WinPorts()
        plan = win.plan_launch(ports, ["node"], {}, self.inputs(), (1, 2, 3))
        self.assertEqual(
            plan.token["restricting"], ["S-1-5-12", "S-1-5-32-545", "S-1-5-5-0-424242"]
        )
        self.assertEqual(plan.token["deny_only"], [win.ADMINISTRATORS_SID])

    def test_every_held_input_gets_the_restricted_ace_bound_to_its_held_id(self):
        ports = _WinPorts()
        plan = win.plan_launch(ports, ["node"], {}, self.inputs(), (1, 2, 3))
        grants = [e for e in ports.events if e[0] == "grant"]
        self.assertEqual(
            grants, [("grant", item.path, item.file_id) for item in plan.inputs]
        )
        names = [e[0] for e in ports.events]
        self.assertLess(
            max(i for i, n in enumerate(names) if n == "open_held"),
            names.index("grant"),
        )

    def test_a_bundle_grant_refuses_typed_before_anything_is_opened(self):
        """Codex counter codex-c2-win32-private-bundle-redirection-counter: a
        path-named bundle cannot exclude ancestor redirection; until
        broker-held directory custody exists the grant refuses."""
        for bundle in (
            os.path.join(self.root, "stage", "bundle"),
            os.path.join(self.root, "installed"),
        ):
            ports = _WinPorts()
            with self.assertRaises(ProjectSourceIntelligenceError) as raised:
                win.plan_launch(
                    ports, ["node"], {}, self.inputs(), (1, 2, 3), bundle=bundle
                )
            self.assertIn("directory custody", raised.exception.message)
            self.assertEqual(ports.events, [])
            self.assertEqual(ports.closed, [])

    def test_the_status_records_input_confinement_as_open(self):
        """Codex: {RESTRICTED, Users, logon} still admits any object readable by
        Users or the logon SID; 2a stays OPEN until native negative controls."""
        self.assertIn("input confinement is OPEN", win.STATUS["blocked"])
        self.assertIn("negative controls", win.STATUS["blocked"])
        self.assertIn("directory custody", win.STATUS["blocked"])

    def test_a_malformed_logon_sid_refuses_and_releases_every_input(self):
        for bad in ("S-1-5-21-1-2-3-1001", "S-1-5-5-0", "", None, "S-1-5-5-x-1"):
            ports = _WinPorts()
            ports.logon = bad
            with self.assertRaises(ProjectSourceIntelligenceError):
                win.plan_launch(ports, ["node"], {}, self.inputs(), (1, 2, 3))
            self.assertEqual(sorted(ports.closed), [100, 101])
            self.assertNotIn("grant", [e[0] for e in ports.events])

    def test_a_failed_grant_releases_every_input(self):
        ports = _WinPorts()
        ports.fail_grant = os.path.join(self.root, "b.py")
        with self.assertRaises(OSError):
            win.plan_launch(ports, ["node"], {}, self.inputs(), (1, 2, 3))
        self.assertEqual(sorted(ports.closed), [100, 101])

    def test_the_broker_refuses_a_plan_without_the_exact_restricting_set(self):
        from dataclasses import replace

        for restricting in (
            [],
            ["S-1-5-12", "S-1-5-32-545"],
            ["S-1-5-12", "S-1-5-11", "S-1-5-5-0-1"],
            ["S-1-5-32-545", "S-1-5-12", "S-1-5-5-0-1"],
            ["S-1-5-12", "S-1-5-32-545", "S-1-5-21-1"],
        ):
            ports = _WinPorts()
            plan = win.plan_launch(ports, ["node"], {}, {}, (1, 2, 3))
            plan = replace(plan, token=dict(plan.token, restricting=restricting))
            with self.assertRaises(ProjectSourceIntelligenceError):
                win.WindowsBroker(ports, plan, sb.Deadline(30)).run()
            self.assertNotIn("job", [e[0] for e in ports.events])

    def test_win32_restricted_token_passes_the_restricting_sids(self):
        ports, _ctypes = Win32PortsRepairTests.ports(self)
        ports.restricted_token(
            {
                "flags": 1,
                "deny_only": ["S-1-5-32-544"],
                "integrity": "S-1-16-4096",
                "restricting": list(win.restricting_sids("S-1-5-5-0-7")),
            }
        )
        (call,) = [a for n, a in self.log if n == "CreateRestrictedToken"]
        self.assertEqual(
            (call[2], call[6]), (1, 3)
        )  # DisableSidCount 1, RestrictedSidCount 3
        converted = [a[0] for n, a in self.log if n == "ConvertStringSidToSidW"]
        self.assertEqual(
            converted,
            ["S-1-5-32-544", "S-1-5-12", "S-1-5-32-545", "S-1-5-5-0-7", "S-1-16-4096"],
        )

    def test_win32_grant_refuses_a_node_that_is_not_the_held_input(self):
        ports, _ctypes = Win32PortsRepairTests.ports(self, CreateFileW=0x30)
        with self.assertRaises(OSError):
            ports.grant_restricted(r"C:\\run\\a.py", (7, "ff" * 16))
        names = [n for n, _a in self.log]
        self.assertNotIn("SetSecurityInfo", names)
        self.assertEqual([a for n, a in self.log if n == "CloseHandle"], [(0x30,)])

    def test_win32_grant_sets_one_non_inherited_ace_by_handle_only(self):
        ports, _ctypes = Win32PortsRepairTests.ports(
            self,
            CreateFileW=0x30,
            GetSecurityInfo=0,
            SetEntriesInAclW=0,
            SetSecurityInfo=0,
        )
        ports.grant_restricted(r"C:\\run\\x", (0, "00" * 16))
        names = [n for n, _a in self.log]
        self.assertNotIn(
            "SetNamedSecurityInfoW", names
        )  # never a by-name, propagating grant
        self.assertFalse(hasattr(ports, "SetNamedSecurityInfoW"))
        self.assertEqual(names.count("SetSecurityInfo"), 1)
        (opened,) = [a for n, a in self.log if n == "CreateFileW"]
        self.assertEqual(
            opened[1], ports.READ_CONTROL | ports.WRITE_DAC
        )  # no data access
        self.assertEqual(opened[2], win.FILE_SHARE_READ)
        self.assertEqual(
            [a[0] for n, a in self.log if n == "ConvertStringSidToSidW"], ["S-1-5-12"]
        )
        self.assertEqual([a for n, a in self.log if n == "CloseHandle"], [(0x30,)])


class DarwinStatusTests(unittest.TestCase):
    """macOS: BLOCKED; the gated parts never claim completion."""

    def test_the_seatbelt_profile_is_deny_default_and_exact(self):
        profile = darwin.seatbelt_profile(["/run/snap", "/run/cg"], "/run/out")
        lines = profile.splitlines()
        self.assertEqual(lines[:2], ["(version 1)", "(deny default)"])
        self.assertIn('(allow file-read* (subpath "/run/cg"))', lines)
        self.assertIn('(allow file-read* file-write* (subpath "/run/out"))', lines)
        for rule in (
            "(deny process-fork)",
            "(deny process-exec)",
            "(deny network*)",
            "(deny mach-lookup)",
        ):
            self.assertIn(rule, lines)
        self.assertEqual(sum("file-write" in line for line in lines), 1)
        self.assertEqual(
            profile, darwin.seatbelt_profile(["/run/cg", "/run/snap"], "/run/out")
        )

    def test_the_seatbelt_profile_refuses_unsafe_paths(self):
        for roots, out in (
            (["relative"], "/o"),
            (["/a\n(allow default)"], "/o"),
            (["/o"], "/o"),
        ):
            with self.assertRaises(ValueError):
                darwin.seatbelt_profile(roots, out)
        self.assertIn('\\"', darwin.seatbelt_profile(['/a"b'], "/o"))

    def test_the_production_entry_refuses_and_names_the_blockers(self):
        with self.assertRaises(ProjectSourceIntelligenceError) as raised:
            darwin.require_darwin_support(sb.Deadline(30))
        self.assertIn("BLOCKED", raised.exception.message)
        self.assertIn("C6 on hold", raised.exception.message)
        with patch.object(sb.sys, "platform", "darwin"):
            with self.assertRaises(ProjectSourceIntelligenceError):
                sb.require_support(sb.Deadline(30))
        self.assertFalse(darwin.STATUS["qualified"])
        self.assertTrue(any("REFUTED" in item for item in darwin.STATUS["blocked"]))

    def test_no_darwin_bundle_profile_binds(self):
        for machine in ("arm64", "x86_64-darwin"):
            with self.assertRaises(ProjectSourceIntelligenceError) as raised:
                binding.derive_case_c(
                    "codegraph", machine=machine, deadline=sb.Deadline(30)
                )
            self.assertEqual(raised.exception.code, binding.SHAPE)


if __name__ == "__main__":  # pragma: no cover
    unittest.main()


class Win32UserSidTests(unittest.TestCase):
    """Found natively on windows-11 (DEV): user_sid referenced an undefined
    name; driven here through fake DLLs."""

    def test_user_sid_reads_the_token_user_and_frees_the_string(self):

        log = []

        dll = _FakeDLL(log, {})
        ports = win.Win32Ports(dll, dll)

        def get_token_information(token, kind, buffer, size, returned):
            if buffer is None:
                returned._obj.value = 16
                return 0
            return 1

        def to_string(sid, text):
            text._obj.value = "S-1-5-21-9"
            return 1

        ports.GetTokenInformation = get_token_information
        ports.ConvertSidToStringSidW = to_string
        ports.LocalFree = lambda pointer: log.append(("LocalFree", (pointer,)))
        self.assertEqual(ports.user_sid(), "S-1-5-21-9")
        self.assertIn("LocalFree", [name for name, _a in log])
        self.assertIn("CloseHandle", [name for name, _a in log])


class Win32HandleListTests(unittest.TestCase):
    """Found natively on windows-11 (DEV): a shared stdout/stderr handle made
    PROC_THREAD_ATTRIBUTE_HANDLE_LIST invalid (ERROR_INVALID_PARAMETER)."""

    def test_the_handle_list_holds_each_handle_once(self):
        import ctypes

        log = []
        dll = _FakeDLL(log, {})
        ports = win.Win32Ports(dll, dll)
        seen = []
        real = ports.UpdateProcThreadAttribute

        def update(attributes, flags, kind, value, size, previous, returned):
            seen.append(size // ctypes.sizeof(ctypes.c_void_p))
            return real(attributes, flags, kind, value, size, previous, returned)

        ports.UpdateProcThreadAttribute = update
        plan = win.WindowsLaunchPlan(
            ("node",),
            (),
            win.JOB_LIMITS,
            0xFF,
            1,
            {},
            "O:S-1D:P",
            "O:S-1D:P",
            (11, 12, 12, 21),
        )
        ports.create_suspended(plan, 99)
        self.assertEqual(seen, [3])
        inherit = [
            a[0]
            for n, a in log
            if n == "SetHandleInformation" and a[2] == ports.HANDLE_FLAG_INHERIT
        ]
        self.assertEqual(inherit, [11, 12, 21])

"""Native-input mediation (ADR 0079, S4d-1): policy tables, filter, namespace, controls.

Filter tests interpret the compiled seccomp program on every platform. Namespace
and supervisor-handler tests need Linux. End-to-end controls run a real mediated
child and need every required kernel feature; elsewhere they skip, which is the
Unknown path, never an unmediated run.
"""

from __future__ import annotations

import ast
import contextlib
import ctypes
import errno
import hashlib
import importlib.util
import json
import os
import shutil
import signal as signal_module
import struct
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from literate_ai.adapters import native_mediation as m
from literate_ai.contracts import native_mediation as policy

ALLOW = m.SECCOMP_RET_ALLOW
TRACE = m.SECCOMP_RET_TRACE
CHECKED = {nr for nr, _name, _rule in policy.KERNEL_RESULT_CHECKED}
NOTIFY = m.SECCOMP_RET_USER_NOTIF
KILL = m.SECCOMP_RET_KILL_PROCESS
LINUX = sys.platform == "linux"

EDGE_VALUES = (
    0,
    1,
    2,
    3,
    4,
    5,
    7,
    0x10,
    0x14,
    0x20,
    0x22,
    0x800,
    0x5401,
    0x5413,
    0x5450,
    0x5451,
    1030,
    1034,
    0x7FFFFFFF,
    0x80000000,
    0xFFFFFFFF,
    0x100000000,
    0x100000004,
    0xFFFFFFFF00000000,
    0xFFFFFFFF00000004,
    0xFFFFFFFFFFFFFFFF,
)


def _reference_holds(condition: policy.ArgumentCondition, value: int) -> bool:
    """Independent statement of each condition, for comparison with the filter."""

    value &= 0xFFFFFFFFFFFFFFFF
    low, high = value & 0xFFFFFFFF, value >> 32
    if condition.kind == "high-zero":
        return high == 0
    if condition.kind == "low-clear":
        return low & condition.mask == 0
    if condition.kind == "low-in":
        return high == 0 and low in condition.values
    if condition.kind == "low-nonzero":
        return low != 0
    if condition.kind == "nonzero":
        return value != 0
    if condition.kind == "zero":
        return value == 0
    raise AssertionError(condition.kind)


def _reference(number: int, arguments: tuple[int, ...]) -> int:
    number &= 0xFFFFFFFF
    allowed = TRACE if number in CHECKED else ALLOW
    if number in {nr for nr, _name in policy.KERNEL_ALLOW}:
        return allowed
    for nr, _name, conditions in policy.KERNEL_ALLOW_IF:
        if nr == number:
            if all(_reference_holds(c, arguments[c.argument]) for c in conditions):
                return allowed
            return NOTIFY
    return NOTIFY


class PolicyTableTests(unittest.TestCase):
    def test_tables_are_disjoint_and_named(self) -> None:
        allow = [nr for nr, _name in policy.KERNEL_ALLOW]
        allow_if = [nr for nr, _name, _c in policy.KERNEL_ALLOW_IF]
        emulated = [nr for nr, _name in policy.EMULATED]
        checked = [nr for nr, _name in policy.CHECKED]
        refused = [nr for nr, *_rest in policy.REFUSED]
        for table in (allow, allow_if, emulated, checked, refused):
            self.assertEqual(len(table), len(set(table)))
        groups = [set(allow), set(allow_if), set(emulated), set(refused)]
        for index, first in enumerate(groups):
            for second in groups[index + 1 :]:
                self.assertEqual(first & second, set())
        # mmap is kernel-allowed without PROT_EXEC and checked with it; nothing else.
        # fcntl, read and readv are checked on the stdin pipe (descriptor 0).
        self.assertEqual(set(checked) & set(allow_if), {222, 25, 63, 65})
        self.assertEqual(
            set(checked) & (set(allow) | set(emulated) | set(refused)), set()
        )
        for nr in allow + allow_if + emulated + checked + refused:
            self.assertIsNotNone(policy.syscall_name(nr))
        for _nr, _name, code, _reason in policy.REFUSED:
            self.assertIn(code, {"EPERM", "ENOSYS", "EACCES"})

    def test_path_and_mapping_creators_never_kernel_allowed(self) -> None:
        allow = {name for _nr, name in policy.KERNEL_ALLOW}
        for name in (
            "openat",
            "openat2",
            "newfstatat",
            "statx",
            "execve",
            "execveat",
            "clone",
            "clone3",
            "mmap",
            "mprotect",
            "shmat",
            "io_uring_setup",
            "memfd_create",
            "personality",
            "seccomp",
        ):
            self.assertNotIn(name, allow)

    def test_policy_identity_is_stable_and_covers_tables(self) -> None:
        first = policy.native_mediation_policy_identity()
        self.assertEqual(first, policy.native_mediation_policy_identity())
        with patch.object(policy, "KERNEL_ALLOW", policy.KERNEL_ALLOW[:-1]):
            self.assertNotEqual(first, policy.native_mediation_policy_identity())
        self.assertIn("kernel-provided-inputs", policy.OPEN_RESIDUALS)
        self.assertTrue(m.STAGE_DIGEST.startswith("sha256:"))
        self.assertTrue(m.mediation_policy_identity().startswith("sha256:"))

    def test_bounds_are_positive(self) -> None:
        for name, value in policy.native_mediation_policy_document()["bounds"].items():
            self.assertGreater(value, 0, name)


class FilterTests(unittest.TestCase):
    program = m.mediation_filter_program()

    def test_every_number_takes_its_table_disposition(self) -> None:
        numbers = list(range(0, 1100)) + [
            -1,
            -100,
            0x7FFFFFFF,
            0x80000000,
            0xFFFFFFFF,
            4096,
            1 << 20,
            (1 << 32) + 63,
        ]
        zero = (0, 0, 0, 0, 0, 0)
        for number in numbers:
            with self.subTest(number=number):
                self.assertEqual(
                    m.evaluate_filter(self.program, number, zero),
                    _reference(number, zero),
                )
        # The default branch is the supervisor, never ALLOW.
        self.assertEqual(self.program[-1], (m.BPF_RET_K, 0, 0, NOTIFY))

    def test_conditional_arguments_halves_and_sign_extension(self) -> None:
        for number, _name, conditions in policy.KERNEL_ALLOW_IF:
            arguments_used = sorted({c.argument for c in conditions})
            for argument in arguments_used:
                for value in EDGE_VALUES:
                    values = [0, 1, 0, 0, 0, 0]
                    values[argument] = value
                    values = tuple(values)
                    with self.subTest(number=number, argument=argument, value=value):
                        self.assertEqual(
                            m.evaluate_filter(self.program, number, values),
                            _reference(number, values),
                        )
        prot_exec = (0, 4096, policy.PROT_EXEC | policy.PROT_READ, 2, 3, 0)
        for number in (222, 226, 288):
            self.assertEqual(m.evaluate_filter(self.program, number, prot_exec), NOTIFY)
        rwx_high = (0, 4096, 0xFFFFFFFF00000003, 0x22, 3, 0)
        self.assertEqual(m.evaluate_filter(self.program, 222, rwx_high), NOTIFY)

    def test_only_content_deterministic_advice_is_kernel_allowed(self) -> None:
        """D54: MADV_FREE and every unreviewed advice reach the supervisor."""

        allowed = {nr for nr, _name in policy.MADVISE_KERNEL_ADVICE}
        self.assertNotIn(policy.MADV_FREE, allowed)
        self.assertNotIn(233, {nr for nr, _name in policy.KERNEL_ALLOW})
        for advice in range(0, 130):
            arguments = (0x10000, 4096, advice, 0, 0, 0)
            with self.subTest(advice=advice):
                self.assertEqual(
                    m.evaluate_filter(self.program, 233, arguments),
                    TRACE if advice in allowed else NOTIFY,
                )
        high = (0x10000, 4096, (1 << 32) | 4, 0, 0, 0)
        self.assertEqual(m.evaluate_filter(self.program, 233, high), NOTIFY)

    def test_only_non_pi_futex_operations_are_kernel_allowed(self) -> None:
        """The PI family writes the real host TID into the word: notified."""

        self.assertNotIn(98, {nr for nr, _name in policy.KERNEL_ALLOW})
        allowed = {nr for nr, _name in policy.FUTEX_KERNEL_COMMANDS}
        refused = {nr for nr, _name in policy.FUTEX_REFUSED_COMMANDS}
        self.assertEqual(allowed & refused, set())
        for command in range(0, 16):
            for flags in (0, 128, 256, 384):
                arguments = (0x10000, command | flags, 0, 0, 0, 0)
                with self.subTest(command=command, flags=flags):
                    self.assertEqual(
                        m.evaluate_filter(self.program, 98, arguments),
                        TRACE if command in allowed else NOTIFY,
                    )
        for operation in (134, 135, 136, 139, 140, 141, 6, 7):
            self.assertEqual(
                m.evaluate_filter(self.program, 98, (0, operation, 0, 0, 0, 0)),
                NOTIFY,
            )

    def test_result_checked_calls_are_traced_never_plain_allowed(self) -> None:
        """D48: every allocating or copying kernel-allowed call is TRACE."""

        plain = {nr for nr, _name in policy.KERNEL_ALLOW} - CHECKED
        self.assertEqual(
            {policy.syscall_name(nr) for nr in plain},
            {
                "close",
                "exit",
                "exit_group",
                "set_robust_list",
                "rt_sigreturn",
                "getuid",
                "geteuid",
                "getgid",
                "getegid",
            },
        )
        allow_if = {nr for nr, _name, _c in policy.KERNEL_ALLOW_IF}
        self.assertLessEqual(allow_if, CHECKED)
        rules = {rule for _nr, _name, rule in policy.KERNEL_RESULT_CHECKED}
        self.assertEqual(rules, {r for r, _f in policy.KERNEL_RESULT_FAILURES})
        self.assertEqual(policy.UNBOUND_KERNEL_INPUTS, ())
        for number in CHECKED:
            arguments = (0, 0, 0, 0, 0, 0)
            disposition = m.evaluate_filter(self.program, number, arguments)
            self.assertIn(disposition, {TRACE, NOTIFY}, number)
            self.assertNotEqual(disposition, ALLOW, number)

    def test_foreign_abi_is_killed(self) -> None:
        for arch in (0, 0xC000003E, 0x40000003, 0x40000028, 0x800000B7, 0xFFFFFFFF):
            for number in (0, 56, 63, 222, 0xFFFFFFFF):
                with self.subTest(arch=arch, number=number):
                    self.assertEqual(
                        m.evaluate_filter(self.program, number, arch=arch), KILL
                    )

    def test_instruction_pointer_is_irrelevant(self) -> None:
        # A read of descriptor 3 (descriptor 0 is STDIN_DELIVERY, notified).
        for ip in (0, 1, 0xFFFFFFFFFFFFFFFF):
            self.assertEqual(
                m.evaluate_filter(
                    self.program, 63, (3, 0, 0, 0, 0, 0), instruction_pointer=ip
                ),
                TRACE,
            )

    def test_interpreter_refuses_unknown_instructions(self) -> None:
        with self.assertRaises(ValueError):
            m.evaluate_filter(((0x07, 0, 0, 0),), 0)
        with self.assertRaises(ValueError):
            m.evaluate_filter(((m.BPF_LD_W_ABS, 0, 0, 2),), 0)
        bad = list(self.program)
        bad[-1] = (m.BPF_RET_K, 0, 0, ALLOW)
        # A default-ALLOW mutation is visible to the table comparison.
        self.assertNotEqual(m.evaluate_filter(bad, 56), _reference(56, (0,) * 6))

    def test_module_imports_without_posix_fcntl(self) -> None:
        """Windows has no fcntl: the portable policy and filter must still load."""

        spec = importlib.util.spec_from_file_location(
            "litai_native_mediation_without_fcntl", m.__file__
        )
        isolated = importlib.util.module_from_spec(spec)
        with patch.dict(sys.modules, {"fcntl": None, spec.name: isolated}):
            spec.loader.exec_module(isolated)
        self.assertIsNone(isolated.fcntl)
        self.assertEqual(isolated.mediation_filter_program(), self.program)
        self.assertEqual(
            isolated.evaluate_filter(self.program, 56),
            m.evaluate_filter(self.program, 56),
        )
        support = isolated.mediation_support(
            stage_python=sys.executable, deadline=time.monotonic() + 5
        )
        self.assertFalse(support.supported)
        self.assertIn(
            support.reason, {"platform", "machine", "posix-primitives-unavailable"}
        )

    def test_filter_bytes_round_trip(self) -> None:
        raw = m.filter_bytes(self.program)
        self.assertEqual(len(raw), 8 * len(self.program))
        decoded = [struct.unpack_from("<HBBI", raw, i) for i in range(0, len(raw), 8)]
        self.assertEqual(tuple(decoded), self.program)


@unittest.skipUnless(LINUX, "the namespace owner is Linux-only")
class NamespaceTests(unittest.TestCase):
    def setUp(self) -> None:
        self.root = Path(tempfile.mkdtemp(prefix="litai-ns-"))
        self.addCleanup(shutil.rmtree, self.root, True)
        (self.root / "d").mkdir()
        (self.root / "d" / "b.txt").write_bytes(b"bee")
        (self.root / "d" / "a.py").write_bytes(b"print(1)\n")
        os.symlink("a.py", self.root / "d" / "link")
        self.deadline = time.monotonic() + 30

    def specs(self, *extra: m.NamespaceSpec) -> list[m.NamespaceSpec]:
        d = str(self.root / "d")
        return [
            m.NamespaceSpec(d, "directory"),
            m.NamespaceSpec(d + "/a.py", "file"),
            m.NamespaceSpec(d + "/b.txt", "image"),
            m.NamespaceSpec(d + "/link", "link"),
            m.NamespaceSpec(d + "/absent", "absent"),
            *extra,
        ]

    def bind(self, *extra: m.NamespaceSpec) -> m.BoundNamespace:
        namespace = m.bind_namespace(
            self.specs(*extra), cwd=str(self.root / "d"), deadline=self.deadline
        )
        self.addCleanup(namespace.close)
        return namespace

    def test_binding_seals_copies_and_normalizes_facts(self) -> None:
        namespace = self.bind()
        entry = namespace.entries[str(self.root / "d" / "a.py")]
        self.assertEqual(os.pread(entry.memfd, 100, 0), b"print(1)\n")
        with self.assertRaises(OSError):
            os.pwrite(entry.memfd, b"x", 0)
        facts = m._entry_facts(entry)
        self.assertEqual(facts[0], m._encode_device())
        self.assertEqual(facts[1], entry.index)
        self.assertEqual((facts[4], facts[5]), (0, 0))
        packed = m._pack_stat(facts)
        self.assertEqual(len(packed), 128)
        self.assertEqual(len(m._pack_statx(facts)), 256)
        directory = namespace.entries[str(self.root / "d")]
        self.assertEqual(
            [name for name, _kind in directory.names], ["a.py", "b.txt", "link"]
        )

    def test_identity_ignores_inodes_and_follows_content(self) -> None:
        first = self.bind().identity
        path = self.root / "d" / "a.py"
        directory = self.root / "d"
        facts = path.stat()
        dir_facts = directory.stat()
        replacement = self.root / "d" / "a.new"
        replacement.write_bytes(b"print(1)\n")
        os.replace(replacement, path)
        os.utime(path, ns=(facts.st_atime_ns, facts.st_mtime_ns))
        os.utime(directory, ns=(dir_facts.st_atime_ns, dir_facts.st_mtime_ns))
        self.assertNotEqual(path.stat().st_ino, facts.st_ino)
        self.assertEqual(self.bind().identity, first)
        path.write_bytes(b"print(2)\n")
        os.utime(path, ns=(facts.st_atime_ns, facts.st_mtime_ns))
        self.assertNotEqual(self.bind().identity, first)

    def test_refusals_at_bind(self) -> None:
        d = str(self.root / "d")
        cases = [
            [m.NamespaceSpec(d + "/b.txt", "absent")],
            [m.NamespaceSpec(d + "/link", "file")],
            [m.NamespaceSpec(d + "/a.py", "link")],
            [m.NamespaceSpec("/proc/self/status", "synthetic-absent")],
            [m.NamespaceSpec(d, "directory"), m.NamespaceSpec(d, "directory")],
        ]
        for specs in cases:
            with self.subTest(specs=specs), self.assertRaises(m.MediationUnknown):
                m.bind_namespace(specs, cwd=d, deadline=self.deadline)
        with self.assertRaises(m.MediationUnknown):
            m.bind_namespace(
                [m.NamespaceSpec(d + "/a.py", "file")], cwd=d, deadline=self.deadline
            )
        with (
            patch.object(policy, "MAX_FILE_BYTES", 4),
            self.assertRaises(m.MediationUnknown),
        ):
            self.bind()
        with (
            patch.object(policy, "MAX_DIRECTORY_ENTRIES", 2),
            self.assertRaises(m.MediationUnknown),
        ):
            self.bind()
        with self.assertRaises(m.MediationUnknown):
            m.bind_namespace(self.specs(), cwd=d, deadline=time.monotonic() - 1)
        with self.assertRaises(ValueError):
            m.NamespaceSpec("relative", "file")
        with self.assertRaises(ValueError):
            m.NamespaceSpec("/a/../b", "file")

    # -- sealed-copy write integrity (short, zero and lying writes) ---------

    def _memfd_writes(self, behaviour):
        real_write = os.write

        def write(descriptor, data):
            try:
                target = os.readlink(f"/proc/self/fd/{descriptor}")
            except OSError:
                target = ""
            if target.startswith("/memfd:"):
                return behaviour(real_write, descriptor, data)
            return real_write(descriptor, data)

        return patch.object(m.os, "write", write)

    def _descriptors(self) -> int:
        return len(os.listdir("/proc/self/fd"))

    def _served(self, namespace: m.BoundNamespace, path: str) -> bytes:
        entry = namespace.entries[path]
        return os.pread(entry.memfd, entry.size + 1, 0)

    def test_positive_bind_serves_exactly_the_digested_bytes(self) -> None:
        big = self.root / "d" / "b.txt"
        big.write_bytes(bytes(range(256)) * 9000)
        namespace = self.bind()
        served = self._served(namespace, str(big))
        entry = namespace.entries[str(big)]
        self.assertEqual(served, big.read_bytes())
        self.assertEqual(entry.digest, "sha256:" + hashlib.sha256(served).hexdigest())
        self.assertEqual(entry.size, len(served))

    def test_short_writes_are_completed(self) -> None:
        big = self.root / "d" / "b.txt"
        big.write_bytes(bytes(range(256)) * 9000)

        def short(real, descriptor, data):
            return real(descriptor, bytes(data[: max(1, len(data) // 2)]))

        with self._memfd_writes(short):
            namespace = self.bind()
        self.assertEqual(self._served(namespace, str(big)), big.read_bytes())

    def test_zero_byte_writes_are_refused_without_leaks(self) -> None:
        before = self._descriptors()
        with self._memfd_writes(lambda real, descriptor, data: 0):
            with self.assertRaises(m.MediationUnknown) as refused:
                self.bind()
        self.assertEqual(refused.exception.reason, "bind-write-stalled")
        self.assertEqual(self._descriptors(), before)

    def test_slow_writes_respect_the_deadline(self) -> None:
        big = self.root / "d" / "b.txt"
        big.write_bytes(b"x" * 65536)
        before = self._descriptors()

        def crawl(real, descriptor, data):
            time.sleep(0.01)
            return real(descriptor, bytes(data[:1]))

        self.deadline = time.monotonic() + 0.5
        with (
            self._memfd_writes(crawl),
            self.assertRaises(m.MediationUnknown) as refused,
        ):
            self.bind()
        self.assertEqual(refused.exception.reason, "deadline:bind")
        self.assertEqual(self._descriptors(), before)

    def test_failed_readback_leaves_no_binding_and_no_leak(self) -> None:
        before = self._descriptors()

        def lying(real, descriptor, data):
            real(descriptor, bytes(data[: len(data) // 2]))
            return len(data)  # claims everything; the sealed copy is short

        with (
            self._memfd_writes(lying),
            self.assertRaises(m.MediationUnknown) as refused,
        ):
            self.bind()
        self.assertTrue(refused.exception.reason.startswith("bind-sealed-mismatch:"))
        self.assertEqual(self._descriptors(), before)

        def corrupting(real, descriptor, data):
            return real(descriptor, bytes(b ^ 1 for b in data))

        with (
            self._memfd_writes(corrupting),
            self.assertRaises(m.MediationUnknown) as refused,
        ):
            self.bind()
        self.assertTrue(refused.exception.reason.startswith("bind-sealed-mismatch:"))
        self.assertEqual(self._descriptors(), before)

    def test_canary_sealed_copy_shares_the_write_and_readback_rules(self) -> None:
        before = self._descriptors()

        def short(real, descriptor, data):
            return real(descriptor, bytes(data[:1]))

        with self._memfd_writes(short):
            descriptor = m._sealed_memfd("litai-test", b"canary-bytes", self.deadline)
        self.addCleanup(os.close, descriptor)
        self.assertEqual(os.pread(descriptor, 64, 0), b"canary-bytes")
        for behaviour, reason in (
            (lambda real, fd, data: 0, "bind-write-stalled"),
            (
                lambda real, fd, data: real(fd, bytes(data[:2])) and len(data),
                "bind-sealed-mismatch:litai-test",
            ),
        ):
            with (
                self._memfd_writes(behaviour),
                self.assertRaises(m.MediationUnknown) as refused,
            ):
                m._sealed_memfd("litai-test", b"canary-bytes", self.deadline)
            self.assertEqual(refused.exception.reason, reason)
        self.assertEqual(self._descriptors(), before + 1)

    # -- one outer deadline through sealing and the canary launch -----------

    def _clock(self, start: float = 100.0):
        now = [start]
        return now, patch.object(m.time, "monotonic", lambda: now[0])

    def _memfd_reads(self, behaviour):
        real_pread = os.pread

        def pread(descriptor, size, offset):
            try:
                target = os.readlink(f"/proc/self/fd/{descriptor}")
            except OSError:
                target = ""
            if target.startswith("/memfd:"):
                behaviour()
            return real_pread(descriptor, size, offset)

        return patch.object(m.os, "pread", pread)

    def test_canary_write_exhausting_the_deadline_launches_nothing(self) -> None:
        before = self._descriptors()
        now, clock = self._clock()

        def slow(real, descriptor, data):
            now[0] = 102.0
            return real(descriptor, data)

        with (
            clock,
            self._memfd_writes(slow),
            patch.object(m.subprocess, "Popen", side_effect=AssertionError("spawned")),
        ):
            reason = m._run_canary(sys.executable, 101.0)
        self.assertEqual(reason, "deadline:bind")
        self.assertEqual(self._descriptors(), before)

    def test_canary_expired_before_sealing_creates_nothing(self) -> None:
        before = self._descriptors()
        now, clock = self._clock(101.0)
        with clock, patch.object(m, "_memfd", side_effect=AssertionError("created")):
            with self.assertRaises(m.MediationUnknown) as refused:
                m._sealed_memfd("litai-test", b"x", 101.0)
        self.assertEqual(refused.exception.reason, "deadline:seal")
        self.assertEqual(self._descriptors(), before)

    def test_final_readback_exhausting_the_deadline_is_refused(self) -> None:
        before = self._descriptors()
        now, clock = self._clock()

        def late() -> None:
            now[0] = 102.0

        with (
            clock,
            self._memfd_reads(late),
            self.assertRaises(m.MediationUnknown) as refused,
        ):
            m._sealed_memfd("litai-test", b"canary-bytes", 101.0)
        self.assertEqual(refused.exception.reason, "deadline:bind")
        self.assertEqual(self._descriptors(), before)
        now[0] = 100.0
        with (
            clock,
            self._memfd_reads(late),
            self.assertRaises(m.MediationUnknown) as refused,
        ):
            m.bind_namespace(self.specs(), cwd=str(self.root / "d"), deadline=101.0)
        self.assertEqual(refused.exception.reason, "deadline:bind")
        self.assertEqual(self._descriptors(), before)

    def test_canary_checks_the_deadline_before_launch(self) -> None:
        before = self._descriptors()
        now, clock = self._clock()
        real_verify = m._verify_sealed

        def verify_then_expire(*args, **kwargs):
            result = real_verify(*args, **kwargs)
            now[0] = 101.0
            return result

        with (
            clock,
            patch.object(m, "_verify_sealed", verify_then_expire),
            patch.object(m.subprocess, "Popen", side_effect=AssertionError("spawned")),
        ):
            reason = m._run_canary(sys.executable, 101.0)
        self.assertEqual(reason, "deadline:canary")
        self.assertEqual(self._descriptors(), before)

    # -- one entry bound for initial and discovered entries -----------------

    def _fd_targets(self) -> dict[str, str]:
        targets = {}
        for name in os.listdir("/proc/self/fd"):
            try:
                targets[name] = os.readlink(f"/proc/self/fd/{name}")
            except OSError:
                continue
        return targets

    def test_discovery_cannot_exceed_the_entry_bound(self) -> None:
        d = str(self.root / "d")
        missing = self.root / "missing"
        specs = [m.NamespaceSpec(d, "directory")] + [
            m.NamespaceSpec(f"{missing}/{index}", "absent")
            for index in range(policy.MAX_NAMESPACE_ENTRIES - 1)
        ]
        namespace = m.bind_namespace(specs, cwd=d, deadline=self.deadline)
        self.addCleanup(namespace.close)
        self.assertEqual(len(namespace.entries), policy.MAX_NAMESPACE_ENTRIES)
        supervisor = self.supervisor(namespace, discover=True)
        baseline, total = self._fd_targets(), namespace.total_bytes
        # An existing key still resolves at the limit.
        self.assertIs(
            supervisor.lookup(f"{missing}/0"), namespace.entries[f"{missing}/0"]
        )
        with (
            patch.object(m, "_bind_entry", side_effect=AssertionError("bound")),
            patch.object(m.os, "lstat", side_effect=AssertionError("probed")),
            self.assertRaises(m._Refusal) as refused,
        ):
            supervisor.lookup(f"{missing}/extra")
        self.assertEqual(refused.exception.reason, "namespace-entry-bound")
        self.assertEqual(len(namespace.entries), policy.MAX_NAMESPACE_ENTRIES)
        self.assertEqual(namespace.total_bytes, total)
        self.assertEqual(self._fd_targets(), baseline)
        self.assertEqual(supervisor.discovered, [])
        with self.assertRaises(m.MediationUnknown):
            m.bind_namespace(
                specs + [m.NamespaceSpec(f"{missing}/extra", "absent")],
                cwd=d,
                deadline=self.deadline,
            )

    def test_add_refusals_retire_the_new_entry_and_keep_the_old(self) -> None:
        namespace = self.bind()
        baseline = self._fd_targets()
        path = str(self.root / "d" / "a.py")
        original = namespace.entries[path]
        duplicate = m._bind_entry(m.NamespaceSpec(path, "file"), self.deadline, 0)
        with self.assertRaises(m.MediationUnknown):
            namespace.add(duplicate)
        self.assertEqual(duplicate.memfd, -1)
        self.assertIs(namespace.entries[path], original)
        self.assertGreaterEqual(original.memfd, 0)
        self.assertEqual(self._fd_targets(), baseline)
        extra = str(self.root / "d" / "b.txt")
        with patch.object(policy, "MAX_NAMESPACE_ENTRIES", len(namespace.entries)):
            fresh = m._bind_entry(
                m.NamespaceSpec(extra + "x", "absent"), self.deadline, 0
            )
            with self.assertRaises(m.MediationUnknown) as refused:
                namespace.add(fresh)
        self.assertEqual(refused.exception.reason, "namespace-entry-bound")
        total = namespace.total_bytes
        big = m._bind_entry(m.NamespaceSpec(extra, "file"), self.deadline, 0)
        with (
            patch.object(policy, "MAX_TOTAL_BYTES", total),
            patch.object(m, "_require_room", lambda entries, path: None),
            self.assertRaises(m.MediationUnknown) as refused,
        ):
            namespace.add(big)
        self.assertEqual(refused.exception.reason, "bind-total-bound")
        self.assertEqual(big.memfd, -1)
        self.assertEqual(namespace.total_bytes, total)
        self.assertEqual(self._fd_targets(), baseline)

    # -- canary custody across ownership faults -----------------------------

    def _ownership(self, release_error: BaseException | None = None):
        class _Ownership:
            popen_options: dict = {}
            released = 0

            def bind(self, pid: int) -> None:
                return None

            def release(self) -> None:
                type(self).released += 1
                if release_error is not None:
                    raise release_error

        return _Ownership()

    def _canary_targets(self) -> list[str]:
        return [t for t in self._fd_targets().values() if "litai-canary" in t]

    def test_canary_ownership_allocation_fault_leaks_nothing(self) -> None:
        baseline = self._fd_targets()
        with (
            patch(
                "literate_ai.adapters._processes.create_process_tree_ownership",
                side_effect=OSError(errno.EMFILE, "injected"),
            ),
            patch.object(m.subprocess, "Popen", side_effect=AssertionError("spawned")),
        ):
            reason = m._run_canary(sys.executable, self.deadline)
        self.assertEqual(reason, "canary-failed")
        self.assertEqual(self._canary_targets(), [])
        self.assertEqual(self._fd_targets(), baseline)

    def test_canary_release_fault_still_closes_every_handle(self) -> None:
        baseline = self._fd_targets()
        ownership = self._ownership(RuntimeError("release"))
        with (
            patch(
                "literate_ai.adapters._processes.create_process_tree_ownership",
                return_value=ownership,
            ),
            patch.object(
                m.subprocess, "Popen", side_effect=OSError(errno.EAGAIN, "injected")
            ),
            self.assertRaises(RuntimeError) as raised,
        ):
            m._run_canary(sys.executable, self.deadline)
        self.assertEqual(str(raised.exception), "release")
        self.assertEqual(type(ownership).released, 1)
        self.assertEqual(self._fd_targets(), baseline)

    def test_canary_primary_error_survives_a_release_fault(self) -> None:
        baseline = self._fd_targets()
        ownership = self._ownership(RuntimeError("release"))
        with (
            patch(
                "literate_ai.adapters._processes.create_process_tree_ownership",
                return_value=ownership,
            ),
            patch.object(m.subprocess, "Popen", side_effect=KeyboardInterrupt),
            self.assertRaises(KeyboardInterrupt),
        ):
            m._run_canary(sys.executable, self.deadline)
        self.assertEqual(type(ownership).released, 1)
        self.assertEqual(self._fd_targets(), baseline)

    # -- closed namespace custody ------------------------------------------

    def test_close_retires_handles_and_refuses_use(self) -> None:
        namespace = self.bind()
        held = [
            descriptor
            for entry in namespace.entries.values()
            for descriptor in (entry.memfd, entry.dirfd)
            if descriptor >= 0
        ]
        namespace.close()
        self.assertTrue(namespace.closed)
        for entry in namespace.entries.values():
            self.assertEqual(
                (entry.memfd, entry.dirfd, entry.memfd_key), (-1, -1, None)
            )
        self.assertEqual(namespace.by_memfd, {})
        # A descriptor that now reuses a retired number survives a second close.
        reused = [os.open(os.devnull, os.O_RDONLY) for _ in held]
        for descriptor in reused:
            self.addCleanup(os.close, descriptor)
        self.assertTrue(set(reused) & set(held))
        namespace.close()
        for descriptor in reused:
            os.fstat(descriptor)
        with self.assertRaises(m.MediationUnknown) as refused:
            namespace.add(m._Entry("/x", "absent"))
        self.assertEqual(refused.exception.reason, "namespace-closed")
        with (
            patch.object(m, "mediation_support", side_effect=AssertionError("probed")),
            patch.object(m.subprocess, "Popen", side_effect=AssertionError("spawned")),
        ):
            run = m.run_mediated(
                namespace,
                executable=str(self.root / "d" / "b.txt"),
                arguments=[],
                environment={},
                deadline=self.deadline,
                stage_python=sys.executable,
            )
        self.assertEqual(run.refusals, ("namespace-closed",))
        self.assertIsNone(run.namespace_identity)
        for descriptor in reused:
            os.fstat(descriptor)

    def test_failed_bind_retires_every_handle(self) -> None:
        before = self._descriptors()
        specs = self.specs(m.NamespaceSpec(str(self.root / "d" / "a.py") + "x", "file"))
        with self.assertRaises(m.MediationUnknown):
            m.bind_namespace(specs, cwd=str(self.root / "d"), deadline=self.deadline)
        self.assertEqual(self._descriptors(), before)

    def test_dirent_records_are_whole_aligned_and_ordered(self) -> None:
        namespace = self.bind()
        records = m._dirent_records(namespace.entries[str(self.root / "d")])
        names = []
        for index, record in enumerate(records, start=1):
            ino, off, length, _kind = struct.unpack_from("<QqHB", record)
            self.assertEqual((ino, off, length), (index, index, len(record)))
            self.assertEqual(length % 8, 0)
            names.append(record[19:].split(b"\0", 1)[0])
        self.assertEqual(names, [b".", b"..", b"a.py", b"b.txt", b"link"])

    # -- supervisor handlers, exercised against this process ---------------

    def supervisor(self, namespace: m.BoundNamespace, **overrides) -> m._Supervisor:
        class _Process:
            pid = os.getpid()

        values = {
            "namespace": namespace,
            "process": _Process(),
            "pidfd": os.pidfd_open(os.getpid()),
            "listener": -1,
            "exec_memfd": -1,
            "deadline": self.deadline,
            "discover": False,
            "pipes": {},
        }
        values.update(overrides)
        supervisor = m._Supervisor(**values)
        self.addCleanup(os.close, values["pidfd"])
        supervisor.valid = lambda identifier: True
        return supervisor

    def test_resolution_rules(self) -> None:
        namespace = self.bind(m.NamespaceSpec("/proc/self/maps", "synthetic-absent"))
        supervisor = self.supervisor(namespace)
        d = str(self.root / "d")
        pid = os.getpid()
        key, trailing = supervisor.resolve(pid, policy.AT_FDCWD, b"a.py")
        self.assertEqual((key, trailing), (d + "/a.py", False))
        key, _t = supervisor.resolve(
            pid, policy.AT_FDCWD, (d + "/./../d/b.txt").encode()
        )
        self.assertIsNotNone(key)
        unbound = str(self.root) + "/nothere/../d/a.py"
        with self.assertRaises(m._Refusal):  # '..' out of an unbound parent
            supervisor.named(pid, policy.AT_FDCWD, unbound.encode(), False)
        with self.assertRaises(m._Refusal) as refused:
            supervisor.named(pid, policy.AT_FDCWD, b"/etc/hostname", False)
        self.assertEqual(refused.exception.reason, "unlisted-path")
        with self.assertRaises(m._Emulated) as answer:
            supervisor.named(pid, policy.AT_FDCWD, b"absent", False)
        self.assertEqual(answer.exception.value, -errno.ENOENT)
        with self.assertRaises(m._Emulated) as answer:
            supervisor.named(pid, policy.AT_FDCWD, b"a.py/", False)
        self.assertEqual(answer.exception.value, -errno.ENOTDIR)
        self.assertEqual(
            supervisor.named(pid, policy.AT_FDCWD, b"link", False).path, d + "/a.py"
        )
        self.assertEqual(
            supervisor.named(pid, policy.AT_FDCWD, b"link", True).kind, "link"
        )
        with self.assertRaises(m._Emulated) as answer:
            supervisor.named(pid, policy.AT_FDCWD, f"/proc/{pid}/maps".encode(), False)
        self.assertEqual(answer.exception.value, -errno.ENOENT)
        with self.assertRaises(m._Refusal) as refused:
            supervisor.resolve(pid, 12345, b"relative")
        self.assertEqual(refused.exception.reason, "dirfd-untracked")
        with self.assertRaises(m._Refusal):
            supervisor.resolve(pid, policy.AT_FDCWD, b"/x" * 300)

    def test_discovery_never_binds_kernel_state(self) -> None:
        supervisor = self.supervisor(self.bind(), discover=True)
        for key in ("/proc/self/status", "/sys/kernel", "/dev/null", "/proc"):
            with self.subTest(key=key), self.assertRaises(m._Refusal) as refused:
                supervisor.lookup(key)
            self.assertEqual(refused.exception.reason, "kernel-state-path")

    def test_strings_are_bounded(self) -> None:
        buffer = ctypes.create_string_buffer(b"a" * (policy.MAX_PATH_BYTES + 8))
        with self.assertRaises(m.MediationUnknown):
            m._read_string(os.getpid(), ctypes.addressof(buffer))
        short = ctypes.create_string_buffer(b"/ok\0")
        self.assertEqual(m._read_string(os.getpid(), ctypes.addressof(short)), b"/ok")

    def test_mapping_rules(self) -> None:
        namespace = self.bind()
        supervisor = self.supervisor(namespace)
        d = str(self.root / "d")
        image = os.open(
            f"/proc/self/fd/{namespace.entries[d + '/b.txt'].memfd}", os.O_RDONLY
        )
        plain = os.open(
            f"/proc/self/fd/{namespace.entries[d + '/a.py'].memfd}", os.O_RDONLY
        )
        other = os.open(d + "/b.txt", os.O_RDONLY)
        for descriptor in (image, plain, other):
            self.addCleanup(os.close, descriptor)
        rx, rwx = policy.PROT_READ | policy.PROT_EXEC, 7
        private = policy.MAP_PRIVATE
        cases = [
            (
                (rwx, private | policy.MAP_ANONYMOUS, image),
                "anonymous-executable-mapping",
            ),
            (
                (rx, private | policy.MAP_ANONYMOUS, image),
                "anonymous-executable-mapping",
            ),
            ((rx, private | policy.MAP_ANONYMOUS, -1), "anonymous-executable-mapping"),
            ((rwx, private, image), "writable-executable-mapping"),
            ((rx, policy.MAP_SHARED, image), "executable-mapping-not-private"),
            ((rx, private | 0x100, image), "executable-mapping-flags"),
            ((rx | 0x40, private, image), "executable-mapping-prot"),
            ((rx | (1 << 32), private, image), "mapping-high-bits"),
            ((rx, private | (1 << 32), image), "mapping-high-bits"),
            ((rx, private, plain), "executable-mapping-not-image"),
            ((rx, private, other), "executable-mapping-unbound"),
        ]
        for (prot, flags, descriptor), reason in cases:
            with self.subTest(reason=reason, prot=prot, flags=flags):
                with self.assertRaises(m._Refusal) as refused:
                    supervisor.h_mmap(
                        os.getpid(),
                        1,
                        [0, 4096, prot, flags, descriptor & 0xFFFFFFFF, 0],
                    )
                self.assertEqual(refused.exception.reason, reason)
        accepted = supervisor.h_mmap(
            os.getpid(),
            1,
            [0, 4096, rx, private | policy.MAP_FIXED | policy.MAP_DENYWRITE, image, 0],
        )
        self.assertTrue(accepted.startswith("continue image"))
        for number in (226, 288):
            for prot in (rx, rwx, policy.PROT_EXEC):
                with self.assertRaises(m._Refusal) as refused:
                    supervisor.dispatch(
                        os.getpid(), 1, number, [0, 4096, prot, 0, 0, 0]
                    )
                self.assertEqual(refused.exception.reason, "executable-protection")

    def test_directory_cursor_follows_descriptions(self) -> None:
        namespace = self.bind()
        supervisor = self.supervisor(namespace)
        entry = namespace.entries[str(self.root / "d")]
        first = os.open(str(self.root / "d"), os.O_RDONLY | os.O_DIRECTORY)
        second = os.open(str(self.root / "d"), os.O_RDONLY | os.O_DIRECTORY)
        alias = os.dup(first)
        duplicate = int(__import__("fcntl").fcntl(first, 1030, 0))
        for descriptor in (first, second, alias, duplicate):
            self.addCleanup(os.close, descriptor)
        supervisor.directories += [
            m._Description(first, entry, m._dirent_records(entry)),
            m._Description(second, entry, m._dirent_records(entry)),
        ]
        pid = os.getpid()
        buffer = ctypes.create_string_buffer(4096)
        record = len(m._dirent_records(entry)[0])

        def getdents(descriptor: int, count: int) -> int:
            with self.assertRaises(m._Emulated) as answer:
                supervisor.h_getdents(
                    pid, 1, [descriptor, ctypes.addressof(buffer), count]
                )
            return answer.exception.value

        self.assertEqual(getdents(first, record), record)  # "." only
        self.assertEqual(getdents(alias, 4096) > 0, True)  # same description continues
        self.assertEqual(getdents(duplicate, 4096), 0)  # exhausted for every alias
        self.assertEqual(getdents(second, 4096) > 0, True)  # independent offset
        self.assertEqual(getdents(second, 1), 0)
        with self.assertRaises(m._Emulated) as answer:  # rewind through an alias
            supervisor.h_lseek(pid, 1, [alias, 0, 0])
        self.assertEqual(answer.exception.value, 0)
        self.assertEqual(getdents(first, 1), -errno.EINVAL)  # nothing fits
        with self.assertRaises(m._Emulated) as answer:
            supervisor.h_lseek(pid, 1, [first, 0, 1])
        self.assertEqual(answer.exception.value, 0)
        with self.assertRaises(m._Refusal):
            supervisor.h_lseek(pid, 1, [first, 99, 0])
        with self.assertRaises(m._Refusal):
            supervisor.h_lseek(pid, 1, [first, 0, 2])
        self.assertEqual(supervisor.h_lseek(pid, 1, [0, 0, 0]), "continue")
        with self.assertRaises(m._Emulated):
            supervisor.h_lseek(pid, 1, [second, 0, 0])
        # ``count`` is child-controlled: the answer is bounded by the policy.
        with patch.object(policy, "MAX_DIRENT_RESPONSE_BYTES", record):
            self.assertEqual(getdents(second, 0xFFFFFFFF), record)

    def test_untracked_descriptors_are_refused(self) -> None:
        supervisor = self.supervisor(self.bind())
        descriptor = os.open(str(self.root / "d"), os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, descriptor)
        with self.assertRaises(m._Refusal):
            supervisor.h_getdents(os.getpid(), 1, [descriptor, 0, 4096])
        with self.assertRaises(m._Refusal):
            supervisor.descriptor_facts(os.getpid(), descriptor)

    def test_named_refusals_and_default(self) -> None:
        supervisor = self.supervisor(self.bind())
        for number, _name, code, reason in policy.REFUSED:
            if number in {221, 281}:
                continue
            with self.subTest(number=number), self.assertRaises(m._Refusal) as refused:
                supervisor.dispatch(os.getpid(), 1, number, [0] * 6)
            self.assertEqual(
                (refused.exception.reason, refused.exception.code),
                (reason, getattr(errno, code)),
            )
        for number in (43, 179 + 10000, 0xFFFFFFFF):
            with self.assertRaises(m._Refusal) as refused:
                supervisor.dispatch(os.getpid(), 1, number, [0] * 6)
            self.assertEqual(refused.exception.reason, "unexpected-syscall")
        supervisor.exec_done = True  # after the bootstrap, every exec is refused
        for number in (221, 281):
            with self.assertRaises(m._Refusal) as refused:
                supervisor.dispatch(os.getpid(), 1, number, [3, 0, 0, 0, 0x1000, 0])
            self.assertEqual(refused.exception.reason, "exec-refused")


def _support() -> m.MediationSupport:
    return m.mediation_support(
        stage_python=sys.executable, deadline=time.monotonic() + 30
    )


_SUPPORT = None


def _supported() -> bool:
    global _SUPPORT
    if not LINUX:
        return False
    if _SUPPORT is None:
        _SUPPORT = _support()
    return _SUPPORT.supported


_ENVIRONMENT = {
    "LC_ALL": "C",
    "PYTHONDONTWRITEBYTECODE": "1",
    "PYTHONHASHSEED": "0",
    "PYTHONNOUSERSITE": "1",
    "PYTHONSAFEPATH": "1",
    "PYTHONUTF8": "1",
    "TZ": "UTC0",
}


def _loader_seed(executable: str) -> list[tuple[str, str]]:
    with open(executable, "rb") as stream:
        interpreter = m.elf_interpreter_of_descriptor(stream.fileno())
    if interpreter is None:
        raise unittest.SkipTest("runtime has no PT_INTERP")
    seed = []
    key = interpreter
    for _depth in range(policy.MAX_LINK_DEPTH):
        if not os.path.islink(key):
            seed.append(("image", key))
            return seed
        seed.append(("link", key))
        target = os.readlink(key)
        if not target.startswith("/"):
            target = key.rsplit("/", 1)[0] + "/" + target
        key = m._normalize(target)
    raise unittest.SkipTest("loader link chain too deep")


class _Mediated(unittest.TestCase):
    runtime = os.path.realpath(sys.executable)

    @classmethod
    def setUpClass(cls) -> None:
        if not _supported():
            raise unittest.SkipTest(
                f"mediation unsupported: {_SUPPORT and _SUPPORT.reason}"
            )
        cls.cwd = tempfile.mkdtemp(prefix="litai-med-")
        for name in ("one", "two", "three"):
            Path(cls.cwd, name).write_text(name)
        cls.seed = [
            ("directory", cls.cwd),
            ("image", cls.runtime),
            *_loader_seed(cls.runtime),
            *((kind, path) for path, kind, _target in policy.SYNTHETIC_ANSWERS),
        ]

    @classmethod
    def tearDownClass(cls) -> None:
        shutil.rmtree(cls.cwd, True)

    def run_code(
        self, items, code: str, *, seconds: float = 60, discover: bool = False
    ):
        deadline = time.monotonic() + seconds
        specs = [m.NamespaceSpec(path, kind) for kind, path in items]
        with m.bind_namespace(specs, cwd=self.cwd, deadline=deadline) as namespace:
            return m.run_mediated(
                namespace,
                executable=self.runtime,
                arguments=["-S", "-c", code],
                environment=_ENVIRONMENT,
                deadline=deadline,
                stage_python=sys.executable,
                discover=discover,
            )

    def draft(self, code: str) -> list[tuple[str, str]]:
        items = list(self.seed)
        for _attempt in range(12):
            run = self.run_code(items, code, discover=True)
            images = {path for kind, path in run.discovered if kind == "image"}
            known = {path for _kind, path in items}
            new = [
                (kind, path)
                for kind, path in run.discovered
                if kind != "image" and path not in known
            ]
            before = list(items)
            items = [
                ("image" if path in images else kind, path) for kind, path in items
            ]
            items += [("image" if path in images else kind, path) for kind, path in new]
            if items == before:
                return items
        self.fail("namespace draft did not converge")


class MediatedRunTests(_Mediated):
    def test_loader_and_interpreter_start_with_no_refusal(self) -> None:
        items = self.draft("pass")
        run = self.run_code(items, "import sys; print(sys.flags.safe_path)")
        self.assertEqual(run.refusals, ())
        self.assertEqual((run.returncode, run.stdout), (0, b"True\n"))
        self.assertTrue(run.unknown)
        answers = {(name, answer) for name, answer, _count in run.counts}
        self.assertIn(("openat", "addfd"), answers)
        self.assertIn(("mmap", "continued"), answers)
        self.assertIn(("execveat", "continued"), answers)
        self.assertNotIn(("openat", "continued"), answers)
        self.assertNotIn(("newfstatat", "continued"), answers)
        self.assertIn("kernel-provided-inputs", run.open_residuals)
        again = self.run_code(items, "import sys; print(sys.flags.safe_path)")
        self.assertEqual(
            (again.namespace_identity, again.launch_identity, again.policy_identity),
            (run.namespace_identity, run.launch_identity, run.policy_identity),
        )

    def test_controls_are_sticky_unknown(self) -> None:
        items = self.draft("pass")
        controls = {
            "open('/etc/hostname')": "unlisted-path:/etc/hostname",
            "import os; os.fork()": "clone-refused",
            "import os; os.execv('/bin/true', ['true'])": "exec-refused",
            "import os; os.lseek(os.open('.', os.O_RDONLY), 77, 0)": "directory-seek",
            "open('one', 'w')": "write-open",
        }
        for code, reason in controls.items():
            with self.subTest(code=code):
                run = self.run_code(items, code)
                self.assertTrue(
                    any(item.startswith(reason) for item in run.refusals), run.refusals
                )

    def test_unlisted_pyc_is_unknown_even_when_the_child_succeeds(self) -> None:
        items = self.draft("pass")
        bytecode = [path for kind, path in items if path.endswith(".pyc")]
        if not bytecode:
            self.skipTest("runtime read no bytecode")
        reduced = [item for item in items if item[1] != bytecode[0]]
        run = self.run_code(reduced, "pass")
        self.assertEqual(run.returncode, 0)
        self.assertIn(f"unlisted-path:{bytecode[0]}", run.refusals)

    def test_directory_listing_through_aliases(self) -> None:
        code = (
            "import os\n"
            "d = os.open('.', os.O_RDONLY | os.O_DIRECTORY)\n"
            "a = sorted(os.listdir(d)); b = sorted(os.listdir(os.dup(d)))\n"
            "c = sorted(os.listdir('.'))\n"
            "print(a == b == c, a)\n"
        )
        items = self.draft(code)
        run = self.run_code(items, code)
        self.assertEqual(run.refusals, ())
        self.assertEqual(run.stdout, b"True ['one', 'three', 'two']\n")

    def test_anonymous_executable_mapping_with_image_descriptor(self) -> None:
        code = (
            "import mmap, os\n"
            "fd = os.open('/lib/aarch64-linux-gnu/libc.so.6', os.O_RDONLY)\n"
            "try:\n"
            "    mmap.mmap(fd, 4096, flags=mmap.MAP_PRIVATE | mmap.MAP_ANONYMOUS,\n"
            "              prot=mmap.PROT_READ | mmap.PROT_WRITE | mmap.PROT_EXEC)\n"
            "except OSError as exc:\n"
            "    print('refused', exc.errno)\n"
        )
        if not os.path.exists("/lib/aarch64-linux-gnu/libc.so.6"):
            self.skipTest("no aarch64 libc at the control path")
        items = self.draft(code)
        run = self.run_code(items, code)
        self.assertIn("anonymous-executable-mapping", run.refusals)
        self.assertIn(b"refused", run.stdout)

    def test_deadline_kills_and_reaps(self) -> None:
        items = self.draft("pass")
        started = time.monotonic()
        run = self.run_code(items, "while True: pass", seconds=4)
        self.assertLess(time.monotonic() - started, 4 + 12)
        self.assertTrue(any(item.startswith("deadline") for item in run.refusals))

    def test_unanswered_notification_is_killed_at_the_deadline(self) -> None:
        items = list(self.seed)
        started = time.monotonic()
        with patch.object(m._Supervisor, "handle", lambda self, notice: None):
            run = self.run_code(items, "pass", seconds=3)
        self.assertLess(time.monotonic() - started, 3 + 12)
        self.assertIn("bootstrap-exec-missing", run.refusals)
        self.assertTrue(any(item.startswith("deadline") for item in run.refusals))

    def test_launch_ownership_faults_leak_nothing(self) -> None:
        def targets() -> dict[str, str]:
            found = {}
            for name in os.listdir("/proc/self/fd"):
                try:
                    found[name] = os.readlink(f"/proc/self/fd/{name}")
                except OSError:
                    continue
            return found

        supported = m.MediationSupport(True, "injected")
        specs = [m.NamespaceSpec(path, kind) for kind, path in self.seed]
        deadline = time.monotonic() + 60
        with m.bind_namespace(specs, cwd=self.cwd, deadline=deadline) as namespace:
            baseline = targets()
            arguments = {
                "executable": self.runtime,
                "arguments": ["-S", "-c", "pass"],
                "environment": _ENVIRONMENT,
                "deadline": deadline,
                "stage_python": sys.executable,
            }
            with (
                patch.object(m, "mediation_support", return_value=supported),
                patch(
                    "literate_ai.adapters._processes.create_process_tree_ownership",
                    side_effect=OSError(errno.EMFILE, "injected"),
                ),
                patch.object(
                    m.subprocess, "Popen", side_effect=AssertionError("spawned")
                ),
            ):
                run = m.run_mediated(namespace, **arguments)
            self.assertEqual(run.refusals, (f"launch-error:{errno.EMFILE}",))
            self.assertEqual(targets(), baseline)

            class _Ownership:
                popen_options: dict = {}

                def bind(self, pid: int) -> None:
                    return None

                def release(self) -> None:
                    raise RuntimeError("release")

            with (
                patch.object(m, "mediation_support", return_value=supported),
                patch(
                    "literate_ai.adapters._processes.create_process_tree_ownership",
                    return_value=_Ownership(),
                ),
                patch.object(
                    m.subprocess, "Popen", side_effect=OSError(errno.EAGAIN, "injected")
                ),
                self.assertRaises(RuntimeError),
            ):
                m.run_mediated(namespace, **arguments)
            self.assertEqual(targets(), baseline)

    def test_stdin_is_bound_into_the_launch_identity(self) -> None:
        code = "import sys; d = sys.stdin.buffer.read(); print(len(d), d[:4])"
        items = self.draft(code)
        specs = [m.NamespaceSpec(path, kind) for kind, path in items]
        runs = {}
        large = bytes(range(256)) * 1200
        for label, payload in (
            ("a", b"A"),
            ("a-again", b"A"),
            ("b", b"B"),
            ("empty", b""),
            ("large", large),
        ):
            deadline = time.monotonic() + 60
            with m.bind_namespace(specs, cwd=self.cwd, deadline=deadline) as namespace:
                runs[label] = m.run_mediated(
                    namespace,
                    executable=self.runtime,
                    arguments=["-S", "-c", code],
                    environment=_ENVIRONMENT,
                    stdin=payload,
                    deadline=deadline,
                    stage_python=sys.executable,
                )
            self.assertEqual(runs[label].refusals, (), label)
            expected = f"{len(payload)} {payload[:4]!r}\n".encode()
            self.assertEqual(runs[label].stdout, expected, label)
        identity = {label: run.launch_identity for label, run in runs.items()}
        self.assertEqual(identity["a"], identity["a-again"])
        self.assertEqual(len(set(identity.values())), 4)
        for run in runs.values():
            self.assertEqual(run.namespace_identity, runs["a"].namespace_identity)

    def test_stdin_preflight_refuses_before_any_copy(self) -> None:
        class Spy(bytearray):
            touched: list[str] = []

            def __bytes__(self):
                Spy.touched.append("bytes")
                raise AssertionError("copied")

            def __len__(self):
                Spy.touched.append("len")
                raise AssertionError("measured")

            def __buffer__(self, flags):
                Spy.touched.append("buffer")
                raise AssertionError("exported")

        class Subclass(bytes):
            pass

        specs = [m.NamespaceSpec(path, kind) for kind, path in self.seed]
        supported = m.MediationSupport(True, "injected")
        cases = (
            (Spy(b"abcd"), "stdin-type"),
            (memoryview(b"abcd"), "stdin-type"),
            (Subclass(b"abcd"), "stdin-type"),
            ("abcd", "stdin-type"),
            (b"abcd", "stdin-bound"),
        )
        with (
            m.bind_namespace(
                specs, cwd=self.cwd, deadline=time.monotonic() + 60
            ) as namespace,
            patch.object(policy, "MAX_STDIN_BYTES", 3),
            patch.object(m, "mediation_support", return_value=supported),
            patch.object(m.subprocess, "Popen", side_effect=AssertionError("spawned")),
        ):
            for payload, reason in cases:
                with self.subTest(payload=type(payload).__name__):
                    run = m.run_mediated(
                        namespace,
                        executable=self.runtime,
                        arguments=["-S", "-c", "pass"],
                        environment=_ENVIRONMENT,
                        stdin=payload,
                        deadline=time.monotonic() + 60,
                        stage_python=sys.executable,
                    )
                    self.assertEqual(run.refusals, (reason,))
        self.assertEqual(Spy.touched, [])

    def test_launch_checks_the_outer_deadline_before_any_launch(self) -> None:
        def targets() -> dict[str, str]:
            found = {}
            for name in os.listdir("/proc/self/fd"):
                try:
                    found[name] = os.readlink(f"/proc/self/fd/{name}")
                except OSError:
                    continue
            return found

        specs = [m.NamespaceSpec(path, kind) for kind, path in self.seed]
        supported = m.MediationSupport(True, "injected")
        now = [100.0]
        from literate_ai.adapters import _processes

        def advancing(real):
            def call(*args, **kwargs):
                result = real(*args, **kwargs)
                now[0] = 102.0
                return result

            return call

        stages = (
            ("deadline:resolve", m, "elf_interpreter_of_descriptor"),
            ("deadline:prepare", m, "canonical_identity"),
            ("deadline:launch", _processes, "create_process_tree_ownership"),
        )
        with m.bind_namespace(
            specs, cwd=self.cwd, deadline=time.monotonic() + 60
        ) as namespace:
            baseline = targets()
            for reason, owner, name in stages:
                now[0] = 100.0
                with (
                    self.subTest(stage=name),
                    patch.object(m.time, "monotonic", lambda: now[0]),
                    patch.object(m, "mediation_support", return_value=supported),
                    patch.object(owner, name, advancing(getattr(owner, name))),
                    patch.object(
                        m.subprocess, "Popen", side_effect=AssertionError("spawned")
                    ),
                ):
                    run = m.run_mediated(
                        namespace,
                        executable=self.runtime,
                        arguments=["-S", "-c", "pass"],
                        environment=_ENVIRONMENT,
                        deadline=101.0,
                        stage_python=sys.executable,
                    )
                self.assertTrue(
                    any(item.startswith(reason) for item in run.refusals), run.refusals
                )
                self.assertIsNone(run.returncode)
                self.assertEqual(targets(), baseline)

    def test_unsupported_is_unknown_without_a_child(self) -> None:
        unsupported = m.MediationSupport(False, "injected")
        with (
            patch.object(m, "mediation_support", return_value=unsupported),
            patch.object(m.subprocess, "Popen", side_effect=AssertionError("spawned")),
        ):
            run = self.run_code(list(self.seed), "pass")
        self.assertEqual(run.refusals, ("unsupported:injected",))
        self.assertIsNone(run.returncode)


@unittest.skipUnless(LINUX, "support detection reads Linux facts")
class SupportTests(unittest.TestCase):
    def test_missing_features_are_unsupported(self) -> None:
        deadline = time.monotonic() + 30
        cases = {
            "platform": patch.object(m.sys, "platform", "darwin"),
            "machine": patch.object(m.platform, "machine", return_value="s390x"),
        }
        if _supported():
            cases["notification-sizes"] = patch.object(
                m, "_syscall", side_effect=lambda *a: 0
            )
        for reason, patcher in cases.items():
            with self.subTest(reason=reason), patcher:
                support = m.mediation_support(
                    stage_python=sys.executable, deadline=deadline
                )
            self.assertFalse(support.supported)
            self.assertEqual(support.reason, reason)
        with patch.object(m, "_proc_read", return_value=b"0\n"):
            support = m.mediation_support(
                stage_python=sys.executable, deadline=deadline
            )
        self.assertFalse(support.supported)
        expired = m.mediation_support(
            stage_python=sys.executable, deadline=time.monotonic() - 1
        )
        self.assertFalse(expired.supported)

    def test_elf_interpreter(self) -> None:
        self.assertIsNone(m.elf_interpreter(b"not elf"))
        with open(os.path.realpath(sys.executable), "rb") as stream:
            interpreter = m.elf_interpreter_of_descriptor(stream.fileno())
            stream.seek(0)
            whole = stream.read()
        self.assertEqual(m.elf_interpreter(whole), interpreter)
        if interpreter is not None:
            self.assertTrue(interpreter.startswith("/"))
        # A truncated image never yields an interpreter.
        self.assertIsNone(m.elf_interpreter(whole[:64]))


# ---------------------------------------------------------------------------
# S4d-2a: virtual keys, normalized kernel facts, deadline, protocol, authority
# ---------------------------------------------------------------------------


class S4d2PolicyTests(unittest.TestCase):
    def test_kernel_inputs_are_emulated_not_kernel_allowed(self) -> None:
        program = m.mediation_filter_program()
        allow = {name for _nr, name in policy.KERNEL_ALLOW}
        allow_if = {name for _nr, name, _c in policy.KERNEL_ALLOW_IF}
        emulated = {name for _nr, name in policy.EMULATED}
        for number, name in ((17, "getcwd"), (179, "sysinfo"), (261, "prlimit64")):
            self.assertNotIn(name, allow | allow_if)
            self.assertIn(name, emulated)
            # Every argument shape reaches the supervisor.
            for arguments in ((0,) * 6, (0, 3, 0, 1, 0, 0), (0, 9, 0, 0, 0, 0)):
                self.assertEqual(m.evaluate_filter(program, number, arguments), NOTIFY)

    def test_virtual_keys_and_normalized_facts_are_policy(self) -> None:
        document = policy.native_mediation_policy_document()
        self.assertEqual(document["namespace"], policy.NAMESPACE_EMULATION_VERSION)
        self.assertTrue(policy.OWNED_CWD_KEY.startswith(policy.VIRTUAL_ROOT + "/"))
        self.assertTrue(
            policy.STARTUP_ARCHIVE_KEY.startswith(policy.VIRTUAL_ROOT + "/")
        )
        for name in ("sysinfo", "resource_limits", "auxv", "pipe", "uname", "stdin"):
            self.assertIn(name, document)
            with self.subTest(name=name):
                changed = dict(document)
                changed[name] = None
                self.assertNotEqual(
                    m.canonical_identity(changed).uri,
                    policy.native_mediation_policy_identity(),
                )
        stage = m.STAGE_DIGEST
        with patch.object(m, "_STAGE", m._STAGE + "\n"):
            self.assertEqual(m.STAGE_DIGEST, stage)  # computed once, from _STAGE
        self.assertIn('s["limits"]', m._STAGE)
        bound = {name for _nr, name in policy.AUXV_BOUND}
        skipped = {name for _nr, name in policy.AUXV_PROCESS_SPECIFIC}
        self.assertIn("AT_RANDOM", skipped)
        self.assertNotIn("AT_RANDOM", bound)
        self.assertEqual(len(m._SYSINFO_ANSWER), 112)
        self.assertIn("kernel-provided-inputs", policy.OPEN_RESIDUALS)
        # Every former unbound input is bound, result-checked (D48) or ends
        # the run; the residual decision stays with review (OPEN_RESIDUALS).
        self.assertEqual(policy.UNBOUND_KERNEL_INPUTS, ())
        self.assertTrue(all(len(item) == 3 for item in policy.KERNEL_SEMANTICS))

    def test_namespace_specs_cannot_claim_virtual_keys(self) -> None:
        for path, kind in (
            (policy.OWNED_CWD_KEY, "directory"),
            (policy.STARTUP_ARCHIVE_KEY, "file"),
            ("/x", "owned-directory"),
            ("/x", "held-archive"),
        ):
            with self.subTest(path=path, kind=kind), self.assertRaises(ValueError):
                m.NamespaceSpec(path, kind)


class MediationDeadlineTests(unittest.TestCase):
    def test_one_deadline_only_tightens_on_its_own_clock(self) -> None:
        now = [10.0]
        deadline = m.MediationDeadline(20.0, clock=lambda: now[0])
        deadline.tighten(30.0)
        self.assertEqual(deadline.value, 20.0)
        deadline.tighten(15.0)
        self.assertEqual(deadline.value, 15.0)
        self.assertEqual(deadline.remaining(), 5.0)
        # The module clock is irrelevant: only the deadline's own clock counts.
        with patch.object(m.time, "monotonic", return_value=1e9):
            deadline.require("phase")
            self.assertEqual(m._remaining(deadline), 5.0)
            m._require_deadline(deadline, "phase")
        now[0] = 15.0
        with self.assertRaises(m.MediationUnknown) as refused:
            deadline.require("phase")
        self.assertEqual(refused.exception.reason, "deadline:phase")
        with self.assertRaises(TypeError):
            m.MediationDeadline("soon")


def _auxv(*pairs: tuple[int, int]) -> bytes:
    return b"".join(struct.pack("<QQ", kind, value) for kind, value in pairs) + bytes(
        16
    )


@unittest.skipUnless(LINUX, "kernel-input facts are Linux facts")
class KernelInputTests(unittest.TestCase):
    def facts(self, raw: bytes, platform: bytes = b"aarch64\0") -> list:
        def read(pid, address, size):
            self.assertEqual(address, 0x2A000)
            return (platform + bytes(size))[:size]

        with patch.object(m, "_read_memory", side_effect=read):
            return m._auxv_facts(os.getpid(), raw)

    def test_auxv_binds_values_and_platform_strings_never_pointers(self) -> None:
        base = [(6, 4096), (16, 0xEFFFFFFF), (26, 0x3FF), (15, 0x2A000), (23, 0)]
        first = self.facts(_auxv(*base, (25, 0xAAAA), (3, 0x5555), (33, 0x7777)))
        again = self.facts(_auxv(*base, (25, 0xBBBB), (3, 0x6666), (33, 0x8888)))
        self.assertEqual(first, again)  # AT_RANDOM and addresses never bound
        self.assertIn(["AT_PLATFORM", "aarch64"], first)
        self.assertNotIn(0x2A000, [value for _name, value in first])
        other = self.facts(_auxv(*base), platform=b"aarch64x\0")
        self.assertNotEqual(first, other)

    def test_auxv_refusals(self) -> None:
        cases = {
            "inherited-auxv-unreviewed:99": _auxv((99, 1)),
            "inherited-auxv-secure": _auxv((23, 1)),
            "inherited-auxv-duplicate:6": _auxv((6, 4096), (6, 4096)),
            "inherited-auxv-malformed": b"\0" * 15,
        }
        for reason, raw in cases.items():
            with (
                self.subTest(reason=reason),
                self.assertRaises(m.MediationUnknown) as e,
            ):
                self.facts(raw)
            self.assertEqual(e.exception.reason, reason)
        with self.assertRaises(m.MediationUnknown) as e:
            self.facts(_auxv((15, 0x2A000)), platform=b"x" * 80)
        self.assertEqual(e.exception.reason, "inherited-auxv-string")

    def test_kernel_inputs_identity_follows_every_bound_input(self) -> None:
        facts = {
            "uname": ["Linux", "7.0", "#1", "aarch64"],
            "auxv": [["AT_HWCAP", 1], ["AT_PLATFORM", "aarch64"]],
            "limits": [["Max stack size", "8388608", "8388608", "bytes"]],
            "cpu": ["0x00000000410fd851"],
            "memory": [["overcommit_memory", 0]],
        }
        first = m.kernel_inputs_identity(facts)
        self.assertEqual(first, m.kernel_inputs_identity(dict(facts)))
        for name, value in (
            ("uname", ["Linux", "7.1", "#1", "aarch64"]),
            ("auxv", [["AT_HWCAP", 3], ["AT_PLATFORM", "aarch64"]]),
            ("limits", [["Max stack size", "8388608", "unlimited", "bytes"]]),
            ("cpu", ["0x00000000410fd871"]),
            ("cpu", ["0x00000000410fd851", "affinity:0x00000000410fd871:1"]),
            ("memory", [["overcommit_memory", 1]]),
        ):
            with self.subTest(name=name):
                self.assertNotEqual(
                    m.kernel_inputs_identity({**facts, name: value}), first
                )
        with self.assertRaises(ValueError):
            m.kernel_inputs_identity({"uname": []})

    def test_limits_table_parses_and_refuses(self) -> None:
        raw = m._proc_read("/proc/self/limits", 65536)
        rows = m._limits_table(raw)
        self.assertIn("Max stack size", {row[0] for row in rows})
        with self.assertRaises(m.MediationUnknown):
            m._limits_table(b"garbage\n")


def _private_directory(**kwargs) -> str:
    path = tempfile.mkdtemp(prefix="litai-owned-", **kwargs)
    os.chmod(path, 0o700)
    return path


@unittest.skipUnless(LINUX, "the namespace owner is Linux-only")
class OwnedNamespaceTests(unittest.TestCase):
    def setUp(self) -> None:
        self.root = Path(tempfile.mkdtemp(prefix="litai-ns2-"))
        self.addCleanup(shutil.rmtree, self.root, True)
        (self.root / "a.py").write_bytes(b"print(1)\n")
        self.deadline = time.monotonic() + 30

    def owned(self) -> str:
        path = _private_directory(dir=self.root)
        return path

    def bind(self, owned: str) -> m.BoundNamespace:
        namespace = m.bind_namespace(
            [m.NamespaceSpec(str(self.root / "a.py"), "file")],
            cwd=policy.OWNED_CWD_KEY,
            owned_cwd=owned,
            deadline=self.deadline,
        )
        self.addCleanup(namespace.close)
        return namespace

    def supervisor(self, namespace, **overrides) -> m._Supervisor:
        class _Process:
            pid = os.getpid()

        values = {
            "namespace": namespace,
            "process": _Process(),
            "pidfd": os.pidfd_open(os.getpid()),
            "listener": -1,
            "exec_memfd": -1,
            "deadline": self.deadline,
            "discover": False,
            "pipes": {},
        }
        values.update(overrides)
        self.addCleanup(os.close, values["pidfd"])
        supervisor = m._Supervisor(**values)
        supervisor.valid = lambda identifier: True
        return supervisor

    def test_fresh_owned_directories_are_one_semantic_input(self) -> None:
        first_path = self.owned()
        first = self.bind(first_path)
        # Different parent descriptor allocation and a different physical name.
        spare = [os.open(os.devnull, os.O_RDONLY) for _ in range(7)]
        for descriptor in spare:
            self.addCleanup(os.close, descriptor)
        second_path = self.owned()
        second = self.bind(second_path)
        self.assertNotEqual(first_path, second_path)
        a = first.entries[policy.OWNED_CWD_KEY]
        b = second.entries[policy.OWNED_CWD_KEY]
        self.assertNotEqual(a.physical, b.physical)
        self.assertNotEqual(a.dirfd, b.dirfd)
        self.assertEqual(first.identity, second.identity)
        self.assertEqual(m._entry_facts(a), m._entry_facts(b))
        facts = m._entry_facts(a)
        self.assertEqual((facts[2], facts[9], facts[10]), (0o40700, 0, 0))
        self.assertNotIn(
            first_path, json.dumps([e.document() for e in first.entries.values()])
        )

    def test_owned_directory_refusals_and_custody(self) -> None:
        listed = self.owned()
        Path(listed, "x").write_text("x")
        public = self.owned()
        os.chmod(public, 0o755)
        for path, reason in (
            (listed, "owned-cwd-written"),
            (public, "bind-owned-cwd-not-private"),
            (str(self.root / "missing"), "bind-owned-cwd"),
        ):
            with (
                self.subTest(reason=reason),
                self.assertRaises(m.MediationUnknown) as e,
            ):
                self.bind(path)
            self.assertEqual(e.exception.reason, reason)
        with self.assertRaises(m.MediationUnknown) as e:
            m.bind_namespace(
                [], cwd=str(self.root), owned_cwd=self.owned(), deadline=self.deadline
            )
        self.assertEqual(e.exception.reason, "namespace-cwd")
        path = self.owned()
        namespace = self.bind(path)
        namespace.require_intact(self.deadline)
        Path(path, "written").write_text("x")
        with self.assertRaises(m.MediationUnknown) as e:
            namespace.require_intact(self.deadline)
        self.assertEqual(e.exception.reason, "owned-cwd-written")
        os.unlink(Path(path, "written"))
        namespace.require_intact(self.deadline)
        os.rmdir(path)
        os.mkdir(path, 0o700)
        with self.assertRaises(m.MediationUnknown) as e:
            namespace.require_intact(self.deadline)
        self.assertEqual(e.exception.reason, "owned-cwd-replaced")

    def test_require_intact_reverifies_sealed_bytes(self) -> None:
        namespace = self.bind(self.owned())
        entry = namespace.entries[str(self.root / "a.py")]
        namespace.require_intact(self.deadline)
        entry.digest = "sha256:" + "0" * 64
        with self.assertRaises(m.MediationUnknown):
            namespace.require_intact(self.deadline)
        with self.assertRaises(m.MediationUnknown):
            namespace.require_intact(time.monotonic() - 1)

    def test_held_archive_needs_the_sealed_archive_owner(self) -> None:
        with self.assertRaises(m.MediationUnknown) as e:
            m.bind_namespace(
                [],
                cwd=policy.OWNED_CWD_KEY,
                owned_cwd=self.owned(),
                startup_archive=object(),
                deadline=self.deadline,
            )
        self.assertIn(
            e.exception.reason,
            {"startup-archive-type", "startup-archive-owner-unavailable"},
        )

    def test_emulated_kernel_answers(self) -> None:
        namespace = self.bind(self.owned())
        read, write = os.pipe()
        self.addCleanup(os.close, read)
        self.addCleanup(os.close, write)
        supervisor = self.supervisor(
            namespace, pipes={0: os.fstat(read).st_ino, 1: 1, 2: 2}
        )
        pid = os.getpid()
        buffer = ctypes.create_string_buffer(512)
        address = ctypes.addressof(buffer)

        def answer(handler, *args):
            with self.assertRaises(m._Emulated) as result:
                handler(pid, 1, list(args) + [0] * (6 - len(args)))
            return result.exception.value

        # getcwd: the virtual key, never the physical directory.
        value = policy.OWNED_CWD_KEY.encode() + b"\0"
        self.assertEqual(answer(supervisor.h_getcwd, address, 512), len(value))
        self.assertEqual(buffer.raw[: len(value)], value)
        self.assertEqual(answer(supervisor.h_getcwd, address, 3), -errno.ERANGE)
        # sysinfo: the reviewed normalized answer.
        self.assertEqual(answer(supervisor.h_sysinfo, address), 0)
        self.assertEqual(buffer.raw[:112], m._SYSINFO_ANSWER)
        # prlimit64: reviewed queries only.
        self.assertEqual(answer(supervisor.h_prlimit, 0, 3, 0, address), 0)
        self.assertEqual(struct.unpack_from("<QQ", buffer.raw), (8 * 1024 * 1024,) * 2)
        self.assertEqual(answer(supervisor.h_prlimit, 0, 7, 0, 0), 0)
        for args, reason in (
            ((0, 9, 0, address), "resource-query-unreviewed"),
            ((0, 3, address, 0), "resource-limit-change"),
            ((1, 3, 0, address), "resource-other-process"),
        ):
            with self.subTest(reason=reason), self.assertRaises(m._Refusal) as e:
                supervisor.h_prlimit(pid, 1, list(args) + [0, 0])
            self.assertEqual(e.exception.reason, reason)
        # uname: bound fields, normalized host name.
        self.assertEqual(answer(supervisor.h_uname, address), 0)
        fields = [buffer.raw[i * 65 : i * 65 + 65].split(b"\0")[0] for i in range(6)]
        self.assertEqual(fields[1], policy.NORMALIZED_NODENAME.encode())
        self.assertEqual(fields[0], os.uname().sysname.encode())
        # stdio pipe facts are normalized; another FIFO is refused.
        self.assertEqual(supervisor.descriptor_facts(pid, read), m._pipe_facts(0))
        other_read, other_write = os.pipe()
        self.addCleanup(os.close, other_read)
        self.addCleanup(os.close, other_write)
        with self.assertRaises(m._Refusal):
            supervisor.descriptor_facts(pid, other_read)


# A child speaking the interactive protocol: ready, one payload line, a result
# line, then it waits for the release line and exits.
_EXCHANGE_CODE = (
    "import sys\n"
    "sys.stdout.write('ready\\n'); sys.stdout.flush()\n"
    "line = sys.stdin.buffer.readline()\n"
    "sys.stdout.write('result:%d\\n' % len(line)); sys.stdout.flush()\n"
    "sys.stdin.buffer.readline()\n"
)


class S4d2MediatedTests(_Mediated):
    """Real mediated children (S4d-2a): owned cwd, protocol, authority."""

    _items: dict[str, list] = {}

    def items_for(self, code: str) -> list[tuple[str, str]]:
        if code not in self._items:
            drafted = self.draft(code)
            self._items[code] = [
                item for item in drafted if item != ("directory", self.cwd)
            ]
        return self._items[code]

    def namespace(self, code: str, *, owned: str | None = None) -> m.BoundNamespace:
        owned = owned or _private_directory()
        self.addCleanup(shutil.rmtree, owned, True)
        specs = [m.NamespaceSpec(path, kind) for kind, path in self.items_for(code)]
        return m.bind_namespace(
            specs,
            cwd=policy.OWNED_CWD_KEY,
            owned_cwd=owned,
            deadline=time.monotonic() + 60,
        )

    def launch(self, namespace, code=_EXCHANGE_CODE, *, authority=None, deadline=None):
        child = m.MediatedChild.launch(
            namespace,
            executable=self.runtime,
            arguments=["-S", "-c", code],
            environment=_ENVIRONMENT,
            deadline=deadline or m.MediationDeadline(time.monotonic() + 60),
            stage_python=sys.executable,
            stdin=None,
            exchange=True,
            authority=authority,
        )
        self.assertIsInstance(child, m.MediatedChild, getattr(child, "refusals", None))
        self.addCleanup(child.close)
        return child

    def exchange(self, child, payload=b"abc\n", release=b"\n"):
        self.assertEqual(child.read_line(64), b"ready")
        child.require_running_loader()
        child.write_frame("payload", payload)
        result = child.read_line(64)
        child.write_frame("release", release)
        child.close_stdin()
        return result

    def test_owned_cwd_and_normalized_facts_are_what_the_child_sees(self) -> None:
        code = (
            "import os, resource\n"
            "s = os.stat('.'); p = os.fstat(0)\n"
            "print(os.getcwd(), oct(s.st_mode), s.st_mtime_ns, s.st_uid)\n"
            "print(p.st_ino, oct(p.st_mode), p.st_size)\n"
            "print(os.uname().nodename, os.sysconf('SC_PHYS_PAGES') * "
            "os.sysconf('SC_PAGE_SIZE'))\n"
            "print(resource.getrlimit(resource.RLIMIT_STACK))\n"
        )
        runs = []
        for _ in range(2):
            with self.namespace(code) as namespace:
                runs.append(
                    m.run_mediated(
                        namespace,
                        executable=self.runtime,
                        arguments=["-S", "-c", code],
                        environment=_ENVIRONMENT,
                        deadline=time.monotonic() + 60,
                        stage_python=sys.executable,
                    )
                )
        first, second = runs
        self.assertEqual(first.refusals, (), first.refusals)
        lines = first.stdout.decode().splitlines()
        self.assertEqual(lines[0], f"{policy.OWNED_CWD_KEY} 0o40700 0 0")
        self.assertEqual(lines[1], f"{policy.PIPE_INODE_BASE} 0o10600 0")
        totalram = dict(policy.NORMALIZED_SYSINFO)["totalram"]
        self.assertEqual(lines[2], f"{policy.NORMALIZED_NODENAME} {totalram}")
        self.assertEqual(lines[3], str((8 * 1024 * 1024,) * 2))
        # Fresh owned directories: equal semantic identities, equal output.
        for name in (
            "stdout",
            "namespace_identity",
            "launch_identity",
            "policy_identity",
            "kernel_inputs_identity",
        ):
            self.assertEqual(getattr(first, name), getattr(second, name), name)
        self.assertIsNotNone(first.kernel_inputs_identity)
        self.assertIn(self.runtime, first.executable_images)

    def test_unreviewed_resource_queries_and_changes_are_refused(self) -> None:
        code = (
            "import resource\n"
            "try:\n    resource.getrlimit(resource.RLIMIT_AS)\n"
            "except OSError as e:\n    print('as', e.errno)\n"
            "try:\n    resource.setrlimit(resource.RLIMIT_NOFILE, (64, 64))\n"
            "except (OSError, ValueError) as e:\n    print('set', type(e).__name__)\n"
        )
        with self.namespace(code) as namespace:
            run = m.run_mediated(
                namespace,
                executable=self.runtime,
                arguments=["-S", "-c", code],
                environment=_ENVIRONMENT,
                deadline=time.monotonic() + 60,
                stage_python=sys.executable,
            )
        self.assertIn("resource-query-unreviewed:9", run.refusals)
        self.assertIn("resource-limit-change:7", run.refusals)

    def test_exchange_issues_a_live_witness_only_for_a_clean_run(self) -> None:
        with m.MediationAuthority(self.namespace(_EXCHANGE_CODE)) as authority:
            child = self.launch(authority.namespace, authority=authority)
            self.assertEqual(self.exchange(child), b"result:4")
            images = set(child.executable_images)
            run, witness = child.finish(projection="sha256:subject")
            self.assertEqual(run.refusals, ())
            self.assertIn(child.loader_key, images)
            self.assertTrue(witness.is_live())
            self.assertTrue(authority.verify(witness, "sha256:subject"))
            self.assertFalse(authority.verify(witness, "sha256:other"))
            self.assertEqual(witness.identities["transcript"], run.transcript_identity)
            self.assertFalse(authority.namespace.closed)
            # Copies are refused; a forged or field-copied object is never live.
            import copy
            import pickle

            for clone in (copy.copy, copy.deepcopy, pickle.dumps):
                with self.subTest(clone=clone), self.assertRaises(TypeError):
                    clone(witness)
            forged = object.__new__(m.MediationWitness)
            for name in m.MediationWitness.__slots__:
                object.__setattr__(forged, name, getattr(witness, name))
            self.assertFalse(forged.is_live())
            self.assertFalse(authority.verify(forged, "sha256:subject"))
            with self.assertRaises(TypeError):
                m.MediationWitness(object(), authority, child, "p", {})
            # Another thread and a forked process never see it live.
            seen = []
            import threading

            worker = threading.Thread(target=lambda: seen.append(witness.is_live()))
            worker.start()
            worker.join()
            self.assertEqual(seen, [False])
            read, write = os.pipe()
            pid = os.fork()
            if pid == 0:  # pragma: no cover - forked child
                try:
                    os.write(
                        write,
                        b"1" if authority.verify(witness, "sha256:subject") else b"0",
                    )
                    authority.close()
                finally:
                    os._exit(0)
            os.close(write)
            self.assertEqual(os.read(read, 1), b"0")
            os.close(read)
            os.waitpid(pid, 0)
            self.assertTrue(witness.is_live())  # the fork's close touched nothing
            self.assertFalse(authority.namespace.closed)
            namespace = authority.namespace
        self.assertFalse(witness.is_live())
        self.assertTrue(namespace.closed)
        self.assertFalse(authority.verify(witness, "sha256:subject"))
        # A closed authority never issues again.
        with self.assertRaises(m.MediationUnknown):
            authority._issue(child, "sha256:subject", {})

    def test_witness_from_another_authority_or_retired_is_not_live(self) -> None:
        with (
            m.MediationAuthority(self.namespace(_EXCHANGE_CODE)) as first,
            m.MediationAuthority(self.namespace(_EXCHANGE_CODE)) as second,
        ):
            child = self.launch(first.namespace, authority=first)
            self.exchange(child)
            _run, witness = child.finish(projection="p")
            self.assertTrue(first.verify(witness, "p"))
            self.assertFalse(second.verify(witness, "p"))
            first.retire(witness)
            self.assertFalse(witness.is_live())
            self.assertFalse(first.verify(witness, "p"))
            # A child launched against another authority's namespace: Unknown.
            run = m.MediatedChild.launch(
                first.namespace,
                executable=self.runtime,
                arguments=["-S", "-c", "pass"],
                environment=_ENVIRONMENT,
                deadline=time.monotonic() + 60,
                stage_python=sys.executable,
                stdin=None,
                exchange=True,
                authority=second,
            )
            self.assertEqual(run.refusals, ("authority-not-live",))

    def test_only_the_owner_retires_the_original_witness(self) -> None:
        with m.MediationAuthority(self.namespace(_EXCHANGE_CODE)) as authority:
            namespace = authority.namespace
            child = self.launch(namespace, authority=authority)
            self.exchange(child)
            _run, witness = child.finish(projection="p")
            for call in (
                lambda: authority.retire(witness),
                authority.close,
                namespace.close,
            ):
                result, error = _in_thread(call)
                self.assertEqual((result, error), (False, None))
                self.assertTrue(authority.verify(witness, "p"))
                self.assertFalse(namespace.closed)
            self.assertEqual(_in_fork(lambda: authority.retire(witness)), b"0")
            self.assertTrue(authority.verify(witness, "p"))
            # The owner retires it exactly once.
            self.assertTrue(authority.retire(witness))
            self.assertFalse(authority.retire(witness))
            self.assertFalse(authority.verify(witness, "p"))
            self.assertFalse(namespace.closed)
        self.assertTrue(namespace.closed)

    def test_logical_frames_not_transport_chunks(self) -> None:
        transcripts = []
        real_write = os.write

        def tiny(descriptor, data):
            return real_write(descriptor, bytes(data[:3]))

        for patcher in (contextlib.nullcontext(), patch.object(m.os, "write", tiny)):
            with m.MediationAuthority(self.namespace(_EXCHANGE_CODE)) as authority:
                child = self.launch(authority.namespace, authority=authority)
                with patcher:
                    self.assertEqual(
                        self.exchange(child, payload=b"0123456789abcdef\n"),
                        b"result:17",
                    )
                run, witness = child.finish(projection="p")
                self.assertEqual(run.refusals, ())
                self.assertIsNotNone(witness)
                transcripts.append(run.transcript_identity)
        self.assertEqual(transcripts[0], transcripts[1])
        with m.MediationAuthority(self.namespace(_EXCHANGE_CODE)) as authority:
            child = self.launch(authority.namespace, authority=authority)
            self.exchange(child, payload=b"0123456789abcdeg\n")
            run, _witness = child.finish(projection="p")
        self.assertNotEqual(run.transcript_identity, transcripts[0])

    def test_protocol_faults_refuse_the_witness(self) -> None:
        def zero(_descriptor, _data):
            return 0

        cases = {}
        with m.MediationAuthority(self.namespace(_EXCHANGE_CODE)) as authority:
            # Zero-byte write: refused, never counted as delivered.
            child = self.launch(authority.namespace, authority=authority)
            child.read_line(64)
            with (
                patch.object(m.os, "write", zero),
                self.assertRaises(m.MediationUnknown),
            ):
                # Delivered only to the child's read, which the pump serves.
                child.write_frame("payload", b"abc\n")
                child.read_line(64)
            cases["zero"] = child.finish(projection="p")
            # Release never sent: the mandatory exchange is incomplete.
            child = self.launch(authority.namespace, authority=authority)
            child.read_line(64)
            child.write_frame("payload", b"abc\n")
            child.read_line(64)
            child.close_stdin()
            cases["no-release"] = child.finish(projection="p")
            # Extra output after the result.
            extra = _EXCHANGE_CODE + "print('extra')\n"
        with m.MediationAuthority(self.namespace(extra)) as authority:
            child = self.launch(authority.namespace, extra, authority=authority)
            self.exchange(child)
            cases["extra"] = child.finish(projection="p")
        early = "import sys\nsys.stdout.write('ready\\n'); sys.stdout.flush()\n"
        with m.MediationAuthority(self.namespace(early)) as authority:
            # The child exits before its result, then the release is broken.
            child = self.launch(authority.namespace, early, authority=authority)
            child.read_line(64)
            with self.assertRaises(m.MediationUnknown) as refused:
                child.read_line(64)
            self.assertEqual(refused.exception.reason, "stdout-closed-early")
            cases["early"] = child.finish(projection="p")
            child = self.launch(authority.namespace, early, authority=authority)
            child.read_line(64)
            # Accepted, but no read ever takes it: never counted as delivered.
            child.write_frame("payload", b"x" * (1 << 20))
            cases["broken"] = child.finish(projection="p")
        expected = {
            "zero": "stdin-stalled",
            "no-release": "exchange-incomplete",
            "extra": "unexpected-output",
            "early": "stdout-closed-early",
            "broken": "stdin-undelivered",
        }
        for name, (run, witness) in cases.items():
            with self.subTest(case=name):
                self.assertIsNone(witness)
                self.assertIn(expected[name], run.refusals)
                self.assertTrue(run.unknown)

    def test_caps_apply_before_any_copy_or_hash(self) -> None:
        class Spy(bytes):
            touched: list[str] = []

            def __len__(self):
                Spy.touched.append("len")
                raise AssertionError("measured")

        with m.MediationAuthority(self.namespace(_EXCHANGE_CODE)) as authority:
            child = self.launch(authority.namespace, authority=authority)
            child.read_line(64)
            with patch.object(
                m.hashlib, "sha256", side_effect=AssertionError("hashed")
            ):
                for data, reason in (
                    (Spy(b"abc"), "stdin-type"),
                    (bytearray(b"abc"), "stdin-type"),
                    (memoryview(b"abc"), "stdin-type"),
                ):
                    with (
                        self.subTest(reason=reason),
                        self.assertRaises(m.MediationUnknown) as refused,
                    ):
                        child.write_frame("payload", data)
                    # The first refusal is sticky; later calls report it.
                    self.assertIn(refused.exception.reason, {reason, "child-refused"})
            run, witness = child.finish(projection="p")
            self.assertIsNone(witness)
            self.assertIn("stdin-type", run.refusals)
            child = self.launch(authority.namespace, authority=authority)
            child.read_line(64)
            with (
                patch.object(policy, "MAX_STDIN_BYTES", 3),
                patch.object(m.hashlib, "sha256", side_effect=AssertionError("hashed")),
                self.assertRaises(m.MediationUnknown) as refused,
            ):
                child.write_frame("payload", b"abcd")
            self.assertEqual(refused.exception.reason, "stdin-bound")
            child.close()
        self.assertEqual(Spy.touched, [])
        # Cumulative stdout cap: never more than one byte past it is read.
        noisy = "import sys\nsys.stdout.write('x' * 5000); sys.stdout.flush()\n"
        with self.namespace(noisy) as namespace:
            reads = []
            real_read = os.read

            def spy(descriptor, size):
                reads.append(size)
                return real_read(descriptor, size)

            with (
                patch.object(policy, "MAX_STDOUT_BYTES", 1000),
                patch.object(m.os, "read", spy),
            ):
                run = m.run_mediated(
                    namespace,
                    executable=self.runtime,
                    arguments=["-S", "-c", noisy],
                    environment=_ENVIRONMENT,
                    deadline=time.monotonic() + 60,
                    stage_python=sys.executable,
                )
        self.assertIn("stdout-bound", run.refusals)
        self.assertLessEqual(len(run.stdout), 1000)
        self.assertLessEqual(max(reads), 65536)

    def test_one_tightened_deadline_governs_every_step(self) -> None:
        with m.MediationAuthority(self.namespace(_EXCHANGE_CODE)) as authority:
            deadline = m.MediationDeadline(time.monotonic() + 60)
            child = self.launch(
                authority.namespace, authority=authority, deadline=deadline
            )
            self.assertIs(child.deadline, deadline)
            child.read_line(64)
            deadline.tighten(time.monotonic() - 1)
            started = time.monotonic()
            with self.assertRaises(m.MediationUnknown) as refused:
                child.write_frame("payload", b"abc\n")
            self.assertEqual(refused.exception.reason, "deadline:write")
            run, witness = child.finish(projection="p")
            self.assertLess(time.monotonic() - started, 15)
        self.assertIsNone(witness)
        self.assertTrue(any(item.startswith("deadline") for item in run.refusals))

    def test_child_cleanup_never_closes_the_authority_namespace(self) -> None:
        with m.MediationAuthority(self.namespace(_EXCHANGE_CODE)) as authority:
            child = self.launch(authority.namespace, authority=authority)
            child.read_line(64)
            child.close()  # abandoned mid-exchange
            self.assertFalse(authority.namespace.closed)
            child = self.launch(authority.namespace, authority=authority)
            self.exchange(child)
            _run, witness = child.finish(projection="p")
            self.assertTrue(authority.verify(witness, "p"))

    def test_current_mappings_are_sealed_images_within_the_history(self) -> None:
        with m.MediationAuthority(self.namespace(_EXCHANGE_CODE)) as authority:
            child = self.launch(authority.namespace, authority=authority)
            child.read_line(64)
            executable, data = child.current_mappings()
            self.assertIn(child.loader_key, executable)
            self.assertIn(self.runtime, executable)
            self.assertLessEqual(set(executable), set(child.executable_images))
            self.assertEqual(data, ())
            child.close()

    def _clock_runs(self, code: str) -> list:
        runs = []
        for _ in range(2):
            with self.namespace(code) as namespace:
                runs.append(
                    m.run_mediated(
                        namespace,
                        executable=self.runtime,
                        arguments=["-S", "-c", code],
                        environment=_ENVIRONMENT,
                        deadline=time.monotonic() + 60,
                        stage_python=sys.executable,
                    )
                )
        return runs

    def test_clocks_are_the_reviewed_fallback_syscalls_after_the_exec_stop(
        self,
    ) -> None:
        """D36: AT_SYSINFO_EHDR cleared at the exec stop, libc clock syscalls bound.

        Equal identities still do NOT close kernel-provided-inputs (timing,
        scheduling, kernel failures and a directly reached vDSO stay open).
        """

        code = (
            "import os, time\n"
            "print(time.time_ns(), time.monotonic_ns(), os.urandom(8).hex())\n"
        )
        first, second = self._clock_runs(code)
        self.assertEqual(first.refusals, (), first.refusals)
        for name in (
            "namespace_identity",
            "launch_identity",
            "policy_identity",
            "kernel_inputs_identity",
        ):
            self.assertEqual(getattr(first, name), getattr(second, name))
        # The actual fallback-syscall observations: every clock read reached
        # the supervisor (the vDSO was never advertised to the loader).
        answers = {(name, answer): count for name, answer, count in first.counts}
        self.assertGreater(answers.get(("clock_gettime", "emulated"), 0), 0)
        self.assertEqual(answers.get(("exec-stop", "bound")), 1)
        # libc's rseq registration is answered ENOSYS: no kernel-written CPU id.
        self.assertGreater(answers.get(("rseq", "emulated"), 0), 0)
        self.assertEqual(first.stdout, second.stdout)
        realtime, monotonic, _random = first.stdout.decode().split()
        bases = {name: base for _nr, name, base in policy.CLOCK_BASES}
        reads = answers[("clock_gettime", "emulated")]
        for value, name in (
            (int(realtime), "CLOCK_REALTIME"),
            (int(monotonic), "CLOCK_MONOTONIC"),
        ):
            offset = value - bases[name] * 1_000_000_000
            self.assertGreater(offset, 0)
            self.assertLessEqual(offset, reads * policy.CLOCK_STEP_NS)
            self.assertEqual(offset % policy.CLOCK_STEP_NS, 0)
        for run in (first, second):
            self.assertTrue(run.unknown)
            self.assertIn("kernel-provided-inputs", run.open_residuals)
        # Counterfactual: a different reviewed clock is a different policy
        # identity AND a different observed time.
        moved = tuple(
            (nr, name, base + 1 if nr == 0 else base)
            for nr, name, base in policy.CLOCK_BASES
        )
        with patch.object(policy, "CLOCK_BASES", moved):
            third, _fourth = self._clock_runs(code)
        self.assertEqual(third.refusals, (), third.refusals)
        self.assertNotEqual(third.policy_identity, first.policy_identity)
        self.assertNotEqual(third.stdout, first.stdout)

    def test_exec_stop_unmaps_the_vdso_and_the_child_runs_on(self) -> None:
        with open("/proc/self/maps", encoding="ascii") as stream:
            own = [
                line
                for line in stream
                if line.split(None, 5)[-1].strip() in policy.EXEC_STOP_UNMAPPED
            ]
        self.assertTrue(own)  # this host maps a vDSO: the control is live
        with m.MediationAuthority(self.namespace(_EXCHANGE_CODE)) as authority:
            child = self.launch(authority.namespace, authority=authority)
            self.assertEqual(child.read_line(64), b"ready")
            with open(f"/proc/{child.pid}/maps", encoding="ascii") as stream:
                labels = {line.split(None, 5)[-1].strip() for line in stream}
            self.assertFalse(labels & set(policy.EXEC_STOP_UNMAPPED), labels)
            supervisor = child._supervisor
            self.assertEqual(supervisor.exec_stop["unmapped"], len(own))
            # The former [vdso] range is reserved PROT_NONE (sigreturn guard).
            self.assertEqual(supervisor.exec_stop["guarded"], 1)
            self.assertIn(child.loader_key, supervisor.counter_scanned)
            self.assertIn(self.runtime, supervisor.counter_scanned)
            # The owner thread stays the tracer (signal classification).
            self.assertEqual(
                m._status_fields(child.pid)["TracerPid"],
                str(threading.get_native_id()),
            )
            child.require_running_loader()
            child.write_frame("payload", b"abc\n")
            self.assertEqual(child.read_line(64), b"result:4")
            child.write_frame("release", b"\n")
            child.close_stdin()
            child.close()

    def _run(self, code: str, stdin: bytes = b"") -> m.MediatedRun:
        with self.namespace(code) as namespace:
            return m.run_mediated(
                namespace,
                executable=self.runtime,
                arguments=["-S", "-c", code],
                environment=_ENVIRONMENT,
                deadline=time.monotonic() + 60,
                stage_python=sys.executable,
                stdin=stdin,
            )

    def test_stdin_reads_return_exactly_the_read_shaped_delivery(self) -> None:
        code = (
            "import os\n"
            "print([os.read(0, n) for n in (3, 5, 1, 100, 4)])\n"
            "print(os.readv(0, [bytearray(2)]))\n"
        )
        first, second = (self._run(code, b"abcdefghij") for _ in range(2))
        self.assertEqual(first.refusals, (), first.refusals)
        self.assertEqual(first.stdout, b"[b'abc', b'defgh', b'i', b'j', b'']\n0\n")
        self.assertEqual(first.stdout, second.stdout)
        answers = {(name, answer): count for name, answer, count in first.counts}
        self.assertEqual(answers[("read", "stdin")], 6)

    def test_exchange_frames_never_coalesce_whatever_the_write_timing(self) -> None:
        code = (
            "import os, sys\n"
            "sys.stdout.write('ready\\n'); sys.stdout.flush()\n"
            "a = os.read(0, 100); b = os.read(0, 100)\n"
            "sys.stdout.write('result:%d,%d\\n' % (len(a), len(b)))\n"
            "sys.stdout.flush()\n"
            "os.read(0, 100)\n"
        )
        with m.MediationAuthority(self.namespace(code)) as authority:
            child = self.launch(authority.namespace, code, authority=authority)
            self.assertEqual(child.read_line(64), b"ready")
            # Both frames are accepted before the child can read the second:
            # a pipe write would let one read see 8 bytes.
            child.write_frame("payload", b"AAAA")
            child.write_frame("payload", b"BBBB")
            self.assertEqual(child.read_line(64), b"result:4,4")
            child.write_frame("release", b"\n")
            child.close_stdin()
            run, _witness = child.finish(projection="p")
        self.assertEqual(run.refusals, (), run.refusals)

    def test_duplicating_stdin_is_refused(self) -> None:
        run = self._run("import os\nos.dup(0)\n")
        self.assertIn("stdin-descriptor", run.refusals)
        self.assertTrue(run.unknown)

    _NATIVE_HANDLER = r"""
#define PY_SSIZE_T_CLEAN
#include <Python.h>
#include <setjmp.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
static sigjmp_buf env;
static volatile int mode;
static volatile int lines;
/* Consume stdin until the payload and the release (two lines) were read. */
static void drain(void) {
    char line[64];
    while (lines < 2) {
        ssize_t count = read(0, line, sizeof line);
        if (count <= 0) {
            return;
        }
        for (ssize_t i = 0; i < count; i++) {
            lines += line[i] == '\n';
        }
    }
}
static void handler(int number) {
    static const char text[] = "result:4\n";
    (void)number;
    write(1, text, sizeof text - 1);
    if (mode == 0) {
        drain();
        _exit(0);
    }
    siglongjmp(env, 1);
}
int run(int selected) {
    char line[64], out[32];
    struct sigaction action;
    mode = selected;
    lines = 0;
    if (sigsetjmp(env, 1)) {
        drain();
        return 1;
    }
    memset(&action, 0, sizeof action);
    action.sa_handler = handler;
    sigaction(SIGUSR1, &action, 0);
    write(1, "ready\n", 6);
    ssize_t count = read(0, line, sizeof line);
    for (ssize_t i = 0; i < count; i++) {
        lines += line[i] == '\n';
    }
    int length = snprintf(out, sizeof out, "result:%d\n", (int)count);
    write(1, out, length);
    drain();
    return 0;
}
static PyObject *py_run(PyObject *self, PyObject *arg) {
    (void)self;
    return PyLong_FromLong(run((int)PyLong_AsLong(arg)));
}
static PyMethodDef methods[] = {{"run", py_run, METH_O, ""}, {0}};
static struct PyModuleDef module = {
    PyModuleDef_HEAD_INIT, "litai_native_handler", 0, -1, methods};
PyMODINIT_FUNC PyInit_litai_native_handler(void) {
    return PyModule_Create(&module);
}
"""

    def _native_handler_library(self) -> str:
        """A sealed native extension module (ctypes needs executable anonymous
        memory, which the mapping rules refuse); returns its directory."""

        import subprocess
        import sysconfig

        compiler = shutil.which("cc")
        include = sysconfig.get_path("include")
        if compiler is None or not os.path.exists(os.path.join(include, "Python.h")):
            self.skipTest("no C compiler or headers for the native-handler fixture")
        directory = tempfile.mkdtemp(prefix="litai-native-handler-")
        self.addCleanup(shutil.rmtree, directory, True)
        source = os.path.join(directory, "handler.c")
        suffix = sysconfig.get_config_var("EXT_SUFFIX")
        library = os.path.join(directory, "litai_native_handler" + suffix)
        with open(source, "w", encoding="ascii") as stream:
            stream.write(self._NATIVE_HANDLER)
        subprocess.run(
            [compiler, "-shared", "-fPIC", "-O1", "-I", include, "-o", library, source],
            check=True,
            timeout=120,
        )
        return directory

    def _native_exchange(self, code: str, sent: int, on_stop=None):
        with m.MediationAuthority(self.namespace(code)) as authority:
            child = self.launch(authority.namespace, code, authority=authority)
            if on_stop is not None:
                child._process.on_stop = on_stop(child._supervisor)
            self.assertEqual(child.read_line(64), b"ready")
            os.kill(child.pid, sent)  # the external signal, at the ready hook
            try:
                child.write_frame("payload", b"abc\n")
                result = child.read_line(64)
                child.write_frame("release", b"\n")
                child.close_stdin()
            except m.MediationUnknown:
                result = None
            run, _witness = child.finish(projection="p")
        return result, run

    def test_an_asynchronous_signal_is_unknown_even_with_a_native_exit_0(self) -> None:
        """A sealed native handler that writes the protocol result and then
        _exit(0)s, or siglongjmps back, never returns through the trampoline.
        The tracer's classification, not the handler, makes it Unknown."""

        import signal

        library = self._native_handler_library()

        def passthrough(supervisor):
            # Counterfactual: deliver every signal unclassified. Result stops of
            # the checked kernel calls (D48) still go to the supervisor.
            def on_stop(status):
                if (
                    status >> 8 == m._SECCOMP_STOP
                    or os.WSTOPSIG(status) == signal.SIGTRAP | 0x80
                ):
                    supervisor.on_stop(status)
                    return
                m._ptrace(
                    m._PTRACE_CONT, supervisor.process.pid, 0, os.WSTOPSIG(status)
                )

            return on_stop

        for mode in (0, 1):
            code = (
                f"import sys\nsys.path.insert(0, {library!r})\n"
                f"import litai_native_handler\nlitai_native_handler.run({mode})\n"
            )
            with self.subTest(mode=("exit-0", "siglongjmp")[mode]):
                result, run = self._native_exchange(code, signal.SIGUSR1)
                self.assertIn(f"external-signal:{int(signal.SIGUSR1)}:0", run.refusals)
                self.assertTrue(run.unknown)
                # Without the classification the same handler passes as a
                # clean, protocol-correct run with exit status 0: the control
                # is live.
                result, run = self._native_exchange(
                    code, signal.SIGUSR1, on_stop=passthrough
                )
                self.assertEqual(result, b"result:4")
                self.assertEqual(run.refusals, (), run.refusals)
                self.assertEqual(run.returncode, 0)

    def test_even_an_ignored_external_signal_is_unknown(self) -> None:
        import signal

        result, run = self._native_exchange(_EXCHANGE_CODE, signal.SIGWINCH)
        self.assertIn(f"external-signal:{int(signal.SIGWINCH)}:0", run.refusals)
        self.assertTrue(run.unknown)

    def test_reads_and_data_mappings_see_only_the_sealed_bound_bytes(self) -> None:
        """S1 residuals unmapped-native-file-reads and non-executable-data-
        mappings: a file read or mapped without PROT_EXEC is the sealed copy
        bound into the namespace identity, whatever the host file becomes."""

        directory = tempfile.mkdtemp(prefix="litai-med-data-")
        self.addCleanup(shutil.rmtree, directory, True)
        data = os.path.join(directory, "data.bin")
        Path(data).write_bytes(b"bound-bytes\n")
        code = (
            "import mmap, os\n"
            f"fd = os.open({data!r}, os.O_RDONLY)\n"
            "print(os.read(fd, 64), os.pread(fd, 5, 6))\n"
            "m = mmap.mmap(fd, 0, flags=mmap.MAP_PRIVATE, prot=mmap.PROT_READ)\n"
            "print(m[:])\n"
        )
        with self.namespace(code) as namespace:
            identity = namespace.identity
            # The host file changes after binding; the child never sees it.
            Path(data).write_bytes(b"HOST-CHANGED\n")
            run = m.run_mediated(
                namespace,
                executable=self.runtime,
                arguments=["-S", "-c", code],
                environment=_ENVIRONMENT,
                deadline=time.monotonic() + 60,
                stage_python=sys.executable,
            )
        self.assertEqual(run.refusals, (), run.refusals)
        self.assertEqual(run.stdout, b"b'bound-bytes\\n' b'bytes'\nb'bound-bytes\\n'\n")
        self.assertEqual(run.namespace_identity, identity)
        # An unlisted file is refused, never read from the host.
        unlisted = os.path.join(directory, "unlisted.bin")
        Path(unlisted).write_bytes(b"x")
        with self.namespace(code) as namespace:
            refused = m.run_mediated(
                namespace,
                executable=self.runtime,
                arguments=["-S", "-c", code.replace(data, unlisted)],
                environment=_ENVIRONMENT,
                deadline=time.monotonic() + 60,
                stage_python=sys.executable,
            )
        self.assertIn(f"unlisted-path:{unlisted}", refused.refusals)

    def test_transient_executable_mapping_is_in_the_history(self) -> None:
        """S1 residual transient-loader-activity-between-snapshots: an image
        mapped executable and unmapped again between snapshots is recorded by
        the CHECKED mmap, not lost between maps snapshots."""

        import sysconfig

        image = os.path.join(
            os.path.dirname(os.path.realpath(os.__file__)),
            "lib-dynload",
            "_bisect" + sysconfig.get_config_var("EXT_SUFFIX"),
        )
        if not os.path.isfile(image):
            self.skipTest("no _bisect extension image on this runtime")
        image = os.path.realpath(image)
        code = (
            "import mmap, os, sys\n"
            f"fd = os.open({image!r}, os.O_RDONLY)\n"
            "m = mmap.mmap(fd, 4096, flags=mmap.MAP_PRIVATE,\n"
            "              prot=mmap.PROT_READ | mmap.PROT_EXEC)\n"
            "m.close(); os.close(fd)\n"
            "sys.stdout.write('ready\\n'); sys.stdout.flush()\n"
            "sys.stdin.buffer.readline()\n"
            "sys.stdout.write('result:0\\n'); sys.stdout.flush()\n"
            "sys.stdin.buffer.readline()\n"
        )
        with m.MediationAuthority(self.namespace(code)) as authority:
            child = self.launch(authority.namespace, code, authority=authority)
            self.assertEqual(child.read_line(64), b"ready")
            executable, _data = child.current_mappings()
            # Gone from the snapshot, present in the history.
            self.assertNotIn(image, executable)
            self.assertIn(image, child.executable_images)
            child.write_frame("payload", b"x\n")
            self.assertEqual(child.read_line(64), b"result:0")
            child.write_frame("release", b"\n")
            child.close_stdin()
            run, _witness = child.finish(projection="p")
        self.assertEqual(run.refusals, (), run.refusals)
        self.assertIn(image, run.executable_images)

    def test_madvise_free_is_a_no_op_and_unreviewed_advice_refuses(self) -> None:
        """D54: an actual sealed native image (the lib-dynload mmap module)
        issues the advice in the mediated child. MADV_FREE is answered as a
        no-op success, so the bytes always read back; MADV_DONTNEED stays a
        kernel call (zeros, deterministic); unreviewed advice is Unknown."""

        def advise(advice: str) -> str:
            return (
                "import mmap\n"
                "m = mmap.mmap(-1, 1 << 16, flags=mmap.MAP_PRIVATE)\n"
                "m.write(b'\\xab' * (1 << 16))\n"
                f"m.madvise({advice})\n"
                "print(m[:4].hex(), m[-4:].hex())\n"
            )

        free = self._run(advise("mmap.MADV_FREE"))
        self.assertEqual(free.refusals, (), free.refusals)
        self.assertEqual(free.stdout, b"abababab abababab\n")
        answers = {(name, answer): count for name, answer, count in free.counts}
        self.assertEqual(answers.get(("madvise", "emulated")), 1, free.counts)
        dontneed = self._run(advise("mmap.MADV_DONTNEED"))
        self.assertEqual(dontneed.refusals, (), dontneed.refusals)
        self.assertEqual(dontneed.stdout, b"00000000 00000000\n")
        answers = {(name, answer) for name, answer, _c in dontneed.counts}
        self.assertNotIn(("madvise", "emulated"), answers)
        # A kernel call, whose result the tracer checked (D48).
        self.assertIn(("madvise", "checked"), answers)
        for advice in (9, 12, 21, 25):
            with self.subTest(advice=advice):
                run = self._run(advise(str(advice)))
                self.assertIn(f"madvise-advice:{advice:#x}", run.refusals)
                self.assertTrue(run.unknown)

    _NATIVE_KERNEL = r"""
#define PY_SSIZE_T_CLEAN
#include <Python.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/futex.h>
#include <stdint.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/uio.h>
#include <sys/syscall.h>
#include <unistd.h>
static PyObject *py_futex(PyObject *self, PyObject *args) {
    int operation;
    static uint32_t word;
    (void)self;
    if (!PyArg_ParseTuple(args, "i", &operation)) return 0;
    word = 0;
    errno = 0;
    long result = syscall(SYS_futex, &word, operation, 1, 0, 0, 0);
    return Py_BuildValue("lik", result, errno, (unsigned long)word);
}
/* kind 0: private anonymous; 1: unmapped; 2: file-backed private;
   3: length overflow; 4: shared anonymous. */
static PyObject *py_free(PyObject *self, PyObject *args) {
    int kind;
    const char *path = 0;
    long page = sysconf(_SC_PAGESIZE);
    (void)self;
    if (!PyArg_ParseTuple(args, "i|s", &kind, &path)) return 0;
    int flags = kind == 4 ? MAP_SHARED | MAP_ANONYMOUS : MAP_PRIVATE | MAP_ANONYMOUS;
    int fd = -1;
    if (kind == 2) {
        fd = open(path, O_RDONLY | O_CLOEXEC);
        flags = MAP_PRIVATE;
    }
    unsigned char *area = mmap(0, 2 * page, PROT_READ | PROT_WRITE, flags, fd, 0);
    if (area == MAP_FAILED) return Py_BuildValue("lii", -1L, errno, -1);
    if (kind != 2) area[0] = area[page] = 0xab;
    if (kind == 1) munmap(area, 2 * page);
    size_t length = kind == 3 ? SIZE_MAX - (size_t)page : 2 * (size_t)page;
    errno = 0;
    long result = madvise(area, length, MADV_FREE);
    int error = errno;
    int byte = kind == 1 ? -1 : area[0];
    return Py_BuildValue("lii", result, error, byte);
}
/* D48: actual kernel results of the failure shapes, without host pressure.
   kind 0: anonymous mmap beyond the address space (ENOMEM);
   1: brk far beyond the heap (break unmoved);
   2: write(1) from an unmapped address (EFAULT);
   3: write(1) of one mapped page and an unmapped tail (short count);
   4: read of a file into a buffer whose tail page is unmapped (short);
   5: executable mmap of an image beyond the address space (ENOMEM);
   6: readv(0) into an unmapped buffer (EFAULT, stdin bytes left);
   7: readv of a file whose iovec is its own first target, ending on an
      unmapped page: the copy overwrites iov_len with 16 and then faults
      (a 16-byte short read that must not match the overwritten length);
   8: the positive: a readv that ends exactly at the file's end. */
static PyObject *py_fail(PyObject *self, PyObject *args) {
    int kind;
    const char *path = 0;
    long page = sysconf(_SC_PAGESIZE);
    long result = 0;
    (void)self;
    if (!PyArg_ParseTuple(args, "i|s", &kind, &path)) return 0;
    errno = 0;
    if (kind == 0) {
        void *p = mmap(0, (size_t)1 << 52, PROT_READ,
                       MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
        result = p == MAP_FAILED ? -1 : 0;
    } else if (kind == 1) {
        long before = syscall(SYS_brk, 0);
        result = syscall(SYS_brk, before + ((long)1 << 46)) == before;
    } else if (kind == 2) {
        result = write(1, (void *)16, 8);
    } else if (kind == 3 || kind == 4) {
        char *area = mmap(0, 2 * page, PROT_READ | PROT_WRITE,
                          MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        munmap(area + page, page);
        if (kind == 3) {
            /* pipe_write keeps whole pages only: one page, then a fault. */
            memset(area, 'x', page);
            result = write(1, area, page + 64);
        } else {
            int fd = open(path, O_RDONLY | O_CLOEXEC);
            result = read(fd, area + page - 4, 64);
        }
    } else if (kind == 5) {
        int fd = open(path, O_RDONLY | O_CLOEXEC);
        void *p = mmap(0, (size_t)1 << 52, PROT_READ | PROT_EXEC, MAP_PRIVATE, fd, 0);
        result = p == MAP_FAILED ? -1 : 0;
    } else if (kind == 6) {
        struct iovec vector = {(void *)16, 8};
        result = readv(0, &vector, 1);
    } else if (kind == 7) {
        char *area = mmap(0, 2 * page, PROT_READ | PROT_WRITE,
                          MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        munmap(area + page, page);
        struct iovec *vector = (struct iovec *)(area + page - sizeof *vector);
        vector->iov_base = vector;
        vector->iov_len = 64;
        int fd = open(path, O_RDONLY | O_CLOEXEC);
        result = readv(fd, vector, 1);
    } else if (kind == 8) {
        static char buffer[8192];
        struct iovec vector = {buffer, sizeof buffer};
        int fd = open(path, O_RDONLY | O_CLOEXEC);
        result = readv(fd, &vector, 1);
    }
    return Py_BuildValue("li", result, errno);
}
/* Hardware state a child reads without a syscall (D64/D65 review):
   PACIA and PACGA of fixed inputs, MIDR_EL1 (emulated MRS), RDVL. */
static PyObject *py_hw(PyObject *self, PyObject *unused) {
    (void)self;
    (void)unused;
    register unsigned long x0 asm("x0") = 0x0000aaaabbbbccccUL;
    register unsigned long x1 asm("x1") = 42;
    asm volatile(".inst 0xdac10020" : "+r"(x0) : "r"(x1)); /* pacia x0, x1 */
    unsigned long pa = x0;
    x0 = 0x1234;
    x1 = 0x5678;
    asm volatile(".inst 0x9ac13000" : "+r"(x0) : "r"(x1)); /* pacga x0, x0, x1 */
    unsigned long ga = x0;
    unsigned long midr;
    asm volatile("mrs %0, midr_el1" : "=r"(midr));
    asm volatile(".inst 0x04bf5020" : "=r"(x0)); /* rdvl x0, #1 */
    unsigned long vl = x0;
    return Py_BuildValue("kkkk", pa, ga, midr, vl);
}
static PyMethodDef methods[] = {
    {"futex", py_futex, METH_VARARGS, ""},
    {"free", py_free, METH_VARARGS, ""},
    {"fail", py_fail, METH_VARARGS, ""},
    {"hw", py_hw, METH_NOARGS, ""},
    {0}};
static struct PyModuleDef module = {
    PyModuleDef_HEAD_INIT, "litai_native_kernel", 0, -1, methods};
PyMODINIT_FUNC PyInit_litai_native_kernel(void) {
    return PyModule_Create(&module);
}
"""

    def _native_kernel_library(self) -> str:
        """A sealed native extension issuing the raw calls; its directory."""

        import subprocess
        import sysconfig

        compiler = shutil.which("cc")
        include = sysconfig.get_path("include")
        if compiler is None or not os.path.exists(os.path.join(include, "Python.h")):
            self.skipTest("no C compiler or headers for the native-kernel fixture")
        directory = tempfile.mkdtemp(prefix="litai-native-kernel-")
        self.addCleanup(shutil.rmtree, directory, True)
        source = os.path.join(directory, "kernel.c")
        suffix = sysconfig.get_config_var("EXT_SUFFIX")
        library = os.path.join(directory, "litai_native_kernel" + suffix)
        with open(source, "w", encoding="ascii") as stream:
            stream.write(self._NATIVE_KERNEL)
        subprocess.run(
            [compiler, "-shared", "-fPIC", "-O1", "-I", include, "-o", library, source],
            check=True,
            timeout=120,
        )
        return directory

    def _native_call(
        self, library: str, call: str, stdin: bytes = b""
    ) -> m.MediatedRun:
        code = (
            f"import sys\nsys.path.insert(0, {library!r})\n"
            f"import litai_native_kernel as k\nprint({call})\n"
        )
        return self._run(code, stdin)

    def test_kernel_results_are_checked_in_a_real_child(self) -> None:
        """D48: actual kernel results of every checked failure shape, made
        deterministically (no host pressure), end the run Unknown: an mmap
        ENOMEM, an unmoved brk, a write EFAULT, a short write and a short read
        from a copy fault, a failed continued executable mmap and a stdin read
        that left its bytes in the pipe."""

        import sysconfig

        library = self._native_kernel_library()
        directory = tempfile.mkdtemp(prefix="litai-native-fail-")
        self.addCleanup(shutil.rmtree, directory, True)
        data = os.path.join(directory, "data.bin")
        Path(data).write_bytes(b"d" * 4096)
        overlap = os.path.join(directory, "overlap.bin")
        Path(overlap).write_bytes(struct.pack("<QQ", 0, 16) + b"o" * 4096)
        image = os.path.realpath(
            os.path.join(
                os.path.dirname(os.path.realpath(os.__file__)),
                "lib-dynload",
                "_bisect" + sysconfig.get_config_var("EXT_SUFFIX"),
            )
        )
        cases = (
            ("k.fail(0)", b"", "kernel-result:mmap:ENOMEM"),
            ("k.fail(1)", b"", "kernel-result:brk:unmoved"),
            ("k.fail(2)", b"", "kernel-result:write:EFAULT"),
            ("k.fail(3)", b"", "kernel-result:write:short"),
            (f"k.fail(4, {data!r})", b"", "kernel-result:read:short"),
            (f"k.fail(5, {image!r})", b"", "continued-result:mmap"),
            ("k.fail(6)", b"abcdefgh", "stdin-not-drained"),
            (f"k.fail(7, {overlap!r})", b"", "kernel-result:readv:short"),
        )
        for call, stdin, reason in cases:
            with self.subTest(call=call):
                run = self._native_call(library, call, stdin)
                self.assertTrue(
                    any(item.startswith(reason) for item in run.refusals),
                    (run.refusals, run.stdout),
                )
                self.assertTrue(run.unknown)
        # The checks are live: an ordinary run checks results and refuses none,
        # and a readv short only at the file's end is accepted.
        clean = self._native_call(library, "k.futex(129)")
        self.assertEqual(clean.refusals, (), clean.refusals)
        whole = self._native_call(library, f"k.fail(8, {overlap!r})")
        self.assertEqual(whole.refusals, (), whole.refusals)
        self.assertEqual(whole.stdout, b"(4112, 0)\n")
        checked = {name for name, answer, _n in clean.counts if answer == "checked"}
        self.assertLessEqual({"mmap", "write", "futex"}, checked)

    def test_hardware_state_is_bound_in_a_real_child(self) -> None:
        """D64/D65 review: a sealed native extension reads PACIA and PACGA of
        fixed inputs, MIDR_EL1 and RDVL without a syscall. With the reviewed
        PAC keys, the CPU class and the vector length they are identical
        across children and equal the bound values; removing a binding is
        Unknown. (Skipped where the host lacks PAuth or SVE: no fake
        positive.)

        D68: a removal is observable only where its precondition holds on
        this host (the parent's affinity differs from the chosen class; the
        host does not grant a 32-byte vector length; the parent's store-bypass
        state is outside the allowed statuses). Elsewhere that subtest is
        skipped as an explicitly labelled unavailable removal, never a pass.
        Portable invalid-shape controls (a one-CPU subset of the class, an
        impossible 15-byte vector length, explicitly enabled store bypass
        where per-thread controllable) keep the refusals exercised."""

        auxv = Path("/proc/self/auxv").read_bytes()
        hwcap = dict(
            struct.unpack_from("<QQ", auxv, offset)
            for offset in range(0, len(auxv) - 15, 16)
        ).get(16, 0)
        needed = policy.HWCAP_PACA | policy.HWCAP_PACG | policy.HWCAP_SVE
        if hwcap & needed != needed:
            self.skipTest("host lacks PAuth or SVE")
        library = self._native_kernel_library()
        first, second = (self._native_call(library, "k.hw()") for _ in range(2))
        self.assertEqual(first.refusals, (), first.refusals)
        self.assertEqual(second.refusals, (), second.refusals)
        self.assertEqual(first.stdout, second.stdout)
        pa, ga, midr, vl = ast.literal_eval(first.stdout.decode())
        chosen, _cpus = m._cpu_affinity()
        self.assertEqual(midr, int(chosen, 16))
        self.assertEqual(vl, policy.SVE_VECTOR_LENGTH_BYTES)
        self.assertNotEqual(pa, 0x0000AAAABBBBCCCC)  # signed, not stripped
        # D68: each removal negative is observable only where its ACTUAL
        # precondition holds on this host; elsewhere it is labelled
        # unavailable (never a fake pass). Portable invalid-shape controls
        # exercise the same refusals on every PAuth+SVE host.
        facts = self._hardware_removal_facts()
        stage = m._STAGE
        set_affinity = 'os.sched_setaffinity(0, s["cpus"])\n'
        disable_ssb = "libc.prctl(L(53), L(0), L(4), L(0), L(0))\n"
        negatives = (
            # Always observable: without the regset write the keys are not
            # the reviewed ones.
            (
                "exec-stop-pac-unbound",
                True,
                "always",
                patch.object(m, "_set_regset", lambda *_args: None),
            ),
            # Removal: the child inherits the parent's affinity, refused only
            # if that differs from the chosen class.
            (
                "inherited-cpu-affinity",
                facts["affinity_differs"],
                "parent affinity equals the chosen class",
                patch.object(m, "_STAGE", stage.replace(set_affinity, "")),
            ),
            # Portable shape: a strict subset of the chosen class.
            (
                "inherited-cpu-affinity",
                facts["class_cpus"] > 1,
                "the chosen class has one CPU",
                patch.object(
                    m,
                    "_STAGE",
                    stage.replace(
                        set_affinity, 'os.sched_setaffinity(0, s["cpus"][:1])\n'
                    ),
                ),
            ),
            # Removal: request 32; refused only where the host does not
            # grant 32 (a 32-capable host validly binds 32).
            (
                "exec-stop-sve-vector-length",
                facts["vl32_granted"] != 32,
                f"the host grants a 32-byte vector length ({facts['vl32_granted']})",
                patch.object(policy, "SVE_VECTOR_LENGTH_BYTES", 32),
            ),
            # Portable shape: 15 is not a vector length; the stage's request
            # is refused by the kernel and the child keeps another length.
            (
                "exec-stop-sve-vector-length",
                True,
                "always",
                patch.object(policy, "SVE_VECTOR_LENGTH_BYTES", 15),
            ),
            # Removal: the child inherits the parent's per-thread state,
            # refused only if that is outside the allowed statuses.
            (
                "inherited-speculation-store-bypass",
                facts["parent_store_bypass"]
                not in policy.SPECULATION_STORE_BYPASS_STATES,
                f"the parent's state is allowed ({facts['parent_store_bypass']})",
                patch.object(m, "_STAGE", stage.replace(disable_ssb, "")),
            ),
            # Portable shape: explicitly enable bypass; observable wherever
            # the state is per-thread controllable.
            (
                "inherited-speculation-store-bypass",
                facts["store_bypass_prctl"],
                "store bypass is not per-thread controllable",
                patch.object(
                    m,
                    "_STAGE",
                    stage.replace(
                        disable_ssb, "libc.prctl(L(53), L(0), L(2), L(0), L(0))\n"
                    ),
                ),
            ),
        )
        exercised = []
        for reason, observable, unavailable, change in negatives:
            with self.subTest(
                reason=reason, unavailable=None if observable else unavailable
            ):
                if not observable:
                    self.skipTest(f"unavailable-removal: {reason}: {unavailable}")
                with change:
                    run = self._native_call(library, "k.hw()")
                self.assertTrue(
                    any(item.startswith(reason) for item in run.refusals),
                    (run.refusals, run.stdout),
                )
                self.assertTrue(run.unknown)
                exercised.append(reason)
        # The positive never stands alone: the always-portable negatives ran.
        self.assertIn("exec-stop-pac-unbound", exercised)
        self.assertIn("exec-stop-sve-vector-length", exercised)

    def _hardware_removal_facts(self) -> dict[str, object]:
        """This host's actual preconditions for each hardware removal."""

        import subprocess

        chosen, cpus = m._cpu_affinity()
        del chosen
        status = {}
        with open("/proc/thread-self/status", encoding="ascii") as handle:
            for line in handle:
                name, _, value = line.partition(":")
                status[name] = value.strip()
        probe = (
            "import ctypes\n"
            "libc = ctypes.CDLL(None, use_errno=True)\n"
            "libc.prctl.restype = ctypes.c_int\n"
            "L = ctypes.c_ulong\n"
            "vl = libc.prctl(L(50), L(32), L(0), L(0), L(0))\n"
            "ssb = libc.prctl(L(52), L(0), L(0), L(0), L(0))\n"
            "print(vl & 0xFFFF if vl >= 0 else -1, ssb)\n"
        )
        # A throwaway child: the probe's own vector length change dies with it.
        vl, ssb = subprocess.run(
            (sys.executable, "-I", "-c", probe),
            capture_output=True,
            text=True,
            check=True,
            timeout=30,
        ).stdout.split()
        return {
            "affinity_differs": tuple(sorted(os.sched_getaffinity(0))) != cpus,
            "class_cpus": len(cpus),
            "vl32_granted": int(vl),
            "parent_store_bypass": status.get("Speculation_Store_Bypass"),
            # PR_GET_SPECULATION_CTRL: bit 0 (PR_SPEC_PRCTL) = per-thread control.
            "store_bypass_prctl": int(ssb) >= 0 and bool(int(ssb) & 1),
        }

    def test_native_futex_pi_is_refused(self) -> None:
        """A sealed native extension's raw FUTEX_LOCK_PI_PRIVATE would have
        the kernel write the real host TID into its word; it is refused.
        A non-PI wake still reaches the kernel."""

        library = self._native_kernel_library()
        wake = self._native_call(library, "k.futex(129)")
        self.assertEqual(wake.refusals, (), wake.refusals)
        self.assertEqual(wake.stdout, b"(0, 0, 0)\n")
        for operation in (134, 135, 136, 141):
            with self.subTest(operation=operation):
                run = self._native_call(library, f"k.futex({operation})")
                self.assertIn(f"futex-operation:{operation:#x}", run.refusals)
                self.assertTrue(run.unknown)
                # The word never holds a host thread id.
                self.assertTrue(run.stdout.endswith(b", 0)\n"), run.stdout)

    def test_native_madvise_free_shapes(self) -> None:
        """MADV_FREE is a no-op success only on a wholly private anonymous
        range; unmapped, file-backed, shared and overflowing ranges refuse."""

        library = self._native_kernel_library()
        anonymous = self._native_call(library, "k.free(0)")
        self.assertEqual(anonymous.refusals, (), anonymous.refusals)
        self.assertEqual(anonymous.stdout, b"(0, 0, 171)\n")
        directory = tempfile.mkdtemp(prefix="litai-native-free-")
        self.addCleanup(shutil.rmtree, directory, True)
        data = os.path.join(directory, "data.bin")
        Path(data).write_bytes(b"\0" * 65536)
        for kind, call in (
            ("unmapped", "k.free(1)"),
            ("file-backed", f"k.free(2, {data!r})"),
            ("overflow", "k.free(3)"),
            ("shared", "k.free(4)"),
        ):
            with self.subTest(kind=kind):
                run = self._native_call(library, call)
                self.assertTrue(
                    any(r.startswith("madvise-free-shape") for r in run.refusals),
                    (run.refusals, run.stdout),
                )
                self.assertTrue(run.unknown)

    def test_removing_the_exec_stop_or_a_binding_refuses(self) -> None:
        code = "print(1)\n"
        untraced = m._STAGE.replace(
            "if libc.ptrace(L(0), L(0), L(0), L(0)) != 0:\n    os._exit(115)\n", ""
        )
        self.assertNotEqual(untraced, m._STAGE)
        ret = ("ret-as-counter", 0xFFFFF000, 0xD65F0000)  # ret = 0xd65f03c0
        cases = (
            ("exec-stop-options", patch.object(m, "_STAGE", untraced)),
            # Without PTRACE_O_TRACEEXEC only a legacy SIGTRAP arrives.
            ("exec-stop-event", patch.object(m, "_PTRACE_OPTIONS", 0x1 | 0x100000)),
            (
                "exec-stop-vdso-mapped",
                patch.object(m, "_inject_munmap", lambda *args: 0),
            ),
            (
                "exec-stop-layout",
                patch.object(m, "_inject_guard", lambda _p, _s, _v, start, *_a: start),
            ),
            (
                "counter-instruction:",
                patch.object(
                    policy,
                    "COUNTER_READ_ENCODINGS",
                    (*policy.COUNTER_READ_ENCODINGS, ret),
                ),
            ),
            (
                "exec-stop-auxv-not-cleared",
                patch.object(m, "_clear_auxv_entry", lambda pid, slot: None),
            ),
            (
                "exec-stop-random-unbound",
                patch.object(m, "_bind_at_random", lambda pid, pointer: None),
            ),
        )
        for reason, removal in cases:
            with self.subTest(reason=reason):
                with self.namespace(code) as namespace, removal:
                    run = m.run_mediated(
                        namespace,
                        executable=self.runtime,
                        arguments=["-S", "-c", code],
                        environment=_ENVIRONMENT,
                        deadline=time.monotonic() + 60,
                        stage_python=sys.executable,
                    )
                self.assertTrue(
                    any(item.startswith(reason) for item in run.refusals),
                    run.refusals,
                )
                self.assertTrue(run.unknown)
                self.assertEqual(run.stdout, b"")

    # -- A6: enforceable bindings of former kernel inputs ------------------

    def test_ids_randomness_and_layout_are_bound_policy_facts(self) -> None:
        code = (
            "import os, threading\n"
            "print(os.getpid(), os.getppid(), threading.get_native_id())\n"
            "print(os.urandom(16).hex())\n"
            "print(hex(id(object())), hex(id([])))\n"
        )
        runs = []
        for _ in range(2):
            with self.namespace(code) as namespace:
                runs.append(
                    m.run_mediated(
                        namespace,
                        executable=self.runtime,
                        arguments=["-S", "-c", code],
                        environment=_ENVIRONMENT,
                        deadline=time.monotonic() + 60,
                        stage_python=sys.executable,
                    )
                )
        first, second = runs
        self.assertEqual(first.refusals, (), first.refusals)
        lines = first.stdout.decode().splitlines()
        ids = dict(policy.EMULATED_PROCESS_IDS)
        self.assertEqual(lines[0], f"{ids['pid']} {ids['ppid']} {ids['tid']}")
        served = bytes.fromhex(lines[1])
        self.assertIn(served, m._random_stream(0, 4096))
        # Same bound inputs: identical randomness and identical addresses.
        self.assertEqual(first.stdout, second.stdout)

    def test_loader_guards_derive_from_the_bound_at_random(self) -> None:
        with m.MediationAuthority(self.namespace(_EXCHANGE_CODE)) as authority:
            child = self.launch(authority.namespace, authority=authority)
            child.read_line(64)
            child.verify_loader_guards()
            child.close()
            # Bytes other than the bound ones at the exec stop: the loader's
            # guards derive from what was on the stack, so the check refuses.
            with patch.object(m, "AT_RANDOM_BYTES", bytes(range(16))):
                child = self.launch(authority.namespace, authority=authority)
                child.read_line(64)
            with self.assertRaises(m.MediationUnknown) as refused:
                child.verify_loader_guards()
            self.assertEqual(
                refused.exception.reason, "guard-unbound:__stack_chk_guard"
            )
            child.close()

    def test_getrandom_and_identity_handlers(self) -> None:
        self.assertEqual(
            m._random_stream(0, 64), m._random_stream(0, 10) + m._random_stream(10, 54)
        )
        self.assertNotEqual(m._random_stream(0, 32), m._random_stream(32, 32))
        self.assertEqual(len(m.AT_RANDOM_BYTES), 16)
        loader = [
            path for kind, path in self.seed if kind == "image" and path != self.runtime
        ]
        with open(loader[0], "rb") as stream:
            data = stream.read()
        read = lambda offset, size: data[offset : offset + size]  # noqa: E731
        for symbol, *_rest in policy.AT_RANDOM_GUARD_SYMBOLS:
            self.assertIsNotNone(m._elf_dynamic_symbol(read, symbol), symbol)
        self.assertIsNone(m._elf_dynamic_symbol(read, "no_such_symbol"))
        with self.assertRaises(m.MediationUnknown):
            m._bind_at_random(os.getpid(), 0)


class ExecStopUnitTests(unittest.TestCase):
    """The exec-stop stack walk, clock answers and Unsupported mapping (D36)."""

    SP = 0x7FFF0000

    def stack(self, argc=2, envc=3, auxv=((33, 0xF000), (25, 0x7FFF0F00), (9, 1))):
        words = [argc, *range(1, argc + 1), 0, *range(1, envc + 1), 0]
        for kind, value in auxv:
            words += [kind, value]
        words += [0, 0]
        return struct.pack(f"<{len(words)}Q", *words)

    def walk(self, data: bytes):
        def read(pid, address, size):
            offset = address - (self.SP & ~0xFFF)
            page = bytes(self.SP - (self.SP & ~0xFFF)) + data
            return (page + bytes(4096 * 4))[offset : offset + size]

        with patch.object(m, "_read_memory", read):
            return m._initial_auxv(1, self.SP)

    def test_walk_finds_each_auxv_slot_after_argv_and_envp(self) -> None:
        entries = self.walk(self.stack())
        self.assertEqual([kind for _slot, kind, _value in entries], [33, 25, 9])
        self.assertEqual(entries[0][0], self.SP + 8 * (1 + 2 + 1 + 3 + 1))
        self.assertEqual(entries[1][0] - entries[0][0], 16)

    def test_walk_bounds_and_shape_refuse(self) -> None:
        for reason, data in (
            (
                "exec-stop-stack-bound",
                self.stack(argc=policy.EXEC_STOP_MAX_ARGUMENTS + 1),
            ),
            (
                "exec-stop-stack-bound",
                self.stack(auxv=[(6, 4096)] * (policy.EXEC_STOP_MAX_AUXV + 1)),
            ),
            ("exec-stop-stack-shape", struct.pack("<4Q", 1, 7, 9, 0)),
        ):
            with (
                self.subTest(reason=reason),
                self.assertRaises(m.MediationUnknown) as e,
            ):
                self.walk(data)
            self.assertEqual(e.exception.reason, reason)

    def test_clock_answers_follow_the_reviewed_policy(self) -> None:
        written = []

        class _Process:
            pid = 1

        supervisor = m._Supervisor(
            namespace=None,
            process=_Process(),
            pidfd=-1,
            listener=-1,
            exec_memfd=-1,
            deadline=time.monotonic() + 30,
            discover=False,
            pipes={},
        )
        with (
            patch.object(supervisor, "valid", return_value=True),
            patch.object(m, "_write_memory", lambda pid, a, d: written.append(d)),
        ):
            for args, number in (([1, 0x100], 113), ([0, 0x100], 113)):
                with self.assertRaises(m._Emulated) as answer:
                    supervisor.h_clock(1, 7, args, number)
                self.assertEqual(answer.exception.value, 0)
            with self.assertRaises(m._Emulated):
                supervisor.h_clock(1, 7, [0x100, 0x200], 169)
            with self.assertRaises(m._Emulated):
                supervisor.h_clock(1, 7, [1, 0x100], 114)
            with self.assertRaises(m._Refusal) as refused:
                supervisor.h_clock(1, 7, [(-6) & 0xFFFFFFFF, 0x100], 113)
        self.assertEqual(refused.exception.reason, "clock-refused")
        step = policy.CLOCK_STEP_NS
        self.assertEqual(
            written,
            [
                struct.pack("<qq", 1_000, step),
                struct.pack("<qq", 946_684_800, 2 * step),
                bytes(8),
                struct.pack("<qq", 946_684_800, 3 * step // 1_000),
                struct.pack("<qq", 0, policy.CLOCK_RESOLUTION_NS),
            ],
        )
        self.assertEqual(supervisor.clock_reads, 3)

    def test_a_failed_child_memory_answer_is_a_sticky_unknown(self) -> None:
        """D48: process_vm_writev/readv can fail for a valid pointer under host
        memory pressure. The supervisor's answer is then Unknown, never a
        plain EFAULT result the child could act on."""

        import errno as errnos

        class _Process:
            pid = 1

        def failing(*_args):
            raise OSError(errnos.ENOMEM, "pressure")

        cases = (
            ("getrandom", lambda s: s.h_getrandom(1, 7, [0x100, 16, 0])),
            ("sysinfo", lambda s: s.h_sysinfo(1, 7, [0x100])),
            ("clock", lambda s: s.h_clock(1, 7, [1, 0x100], 113)),
        )
        for name, call in cases:
            supervisor = m._Supervisor(
                namespace=None,
                process=_Process(),
                pidfd=-1,
                listener=-1,
                exec_memfd=-1,
                deadline=time.monotonic() + 30,
                discover=False,
                pipes={},
            )
            with (
                self.subTest(answer=name),
                patch.object(supervisor, "valid", return_value=True),
                patch.object(m, "_write_memory", failing),
                self.assertRaises(m._Emulated) as answer,
            ):
                call(supervisor)
            self.assertEqual(answer.exception.value, -errnos.EFAULT)
            self.assertTrue(supervisor.fatal)
            self.assertIn("child-memory-fault", supervisor.refusals)

    def test_a_kernel_result_failure_is_unknown(self) -> None:
        """D48: the exit-stop rules, including the shapes that cannot be made
        without host memory pressure (fd-table ENOMEM, futex EFAULT)."""

        import errno as errnos

        class _Process:
            pid = 1

        supervisor = m._Supervisor(
            namespace=None,
            process=_Process(),
            pidfd=-1,
            listener=-1,
            exec_memfd=-1,
            deadline=time.monotonic() + 30,
            discover=False,
            pipes={},
        )
        failing = (
            (222, [0, 4096, 3, 0x22, -1, 0], -errnos.ENOMEM, "mmap:ENOMEM"),
            (215, [0x1000, 4096, 0, 0, 0, 0], -errnos.ENOMEM, "munmap:ENOMEM"),
            (226, [0x1000, 4096, 1, 0, 0, 0], -errnos.EAGAIN, "mprotect:EAGAIN"),
            (214, [0x9000, 0, 0, 0, 0, 0], 0x8000, "brk:unmoved"),
            (23, [3, 0, 0, 0, 0, 0], -errnos.ENOMEM, "dup:ENOMEM"),
            (436, [3, 9, 0, 0, 0, 0], -errnos.ENOMEM, "close_range:ENOMEM"),
            (98, [0x1000, 0, 1, 0, 0, 0], -errnos.EFAULT, "futex:EFAULT"),
            (134, [2, 0x1000, 0, 8, 0, 0], -errnos.EFAULT, "rt_sigaction:EFAULT"),
            (64, [1, 0x1000, 10, 0, 0, 0], 4, "write:short"),
            (64, [1, 0x1000, 10, 0, 0, 0], -errnos.ENOMEM, "write:ENOMEM"),
            (63, [3, 0x1000, 10, 0, 0, 0], -512, "read:restart"),
            # A vectored call without its entry-time total is never accepted.
            (65, [3, 0x1000, 1, 0, 0, 0], 16, "readv:iovec"),
        )
        for number, arguments, value, reason in failing:
            with (
                self.subTest(reason=reason),
                self.assertRaises(m.MediationUnknown) as refused,
            ):
                supervisor.check_result(1, number, arguments, value)
            self.assertEqual(refused.exception.reason, f"kernel-result:{reason}")
        # A short read is accepted only when it ends at the sealed end.
        with patch.object(supervisor, "sealed_extent", return_value=(100, 100)):
            supervisor.check_result(1, 63, [3, 0x1000, 64, 0, 0, 0], 36)
        with (
            patch.object(supervisor, "sealed_extent", return_value=(100, 40)),
            self.assertRaises(m.MediationUnknown),
        ):
            supervisor.check_result(1, 63, [3, 0x1000, 64, 0, 0, 0], 36)
        # The call's own semantics are not failures.
        for number, arguments, value in (
            (98, [0x1000, 0, 1, 0, 0, 0], -errnos.EAGAIN),
            (98, [0x1000, 0, 1, 0x2000, 0, 0], -errnos.ETIMEDOUT),
            (222, [0, 4096, 3, 0x22, -1, 0], -errnos.EINVAL),
            (23, [99, 0, 0, 0, 0, 0], -errnos.EBADF),
            (214, [0, 0, 0, 0, 0, 0], 0x8000),
            (214, [0x9000, 0, 0, 0, 0, 0], 0x9000),
            (64, [1, 0x1000, 10, 0, 0, 0], 10),
        ):
            supervisor.check_result(1, number, arguments, value)

    def test_counter_scan_finds_only_aligned_counter_reads(self) -> None:
        cntvct = struct.pack("<I", 0xD53BE042)  # mrs x2, cntvct_el0
        pmccntr = struct.pack("<I", 0xD53B9D00)  # mrs x0, pmccntr_el0
        image = bytes(8) + cntvct + bytes(5) + cntvct + bytes(3) + pmccntr
        descriptor = os.memfd_create("litai-counter-control")
        self.addCleanup(os.close, descriptor)
        os.write(descriptor, image)
        sites = m._counter_read_sites(descriptor)
        self.assertEqual([offset for _label, offset in sites], [8, len(image) - 4])
        self.assertTrue(sites[0][0].startswith("mrs-generic-timer"))
        self.assertTrue(sites[1][0].startswith("mrs-pmu"))

    def test_counter_scan_refuses_hardware_random_reads(self) -> None:
        """RNDR and RNDRRS (any Rt) are found; neighbouring system-register
        reads are not. Portable: the scanner only reads bytes, nothing runs."""

        words = (
            (0xD53B2400, "mrs-rndr"),  # mrs x0, rndr
            (0xD53B241F, "mrs-rndr"),  # mrs xzr, rndr
            (0xD53B2423, "mrs-rndrrs"),  # mrs x3, rndrrs
        )
        neighbours = (
            0xD53B2440,  # op2=2: not RNDR/RNDRRS
            0xD53B2500,  # CRm=5
            0xD5332400,  # op1=3 with L=0: msr, not a read
            0xD53BE042,  # cntvct is found under its own label, checked apart
        )
        image = b"".join(struct.pack("<I", word) for word, _label in words)
        image += b"".join(struct.pack("<I", word) for word in neighbours[:3])
        identification = (
            (0xD5380402, "mrs-id-register"),  # mrs x2, id_aa64pfr0_el1
            (0xD5380601, "mrs-id-register"),  # mrs x1, id_aa64isar0_el1
            (0xD5380100, "mrs-id-register"),  # mrs x0, id_pfr0_el1
            (0xD53800C3, "mrs-revidr"),
            (0xD53800A0, "mrs-mpidr"),
            (0xD53B42C5, "mrs-ssbs"),
        )
        midr = struct.pack("<I", 0xD5380000)  # mrs x0, midr_el1: CPU class bound
        second = os.memfd_create("litai-id-control")
        self.addCleanup(os.close, second)
        os.write(
            second,
            midr + b"".join(struct.pack("<I", w) for w, _label in identification),
        )
        self.assertEqual(
            [
                (label.split(":")[0], offset)
                for label, offset in m._counter_read_sites(second)
            ],
            [
                (label, 4 + 4 * index)
                for index, (_w, label) in enumerate(identification)
            ],
        )
        descriptor = os.memfd_create("litai-rng-control")
        self.addCleanup(os.close, descriptor)
        os.write(descriptor, image)
        sites = m._counter_read_sites(descriptor)
        self.assertEqual(
            [(label.split(":")[0], offset) for label, offset in sites],
            [(label, 4 * index) for index, (_word, label) in enumerate(words)],
        )
        # An image with neither is clean.
        clean = os.memfd_create("litai-rng-clean")
        self.addCleanup(os.close, clean)
        os.write(clean, b"".join(struct.pack("<I", w) for w in neighbours[:3]))
        self.assertEqual(m._counter_read_sites(clean), [])

    def test_hardware_profile_and_cpu_lists(self) -> None:
        """SME and MTE hosts are outside the reviewed profile; CPU lists."""

        def auxv(hwcap2: int) -> bytes:
            return struct.pack("<QQQQ", 26, hwcap2, 0, 0)

        m._require_hardware_profile(auxv(0x801AF3FF))  # this profile's HWCAP2
        for bit, name in policy.UNSUPPORTED_HWCAP2:
            with self.subTest(name=name), self.assertRaises(m.MediationUnknown) as e:
                m._require_hardware_profile(auxv(bit))
            self.assertEqual(e.exception.reason, f"unsupported-hardware:{name}")
        self.assertEqual(m._cpu_list("0-3,8,10-11\n"), (0, 1, 2, 3, 8, 10, 11))
        for bad in ("", "3-1", "a", "0-"):
            self.assertIsNone(m._cpu_list(bad), bad)

    def _counter_image(self, size: int, offsets: tuple[int, ...]) -> int:
        image = bytearray(size)
        for offset in offsets:
            struct.pack_into("<I", image, offset, 0xD53BE042)
        descriptor = os.memfd_create("litai-counter-reader")
        self.addCleanup(os.close, descriptor)
        os.write(descriptor, bytes(image))
        return descriptor

    def test_counter_scan_reads_every_byte_or_is_unknown(self) -> None:
        chunk = 4 * 1024 * 1024
        # The actual counter positive: the last word of a full chunk, and the
        # first word of the next chunk across the boundary.
        descriptor = self._counter_image(chunk + 8, (chunk - 4, chunk))
        sites = m._counter_read_sites(descriptor)
        self.assertEqual([offset for _label, offset in sites], [chunk - 4, chunk])
        real_pread = os.pread

        def short(fd, size, offset):
            return real_pread(fd, size, offset)[: max(size - 4, 0)]

        def early_eof(fd, size, offset):
            return b"" if offset >= chunk else real_pread(fd, size, offset)

        def grown(fd, size, offset):
            return b"x" if offset == chunk + 8 else real_pread(fd, size, offset)

        for reason, reader in (
            ("counter-scan-short-read", short),
            ("counter-scan-short-read", early_eof),
            ("counter-scan-size", grown),
        ):
            with (
                self.subTest(reader=reader.__name__),
                patch.object(m.os, "pread", reader),
                self.assertRaises(m.MediationUnknown) as refused,
            ):
                m._counter_read_sites(descriptor)
            self.assertEqual(refused.exception.reason, reason)

    def test_a_stop_polled_before_classification_is_kept_for_the_exec_wait(
        self,
    ) -> None:
        """Generic pre-service stop preservation (helper level; for example an
        external stop read by a poll before the supervisor exists). Not a
        demonstrated exec-event race: the bootstrap exec is USER_NOTIF and
        cannot reach its event before the supervisor continues it."""

        event = (signal_module.SIGTRAP | 4 << 8) << 8 | 0x7F
        process = m._TracedPopen.__new__(m._TracedPopen)
        process.pid, process.returncode = 4242, None
        statuses = [(4242, event)]

        def waitpid(pid, flags):
            return statuses.pop(0) if statuses else (0, 0)

        with patch.object(m.os, "waitpid", waitpid):
            self.assertIsNone(process.poll())  # no on_stop yet: kept
            self.assertEqual(process.pending_stop, event)
            self.assertIsNone(process.poll())  # still kept, not re-read
            self.assertEqual(m._wait_traced(process, time.monotonic() + 5), event)
            self.assertIsNone(process.pending_stop)
        # With a supervisor, a kept stop is classified, never dropped.
        seen = []
        process.pending_stop, process.on_stop = event, seen.append
        with patch.object(m.os, "waitpid", lambda pid, flags: (0, 0)):
            self.assertIsNone(process.poll())
        self.assertEqual(seen, [event])

    def test_canary_without_traceme_is_unsupported(self) -> None:
        with patch.object(m, "_CANARY", "import os\nos._exit(12)\n"):
            reason = m._run_canary(sys.executable, time.monotonic() + 30)
        self.assertEqual(reason, "ptrace-traceme")


# ---------------------------------------------------------------------------
# Inherited-state negative controls: every check refuses (Unknown) on its own
# ---------------------------------------------------------------------------


def _limits_text(overrides: dict[str, tuple[str, str]] | None = None) -> bytes:
    rows = {
        label: (str(soft), str(hard))
        for _n, _r, label, soft, hard in policy.RESOURCE_LIMITS
    }
    rows.update(overrides or {})
    lines = [
        "Limit                     Soft Limit           Hard Limit           Units     "
    ]
    lines.append(f"{'Max cpu time':<26}{'unlimited':<21}{'unlimited':<21}seconds   ")
    for label, (soft, hard) in rows.items():
        lines.append(f"{label:<26}{soft:<21}{hard:<21}bytes     ")
    return ("\n".join(lines) + "\n").encode("ascii")


@unittest.skipUnless(LINUX, "inherited-state checks read Linux /proc facts")
class InheritedStateTests(unittest.TestCase):
    PID = 999_999_001

    def setUp(self) -> None:
        self.owned = _private_directory()
        self.addCleanup(shutil.rmtree, self.owned, True)
        self.namespace = m.bind_namespace(
            [],
            cwd=policy.OWNED_CWD_KEY,
            owned_cwd=self.owned,
            deadline=time.monotonic() + 30,
        )
        self.addCleanup(self.namespace.close)
        self.loader = os.memfd_create("litai-loader-control")
        self.addCleanup(os.close, self.loader)
        facts = os.fstat(self.loader)
        self.maps = (
            "aaaa-bbbb r-xp 00000000 "
            f"{os.major(facts.st_dev):02x}:{os.minor(facts.st_dev):02x} "
            f"{facts.st_ino} /memfd:litai-loader-control (deleted)\n"
            "eeee-ffff rw-p 00000000 00:00 0 [heap]\n"
        )

        class _Process:
            pid = self.PID

        self.supervisor = m._Supervisor(
            namespace=self.namespace,
            process=_Process(),
            pidfd=-1,
            listener=-1,
            exec_memfd=self.loader,
            deadline=time.monotonic() + 30,
            discover=False,
            pipes={0: 100, 1: 101, 2: 102},
        )
        self.good = {
            "status": {
                "NoNewPrivs": "1",
                "Seccomp": "2",
                "Seccomp_filters": "1",
                "Threads": "1",
                "SigBlk": "0000000000000000",
                "SigIgn": "0000000000000000",
                "Umask": "0022",
                "TracerPid": str(threading.get_native_id()),
                "Cpus_allowed_list": "0-1",
                "Speculation_Store_Bypass": "thread mitigated",
            },
            "personality": b"00040000\n",
            "fds": ["0", "1", "2"],
            "pipes": {"0": 100, "1": 101, "2": 102},
            "cwd": os.fstat(self.namespace.entries[policy.OWNED_CWD_KEY].dirfd),
            "maps": self.maps.encode(),
            "limits": _limits_text(),
            "auxv": _auxv((6, 4096), (16, 0xFF), (23, 0), (25, 0x1234)),
            "fdinfo": b"pos:\t0\nflags:\t02000002\nmnt_id:\t15\n",
        }
        # What a taken exec stop records (bind_exec_stop).
        self.supervisor.exec_stop = {
            "entry": 0x4000,
            "cleared": 1,
            "random": 0x1234,
            "unmapped": 2,
        }
        self.supervisor.at_random_bound = True

    def check(self, **changes) -> dict:
        facts = {**self.good, **changes}
        prefix = f"/proc/{self.PID}/"
        real_stat, real_listdir = os.stat, os.listdir

        class _Stat:
            def __init__(self, ino, dev=0):
                self.st_ino, self.st_dev = ino, dev

        real_read = m._proc_read

        def fake_read(path, limit=policy.MAX_PROC_READ_BYTES):
            if not path.startswith(prefix):
                return real_read(path, limit)  # host memory facts
            name = path.removeprefix(prefix)
            return {
                "personality": facts["personality"],
                "maps": facts["maps"],
                "limits": facts["limits"],
                "auxv": facts["auxv"],
                "fdinfo/0": facts["fdinfo"],
                "fdinfo/1": facts["fdinfo"],
                "fdinfo/2": facts["fdinfo"],
            }[name]

        def fake_stat(path, *args, **kwargs):
            if isinstance(path, str) and path.startswith(prefix):
                name = path.removeprefix(prefix)
                if name == "cwd":
                    return facts["cwd"]
                return _Stat(facts["pipes"][name.removeprefix("fd/")])
            return real_stat(path, *args, **kwargs)

        def fake_listdir(path):
            if path == prefix + "fd":
                return list(facts["fds"])
            return real_listdir(path)

        with (
            patch.object(m, "_status_fields", return_value=dict(facts["status"])),
            patch.object(m, "_proc_read", side_effect=fake_read),
            patch.object(m.os, "stat", fake_stat),
            patch.object(m.os, "listdir", fake_listdir),
            patch.object(m, "_cpu_identity", return_value=["0x00000000410fd851"]),
            patch.object(
                m, "_cpu_affinity", return_value=("0x00000000410fd851", (0, 1))
            ),
        ):
            self.supervisor.check_inherited_state(self.PID)
        return self.supervisor.kernel_facts

    def refused(self, reason: str, **changes) -> None:
        with self.assertRaises(m.MediationUnknown) as refusal:
            self.check(**changes)
        self.assertEqual(refusal.exception.reason, reason)

    def test_cpu_affinity_and_hardware_profile_refuse(self) -> None:
        status = {**self.good["status"], "Cpus_allowed_list": "0-19"}
        self.refused("inherited-cpu-affinity", status=status)
        for value in ("thread vulnerable", "vulnerable", "unknown", None):
            status = {**self.good["status"], "Speculation_Store_Bypass": value}
            if value is None:
                del status["Speculation_Store_Bypass"]
            with self.subTest(store_bypass=value):
                self.refused("inherited-speculation-store-bypass", status=status)
        auxv = _auxv((6, 4096), (16, 0xFF), (23, 0), (25, 0x1234), (26, 1 << 23))
        self.refused("unsupported-hardware:HWCAP2_SME", auxv=auxv)

    def test_positive_path_binds_kernel_facts(self) -> None:
        facts = self.check()
        self.assertEqual(set(facts), {"uname", "auxv", "limits", "cpu", "memory"})
        self.assertTrue(self.supervisor.at_random_bound)
        self.assertIn(["AT_HWCAP", 0xFF], facts["auxv"])
        self.assertNotIn("AT_RANDOM", {name for name, _value in facts["auxv"]})

    def test_exec_stop_record_and_bound_pointer_are_required(self) -> None:
        with self.subTest(case="no-exec-stop"):
            self.supervisor.exec_stop = None
            self.refused("exec-stop-missing")
        self.supervisor.exec_stop = {
            "entry": 0x4000,
            "cleared": 1,
            "random": 0x1234,
            "unmapped": 2,
        }
        for line in (
            "cccc-dddd r--p 00000000 00:00 0 [vvar]\n",
            "cccc-dddd r--p 00000000 00:00 0 [vdso]\n",
        ):
            with self.subTest(case=line):
                self.refused("inherited-vdso", maps=(self.maps + line).encode())
        with self.subTest(case="nonblocking-stdio"):
            self.refused(
                "inherited-nonblocking-stdio",
                fdinfo=b"pos:\t0\nflags:\t02004002\nmnt_id:\t15\n",
            )
        with self.subTest(case="overcommit-strict"):
            real = m._proc_read
            with (
                patch.object(
                    m,
                    "_proc_read",
                    lambda path, limit=0: (
                        b"2\n"
                        if path.endswith("overcommit_memory")
                        else real(path, limit)
                    ),
                ),
                self.assertRaises(m.MediationUnknown) as strict,
            ):
                m._memory_facts()
            self.assertEqual(strict.exception.reason, "overcommit-mode")
        with self.subTest(case="other-random-pointer"):
            self.refused(
                "inherited-auxv-random",
                auxv=_auxv((6, 4096), (16, 0xFF), (23, 0), (25, 0x5678)),
            )

    def test_every_status_check_refuses(self) -> None:
        for name, bad in (
            ("NoNewPrivs", "0"),
            ("Seccomp", "0"),
            ("Seccomp_filters", "2"),
            ("Threads", "2"),
            ("TracerPid", "0"),
        ):
            with self.subTest(field=name):
                status = {**self.good["status"], name: bad}
                self.refused(f"inherited-{name}", status=status)
        for name in ("SigBlk", "SigIgn"):
            with self.subTest(field=name):
                status = {**self.good["status"], name: "0000000000000400"}
                self.refused(f"inherited-{name}", status=status)
        with self.subTest(field="Umask"):
            self.refused(
                "inherited-umask", status={**self.good["status"], "Umask": "0077"}
            )
        with self.subTest(field="missing"):
            status = dict(self.good["status"])
            del status["Threads"]
            self.refused("inherited-Threads", status=status)

    def test_personality_descriptors_stdio_and_cwd_refuse(self) -> None:
        self.refused("inherited-personality", personality=b"00000000\n")
        self.refused("inherited-personality", personality=b"00440000\n")
        self.refused("inherited-personality", personality=b"junk\n")
        self.refused("inherited-descriptors", fds=["0", "1", "2", "7"])
        self.refused("inherited-descriptors", fds=["0", "1"])
        many = [str(n) for n in range(policy.MAX_TARGET_DESCRIPTORS + 1)]
        self.refused("inherited-descriptor-bound", fds=many)
        for number in ("0", "1", "2"):
            with self.subTest(stdio=number):
                pipes = {**self.good["pipes"], number: 999}
                self.refused("inherited-stdio", pipes=pipes)
        self.refused("inherited-cwd", cwd=os.stat("/"))

    def test_executable_mappings_refuse(self) -> None:
        foreign = self.maps + "1111-2222 r-xp 00000000 08:01 424242 /usr/lib/x.so\n"
        self.refused("inherited-executable-mapping", maps=foreign.encode())
        anonymous = self.maps + "1111-2222 rwxp 00000000 00:00 0 \n"
        self.refused("inherited-executable-mapping", maps=anonymous.encode())
        # A non-executable foreign mapping is not an executable-provenance fact.
        data = self.maps + "1111-2222 r--p 00000000 08:01 424242 /usr/lib/x.so\n"
        self.check(maps=data.encode())

    def test_every_resource_limit_refuses(self) -> None:
        for _number, resource, label, soft, hard in policy.RESOURCE_LIMITS:
            for changed in ((str(soft + 1), str(hard)), (str(soft), "unlimited")):
                with self.subTest(resource=resource, changed=changed):
                    self.refused(
                        f"inherited-limit:{resource}",
                        limits=_limits_text({label: changed}),
                    )
        self.refused("inherited-limits-unreadable", limits=b"garbage\n")

    def test_auxv_refuses(self) -> None:
        self.refused("inherited-auxv-secure", auxv=_auxv((23, 1)))
        self.refused("inherited-auxv-unreviewed:77", auxv=_auxv((77, 1)))
        self.refused("inherited-auxv-malformed", auxv=struct.pack("<QQ", 6, 4096))

    def test_a_failed_check_is_a_fatal_sticky_refusal(self) -> None:
        responses = []
        self.supervisor.exec_done = True
        self.supervisor.respond = lambda identifier, value, **kw: responses.append(
            value
        )
        with patch.object(
            self.supervisor,
            "check_inherited_state",
            side_effect=m.MediationUnknown("inherited-umask"),
        ):
            self.supervisor.handle(
                (1, self.PID, 0, 63, policy.AUDIT_ARCH_AARCH64, 0, 0, 0, 0, 0, 0, 0)
            )
        self.assertTrue(self.supervisor.fatal)
        self.assertEqual(self.supervisor.refusals, ["inherited-umask"])
        self.assertEqual(responses, [-errno.EPERM])
        self.assertTrue(self.supervisor.state_checked)


class InheritedStateNativeTests(_Mediated):
    """The real stage, altered one inherited fact at a time: always Unknown."""

    def test_altered_stage_state_is_refused_by_the_real_supervisor(self) -> None:
        items = self.draft("pass")
        stage = m._STAGE
        variants = {
            "inherited-umask": ("os.umask(0o022)", "os.umask(0o077)"),
            "inherited-SigBlk": (
                "signal.pthread_sigmask(signal.SIG_SETMASK, ())",
                "signal.pthread_sigmask(signal.SIG_SETMASK, (signal.SIGUSR1,))",
            ),
            "inherited-SigIgn": (
                "signal.pthread_sigmask(signal.SIG_SETMASK, ())",
                "signal.pthread_sigmask(signal.SIG_SETMASK, ())\n"
                "signal.signal(signal.SIGUSR2, signal.SIG_IGN)",
            ),
            "inherited-descriptors": (
                "if libc.prctl(L(38)",
                "os.dup2(0, 9)\nif libc.prctl(L(38)",
            ),
            "inherited-cwd": (
                'os.fchdir(s["cwd"])',
                'os.fchdir(s["cwd"]); os.chdir("/")',
            ),
            "inherited-personality": (
                'libc.personality(L(s["personality"]))',
                "libc.personality(L(0))",
            ),
            "inherited-limit:RLIMIT_NOFILE": (
                'for resource, soft, hard in s["limits"]:',
                's["limits"] = [x for x in s["limits"] if x[0] != 7]\n'
                'for resource, soft, hard in s["limits"]:',
            ),
        }
        for reason, (old, new) in variants.items():
            self.assertEqual(stage.count(old), 1, old)
            with (
                self.subTest(reason=reason),
                patch.object(m, "_STAGE", stage.replace(old, new)),
            ):
                run = self.run_code(items, "pass")
                self.assertIn(reason, run.refusals)
                self.assertTrue(run.unknown)
        # The unaltered stage passes the same checks.
        run = self.run_code(items, "pass")
        self.assertEqual(run.refusals, ())


def _in_thread(call):
    """Run ``call`` in another thread; return (result, error)."""

    import threading

    box: list = []

    def run() -> None:
        try:
            box.append((call(), None))
        except BaseException as exc:  # noqa: BLE001 - reported to the test
            box.append((None, exc))

    worker = threading.Thread(target=run)
    worker.start()
    worker.join()
    return box[0]


def _in_fork(call) -> bytes:
    """Run ``call`` in a forked child; return the one byte it reports."""

    read, write = os.pipe()
    pid = os.fork()
    if pid == 0:  # pragma: no cover - forked child
        try:
            os.write(write, b"1" if call() else b"0")
        except BaseException:
            os.write(write, b"E")
        finally:
            os._exit(0)
    os.close(write)
    try:
        return os.read(read, 1)
    finally:
        os.close(read)
        os.waitpid(pid, 0)


def _retire_abandoned(namespace: m.BoundNamespace) -> None:
    """Test fixture only: release a namespace whose owner thread has ended."""

    for entry in namespace.entries.values():
        m._retire(entry)


@unittest.skipUnless(LINUX, "the namespace owner is Linux-only")
class AuthorityOwnerTests(unittest.TestCase):
    """Only the owning process and thread may close or retire (public API)."""

    def setUp(self) -> None:
        self.root = Path(tempfile.mkdtemp(prefix="litai-owner-"))
        self.addCleanup(shutil.rmtree, self.root, True)
        (self.root / "a.py").write_bytes(b"print(1)\n")

    def bind(self) -> m.BoundNamespace:
        namespace = m.bind_namespace(
            [m.NamespaceSpec(str(self.root / "a.py"), "file")],
            cwd=policy.OWNED_CWD_KEY,
            owned_cwd=_private_directory(dir=self.root),
            deadline=time.monotonic() + 30,
        )
        self.addCleanup(namespace.close)
        return namespace

    def held(self, namespace) -> list[int]:
        return [
            descriptor
            for entry in namespace.entries.values()
            for descriptor in (entry.memfd, entry.dirfd)
            if descriptor >= 0
        ]

    def assert_intact(self, authority, namespace, held) -> None:
        self.assertFalse(authority.closed)
        self.assertFalse(namespace.closed)
        self.assertIs(authority.namespace, namespace)
        self.assertEqual(self.held(namespace), held)
        for descriptor in held:
            os.fstat(descriptor)
        namespace.require_intact(time.monotonic() + 30)

    def test_foreign_thread_cleanup_changes_nothing(self) -> None:
        namespace = self.bind()
        authority = m.MediationAuthority(namespace)
        held = self.held(namespace)
        for name, call in (
            ("authority.close", authority.close),
            ("authority.__exit__", lambda: authority.__exit__(None, None, None)),
            ("namespace.close", namespace.close),
            ("namespace.__exit__", lambda: namespace.__exit__(None, None, None)),
            ("retire", lambda: authority.retire(object())),
        ):
            with self.subTest(call=name):
                result, error = _in_thread(call)
                self.assertIsNone(error)
                self.assertIn(result, (False, None))
                self.assert_intact(authority, namespace, held)
        # The owner's own close retires exactly once.
        self.assertTrue(authority.close())
        self.assertTrue(authority.closed)
        self.assertTrue(namespace.closed)
        self.assertEqual(self.held(namespace), [])
        self.assertFalse(authority.close())
        self.assertFalse(namespace.close())

    def test_forked_cleanup_changes_nothing_in_the_owner(self) -> None:
        namespace = self.bind()
        authority = m.MediationAuthority(namespace)
        held = self.held(namespace)
        self.assertEqual(_in_fork(authority.close), b"0")
        self.assertEqual(_in_fork(namespace.close), b"0")
        self.assert_intact(authority, namespace, held)
        self.assertTrue(authority.close())

    def test_recycled_pid_or_thread_ident_is_never_the_owner(self) -> None:
        namespace = self.bind()
        authority = m.MediationAuthority(namespace)
        held = self.held(namespace)
        owner_pid = os.getpid()

        def as_recycled_pid(call):
            # A forked descendant that was given the owner's (recycled) PID.
            def run():
                with patch.object(m.os, "getpid", return_value=owner_pid):
                    return call()

            return run

        for call in (authority.close, namespace.close):
            self.assertEqual(_in_fork(as_recycled_pid(call)), b"0")
            self.assert_intact(authority, namespace, held)

        self.assertTrue(authority.close())
        self.assertFalse(authority.close())

    def test_a_thread_reusing_the_owner_ident_is_not_the_owner(self) -> None:
        import threading

        bound: list = []

        def owner() -> None:
            bound.append((self.bind(), threading.get_ident()))

        first = threading.Thread(target=owner)
        first.start()
        first.join()
        namespace, ident = bound[0]
        # The owner thread has ended, so no close can retire this fixture:
        # release its descriptors privately before any skip or assertion.
        self.addCleanup(_retire_abandoned, namespace)
        reused = None
        for _attempt in range(200):
            seen: list = []

            def probe(seen=seen) -> None:
                seen.append((threading.get_ident(), namespace.close()))

            worker = threading.Thread(target=probe)
            worker.start()
            worker.join()
            if seen[0][0] == ident:
                reused = seen[0]
                break
            self.assertFalse(seen[0][1])
        if reused is None:
            self.skipTest("the runtime did not reuse the finished thread ident")
        self.assertEqual(reused, (ident, False))
        self.assertFalse(namespace.closed)

    def test_an_authority_never_adopts_a_foreign_namespace(self) -> None:
        namespace, error = _in_thread(self.bind)
        self.assertIsNone(error)
        if namespace is not None:
            # Bound in an ended thread: release it privately before asserting.
            self.addCleanup(_retire_abandoned, namespace)
        with self.assertRaises(m.MediationUnknown) as refused:
            m.MediationAuthority(namespace)
        self.assertEqual(refused.exception.reason, "authority-foreign-namespace")
        self.assertFalse(namespace.closed)
        self.assertFalse(namespace.close())  # not the binding thread either
        # Its binding thread has ended; a new thread is never that owner, even
        # when the runtime reuses the finished thread's ident.
        result, error = _in_thread(namespace.close)
        self.assertEqual((result, error), (False, None))
        self.assertFalse(namespace.closed)


def _descriptor_targets() -> dict[str, str]:
    found = {}
    for name in os.listdir("/proc/self/fd"):
        try:
            found[name] = os.readlink(f"/proc/self/fd/{name}")
        except OSError:
            continue
    return found


@unittest.skipUnless(LINUX, "the namespace owner is Linux-only")
class OwnedBindDeadlineTests(unittest.TestCase):
    """A deadline passing after the owned directory is opened leaks nothing."""

    def setUp(self) -> None:
        self.root = Path(tempfile.mkdtemp(prefix="litai-owned-dl-"))
        self.addCleanup(shutil.rmtree, self.root, True)
        self.owned = _private_directory(dir=self.root)

    def bind(self, now: list[float]):
        deadline = m.MediationDeadline(1.0, clock=lambda: now[0])
        real_open = os.open

        def advancing(path, flags, *args, **kwargs):
            descriptor = real_open(path, flags, *args, **kwargs)
            if path == self.owned:
                now[0] = 2.0  # the caller's clock crosses the deadline here
            return descriptor

        with patch.object(m.os, "open", advancing):
            return m.bind_namespace(
                [], cwd=policy.OWNED_CWD_KEY, owned_cwd=self.owned, deadline=deadline
            )

    def test_deadline_after_the_open_refuses_with_zero_descriptor_growth(self) -> None:
        baseline = _descriptor_targets()
        with self.assertRaises(m.MediationUnknown) as refused:
            self.bind([0.0])
        self.assertEqual(refused.exception.reason, "deadline:bind")
        self.assertEqual(_descriptor_targets(), baseline)
        self.assertNotIn(self.owned, _descriptor_targets().values())

    def test_positive_control_holds_then_releases_exactly_one_descriptor(self) -> None:
        baseline = _descriptor_targets()
        now = [0.0]
        deadline = m.MediationDeadline(1.0, clock=lambda: now[0])
        namespace = m.bind_namespace(
            [], cwd=policy.OWNED_CWD_KEY, owned_cwd=self.owned, deadline=deadline
        )
        held = set(_descriptor_targets().items()) - set(baseline.items())
        self.assertEqual([target for _fd, target in held], [self.owned])
        self.assertTrue(namespace.close())
        self.assertEqual(_descriptor_targets(), baseline)

    def test_held_archive_deadline_refusal_leaks_nothing(self) -> None:
        try:
            from literate_ai.adapters.builders.python import sealed_startup_archive
        except ImportError:
            self.skipTest("Unsupported: the S1b sealed archive owner is not present")
        archive = sealed_startup_archive({"encodings/__init__.py": b"# x\n"})
        if not hasattr(archive, "descriptor"):
            self.skipTest("Unsupported: sealed memfds unavailable")
        self.addCleanup(archive.close)
        baseline = _descriptor_targets()
        now = [0.0]
        deadline = m.MediationDeadline(1.0, clock=lambda: now[0])
        real = m._verify_sealed

        def verify_then_expire(*args, **kwargs):
            result = real(*args, **kwargs)
            now[0] = 2.0
            return result

        with (
            patch.object(m, "_verify_sealed", verify_then_expire),
            self.assertRaises(m.MediationUnknown) as refused,
        ):
            m.bind_namespace(
                [],
                cwd=policy.OWNED_CWD_KEY,
                owned_cwd=self.owned,
                startup_archive=archive,
                deadline=deadline,
            )
        self.assertEqual(refused.exception.reason, "deadline:bind")
        self.assertEqual(_descriptor_targets(), baseline)


if __name__ == "__main__":
    unittest.main()

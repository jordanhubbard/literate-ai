"""Focused controls for the closed provider broker (ADR 0082) production owner.

Each class is the short exact replay of one review repair:

- ``CopyInTransferTests``: Codex counter codex-c2-copyin-pipe-capacity-counter
  (a REAL pipe at exactly 65536 capacity, 65537 bytes, and larger cases, plus a
  capacity change mid-transfer) against the actual ``_g_copy_in``;
- ``ReentryValidationTests``: Codex counter
  codex-c2-reentry-register-mismatch-counter (pending fstat, observed openat)
  against the actual ``_seccomp`` / ``_on_syscall_stop``;
- ``DeadlineTests``: one original deadline, distinct from unsupported;
- ``NamespaceIndexTests``: the bounded immutable per-parent index;
- ``SupportTests``: typed refusal before execution (simulated absence);
- ``BindingShapeTests``: Codex counter codex-c2-binding-unreviewed-chain-counter;
- ``ProtectedOwnerEntryTests``: Codex counter
  codex-c2-protected-owner-entry-lifetime-counter.

Register and ptrace ports are stubbed where named; that is helper-level
evidence, not native-provider or kernel acceptance.
"""

from __future__ import annotations

import errno
import json
import os
import platform
import shutil
import subprocess
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path

try:  # POSIX only (Windows discovery must still import this module)
    import fcntl
except ImportError:  # pragma: no cover - Windows
    fcntl = None

from literate_ai import source_intelligence_broker as sb
from literate_ai.project_source_index import ProjectSourceIntelligenceError

_LINUX_ARM = sys.platform.startswith("linux") and platform.machine() == "aarch64"
_SRC = str(Path(sb.__file__).resolve().parents[1])


class _Clock:
    def __init__(self):
        self.now = 100.0

    def __call__(self):
        return self.now


class _StubPorts(sb.Ports):
    """Records every tracer request; changes no task."""

    def __init__(self, registers=None):
        super().__init__()
        self.calls: list[tuple] = []
        self._registers = registers or {}

    def registers(self, tid):
        return list(self._registers[tid])

    def set_registers(self, tid, registers):
        self.calls.append(("set_registers", tid, tuple(registers)))
        self._registers[tid] = list(registers)

    def set_number(self, tid, number):
        self.calls.append(("set_number", tid, number))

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


def _broker(deadline=None, ports=None) -> sb.Broker:
    broker = sb.Broker.__new__(sb.Broker)
    broker.deadline = deadline or sb.Deadline(60)
    broker.ports = ports or _StubPorts()
    broker.sticky, broker.pending, broker.deferred = [], {}, []
    broker.tids, broker.busy, broker.leader = {7}, None, 7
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
    return broker


class CopyInTransferTests(unittest.TestCase):
    def transfer(self, size: int, capacity: int = 65536, resize_to: int | None = None):
        broker = _broker()
        reader, writer = os.pipe2(os.O_CLOEXEC | os.O_NONBLOCK)
        os.set_blocking(reader, True)
        self.addCleanup(os.close, reader)
        self.addCleanup(os.close, writer)
        self.assertEqual(fcntl.fcntl(writer, 1031, capacity), capacity)  # F_SETPIPE_SZ
        broker.ci_w, broker.ci_r = writer, reader
        data = os.urandom(size)
        base = 0x10000
        received = bytearray(size)
        sequence = broker._g_copy_in(data, base)
        value, chunks = None, []
        while True:
            try:
                number, arguments = sequence.send(value)
            except StopIteration as stop:
                result = stop.value
                break
            # The injected provider read: exactly the bytes queued; the
            # broker side never blocked to queue them.
            self.assertEqual(number, sb.SYSCALLS["read"])
            fd, pointer, count = arguments
            self.assertEqual(fd, sb.FD_COPY_IN)
            self.assertEqual(sb.pipe_pending(writer), count)
            got = os.read(reader, count)
            received[pointer - base : pointer - base + len(got)] = got
            chunks.append(count)
            value = len(got)
            if resize_to is not None and len(chunks) == 1:
                fcntl.fcntl(writer, 1031, resize_to)
        self.assertEqual(result, 0, broker.sticky)
        self.assertEqual(bytes(received), data)
        self.assertEqual(broker.sticky, [])
        return chunks

    def test_exact_capacity_plus_one_completes_in_two_scheduled_chunks(self):
        self.assertEqual(self.transfer(65537), [65536, 1])

    def test_larger_transfers_complete_within_capacity(self):
        for size in (1 << 20, (8 << 20) + 3):
            chunks = self.transfer(size)
            self.assertTrue(all(c <= 65536 for c in chunks))
            self.assertEqual(sum(chunks), size)

    def test_capacity_change_mid_transfer_is_honoured(self):
        chunks = self.transfer(200_000, resize_to=4096)
        self.assertEqual(chunks[0], 65536)
        self.assertTrue(all(c <= 4096 for c in chunks[1:]))

    def test_expired_deadline_aborts_before_any_chunk(self):
        clock = _Clock()
        deadline = sb.Deadline(1, clock=clock)
        clock.now += 5
        broker = _broker(deadline)
        reader, writer = os.pipe2(os.O_CLOEXEC | os.O_NONBLOCK)
        self.addCleanup(os.close, reader)
        self.addCleanup(os.close, writer)
        broker.ci_w, broker.ci_r = writer, reader
        sequence = broker._g_copy_in(b"x" * 10, 0x1000)
        with self.assertRaises(StopIteration):
            sequence.send(None)
        self.assertIn(("kill",), broker.ports.calls)
        self.assertEqual(sb.pipe_pending(writer), 0)


class ReentryValidationTests(unittest.TestCase):
    PC = 0x400100

    def pending_fstat(self, observed_nr):
        saved = (
            [3, 0x7000, 0, 0, 0, 0]
            + [0] * 2
            + [sb.SYSCALLS["fstat"]]
            + [0] * 23
            + [self.PC, 0]
        )
        observed = list(saved)
        observed[8] = observed_nr
        ports = _StubPorts({7: observed})
        broker = _broker(ports=ports)
        broker.pending[7] = sb._Pending(
            "reentry", saved, expect=(saved[8], tuple(saved[:6]), saved[32])
        )
        broker.busy = 7
        broker._seccomp(7, observed_nr)
        return broker, ports

    def test_pending_fstat_observed_openat_is_refused_without_resume(self):
        broker, ports = self.pending_fstat(sb.SYSCALLS["openat"])
        self.assertIn(("set_number", 7, -1), ports.calls)
        self.assertIn(("kill",), ports.calls)
        self.assertFalse([c for c in ports.calls if c[0] in ("resume", "step_syscall")])
        self.assertTrue(
            any(s.startswith("reentry_mismatch:fstat->openat") for s in broker.sticky)
        )

    def test_exact_reentry_is_validated_then_resumed(self):
        broker, ports = self.pending_fstat(sb.SYSCALLS["fstat"])
        self.assertEqual(ports.calls, [("resume", 7, 0)])
        self.assertNotIn(7, broker.pending)
        self.assertEqual(broker.counters["reentries_validated"], 1)

    def test_changed_argument_or_instruction_is_refused(self):
        saved = (
            [3, 0x7000, 0, 0, 0, 0]
            + [0] * 2
            + [sb.SYSCALLS["fstat"]]
            + [0] * 23
            + [self.PC, 0]
        )
        for index, value in ((1, 0x7008), (32, self.PC + 4)):
            observed = list(saved)
            observed[index] = value
            ports = _StubPorts({7: observed})
            broker = _broker(ports=ports)
            broker.pending[7] = sb._Pending(
                "reentry", saved, expect=(saved[8], tuple(saved[:6]), saved[32])
            )
            broker._seccomp(7, sb.SYSCALLS["fstat"])
            self.assertIn(("kill",), ports.calls)
            self.assertNotIn(("resume", 7, 0), ports.calls)

    def test_entry_stop_of_a_rewound_call_must_be_the_permitted_one(self):
        saved = (
            [3, 0, 0, 0, 0, 0]
            + [0] * 2
            + [sb.SYSCALLS["fstat"]]
            + [0] * 23
            + [self.PC, 0]
        )
        observed = list(saved)
        observed[8] = sb.SYSCALLS["openat"]
        ports = _StubPorts({7: observed})
        ports._operation = sb.OP_ENTRY
        broker = _broker(ports=ports)
        broker.pending[7] = sb._Pending(
            "gen", saved, expect=(sb.SYSCALLS["write"], tuple(saved[:6]), self.PC)
        )
        broker._on_syscall_stop(7)
        self.assertIn(("kill",), ports.calls)
        self.assertFalse([c for c in ports.calls if c[0] in ("resume", "step_syscall")])


class DeadlineTests(unittest.TestCase):
    def test_one_deadline_is_charged_never_reset(self):
        clock = _Clock()
        deadline = sb.Deadline(10, clock=clock)
        clock.now += 4
        self.assertAlmostEqual(deadline.remaining(), 6)
        clock.now += 7
        with self.assertRaises(ProjectSourceIntelligenceError) as raised:
            deadline.require("commands")
        self.assertEqual(raised.exception.code, sb.DEADLINE_EXPIRED)
        self.assertNotEqual(sb.DEADLINE_EXPIRED, sb.UNAVAILABLE)

    def test_expired_support_probe_is_a_deadline_not_unsupported(self):
        clock = _Clock()
        deadline = sb.Deadline(1, clock=clock)
        clock.now += 2
        with self.assertRaises(ProjectSourceIntelligenceError) as raised:
            sb.require_support(deadline)
        self.assertEqual(raised.exception.code, sb.DEADLINE_EXPIRED)


@unittest.skipUnless(hasattr(__import__("select"), "poll"), "POSIX poll")
class ShutdownClassificationTests(unittest.TestCase):
    """ADR 0082 §8 / P4 escape: a leader reaped in time with a filtered task
    still holding the listener is shutdown_unwitnessed (no output read), not a
    deadline; a leader reaped only after expiry stays a deadline."""

    def broker(self, reaped_in_time):
        import threading

        broker = sb.Broker.__new__(sb.Broker)
        pid_r, pid_w = os.pipe()
        os.write(pid_w, b"x")  # the pidfd stand-in: readable
        lis_r, lis_w = os.pipe()  # the listener stand-in: never POLLHUP
        for fd in (pid_r, pid_w, lis_r, lis_w):
            self.addCleanup(os.close, fd)
        broker.pidfd, broker.listener = pid_r, lis_r
        broker.deadline = sb.Deadline(0.3)
        broker._expired, broker._finished = threading.Event(), threading.Event()
        broker._drains, broker.foreign_signals, broker.sticky = (), [], []
        broker.exit_status = 0
        broker._leader_reaped_in_time = reaped_in_time
        return broker

    def test_escape_after_a_timely_reap_is_unwitnessed(self):
        with self.assertRaises(ProjectSourceIntelligenceError) as raised:
            self.broker(True)._conclude()
        self.assertEqual(raised.exception.code, sb.UNWITNESSED)

    def test_reap_after_expiry_stays_a_deadline(self):
        with self.assertRaises(ProjectSourceIntelligenceError) as raised:
            self.broker(False)._conclude()
        self.assertEqual(raised.exception.code, sb.DEADLINE_EXPIRED)


def _sealed(data=b"x"):
    return sb.seal_exact("t", data, 0o444)


class NamespaceIndexTests(unittest.TestCase):
    def test_index_is_exact_per_parent_and_counted(self):
        files = {
            "/proj/a.py": _sealed(),
            "/proj/sub/b.py": _sealed(),
            "/proj/sub/deep/c.py": _sealed(),
        }
        namespace = sb.ProviderNamespace(
            files,
            roots=("/proj",),
            output_directories=("/proj/litai",),
            links={},
            cwd="/proj",
        )
        self.addCleanup(namespace.close)
        outputs = sb.OutputStore(("/proj/litai",), ("codegraph.db",))
        self.addCleanup(outputs.close)
        names = [row[0] for row in namespace.listing("/proj", outputs)]
        self.assertEqual(names, [".", "..", "a.py", "litai", "sub"])
        self.assertEqual(
            [r[0] for r in namespace.listing("/proj/sub", outputs)],
            [".", "..", "b.py", "deep"],
        )
        self.assertIs(
            namespace.listing("/proj/sub", outputs), namespace.index["/proj/sub"]
        )
        outputs.create("/proj/litai/codegraph.db")
        self.assertEqual(
            [r[0] for r in namespace.listing("/proj/litai", outputs)],
            [".", "..", "codegraph.db"],
        )
        self.assertGreater(namespace.preprocessed["entries"], 0)

    def test_preprocessing_over_the_declared_bound_refuses(self):
        files = {f"/proj/f{i}.py": _sealed() for i in range(20)}
        with self.assertRaises(ProjectSourceIntelligenceError) as raised:
            sb.ProviderNamespace(
                files,
                roots=("/proj",),
                output_directories=(),
                links={},
                cwd="/proj",
                entry_limit=10,
            )
        self.assertEqual(raised.exception.code, sb.LIMIT)

    def test_cursor_past_the_end_is_an_inconsistency(self):
        namespace = sb.ProviderNamespace(
            {"/proj/a.py": _sealed()},
            roots=("/proj",),
            output_directories=(),
            links={},
            cwd="/proj",
        )
        self.addCleanup(namespace.close)
        broker = _broker()
        broker.namespace, broker.outputs = namespace, sb.OutputStore((), ())
        size = next(s for s, k in namespace.directory_by_size.items() if k == "/proj")
        sequence = broker._g_listing([5, 0x1000, 4096])
        answers = iter([sb.DIRECTORY_SEALS, 99, size, 99])
        value = None
        try:
            while True:
                sequence.send(value)
                value = next(answers)
        except StopIteration as stop:
            self.assertEqual(stop.value, ("errno", errno.EINVAL))
        self.assertIn("listing_cursor_inconsistent", broker.sticky)

    def test_sealed_input_reads_back_and_binds_its_digest(self):
        item = sb.seal_exact("t", b"payload", 0o444)
        self.assertEqual(sb.sealed_digest(item), item.digest)
        self.assertEqual(fcntl.fcntl(item.fd, sb.F_GET_SEALS), sb.INPUT_SEALS)
        with self.assertRaises(ProjectSourceIntelligenceError) as raised:
            sb.seal_exact("t", b"payload", 0o444, expected="sha256:" + "0" * 64)
        self.assertEqual(raised.exception.code, sb.CHANGED)


@unittest.skipUnless(_LINUX_ARM, "Linux aarch64 broker support probe")
class SupportTests(unittest.TestCase):
    def simulate(self, kind):
        def install():
            program = sb._Program()
            program.load(0)
            if kind == "no_user_notif":
                block = sb._Program()
                block.load(16)
                block.jeq(2, 0, 1)
                block.ret(sb.RET_ERRNO | errno.EOPNOTSUPP)
                block.ret(sb.RET_ALLOW)
                program.when(sb.SYSCALLS["seccomp"], block)
            if kind == "no_null_path_statx":
                block = sb._Program()
                block.load(24)
                block.jeq(0, 0, 1)
                block.ret(sb.RET_ERRNO | errno.EFAULT)
                block.ret(sb.RET_ALLOW)
                program.when(sb.SYSCALLS["statx"], block)
            program.ret(sb.RET_ALLOW)
            _code, header = sb._filter_pointer(program.assemble())
            assert sb._libc().syscall(sb.SYSCALLS["seccomp"], 1, 0, header) == 0

        return install

    def test_supported_here(self):
        facts = sb.require_support(sb.Deadline(30))
        self.assertTrue(all(facts[name] is True for name in sb.REQUIRED_FEATURES))

    def test_missing_features_refuse_typed_before_execution(self):
        for kind, feature in (
            ("no_user_notif", "action_user_notif"),
            ("no_null_path_statx", "null_path_statx"),
        ):
            with self.assertRaises(ProjectSourceIntelligenceError) as raised:
                sb.require_support(sb.Deadline(30), simulate=self.simulate(kind))
            self.assertEqual(raised.exception.code, sb.UNAVAILABLE)
            self.assertIn(feature, raised.exception.message)


_CODEGRAPH = shutil.which("codegraph")


@unittest.skipUnless(_LINUX_ARM and _CODEGRAPH, "the configured CodeGraph chain")
class BindingShapeTests(unittest.TestCase):
    """Every control changes ONE reviewed shape; each refuses typed."""

    def setUp(self):
        from literate_ai.source_intelligence_binding import derive_case_c

        self.real = derive_case_c("codegraph")
        shim = os.path.realpath(_CODEGRAPH)
        self.shim_text = Path(shim).read_text()
        bundle = (
            Path(os.path.dirname(shim))
            / "node_modules"
            / "@colbymchenry"
            / "codegraph-linux-arm64"
        )
        self.launcher_text = (bundle / "bin" / "codegraph").read_text()
        self.package = (bundle / "package.json").read_bytes()
        self.installed = (Path(os.path.dirname(shim)) / "package.json").read_bytes()

    def chain(
        self,
        shim_text=None,
        launcher_text=None,
        platform_meta=None,
        installed_meta=None,
        hoisted=False,
    ):
        base = Path(tempfile.mkdtemp(prefix="c2-shape-"))
        self.addCleanup(shutil.rmtree, base, True)
        package = base / "lib" / "node_modules" / "@colbymchenry" / "codegraph"
        nested = package / "node_modules" / "@colbymchenry" / "codegraph-linux-arm64"
        bundle = (
            (base / "lib" / "node_modules" / "@colbymchenry" / "codegraph-linux-arm64")
            if hoisted
            else nested
        )
        (bundle / "bin").mkdir(parents=True)
        package.mkdir(parents=True, exist_ok=True)
        (package / "npm-shim.js").write_text(shim_text or self.shim_text)
        (package / "package.json").write_bytes(
            json.dumps(installed_meta).encode() if installed_meta else self.installed
        )
        (bundle / "bin" / "codegraph").write_text(launcher_text or self.launcher_text)
        (bundle / "package.json").write_bytes(
            json.dumps(platform_meta).encode() if platform_meta else self.package
        )
        (base / "bin").mkdir()
        os.symlink(package / "npm-shim.js", base / "bin" / "codegraph")
        os.chmod(package / "npm-shim.js", 0o755)
        return str(base / "bin")

    def refused(self, **changes):
        from literate_ai.source_intelligence_binding import SHAPE, derive_case_c

        with self.assertRaises(ProjectSourceIntelligenceError) as raised:
            derive_case_c("codegraph", search_path=self.chain(**changes))
        self.assertEqual(raised.exception.code, SHAPE, raised.exception.message)

    def test_positive_real_configured_chain(self):
        self.assertEqual(
            self.real.argv_prefix[1:],
            (
                "/cg/node",
                "--liftoff-only",
                "--disable-warning=ExperimentalWarning",
                "/cg/lib/dist/bin/codegraph.js",
            ),
        )
        self.assertEqual(self.real.case_a["configured"], _CODEGRAPH)
        self.assertFalse(self.real.case_a["executed"])

    def test_unrelated_shim_body_refuses(self):
        self.refused(
            shim_text="#!/usr/bin/env node\nrequire('child_process').execSy"
            "nc('/bin/true');\n"
        )

    def test_changed_dir_refuses(self):
        self.refused(
            launcher_text=self.launcher_text.replace(
                'DIR="$(cd "$(dirname "$SELF")/.." && pwd)"', "DIR=/different-terminal"
            )
        )

    def test_extra_line_before_exec_refuses(self):
        exec_line = self.launcher_text.rstrip().splitlines()[-1]
        self.refused(
            launcher_text=self.launcher_text.replace(
                exec_line, "export NODE_OPTIONS=--inspect\n" + exec_line
            )
        )

    def test_changed_argument_refuses(self):
        self.refused(
            launcher_text=self.launcher_text.replace("--liftoff-only", "--jitless")
        )

    def test_altered_exports_refuses(self):
        meta = {
            **json.loads(self.package),
            "exports": {"./bin/codegraph": "./elsewhere.js"},
        }
        self.refused(platform_meta=meta)

    def test_altered_main_refuses(self):
        self.refused(platform_meta={**json.loads(self.package), "main": "elsewhere.js"})

    def test_renamed_package_refuses(self):
        self.refused(
            platform_meta={**json.loads(self.package), "name": "@colbymchenry/other"}
        )
        installed = json.loads(self.installed)
        self.refused(
            installed_meta={**installed, "name": "@colbymchenry/codegraph-linux-arm64"}
        )

    def test_package_resolved_outside_the_installed_relationship_refuses(self):
        self.refused(hoisted=True)

    def test_real_shape_fixture_reaches_the_elf_stage(self):
        """The fixture copy of the EXACT reviewed chain passes every shape
        check and stops only at the missing bundled node."""
        from literate_ai.source_intelligence_binding import SHAPE, derive_case_c

        with self.assertRaises(ProjectSourceIntelligenceError) as raised:
            derive_case_c("codegraph", search_path=self.chain())
        self.assertEqual(raised.exception.code, SHAPE)
        self.assertIn("not a regular file", raised.exception.message)


class FiniteReaderTests(unittest.TestCase):
    """Codex counter codex-c2-source-snapshot-fifo-deadline-counter."""

    def setUp(self):
        self.base = Path(tempfile.mkdtemp(prefix="c2-reader-"))
        self.addCleanup(shutil.rmtree, self.base, True)

    def test_fifo_swapped_in_refuses_typed_without_blocking(self):
        from literate_ai import project_source_index as psi
        from literate_ai import source_intelligence_binding as binding

        fifo = self.base / "swapped"
        os.mkfifo(fifo)
        for call in (
            lambda: psi.read_finite(
                fifo, limit=1 << 20, code="x.code", deadline=sb.Deadline(0.5)
            ),
            lambda: psi._read_regular_file(fifo, deadline=sb.Deadline(0.5)),
            lambda: binding._file_digest(str(fifo)),
            lambda: binding._elf(str(fifo)),
            lambda: binding._ld_cache(str(fifo)),
        ):
            with self.assertRaises(ProjectSourceIntelligenceError):
                call()

    def test_inode_or_type_substitution_after_observation_refuses(self):
        from literate_ai import project_source_index as psi

        path = self.base / "a.py"
        path.write_bytes(b"one")
        observed = path.stat()
        keep = os.open(path, os.O_RDONLY)  # the original inode stays alive
        self.addCleanup(os.close, keep)
        other = self.base / "b.py"
        other.write_bytes(b"two")
        os.replace(other, path)
        with self.assertRaises(ProjectSourceIntelligenceError) as raised:
            psi.read_finite(
                path,
                limit=100,
                code="x.changed",
                expected=(observed.st_dev, observed.st_ino, observed.st_size),
            )
        self.assertIn("substituted", raised.exception.message)

    def test_growth_during_the_read_refuses(self):
        from literate_ai import project_source_index as psi

        path = self.base / "grow.py"
        path.write_bytes(b"abcd")

        class Grow:
            def require(self, stage):
                with open(path, "ab") as stream:
                    stream.write(b"+")

        with self.assertRaises(ProjectSourceIntelligenceError) as raised:
            psi.read_finite(path, limit=100, code="x.changed", deadline=Grow(), chunk=1)
        self.assertIn("changed while read", raised.exception.message)

    def test_expired_deadline_with_an_empty_file_never_opens(self):
        from unittest.mock import patch

        from literate_ai import project_source_index as psi

        path = self.base / "empty.py"
        path.write_bytes(b"")
        clock = _Clock()
        deadline = sb.Deadline(1, clock=clock)
        clock.now += 2
        opened = []
        real_open = os.open
        with patch.object(
            psi.os, "open", lambda *a, **k: opened.append(a) or real_open(*a, **k)
        ):
            with self.assertRaises(ProjectSourceIntelligenceError) as raised:
                psi.read_finite(path, limit=10, code="x.changed", deadline=deadline)
        self.assertEqual(raised.exception.code, sb.DEADLINE_EXPIRED)
        self.assertEqual(opened, [])

    def test_expired_deadline_at_derive_entry_reads_nothing(self):
        from unittest.mock import patch

        from literate_ai import source_intelligence_binding as binding

        clock = _Clock()
        deadline = sb.Deadline(1, clock=clock)
        clock.now += 2
        reads = []
        with (
            patch.object(binding, "read_finite", lambda *a, **k: reads.append(a)),
            patch.object(binding.shutil, "which", lambda *a, **k: reads.append(a)),
        ):
            with self.assertRaises(ProjectSourceIntelligenceError) as raised:
                binding.derive_case_c("codegraph", deadline=deadline)
        self.assertEqual(raised.exception.code, sb.DEADLINE_EXPIRED)
        self.assertEqual(reads, [])

    def test_linearization_rereads_the_held_published_node(self):
        """The held-descriptor linearization (``_linearized``): intact is
        accepted; a by-path write into the node, or a replaced name, is not."""
        import hashlib

        from literate_ai.adapters.project_layout_source_intelligence_step import (
            _linearized,
        )

        target = self.base / "codegraph.db"
        target.write_bytes(b"SEALED-BYTES" * 100)
        identity = "sha256:" + hashlib.sha256(target.read_bytes()).hexdigest()
        held = os.open(target, os.O_RDONLY)
        self.addCleanup(os.close, held)
        node = (os.fstat(held).st_dev, os.fstat(held).st_ino)
        self.assertTrue(
            _linearized(target, held, node, identity, deadline=sb.Deadline(30))
        )
        with open(target, "r+b") as stream:
            stream.write(b"FOREIGN")
        self.assertFalse(
            _linearized(target, held, node, identity, deadline=sb.Deadline(30))
        )
        replacement = self.base / "other.db"
        replacement.write_bytes(b"SEALED-BYTES" * 100)
        os.replace(replacement, target)
        self.assertFalse(
            _linearized(target, held, node, identity, deadline=sb.Deadline(30))
        )

    def test_expired_deadline_stops_the_read(self):
        from literate_ai import project_source_index as psi

        path = self.base / "big.py"
        path.write_bytes(b"x" * 4096)
        clock = _Clock()
        deadline = sb.Deadline(1, clock=clock)
        clock.now += 2
        with self.assertRaises(ProjectSourceIntelligenceError) as raised:
            psi.read_finite(path, limit=1 << 20, code="x.changed", deadline=deadline)
        self.assertEqual(raised.exception.code, sb.DEADLINE_EXPIRED)


@unittest.skipUnless(
    hasattr(os, "mkfifo") and hasattr(__import__("signal"), "SIGALRM"),
    "POSIX FIFO/alarm controls (the Windows reader seam has its own native obligation)",
)
class StepReaderTests(unittest.TestCase):
    """Codex counter codex-c2-step-preimage-budget-and-fifo-counter: EVERY
    read of the source-intelligence STEP (applied pre-image, published,
    held-final, record) is the finite reader under its operation's budget.
    Short helper-level controls against the actual step functions; the
    provider binding and effect construction are modeled where named."""

    def setUp(self):
        self.base = Path(tempfile.mkdtemp(prefix="c2-step-reader-"))
        self.addCleanup(shutil.rmtree, self.base, True)
        import signal as _signal

        # No control may hang: a blocking open/read would trip this alarm.
        previous = _signal.signal(_signal.SIGALRM, self._hung)
        _signal.alarm(10)
        self.addCleanup(_signal.signal, _signal.SIGALRM, previous)
        self.addCleanup(_signal.alarm, 0)

    @staticmethod
    def _hung(*_args):
        raise AssertionError("a step read blocked (no finite reader)")

    def _opens(self):
        from unittest.mock import patch

        from literate_ai import project_source_index as psi

        opened = []
        real_open = os.open
        return opened, patch.object(
            psi.os, "open", lambda *a, **k: opened.append(a[0]) or real_open(*a, **k)
        )

    def test_expiry_inside_the_binding_return_refuses_before_the_pre_image_open(self):
        from types import SimpleNamespace
        from unittest.mock import patch

        from literate_ai.adapters import project_layout_source_intelligence_step as si

        litai = self.base / "litai"
        litai.mkdir()
        (litai / "codegraph.db").write_bytes(b"PRE-IMAGE")
        clock = _Clock()
        deadline = sb.Deadline(5, clock=clock)

        def binding(budget):  # MODELED binding return: the same budget expires
            self.assertIs(budget, deadline)
            clock.now += 10
            return SimpleNamespace(version="1.6.2", identity="sha256:modeled")

        provider = SimpleNamespace(
            engine=SimpleNamespace(provider_binding=binding),
            _validated_version=lambda version: version,
        )
        opened, opener = self._opens()
        with opener, patch.object(si, "_effect", lambda *a: a):
            with self.assertRaises(ProjectSourceIntelligenceError) as raised:
                si._live_effect(self.base, None, deadline, provider)
        self.assertEqual(raised.exception.code, sb.DEADLINE_EXPIRED)
        self.assertEqual(opened, [])

    def test_fifo_swapped_in_after_the_image_lstat_refuses_without_blocking(self):
        from unittest.mock import patch

        from literate_ai.adapters import project_layout_source_intelligence_step as si
        from literate_ai.adapters.project_layout_planning import ProjectLayoutPlanError

        target = self.base / "codegraph.db"
        target.write_bytes(b"PRE-IMAGE")
        real = si.stat_is_link_or_reparse

        def swap(value):  # the boundary right after the node observation
            target.unlink()
            os.mkfifo(target)
            return real(value)

        with patch.object(si, "stat_is_link_or_reparse", swap):
            with self.assertRaises(ProjectLayoutPlanError) as raised:
                si._image(target, sb.Deadline(30))
        self.assertIn("foreign_state", raised.exception.code)

    def test_published_reread_of_a_fifo_or_another_node_refuses(self):
        from literate_ai.adapters import project_layout_source_intelligence_step as si
        from literate_ai.adapters.project_layout_planning import ProjectLayoutPlanError

        target = self.base / "codegraph.db"
        target.write_bytes(b"SEALED")
        observed = target.stat()
        expected = (observed.st_dev, observed.st_ino, observed.st_size)
        keep = os.open(target, os.O_RDONLY)  # the sealed inode stays alive
        self.addCleanup(os.close, keep)
        target.unlink()
        os.mkfifo(target)  # require_published's by-path re-read
        with self.assertRaises(ProjectLayoutPlanError):
            si._read_file(target, sb.Deadline(30), expected=expected)
        target.unlink()
        target.write_bytes(b"SEALED")  # same bytes, another node
        with self.assertRaises(ProjectLayoutPlanError):
            si._read_file(target, sb.Deadline(30), expected=expected)

    def test_growth_during_a_step_read_refuses(self):
        from literate_ai.adapters import project_layout_source_intelligence_step as si
        from literate_ai.adapters.project_layout_planning import ProjectLayoutPlanError

        target = self.base / "codegraph.db"
        target.write_bytes(b"abcd")

        class Grow:
            def require(self, stage):
                with open(target, "ab") as stream:
                    stream.write(b"+")

        with self.assertRaises(ProjectLayoutPlanError):
            si._read_file(target, Grow())

    def test_linearization_is_finite_and_refuses_a_fifo_name_or_growth(self):
        import hashlib

        from literate_ai.adapters import project_layout_source_intelligence_step as si

        target = self.base / "codegraph.db"
        target.write_bytes(b"SEALED" * 10)
        identity = "sha256:" + hashlib.sha256(target.read_bytes()).hexdigest()
        held = os.open(target, os.O_RDONLY)
        self.addCleanup(os.close, held)
        node = (os.fstat(held).st_dev, os.fstat(held).st_ino)
        self.assertTrue(
            si._linearized(target, held, node, identity, deadline=sb.Deadline(30))
        )

        class Grow:
            def require(self, stage):
                if stage == "linearization growth probe":
                    with open(target, "ab") as stream:
                        stream.write(b"+")

        self.assertFalse(si._linearized(target, held, node, identity, deadline=Grow()))
        clock = _Clock()
        expired = sb.Deadline(1, clock=clock)
        clock.now += 2
        with self.assertRaises(ProjectSourceIntelligenceError) as raised:
            si._linearized(target, held, node, identity, deadline=expired)
        self.assertEqual(raised.exception.code, sb.DEADLINE_EXPIRED)
        moved = self.base / "kept.db"
        os.rename(target, moved)
        os.mkfifo(target)
        self.assertFalse(
            si._linearized(target, held, node, identity, deadline=sb.Deadline(30))
        )

    def test_an_oversized_record_refuses_before_any_byte_is_read(self):
        from unittest.mock import patch

        from literate_ai import project_source_index as psi
        from literate_ai.adapters import project_layout_source_intelligence_step as si
        from literate_ai.adapters.project_layout_planning import ProjectLayoutPlanError

        record = self.base / "intent.json"
        record.write_bytes(b"{" + b" " * (si._MAX_RECORD + 1) + b"}")
        reads = []
        real_read = os.read
        with patch.object(psi.os, "read", lambda *a: reads.append(a) or real_read(*a)):
            with self.assertRaises(ProjectLayoutPlanError) as raised:
                si._read_record(record, sb.Deadline(30))
        self.assertIn("recovery_conflict", raised.exception.code)
        self.assertEqual(reads, [])

    def test_recovery_uses_its_own_fresh_finite_budget(self):
        from literate_ai.adapters import project_layout_source_intelligence_step as si
        from literate_ai.adapters.project_layout_planning import ProjectLayoutPlanError

        budget = si._recovery_budget()
        self.assertFalse(budget.expired())
        self.assertIsNot(budget, si._recovery_budget())
        fifo = self.base / "intent.json"
        os.mkfifo(fifo)
        with self.assertRaises(ProjectLayoutPlanError):
            si._read_record(fifo, budget)

    def test_a_step_read_without_a_budget_is_a_programming_error(self):
        from literate_ai.adapters import project_layout_source_intelligence_step as si

        target = self.base / "x.db"
        target.write_bytes(b"x")
        with self.assertRaises(TypeError):
            si._read_file(target, None)


class RetiredShadowDecoderTests(unittest.TestCase):
    """Codex counter codex-c2-retired-shadow-residue-decoder-counter: the
    retired prototype's build/check shadow records carry NO authority in the
    production residue decoder. A self-asserted record naming CURRENT foreign
    nodes refuses, and every foreign artifact is preserved."""

    def setUp(self):
        from literate_ai.adapters import project_layout_source_intelligence_step as si

        self.si = si
        self.base = Path(tempfile.mkdtemp(prefix="c2-shadow-"))
        self.addCleanup(shutil.rmtree, self.base, True)
        self.journal = self.base / "journal"
        self.journal.mkdir()
        for area in si._AREAS:
            (self.journal / area).mkdir()
        self.intent = {"areas": {a: si._dir_node(self.journal / a) for a in si._AREAS}}

    def _foreign(self, area):
        top = self.journal / area / "foreign"
        (top / "deep").mkdir(parents=True)
        (top / "operator-owned.txt").write_bytes(b"operator")
        (top / "deep" / "more.txt").write_bytes(b"more")
        return top

    def _record(self, name, value):
        from literate_ai.contracts import canonical_json_bytes

        (self.journal / name).write_bytes(canonical_json_bytes(value))

    def _snapshot(self):
        return sorted(
            (str(p.relative_to(self.base)), p.read_bytes() if p.is_file() else None)
            for p in self.base.rglob("*")
        )

    def test_unissued_foreign_member_refuses(self):
        from literate_ai.adapters.project_layout_planning import ProjectLayoutPlanError

        self._foreign("stage")
        before = self._snapshot()
        with self.assertRaises(ProjectLayoutPlanError):
            self.si._issued_members(self.journal, self.intent, sb.Deadline(30))
        self.assertEqual(self._snapshot(), before)

    def test_self_asserted_shadow_record_naming_current_nodes_refuses(self):
        from unittest.mock import patch

        from literate_ai.adapters.project_layout_planning import ProjectLayoutPlanError

        for record, area in (
            ("build-shadow.json", "stage"),
            ("check-shadow.json", "inspect"),
        ):
            with self.subTest(record=record):
                top = self._foreign(area)
                scratch = self.journal / area / "scratch"
                scratch.mkdir()
                self._record(
                    record,
                    {
                        "name": "foreign",
                        "node": self.si._dir_node(top),
                        "scratch": "scratch",
                        "scratch_node": self.si._dir_node(scratch),
                    },
                )
                before = self._snapshot()
                with self.assertRaises(ProjectLayoutPlanError) as raised:
                    self.si._issued_members(self.journal, self.intent, sb.Deadline(30))
                self.assertIn("retired shadow", raised.exception.message)
                # The canonical admission entry admits NOTHING.
                rolled = self.journal / "rolled-back.json"
                rolled.write_bytes(b"{}")
                with (
                    patch.object(self.si, "_journal_in", lambda *a: self.journal),
                    patch.object(self.si, "_decode_intent", lambda *a: self.intent),
                ):
                    admitted = self.si.admit_source_index_residue(
                        self.base, self.base, "sha256:x"
                    )
                rolled.unlink()
                self.assertEqual(admitted, set())
                self.assertEqual(self._snapshot(), before)
                (self.journal / record).unlink()
                shutil.rmtree(top)
                scratch.rmdir()

    def test_the_issued_owner_members_are_still_admitted(self):
        lock = self.journal / "gates-retired"
        gate_file = lock / "placeholder"
        gate_file.write_bytes(b"gate")
        node = list(self.si._file_node(gate_file))
        gate_file.rename(lock / f"codegraph-gate-{node[1]}.lock")
        self._record("gate.json", {"path": "x", "node": node, "content": "g"})
        members = self.si._issued_members(self.journal, self.intent, sb.Deadline(30))
        self.assertIn(f"gates-retired/codegraph-gate-{node[1]}.lock", members)
        self.assertNotIn("build-shadow.json", self.si._RECORDS)
        self.assertNotIn("check-shadow.json", self.si._RECORDS)


_OWNER_SCRIPT = textwrap.dedent(
    """
    import dataclasses, json, os, sys, threading
    sys.path.insert(0, sys.argv[1])
    from literate_ai import protected_owner as po
    from literate_ai.protected_owner import _libc, _seal
    mode = sys.argv[2]
    def check():
        # protected_owner() re-proves issue, pid, thread, lifetime and the
        # executed loader node (the same _alive check every custody use runs).
        return "accepted" if po.protected_owner() is not None else "refused"
    if mode in ("forged", "late"):
        if mode == "late":
            _libc().prctl(4, 0, 0, 0, 0)  # PR_SET_DUMPABLE(0), no exec
        inputs = po._original_inputs([])
        st = os.stat("/proc/self/exe")
        inputs.update(
            loader_node=[st.st_dev, st.st_ino, 0o100], start_time=po._start_time()
        )
        fd, digest = _seal("forged", json.dumps(inputs).encode(), 0o400)
        os.closerange(3, fd)
        os.environ[po.ENVIRONMENT] = f"{fd}:{digest}"
        po.consume_entry()
        print(json.dumps({"mode": mode, "result": check()}))
        sys.exit(0)
    po.consume_entry()
    if po.protected_owner() is None:
        po.reexec_protected([])
        print(json.dumps({
            "mode": mode, "result": "entry-unavailable", "why": po._ENTRY_FAILURE
        }))
        sys.exit(3)
    if mode == "positive":
        result = check()
    elif mode == "fork":
        r, w = os.pipe()
        pid = os.fork()
        if pid == 0:
            os.write(w, check().encode()); os._exit(0)
        os.close(w); os.waitpid(pid, 0); result = os.read(r, 64).decode()
    elif mode == "copied":
        po._WITNESS = dataclasses.replace(po._WITNESS)
        result = check()
    elif mode == "thread":
        box = []
        t = threading.Thread(target=lambda: box.append(check())); t.start(); t.join()
        result = box[0]
    print(json.dumps({"mode": mode, "result": result}))
    """
)


@unittest.skipUnless(sys.platform.startswith("linux"), "Linux parent-death signal")
class RunnerCascadeTests(unittest.TestCase):
    """Stopping the outer runner must terminate its protected child (the
    orphaned-case defect): a caller started through ``run_bound_to_parent``
    is SIGKILLed; its bound child must not survive."""

    def test_adopted_child_refuses_instead_of_binding_the_wrong_parent(self):
        from tests.critical.c2_protected_runner import _die_with_parent

        pid = os.fork()
        if pid == 0:  # pragma: no cover - child
            _die_with_parent(os.getppid() + 999_999)()  # not our real parent
            os._exit(0)
        _pid, status = os.waitpid(pid, 0)
        self.assertEqual(os.waitstatus_to_exitcode(status), 125)

    @unittest.skipUnless(_LINUX_ARM, "Linux aarch64 protected owner entry")
    def test_protected_entry_and_its_traced_child_die_with_the_caller(self):
        """The EXACT protected re-exec entry (PDEATHSIG survives the loader
        exec) and a SYNTHETIC traced child under PTRACE_O_EXITKILL (the same
        tracer lifecycle as the provider; NOT the actual CodeGraph provider)
        both die when ONLY the outer caller is killed."""
        directory = Path(tempfile.mkdtemp(prefix="c2-cascade2-"))
        self.addCleanup(shutil.rmtree, directory, True)
        marker = directory / "pids.json"
        owner = directory / "owner.py"
        owner.write_text(
            textwrap.dedent(
                f"""
            import ctypes, json, os, signal, sys, time
            sys.path.insert(0, {_SRC!r})
            from literate_ai import protected_owner as po
            if po.protected_owner() is None:
                po.reexec_protected([]); sys.exit(3)
            libc = ctypes.CDLL(None, use_errno=True)
            libc.ptrace.argtypes = [
                ctypes.c_long, ctypes.c_long, ctypes.c_void_p, ctypes.c_void_p
            ]
            child = os.fork()
            if child == 0:
                libc.ptrace(0, 0, None, None)
                os.kill(os.getpid(), signal.SIGSTOP)
                time.sleep(120)
                os._exit(0)
            os.waitpid(child, 0x40000000)
            # PTRACE_O_EXITKILL
            libc.ptrace(0x4200, child, None, ctypes.c_void_p(0x100000))
            libc.ptrace(7, child, None, None)
            open({str(marker)!r}, "w").write(json.dumps({{
                "owner": os.getpid(), "traced": child,
                "exe": os.readlink("/proc/self/exe")}}))
            time.sleep(120)
            """
            )
        )
        caller = textwrap.dedent(
            f"""
            import sys
            sys.path[:0] = [{str(Path(_SRC).parent)!r}, {_SRC!r}]
            from tests.critical.c2_protected_runner import run_bound_to_parent
            run_bound_to_parent([sys.executable, {str(owner)!r}], timeout=300)
            """
        )
        process = subprocess.Popen(
            [sys.executable, "-c", caller], cwd=Path(_SRC).parent
        )
        self.addCleanup(lambda: process.poll() is None and process.kill())
        import time as _t

        for _ in range(400):
            if marker.exists() and marker.read_text():
                break
            _t.sleep(0.05)
        pids = json.loads(marker.read_text())
        self.assertIn("owner-loader", pids["exe"])  # the real protected re-exec
        process.kill()
        process.wait(timeout=10)
        for pid in (pids["owner"], pids["traced"]):
            for _ in range(100):
                try:
                    os.kill(pid, 0)
                except ProcessLookupError:
                    break
                _t.sleep(0.05)
            with self.assertRaises(ProcessLookupError):
                os.kill(pid, 0)

    def test_child_dies_with_its_stopped_caller(self):
        directory = Path(tempfile.mkdtemp(prefix="c2-cascade-"))
        self.addCleanup(shutil.rmtree, directory, True)
        marker = directory / "child.pid"
        caller = textwrap.dedent(
            f"""
            import sys
            sys.path[:0] = [{str(Path(_SRC).parent)!r}, {_SRC!r}]
            from tests.critical.c2_protected_runner import run_bound_to_parent
            run_bound_to_parent([sys.executable, "-c",
                "import os, time; "
                "open({str(marker)!r}, 'w').write(str(os.getpid())); "
                "time.sleep(120)"],
                timeout=300)
            """
        )
        process = subprocess.Popen(
            [sys.executable, "-c", caller], cwd=Path(_SRC).parent
        )
        self.addCleanup(lambda: process.poll() is None and process.kill())
        for _ in range(200):
            if marker.exists() and marker.read_text():
                break
            process.wait(timeout=0.05) if process.poll() is not None else None
            import time as _t

            _t.sleep(0.05)
        child = int(marker.read_text())
        process.kill()  # stop ONLY the outer caller, by its exact pid
        process.wait(timeout=10)
        import time as _t

        for _ in range(100):
            try:
                os.kill(child, 0)
            except ProcessLookupError:
                break
            _t.sleep(0.05)
        with self.assertRaises(ProcessLookupError):
            os.kill(child, 0)


@unittest.skipUnless(_LINUX_ARM, "Linux aarch64 protected owner entry")
class ProtectedOwnerEntryTests(unittest.TestCase):
    def run_mode(self, mode, interpreter=None):
        directory = Path(tempfile.mkdtemp(prefix="c2-owner-"))
        self.addCleanup(shutil.rmtree, directory, True)
        script = directory / "owner.py"
        script.write_text(_OWNER_SCRIPT)
        done = subprocess.run(
            [interpreter or sys.executable, str(script), _SRC, mode],
            capture_output=True,
            text=True,
            timeout=60,
            cwd=directory,
            env={k: v for k, v in os.environ.items() if k != "LITAI_PROTECTED_OWNER"},
        )
        return json.loads(done.stdout.strip().splitlines()[-1])

    def test_real_protected_reexec_entry_is_accepted(self):
        self.assertEqual(self.run_mode("positive")["result"], "accepted")

    def test_entry_works_with_an_interpreter_that_has_a_runpath(self):
        """Codex native entry replay: the owner's PT_INTERP parse is separate
        from the provider dependency policy (which still refuses RPATH)."""
        from literate_ai.source_intelligence_binding import SHAPE, _elf

        candidates = [
            p
            for p in (os.path.realpath(shutil.which("python3") or ""),)
            if p and os.path.exists(p)
        ]
        with_runpath = []
        for path in candidates:
            try:
                _elf(path)
            except ProjectSourceIntelligenceError as exc:
                self.assertEqual(exc.code, SHAPE)  # provider policy unchanged
                with_runpath.append(path)
        if not with_runpath:
            self.skipTest("no interpreter with RPATH/RUNPATH on this host")
        self.assertEqual(
            self.run_mode("positive", with_runpath[0])["result"], "accepted"
        )

    def test_self_issued_marker_without_exec_is_refused(self):
        self.assertEqual(self.run_mode("forged")["result"], "refused")

    def test_late_dumpable_zero_without_exec_is_refused(self):
        self.assertEqual(self.run_mode("late")["result"], "refused")

    def test_forked_child_cannot_use_the_witness(self):
        self.assertEqual(self.run_mode("fork")["result"], "refused")

    def test_copied_witness_is_refused(self):
        self.assertEqual(self.run_mode("copied")["result"], "refused")

    def test_other_thread_is_refused(self):
        self.assertEqual(self.run_mode("thread")["result"], "refused")


if __name__ == "__main__":  # pragma: no cover
    unittest.main()

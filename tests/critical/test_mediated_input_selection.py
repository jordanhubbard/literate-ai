"""S4d-3b: the zero-child mediated consumer, its strict protocol and the kernel proof.

A REAL mediated producer publishes REAL signed evidence (private key, store and
index) through the unchanged S4c producer. The zero-child consumer then decides
through the unchanged S4c consumer: graph verification, retention, final
currentness. SKIP is reached only through the explicit TEST-only gates; the
production gates MISS (RUN).

The zero-spawn proof runs the complete consumer in a separate process that,
before importing any selection code, verifies it is a single task, sets
NO_NEW_PRIVS and installs a seccomp filter that KILLS clone, clone3, execve and
execveat. Each positive control (raw clone/clone3/execve/execveat, fork,
posix_spawn, subprocess, a thread, the toolchain probe, the mediation canary,
the mediated runner) must work in an unfiltered baseline and die of SIGSYS
after the filter reported ready. Executing classes need the reviewed runtime,
sealed memfds, seccomp and every mediation feature; elsewhere they skip
(Unsupported), never pass.
"""

from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
import tempfile
import textwrap
import time
import unittest
from pathlib import Path
from unittest import mock

from literate_ai.adapters import mediated_input_selection as selection
from literate_ai.adapters import native_mediation as mediation
from literate_ai.adapters.builders import discover_python_toolchain
from literate_ai.adapters.builders import python as python_builder
from literate_ai.adapters.development_evidence import (
    DevelopmentEvidenceUnknown,
    decide_development_evidence,
    produce_development_evidence,
    production_residual_gate,
)
from literate_ai.adapters.roadmap_runtime import select_supported_runtime
from literate_ai.adapters.roadmap_unit import (
    roadmap_bound_unit_consumer_identity,
    roadmap_mediated_profile_target_identity,
    run_bound_roadmap_unit,
)
from literate_ai.adapters.roadmap_unit_bridge import BoundUnitBridge
from literate_ai.application.pinned_test_dispatch import (
    DispatchAction,
    pin_plan_identity,
)
from literate_ai.contracts.roadmap_unit import MEDIATED_CONSUMER_PROFILES
from tests.support.development_evidence_fixtures import (
    BOUND_QUEUE,
    DevelopmentEvidenceInputs,
    bound_project_files,
    bound_project_id,
    write_private,
)

REPOSITORY = Path(__file__).resolve().parents[2]
LINUX = sys.platform == "linux"


def _TEST_GATE(_value):
    """TEST-ONLY gate (residual and key purpose): treats everything as closed."""
    return frozenset()


_STATE: dict[str, object] = {}


def _skip_reason() -> str | None:
    if "skip" not in _STATE:
        reason = None
        if not LINUX or python_builder._startup_archive_sealing() is None:
            reason = "Unsupported: sealed memfds unavailable"
        else:
            toolchain = discover_python_toolchain({}, pinned_command=(sys.executable,))
            _STATE["toolchain"] = toolchain
            if select_supported_runtime(toolchain) is None:
                reason = "Unsupported: the runtime is not a reviewed supported runtime"
            else:
                support = mediation.mediation_support(
                    stage_python=sys.executable, deadline=time.monotonic() + 60
                )
                if not support.supported:
                    reason = f"Unsupported: mediation {support.reason}"
        _STATE["skip"] = reason
    return _STATE["skip"]


# --- Bounded decoding and typed coordinates (no fixture needed) -------------


class BoundedDecodingTests(unittest.TestCase):
    def refused(self, raw, reason, **limits):
        limits.setdefault("maximum_bytes", 1 << 20)
        with self.assertRaises(DevelopmentEvidenceUnknown) as refused:
            selection.bounded_json(raw, **limits)
        self.assertEqual(
            refused.exception.code, f"development_evidence.mediated_selection:{reason}"
        )

    def test_limits_apply_before_any_object_is_built(self) -> None:
        self.assertEqual(
            selection.bounded_json(b'{"a": [1, "x]["]}', maximum_bytes=64),
            {"a": [1, "x]["]},
        )
        self.refused(b"[" * 17 + b"]" * 17, "json_depth")
        self.refused(b"[" + b"0," * 50 + b"0]", "json_nodes", maximum_nodes=40)
        self.refused(b"x" * 65, "json_size", maximum_bytes=64)
        self.refused(b"", "json_size")
        self.refused("{}", "json_size")
        self.refused(b'{"a": 1, "a": 2}', "json_duplicate_key")
        self.refused(b"[NaN]", "json_constant")
        self.refused(b'["unterminated]', "json_shape")
        self.refused(b"]", "json_shape")
        self.refused(b"\xff", "json_invalid")
        with mock.patch.object(
            selection.json, "loads", side_effect=AssertionError("allocated")
        ):
            self.refused(b"[" * 40 + b"]" * 40, "json_depth")

    def test_typed_labels_never_name_a_foreign_path(self) -> None:
        root = Path("/p")
        self.assertEqual(
            selection.data_label_path("roadmap:docs/a.md", root=root, shape="root"),
            root / "docs/a.md",
        )
        self.assertEqual(
            selection.data_label_path("layout:litai", root=root, shape="root"),
            root / "litai",
        )
        for label, shape in (
            ("roadmap:../x", "root"),
            ("roadmap:/etc/passwd", "root"),
            ("roadmap:a/../../b", "root"),
            ("roadmap:a\\b", "root"),
            ("roadmap:", "root"),
            ("roadmap:a//b", "root"),
            ("layout:litai", "contained"),
            ("layout:literate.project.json", "root"),
            ("stdlib:json/__init__.py", "root"),
            ("other:x", "root"),
        ):
            with (
                self.subTest(label=label),
                self.assertRaises(DevelopmentEvidenceUnknown),
            ):
                selection.data_label_path(label, root=root, shape=shape)
        stdlib = Path("/lib/python")
        self.assertEqual(
            selection.stdlib_label_path("stdlib:json/__init__.py", stdlib_dir=stdlib),
            stdlib / "json/__init__.py",
        )
        for label in (
            "stdlib:os/../../etc.py",
            "stdlib:a-b.py",
            "stdlib:x",
            "roadmap:x.py",
            "stdlib:/abs.py",
        ):
            with (
                self.subTest(label=label),
                self.assertRaises(DevelopmentEvidenceUnknown),
            ):
                selection.stdlib_label_path(label, stdlib_dir=stdlib)

    def test_closure_hints_are_shape_and_budget_checked(self) -> None:
        good = {
            "schema": "literate-ai/pinned-input-closure@1",
            "identity": "sha256:" + "0" * 64,
            "file_count": 1,
            "total_bytes": 3,
            "inputs": [
                {
                    "labels": ["roadmap:a"],
                    "content_identity": "sha256:" + "1" * 64,
                    "bytes": 3,
                }
            ],
        }
        selection._closure_hint(good, maximum_files=4, maximum_file=10, total=10)
        cases = {
            "closure_shape": {**good, "extra": 1},
            "closure_empty": {**good, "inputs": []},
            "closure_count": {**good, "inputs": good["inputs"] * 5},
            "closure_bytes": {
                **good,
                "inputs": [
                    {**good["inputs"][0], "bytes": 9},
                    {**good["inputs"][0], "labels": ["roadmap:b"], "bytes": 9},
                ],
            },
            "closure_label": {
                **good,
                "inputs": [good["inputs"][0], {**good["inputs"][0]}],
            },
            "closure_entry": {**good, "inputs": [{**good["inputs"][0], "bytes": 11}]},
        }
        for reason, value in cases.items():
            with (
                self.subTest(reason=reason),
                self.assertRaises(DevelopmentEvidenceUnknown) as refused,
            ):
                selection._closure_hint(
                    value, maximum_files=4, maximum_file=10, total=10
                )
            self.assertEqual(
                refused.exception.code,
                f"development_evidence.mediated_selection:{reason}",
            )


# --- The real signed fixture ------------------------------------------------


class _SignedFixture(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        reason = _skip_reason()
        if reason is not None:
            raise unittest.SkipTest(reason)
        cls.toolchain = _STATE["toolchain"]
        cls.runtime = select_supported_runtime(cls.toolchain)
        cls.temporary = tempfile.TemporaryDirectory()
        base = Path(cls.temporary.name).resolve()
        probe = run_bound_roadmap_unit(
            bound_project_files(base / "probe"), toolchain=cls.toolchain, mediation=True
        )
        section = json.loads(probe.documents["S"])["mediation"]
        cls.consumer = roadmap_bound_unit_consumer_identity(mediation=section)
        cls.target = roadmap_mediated_profile_target_identity(cls.runtime)

    @classmethod
    def tearDownClass(cls) -> None:
        cls.temporary.cleanup()

    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.base = Path(temporary.name).resolve()
        self.inputs = DevelopmentEvidenceInputs(
            self.base,
            workflow=self.consumer,
            target=self.target,
            project_id=bound_project_id(),
        )
        self.root = bound_project_files(self.inputs.project_root)
        self.inputs.write(mediated_profile=MEDIATED_CONSUMER_PROFILES[0].name)
        patcher = self.inputs.patched_user_paths()
        patcher.__enter__()
        self.addCleanup(patcher.__exit__, None, None, None)

    def common(self, **changes):
        arguments = dict(
            project_id=self.inputs.project_id,
            project_root=self.root,
            configuration_path=self.inputs.path,
            residual_gate=_TEST_GATE,
            key_purpose_gate=_TEST_GATE,
        )
        arguments.update(changes)
        return arguments

    def produce(self):
        production = produce_development_evidence(
            run_unit=BoundUnitBridge(
                self.root, toolchain=self.toolchain, mediation=True
            ).run_unit,
            revision=lambda root, deadline: "b" * 40,
            **self.common(),
        )
        self.assertTrue(production.published, production.reason)
        return production

    def observer(self):
        return selection.MediatedInputObserver(
            self.root, configuration_path=self.inputs.path
        )

    def write_hint(self, key, production) -> Path:
        pin = production.documents.pin
        path = selection.selection_hint_path(self.inputs.index_root, key)
        path.parent.mkdir(mode=0o700, exist_ok=True)
        write_private(
            path,
            selection.selection_hint_bytes(key, pin.identity, pin_plan_identity(pin)),
        )
        return path


class ZeroChildConsumerTests(_SignedFixture):
    def test_missing_hint_is_an_honest_run_with_no_documents(self) -> None:
        self.produce()
        observer = self.observer()
        with mock.patch.object(
            selection.MediatedInputSelection,
            "__init__",
            side_effect=AssertionError("documents issued"),
        ):
            decision = decide_development_evidence(observe=observer, **self.common())
        self.assertIs(decision.action, DispatchAction.RUN)
        self.assertIsNone(decision.scheduled)
        self.assertEqual(
            decision.reason, "development_evidence.mediated_selection:hint_missing"
        )
        self.assertIsNotNone(observer.last_key)

    def test_full_signed_tail_reaches_skip_only_under_test_gates(self) -> None:
        production = self.produce()
        observer = self.observer()
        decide_development_evidence(observe=observer, **self.common())
        self.write_hint(observer.last_key, production)
        with (
            mock.patch.object(subprocess, "Popen", side_effect=AssertionError("spawn")),
            mock.patch.object(os, "fork", side_effect=AssertionError("fork")),
        ):
            decision = decide_development_evidence(observe=observer, **self.common())
        self.assertIs(decision.action, DispatchAction.SKIP, decision.reason)
        self.assertEqual(decision.scheduled.pin, production.documents.pin)
        self.assertEqual(decision.scheduled.receipt, production.documents.receipt)
        # The production gates: never a SKIP.
        decision = decide_development_evidence(
            observe=observer, **self.common(residual_gate=production_residual_gate)
        )
        self.assertIs(decision.action, DispatchAction.RUN)

    def test_every_drift_misses(self) -> None:
        production = self.produce()
        observer = self.observer()
        decide_development_evidence(observe=observer, **self.common())
        hint = self.write_hint(observer.last_key, production)
        original = hint.read_bytes()
        cases = {}
        # A changed roadmap coordinate after the producer read it.
        queue = self.root / BOUND_QUEUE
        before = queue.read_bytes()
        queue.write_bytes(before + b"\n")
        cases["data"] = decide_development_evidence(observe=observer, **self.common())
        queue.write_bytes(before)
        # A hint naming another pin, or garbage.
        os.chmod(hint, 0o600)
        hint.write_bytes(
            selection.selection_hint_bytes(
                observer.last_key,
                production.documents.pin.identity,
                production.documents.pin.identity,
            )
        )
        cases["plan"] = decide_development_evidence(observe=observer, **self.common())
        hint.write_bytes(b"{" * 4)
        cases["garbage"] = decide_development_evidence(
            observe=observer, **self.common()
        )
        hint.write_bytes(original)
        # A profile the review never listed.
        self.inputs.write(mediated_profile="unreviewed")
        cases["profile"] = decide_development_evidence(
            observe=observer, **self.common()
        )
        self.inputs.write(mediated_profile=MEDIATED_CONSUMER_PROFILES[0].name)
        for name, decision in cases.items():
            with self.subTest(case=name):
                self.assertIs(decision.action, DispatchAction.RUN, decision.reason)
        self.assertEqual(
            cases["profile"].reason,
            "development_evidence.mediated_selection:profile_unlisted",
        )
        # Drift between selection and the final check: never a SKIP.
        hits = []

        def rewrite(*_args, **_kwargs):
            queue.write_bytes(before + b"#")
            hits.append(1)
            return real(*_args, **_kwargs)

        real = selection.MediatedInputSelection.require_current
        with mock.patch.object(
            selection.MediatedInputSelection, "require_current", rewrite
        ):
            decision = decide_development_evidence(observe=observer, **self.common())
        queue.write_bytes(before)
        self.assertTrue(hits)
        self.assertIs(decision.action, DispatchAction.RUN)
        decision = decide_development_evidence(observe=observer, **self.common())
        self.assertIs(decision.action, DispatchAction.SKIP, decision.reason)


# --- The kernel-enforced zero-spawn proof ------------------------------------

_HARNESS = textwrap.dedent(
    r"""
    import ctypes, json, os, struct, sys
    spec = json.loads(sys.argv[1])
    with open("/proc/self/status") as status:
        threads = [l for l in status.read().splitlines() if l.startswith("Threads:")]
    if threads != ["Threads:\t1"]:
        print("NOT-SINGLE-TASK", threads, flush=True)
        os._exit(3)
    libc = ctypes.CDLL(None, use_errno=True)
    L = ctypes.c_long
    if spec["filter"]:
        # KILL_PROCESS on clone, clone3, execve, execveat; foreign ABI killed.
        program = [
            (0x20, 0, 0, 4), (0x15, 1, 0, 0xC00000B7), (0x06, 0, 0, 0x80000000),
            (0x20, 0, 0, 0),
            (0x15, 4, 0, 220), (0x15, 3, 0, 435), (0x15, 2, 0, 221), (0x15, 1, 0, 281),
            (0x06, 0, 0, 0x7FFF0000), (0x06, 0, 0, 0x80000000),
        ]
        raw = b"".join(struct.pack("<HBBI", *item) for item in program)
        buffer = ctypes.create_string_buffer(raw, len(raw))
        class P(ctypes.Structure):
            _fields_ = [("len", ctypes.c_ushort), ("filter", ctypes.c_void_p)]
        fp = P(len(program), ctypes.addressof(buffer))
        if libc.prctl(L(38), L(1), L(0), L(0), L(0)) != 0:
            print("NO-NEW-PRIVS-UNAVAILABLE", flush=True)
            os._exit(4)
        if libc.syscall(L(277), L(1), L(0), ctypes.byref(fp)) != 0:
            print("SECCOMP-UNAVAILABLE", flush=True)
            os._exit(4)
        print("FILTER-READY", flush=True)
    else:
        print("NO-FILTER", flush=True)
    sys.path[:0] = spec["path"]
    os.environ.update(spec["environment"])
    action = spec["action"]

    def reap(pid):
        _, status = os.waitpid(pid, 0)
        return os.waitstatus_to_exitcode(status) == 0

    if action == "raw-clone":
        pid = libc.syscall(L(220), L(17), L(0), L(0), L(0), L(0))
        if pid == 0:
            os._exit(0)
        ok = pid > 0 and reap(pid)
    elif action == "raw-clone3":
        args = struct.pack("<8Q", 0, 0, 0, 0, 17, 0, 0, 0)
        block = ctypes.create_string_buffer(args, len(args))
        pid = libc.syscall(L(435), block, L(len(args)))
        if pid == 0:
            os._exit(0)
        ok = pid > 0 and reap(pid)
    elif action in ("raw-execve", "raw-execveat"):
        path = ctypes.c_char_p(b"/bin/true")
        argv = (ctypes.c_char_p * 2)(b"true", None)
        envp = (ctypes.c_char_p * 1)(None)
        if action == "raw-execve":
            libc.syscall(L(221), path, argv, envp)
        else:
            libc.syscall(L(281), L(-100), path, argv, envp, L(0))
        ok = False
    elif action == "fork":
        pid = os.fork()
        if pid == 0:
            os._exit(0)
        ok = reap(pid)
    elif action == "posix-spawn":
        ok = reap(os.posix_spawn("/bin/true", ["true"], {}))
    elif action == "subprocess":
        import subprocess
        ok = subprocess.run(["/bin/true"]).returncode == 0
    elif action == "thread":
        import threading
        done = []
        worker = threading.Thread(target=lambda: done.append(1))
        worker.start()
        worker.join()
        ok = done == [1]
    elif action == "toolchain-probe":
        from literate_ai.adapters.builders import discover_python_toolchain
        ok = discover_python_toolchain({}, pinned_command=(spec["python"],)) is not None
    elif action == "canary":
        import time
        from literate_ai.adapters import native_mediation as m
        # The canary launcher itself: mediation_support would refuse first in
        # an already filtered process, before attempting any spawn.
        ok = m._run_canary(spec["python"], time.monotonic() + 60) is None
    elif action == "mediated-runner":
        from literate_ai.adapters.builders import discover_python_toolchain
        from literate_ai.adapters.roadmap_unit import run_bound_roadmap_unit
        toolchain = discover_python_toolchain({}, pinned_command=(spec["python"],))
        ok = run_bound_roadmap_unit(spec["root"], toolchain=toolchain,
                                    mediation=True).pin_identity is not None
    elif action == "consumer":
        from unittest import mock
        from literate_ai.adapters import development_evidence_configuration as c
        from literate_ai.adapters.development_evidence import (
            decide_development_evidence, production_residual_gate)
        from literate_ai.adapters.mediated_input_selection import MediatedInputObserver
        from literate_ai.adapters.user_paths import UserPaths
        gate = (lambda _v: frozenset())
        residual = production_residual_gate if spec["gates"] == "production" else gate
        paths = UserPaths(spec["config_root"], spec["state_root"])
        with mock.patch.object(c, "resolve_user_paths", return_value=paths):
            decision = decide_development_evidence(
                project_id=spec["project_id"], project_root=spec["root"],
                configuration_path=spec["configuration"],
                observe=MediatedInputObserver(spec["root"],
                                              configuration_path=spec["configuration"]),
                residual_gate=residual, key_purpose_gate=gate)
        print("DECISION", decision.action.value, decision.reason, flush=True)
        ok = True
    else:
        print("UNKNOWN-ACTION", flush=True)
        os._exit(5)
    print("OK" if ok else "FAILED", flush=True)
    os._exit(0 if ok else 6)
    """
)

_CONTROLS = (
    "raw-clone",
    "raw-clone3",
    "raw-execve",
    "raw-execveat",
    "fork",
    "posix-spawn",
    "subprocess",
    "thread",
    "toolchain-probe",
    "canary",
    "mediated-runner",
)


class KernelZeroSpawnProofTests(_SignedFixture):
    def harness(self, action: str, *, filtered: bool, **extra):
        spec = {
            "filter": filtered,
            "action": action,
            "path": [str(REPOSITORY), *[item for item in sys.path if item]],
            "environment": {
                "TMPDIR": os.environ.get("TMPDIR", tempfile.gettempdir()),
                "HOME": os.environ.get("HOME", "/"),
            },
            "python": sys.executable,
            "root": str(self.root),
            "project_id": self.inputs.project_id,
            "configuration": str(self.inputs.path),
            "config_root": str(self.inputs.config_root),
            "state_root": str(self.inputs.state_root),
            **extra,
        }
        return subprocess.run(
            [sys.executable, "-I", "-S", "-c", _HARNESS, json.dumps(spec)],
            capture_output=True,
            text=True,
            timeout=600,
        )

    def require_filter(self) -> None:
        probe = self.harness("thread", filtered=True)
        if "SECCOMP-UNAVAILABLE" in probe.stdout or "NO-NEW-PRIVS" in probe.stdout:
            self.skipTest("Unsupported: seccomp filter unavailable")

    def test_each_control_works_unfiltered_and_dies_of_sigsys_filtered(self) -> None:
        self.require_filter()
        for action in _CONTROLS:
            with self.subTest(action=action, filtered=False):
                baseline = self.harness(action, filtered=False)
                if action.startswith("raw-exec"):
                    # A successful exec replaces the harness with /bin/true.
                    self.assertEqual(baseline.returncode, 0, baseline.stderr)
                    self.assertNotIn("FAILED", baseline.stdout)
                else:
                    self.assertEqual(
                        (baseline.returncode, baseline.stdout.split()[-1]),
                        (0, "OK"),
                        baseline.stdout + baseline.stderr,
                    )
            with self.subTest(action=action, filtered=True):
                blocked = self.harness(action, filtered=True)
                self.assertEqual(blocked.stdout.splitlines()[0], "FILTER-READY")
                self.assertEqual(
                    blocked.returncode,
                    -signal.SIGSYS,
                    blocked.stdout + blocked.stderr[-2000:],
                )
                self.assertNotIn("OK", blocked.stdout.split())
                self.assertNotIn("DECISION", blocked.stdout)

    def test_full_signed_consumer_completes_under_the_filter(self) -> None:
        self.require_filter()
        production = self.produce()
        observer = self.observer()
        decide_development_evidence(observe=observer, **self.common())
        self.write_hint(observer.last_key, production)
        hit = self.harness("consumer", filtered=True, gates="test")
        self.assertEqual(hit.returncode, 0, hit.stdout + hit.stderr[-3000:])
        lines = hit.stdout.splitlines()
        self.assertEqual(lines[0], "FILTER-READY")
        self.assertIn("DECISION skip None", lines)
        miss = self.harness("consumer", filtered=True, gates="production")
        self.assertEqual(miss.returncode, 0, miss.stdout + miss.stderr[-3000:])
        self.assertTrue(
            any(line.startswith("DECISION run") for line in miss.stdout.splitlines()),
            miss.stdout,
        )


if __name__ == "__main__":
    unittest.main()

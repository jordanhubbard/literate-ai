"""Native Cargo custody decisions: direct, private namespace, or loud refusal."""

from __future__ import annotations

import errno
import io
import json
import stat
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from literate_ai.parallel_unittest_cargo_custody import (
    ALIAS_PARENT_ENVIRONMENT,
    NativeCargoCustodyError,
    NativeCargoCustodyPolicy,
    cargo_configuration_ancestors,
    declares_native_cargo,
    prepare_native_cargo_custody,
)
from literate_ai.parallel_unittests import module_groups


def _clean_parent() -> Path | None:
    """A real temporary parent with no Cargo configuration ancestor, if any."""
    for candidate in (Path("/tmp"), Path(tempfile.gettempdir())):
        try:
            candidate = candidate.resolve(strict=True)
        except OSError:
            continue
        if candidate.is_dir() and not cargo_configuration_ancestors(candidate):
            return candidate
    return None


class NativeCargoCustodyDecisionTests(unittest.TestCase):
    def setUp(self):
        parent = _clean_parent()
        if parent is None:
            self.skipTest("no configuration-free temporary parent on this host")
        temporary = tempfile.TemporaryDirectory(prefix="cargo custody ", dir=parent)
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()

    def backing(self, *parts: str) -> Path:
        path = self.root.joinpath(*parts, "litai-pt-probe")
        path.mkdir(parents=True)
        return path

    def hostile(self, name: str = "config.toml") -> Path:
        (self.root / "operator/.cargo").mkdir(parents=True, exist_ok=True)
        (self.root / "operator/.cargo" / name).write_text(
            '[build]\nrustc-wrapper="ambient"\n'
        )
        return self.root / "operator/.cargo" / name

    def test_clean_root_runs_direct_without_namespace_or_storage_policy(self):
        backing = self.backing("clean")
        custody = prepare_native_cargo_custody(
            backing,
            environment={},
            policy=NativeCargoCustodyPolicy(
                resolve_tool=lambda name: self.fail("no namespace tool is needed"),
                platform="darwin",
            ),
        )
        self.assertEqual(custody.mode, "direct")
        self.assertIsNone(custody.alias)
        self.assertEqual(custody.environment(), {})
        argv = ["python", "-m", "worker"]
        self.assertEqual(custody.command(argv, cwd=self.root), argv)

    def test_ambient_ancestor_without_bwrap_refuses_loudly_naming_the_file(self):
        for name in ("config.toml", "config"):
            with self.subTest(name=name):
                configuration = self.hostile(name)
                backing = self.backing("operator", name)
                with self.assertRaises(NativeCargoCustodyError) as refused:
                    prepare_native_cargo_custody(
                        backing,
                        environment={},
                        policy=NativeCargoCustodyPolicy(
                            alias_parent=self.root,
                            resolve_tool=lambda name: None,
                            platform="linux",
                        ),
                    )
                message = str(refused.exception)
                self.assertIn("native-cargo-custody.namespace-unavailable", message)
                self.assertIn(str(configuration), message)
                # No alias, no fallback root was created.
                self.assertEqual(
                    sorted(p.name for p in self.root.iterdir()), ["operator"]
                )
                configuration.unlink()

    def test_dangling_ancestor_link_is_still_ambient(self):
        (self.root / "linked/.cargo").mkdir(parents=True)
        (self.root / "linked/.cargo/config.toml").symlink_to(self.root / "missing")
        with self.assertRaises(NativeCargoCustodyError):
            prepare_native_cargo_custody(
                self.backing("linked"),
                environment={},
                policy=NativeCargoCustodyPolicy(
                    resolve_tool=lambda name: None, platform="linux"
                ),
            )

    def test_platform_without_private_namespace_refuses_ambient_ancestor(self):
        self.hostile()
        with self.assertRaises(NativeCargoCustodyError) as refused:
            prepare_native_cargo_custody(
                self.backing("operator"),
                environment={},
                policy=NativeCargoCustodyPolicy(
                    resolve_tool=lambda name: "/usr/bin/bwrap", platform="darwin"
                ),
            )
        self.assertIn("namespace-unavailable", str(refused.exception))

    def test_alias_parent_with_ambient_configuration_is_refused(self):
        self.hostile()
        alias_parent = self.root / "operator/aliases"
        alias_parent.mkdir()
        before = sorted(alias_parent.iterdir())
        with self.assertRaises(NativeCargoCustodyError) as refused:
            prepare_native_cargo_custody(
                self.backing("operator"),
                environment={ALIAS_PARENT_ENVIRONMENT: str(alias_parent)},
                policy=NativeCargoCustodyPolicy(
                    resolve_tool=lambda name: "/usr/bin/bwrap", platform="linux"
                ),
            )
        self.assertIn("alias-parent-ambient", str(refused.exception))
        self.assertEqual(sorted(alias_parent.iterdir()), before)

    def test_relative_alias_parent_is_refused(self):
        self.hostile()
        with self.assertRaises(NativeCargoCustodyError):
            prepare_native_cargo_custody(
                self.backing("operator"),
                environment={ALIAS_PARENT_ENVIRONMENT: "relative"},
                policy=NativeCargoCustodyPolicy(
                    resolve_tool=lambda name: "/usr/bin/bwrap", platform="linux"
                ),
            )

    def test_failed_namespace_probe_refuses_and_removes_its_alias(self):
        self.hostile()
        aliases = self.root / "aliases"
        aliases.mkdir()
        tool = self.root / "broken-bwrap"
        tool.write_text("#!/bin/sh\necho 'no user namespaces' >&2\nexit 1\n")
        tool.chmod(0o700)
        with self.assertRaises(NativeCargoCustodyError) as refused:
            prepare_native_cargo_custody(
                self.backing("operator"),
                environment={},
                policy=NativeCargoCustodyPolicy(
                    alias_parent=aliases,
                    resolve_tool=lambda name: str(tool),
                    platform="linux",
                ),
            )
        self.assertIn("namespace-unavailable", str(refused.exception))
        self.assertIn("no user namespaces", str(refused.exception))
        self.assertEqual(list(aliases.iterdir()), [])

    @unittest.skipUnless(sys.platform.startswith("linux"), "Linux namespace route")
    def test_namespace_alias_is_private_named_mapped_and_released(self):
        self.hostile()
        aliases = self.root / "aliases"
        aliases.mkdir()
        tool = self.root / "accepting-bwrap"
        tool.write_text("#!/bin/sh\nexit 0\n")
        tool.chmod(0o700)
        backing = self.backing("operator")
        custody = prepare_native_cargo_custody(
            backing,
            environment={},
            policy=NativeCargoCustodyPolicy(
                alias_parent=aliases,
                resolve_tool=lambda name: str(tool),
                platform="linux",
            ),
        )
        self.addCleanup(custody.release)
        self.assertEqual(custody.mode, "namespace")
        self.assertEqual(custody.alias, aliases / "litai-nc-probe")
        self.assertEqual(stat.S_IMODE(custody.alias.stat().st_mode), 0o700)
        self.assertEqual(
            custody.environment()["LITAI_TEST_NATIVE_CARGO_BACKING"], str(backing)
        )
        command = custody.command(["worker"], cwd=self.root)
        self.assertEqual(command[0], str(tool))
        self.assertIn("--die-with-parent", command)
        self.assertNotIn("--unshare-pid", command)
        self.assertNotIn("--new-session", command)
        bind = command.index("--bind")
        self.assertEqual(
            command[bind + 1 : bind + 3], [str(backing), str(custody.alias)]
        )
        self.assertEqual(command[-2:], ["--", "worker"])
        inner = str(custody.alias / "tmp/x")
        self.assertEqual(custody.backing_path(inner), str(backing / "tmp/x"))
        self.assertEqual(custody.backing_path("/elsewhere"), "/elsewhere")
        (backing / "tmp").mkdir()
        (backing / "tmp/x").write_bytes(b"12345")
        footprint = custody.measure()
        self.assertEqual(footprint["files"], 1)
        self.assertEqual(footprint["apparent_bytes"], 5)
        self.assertFalse(footprint["truncated"])
        (backing / "tmp/x").unlink()
        custody.measure()
        self.assertEqual(custody.peak["files"], 1)
        self.assertEqual(custody.footprint["files"], 0)
        self.assertEqual(custody.samples, 2)
        # A stopped pass is discarded; a time-bounded pass is a marked lower bound.
        stop = threading.Event()
        stop.set()
        self.assertIsNone(custody.measure(stop=stop))
        self.assertEqual(custody.samples, 2)
        ticks = iter(range(100))
        bounded = custody.measure(budget=0.5, clock=lambda: next(ticks))
        self.assertTrue(bounded["truncated"])
        self.assertEqual(bounded["truncated_by"], "time")
        (backing / "tmp/x").write_bytes(b"12345")
        custody.release()
        self.assertFalse(custody.alias.exists())
        self.assertTrue((backing / "tmp/x").exists())

    @unittest.skipUnless(sys.platform.startswith("linux"), "Linux namespace route")
    def test_alias_written_outside_the_namespace_is_kept_and_reported(self):
        self.hostile()
        aliases = self.root / "aliases"
        aliases.mkdir()
        tool = self.root / "accepting-bwrap"
        tool.write_text("#!/bin/sh\nexit 0\n")
        tool.chmod(0o700)
        custody = prepare_native_cargo_custody(
            self.backing("operator"),
            environment={},
            policy=NativeCargoCustodyPolicy(
                alias_parent=aliases,
                resolve_tool=lambda name: str(tool),
                platform="linux",
            ),
        )
        (custody.alias / "leaked").write_bytes(b"root disk")
        with self.assertRaises(NativeCargoCustodyError) as refused:
            custody.release()
        self.assertIn("alias-not-empty", str(refused.exception))
        self.assertTrue((custody.alias / "leaked").exists())
        (custody.alias / "leaked").unlink()
        custody.release()

    def test_module_flag_is_explicit_true_only(self):
        module = type(sys)("probe_module")
        self.assertFalse(declares_native_cargo(module))
        module.LITAI_TEST_NATIVE_CARGO = 1
        self.assertFalse(declares_native_cargo(module))
        module.LITAI_TEST_NATIVE_CARGO = True
        self.assertTrue(declares_native_cargo(module))

    def test_module_groups_carry_the_flag(self):
        module = type(sys)("native_cargo_probe_module")
        module.LITAI_TEST_NATIVE_CARGO = True
        sys.modules[module.__name__] = module
        self.addCleanup(sys.modules.pop, module.__name__)

        class Probe(unittest.TestCase):
            def test_a(self):
                pass

        Probe.__module__ = module.__name__
        Probe.__qualname__ = "Probe"
        case = Probe("test_a")
        (group,) = module_groups([case])
        self.assertTrue(group.native_cargo)
        self.assertFalse(group.serial)


def _spawn_failure(failure):
    """A runner-only subprocess view whose Popen fails; probes stay real."""
    import subprocess
    from types import SimpleNamespace

    def popen(*args, **kwargs):
        if callable(failure):
            failure()
        raise failure

    return SimpleNamespace(
        Popen=popen,
        DEVNULL=subprocess.DEVNULL,
        STDOUT=subprocess.STDOUT,
        TimeoutExpired=subprocess.TimeoutExpired,
    )


class _Timing:
    origin = 0

    def emit(self, *args, **kwargs):
        pass


@unittest.skipUnless(sys.platform.startswith("linux"), "Linux namespace route")
class NativeCargoStartUnwindTests(unittest.TestCase):
    """Every post-acquisition setup failure releases custody and keeps errno."""

    def setUp(self):
        parent = _clean_parent()
        if parent is None:
            self.skipTest("no configuration-free temporary parent on this host")
        temporary = tempfile.TemporaryDirectory(prefix="cargo unwind ", dir=parent)
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        (self.root / "operator/.cargo").mkdir(parents=True)
        (self.root / "operator/.cargo/config.toml").write_text("[build]\n")
        self.backings = self.root / "operator/tmp"
        self.backings.mkdir()
        self.aliases = self.root / "aliases"
        self.aliases.mkdir()
        tool = self.root / "accepting-bwrap"
        tool.write_text("#!/bin/sh\nexit 0\n")
        tool.chmod(0o700)
        self.policy = NativeCargoCustodyPolicy(
            alias_parent=self.aliases,
            resolve_tool=lambda name: str(tool),
            platform="linux",
        )
        module = type(sys)("native_cargo_unwind_probe")
        module.LITAI_TEST_NATIVE_CARGO = True
        sys.modules[module.__name__] = module
        self.addCleanup(sys.modules.pop, module.__name__)

        class Probe(unittest.TestCase):
            def test_a(self):
                pass

        Probe.__module__ = module.__name__
        Probe.__qualname__ = "Probe"
        self.case = Probe("test_a")

    def suite(self):
        from literate_ai.parallel_unittests import ParallelSuite

        suite = ParallelSuite(
            [self.case],
            root=self.root,
            directory=self.root / "workers",
            workers=1,
            stream=io.StringIO(),
            verbosity=0,
            outcome=lambda *a: None,
            invalidate=lambda *a: None,
            cargo_custody=self.policy,
        )
        suite.timing = _Timing()
        return suite

    def test_each_setup_step_failure_unwinds_custody_with_original_errno(self):
        import literate_ai.parallel_unittests as runner
        from literate_ai.adapters._processes import ProcessTreeOwnership
        from literate_ai.parallel_unittest_cargo_custody import NativeCargoCustody

        def enospc(*args, **kwargs):
            raise OSError(errno.ENOSPC, "injected: no space left on device")

        original_mkdir = Path.mkdir
        original_write = Path.write_text
        original_open = Path.open

        def scratch_mkdir(path, *args, **kwargs):
            if path.parent.name.startswith("litai-pt-"):
                enospc()
            return original_mkdir(path, *args, **kwargs)

        def named(original, name):
            def replacement(path, *args, **kwargs):
                if path.name == name:
                    enospc()
                return original(path, *args, **kwargs)

            return replacement

        steps = {
            "custody-record": patch.object(
                Path, "write_text", named(original_write, "native-cargo-custody.json")
            ),
            "scratch-subdirectory": patch.object(Path, "mkdir", scratch_mkdir),
            "request": patch.object(
                Path, "write_text", named(original_write, "request.json")
            ),
            "ownership": patch.object(runner, "create_process_tree_ownership", enospc),
            "log": patch.object(Path, "open", named(original_open, "output.log")),
            "spawn": patch.object(runner, "subprocess", _spawn_failure(enospc)),
            "bind": patch.object(ProcessTreeOwnership, "bind", enospc),
            "sampler": patch.object(NativeCargoCustody, "start_sampler", enospc),
        }
        for step, injection in steps.items():
            with self.subTest(step=step):
                acquired = []
                original_prepare = runner.prepare_native_cargo_custody

                def prepare(
                    *args, _acquired=acquired, _original=original_prepare, **kwargs
                ):
                    custody = _original(*args, **kwargs)
                    _acquired.append(custody)
                    return custody

                with (
                    patch.object(tempfile, "tempdir", str(self.backings)),
                    patch.object(runner, "prepare_native_cargo_custody", prepare),
                    injection,
                ):
                    suite = self.suite()
                    with self.assertRaises(OSError) as raised:
                        suite._start(suite.pending[0])
                self.assertEqual(raised.exception.errno, errno.ENOSPC)
                (custody,) = acquired
                self.assertTrue(custody.released)
                self.assertFalse(custody.alias.exists())
                self.assertFalse(custody.backing.exists())
                self.assertEqual(list(self.aliases.iterdir()), [])
                self.assertEqual(list(self.backings.iterdir()), [])

    def test_unwind_attempts_every_release_when_one_fails(self):
        import literate_ai.parallel_unittests as runner
        from literate_ai.parallel_unittest_cargo_custody import NativeCargoCustody

        acquired = []
        original_prepare = runner.prepare_native_cargo_custody

        def prepare(*args, **kwargs):
            custody = original_prepare(*args, **kwargs)
            acquired.append(custody)
            return custody

        def failing_stop(self, *, timeout):
            raise RuntimeError("secondary failure")

        with (
            patch.object(tempfile, "tempdir", str(self.backings)),
            patch.object(runner, "prepare_native_cargo_custody", prepare),
            patch.object(
                runner,
                "subprocess",
                _spawn_failure(OSError(errno.ENOSPC, "injected")),
            ),
            patch.object(NativeCargoCustody, "stop_sampler", failing_stop),
        ):
            suite = self.suite()
            with self.assertRaises(OSError) as raised:
                suite._start(suite.pending[0])
        self.assertEqual(raised.exception.errno, errno.ENOSPC)
        self.assertTrue(acquired[0].released)
        self.assertEqual(list(self.backings.iterdir()), [])


class NativeCargoCloseNeverCensusesTests(unittest.TestCase):
    """Closing custody must not block on filesystem reads in the scheduler."""

    def test_close_with_blocking_scandir_is_wall_bounded_and_honest(self):
        import literate_ai.parallel_unittest_cargo_custody as custody_module
        from literate_ai.parallel_unittest_cargo_custody import (
            SAMPLER_JOIN_SECONDS,
            NativeCargoCustody,
        )
        from literate_ai.parallel_unittests import ParallelSuite

        temporary = tempfile.TemporaryDirectory(prefix="cargo close ")
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name)
        backing = root / "litai-pt-close"
        backing.mkdir()
        (root / "worker").mkdir()
        entered = threading.Event()
        unblock = threading.Event()
        self.addCleanup(unblock.set)
        calls = []

        def blocking_scandir(path):
            calls.append(threading.current_thread().name)
            entered.set()
            unblock.wait()  # blocks until the test ends; never a timed sleep
            raise OSError("unblocked at test end")

        with patch.object(custody_module, "_scandir", blocking_scandir):
            custody = NativeCargoCustody("direct", backing, backing.stat().st_dev, ())
            custody.start_sampler()
            self.assertTrue(entered.wait(30), "sampler never started its census")
            worker = SimpleNamespace(custody=custody, root=root / "worker")
            stream = io.StringIO()
            suite = SimpleNamespace(stream=stream)
            closer = threading.Thread(
                target=ParallelSuite._close_custody,
                args=(suite, worker),
                kwargs={"retain_scratch": False},
            )
            started = time.monotonic()
            closer.start()
            closer.join(SAMPLER_JOIN_SECONDS + 10)
            self.assertFalse(closer.is_alive(), "close blocked on a census")
            self.assertLess(time.monotonic() - started, SAMPLER_JOIN_SECONDS + 5)
        # Only the owned sampler thread ever read the tree; the close did not.
        self.assertEqual(set(calls), {"litai-native-cargo-census"})
        record = json.loads((root / "worker/native-cargo-custody.json").read_text())
        self.assertTrue(record["sampler_abandoned"])
        self.assertEqual(record["footprint_basis"], "sampled-lower-bound")
        self.assertEqual(record["footprint_samples"], 0)
        self.assertEqual(record["footprint"], {})
        self.assertIn("sampled lower bound", stream.getvalue())

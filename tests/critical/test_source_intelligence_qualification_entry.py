"""The TEST-ONLY native-qualification entry is unreachable from production.

ADR 0082's x86_64 plan requires the native cells to execute BEFORE the
release flag flips. ``source_intelligence_arch.QualificationGrant`` is that
explicit, test-only capability. These controls show that the CURRENT
``literate_ai`` package does not construct, pass or enable it, and that the
release flags stay False.

SCOPE OF THE AST CHECKS: they are LEXICAL checks over this package's source
only. They prove nothing about arbitrary external Python callers (any code that
imports the module can construct a grant); the protection is that no production
entry (``run_provider``, the step, planning, the CLI process entry) accepts one.
"""

from __future__ import annotations

import ast
import copy
import inspect
import pickle
import unittest
from pathlib import Path
from unittest import mock

from literate_ai import protected_owner as po
from literate_ai import source_intelligence_arch as arch
from literate_ai import source_intelligence_broker as sb
from literate_ai.project_source_index import ProjectSourceIntelligenceError

PACKAGE = Path(arch.__file__).resolve().parent
UNAVAILABLE = "project.source_intelligence_confinement_unavailable"


def _modules():
    for path in sorted(PACKAGE.rglob("*.py")):
        yield path, ast.parse(path.read_text(encoding="utf-8"), filename=str(path))


class ProductionNeverReachesTheGrantTests(unittest.TestCase):
    def test_no_production_module_names_or_constructs_the_grant(self):
        offenders = []
        for path, tree in _modules():
            for node in ast.walk(tree):
                named = (
                    (isinstance(node, ast.Name) and node.id == "QualificationGrant")
                    or (
                        isinstance(node, ast.Attribute)
                        and node.attr == "QualificationGrant"
                    )
                    or (
                        isinstance(node, ast.alias)
                        and node.name == "QualificationGrant"
                    )
                )
                if named and path.name != "source_intelligence_arch.py":
                    offenders.append(f"{path.relative_to(PACKAGE)}:{node.lineno}")
        self.assertEqual(offenders, [])
        # Inside the arch module the class is defined and only TYPE-CHECKED
        # (``admits``); it is never called there.
        tree = ast.parse(Path(arch.__file__).read_text(encoding="utf-8"))
        calls = [
            node.lineno
            for node in ast.walk(tree)
            if isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id == "QualificationGrant"
        ]
        self.assertEqual(calls, [])

    def test_no_production_call_passes_a_qualification_keyword(self):
        offenders = []
        for path, tree in _modules():
            for node in ast.walk(tree):
                if isinstance(node, ast.Call):
                    for keyword in node.keywords:
                        if keyword.arg == "qualification_grant":
                            # Only the plumbing of the SAME parameter through
                            # the low-level gate is allowed (a Name equal to
                            # the receiving function's own parameter).
                            if not (
                                isinstance(keyword.value, ast.Name)
                                and keyword.value.id == "qualification_grant"
                            ):
                                offenders.append(
                                    f"{path.relative_to(PACKAGE)}:{node.lineno}"
                                )
        self.assertEqual(offenders, [])

    def test_the_parameter_is_plumbed_only_through_the_named_low_level_gates(self):
        allowed = {
            ("source_intelligence_broker.py", "support_facts"),
            ("source_intelligence_broker.py", "require_support"),
            ("source_intelligence_broker.py", "__init__"),  # Broker
            ("protected_owner.py", "reexec_protected"),
            ("source_intelligence_arch.py", "admits"),
        }
        found = set()
        for path, tree in _modules():
            for node in ast.walk(tree):
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    names = [a.arg for a in node.args.args + node.args.kwonlyargs]
                    if "qualification_grant" in names:
                        found.add((path.name, node.name))
        self.assertEqual(found, allowed)

    def test_production_entries_take_no_grant(self):
        from literate_ai.adapters import project_layout_source_intelligence_step as step

        entries = [
            sb.run_provider,
            sb.require_qualified_profile,
            po.enter_from_process_entry,
            po.consume_entry,
        ]
        entries += [
            item
            for _name, item in inspect.getmembers(step, inspect.isfunction)
            if item.__module__ == step.__name__
        ]
        for entry in entries:
            self.assertNotIn(
                "qualification_grant",
                inspect.signature(entry).parameters,
                entry.__qualname__,
            )

    def test_no_environment_variable_enables_it(self):
        # No environment lookup in the package is keyed by a qualification
        # name (``os.environ[...]``, ``os.environ.get(...)``, ``os.getenv``).
        offenders = []
        for path, tree in _modules():
            for node in ast.walk(tree):
                keys = []
                if (
                    isinstance(node, ast.Subscript)
                    and isinstance(node.value, ast.Attribute)
                    and node.value.attr == "environ"
                ):
                    keys.append(node.slice)
                if (
                    isinstance(node, ast.Call)
                    and isinstance(node.func, ast.Attribute)
                    and node.func.attr in ("get", "getenv", "pop")
                ):
                    if node.func.attr == "getenv" or (
                        isinstance(node.func.value, ast.Attribute)
                        and node.func.value.attr == "environ"
                    ):
                        keys.extend(node.args[:1])
                for key in keys:
                    if (
                        isinstance(key, ast.Constant)
                        and isinstance(key.value, str)
                        and "QUALIF" in key.value.upper()
                    ):
                        offenders.append(f"{path.relative_to(PACKAGE)}:{node.lineno}")
        self.assertEqual(offenders, [])

    def test_the_release_flags_stay_false(self):
        self.assertFalse(arch.X86_64.qualified)
        self.assertTrue(arch.AARCH64.qualified)
        self.assertEqual(sb.SUPPORTED_ARCHITECTURES, ("aarch64",))
        self.assertEqual(po.SUPPORTED_ARCHITECTURES, ("aarch64",))
        grant = arch.QualificationGrant(
            arch.X86_64, purpose="native-qualification:unit"
        )
        self.assertTrue(arch.admits(arch.X86_64, grant))
        self.assertFalse(arch.X86_64.qualified)  # a grant never flips the profile
        self.assertEqual(sb.SUPPORTED_ARCHITECTURES, ("aarch64",))


class GrantShapeTests(unittest.TestCase):
    def test_a_grant_names_one_registered_unqualified_profile_with_a_purpose(self):
        with self.assertRaises(ValueError):
            arch.QualificationGrant(arch.AARCH64, purpose="native-qualification:x")
        with self.assertRaises(ValueError):
            arch.QualificationGrant(arch.X86_64, purpose="production")
        import dataclasses

        lookalike = dataclasses.replace(arch.X86_64)
        with self.assertRaises(ValueError):
            arch.QualificationGrant(lookalike, purpose="native-qualification:x")

    def test_forged_copied_or_duck_typed_grants_are_never_admitted(self):
        grant = arch.QualificationGrant(
            arch.X86_64, purpose="native-qualification:unit"
        )
        forged = object.__new__(arch.QualificationGrant)
        self.assertFalse(arch.admits(arch.X86_64, forged))

        class Duck:
            profile = arch.X86_64
            purpose = "native-qualification:duck"

        self.assertFalse(arch.admits(arch.X86_64, Duck()))
        for operation in (copy.copy, copy.deepcopy, pickle.dumps):
            with self.assertRaises(TypeError):
                operation(grant)
        with self.assertRaises(AttributeError):
            grant.profile = arch.AARCH64
        self.assertFalse(arch.admits(None, grant))

    def test_a_grant_admits_only_its_own_profile(self):
        grant = arch.QualificationGrant(
            arch.X86_64, purpose="native-qualification:unit"
        )
        self.assertTrue(arch.admits(arch.X86_64, grant))
        self.assertTrue(arch.admits(arch.AARCH64, None))  # qualified needs none
        self.assertFalse(arch.admits(arch.X86_64, None))


class GatesStillRefuseWithoutTheGrantTests(unittest.TestCase):
    def test_launch_refuses_an_unqualified_profile_without_a_grant(self):
        broker = sb.Broker.__new__(sb.Broker)
        broker.arch = arch.X86_64
        broker.deadline = sb.Deadline(30)
        with self.assertRaises(ProjectSourceIntelligenceError) as caught:
            sb.Broker.launch(broker)
        self.assertEqual(caught.exception.code, UNAVAILABLE)

    def test_launch_refuses_a_grant_off_its_own_host(self):
        broker = sb.Broker.__new__(sb.Broker)
        broker.arch = arch.X86_64
        broker._qualification = arch.QualificationGrant(
            arch.X86_64, purpose="native-qualification:unit"
        )
        broker.deadline = sb.Deadline(30)
        with mock.patch.object(sb, "profile_for", return_value=arch.AARCH64):
            with self.assertRaises(ProjectSourceIntelligenceError) as caught:
                sb.Broker.launch(broker)
        self.assertEqual(caught.exception.code, UNAVAILABLE)

    def test_require_support_refuses_x86_64_without_a_grant_before_any_probe(self):
        with (
            mock.patch.object(sb.platform, "machine", return_value="x86_64"),
            mock.patch.object(sb.sys, "platform", "linux"),
            mock.patch.object(sb.os, "fork", side_effect=AssertionError("probe ran")),
        ):
            with self.assertRaises(ProjectSourceIntelligenceError) as caught:
                sb.require_support(sb.Deadline(30))
            self.assertEqual(caught.exception.code, UNAVAILABLE)
            forged = object.__new__(arch.QualificationGrant)
            with self.assertRaises(ProjectSourceIntelligenceError):
                sb.require_support(sb.Deadline(30), qualification_grant=forged)

    def test_the_planning_gate_has_no_grant_and_refuses_x86_64(self):
        with mock.patch.object(sb.sys, "platform", "linux"):
            with self.assertRaises(ProjectSourceIntelligenceError) as caught:
                sb.require_qualified_profile("x86_64")
        self.assertEqual(caught.exception.code, UNAVAILABLE)

    def test_the_protected_entry_refuses_x86_64_without_a_grant(self):
        with (
            mock.patch.object(po.platform, "machine", return_value="x86_64"),
            mock.patch.object(po.sys, "platform", "linux"),
            mock.patch.object(po, "_ENTRY_FAILURE", None),
            mock.patch.object(po, "_seal") as seal,
        ):
            with mock.patch.dict(po.os.environ, {}, clear=False):
                po.os.environ.pop(po.ENVIRONMENT, None)
                po.reexec_protected([])
                self.assertIn("implemented but unqualified", po._ENTRY_FAILURE)
                po.reexec_protected(
                    [], qualification_grant=object.__new__(arch.QualificationGrant)
                )
                self.assertIn("implemented but unqualified", po._ENTRY_FAILURE)
            seal.assert_not_called()


if __name__ == "__main__":
    unittest.main()


@unittest.skipUnless(
    sb.sys.platform.startswith("linux")
    and sb.platform.machine() in sb.SUPPORTED_ARCHITECTURES,
    "native probe",
)
class SupportProbeDescriptorLimitTests(unittest.TestCase):
    """Found natively on x86_64: the probe dup'ed to a FIXED slot 4000, so a default
    RLIMIT_NOFILE soft limit of 1024 gave a FALSE ``close_range`` absence."""

    def test_the_probe_holds_under_a_default_descriptor_limit(self):
        import resource

        soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
        resource.setrlimit(resource.RLIMIT_NOFILE, (min(1024, hard), hard))
        try:
            facts = sb.support_facts(sb.Deadline(30))
        finally:
            resource.setrlimit(resource.RLIMIT_NOFILE, (soft, hard))
        self.assertNotIn("probe_error", facts)
        self.assertIs(facts.get("close_range"), True)


class NumericSealConstantsTests(unittest.TestCase):
    """Found natively: a python-build-standalone CPython 3.14 (the aligned x86_64
    worker's interpreter) has no ``fcntl.F_ADD_SEALS``/``F_SEAL_*`` names, so the
    C2 modules use the numeric linux/fcntl.h values (lexical check)."""

    def test_c2_modules_use_no_optional_fcntl_seal_names(self):
        for name in ("source_intelligence_broker.py", "protected_owner.py"):
            tree = ast.parse((PACKAGE / name).read_text(encoding="utf-8"))
            used = [
                node.attr
                for node in ast.walk(tree)
                if isinstance(node, ast.Attribute)
                and isinstance(node.value, ast.Name)
                and node.value.id == "fcntl"
                and "SEAL" in node.attr
            ]
            self.assertEqual(used, [], name)
        self.assertEqual(
            (sb.F_ADD_SEALS, sb.F_GET_SEALS, po._F_ADD_SEALS), (1033, 1034, 1033)
        )


@unittest.skipUnless(sb.sys.platform.startswith("linux"), "POSIX resource limits")
class DescriptorReservationTests(unittest.TestCase):
    """Found natively: sealing the x86_64 bundle (1318 lib/ files) hit EMFILE
    under a default soft RLIMIT_NOFILE of 1024."""

    def _child(self, body) -> int:
        import os as _os

        pid = _os.fork()
        if pid == 0:  # pragma: no cover - child
            code = 1
            try:
                code = body()
            finally:
                _os._exit(code)
        return _os.waitstatus_to_exitcode(_os.waitpid(pid, 0)[1])

    def test_sealing_over_soft_limit_succeeds_within_hard_limit(
        self,
    ):
        import resource

        def body():
            soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
            if hard != resource.RLIM_INFINITY and hard < 4096:
                return 0
            resource.setrlimit(resource.RLIMIT_NOFILE, (1024, hard))
            with sb.reserve_descriptors(1500):
                held = [sb.seal_exact(f"/x/{i}", b"x", 0o444) for i in range(1500)]
            return (
                0
                if len(held) == 1500
                and resource.getrlimit(resource.RLIMIT_NOFILE)[1] == hard
                else 2
            )

        self.assertEqual(self._child(body), 0)

    def test_an_insufficient_hard_limit_refuses_typed_before_sealing(self):
        import resource

        def body():
            resource.setrlimit(
                resource.RLIMIT_NOFILE, (512, 512)
            )  # irreversible: child only
            try:
                sb.reserve_descriptors(1500)
            except ProjectSourceIntelligenceError as exc:
                return 0 if exc.code == UNAVAILABLE and "hard" in str(exc) else 3
            return 4

        self.assertEqual(self._child(body), 0)


class ProcSelfFdReadlinkAbsenceTests(unittest.TestCase):
    """Found natively on the x86_64 worker (glibc 2.43 rtld readlinks the
    descriptor of the main program it opened): ``readlinkat`` of exactly
    ``/proc/self/fd/<n>`` is a REVIEWED ENOENT on the x86_64 profile only. A
    magic-link OPEN stays an unreviewed path, and aarch64 is unchanged."""

    def _broker(self, profile):
        import errno as _errno

        broker = sb.Broker.__new__(sb.Broker)
        broker.arch = profile
        broker.namespace = sb.ProviderNamespace(
            {}, roots=("/proj",), output_directories=(), links={}, cwd="/proj"
        )
        broker.outputs = sb.OutputStore((), ())
        broker.cwd, broker.sticky, broker.refused, broker.served = "/proj", [], {}, {}
        broker.exec_done = True
        self.addCleanup(broker.namespace.close)
        return broker, _errno

    def _drive(self, broker, name, path, arguments):
        def path_of(_pointer):
            return path
            yield  # pragma: no cover - a generator

        broker._g_string = path_of
        generator = broker._handler(name, arguments)
        try:
            next(generator)
        except StopIteration as stop:
            return stop.value
        raise AssertionError("the handler asked for more than the path")

    def test_x86_64_readlink_of_a_proc_self_fd_is_a_reviewed_enoent(self):
        broker, e = self._broker(arch.X86_64)
        self.assertEqual(
            self._drive(
                broker, "readlinkat", "/proc/self/fd/3", [sb.AT_FDCWD, 1, 2, 64, 0, 0]
            ),
            ("errno", e.ENOENT),
        )
        self.assertEqual(broker.sticky, [])

    def test_open_of_the_magic_link_and_other_proc_paths_stay_unreviewed(self):
        broker, e = self._broker(arch.X86_64)
        self.assertEqual(
            self._drive(
                broker, "openat", "/proc/self/fd/3", [sb.AT_FDCWD, 1, 0, 0, 0, 0]
            ),
            ("errno", e.ENOENT),
        )
        self.assertEqual(broker.sticky, ["unreviewed_path"])
        for path in (
            "/proc/self/fd/3/x",
            "/proc/self/fd/-1",
            "/proc/1/fd/3",
            "/proc/self/fd/",
        ):
            broker.sticky.clear()
            self._drive(broker, "readlinkat", path, [sb.AT_FDCWD, 1, 2, 64, 0, 0])
            self.assertEqual(broker.sticky, ["unreviewed_path"], path)

    def test_aarch64_is_unchanged(self):
        broker, e = self._broker(arch.AARCH64)
        self._drive(
            broker, "readlinkat", "/proc/self/fd/3", [sb.AT_FDCWD, 1, 2, 64, 0, 0]
        )
        self.assertEqual(broker.sticky, ["unreviewed_path"])
        self.assertFalse(arch.AARCH64.proc_fd_readlink_absent)


@unittest.skipUnless(sb.sys.platform.startswith("linux"), "POSIX resource limits")
class DescriptorReservationConcurrencyTests(unittest.TestCase):
    """Codex counter codex-c2-descriptor-reservation-concurrency-counter: a small
    reservation paused AFTER its getrlimit read, then a large one completed, then
    the small one resumed with its stale read and LOWERED the soft limit."""

    def test_two_threads_with_the_counter_interleaving_never_lower_the_limit(self):
        import os as _os
        import resource
        import threading

        def body():
            soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
            if hard != resource.RLIM_INFINITY and hard < 8192:
                return 0
            resource.setrlimit(resource.RLIMIT_NOFILE, (1024, hard))
            real = resource.getrlimit
            small_read, large_done, observed = threading.Event(), threading.Event(), []

            def paused_getrlimit(which):
                value = real(which)
                if (
                    threading.current_thread().name == "small"
                    and not small_read.is_set()
                ):
                    small_read.set()
                    large_done.wait(2)  # the counter's pause after the real read
                return value

            resource.getrlimit = paused_getrlimit
            try:
                errors = []

                def small():
                    try:
                        with sb.reserve_descriptors(
                            1000
                        ):  # needs more than the stale 1024
                            observed.append(("small", real(resource.RLIMIT_NOFILE)[0]))
                    except Exception as exc:  # noqa: BLE001
                        errors.append(exc)

                def large():
                    small_read.wait(2)
                    try:
                        with sb.reserve_descriptors(2000):
                            observed.append(("large", real(resource.RLIMIT_NOFILE)[0]))
                            large_done.set()
                            time_limit = real(resource.RLIMIT_NOFILE)[0]
                            for _ in range(
                                50
                            ):  # hold the reservation while small resumes
                                if real(resource.RLIMIT_NOFILE)[0] < time_limit:
                                    observed.append(
                                        ("lowered", real(resource.RLIMIT_NOFILE)[0])
                                    )
                                threading.Event().wait(0.005)
                    except Exception as exc:  # noqa: BLE001
                        errors.append(exc)
                        large_done.set()

                threads = [
                    threading.Thread(target=small, name="small"),
                    threading.Thread(target=large, name="large"),
                ]
                for item in threads:
                    item.start()
                for item in threads:
                    item.join(10)
            finally:
                resource.getrlimit = real
            final = real(resource.RLIMIT_NOFILE)[0]
            large_soft = max([v for k, v in observed if k == "large"] or [0])
            if (
                errors
                or any(k == "lowered" for k, _v in observed)
                or final < large_soft
                or large_soft < 2000
            ):
                return 5
            return 0

        pid = _os.fork()
        if pid == 0:  # pragma: no cover - child
            code = 1
            try:
                code = body()
            finally:
                _os._exit(code)
        self.assertEqual(_os.waitstatus_to_exitcode(_os.waitpid(pid, 0)[1]), 0)

    def test_a_refused_reservation_revokes_no_other_budget(self):
        import os as _os
        import resource

        def body():
            soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
            resource.setrlimit(
                resource.RLIMIT_NOFILE,
                (1024, min(hard, 4096) if hard != resource.RLIM_INFINITY else 4096),
            )
            with sb.reserve_descriptors(2000):
                granted = resource.getrlimit(resource.RLIMIT_NOFILE)[0]
                try:
                    sb.reserve_descriptors(1 << 20)
                    return 6
                except ProjectSourceIntelligenceError:
                    pass
                if resource.getrlimit(resource.RLIMIT_NOFILE)[0] != granted:
                    return 7
            return 0

        pid = _os.fork()
        if pid == 0:  # pragma: no cover - child
            code = 1
            try:
                code = body()
            finally:
                _os._exit(code)
        self.assertEqual(_os.waitstatus_to_exitcode(_os.waitpid(pid, 0)[1]), 0)

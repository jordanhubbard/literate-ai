"""S7 lock order and custody (design §8.3/§8.4; G10 partial).

Evidence: CURRENT-source only (LEGACY_ROOT_FIXTURE journey with the modelled
initialization origin); NOT published 1.3.1, NOT native-platform.

- Ledger counters: inversion, duplicate OS acquisition, borrow, non-LIFO
  release, inactive passthrough.
- Static audit (SCOPED): every direct ``exclusive_cache_lock`` /
  ``_open_and_acquire`` OS acquisition in the composed owner modules ON THIS
  BRANCH declares its level. The content (lineage writer) and renewal
  branches' lock sites are NOT covered until their merges add them here.
- Journey: the composer's enforced record follows L1 -> L2 -> ... with no
  refusal and no duplicate, across apply and compensation.
- Inversion: two ENFORCED processes acquire L2 and L5 at declared sites in
  opposite order; the reversed side refuses typed ``lock_order`` before any
  OS call, the ordered side ends bounded; watchdog, no deadlock.
"""

from __future__ import annotations

import ast
import multiprocessing
import os
import tempfile
import time
import unittest
from contextlib import ExitStack, contextmanager
from pathlib import Path
from unittest.mock import patch

from literate_ai import _lock_order as order
from literate_ai.adapters import project_layout_update as composer
from tests.critical.test_update_layout_framework_predecessor import (
    _REFERENCE,
    LegacyFixture,
    commit,
    modeled_origin,
)

_SRC = Path(__file__).resolve().parents[2] / "src" / "literate_ai"
# The composed owners' OS acquisition sites and the level each declares.
_SITES = {
    "projects.py": {"_lock": ("L1", "L4")},
    "adapters/lifecycle_lock.py": {
        "hold_lifecycle_lock_coordinate": ("L2",),
        "project_lifecycle_lock": ("L2",),
    },
    "adapters/project_layout_migration.py": {"_hold_framework_locks": ("L3", "L4")},
    "adapters/project_layout_continuation.py": {
        "_reserve": ("L3", "L4"),
        "_component_fences": ("L5",),
    },
    "adapters/project_layout_output_owner.py": {"enter": ("L6",)},
    # The Component lock/audit stores' OWN locks: the SAME coordinates the
    # Component fences hold at L5 (operation lock, lock write lock, audit
    # write lock). The renewal owners' normal producer reaches them outside
    # the generic fences; ComponentStoreLockRuntimeTests records them.
    "adapters/component_locks.py": {
        "operation": ("L5",),
        "restore_if_current": ("L5",),
        "update": ("L5",),
    },
    "adapters/component_resolution_audits.py": {
        "restore_if_current": ("L5",),
        "update": ("L5",),
    },
}

# Renewal integration merge (RENEWAL-INTEGRATION-PLAN §5). The renewal owners
# have NO direct acquisition site: their only reservation is the continuation
# owner's ``native._reserve`` (declared L3/L4 above). Their normal producer
# reaches the Component lock/audit stores' own locks OUTSIDE the generic
# Component fences; those store sites now declare L5 themselves (above).
_RENEWAL_MODULES = (
    "adapters/project_layout_catalog_renewal.py",
    "adapters/project_layout_framework_renewal.py",
    "adapters/project_layout_renewal_step.py",
    "adapters/project_layout_renewal_security.py",
    "adapters/project_layout_pair_publication.py",
)
_RENEWAL_RESERVATIONS = {
    "adapters/project_layout_catalog_renewal.py": 1,
    "adapters/project_layout_framework_renewal.py": 1,
}


class LedgerTests(unittest.TestCase):
    def test_inactive_ledger_changes_nothing(self):
        with order.acquiring("L5", "/x/a"), order.acquiring("L1", "/x/b"):
            self.assertEqual([level for level, _ in order.held()], ["L5", "L1"])
        self.assertEqual(order.held(), ())

    def test_inversion_refuses_before_the_os_call(self):
        with order.enforced() as record:
            with order.acquiring("L1", "/x/l1"), order.acquiring("L5", "/x/f"):
                with self.assertRaises(order.LockOrderError) as caught:
                    with order.acquiring("L2", "/x/l2"):
                        self.fail("acquired out of order")
        self.assertEqual(caught.exception.code, "project.layout.lock_order")
        self.assertIn(("refused", "L2", os.path.abspath("/x/l2")), record)

    def test_duplicate_os_acquisition_refuses(self):
        with order.enforced():
            with order.acquiring("L2", "/x/c"):
                with self.assertRaises(order.LockOrderError):
                    with order.acquiring("L2", "/x/c"):
                        pass

    def test_borrow_and_equal_levels_are_allowed(self):
        with order.enforced() as record:
            with order.acquiring("L1", "/x/l1"), order.acquiring("L2", "/x/a"):
                order.borrowing("L1", "/x/l1")
                with order.acquiring("L2", "/x/b"):
                    pass
        self.assertIn(("borrow", "L1", os.path.abspath("/x/l1")), record)

    def test_non_lifo_release_keeps_later_rows(self):
        first = order.acquiring("L1", "/x/l1")
        second = order.acquiring("L2", "/x/l2")
        first.__enter__()
        second.__enter__()
        first.__exit__(None, None, None)
        self.assertEqual(order.held(), (("L2", os.path.abspath("/x/l2")),))
        second.__exit__(None, None, None)
        self.assertEqual(order.held(), ())

    def test_undeclared_level_refuses(self):
        with self.assertRaises(order.LockOrderError):
            with order.acquiring("L7", "/x"):
                pass


class StaticAuditTests(unittest.TestCase):
    """Every OS lock acquisition in the composed owner modules sits in a
    function that declares its level with ``acquiring`` (never inferred)."""

    _CALLS = {"exclusive_cache_lock", "_open_and_acquire"}

    def _functions(self, tree):
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                yield node

    def _called(self, node, names):
        for inner in ast.walk(node):
            if isinstance(inner, ast.Call):
                func = inner.func
                name = getattr(func, "id", None) or getattr(func, "attr", None)
                if name in names:
                    yield inner

    def test_every_declared_site_declares_its_levels(self):
        for relative, functions in _SITES.items():
            tree = ast.parse((_SRC / relative).read_text(encoding="utf-8"))
            found = {fn.name: fn for fn in self._functions(tree)}
            for name, levels in functions.items():
                with self.subTest(module=relative, function=name):
                    self.assertIn(name, found)
                    declared = {
                        call.args[0].value
                        for call in self._called(found[name], {"acquiring"})
                        if call.args and isinstance(call.args[0], ast.Constant)
                    }
                    for call in self._called(found[name], {"acquiring"}):
                        if call.args and isinstance(call.args[0], ast.IfExp):
                            declared |= {
                                call.args[0].body.value,
                                call.args[0].orelse.value,
                            }
                    self.assertTrue(set(levels) <= declared, (levels, declared))

    def test_renewal_reserves_only_through_the_declared_continuation_site(self):
        self.assertEqual(
            _SITES["adapters/project_layout_continuation.py"]["_reserve"], ("L3", "L4")
        )
        for relative in _RENEWAL_MODULES:
            tree = ast.parse((_SRC / relative).read_text(encoding="utf-8"))
            with self.subTest(module=relative):
                self.assertFalse(list(self._called(tree, self._CALLS)))
                reserve = [
                    call
                    for call in self._called(tree, {"_reserve"})
                    if getattr(call.func, "attr", None) == "_reserve"
                    and getattr(call.func.value, "id", None) == "native"
                ]
                self.assertEqual(
                    len(reserve), _RENEWAL_RESERVATIONS.get(relative, 0), relative
                )
                self.assertFalse(list(self._called(tree, {"_component_fences"})))

    def test_no_undeclared_os_acquisition_in_composed_owners(self):
        modules = (
            "adapters/project_layout_migration.py",
            "adapters/project_layout_continuation.py",
            "adapters/project_layout_framework_transaction.py",
            "adapters/project_layout_output_owner.py",
            "adapters/project_layout_update.py",
            "adapters/project_layout_catalog_step.py",
            "adapters/project_layout_framework_step.py",
            "adapters/project_layout_finalization_step.py",
            # Renewal integration merge: the renewal owners and their shared
            # security/publication helpers acquire NO OS lock directly.
            *_RENEWAL_MODULES,
            # The normal producer's Component stores (declared L5 sites).
            "adapters/component_locks.py",
            "adapters/component_resolution_audits.py",
            "adapters/project_layout_source_intelligence_step.py",
        )
        for relative in modules:
            tree = ast.parse((_SRC / relative).read_text(encoding="utf-8"))
            for fn in self._functions(tree):
                if not any(self._called(fn, self._CALLS)):
                    continue
                with self.subTest(module=relative, function=fn.name):
                    self.assertTrue(
                        any(self._called(fn, {"acquiring"})),
                        f"{relative}:{fn.name} acquires without a declared level",
                    )


@unittest.skipUnless(os.name == "posix", "metadata owner fixture")
class EnforcedJourneyTests(LegacyFixture):
    def setUp(self):
        from literate_ai.adapters.project_layout_finalization_step import (
            finalization_step,
        )
        from literate_ai.adapters.project_layout_framework_step import framework_step

        super().setUp()
        commit(self.root)
        self.steps = (
            composer.MetadataStep(),
            framework_step(),
            finalization_step(),
        )

    def _journey(self, audit):
        records = []
        original = order.enforced

        @contextmanager
        def capture():
            with original() as record:
                records.append(record)
                yield record

        decisions = {"rewrite_reference": (_REFERENCE,)}
        with modeled_origin(), patch.object(order, "enforced", capture):
            plan = composer.plan_update_layout(self.root, decisions, steps=self.steps)
            result = composer.apply_update_layout(
                self.root,
                plan["update_plan_identity"],
                decisions,
                steps=self.steps,
                audit=audit,
            )
        return result, records

    def _assert_ordered(self, events):
        self.assertTrue(events)
        self.assertFalse([row for row in events if row[0] == "refused"], events)
        acquires = [row for row in events if row[0] == "acquire"]
        self.assertEqual(acquires[0][1], "L1")
        self.assertEqual(acquires[1][1], "L2")
        held = []
        for kind, level, key in events:
            if kind == "acquire":
                self.assertNotIn(key, [k for _, k in held])
                self.assertGreaterEqual(
                    order.LEVELS[level],
                    max((order.LEVELS[name] for name, _ in held), default=0),
                )
                held.append((level, key))
            elif kind == "release":
                held.remove((level, key))
        self.assertEqual(held, [])

    def test_apply_follows_the_global_order(self):
        result, records = self._journey(lambda *a, **k: ())
        self.assertEqual(result["status"], "applied", result)
        (events,) = records
        self._assert_ordered(events)
        # Owners nested under the composer BORROW L1/L2 (never re-acquire).
        self.assertTrue([row for row in events if row[0] == "borrow"])

    def test_compensation_follows_the_global_order(self):
        result, records = self._journey(lambda *a, **k: ("residue",))
        self.assertEqual(result["status"], "compensated", result)
        (events,) = records
        self._assert_ordered(events)


_COMPETE = """
import sys
from pathlib import Path
from literate_ai._cache_lock import CacheLockError, exclusive_cache_lock
try:
    with exclusive_cache_lock(Path(sys.argv[1]), timeout_seconds=0):
        print("acquired")
except CacheLockError:
    print("busy")
"""


def _compete(path) -> str:
    """A competing writer in ANOTHER process on the store's exact lock."""
    import subprocess
    import sys

    return subprocess.run(
        [sys.executable, "-c", _COMPETE, str(path)],
        check=True,
        capture_output=True,
        text=True,
        timeout=60,
    ).stdout.strip()


@unittest.skipUnless(os.name == "posix", "exclusive legacy migration custody")
class ComponentStoreLockRuntimeTests(unittest.TestCase):
    """S7 (Codex lock gap): the REAL Component lock/audit store acquisitions
    of a renewal journey (the normal producer through
    ``renew_framework_component``, under the Root layout lease), recorded at
    the stores' own ``exclusive_cache_lock`` calls, with the enforced ledger.

    - Each store acquisition is declared L5 BEFORE its OS call (the newest
      held row is that coordinate at L5), after L1 -> L2 -> L3 -> L4, with no
      refusal and no duplicate.
    - A competing writer in another process is excluded while the renewal
      holds each store lock, and acquires once it is released.
    - Under enforcement a store lock requested while L6 is held refuses typed
      ``lock_order`` before the OS call."""

    def setUp(self):
        from tests.critical.test_project_layout_framework_producer_renewal import (
            FrameworkProducerRenewalTests,
        )

        self.helper = FrameworkProducerRenewalTests("runTest")
        self.addCleanup(self.helper.doCleanups)
        self.project, self.public, self.endpoint, _ = self.helper.fixture()

    def _instrument(self, rows, compete=False):
        from literate_ai.adapters import component_locks, component_resolution_audits

        stack = ExitStack()
        self.addCleanup(stack.close)
        for module in (component_locks, component_resolution_audits):
            real = module.exclusive_cache_lock

            @contextmanager
            def recording(path, *args, _real=real, **kwargs):
                row = {"path": order._key(path), "held": order.held()}
                rows.append(row)
                with _real(path, *args, **kwargs):
                    if compete:
                        row["competitor"] = _compete(path)
                    yield
                row["released"] = True

            stack.enter_context(patch.object(module, "exclusive_cache_lock", recording))

    def test_renewal_store_locks_are_declared_l5_after_l1_to_l4(self):
        from literate_ai.projects import ProjectConfigurationStore

        rows = []
        self._instrument(rows, compete=True)
        with (
            order.enforced() as events,
            ProjectConfigurationStore.layout_lock(self.project.root),
        ):
            prepared = self.helper.prepare(self.project, self.endpoint)
            result = self.helper.renew(
                self.project, self.public, self.endpoint, prepared
            )
        self.assertTrue(result["writes"], result)
        names = [Path(row["path"]).name for row in rows]
        self.assertEqual(
            names,
            [
                ".component.operation.write.lock",
                ".component.resolution-audit.macos-host.json.write.lock",
                ".component.lock.write.lock",
            ],
        )
        for row in rows:
            levels = [level for level, _ in row["held"]]
            # Declared at the site BEFORE the OS call: newest row is L5 here.
            self.assertEqual(row["held"][-1], ("L5", row["path"]), row)
            for level in ("L1", "L2", "L3", "L4"):
                self.assertIn(level, levels, row)
            self.assertNotIn("L6", levels, row)
            # Cooperative exclusion against another process, then release.
            self.assertEqual(row["competitor"], "busy", row)
            self.assertTrue(row["released"], row)
            self.assertEqual(_compete(row["path"]), "acquired")
        EnforcedJourneyTests._assert_ordered(self, events)
        acquired = [(kind, level, key) for kind, level, key in events]
        l5 = [row for row in acquired if row[:2] == ("acquire", "L5")]
        self.assertEqual([key for *_, key in l5], [row["path"] for row in rows])
        first_l5 = acquired.index(l5[0])
        for level in ("L1", "L2", "L3", "L4"):
            self.assertLess(
                min(
                    index
                    for index, row in enumerate(acquired)
                    if row[:2] == ("acquire", level)
                ),
                first_l5,
            )

    def test_store_lock_under_a_held_l6_refuses_before_the_os_call(self):
        from literate_ai.adapters import component_lock_operations as operations
        from literate_ai.projects import ProjectConfigurationStore

        rows = []
        self._instrument(rows)
        store = operations.ComponentLockStore(
            self.project.root / self.endpoint.destination_root
        )
        with (
            order.enforced() as events,
            ProjectConfigurationStore.layout_lock(self.project.root),
            order.acquiring("L6", self.project.root / "cache.lock"),
            self.assertRaises(order.LockOrderError),
            store.operation(),
        ):
            self.fail("the store lock was acquired under L6")
        self.assertEqual(rows, [])
        self.assertIn(("refused", "L5", order._key(store.operation_lock_path)), events)


def _declared(level, path):
    """A genuine acquisition AT a declared site: L2 through the lifecycle
    owner (its own ``acquiring('L2')``); L5 with the SAME declaration the
    Component fence site makes (``acquiring('L5')`` then the OS lock)."""
    from literate_ai._cache_lock import exclusive_cache_lock
    from literate_ai.adapters.lifecycle_lock import hold_lifecycle_lock_coordinate

    if level == "L2":
        return hold_lifecycle_lock_coordinate(Path(path), operation="probe")
    stack = ExitStack()
    stack.enter_context(order.acquiring("L5", path))
    stack.enter_context(exclusive_cache_lock(Path(path), timeout_seconds=0))
    return stack


def _ordered_side(
    first, second, ready, go, wait_for, done, results, key, release_after=None
):
    started = time.monotonic()
    try:
        with order.enforced(), _declared(*first):
            ready.set()
            go.wait(10)
            if wait_for is not None:
                wait_for.wait(10)
            try:
                with _declared(*second):
                    results[key] = "acquired"
            except order.LockOrderError as exc:
                results[key] = "lock_order:" + exc.code
            except Exception as exc:  # noqa: BLE001 - classified by the test
                results[key] = "refused:" + type(exc).__name__
            done.set()
            if release_after is not None:
                # Keep the first lock held until the other side has tried.
                release_after.wait(10)
    finally:
        results[key + "-seconds"] = time.monotonic() - started


@unittest.skipUnless(os.name == "posix", "POSIX lock primitives")
class InversionDeadlockTests(unittest.TestCase):
    def test_reversed_order_is_a_typed_refusal_and_nothing_deadlocks(self):
        with tempfile.TemporaryDirectory() as tmp:
            l2 = os.path.join(tmp, "lifecycle.lock")
            l5 = os.path.join(tmp, ".component.lock.write.lock")
            context = multiprocessing.get_context("fork")
            manager = context.Manager()
            results = manager.dict()
            ready = [context.Event(), context.Event()]
            done = [context.Event(), context.Event()]
            go = context.Event()
            processes = [
                # In order: L2 then L5 (tries after the reversed side refused,
                # while that side still holds L5: bounded OS refusal).
                context.Process(
                    target=_ordered_side,
                    args=(
                        ("L2", l2),
                        ("L5", l5),
                        ready[0],
                        go,
                        done[1],
                        done[0],
                        results,
                        "ordered",
                    ),
                ),
                # Reversed: L5 then L2 -> typed lock_order BEFORE any OS call.
                context.Process(
                    target=_ordered_side,
                    args=(
                        ("L5", l5),
                        ("L2", l2),
                        ready[1],
                        go,
                        None,
                        done[1],
                        results,
                        "reversed",
                        done[0],
                    ),
                ),
            ]
            for process in processes:
                process.start()
            for event in ready:
                self.assertTrue(event.wait(30))
            go.set()
            deadline = time.monotonic() + 60  # watchdog
            for process in processes:
                process.join(max(0.0, deadline - time.monotonic()))
            alive = [process for process in processes if process.is_alive()]
            for process in alive:
                process.kill()
            self.assertEqual(alive, [], "inverted acquisition deadlocked")
            self.assertEqual(
                results["reversed"],
                "lock_order:project.layout.lock_order",
                dict(results),
            )
            # The ordered side tried while L5 was still held: bounded refusal.
            self.assertTrue(results["ordered"].startswith("refused:"), dict(results))
            self.assertLess(results["ordered-seconds"], 30)
            self.assertLess(results["reversed-seconds"], 30)
            manager.shutdown()


class WindowsHandoffOrderTests(unittest.TestCase):
    """S7 Windows variant (MOCKED KERNEL; construction/order evidence only,
    never native Windows proof): the metadata reservation's ``moving``
    handoff releases the future set AND the root L3/L4 set, then re-acquires
    level by level (target L2; root L3, target L3; root L4, target L4) under
    the ENFORCED ledger, re-proving every lock by native file ID."""

    def setUp(self):
        from literate_ai.adapters import lifecycle_lock
        from literate_ai.adapters import project_layout_migration as migration

        self.migration = migration
        self.ids: dict = {}
        self.changed: set = set()

        @contextmanager
        def lifecycle(path, *, operation):
            with order.acquiring("L2", path):
                yield object()

        @contextmanager
        def cache_lock(path, *, timeout_seconds, on_locked=None):
            if on_locked is not None:
                on_locked(-1)
            yield

        def identity(path):
            # A native file ID follows the directory rename (future -> target).
            path = Path(path)
            for moved in (self.future, self.target):
                if path.is_relative_to(moved):
                    path = Path("<framework>") / path.relative_to(moved)
            key = os.fspath(path)
            return ("changed", key) if key in self.changed else ("id", key)

        for target, name, value in (
            (lifecycle_lock, "hold_lifecycle_lock_coordinate", lifecycle),
            (lifecycle_lock, "held_lifecycle_descriptor", lambda _owner: -1),
            (migration, "exclusive_cache_lock", cache_lock),
            (migration, "require_safe_directory", lambda *a, **k: None),
            (migration, "_lock_file_identity", identity),
            (migration, "_windows_lock_handoff", lambda: True),
        ):
            patcher = patch.object(target, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)
        self.root = Path(tempfile.mkdtemp()).resolve()
        self.future = self.root / "litai.future"
        self.target = self.root / "litai"

    def _rank(self, level, path):
        return (level, order._key(path))

    def test_handoff_reacquires_level_by_level_under_enforcement(self):
        migration = self.migration
        with order.enforced() as record:
            with migration._reserve(self.root, self.future) as reservation:
                start = len(record)
                with reservation.moving(self.future, self.target):
                    pass
                after = [row for row in record[start:] if row[0] == "acquire"]
        self.assertFalse([row for row in record if row[0] == "refused"], record)
        root_locks = migration._known_locks(self.root, self.root)
        target_locks = migration._known_locks(self.root, self.target)
        expected = [("acquire", "L2", order._key(target_locks[0]))]
        for level, members in (("L3", slice(1, -1)), ("L4", slice(-1, None))):
            expected += [("acquire", level, order._key(p)) for p in root_locks[members]]
            expected += [
                ("acquire", level, order._key(p)) for p in target_locks[members]
            ]
        self.assertEqual(after, expected)
        # Everything released at the end, nothing left in the ledger.
        self.assertEqual(order.held(), ())

    def test_pre_fix_shape_is_an_inversion(self):
        """Counter: re-acquiring the full future set while root L3/L4 stay
        held (the pre-fix handoff) is refused typed by the enforced ledger."""
        migration = self.migration
        with order.enforced():
            with ExitStack() as held:
                migration._hold_framework_locks(held, self.root, self.root, {}, ("L2",))
                migration._hold_framework_locks(
                    held, self.root, self.root, {}, ("L3", "L4")
                )
                with self.assertRaises(order.LockOrderError):
                    migration._hold_framework_locks(
                        held, self.root, self.target, {}, migration._ALL_LEVELS
                    )

    def test_a_root_lock_replaced_during_the_handoff_refuses(self):
        migration = self.migration
        root_manifest = migration._known_locks(self.root, self.root)[-1]
        with order.enforced():
            with self.assertRaises(migration.ProjectLayoutPlanError) as raised:
                with migration._reserve(self.root, self.future) as reservation:
                    with reservation.moving(self.future, self.target):
                        self.changed.add(os.fspath(root_manifest))
        self.assertEqual(raised.exception.code, "project.layout.recovery_conflict")


# A real public ``litai update`` process. Host-wide side effects unrelated to
# the update (self-update, MCP catalog/discovery, telemetry spans) are stubbed
# exactly as ``test_update_layout_cli.invoke`` does; the update command path
# (main -> dispatch -> layout stage -> composer -> L1) is the real one. With
# ``--hold``, the process pauses INSIDE apply only once its ledger holds L1
# (the enforced order: winner holds L1 before the loser starts) and resumes
# when the release marker exists (bounded).
_PUBLIC_DRIVER = r"""
import json, sys, time
from contextlib import nullcontext
from pathlib import Path
from unittest.mock import patch

hold, held, release, arguments = (
    sys.argv[1] == "--hold", Path(sys.argv[2]), Path(sys.argv[3]), sys.argv[4:]
)
from literate_ai import _lock_order as order
from literate_ai.adapters import project_layout_update as composer
from literate_ai.cli import main

original = composer._plan_update_layout


def paused(*args, **kwargs):
    if hold and any(level == "L1" for level, _ in order.held()):
        import traceback
        held.write_text(json.dumps({"held": [list(row) for row in order.held()],
                                    "stack": traceback.format_stack()[-12:]}))
        deadline = time.monotonic() + 120
        while not release.exists() and time.monotonic() < deadline:
            time.sleep(0.05)
    return original(*args, **kwargs)


with (
    patch.object(composer, "_plan_update_layout", paused),
    patch("literate_ai.cli.dispatch.maybe_host_self_update", return_value=None),
    patch("literate_ai.cli.dispatch.ensure_user_mcp_catalog", return_value=None),
    patch("literate_ai.cli.dispatch._run_operator_mcp_discovery", return_value=None),
    patch("literate_ai.cli.dispatch.PerformanceRecorder.span",
          side_effect=lambda *a, **k: nullcontext()),
):
    started = time.monotonic()
    import io
    out, err = io.StringIO(), io.StringIO()
    code = main(["--json", *arguments], stdout=out, stderr=err)
    sys.stdout.write(json.dumps({
        "code": code,
        "seconds": time.monotonic() - started,
        "packet": json.loads(out.getvalue() or err.getvalue()),
    }))
"""


@unittest.skipUnless(os.name == "posix", "exclusive migration POSIX writers")
class PublicCommandContentionTests(unittest.TestCase):
    """Design §8.4 row 2 (the concurrent-``litai update`` cell): two REAL
    public ``litai update --apply`` processes on one project, order enforced
    (the winner holds L1 inside apply before the loser starts). The loser gets
    the typed bounded L1 refusal and writes nothing; the winner is
    unaffected. CURRENT-source LEGACY_ROOT_FIXTURE; NOT native. The other
    §8.4 row-2 commands (rebuild, lock, project layout apply, flavor add,
    cache cleaning, source-intelligence status) remain OPEN."""

    def test_loser_gets_a_typed_bounded_refusal_and_the_winner_proceeds(self):
        import json
        import subprocess
        import sys

        from literate_ai.adapters.project_scaffold_placement import ScaffoldLayout
        from tests.critical.test_update_layout_cli import invoke
        from tests.critical.test_update_layout_composer import census
        from tests.support.fixtures_test_repository_initialization_e2e import (
            initialize_root,
        )

        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        base = Path(temporary.name).resolve()
        root, scripts, control = base / "project", base / "scripts", base / "control"
        initialize_root(root, _layout=ScaffoldLayout.LEGACY_ROOT_FIXTURE)
        scripts.mkdir()
        control.mkdir()
        driver = scripts / "public_update.py"
        driver.write_text(_PUBLIC_DRIVER)
        # The reviewed plan (blocked on this fixture; apply then refuses typed
        # plan_blocked INSIDE L1, which is the winner's own outcome).
        _code, packet = invoke("update", str(root))
        expected = packet["result"]["update_plan_identity"]
        arguments = [
            "update",
            str(root),
            "--apply",
            "--acknowledge",
            "--expect-plan",
            expected,
        ]
        held, release = control / "held", control / "release"
        repository = Path(__file__).resolve().parents[2]
        environment = {
            **os.environ,
            "PYTHONPATH": os.pathsep.join([str(repository / "src"), str(repository)]),
            "HOME": str(base / "home"),
        }
        (base / "home").mkdir()

        def launch(*mode):
            return subprocess.Popen(
                # -P: the script directory is not importable (PYTHONPATH is).
                [
                    sys.executable,
                    *(["-P"] if sys.version_info >= (3, 11) else []),
                    str(driver),
                    *mode,
                    str(held),
                    str(release),
                    *arguments,
                ],
                cwd=base,
                env=environment,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )

        winner = launch("--hold")
        self.addCleanup(lambda: winner.poll() is None and winner.kill())
        deadline = time.monotonic() + 120  # watchdog
        while not held.exists() and winner.poll() is None:
            self.assertLess(time.monotonic(), deadline, "winner never held L1")
            time.sleep(0.05)
        if not held.exists():  # message only on failure (communicate waits)
            self.fail(winner.communicate(timeout=60)[1][-4000:])
        before = census(root)
        loser = launch("--plain")
        self.addCleanup(lambda: loser.poll() is None and loser.kill())
        try:
            out, err = loser.communicate(timeout=120)
            lost = json.loads(out)
            self.assertNotEqual(lost["code"], 0, lost)
            # Design §8.3 invariant (c): L1 is a BOUNDED wait ending in a typed
            # refusal. Before this repair the POSIX flock blocked until the
            # winner released.
            self.assertEqual(
                lost["packet"]["error"]["code"],
                "project.layout_lock_busy",
                (lost, held.read_text()),
            )
            self.assertLess(lost["seconds"], 60)
            # The loser wrote nothing; checked while the winner is STILL
            # paused holding L1.
            self.assertEqual(census(root), before)
        finally:
            release.write_text("go")
        out, err = winner.communicate(timeout=300)
        won = json.loads(out)
        # The winner's EXACT own outcome on this blocked fixture: its typed
        # plan_blocked inside L1 (exit 2), untouched by the loser.
        self.assertEqual(won["code"], 2, won)
        self.assertEqual(
            won["packet"]["error"]["code"], "project.layout.plan_blocked", won
        )


if __name__ == "__main__":
    unittest.main()

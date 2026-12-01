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
                    args=(("L2", l2), ("L5", l5), ready[0], go, done[1], done[0],
                          results, "ordered"),
                ),
                # Reversed: L5 then L2 -> typed lock_order BEFORE any OS call.
                context.Process(
                    target=_ordered_side,
                    args=(("L5", l5), ("L2", l2), ready[1], go, None, done[1],
                          results, "reversed", done[0]),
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
                results["reversed"], "lock_order:project.layout.lock_order",
                dict(results),
            )
            # The ordered side tried while L5 was still held: bounded refusal.
            self.assertTrue(results["ordered"].startswith("refused:"), dict(results))
            self.assertLess(results["ordered-seconds"], 30)
            self.assertLess(results["reversed-seconds"], 30)
            manager.shutdown()


if __name__ == "__main__":
    unittest.main()

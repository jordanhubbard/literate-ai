"""M.OBSERVE / pure M.DERIVE for the real metadata owner (PROJECT-LAYOUT-001).

Requires an on-disk legacy-root fixture (``initialize_root``): NOT run under
the capacity hold. In-memory ledger semantics are covered separately by
``test_project_layout_observation_ledger``.

* I/O guard: ``_read_selection`` is recorded once; then DERIVE runs with its
  owner calls answered from the recorded observation while the guarded
  read, write, process, native-loading, clock and environment primitives
  raise (``_GUARDED``; its stated limits are listed there). The result must be
  byte-identical (plan, coordination, content), proving DERIVE does no I/O
  and the observation holds every read DERIVE consumes.
* Parity on the SAME root: the plain proof (no observation), the recorded
  proof, the strictly served DERIVE and the predecessor's currentness agree
  exactly (plan bytes, identities, blockers, typed errors) - no
  normalization of the root, node or provenance inputs.
* Reuse: an unchanged root re-observes every owner call and does not
  re-derive; a mutation (absent -> symlink, file -> non-directory, changed
  producer bytes) makes currentness give exactly the full proof's outcome.
"""

from __future__ import annotations

import builtins
import ctypes
import io
import json
import os
import shutil
import subprocess
import tempfile
import time
import unittest
from contextlib import ExitStack
from pathlib import Path
from unittest.mock import patch

from literate_ai.adapters import project_layout_migration as migration
from literate_ai.adapters import project_layout_predecessor as predecessor
from literate_ai.adapters.project_layout_observation import (
    canonical,
    observe_again,
    recording,
    serving,
)
from literate_ai.adapters.project_layout_planning import ProjectLayoutPlanError
from literate_ai.adapters.project_scaffold_placement import ScaffoldLayout
from tests.support.fixtures_test_repository_initialization_e2e import initialize_root

_REFERENCE = "docs/user/project-layout.md"
_GUARDED = (
    # filesystem reads
    (os, "stat"),
    (os, "lstat"),
    (os, "fstat"),
    (os, "open"),
    (os, "read"),
    (os, "pread"),
    (os, "scandir"),
    (os, "listdir"),
    (os, "readlink"),
    (os, "access"),
    (os, "getxattr"),
    (os, "listxattr"),
    (os, "statvfs"),
    # filesystem writes and mutations
    (os, "write"),
    (os, "pwrite"),
    (os, "rename"),
    (os, "replace"),
    (os, "unlink"),
    (os, "remove"),
    (os, "rmdir"),
    (os, "mkdir"),
    (os, "makedirs"),
    (os, "chmod"),
    (os, "fchmod"),
    (os, "chown"),
    (os, "lchown"),
    (os, "link"),
    (os, "symlink"),
    (os, "truncate"),
    (os, "ftruncate"),
    (os, "utime"),
    (os, "mkfifo"),
    (os, "fsync"),
    (os, "setxattr"),
    (os, "removexattr"),
    # processes
    (os, "posix_spawn"),
    (os, "fork"),
    (os, "system"),
    (subprocess, "Popen"),
    # builtin file objects
    (builtins, "open"),
    (io, "open"),
    # native libraries
    (ctypes, "CDLL"),
    (ctypes, "PyDLL"),
    (ctypes, "WinDLL"),
    (ctypes, "OleDLL"),
    # clock
    (time, "time"),
    (time, "time_ns"),
    (time, "monotonic"),
    (time, "monotonic_ns"),
    (time, "perf_counter"),
    (time, "perf_counter_ns"),
    # environment (os.environ is replaced separately)
    (os, "getenv"),
)
# STATED LIMITS of this guard (coverage is NOT claimed beyond them): function
# pointers of native libraries loaded BEFORE the guard (already-bound ctypes
# ports) and C-level clocks (datetime.now) cannot be intercepted by patching;
# a DERIVE reaching them would not trip the guard. Likewise an alias BOUND
# BEFORE the guard (``clock = time.time`` taken early, or ``from time import
# time``) keeps the original function: the guard intercepts only late
# module-attribute lookups (``time.time()`` at call time), so the self-tests
# below look every effect up late (int20, K).


class IoAttempt(AssertionError):
    pass


class _RaisingEnvironment(dict):
    def __init__(self, attempts):
        super().__init__()
        self._attempts = attempts

    def _blocked(self, *args, **kwargs):
        self._attempts.append(("os.environ", args[:1]))
        raise IoAttempt("DERIVE read the environment")

    __getitem__ = get = keys = items = values = _blocked
    __iter__ = __contains__ = __len__ = copy = _blocked


def _guard(stack, attempts):
    for module, name in _GUARDED:
        if not hasattr(module, name):
            continue

        def blocked(*args, _name=f"{module.__name__}.{name}", **kwargs):
            attempts.append((_name, args[:1]))
            raise IoAttempt(f"DERIVE performed I/O: {_name}{args[:1]!r}")

        stack.enter_context(patch.object(module, name, blocked))
    stack.enter_context(patch.object(os, "environ", _RaisingEnvironment(attempts)))


class GuardSelfTests(unittest.TestCase):
    """The guard FAILS write, clock, environment and native effects."""

    def assert_blocked(self, effect):
        attempts = []
        with ExitStack() as stack:
            _guard(stack, attempts)
            with self.assertRaises(IoAttempt):
                effect()
        self.assertTrue(attempts)

    def test_write_is_blocked(self):
        self.assert_blocked(lambda: os.write(1, b"x"))
        self.assert_blocked(lambda: os.rename("a", "b"))
        self.assert_blocked(lambda: os.mkdir("x"))

    def test_clock_is_blocked(self):
        # Late lookup (int20, K): a prebound ``time.time`` passed here was
        # captured BEFORE the guard patched the module (the stated limit).
        self.assert_blocked(lambda: time.time())
        self.assert_blocked(lambda: time.time_ns())
        self.assert_blocked(lambda: time.monotonic())
        self.assert_blocked(lambda: time.monotonic_ns())
        self.assert_blocked(lambda: time.perf_counter())
        self.assert_blocked(lambda: time.perf_counter_ns())

    def test_environment_is_blocked(self):
        self.assert_blocked(lambda: os.environ.get("HOME"))
        self.assert_blocked(lambda: os.getenv("HOME"))

    def test_native_loading_is_blocked(self):
        self.assert_blocked(lambda: ctypes.CDLL(None))

    def test_read_and_process_are_blocked(self):
        self.assert_blocked(lambda: os.lstat("/"))
        self.assert_blocked(lambda: subprocess.Popen(["true"]))


def _outcome(call):
    try:
        return ("value", canonical(call()))
    except ProjectLayoutPlanError as exc:
        return ("error", exc.code, str(exc))


@unittest.skipUnless(os.name == "posix", "metadata owner fixture")
class MetadataObserveDeriveTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temporary = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temporary.cleanup)
        cls.template = Path(temporary.name).resolve() / "template"
        initialize_root(cls.template, _layout=ScaffoldLayout.LEGACY_ROOT_FIXTURE)

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve() / "project"
        shutil.copytree(self.template, self.root, symlinks=True)

    def proof(self):
        return migration._read_selection(self.root, (_REFERENCE,), False)

    def test_derive_does_no_io_and_reproduces_the_proof(self):
        with recording() as record:
            recorded = self.proof()
        observation = record.observation(recorded)
        self.assertIsNotNone(observation, "every owner outcome is encodable")
        names = [outcome.name for outcome in observation.outcomes]
        self.assertIn("planning.capture", names)
        attempts = []
        with ExitStack() as stack:
            server = stack.enter_context(serving(observation.outcomes, live=False))
            _guard(stack, attempts)
            derived = self.proof()
        self.assertEqual(attempts, [])
        self.assertEqual(server.position, len(observation.outcomes))
        self.assertEqual(canonical(derived), canonical(recorded))

    def test_plain_recorded_and_served_proofs_are_identical(self):
        plain = self.proof()
        with recording() as record:
            recorded = self.proof()
        with serving(record.observation(recorded).outcomes, live=False):
            served = self.proof()
        expected = json.dumps(plain[0], sort_keys=True).encode()
        for value in (recorded, served):
            self.assertEqual(json.dumps(value[0], sort_keys=True).encode(), expected)
            self.assertEqual(canonical(value), canonical(plain))

    def test_unchanged_root_reobserves_without_rederiving(self):
        # metadata_predecessor binds _read_selection by a LOCAL import at
        # issue and current() closes over it: the spy must be installed on
        # the module BEFORE issuance, or fallback calls are never seen.
        calls = []
        original = migration._read_selection

        def counted(*args, **kwargs):
            calls.append(args)
            return original(*args, **kwargs)

        with patch.object(migration, "_read_selection", counted):
            value, _plan = predecessor.metadata_predecessor(self.root, (_REFERENCE,))
            self.assertGreater(len(calls), 0, "the spy sees the issue-time proof")
            calls.clear()
            value.require_current()
            value.require_current()
            self.assertEqual(calls, [], "unchanged root: no re-derivation")
            # Positive control: a changed observed input FORCES the full
            # proof, and the same spy observes it.
            (self.root / _REFERENCE).write_bytes(b"# changed\n")
            try:
                value.require_current()
            except ProjectLayoutPlanError:
                pass  # either outcome; the full proof is what is asserted
            self.assertGreater(len(calls), 0, "forced fallback is observed")

    def assert_same_outcome_as_the_full_proof(self, mutate):
        value, _plan = predecessor.metadata_predecessor(self.root, (_REFERENCE,))
        mutate(self.root)
        full = _outcome(lambda: self.proof()[0]["plan_identity"])
        try:
            value.require_current()
            current = ("ok",)
        except ProjectLayoutPlanError as exc:
            current = ("error", exc.code, str(exc))
        if full[0] == "error":
            self.assertEqual(current, full)
        else:
            # The production refusal itself (code prefix included).
            stale = ProjectLayoutPlanError(
                "plan_stale", "the metadata predecessor's inputs changed"
            )
            expected = (
                ("ok",)
                if full[1] == canonical(_plan["plan_identity"])
                else ("error", stale.code, str(stale))
            )
            self.assertEqual(current, expected)

    def test_absent_probe_becoming_a_symlink(self):
        def mutate(root):
            target = root / "verification" / ".git"
            target.parent.mkdir(exist_ok=True)
            os.symlink("/nonexistent", target)

        self.assert_same_outcome_as_the_full_proof(mutate)

    def test_file_replaced_by_a_non_directory_node(self):
        def mutate(root):
            path = root / ".literate" / "initialization-origin.json"
            path.unlink()
            os.mkfifo(path)

        self.assert_same_outcome_as_the_full_proof(mutate)

    def test_changed_producer_bytes(self):
        def mutate(root):
            path = root / ".literate" / "initialization-origin.json"
            path.write_bytes(path.read_bytes() + b" ")

        self.assert_same_outcome_as_the_full_proof(mutate)

    def test_changed_reference_document(self):
        def mutate(root):
            path = root / _REFERENCE
            path.write_bytes(path.read_bytes() + b"\nchanged\n")

        self.assert_same_outcome_as_the_full_proof(mutate)

    def test_fresh_observe_names_the_differing_owner_call(self):
        with recording() as record:
            recorded = self.proof()
        observation = record.observation(recorded)
        (self.root / _REFERENCE).write_bytes(b"# changed\n")
        equal, fresh = observe_again(observation)
        self.assertFalse(equal)
        self.assertLess(len(fresh), len(observation.outcomes) + 1)


def _catalog_plan(root, approvals, value):
    from literate_ai.adapters.project_layout_planning import (
        plan_contained_catalog_continuation,
    )
    from tests.critical.test_update_layout_catalog_pcat import modeled_origin

    with modeled_origin():
        return plan_contained_catalog_continuation(root, approvals, predecessor=value)


def _owner_catalog_plan(root, value):
    """The catalog owner's plan under its OWN approval scope (int20, J),
    selected exactly as production ``catalog_step._plan`` selects it: plan
    with NO approvals, then only the operator approvals (here the one
    reviewed ``--rewrite-reference``) this owner's own ``blocked_references``
    require. The metadata stage consumes ``_REFERENCE``; at the catalog stage
    the scope is empty unless the catalog itself blocks on it. Call inside
    the caller's ONE modeled origin scope. Returns ``(public, selection,
    approvals)``."""
    from literate_ai.adapters.project_layout_catalog_step import _plan

    return _plan(Path(root), {"rewrite_reference": (_REFERENCE,)}, predecessor=value)


@unittest.skipUnless(os.name == "posix", "metadata owner fixture")
class CatalogObserveDeriveTests(unittest.TestCase):
    """C.OBSERVE / C.DERIVE readiness for catalog plan_again (f).

    ``CATALOG_OBSERVATION_PROVEN`` stays False until BOTH guard tests pass;
    a failure lists the catalog reads outside a read owner (R1 still owed);
    each guard run prints the served-vs-fallback owner names."""

    def imports_absent(self):
        from tests.critical.test_update_layout_framework_predecessor import (
            LegacyFixture,
            commit,
        )

        LegacyFixture.setUpClass.__func__(type(self))
        self.addCleanup(type(self).doClassCleanups)
        LegacyFixture.setUp(self)
        commit(self.root)

    def imports_bearing(self):
        from tests.critical.test_update_layout_catalog_pcat import (
            CatalogPredecessorTests,
        )

        CatalogPredecessorTests.setUp(self)

    def guarded_derive(self):
        """Strict catalog DERIVE under ONE modeled origin scope (issuance,
        recording, serving). Equality: the exact PUBLIC plan (canonical JSON)
        and the selection contract (``selection_equivalence_data``: every
        field by DATA; each component endpoint's producer transition by DATA
        plus ISSUANCE AUTHORITY of its callbacks). No callback is
        canonicalized or ignored."""
        from literate_ai.adapters.project_layout_catalog_continuation import (
            selection_equivalence_data,
        )
        from tests.critical.test_update_layout_catalog_pcat import modeled_origin

        def plan(value):
            try:
                return ("plan", _owner_catalog_plan(self.root, value))
            except ProjectLayoutPlanError as exc:
                # A typed owner refusal is an outcome too: DERIVE must
                # reproduce it exactly (code and message), never pass it.
                return ("error", exc.code, str(exc))

        with modeled_origin():
            value, _plan = predecessor.metadata_predecessor(self.root, (_REFERENCE,))
            with recording() as record:
                recorded = plan(value)
            outcomes = record._recorder.outcomes
            served = [o.name for o in outcomes if o.encoded is not None]
            fallback = [o.name for o in outcomes if o.encoded is None]
            print(f"\ncatalog owners served={served} fallback={fallback}")
            observation = record.observation(
                recorded[1][0]["plan_identity"] if recorded[0] == "plan" else recorded
            )
            self.assertIsNotNone(observation, f"unencodable owners: {fallback}")
            attempts = []
            with ExitStack() as stack:
                server = stack.enter_context(serving(observation.outcomes, live=False))
                _guard(stack, attempts)
                try:
                    derived = plan(value)
                except IoAttempt:
                    derived = None
            self.assertEqual(attempts, [], "catalog reads outside a read owner")
            self.assertEqual(server.position, len(observation.outcomes))
            self.assertIsNotNone(derived)
            self.assertEqual(derived[0], recorded[0], (derived, recorded))
            if recorded[0] == "plan":
                (r_public, r_selection, r_approvals) = recorded[1]
                (d_public, d_selection, d_approvals) = derived[1]
                self.assertEqual(d_approvals, r_approvals)
                self.assertEqual(
                    json.dumps(d_public, sort_keys=True),
                    json.dumps(r_public, sort_keys=True),
                )
                self.assertEqual(
                    canonical(selection_equivalence_data(d_selection)),
                    canonical(selection_equivalence_data(r_selection)),
                )
            else:
                self.assertEqual(derived, recorded)  # exact typed-refusal parity
            # The fresh OBSERVE in the SAME origin scope is equal.
            self.assertTrue(observe_again(observation)[0])
            return recorded

    def test_guard_passes_on_the_imports_absent_fixture(self):
        """The intentionally ABSENT-provenance shape is kept (int20, J): the
        catalog owner's contract is a typed refusal when its required
        producer record is missing; the guarded DERIVE reproduces exactly
        that refusal (nothing fabricated, no empty imports record)."""
        self.imports_absent()
        self.assertFalse((self.root / "litai/.literate/imports.json").exists())
        self.assertFalse((self.root / ".literate/imports.json").exists())
        outcome = self.guarded_derive()
        self.assertEqual(outcome[0], "error", outcome)
        self.assertEqual(outcome[1], "project.layout.provenance_missing", outcome)
        self.assertIn(
            "required producer record is missing: litai/.literate/imports.json",
            outcome[2],
        )

    def test_guard_passes_on_the_imports_bearing_pcat_fixture(self):
        """The genuine imports-bearing pcat fixture plans under the catalog
        owner's own (empty, as pcat) approval scope."""
        self.imports_bearing()
        outcome = self.guarded_derive()
        self.assertEqual(outcome[0], "plan", outcome)
        public, _selection, approvals = outcome[1]
        self.assertEqual(approvals, ())
        self.assertTrue(public["applicable"], public)

    def issue_catalog(self, calls):
        """A REAL catalog predecessor; its plan_again is counted."""
        from literate_ai.adapters.project_layout_catalog_predecessor import (
            catalog_predecessor,
        )

        value, _plan = predecessor.metadata_predecessor(self.root, (_REFERENCE,))
        # Per-owner approval scope (int20, J), as production issues P_cat.
        public, selection, approvals = _owner_catalog_plan(self.root, value)
        self.assertTrue(public["applicable"], public)

        def plan_again(approvals, previous=value):
            calls.append(approvals)
            return _catalog_plan(self.root, approvals, previous)

        return catalog_predecessor(public, selection, approvals, plan_again=plan_again)

    def reprove(self, value):
        try:
            value.require_current()
            return ("ok",)
        except ProjectLayoutPlanError as exc:
            return ("error", exc.code, str(exc))

    def test_catalog_currentness_gate_off_and_on(self):
        from literate_ai.adapters import project_layout_catalog_predecessor as cat

        self.imports_bearing()
        original = self.target.read_bytes()
        results = {}
        from tests.critical.test_update_layout_catalog_pcat import modeled_origin

        for proven in (False, True):
            # ONE modeled origin scope around issuance, every currentness
            # check (each fresh OBSERVE included), the negative case and
            # both gate settings; the production origin read is unchanged.
            with (
                modeled_origin(),
                patch.object(cat, "CATALOG_OBSERVATION_PROVEN", proven),
            ):
                calls = []
                value = self.issue_catalog(calls)
                unchanged = [self.reprove(value) for _ in range(3)]
                unchanged_calls = len(calls)
                # Changed state: the imported catalog item's bytes.
                self.target.write_bytes(original + b"\nchanged\n")
                changed = self.reprove(value)
                changed_calls = len(calls) - unchanged_calls
                self.target.write_bytes(original)
                results[proven] = (unchanged, changed, unchanged_calls, changed_calls)
        off, on = results[False], results[True]
        self.assertEqual(off[0], [("ok",)] * 3)
        self.assertEqual(on[0], off[0])  # same currentness, unchanged root
        self.assertNotEqual(off[1], ("ok",))  # the change is refused
        self.assertEqual(on[1], off[1])  # same typed outcome, changed root
        self.assertEqual(off[2], 3)  # full plan_again at every boundary
        self.assertEqual(on[2], 1)  # recorded once; later boundaries reuse
        # Positive control: the spy (bound at issuance as plan_again itself)
        # observes the forced fallback on the changed root, gate on and off.
        self.assertEqual(off[3], 1)
        self.assertGreaterEqual(on[3], 1)


if __name__ == "__main__":
    unittest.main()

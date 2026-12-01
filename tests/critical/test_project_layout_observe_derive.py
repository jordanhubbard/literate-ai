"""M.OBSERVE / pure M.DERIVE for the real metadata owner (PROJECT-LAYOUT-001).

Requires an on-disk legacy-root fixture (``initialize_root``): NOT run under
the capacity hold. In-memory ledger semantics are covered separately by
``test_project_layout_observation_ledger``.

* I/O guard: ``_read_selection`` is recorded once; then DERIVE runs with its
  owner calls answered from the recorded observation while every
  filesystem, process and native primitive raises. The result must be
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
import io
import json
import os
import shutil
import subprocess
import tempfile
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
    (os, "stat"),
    (os, "lstat"),
    (os, "fstat"),
    (os, "open"),
    (os, "read"),
    (os, "scandir"),
    (os, "listdir"),
    (os, "readlink"),
    (os, "access"),
    (os, "getxattr"),
    (os, "listxattr"),
    (os, "statvfs"),
    (os, "posix_spawn"),
    (os, "fork"),
    (builtins, "open"),
    (io, "open"),
    (subprocess, "Popen"),
)


class IoAttempt(AssertionError):
    pass


def _guard(stack, attempts):
    for module, name in _GUARDED:
        if not hasattr(module, name):
            continue

        def blocked(*args, _name=f"{module.__name__}.{name}", **kwargs):
            attempts.append((_name, args[:1]))
            raise IoAttempt(f"DERIVE performed I/O: {_name}{args[:1]!r}")

        stack.enter_context(patch.object(module, name, blocked))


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
        value, _plan = predecessor.metadata_predecessor(self.root, (_REFERENCE,))
        calls = []
        original = migration._read_selection

        def counted(*args, **kwargs):
            calls.append(args)
            return original(*args, **kwargs)

        with patch.object(migration, "_read_selection", counted):
            value.require_current()
            value.require_current()
        self.assertEqual(calls, [])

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
            expected = (
                ("ok",)
                if full[1] == canonical(_plan["plan_identity"])
                else (
                    "error",
                    "plan_stale",
                    "the metadata predecessor's inputs changed",
                )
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


if __name__ == "__main__":
    unittest.main()


@unittest.skipUnless(os.name == "posix", "metadata owner fixture")
class CatalogObserveDeriveTests(unittest.TestCase):
    """C.OBSERVE / C.DERIVE readiness for catalog plan_again (f).

    ``CATALOG_OBSERVATION_PROVEN`` stays False until the guard test passes
    on the imports-absent AND imports-bearing (pcat) fixtures; its failure
    message lists every catalog read that bypasses a read owner (the R1
    ledger still owed)."""

    def setUp(self):
        from tests.critical.test_update_layout_framework_predecessor import (
            LegacyFixture,
            commit,
        )

        fixture = LegacyFixture()
        fixture.setUpClass() if hasattr(fixture, "setUpClass") else None
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        self.root = fixture.root
        commit(self.root)

    def plan(self, value):
        from literate_ai.adapters.project_layout_planning import (
            plan_contained_catalog_continuation,
        )
        from tests.critical.test_update_layout_framework_predecessor import (
            modeled_origin,
        )

        with modeled_origin():
            return plan_contained_catalog_continuation(
                self.root, (_REFERENCE,), predecessor=value
            )

    def test_catalog_derive_reads_only_through_owners(self):
        value, _plan = predecessor.metadata_predecessor(self.root, (_REFERENCE,))
        with recording() as record:
            recorded = self.plan(value)
        observation = record.observation(recorded)
        self.assertIsNotNone(observation, "every catalog owner outcome encodable")
        attempts = []
        with ExitStack() as stack:
            stack.enter_context(serving(observation.outcomes, live=False))
            _guard(stack, attempts)
            try:
                derived = self.plan(value)
            except IoAttempt:
                derived = None
        self.assertEqual(attempts, [], "catalog reads outside a read owner")
        self.assertEqual(canonical(derived), canonical(recorded))

    def test_gate_on_and_off_give_the_same_currentness(self):
        from literate_ai.adapters import project_layout_catalog_predecessor as cat

        outcomes = []
        for proven in (False, True):
            with patch.object(cat, "CATALOG_OBSERVATION_PROVEN", proven):
                value, _plan = predecessor.metadata_predecessor(
                    self.root, (_REFERENCE,)
                )
                outcomes.append(
                    _outcome(lambda value=value: canonical(self.plan(value)[0]))
                )
        self.assertEqual(outcomes[0], outcomes[1])

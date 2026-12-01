"""G3 for the framework owner: owner-scoped source walk on a large application.

STATUS (G3 alternative A, design §9 as amended): one explicit operation ledger
charges every opened or stat'ed node BEFORE the I/O. Framework scope,
directories, Markdown link consumers, reference-target probes and closing stay
within ``_MAX_ENTRIES`` (8192). Literal-consumer candidates have their own
bound in the same ledger: ``_MAX_CANDIDATES`` (65536) distinct nodes and
``_MAX_CANDIDATE_BYTES`` (1 GiB) of candidate bytes ACTUALLY read per
operation (re-scans included, size plus one probe byte reserved before each
read), ``_MAX_FILE`` (16 MiB) per file. Beyond a bound a candidate is typed
unresolved, or a re-read refuses typed before the read. A changed candidate
is NAMED by the currentness refusal.

PROJECT-LAYOUT-001. Evidence class: CURRENT-source ``LEGACY_ROOT_FIXTURE``
real owner round-trips (NOT the published 1.3.1 large-application fixture,
NOT native qualification; the published E/I large-tree matrix stays open).
Codex counters:

- ``codex-project-layout-framework-large-application-counter.json``: 8,300
  application assets in 83 directories. The plan is APPLICABLE in both modes
  with complete reference-consumer semantics. The original ZERO-asset-stat
  demand is replaced (approved alternative A) by complete charged coverage:
  every asset is charged once as a candidate and stat'ed, none is opened,
  and the framework class stays within 8192.
- ``codex-project-layout-framework-incoming-reference-counter.json``: an
  application Markdown document linking to a moved framework document, and
  the same reference as a non-Markdown literal, must still block before any
  write (typed ``original-reference-consumer``) in both modes; an explicit
  ``--rewrite-reference`` decision plans the reviewed link rewrite, bound
  into the plan identity, and nothing is written.
- ``codex-project-layout-framework-reference-family-counter.json``: literal
  consumers are any application file (SQL, extensionless text), stream-scanned
  for the moved-path bytes; nothing is narrowed by filename. A candidate
  beyond the owner's byte bounds is a typed unresolved blocker.
- An unknown member inside a whole framework item still blocks.
- G3-A counters: >64 MiB of non-empty application bytes plans applicable;
  65,600 candidates (just over 65536) and >1 GiB of candidate reads (one
  pass, or cumulative over passes) are typed; a file growing after it was
  observed is refused without reading past its reservation; in-place edit,
  add, remove and same-bytes substitution are each NAMED; portable-alias and
  hard-link collisions are typed and never double-charged.
"""

from __future__ import annotations

import contextlib
import json
import os
import shutil
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from literate_ai.adapters import project_layout_framework_observation as observation
from literate_ai.adapters import project_layout_predecessor as predecessor
from literate_ai.adapters.project_layout_framework_ingress import (
    close_observed_framework_selection,
    observe_existing_framework_authority,
    read_existing_framework_authority,
    require_current_observed_framework_selection,
)
from literate_ai.adapters.project_layout_planning import (
    ProjectLayoutPlanError,
    observe_project_layout,
)
from literate_ai.adapters.project_scaffold_placement import ScaffoldLayout
from tests.critical.test_update_layout_framework_predecessor import (
    _REFERENCE,
    commit,
    modeled_origin,
)
from tests.support.fixtures_test_repository_initialization_e2e import initialize_root

_GUIDE = "application-notes/guide.md"
_LITERAL = "application-notes/guide.py"
_ITEM_UNKNOWN = "skills/agent/release-project/unknown-member.bin"


def _assets(root):
    rows = {}
    for directory in sorted((root / "application-assets").iterdir()):
        for path in sorted(directory.iterdir()):
            value = path.lstat()
            rows[path.relative_to(root).as_posix()] = (
                value.st_ino,
                value.st_mode,
                value.st_size,
                value.st_mtime_ns,
            )
    return rows


def _measure(label, row):
    """Append one measured operation row when ``LITAI_G3_MEASURE`` names a
    file (evidence only; nothing is asserted from it)."""
    target = os.environ.get("LITAI_G3_MEASURE")
    if target:
        with open(target, "a", encoding="utf-8") as stream:
            stream.write(json.dumps({"label": label, **row}, sort_keys=True) + "\n")


class _FrameworkScopeFixture(unittest.TestCase):
    DIRECTORIES = 83
    FILES = 100
    # Non-empty fixtures: stream scans of assets are expected (recorded in
    # ``scans``); a retained ``_read`` of an asset is never expected.
    SCANS_EXPECTED = False

    @classmethod
    def setUpClass(cls):
        temporary = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temporary.cleanup)
        cls.template = Path(temporary.name).resolve() / "template"
        initialize_root(cls.template, _layout=ScaffoldLayout.LEGACY_ROOT_FIXTURE)
        for index in range(cls.DIRECTORIES):
            directory = cls.template / "application-assets" / f"d{index:02d}"
            directory.mkdir(parents=True)
            for item in range(cls.FILES):
                (directory / f"a{item:03d}.bin").write_bytes(b"")

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve() / "project"
        shutil.copytree(self.template, self.root)
        # Audit every leaf OPEN (read or stream scan) of an asset; native
        # facts of empty candidates are stat'ed, never opened.
        self.touched = []
        original_read, original_scan = observation._read, observation._scan

        def read(cursor, name, path, before):
            if "application-assets" in Path(path).parts:
                self.touched.append(str(path))
            return original_read(cursor, name, path, before)

        self.scans = []

        def scan(cursor, name, path, before, pattern):
            if "application-assets" in Path(path).parts:
                (self.scans if self.SCANS_EXPECTED else self.touched).append(
                    (str(path), before.st_size) if self.SCANS_EXPECTED else str(path)
                )
            return original_scan(cursor, name, path, before, pattern)

        self.audit = (
            patch.object(observation, "_read", read),
            patch.object(observation, "_scan", scan),
        )

    @contextlib.contextmanager
    def read_audit(self, label="operation"):
        """Design §9 R: record every DISTINCT node the WHOLE framework
        observation operation stat'ed (``_named``), across scope capture,
        closing and reference-target capture alike, and the operation
        ledger(s) it charged (``ledgers``). The framework class stays within
        ``_MAX_ENTRIES``; candidates within ``_MAX_CANDIDATES``."""
        if not hasattr(self, "captures"):
            self.captures, self.ledgers = [], []
        operation, ledgers = set(), []
        self.captures.append(operation)
        self.ledgers.append(ledgers)
        original_named, original_budget = observation._named, observation._budget

        def named(cursor, name):
            operation.add((os.fstat(cursor).st_ino, name))
            return original_named(cursor, name)

        def budget():
            state = original_budget()
            if not any(state is seen for seen in ledgers):
                ledgers.append(state)
            return state

        started = time.perf_counter()
        with (
            patch.object(observation, "_named", named),
            patch.object(observation, "_budget", budget),
        ):
            try:
                yield ledgers
            finally:
                for state in ledgers:
                    self.assert_ledger(state)
                    _measure(
                        f"{type(self).__name__}.{self._testMethodName}:{label}",
                        {
                            "seconds": round(time.perf_counter() - started, 2),
                            "framework_class": len(state["charged"]),
                            "candidate_class": len(state["candidates"]),
                            "candidate_bytes_read": state["candidate_scanned"],
                            "candidate_reads": state["scans"],
                            "distinct_named": len(operation),
                        },
                    )

    def assert_ledger(self, state):
        """The approved bound, from the operation ledger itself."""
        self.assertLessEqual(len(state["charged"]), observation._MAX_ENTRIES)
        self.assertLessEqual(len(state["candidates"]), observation._MAX_CANDIDATES)
        self.assertLessEqual(
            state["candidate_scanned"], observation._MAX_CANDIDATE_BYTES
        )
        # One class per node: never charged twice.
        self.assertFalse(state["charged"] & state["candidates"])

    def standalone_current(self, selection):
        """Revalidate AFTER the initial observation context ended: the
        currentness entry must be ONE shared read operation (every scope,
        closing and reference-target read in it charges the same budget)."""
        self.assertIsNone(observation._OPERATION.get())
        budgets = []
        with (
            modeled_origin(),
            self.audit[0],
            self.audit[1],
            self.read_audit("standalone-currentness") as ledgers,
        ):
            # ONE composed collector: chain THROUGH read_audit's collector
            # (looked up after it is installed), never around it.
            collector = observation._budget

            def budget():
                state = collector()
                budgets.append(id(state))
                return state

            with patch.object(observation, "_budget", budget):
                require_current_observed_framework_selection(selection)
        self.assertTrue(budgets)
        self.assertEqual(len(set(budgets)), 1, "independent read budgets")
        self.assertEqual(len(ledgers), 1)
        self.assertEqual(self.touched, [])
        return ledgers[0]

    def consumers(self, public):
        return [
            row["path"]
            for row in public["required_owners"]
            if row["owner"] == "original-reference-consumer"
        ]

    def write(self, relative, content):
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content)

    def planned(self, approved=()):
        # A Git toplevel, so the native read after the metadata apply needs
        # no composite envelope (the no-Git admission is covered elsewhere).
        if not (self.root / ".git").exists():
            commit(self.root)
        value, plan = predecessor.metadata_predecessor(self.root, (_REFERENCE,))
        self.assertTrue(plan["applicable"])
        self.plan = plan
        before = _assets(self.root)
        with (
            modeled_origin(),
            self.audit[0],
            self.audit[1],
            self.read_audit("prospective") as ledgers,
        ):
            public, selection = observe_existing_framework_authority(
                observe_project_layout(self.root, predecessor=value),
                **({"approved_references": approved} if approved else {}),
            )
        self.addCleanup(close_observed_framework_selection, selection)
        self.assertEqual(len(ledgers), 1, "one operation ledger")
        self.ledger = ledgers[0]
        self.assertEqual(self.touched, [])
        self.assertEqual(_assets(self.root), before)
        return plan, public, selection

    def native(self, plan, approved=()):
        from literate_ai.adapters.project_layout_migration import (
            apply_legacy_layout_migration,
        )

        apply_legacy_layout_migration(
            self.root,
            plan["plan_identity"],
            acknowledge=True,
            references=(_REFERENCE,),
            place_forward_skills=False,
        )
        before = _assets(self.root)
        with (
            modeled_origin(),
            self.audit[0],
            self.audit[1],
            self.read_audit("native") as ledgers,
        ):
            public, selection = read_existing_framework_authority(
                self.root, **({"approved_references": approved} if approved else {})
            )
        self.addCleanup(close_observed_framework_selection, selection)
        self.assertEqual(len(ledgers), 1, "one operation ledger")
        self.ledger = ledgers[0]
        self.assertEqual(self.touched, [])
        self.assertEqual(_assets(self.root), before)
        return public, selection


def _asset_keys(root):
    """The ledger key of every application asset (regular files only)."""
    return {
        (str(root), path.relative_to(root).as_posix())
        for directory in (root / "application-assets").iterdir()
        for path in directory.iterdir()
    }


def _application_directory_keys(root):
    """The consumer-side directories: admitted with room in both classes,
    then promoted to the framework class by their own charged stat."""
    base = root / "application-assets"
    return {(str(root), "application-assets")} | {
        (str(root), path.relative_to(root).as_posix()) for path in base.iterdir()
    }


@unittest.skipUnless(os.name == "posix", "metadata owner fixture")
class LargeApplicationFrameworkScopeTests(_FrameworkScopeFixture):
    """8,300 application assets (Codex large-application counter), the
    ORIGINAL positive fixture. Complete reference-consumer semantics examine
    every application member; under the amended design §9 (alternative A)
    the candidates are charged to the ledger's candidate class, so the plan
    is APPLICABLE in both modes while the framework class stays within 8192."""

    def assert_complete_candidate_coverage(self, ledger):
        assets = _asset_keys(self.root)
        self.assertEqual(len(assets), self.DIRECTORIES * self.FILES)
        # Every asset is charged exactly once (a set member, one class) as a
        # candidate; none is charged to the framework class.
        self.assertTrue(assets <= ledger["candidates"])
        self.assertFalse(assets & ledger["charged"])
        self.assertEqual(
            {key for key in ledger["candidates"] if "application-assets" in key[1]},
            assets,
        )
        # Every application directory is in the framework class (<= 8192).
        self.assertTrue(_application_directory_keys(self.root) <= ledger["charged"])
        self.assertLessEqual(len(ledger["charged"]), observation._MAX_ENTRIES)
        self.assertLessEqual(len(ledger["candidates"]), observation._MAX_CANDIDATES)
        # All assets are empty: stat'ed, never opened, nothing read.
        self.assertEqual(ledger["candidate_scanned"], 0)
        self.assertEqual(ledger["scans"], 0)
        self.assertEqual(ledger["candidate_exhausted"], [])
        self.assertEqual(ledger["exhausted"], [])

    def test_large_application_read_set_is_bounded(self):
        """Codex's original counter, KEPT: an APPLICABLE plan for 8,300
        assets. Its ZERO-asset-stat assertion was unsatisfiable with complete
        reference-consumer semantics (any application file may hold a moved
        framework path; only a stat proves an empty file empty) and is
        REPLACED, as approved (G3 alternative A), by complete charged
        coverage within the amended bound: every asset stat'ed and charged
        once as a candidate, none opened, framework class within 8192.
        Applicable-plan, currentness and preservation assertions remain."""
        stats = set()
        original = observation._named

        def named(cursor, name):
            if name.endswith(".bin") and name.startswith("a"):
                stats.add((os.fstat(cursor).st_ino, name))
            return original(cursor, name)

        with patch.object(observation, "_named", named):
            plan, public, selection = self.planned()
        self.assertTrue(public["applicable"], public["required_owners"])
        self.assertEqual(public["required_owners"], [])
        self.assertNotIn("application-assets/", dict(selection.coordinate_map))
        # Replaces ``assertEqual(stats, [])``: every asset stat'ed.
        self.assertEqual(len(stats), self.DIRECTORIES * self.FILES)
        self.assert_complete_candidate_coverage(self.ledger)
        # Currentness: ONE shared ledger, the same complete coverage.
        self.assert_complete_candidate_coverage(self.standalone_current(selection))
        # Fresh native (closing included): applicable, same coverage, and
        # preservation (``native`` compares the application census).
        live, live_selection = self.native(plan)
        self.assertTrue(live["applicable"], live["required_owners"])
        self.assert_complete_candidate_coverage(self.ledger)
        self.assert_complete_candidate_coverage(self.standalone_current(live_selection))


@unittest.skipUnless(os.name == "posix", "metadata owner fixture")
class CandidateNodeExhaustionTests(_FrameworkScopeFixture):
    """65,600 empty candidates: just over ``_MAX_CANDIDATES`` (65536). The
    operation stops at the bound with ONE typed ``unresolved-consumer`` row
    naming the bound and where it stopped; nothing later is stat'ed."""

    DIRECTORIES = 656
    FILES = 100

    def test_candidate_bound_is_a_typed_unresolved_stop(self):
        self.assertGreater(self.DIRECTORIES * self.FILES, observation._MAX_CANDIDATES)
        held = []
        original = observation._capture_bound_source_scope

        def capture(*args, **kwargs):
            result = original(*args, **kwargs)
            held.append(result[2])
            return result

        with patch.object(observation, "_capture_bound_source_scope", capture):
            plan, public, selection = self.planned()
        self.assertFalse(public["applicable"])
        rows = [
            row
            for row in public["required_owners"]
            if row["path"].startswith("application-assets/")
        ]
        self.assertEqual(len(rows), 1, public["required_owners"])
        stops = [
            row
            for capture_rows in held
            for row in capture_rows
            if row["kind"] == "unresolved-consumer"
        ]
        self.assertTrue(stops)
        self.assertEqual({row["path"] for row in stops}, {rows[0]["path"]})
        self.assertIn(str(observation._MAX_CANDIDATES), stops[0]["reason"])
        self.assertEqual(len(self.ledger["candidates"]), observation._MAX_CANDIDATES)
        self.assertEqual(self.ledger["candidate_exhausted"], [rows[0]["path"]])
        self.assertEqual(self.ledger["exhausted"], [])
        self.assertLessEqual(len(self.ledger["charged"]), observation._MAX_ENTRIES)
        # Currentness reproduces the same stop in ONE ledger, within bound.
        current = self.standalone_current(selection)
        self.assertEqual(len(current["candidates"]), observation._MAX_CANDIDATES)
        self.assertEqual(current["candidate_exhausted"], [rows[0]["path"]])
        # Fresh native: the framework class is NOT exhausted by candidates,
        # so closing completes and the plan is the same typed BLOCKED state.
        live, _selection = self.native(plan)
        self.assertFalse(live["applicable"])
        self.assertEqual(
            [
                row["path"]
                for row in live["required_owners"]
                if row["path"].startswith("application-assets/")
            ],
            [rows[0]["path"]],
        )
        self.assertEqual(len(self.ledger["candidates"]), observation._MAX_CANDIDATES)


@unittest.skipUnless(os.name == "posix", "metadata owner fixture")
class BoundedApplicationConsumerTests(_FrameworkScopeFixture):
    """An application WITHIN the read bound: complete consumer semantics
    (Markdown links, Python/SQL/extensionless literals, typed unresolved for
    unscannable bytes) and an applicable plan when nothing references a
    moved framework path. Every capture's read set stays bounded."""

    DIRECTORIES = 8
    FILES = 25

    def tearDown(self):
        for capture in getattr(self, "captures", []):
            self.assertLessEqual(len(capture), observation._MAX_ENTRIES)

    def test_application_within_the_bound_plans_applicable(self):
        plan, public, selection = self.planned()
        self.assertTrue(public["applicable"], public["required_owners"])
        self.assertNotIn("application-assets/", dict(selection.coordinate_map))
        live, _selection = self.native(plan)
        self.assertTrue(live["applicable"], live["required_owners"])

    def test_standalone_currentness_is_one_bounded_read_operation(self):
        plan, _public, selection = self.planned()
        self.standalone_current(selection)
        _live, live_selection = self.native(plan)
        self.standalone_current(live_selection)

    def test_unknown_member_of_a_framework_item_still_blocks(self):
        self.write(_ITEM_UNKNOWN, b"unknown\n")
        _plan, public, _selection = self.planned()
        self.assertFalse(public["applicable"])
        self.assertTrue(
            any(
                row["path"].startswith("skills/agent/release-project/")
                for row in public["required_owners"]
            ),
            public["required_owners"],
        )

    def test_incoming_markdown_reference_blocks_then_rewrites_by_decision(self):
        original = b"[Layout](../docs/user/project-layout.md)\n"
        self.write(_GUIDE, original)
        plan, public, _selection = self.planned()
        self.assertFalse(public["applicable"])
        self.assertEqual(self.consumers(public), [_GUIDE])
        self.assertEqual(public["reference_edits"], {})
        _plan, approved, selection = self.planned((_GUIDE,))
        self.assertTrue(approved["applicable"], approved["required_owners"])
        row = approved["reference_edits"][_GUIDE]
        self.assertEqual(row["owner"], "approved-application-reference")
        self.assertEqual(
            row["reference_change"],
            [
                {
                    "line": 1,
                    "from": "../docs/user/project-layout.md",
                    "to": "../litai/docs/user/project-layout.md",
                }
            ],
        )
        self.assertNotEqual(approved["plan_identity"], public["plan_identity"])
        self.assertEqual((self.root / _GUIDE).read_bytes(), original)
        live, _selection = self.native(plan)
        self.assertFalse(live["applicable"])
        self.assertEqual(self.consumers(live), [_GUIDE])
        with modeled_origin(), self.audit[0], self.audit[1]:
            rewritten, decided = read_existing_framework_authority(
                self.root, approved_references=(_GUIDE,)
            )
        self.addCleanup(close_observed_framework_selection, decided)
        self.assertTrue(rewritten["applicable"], rewritten["required_owners"])
        self.assertEqual(
            rewritten["reference_edits"][_GUIDE]["reference_change"],
            row["reference_change"],
        )
        self.assertEqual((self.root / _GUIDE).read_bytes(), original)
        self.assertEqual(self.touched, [])

    def literal(self, path, content):
        self.write(path, content)
        plan, public, _selection = self.planned()
        self.assertFalse(public["applicable"])
        self.assertEqual(self.consumers(public), [path])
        live, _selection = self.native(plan)
        self.assertFalse(live["applicable"])
        self.assertEqual(self.consumers(live), [path])

    def test_incoming_literal_reference_blocks_in_both_modes(self):
        self.literal(_LITERAL, b'LAYOUT_DOCUMENT = "docs/user/project-layout.md"\n')

    def test_incoming_sql_literal_reference_blocks_in_both_modes(self):
        # Codex reference-family counter: no filename/language narrowing.
        self.literal(
            "application-notes/guide.sql",
            b"-- Layout documentation: docs/user/project-layout.md\nSELECT 1;\n",
        )

    def test_incoming_literal_in_any_text_file_blocks(self):
        self.literal(
            "application-notes/NOTES",
            b"see docs/user/project-layout.md for the layout\n",
        )

    def test_unscannable_candidate_is_a_typed_unresolved_blocker(self):
        path = self.root / "application-notes" / "huge.dat"
        path.parent.mkdir()
        with path.open("wb") as stream:
            stream.truncate(observation._MAX_FILE + 1)
        _plan, public, _selection = self.planned()
        self.assertFalse(public["applicable"])
        self.assertIn(
            "application-notes/huge.dat",
            [row["path"] for row in public["required_owners"]],
        )


@unittest.skipUnless(os.name == "posix", "metadata owner fixture")
class FrameworkDirectoryBoundTests(_FrameworkScopeFixture):
    """8,300 discovered application DIRECTORIES: directories stay in the
    framework class, so their union with the framework, probe and closing
    reads reaches 8192 and the walk stops TYPED before stat'ing a member
    without room for a possible directory."""

    DIRECTORIES = 8300
    FILES = 0

    def test_directory_union_over_8192_is_typed_before_the_stat(self):
        stats = set()
        original = observation._named

        def named(cursor, name):
            stats.add(name)
            return original(cursor, name)

        with patch.object(observation, "_named", named):
            plan, public, _selection = self.planned()
        self.assertFalse(public["applicable"])
        rows = [
            row
            for row in public["required_owners"]
            if row["path"].startswith("application-assets/")
        ]
        self.assertEqual(len(rows), 1, public["required_owners"])
        stop = rows[0]["path"]
        self.assertEqual(self.ledger["exhausted"], [stop])
        self.assertEqual(len(self.ledger["charged"]), observation._MAX_ENTRIES)
        self.assertFalse(
            [key for key in self.ledger["candidates"] if "application-assets" in key[1]]
        )
        # The stop member was never stat'ed: refused before the I/O.
        self.assertNotIn(stop.rsplit("/", 1)[-1], stats)
        # Fresh native: the metadata capture runs inside the ledger, so the
        # closing keys are already charged; the walk takes the same typed
        # stop and the plan is BLOCKED by that row (never applicable).
        live, _selection = self.native(plan)
        self.assertFalse(live["applicable"])
        live_rows = [
            row
            for row in live["required_owners"]
            if row["path"].startswith("application-assets/")
        ]
        self.assertEqual(len(live_rows), 1, live["required_owners"])
        self.assertEqual(len(self.ledger["charged"]), observation._MAX_ENTRIES)
        self.assertEqual(self.ledger["exhausted"], [live_rows[0]["path"]])


_MIB = 1024 * 1024


@unittest.skipUnless(os.name == "posix", "metadata owner fixture")
class CandidateBytesTests(_FrameworkScopeFixture):
    """The candidate BYTE axis: the 1 GiB bound counts the candidate bytes
    ACTUALLY read by one operation (every scan, re-scans included; size plus
    one growth-probe byte reserved before each read), 16 MiB per file."""

    DIRECTORIES = 1
    FILES = 0
    SCANS_EXPECTED = True

    def assets(self, count, size, *, sparse=False):
        directory = self.root / "application-assets" / "d00"
        chunk = (b"application bytes, no framework literal\n" * (_MIB // 16))[:_MIB]
        for index in range(count):
            path = directory / f"a{index:03d}.bin"
            if sparse:
                with path.open("wb") as stream:
                    stream.truncate(size)
            else:
                path.write_bytes(chunk * (size // _MIB))
        return directory

    def scanned_bytes(self):
        return sum(size + 1 for _path, size in self.scans)

    def test_non_empty_application_over_64_mib_plans_applicable(self):
        """The independent positive axis: 70 MiB of non-empty application
        bytes (> the old 64 MiB scan bound) plans APPLICABLE in both modes;
        every asset is stream-scanned, none retained, each scan charged."""
        self.assets(70, _MIB)
        total = 70 * _MIB
        self.assertGreater(total, observation._MAX_BYTES)
        plan, public, selection = self.planned()
        self.assertTrue(public["applicable"], public["required_owners"])
        self.assertEqual(public["required_owners"], [])
        paths = {Path(path).name for path, _size in self.scans}
        self.assertEqual(len(paths), 70)
        # Actual I/O charged: every pass's scans, never the distinct sum.
        self.assertEqual(self.ledger["candidate_scanned"], self.scanned_bytes())
        self.assertEqual(self.ledger["scans"], len(self.scans))
        self.assertGreaterEqual(self.ledger["candidate_scanned"], total + 70)
        self.assertEqual(self.ledger["candidate_scanned"] % (total + 70), 0)
        self.assertLessEqual(
            self.ledger["candidate_scanned"], observation._MAX_CANDIDATE_BYTES
        )
        self.scans.clear()
        live, _selection = self.native(plan)
        self.assertTrue(live["applicable"], live["required_owners"])
        self.assertEqual(self.ledger["candidate_scanned"], self.scanned_bytes())
        self.assertGreaterEqual(self.ledger["candidate_scanned"], total + 70)

    def assert_refused_before_the_cap(self, raised):
        self.assertEqual(
            raised.exception.code, "project.layout.reference_consumers_unresolved"
        )
        self.assertIn(str(observation._MAX_CANDIDATE_BYTES), raised.exception.message)
        self.assertIn("is not performed", raised.exception.message)
        # The refusal precedes the over-limit read: what was read fits.
        self.assertLessEqual(self.scanned_bytes(), observation._MAX_CANDIDATE_BYTES)

    def test_cumulative_rescans_over_1_gib_are_refused_typed(self):
        """640 MiB of distinct candidates (one pass fits) whose currentness
        re-scan would take the operation past 1 GiB: refused typed BEFORE the
        over-limit read (production constants)."""
        self.assets(40, 16 * _MIB, sparse=True)
        with self.assertRaises(ProjectLayoutPlanError) as raised:
            self.planned()
        self.assert_refused_before_the_cap(raised)
        self.assertGreater(len(self.scans), 40)  # a second pass started

    def test_just_over_1_gib_of_candidates_is_typed(self):
        """65 x 16 MiB: the first pass holds what does not fit typed
        unresolved (never scanned); the re-scan then refuses typed."""
        self.assets(65, 16 * _MIB, sparse=True)
        with self.assertRaises(ProjectLayoutPlanError) as raised:
            self.planned()
        self.assert_refused_before_the_cap(raised)
        first = [Path(path).name for path, _size in self.scans][:65]
        self.assertNotIn("a064.bin", first)

    def test_growth_after_observation_is_refused_within_the_reservation(self):
        """A candidate growing between its fstat and its read is refused
        typed; bytes read from it never exceed its size plus the charged
        one-byte probe."""
        directory = self.assets(1, _MIB)
        target = directory / "a000.bin"
        node = (target.stat().st_dev, target.stat().st_ino)
        real_read, real_fstat = os.read, os.fstat
        grown, reads = [], []

        def read(descriptor, count):
            value = real_fstat(descriptor)
            mine = (value.st_dev, value.st_ino) == node
            if mine and not grown:
                grown.append(True)
                with target.open("ab") as stream:
                    stream.write(b"x" * (4 * _MIB))
            data = real_read(descriptor, count)
            if mine:
                reads.append(len(data))
            return data

        with patch.object(os, "read", read):
            with self.assertRaises(ProjectLayoutPlanError) as raised:
                self.planned()
        self.assertTrue(grown)
        self.assertEqual(
            raised.exception.code, "project.layout.framework_source_changed"
        )
        self.assertIn("grew", raised.exception.message)
        self.assertLessEqual(sum(reads), _MIB + 1)


_EDITED = "application-assets/d03/a007.bin"


@unittest.skipUnless(os.name == "posix", "metadata owner fixture")
class CandidateChangeTests(_FrameworkScopeFixture):
    """Changes between the plan and a currentness entry are refused and each
    changed candidate is NAMED (path, change and before/after stamp rows).
    Collisions are typed and never double-charged."""

    DIRECTORIES = 8
    FILES = 25

    def refusal(self, selection, kind, path=_EDITED):
        with modeled_origin(), self.assertRaises(ProjectLayoutPlanError) as raised:
            require_current_observed_framework_selection(selection)
        error = raised.exception
        self.assertEqual(error.code, "project.layout.framework_observation_changed")
        self.assertIn(f"{path} ({kind})", error.message)
        rows = [row for row in error.rows if row["path"] == path]
        self.assertEqual(len(rows), 1, error.rows)
        self.assertEqual(rows[0]["change"], kind)
        self.assertNotEqual(rows[0]["before"], rows[0]["after"])
        return error

    def test_in_place_edit_is_named(self):
        _plan, public, selection = self.planned()
        self.assertTrue(public["applicable"], public["required_owners"])
        with open(self.root / _EDITED, "r+b") as handle:  # same inode
            handle.write(b"see docs/user/project-layout.md\n")
        self.refusal(selection, "changed-in-place")

    def test_added_candidate_is_named(self):
        _plan, _public, selection = self.planned()
        added = "application-assets/d03/new.txt"
        self.write(added, b"docs/user/project-layout.md\n")
        self.refusal(selection, "added", added)

    def test_removed_candidate_is_named(self):
        _plan, _public, selection = self.planned()
        (self.root / _EDITED).unlink()
        self.refusal(selection, "removed")

    def test_same_bytes_substitution_is_named(self):
        _plan, _public, selection = self.planned()
        target = self.root / _EDITED
        spare = target.with_name("spare.tmp")
        spare.write_bytes(target.read_bytes())  # same (empty) bytes
        os.replace(spare, target)  # another inode
        self.refusal(selection, "replaced")

    def test_native_in_place_edit_is_named(self):
        plan, _public, _selection = self.planned()
        live, selection = self.native(plan)
        self.assertTrue(live["applicable"], live["required_owners"])
        with open(self.root / _EDITED, "r+b") as handle:
            handle.write(b"LAYOUT = 'docs/user/project-layout.md'\n")
        self.refusal(selection, "changed-in-place")

    def test_portable_alias_collision_is_typed_and_unread(self):
        alias = "application-assets/d00/A000.bin"
        self.write(alias, b"")
        _plan, public, _selection = self.planned()
        self.assertFalse(public["applicable"])
        named = {row["path"] for row in public["required_owners"]}
        self.assertTrue(
            named & {alias, "application-assets/d00/a000.bin"},
            public["required_owners"],
        )
        root = str(self.root)
        for path in (alias, "application-assets/d00/a000.bin"):
            self.assertNotIn((root, path), self.ledger["candidates"])
            self.assertNotIn((root, path), self.ledger["charged"])

    def test_hard_link_collision_is_typed_and_charged_once(self):
        first = self.root / "application-assets/d00/a001.bin"
        second = "application-assets/d01/linked.bin"
        os.link(first, self.root / second)
        _plan, public, _selection = self.planned()
        self.assertFalse(public["applicable"])
        named = {row["path"] for row in public["required_owners"]}
        self.assertTrue(
            named & {second, "application-assets/d00/a001.bin"},
            public["required_owners"],
        )
        root = str(self.root)
        for path in (second, "application-assets/d00/a001.bin"):
            self.assertIn((root, path), self.ledger["candidates"])
            self.assertNotIn((root, path), self.ledger["charged"])
        self.assertEqual(self.touched, [])


class NestedChargeOwnerTests(unittest.TestCase):
    """``charged_captures`` composes: a nested owner's capture inside an
    outer ``framework_read_budget`` still charges the OUTER ledger before the
    read, and an exhausted outer ledger refuses the inner read."""

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve() / "tree"
        (self.root / "scope").mkdir(parents=True)
        (self.root / "scope" / "member.txt").write_bytes(b"member\n")

    def test_inner_capture_charges_the_outer_ledger(self):
        from literate_ai.adapters.project_layout_planning import (
            _capture,
            charged_captures,
        )

        inner = []
        with observation.framework_read_budget() as outer:
            with charged_captures(lambda root, path: inner.append(path)):
                _capture(self.root, selected_scopes=("scope",))
        self.assertIn((str(self.root), "scope/member.txt"), outer["charged"])
        self.assertIn("scope/member.txt", inner)
        self.assertEqual(
            {path for root, path in outer["charged"] if root == str(self.root)},
            set(inner),
        )

    def test_exhausted_outer_ledger_refuses_inner_reads(self):
        from literate_ai.adapters.project_layout_planning import (
            _capture,
            charged_captures,
        )

        inner = []
        with observation.framework_read_budget() as outer:
            outer["charged"].update(
                ("elsewhere", str(index)) for index in range(observation._MAX_ENTRIES)
            )
            with (
                charged_captures(lambda root, path: inner.append(path)),
                self.assertRaises(ProjectLayoutPlanError),
            ):
                _capture(self.root, selected_scopes=("scope",))
        self.assertEqual(inner, [])
        self.assertEqual(len(outer["charged"]), observation._MAX_ENTRIES)


@unittest.skipUnless(os.name == "posix", "POSIX directory-descriptor walk")
class DirEntryTypeFallbackTests(unittest.TestCase):
    """DT_UNKNOWN fallback (network filesystems): a DirEntry type query may
    stat. The walk never asks a DirEntry for a type; every consumer-side
    member is charged BEFORE its one no-follow stat, and the candidate cap
    refuses before any member beyond it is stat'ed."""

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve() / "tree"
        (self.root / "scope").mkdir(parents=True)
        (self.root / "scope" / "doc.md").write_bytes(b"framework\n")
        for directory in range(2):
            path = self.root / "app" / f"d{directory}"
            path.mkdir(parents=True)
            for item in range(4):
                (path / f"d{directory}f{item}.bin").write_bytes(b"")

    def capture(self):
        events = []
        real_scandir = os.scandir

        class Entry:
            """A DirEntry stand-in whose type queries always stat
            (simulated DT_UNKNOWN) and are recorded."""

            def __init__(self, entry):
                self._entry, self.name = entry, entry.name

            def _stat(self, method, *args, **kwargs):
                events.append(("stat", self.name))
                return getattr(self._entry, method)(*args, **kwargs)

            def is_dir(self, *args, **kwargs):
                return self._stat("is_dir", *args, **kwargs)

            def is_file(self, *args, **kwargs):
                return self._stat("is_file", *args, **kwargs)

            def is_symlink(self):
                return self._stat("is_symlink")

            def stat(self, *args, **kwargs):
                return self._stat("stat", *args, **kwargs)

        class Listing:
            def __init__(self, target):
                self._listing = real_scandir(target)

            def __enter__(self):
                return self

            def __exit__(self, *exc):
                self._listing.close()

            def __iter__(self):
                return (Entry(entry) for entry in self._listing)

        original_named = observation._named

        def named(cursor, name):
            events.append(("stat", name))
            return original_named(cursor, name)

        class Recorded(set):
            """Records each charge (no ``__len__`` override)."""

            def add(self, key):
                events.append(("charge", key[1].rsplit("/", 1)[-1]))
                super().add(key)

        value = os.lstat(self.root)
        expected = (value.st_dev, value.st_ino, value.st_mode)
        with observation.framework_read_budget() as state:
            state["charged"], state["candidates"] = Recorded(), Recorded()
            with (
                patch.object(os, "scandir", Listing),
                patch.object(observation, "_named", named),
            ):
                result = observation._capture_bound_source_scope(
                    self.root,
                    expected,
                    owner_scopes=(("scope",), ()),
                    consumer_literals=("scope/doc.md",),
                )
        return result, state, events

    def assert_charged_before_stat(self, events):
        charged = set()
        for kind, name in events:
            if kind == "charge":
                charged.add(name)
            else:
                self.assertIn(name, charged, f"{name} stat'ed before its charge")

    def test_every_member_is_charged_before_its_stat(self):
        _result, state, events = self.capture()
        self.assertTrue(events)
        self.assert_charged_before_stat(events)
        root = str(self.root)
        # Directories are promoted to the framework class; leaves stay.
        self.assertIn((root, "app"), state["charged"])
        self.assertIn((root, "app/d1"), state["charged"])
        self.assertNotIn((root, "app/d1"), state["candidates"])
        self.assertIn((root, "app/d1/d1f3.bin"), state["candidates"])
        self.assertIn((root, "scope/doc.md"), state["charged"])

    def test_prior_candidate_turned_directory_needs_a_framework_slot(self):
        """Codex promotion-boundary counter: a candidate charged by a first
        capture is replaced by a directory while the framework class is
        full. The re-stat in the next capture of the SAME operation needs a
        framework slot, so it is refused typed BEFORE the stat and nothing is
        promoted past 8192."""
        candidate = self.root / "app" / "d0" / "candidate.bin"
        candidate.write_bytes(b"")
        value = os.lstat(self.root)
        expected = (value.st_dev, value.st_ino, value.st_mode)
        arguments = {
            "owner_scopes": (("scope",), ()),
            "consumer_literals": ("scope/doc.md",),
        }
        key = (str(self.root), "app/d0/candidate.bin")
        with observation.framework_read_budget() as state:
            observation._capture_bound_source_scope(self.root, expected, **arguments)
            self.assertIn(key, state["candidates"])
            state["charged"].update(
                ("modelled", str(index))
                for index in range(observation._MAX_ENTRIES - len(state["charged"]))
            )
            candidate.unlink()
            candidate.mkdir()
            stats = []
            original = observation._named

            def named(cursor, name):
                stats.append(name)
                return original(cursor, name)

            with patch.object(observation, "_named", named):
                result = observation._capture_bound_source_scope(
                    self.root, expected, **arguments
                )
            self.assertEqual(len(state["charged"]), observation._MAX_ENTRIES)
            self.assertNotIn(key, state["charged"])
            self.assertNotIn("candidate.bin", stats)
        rows = [row for row in result[2] if row["kind"] == "unresolved-consumer"]
        self.assertTrue(rows, result[2])
        self.assertIn("no room for a possible directory", rows[0]["reason"])

    def test_candidate_cap_refuses_before_stating_beyond_it(self):
        with patch.object(observation, "_MAX_CANDIDATES", 3):
            result, state, events = self.capture()
        self.assert_charged_before_stat(events)
        self.assertEqual(len(state["candidates"]), 3)
        stats = [name for kind, name in events if kind == "stat"]
        leaves = [n for n in stats if n.startswith(("d0f", "d1f"))]
        self.assertEqual(len(set(leaves)), 3, stats)
        rows = [row for row in result[2] if row["kind"] == "unresolved-consumer"]
        self.assertEqual(len(rows), 1, result[2])
        self.assertIn("3 stat'ed literal-consumer candidates", rows[0]["reason"])
        self.assertNotIn(rows[0]["path"].rsplit("/", 1)[-1], stats)


@unittest.skipUnless(hasattr(os, "O_DIRECTORY"), "POSIX directory descriptors")
class RawReadBoundTests(unittest.TestCase):
    """Codex buffered-read counter at the UNDERLYING read(2) level: the leaf
    read helpers request at most the observed size plus ONE growth-probe
    byte, and a leaf that grows after its observation is refused without
    reading past that reservation (no buffered read-ahead)."""

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.leaf = self.root / "candidate.bin"
        self.leaf.write_bytes(b"x" * 100)
        self.cursor = os.open(self.root, os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, self.cursor)

    def grown_read(self, call):
        before = self.leaf.stat()
        node = (before.st_dev, before.st_ino)
        real_read, real_fstat = os.read, os.fstat
        requests, returned, grown = [], [], []

        def read(descriptor, count):
            value = real_fstat(descriptor)
            mine = (value.st_dev, value.st_ino) == node
            if mine and not grown:
                grown.append(True)
                with self.leaf.open("ab") as stream:  # same inode, grows
                    stream.write(b"y" * 32668)
            data = real_read(descriptor, count)
            if mine:
                requests.append(count)
                returned.append(len(data))
            return data

        def buffered(*_args, **_kwargs):
            raise AssertionError("buffered leaf read (read-ahead past reservation)")

        with patch.object(os, "read", read), patch.object(os, "fdopen", buffered):
            with self.assertRaises(ProjectLayoutPlanError) as raised:
                call(before)
        self.assertTrue(grown)
        self.assertEqual(
            raised.exception.code, "project.layout.framework_source_changed"
        )
        self.assertIn("grew", raised.exception.message)
        self.assertLessEqual(sum(requests), before.st_size + 1, requests)
        self.assertLessEqual(sum(returned), before.st_size + 1, returned)
        self.assertEqual(requests[-1], 1)  # the single growth probe

    def test_read_never_reads_past_the_reservation(self):
        self.grown_read(
            lambda before: observation._read(
                self.cursor, self.leaf.name, self.leaf, before
            )
        )

    def test_scan_never_reads_past_the_reservation(self):
        import re

        pattern = re.compile(re.escape(b"docs/user/project-layout.md"))
        self.grown_read(
            lambda before: observation._scan(
                self.cursor, self.leaf.name, self.leaf, before, pattern
            )
        )


if __name__ == "__main__":
    unittest.main()

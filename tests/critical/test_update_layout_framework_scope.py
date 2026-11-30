"""G3 for the framework owner: owner-scoped source walk on a large application.

STATUS: G3 NOT FIXED for applications whose reference-consumer candidates
exceed design §9's read bound: they get the explicit typed unresolved state
(``unresolved-consumer``), within the bound. Applications within the bound
keep complete consumer semantics. ``test_large_application_read_set_is_bounded``
stays an expected failure (its applicable-with-zero-stats demand is unmet).

PROJECT-LAYOUT-001. Evidence class: CURRENT-source ``LEGACY_ROOT_FIXTURE``
real owner round-trips (NOT the published 1.3.1 large-application fixture,
NOT native qualification). Codex counters:

- ``codex-project-layout-framework-large-application-counter.json``: 8,300
  application assets in 83 directories made the predecessor-mode source walk
  refuse ``bounded source census entry limit exceeded``. Planning now
  succeeds and no asset is ever stat'ed, opened or changed.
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
"""

from __future__ import annotations

import os
import shutil
import tempfile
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


class _FrameworkScopeFixture(unittest.TestCase):
    DIRECTORIES = 83
    FILES = 100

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

        def scan(cursor, name, path, before, pattern):
            if "application-assets" in Path(path).parts:
                self.touched.append(str(path))
            return original_scan(cursor, name, path, before, pattern)

        self.audit = (
            patch.object(observation, "_read", read),
            patch.object(observation, "_scan", scan),
        )

    def read_audit(self):
        """Design §9 R: record every DISTINCT node the WHOLE framework
        observation operation stat'ed (``_named``), across scope capture,
        closing and reference-target capture alike; it must stay within
        ``_MAX_ENTRIES``."""
        if not hasattr(self, "captures"):
            self.captures = []
        operation = set()
        self.captures.append(operation)
        original_named = observation._named

        def named(cursor, name):
            operation.add((os.fstat(cursor).st_ino, name))
            return original_named(cursor, name)

        return patch.object(observation, "_named", named)

    def standalone_current(self, selection):
        """Revalidate AFTER the initial observation context ended: the
        currentness entry must be ONE shared read operation (every scope,
        closing and reference-target read in it charges the same budget)."""
        self.assertIsNone(observation._OPERATION.get())
        budgets = []
        original_budget = observation._budget

        def budget():
            state = original_budget()
            budgets.append(id(state))
            return state

        with (
            modeled_origin(),
            self.audit[0],
            self.audit[1],
            self.read_audit(),
            patch.object(observation, "_budget", budget),
        ):
            require_current_observed_framework_selection(selection)
        self.assertTrue(budgets)
        self.assertEqual(len(set(budgets)), 1, "independent read budgets")
        self.assertLessEqual(len(self.captures[-1]), observation._MAX_ENTRIES)
        self.assertEqual(self.touched, [])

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
        with modeled_origin(), self.audit[0], self.audit[1], self.read_audit():
            public, selection = observe_existing_framework_authority(
                observe_project_layout(self.root, predecessor=value),
                **({"approved_references": approved} if approved else {}),
            )
        self.addCleanup(close_observed_framework_selection, selection)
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
        with modeled_origin(), self.audit[0], self.audit[1], self.read_audit():
            public, selection = read_existing_framework_authority(
                self.root, **({"approved_references": approved} if approved else {})
            )
        self.addCleanup(close_observed_framework_selection, selection)
        self.assertEqual(self.touched, [])
        self.assertEqual(_assets(self.root), before)
        return public, selection


@unittest.skipUnless(os.name == "posix", "metadata owner fixture")
class LargeApplicationFrameworkScopeTests(_FrameworkScopeFixture):
    """8,300 application assets (Codex large-application and read-bound
    counters). Complete reference-consumer semantics must examine every
    application member, which exceeds the read bound here: the plan is the
    explicit typed UNRESOLVED state, within the bound, never applicable."""

    def assert_bounded(self):
        self.assertTrue(self.captures)
        for operation in self.captures:
            self.assertLessEqual(len(operation), observation._MAX_ENTRIES)

    def test_large_application_is_typed_unresolved_within_the_read_bound(self):
        """The whole operation's read set (scope capture, closing and
        reference-target reads) shares ONE bound. Prospective: the plan is
        BLOCKED by one typed unresolved application row (no live closing).
        Fresh native: the closing read of the framework root would exceed the
        bound the consumers used, so it is REFUSED with the typed
        ``reference_consumers_unresolved`` code. Never applicable."""
        _plan, public, selection = self.planned()
        self.assertFalse(public["applicable"])
        rows = [
            row
            for row in public["required_owners"]
            if row["path"].startswith("application-assets/")
        ]
        self.assertEqual(len(rows), 1, public["required_owners"])
        self.assertNotIn("application-assets/", dict(selection.coordinate_map))
        self.assert_bounded()
        with self.assertRaises(ProjectLayoutPlanError) as raised:
            self.native(self.plan)
        self.assertEqual(
            raised.exception.code, "project.layout.reference_consumers_unresolved"
        )
        self.assertIn(str(observation._MAX_ENTRIES), raised.exception.message)
        self.assertIn("application-assets/", raised.exception.message)
        self.assert_bounded()

    def test_standalone_currentness_reproduces_the_typed_stop(self):
        """A revalidation AFTER the initial context: one shared budget, the
        same typed stop, and no more than the bound."""
        _plan, public, selection = self.planned()
        self.assertFalse(public["applicable"])
        self.standalone_current(selection)

    def test_unresolved_evidence_names_the_bound_and_where_it_stopped(self):
        from literate_ai.adapters import project_layout_framework_observation as obs

        held = []
        original = obs._capture_bound_source_scope

        def capture(*args, **kwargs):
            result = original(*args, **kwargs)
            held.append(result[2])
            return result

        with patch.object(obs, "_capture_bound_source_scope", capture):
            self.planned()
        rows = [
            row
            for capture_rows in held
            for row in capture_rows
            if row["kind"] == "unresolved-consumer"
        ]
        self.assertTrue(rows)
        self.assertIn(str(observation._MAX_ENTRIES), rows[0]["reason"])
        self.assertTrue(rows[0]["path"].startswith("application-assets/"))

    @unittest.expectedFailure
    def test_large_application_read_set_is_bounded(self):
        """UNMET (kept, never deleted): Codex's original counter asks for an
        APPLICABLE plan with ZERO asset stats. With complete reference-consumer
        semantics (any application file may hold a moved framework path) that
        is not satisfiable within design §9's R bound for 8,300 candidates:
        the plan is the typed unresolved state instead (tests above), so this
        stays an expected failure and G3 is NOT claimed fixed."""
        stats = []
        original = observation._named

        def named(cursor, name):
            if name.endswith(".bin") and name.startswith("a"):
                stats.append(name)
            return original(cursor, name)

        with patch.object(observation, "_named", named):
            _plan, public, _selection = self.planned()
        self.assertTrue(public["applicable"])
        self.assertEqual(stats, [])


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


if __name__ == "__main__":
    unittest.main()

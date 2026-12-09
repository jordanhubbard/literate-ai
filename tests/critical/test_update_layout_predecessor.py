"""S6 foundation: issued planned predecessors (PROJECT-LAYOUT-001 §5.2).

Counters required by the S6 constraints: forged, decoded, copied and foreign
predecessors; predecessor source replacement; destination occupation;
source-current re-check; refusal of a prospective selection at the real
mutating owner entrypoints; ctime normalization only for journal-declared
renames. The metadata owner is real.
"""

from __future__ import annotations

import copy
import dataclasses
import os
import pickle
import shutil
import tempfile
import unittest
from pathlib import Path

from literate_ai.adapters import project_layout_predecessor as predecessor
from literate_ai.adapters.project_layout_planning import (
    ProjectLayoutPlanError,
    _capture,
)
from literate_ai.adapters.project_scaffold_placement import ScaffoldLayout
from literate_ai.projects import parse_project_configuration
from tests.critical.test_update_layout_composer import census
from tests.support.fixtures_test_repository_initialization_e2e import initialize_root

_REFERENCE = "docs/user/project-layout.md"
_ORIGIN = ".literate/initialization-origin.json"
_SCOPES = (
    "litai/" + _ORIGIN,
    "litai/literate.project.json",
    "literate.project.json",
    _ORIGIN,
    "SKILL.md",
    _REFERENCE,
)


@unittest.skipUnless(os.name == "posix", "metadata owner fixture")
class PlannedPredecessorTests(unittest.TestCase):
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
        shutil.copytree(self.template, self.root)

    def issue(self, root=None):
        return predecessor.metadata_predecessor(root or self.root, (_REFERENCE,))

    def code(self, call):
        with self.assertRaises(ProjectLayoutPlanError) as raised:
            call()
        return raised.exception.code

    def test_prospective_capture_binds_created_by_bytes_and_writes_nothing(self):
        before = census(self.root)
        value, plan = self.issue()
        live, live_contents = _capture(self.root, selected_scopes=_SCOPES)
        nodes, contents = _capture(
            self.root, selected_scopes=_SCOPES, predecessor=value
        )
        self.assertEqual(census(self.root), before)
        # Metadata COPIES: the contained record is created by planned bytes,
        # never bound to the live source's native identity.
        target = "litai/" + _ORIGIN
        self.assertEqual(contents[target], live_contents[_ORIGIN])
        self.assertEqual(nodes[target]["planned"], value.identity)
        self.assertIsNone(nodes[target]["stamp"])
        self.assertNotIn(_ORIGIN, nodes)
        self.assertNotIn("literate.project.json", nodes)
        manifest = parse_project_configuration(contents["litai/literate.project.json"])
        self.assertEqual(manifest.framework_directory, "litai")
        # Untouched framework sources keep their full live native rows.
        self.assertEqual(nodes["SKILL.md"], live["SKILL.md"])
        # The reviewed reference edit is a rewrite: planned bytes, same path.
        self.assertEqual(contents[_REFERENCE], value.contents[_REFERENCE])
        self.assertIn("planned", nodes[_REFERENCE])
        self.assertTrue(plan["applicable"])

    def test_forged_copied_decoded_and_changed_predecessors_refuse(self):
        value, _ = self.issue()
        forged = dataclasses.replace(value)
        self.assertEqual(
            self.code(lambda: _capture(self.root, predecessor=forged)),
            "project.layout.predecessor_invalid",
        )
        with self.assertRaises(TypeError):
            copy.copy(value)
        with self.assertRaises(TypeError):
            copy.deepcopy(value)
        with self.assertRaises(TypeError):
            pickle.dumps(value)
        decoded = {"owner": value.owner, "plan_identity": value.plan_identity}
        self.assertEqual(
            self.code(lambda: _capture(self.root, predecessor=decoded)),
            "project.layout.predecessor_invalid",
        )
        object.__setattr__(value, "plan_identity", "sha256:" + "0" * 64)
        self.assertEqual(
            self.code(lambda: _capture(self.root, predecessor=value)),
            "project.layout.predecessor_invalid",
        )

    def test_foreign_project_predecessor_refuses(self):
        other = self.root.parent / "other"
        shutil.copytree(self.template, other)
        foreign, _ = self.issue(other)
        self.assertEqual(
            self.code(
                lambda: _capture(
                    self.root, selected_scopes=_SCOPES, predecessor=foreign
                )
            ),
            "project.layout.predecessor_invalid",
        )

    def test_source_replacement_and_destination_occupation_refuse(self):
        value, _ = self.issue()
        source = self.root / _ORIGIN
        data = source.read_bytes()
        replacement = source.with_name("replacement.json")
        replacement.write_bytes(data)
        os.chmod(replacement, source.stat().st_mode)
        os.replace(replacement, source)  # same bytes, new inode
        self.assertEqual(
            self.code(
                lambda: _capture(self.root, selected_scopes=_SCOPES, predecessor=value)
            ),
            "project.layout.capture_changed",
        )
        value, _ = self.issue()
        (self.root / "litai").mkdir()
        self.assertEqual(
            self.code(
                lambda: _capture(self.root, selected_scopes=_SCOPES, predecessor=value)
            ),
            "project.layout.target_occupied",
        )

    def test_deleted_source_refuses_at_the_prospective_read(self):
        """Codex counter (predecessor-missing-source): deletion, not only
        replacement, refuses inside the capture boundary itself."""
        value, _ = self.issue()
        (self.root / _ORIGIN).unlink()
        with self.assertRaises(ProjectLayoutPlanError):
            _capture(
                self.root,
                selected_scopes=("litai/" + _ORIGIN,),
                predecessor=value,
            )

    def test_source_security_change_refuses_at_the_prospective_read(self):
        value, _ = self.issue()
        os.chmod(self.root / _ORIGIN, 0o600)
        with self.assertRaises(ProjectLayoutPlanError):
            _capture(self.root, selected_scopes=_SCOPES, predecessor=value)

    def test_facts_are_recursively_immutable(self):
        value, _ = self.issue()
        row = value.created["litai/" + _ORIGIN]
        with self.assertRaises(TypeError):
            row["security"]["mode"] = 0o777
        with self.assertRaises(TypeError):
            value.removed[_ORIGIN]["mode"] = 0o777
        self.assertIsInstance(value.removed[_ORIGIN]["stamp"], tuple)

    def test_created_directories_bind_their_source_directory_policy(self):
        value, _ = self.issue()
        for target, source in (("litai", "."), ("litai/.literate", ".literate")):
            mode = os.stat(self.root / source).st_mode & 0o7777
            self.assertEqual(value.created[target]["mode"], mode)
            self.assertEqual(value.created[target]["security"]["mode"], mode)

    def test_real_owner_apply_normalizes_to_the_prospective_view(self):
        """After the REAL metadata owner applies, the live capture normalized
        by ITS journal declarations equals the predecessor-bound view."""
        from literate_ai.adapters.project_layout_migration import (
            _load_journal,
            apply_legacy_layout_migration,
            layout_coordination,
        )

        value, plan = self.issue()
        scopes = ("litai", "SKILL.md", _REFERENCE)
        bound, bound_contents = _capture(
            self.root, selected_scopes=scopes, predecessor=value
        )
        apply_legacy_layout_migration(
            self.root,
            plan["plan_identity"],
            acknowledge=True,
            references=(_REFERENCE,),
            place_forward_skills=False,
        )
        live, live_contents = _capture(self.root, selected_scopes=scopes)
        _, intent = _load_journal(layout_coordination(self.root), plan["plan_identity"])
        journal, _ = _load_journal(
            layout_coordination(self.root), plan["plan_identity"]
        )
        declared = {
            **predecessor.metadata_declarations(self.root, intent),
            **predecessor.metadata_lock_declarations(self.root, journal),
        }
        normalized = predecessor.normalize_declared(live, bound, declared)
        self.assertEqual(normalized, predecessor.normalize_bound(bound, declared))
        self.assertEqual(
            {k: v for k, v in live_contents.items() if k in normalized},
            bound_contents,
        )
        # Undeclared rows (SKILL.md) are compared with their full stamps.
        self.assertNotIn("SKILL.md", declared)
        # A journal declaration without its node is never a waiver.
        stripped = {k: {**v, "node": None} for k, v in declared.items()}
        with self.assertRaises(ProjectLayoutPlanError):
            predecessor.normalize_declared(live, bound, stripped)
        # A created copy whose security differs from the planned policy refuses.
        target = "litai/" + _ORIGIN
        changed = dict(declared)
        changed[target] = {
            **declared[target],
            "security": {**declared[target]["security"], "mode": 0o666},
        }
        with self.assertRaises(ProjectLayoutPlanError):
            predecessor.normalize_declared(live, bound, changed)

    def test_substituted_owner_lock_refuses(self):
        """Codex counter (owner-lock-normalization): a lock replaced by a
        different inode with foreign content is never waived by its name."""
        from literate_ai.adapters.project_layout_migration import (
            _load_journal,
            apply_legacy_layout_migration,
            layout_coordination,
        )

        value, plan = self.issue()
        scopes = ("litai", "SKILL.md")
        bound, _ = _capture(self.root, selected_scopes=scopes, predecessor=value)
        apply_legacy_layout_migration(
            self.root,
            plan["plan_identity"],
            acknowledge=True,
            references=(_REFERENCE,),
            place_forward_skills=False,
        )
        lock = self.root / "litai/.literate.project.json.write.lock"
        original = lock.stat()
        replacement = lock.with_name("substitute")
        replacement.write_bytes(b"foreign\n")
        os.chmod(replacement, original.st_mode & 0o7777)
        os.replace(replacement, lock)
        self.assertNotEqual(lock.stat().st_ino, original.st_ino)
        live, _ = _capture(self.root, selected_scopes=scopes)
        journal, intent = _load_journal(
            layout_coordination(self.root), plan["plan_identity"]
        )
        declared = {
            **predecessor.metadata_declarations(self.root, intent),
            **predecessor.metadata_lock_declarations(self.root, journal),
        }
        with self.assertRaises(ProjectLayoutPlanError) as raised:
            predecessor.normalize_declared(live, bound, declared)
        self.assertEqual(raised.exception.code, "project.layout.foreign_state")
        self.assertEqual(lock.read_bytes(), b"foreign\n")  # preserved

    def test_lock_custody_record_is_decoded_not_trusted(self):
        """Codex counter (lock-custody-record): a forged row hiding an
        unplanned file, and variants, refuse before any exemption."""
        import json

        from literate_ai.adapters.project_layout_migration import (
            LOCK_CUSTODY,
            _load_journal,
            apply_legacy_layout_migration,
            layout_coordination,
        )
        from literate_ai.adapters.project_layout_native_security import (
            native_security_identity,
        )

        value, plan = self.issue()
        scopes = ("litai", "SKILL.md")
        bound, _ = _capture(self.root, selected_scopes=scopes, predecessor=value)
        apply_legacy_layout_migration(
            self.root,
            plan["plan_identity"],
            acknowledge=True,
            references=(_REFERENCE,),
            place_forward_skills=False,
        )
        journal, intent = _load_journal(
            layout_coordination(self.root), plan["plan_identity"]
        )
        record_path = journal / LOCK_CUSTODY
        original = json.loads(record_path.read_text())
        foreign = self.root / "litai/.literate/codex-foreign-unplanned.txt"
        foreign.write_text("foreign\n")
        node = foreign.lstat()
        forged_row = {
            "node": [node.st_dev, node.st_ino, node.st_mode & 0o7777],
            "kind": "file",
            "security": native_security_identity(foreign),
        }

        def attempt(record):
            os.chmod(record_path, 0o600)
            record_path.write_text(json.dumps(record))
            live, _ = _capture(self.root, selected_scopes=scopes)
            declared = {
                **predecessor.metadata_declarations(self.root, intent),
                **predecessor.metadata_lock_declarations(self.root, journal),
            }
            return predecessor.normalize_declared(live, bound, declared)

        some_key = sorted(original["rows"])[0]
        variants = {
            "codex-foreign-row": {
                **original,
                "rows": {
                    **original["rows"],
                    "litai/.literate/codex-foreign-unplanned.txt": forged_row,
                },
            },
            "extra-key-outside-set": {
                **original,
                "rows": {**original["rows"], "litai/other.lock": forged_row},
            },
            "escaping-path": {
                **original,
                "rows": {**original["rows"], "litai/../outside.lock": forged_row},
            },
            "non-canonical-path": {
                **original,
                "rows": {**original["rows"], "litai//x.lock": forged_row},
            },
            "wrong-project": {**original, "project": str(self.root.parent)},
            "wrong-plan": {**original, "plan_identity": "sha256:" + "1" * 64},
            "malformed-row": {
                **original,
                "rows": {**original["rows"], some_key: {"node": "x"}},
            },
            "extra-field": {**original, "extra": 1},
            "unbounded-security": {
                **original,
                "rows": {
                    **original["rows"],
                    some_key: {
                        **original["rows"][some_key],
                        "security": {
                            **original["rows"][some_key]["security"],
                            "extra": "x" * 300000,
                        },
                    },
                },
            },
        }
        for name, record in variants.items():
            with self.subTest(variant=name):
                with self.assertRaises(ProjectLayoutPlanError):
                    attempt(record)
        self.assertEqual(foreign.read_text(), "foreign\n")  # preserved
        # A lock-only parent replaced by a link to an outside directory: an
        # admitted key is never read through it.
        record_path.write_text(json.dumps(original))
        lock_parent = next(
            self.root / key
            for key in original["rows"]
            if key.startswith("litai/.litai-locks/") and key.count("/") == 2
        )
        outside = self.root.parent / "outside-locks"
        os.replace(lock_parent, outside)
        os.symlink(outside, lock_parent)
        with self.assertRaises(ProjectLayoutPlanError) as raised:
            predecessor.metadata_lock_declarations(self.root, journal)
        self.assertIn(
            raised.exception.code,
            {"project.layout.foreign_state", "project.layout.path_unsafe"},
        )

    def test_require_current_reruns_the_issuing_owner(self):
        value, _ = self.issue()
        value.require_current()
        path = self.root / _REFERENCE
        path.write_text(path.read_text() + "\nchanged\n")
        self.assertEqual(self.code(value.require_current), "project.layout.plan_stale")

    def test_prospective_selection_is_refused_at_mutating_entrypoints(self):
        from literate_ai.adapters.project_layout_continuation import (
            apply_catalog_continuation,
        )
        from literate_ai.adapters.project_layout_framework_transaction import (
            apply_framework_authority,
        )
        from literate_ai.adapters.project_update_apply import apply_project_update

        value, _ = self.issue()

        class Selection:
            pass

        selection = predecessor.mark_prospective(Selection(), value)
        before = census(self.root)
        for call in (
            lambda: apply_framework_authority(selection, "x"),
            lambda: apply_catalog_continuation(selection, "x"),
            lambda: apply_project_update(selection, self.root),
        ):
            self.assertEqual(self.code(call), "project.layout.prospective_apply")
        self.assertEqual(census(self.root), before)
        predecessor.refuse_prospective(Selection())  # a native object passes


class NormalizationTests(unittest.TestCase):
    SECURITY = {"kind": "posix", "mode": 0o644, "uid": 1, "gid": 1, "acl": {}}

    def row(self, ctime=5, ino=2):
        return {
            "kind": "file",
            "mode": 0o644,
            "identity": "sha256:a",
            "stamp": (1, ino, 0o100644, 3, 4, ctime, 1),
        }

    def test_ctime_is_normalized_only_for_journal_declared_renames(self):
        bound = {"a": self.row(), "b": self.row(ino=3)}
        live = {"a": self.row(ctime=9), "b": self.row(ctime=9, ino=3)}
        declared = {"a": {"kind": "renamed", "node": [1, 2]}}
        normalized = predecessor.normalize_declared(live, bound, declared)
        expected = predecessor.normalize_bound(bound, declared)
        self.assertEqual(normalized["a"], expected["a"])
        self.assertNotEqual(normalized["b"], expected["b"])  # undeclared ctime
        for decision in ({"kind": "renamed", "node": [1, 7]}, {"kind": "renamed"}):
            with self.subTest(decision=decision):
                with self.assertRaises(ProjectLayoutPlanError):
                    predecessor.normalize_declared(live, bound, {"a": decision})

    def test_created_rows_need_identity_mode_security_and_journal_node(self):
        planned = {
            "kind": "file",
            "mode": 0o644,
            "identity": "sha256:a",
            "security": self.SECURITY,
            "planned": "sha256:p",
            "stamp": None,
        }
        good = {"kind": "created", "node": [1, 2], "security": self.SECURITY}
        self.assertEqual(
            predecessor.normalize_declared(
                {"c": self.row()}, {"c": planned}, {"c": good}
            ),
            {"c": planned},
        )
        for live in (
            {**self.row(), "identity": "sha256:b"},
            {**self.row(), "mode": 0o600},
            self.row(ino=9),
        ):
            with self.subTest(live=live):
                with self.assertRaises(ProjectLayoutPlanError):
                    predecessor.normalize_declared(
                        {"c": live}, {"c": planned}, {"c": good}
                    )
        for decision in (
            {"kind": "created", "security": self.SECURITY},  # no journal node
            {
                "kind": "created",
                "node": [1, 2],
                "security": {**self.SECURITY, "uid": 2},
            },
        ):
            with self.subTest(decision=decision):
                with self.assertRaises(ProjectLayoutPlanError):
                    predecessor.normalize_declared(
                        {"c": self.row()}, {"c": planned}, {"c": decision}
                    )
        wildcard = {**planned, "mode": None}
        with self.assertRaises(ProjectLayoutPlanError):
            predecessor.normalize_declared(
                {"c": self.row()}, {"c": wildcard}, {"c": good}
            )


if __name__ == "__main__":
    unittest.main()

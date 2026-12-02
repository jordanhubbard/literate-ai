"""§7.3 historical compatibility (SECTION-7.3-COMPAT-DESIGN rev10).

Unit tests use SYNTHETIC trees under the process temporary root (TMPDIR must
point at the volume); they model shapes, never an authentic producer run. The
authentic acceptance P1-P4 is HELD unless ``LITAI_LEGACY_LADDER_FIXTURES``
names a verified factory manifest; a HELD skip is unexecuted, never a pass."""

from __future__ import annotations

import json
import os
import stat
import tempfile
import unittest
from pathlib import Path

from literate_ai.adapters import project_layout_historical_recovery as hr
from literate_ai.adapters.project_layout_planning import ProjectLayoutPlanError


def _census(root: Path) -> dict:
    result = {}
    for current, dirs, files in os.walk(root):
        for name in [*dirs, *files]:
            info = os.lstat(os.path.join(current, name))
            result[os.path.relpath(os.path.join(current, name), root)] = (
                info.st_ino, info.st_mode, info.st_size, info.st_mtime_ns,
            )
    return result


class Base(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.base = Path(os.path.realpath(temporary.name))

    def code(self, call):
        with self.assertRaises(hr.HistoricalRecoveryError) as raised:
            call()
        return raised.exception.code


class NameTests(Base):
    def test_leaf_and_relative_coordinates(self):
        for bad in ("", ".", "..", "a/b", "a\\b", "a\0b"):
            with self.subTest(bad=bad):
                self.assertEqual(self.code(lambda bad=bad: hr.leaf_name(bad)),
                                 "project.layout.coordinate_invalid")
        for bad in ("/etc/passwd", "../x", "a/../b", "a//b", ""):
            with self.subTest(bad=bad):
                self.assertEqual(self.code(lambda bad=bad: hr.relative_parts(bad)),
                                 "project.layout.coordinate_invalid")
        self.assertEqual(hr.relative_parts(".literate/a.json"), (".literate", "a.json"))


class HeldIOTests(Base):
    def test_symlink_leaf_and_second_link_refuse(self):
        (self.base / "real").write_text("x")
        os.symlink(self.base / "real", self.base / "alias")
        self.assertEqual(self.code(lambda: hr.file_facts(self.base / "alias")),
                         "project.layout.source_changed")
        os.link(self.base / "real", self.base / "second")
        self.assertEqual(self.code(lambda: hr.file_facts(self.base / "real")),
                         "project.layout.source_changed")

    def test_symlink_ancestor_refuses(self):
        (self.base / "d").mkdir()
        (self.base / "d" / "f").write_text("x")
        os.symlink(self.base / "d", self.base / "link")
        self.assertEqual(
            self.code(lambda: hr.observe_retained(self.base, "link/f")),
            "project.layout.retained_member_changed",
        )

    def test_facts_from_one_descriptor(self):
        (self.base / "f").write_bytes(b"abc")
        facts = hr.file_facts(self.base / "f")
        info = os.lstat(self.base / "f")
        self.assertEqual(facts["stamp"][:2], [info.st_dev, info.st_ino])
        self.assertEqual(facts["security"]["mode"], stat.S_IMODE(info.st_mode))


class SeparationTests(Base):
    def layout(self):
        home = self.base / "home" / "jkh"
        project = home / "Src" / "app"
        git = project / ".git"
        anchor = home / ".local" / "state" / "literate-ai" / "layout-recovery"
        for path in (git, anchor):
            path.mkdir(parents=True)
        return project, git, anchor

    def test_common_ancestors_pass(self):
        project, git, anchor = self.layout()
        self.assertEqual(hr.separation_problems(anchor, project, git), [])

    def test_true_nesting_both_directions_refuses(self):
        project, git, _anchor = self.layout()
        inside = project / "state" / "layout-recovery"
        inside.mkdir(parents=True)
        self.assertEqual(
            self.code(lambda: hr.require_anchor_separation(inside, project, git)),
            "project.layout.anchor_root_unsafe",
        )
        outer = self.base / "outer-state"
        nested_project = outer / "app"
        (nested_project / ".git").mkdir(parents=True)
        self.assertTrue(
            hr.separation_problems(outer, nested_project, nested_project / ".git")
        )
        inside_git = git / "anchors"
        inside_git.mkdir()
        self.assertTrue(hr.separation_problems(inside_git, project, git))

    def test_symlink_alias_into_project_refuses(self):
        project, git, _anchor = self.layout()
        (project / "private").mkdir()
        alias = self.base / "alias-state"
        os.symlink(project / "private", alias)
        self.assertTrue(hr.separation_problems(alias, project, git))

    def test_bind_alias_is_node_identity(self):
        # A bind mount is modelled by the same (dev, ino): mounting needs
        # privilege, so node identity of the terminal is what N1/N2 compare
        # (documented platform limit).
        project, _git, _anchor = self.layout()
        self.assertIn(hr._terminal(project), hr.node_chain(project))


class ResolutionTests(Base):
    def test_environment_only(self):
        state = self.base / "explicit-state"
        root = hr.resolve_anchor_root({"LITAI_STATE_DIR": str(state), "HOME": str(self.base)})
        self.assertEqual(root, state / hr.ANCHOR_DIRECTORY)

    def test_project_data_is_ignored(self):
        project = self.base / "app"
        (project / ".literate").mkdir(parents=True)
        (project / ".env").write_text("LITAI_STATE_DIR=" + str(project) + "\n")
        (project / ".literate" / "settings.json").write_text(
            json.dumps({"LITAI_STATE_DIR": str(project)})
        )
        home = self.base / "home"
        root = hr.resolve_anchor_root({"HOME": str(home)})
        self.assertFalse(str(root).startswith(str(project)))


class ChainValidationTests(Base):
    def test_unsafe_existing_refuses_without_any_change(self):
        state = self.base / "state"
        target = state / "layout-recovery" / "key"
        target.mkdir(parents=True, mode=0o700)
        os.chmod(state, 0o700)
        os.chmod(state / "layout-recovery", 0o755)
        before = _census(self.base)
        self.assertEqual(
            self.code(lambda: hr.validate_anchor_chain(state, target)),
            "project.layout.anchor_root_unsafe",
        )
        self.assertEqual(
            self.code(lambda: hr.create_anchor_suffix(state, target)),
            "project.layout.anchor_root_unsafe",
        )
        self.assertEqual(_census(self.base), before)  # no chmod, no mkdir

    def test_missing_suffix_created_under_held_parents(self):
        state = self.base / "state"
        state.mkdir(mode=0o700)
        os.chmod(state, 0o700)
        target = state / "layout-recovery" / "key"
        missing = hr.validate_anchor_chain(state, target)
        self.assertEqual(missing, [state / "layout-recovery", target])
        hr.create_anchor_suffix(state, target)
        self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o700)
        self.assertEqual(hr.validate_anchor_chain(state, target), [])

    def test_symlinked_component_refuses(self):
        state = self.base / "state"
        state.mkdir(mode=0o700)
        os.chmod(state, 0o700)
        elsewhere = self.base / "elsewhere"
        elsewhere.mkdir(mode=0o700)
        os.symlink(elsewhere, state / "layout-recovery")
        self.assertEqual(
            self.code(lambda: hr.create_anchor_suffix(state, state / "layout-recovery" / "k")),
            "project.layout.anchor_root_unsafe",
        )
        self.assertFalse((elsewhere / "k").exists())


class AnchorTests(Base):
    def directory(self):
        path = self.base / "anchors"
        path.mkdir(mode=0o700)
        return path

    def test_exclusive_and_validated(self):
        directory = self.directory()
        hr._write_exclusive(directory, "a.json", {"x": 1})
        self.assertEqual(hr.read_anchor(directory, "a.json")["x"], 1)
        self.assertEqual(
            self.code(lambda: hr._write_exclusive(directory, "a.json", {"x": 2})),
            "project.layout.anchor_conflict",
        )
        self.assertEqual(
            self.code(lambda: hr._write_exclusive(directory, "..", {"x": 2})),
            "project.layout.anchor_invalid",
        )

    def test_tamper_cases_refuse(self):
        directory = self.directory()
        hr._write_exclusive(directory, "mode.json", {"x": 1})
        os.chmod(directory / "mode.json", 0o644)
        self.assertEqual(self.code(lambda: hr.read_anchor(directory, "mode.json")),
                         "project.layout.anchor_invalid")
        hr._write_exclusive(directory, "link.json", {"x": 1})
        os.link(directory / "link.json", directory / "link2")
        self.assertEqual(self.code(lambda: hr.read_anchor(directory, "link.json")),
                         "project.layout.anchor_invalid")
        hr._write_exclusive(directory, "forged.json", {"x": 1})
        path = directory / "forged.json"
        record = json.loads(path.read_bytes())
        record["x"] = 2
        path.write_text(json.dumps(record))
        self.assertEqual(self.code(lambda: hr.read_anchor(directory, "forged.json")),
                         "project.layout.anchor_invalid")
        self.assertEqual(self.code(lambda: hr.read_anchor(directory, "missing.json")),
                         "project.layout.recovery_unanchored")

    def test_swapped_symlink_and_oversize_refuse(self):
        directory = self.directory()
        big = self.base / "big.json"
        big.write_bytes(b"{" + b" " * (hr.MAX_ANCHOR_BYTES + 10) + b"}")
        os.chmod(big, 0o600)
        os.symlink(big, directory / "swapped.json")
        self.assertEqual(self.code(lambda: hr.read_anchor(directory, "swapped.json")),
                         "project.layout.anchor_invalid")
        os.rename(big, directory / "big.json")
        self.assertEqual(self.code(lambda: hr.read_anchor(directory, "big.json")),
                         "project.layout.anchor_invalid")

    def test_attempts_are_bounded(self):
        directory = self.directory()
        numbers = [hr.allocate_attempt(directory, {"U": "u"}) for _ in range(hr.MAX_ATTEMPTS)]
        self.assertEqual(numbers, list(range(hr.MAX_ATTEMPTS)))
        self.assertEqual(self.code(lambda: hr.allocate_attempt(directory, {"U": "u"})),
                         "project.layout.recovery_attempts_exhausted")

    def object(self):
        path = self.base / "opening"
        path.mkdir()
        (path / "intent.json").write_text('{"a": 1}\n')
        return path

    def test_consistent_replacement_refuses(self):
        directory, path = self.directory(), self.object()
        record = hr.anchor_object(
            directory, "obj-opening-0.json", binding={"U": "u"}, kind="opening",
            coordinates=(path,), path=path, controls=("intent.json",),
        )
        hr.verify_object(record, path)
        data = (path / "intent.json").read_bytes()
        os.unlink(path / "intent.json")
        (path / "intent.json").write_bytes(data)  # same bytes, new node
        self.assertEqual(self.code(lambda: hr.verify_object(record, path)),
                         "project.layout.anchor_object_changed")

    def test_replaced_directory_refuses(self):
        directory, path = self.directory(), self.object()
        record = hr.anchor_object(
            directory, "obj-opening-0.json", binding={"U": "u"}, kind="opening",
            coordinates=(path,), path=path, controls=("intent.json",),
        )
        os.rename(path, self.base / "aside")
        copy = self.object()  # same bytes, new directory node
        self.assertEqual(self.code(lambda: hr.verify_object(record, copy)),
                         "project.layout.anchor_object_changed")


class MoveTests(Base):
    def setup_move(self):
        directory = self.base / "anchors"
        directory.mkdir(mode=0o700)
        source, target = self.base / "stage", self.base / "live"
        source.mkdir()
        info = os.lstat(source)
        node = (info.st_dev, info.st_ino, info.st_mode)
        return directory, source, target, node

    def test_legal_transitions_and_resume(self):
        directory, source, target, node = self.setup_move()
        self.assertEqual(
            self.code(lambda: hr.prepare_move(directory, "env", 0, source=source,
                                              target=self.base / "elsewhere", node=node,
                                              legal=(source, target))),
            "project.layout.anchor_coordinate_lost",
        )
        hr.prepare_move(directory, "env", 0, source=source, target=target, node=node,
                        legal=(source, target))
        self.assertEqual(hr.resume_move(directory, "env", 0), "redo")
        os.rename(source, target)  # crash after rename, before done
        self.assertEqual(hr.resume_move(directory, "env", 0), "record-done")
        hr.complete_move(directory, "env", 0, observed_node=node)
        self.assertEqual(hr.resume_move(directory, "env", 0), "done")

    def test_done_record_is_not_a_live_verdict(self):
        """Codex counterexample: valid prepare and done records, BOTH project
        locations missing -> refuse (never ``done``)."""
        directory, source, target, node = self.setup_move()
        hr.prepare_move(directory, "env", 0, source=source, target=target, node=node,
                        legal=(source, target))
        os.rename(source, target)
        hr.complete_move(directory, "env", 0, observed_node=node)
        os.rename(target, self.base / "gone")
        self.assertEqual(self.code(lambda: hr.resume_move(directory, "env", 0)),
                         "project.layout.anchor_coordinate_lost")
        os.rename(self.base / "gone", source)  # anchored node back at ``from``
        self.assertEqual(self.code(lambda: hr.resume_move(directory, "env", 0)),
                         "project.layout.anchor_coordinate_lost")
        os.rename(source, target)
        self.assertEqual(hr.resume_move(directory, "env", 0), "done")

    def test_done_must_bind_its_prepare(self):
        directory, source, target, node = self.setup_move()
        hr.prepare_move(directory, "env", 0, source=source, target=target, node=node,
                        legal=(source, target))
        os.rename(source, target)
        hr._write_exclusive(directory, "move-env-0.done.json",
                            {"schema": hr.MOVE_SCHEMA, "kind": "env", "index": 0,
                             "prepare": "sha256:" + "0" * 64, "node": list(node)})
        self.assertEqual(self.code(lambda: hr.resume_move(directory, "env", 0)),
                         "project.layout.anchor_invalid")

    def test_complete_refuses_unless_at_target(self):
        directory, source, target, node = self.setup_move()
        hr.prepare_move(directory, "env", 0, source=source, target=target, node=node,
                        legal=(source, target))
        self.assertEqual(
            self.code(lambda: hr.complete_move(directory, "env", 0, observed_node=node)),
            "project.layout.anchor_coordinate_lost",
        )

    def test_node_at_illegal_place_refuses(self):
        directory, source, target, node = self.setup_move()
        hr.prepare_move(directory, "env", 0, source=source, target=target, node=node,
                        legal=(source, target))
        os.rename(source, self.base / "illegal")
        self.assertEqual(self.code(lambda: hr.resume_move(directory, "env", 0)),
                         "project.layout.anchor_coordinate_lost")


class RetainedTests(Base):
    def test_same_bytes_replacement_and_mode_change_detected(self):
        (self.base / "j").mkdir()
        (self.base / "j" / "intent.json").write_text("x")
        rows = [hr.observe_retained(self.base, "j/intent.json"), hr.observe_retained(self.base, "j")]
        self.assertEqual(hr.retained_changes(self.base, rows), [])
        os.unlink(self.base / "j" / "intent.json")
        (self.base / "j" / "intent.json").write_text("x")
        self.assertTrue(hr.retained_changes(self.base, rows))
        self.assertEqual(
            self.code(lambda: hr.require_retained_unchanged(self.base, rows)),
            "project.layout.retained_member_changed",
        )

    def test_child_set_rule(self):
        self.assertEqual(
            hr.child_set_problems({"a", "c", "n"}, protected={"a", "b"}, moved_out={"b"},
                                  returned={"c"}, created={"n"}), [])
        self.assertIn("foreign child x", hr.child_set_problems(
            {"a", "x"}, protected={"a"}, moved_out=(), returned=(), created=()))
        self.assertIn("missing child a", hr.child_set_problems(
            set(), protected={"a"}, moved_out=(), returned=(), created=()))


class TransferTests(Base):
    def test_crash_after_rename_before_done_uses_ctime_only_rule(self):
        source, target = self.base / "copy", self.base / "held"
        source.write_text("manifest")
        fresh = hr.file_facts(source)
        self.assertEqual(hr.transfer_state(source, target, fresh, None), "pending")
        os.rename(source, target)
        self.assertEqual(hr.transfer_state(source, target, fresh, None), "record-done")
        done = hr.file_facts(target)
        self.assertEqual(hr.transfer_state(source, target, fresh, done), "done")

    def test_non_ctime_change_refuses(self):
        source, target = self.base / "copy", self.base / "held"
        source.write_text("manifest")
        fresh = hr.file_facts(source)
        os.rename(source, target)
        os.utime(target, ns=(1, 1))
        self.assertEqual(self.code(lambda: hr.transfer_state(source, target, fresh, None)),
                         "project.layout.source_changed")


# --------------------------------------------------------------------------
# Projection (§6.7) and composer route (handoff steps 1-2): SYNTHETIC shapes.
# --------------------------------------------------------------------------


class ProjectionFixture(Base):
    """A synthetic completed-metadata tree: originals in
    ``git/literate-layout-migration/original/<p>``, produced copies in
    ``R/litai/<p>``, and a decoded-intent dict as the canonical metadata
    decoder would return it."""

    def build(self, files=(".literate/a.json", "literate.project.json"), *, placed=True):
        self.root = self.base / "R"
        self.journal = self.base / "git" / "literate-layout-migration"
        (self.journal / "original").mkdir(parents=True)
        (self.root / "litai" / ".literate").mkdir(parents=True)
        (self.root / "litai" / ".literate" / "framework-placement-x").mkdir()
        (self.journal / "intent.json").write_text("{}\n")
        rows = {}
        for path in files:
            original = self.journal / "original" / path
            copy = self.root / "litai" / path
            for target, content in ((original, b"original " + path.encode()),
                                    (copy, b"copy " + path.encode())):
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(content)
                os.chmod(target, 0o644)
            o, c = os.lstat(original), os.lstat(copy)
            row = {
                "from": hr.content_identity(original.read_bytes()),
                "to": hr.content_identity(copy.read_bytes()),
                "mode": 0o644,
                "node": [o.st_dev, o.st_ino, o.st_mode],
            }
            if placed:
                row["placed_node"] = [c.st_dev, c.st_ino, c.st_mode]
            rows[path] = row
        self.intent = {"files": rows, "edits": {}}
        return self.intent

    @staticmethod
    def replace_same_bytes(path):
        # The replacement exists BEFORE the original is released, so it is a
        # genuinely new node (an unlink-then-create may reuse the inode
        # number, which recorded producer nodes cannot distinguish).
        sibling = path.with_name(path.name + ".new")
        sibling.write_bytes(path.read_bytes())
        os.chmod(sibling, 0o644)
        os.replace(sibling, path)

    def project(self, case="L5b"):
        return hr.historical_projection(self.root, self.journal, self.intent, case)

    def refused(self, case="L5b"):
        before = _census(self.base)
        code = self.code(lambda: self.project(case))
        self.assertEqual(_census(self.base), before)  # refusal writes nothing
        return code


class ProjectionTests(ProjectionFixture):
    def test_transfer_projection_binds_selection_and_retained_set(self):
        self.build()
        before = _census(self.base)
        result = self.project()
        self.assertEqual(_census(self.base), before)  # read-only
        binding = result["binding"]
        self.assertEqual(binding["case"], "L5b")
        self.assertEqual(sorted(binding["selection"]),
                         ["litai/.literate/a.json", "litai/literate.project.json"])
        retained = {row["path"] for row in result["retained"]}
        journal = {row["path"] for row in result["retained_journal"]}
        self.assertNotIn("litai/.literate/a.json", retained)
        self.assertIn("litai/.literate/framework-placement-x", retained)
        self.assertIn("litai", retained)
        self.assertIn("intent.json", journal)
        self.assertNotIn("original/.literate/a.json", journal)
        # Directories on an effect path are child-checked (rev4 §4).
        rows = {row["path"]: row for row in result["retained"]}
        self.assertIn("a.json", rows["litai/.literate"]["governed"])
        self.assertEqual(result, self.project())  # stable while unchanged

    def test_placed_node_mismatch_refuses_before_any_effect(self):
        self.build()
        copy = self.root / "litai" / ".literate" / "a.json"
        self.replace_same_bytes(copy)
        self.assertEqual(self.refused(), "project.layout.source_projection_refused")

    def test_replaced_original_slot_refuses(self):
        self.build()
        self.replace_same_bytes(self.journal / "original" / "literate.project.json")
        self.assertEqual(self.refused(), "project.layout.source_projection_refused")

    def test_occupied_root_coordinate_refuses(self):
        self.build()
        (self.root / "literate.project.json").write_text("{}")
        self.assertEqual(self.refused(), "project.layout.source_projection_refused")

    def test_ddbd_row_without_placed_node_on_the_transfer_route(self):
        self.build(placed=False)
        self.assertEqual(self.refused("L5b"),
                         "project.layout.historical_copy_node_unrecorded")

    def test_l5a_unjoined_file_is_unresolved(self):
        self.build(files=("verification/current.json", "literate.project.json"),
                   placed=False)
        self.assertEqual(self.refused("L5a"),
                         "project.layout.historical_source_unproven")

    def test_l5a_stray_conversion_record_refuses(self):
        self.build(files=(".literate/conversion-authority.json", "literate.project.json"),
                   placed=False)
        self.assertEqual(self.refused("L5a"), "project.layout.source_projection_refused")

    def test_l5a_content_not_recorded_to_refuses(self):
        from literate_ai.adapters import project_layout_migration as owner

        files = tuple(sorted(owner._GENERATED_REQUIRED_SOURCES))
        self.build(files=files, placed=False)
        self.assertEqual(self.refused("L5a"), "project.layout.source_projection_refused")


class ShapeTests(Base):
    PLACED = {"schema": 1, "edits": {}, "plan": {}, "files": {"x": {"placed_node": [1]}},
              "future_node": [], "future_nodes": {}, "container_node": None,
              "journal_node": [], "identity": "i"}
    DDBD = {"schema": 1, "edits": {}, "plan": {}, "files": {"x": {}}, "future_node": [],
            "identity": "i"}

    @staticmethod
    def custody(schema, **extra):
        return {"schema": schema, "bound": False, "rolled_back": False, **extra}

    def test_each_case_and_negatives(self):
        c = self.custody
        self.assertEqual(hr.classify_historical_shape(
            self.DDBD, c(hr._FRAMEWORK_V2), None, ()), "L5a")
        self.assertEqual(hr.classify_historical_shape(
            self.PLACED, c(hr._FRAMEWORK_V3), None, ()), "L5b")
        self.assertEqual(hr.classify_historical_shape(
            self.PLACED, c(hr._FRAMEWORK_V4), None,
            [("framework", hr._FRAMEWORK_RENEWAL_V1)]), "L4")
        self.assertEqual(hr.classify_historical_shape(
            self.PLACED, c(hr._FRAMEWORK_V4), c(hr._CATALOG_V2),
            [("catalog", hr._CATALOG_RENEWAL_V2)]), "L3")
        # Separate negatives (they keep their original typed refusal):
        for intent, framework, catalog, renewals in (
            (self.PLACED, c(hr._FRAMEWORK_V2), None, ()),  # v2 with a later journal
            (self.DDBD, c(hr._FRAMEWORK_V3), None, ()),
            (self.PLACED, c(hr._FRAMEWORK_V3),
             c("literate-ai/project-layout-catalog-continuation-journal@3"), ()),
            (self.PLACED, c(hr._FRAMEWORK_V4), c(hr._CATALOG_V2), ()),  # no renewal
            (self.PLACED, c(hr._FRAMEWORK_V4), None,
             [("framework", hr._FRAMEWORK_RENEWAL_V1)] * 2),
            (self.PLACED, c(hr._FRAMEWORK_V3, bound=True), None, ()),
            (self.PLACED, c(hr._FRAMEWORK_V3, rolled_back=True), None, ()),
            (self.PLACED, c("literate-ai/project-layout-framework-authority-journal@1"),
             None, ()),
        ):
            with self.subTest(framework=framework, catalog=catalog, renewals=renewals):
                self.assertIsNone(hr.classify_historical_shape(
                    intent, framework, catalog, renewals))

    def test_route_reraises_the_original_refusal(self):
        original = ProjectLayoutPlanError("legacy_ladder_unproven", "refused")

        class Coordination:
            journal = self.base / "absent"

        with self.assertRaises(ProjectLayoutPlanError) as raised:
            hr.historical_route(self.base, Coordination(), "sha256:" + "a" * 64,
                                self.custody(hr._FRAMEWORK_V2), None, (), original)
        self.assertIs(raised.exception, original)


class RefusalTests(Base):
    def test_every_unresolved_item_is_a_typed_refusal(self):
        for item in hr.UNRESOLVED:
            with self.subTest(item=item):
                self.assertEqual(self.code(lambda item=item: hr.refuse_unresolved(item)),
                                 "project.layout." + item)

    def test_unverified_fact_refuses(self):
        self.assertEqual(self.code(lambda: hr.require_fact("not-a-recorded-fact")),
                         "project.layout.historical_fact_unverified")

    def test_sentinel_is_gone(self):
        self.assertNotIn("historical_recovery_not_integrated", hr.UNRESOLVED)
        self.assertFalse(hasattr(hr, "refuse_historical_effects"))


class QRuleTests(ProjectionFixture):
    """I3 + rev4 §4 over the projection's two custody trees."""

    def planned(self):
        self.build()
        return self.project()

    def test_unchanged_tree_passes_and_created_names_are_admitted(self):
        planned = self.planned()
        self.assertEqual(hr.q_problems(self.root, self.journal, planned), [])
        (self.root / "litai/.literate/framework-recovery-d0").mkdir()
        self.assertEqual(
            hr.q_problems(self.root, self.journal, planned,
                          {"litai/.literate": ["framework-recovery-d0"]}), [])

    def test_foreign_extra_child_refuses(self):
        planned = self.planned()
        (self.root / "litai/.literate/foreign").write_text("x")
        self.assertIn("foreign child litai/.literate/foreign",
                      hr.q_problems(self.root, self.journal, planned))
        self.assertEqual(self.code(lambda: hr.require_q(self.root, self.journal, planned)),
                         "project.layout.retained_member_changed")

    def test_governed_name_may_leave_protected_may_not(self):
        planned = self.planned()
        os.rename(self.root / "litai/.literate/a.json", self.base / "moved")
        self.assertEqual(hr.q_problems(self.root, self.journal, planned), [])
        (self.root / "litai/.literate/framework-placement-x").rmdir()
        problems = hr.q_problems(self.root, self.journal, planned)
        self.assertTrue(any("framework-placement-x" in p for p in problems), problems)

    def test_consistent_replacement_of_a_journal_control_refuses(self):
        planned = self.planned()
        self.replace_same_bytes(self.journal / "intent.json")
        problems = hr.q_problems(self.root, self.journal, planned)
        self.assertTrue(any("intent.json" in p for p in problems), problems)


class DriverFixture(Base):
    """Candidate objects of one attempt on a synthetic root/Git admin."""

    def setUp(self):
        super().setUp()
        self.root = self.base / "R"
        self.git = self.base / "git"
        (self.root / "litai/.literate").mkdir(parents=True)
        self.git.mkdir()
        self.udir = self.base / "S" / "key" / "u"
        self.udir.mkdir(parents=True, mode=0o700)
        for path in (self.base / "S", self.base / "S/key", self.udir):
            os.chmod(path, 0o700)
        self.binding = {"project_key": "key", "U": "urn:u", "root_node": [1],
                        "git_admin_node": [2]}

    def attempt(self):
        attempt, preserved = hr._attempt_for(
            self.udir, self.binding,
            lambda n: hr.Coordinates(self.root, self.git, hr.attempt_digest("urn:u", n)))
        attempt.directory.mkdir(mode=0o700, exist_ok=True)
        return attempt, preserved


class AttemptTests(DriverFixture):
    def test_open_anchors_every_object_before_effects(self):
        attempt, preserved = self.attempt()
        self.assertEqual((attempt.number, preserved), (0, []))
        hr._open_attempt(attempt, ["framework", "metadata"])
        for owner in ("framework", "metadata"):
            path = attempt.coordinates.progress(owner)
            self.assertTrue((path / "intent.json").is_file())
            hr.verify_object(hr.read_anchor(attempt.directory, attempt.anchor_name(
                f"progress-{owner}")), path)
        self.assertTrue(attempt.coordinates.held.is_dir())
        again, _ = self.attempt()
        self.assertEqual(again.number, 0)  # opened: resumed, never re-created

    def test_unopened_attempt_is_preserved_and_a_fresh_one_allocated(self):
        first, _ = self.attempt()
        hr._prepare_progress(first, "framework")  # crash before "opened"
        census = _census(first.coordinates.progress("framework"))
        second, preserved = self.attempt()
        self.assertEqual((second.number, preserved), (1, [0]))
        self.assertNotEqual(second.coordinates.progress("framework"),
                            first.coordinates.progress("framework"))
        self.assertEqual(_census(first.coordinates.progress("framework")), census)
        names = hr._created_names(self.root, self.udir, self.binding, ["framework"])
        self.assertEqual(len(names["litai/.literate"]), 2)

    def test_replaced_progress_journal_refuses(self):
        attempt, _ = self.attempt()
        hr._open_attempt(attempt, ["framework", "metadata"])
        path = attempt.coordinates.progress("framework")
        intent = path / "intent.json"
        sibling = path / "intent.new"
        sibling.write_bytes(intent.read_bytes())
        os.chmod(sibling, 0o600)
        os.replace(sibling, intent)
        self.assertEqual(self.code(lambda: hr._open_attempt(attempt, ["framework",
                                                                       "metadata"])),
                         "project.layout.anchor_object_changed")

    def test_attempts_exhausted(self):
        for number in range(hr.MAX_ATTEMPTS):
            hr.allocate_attempt(self.udir, self.binding)
        self.assertEqual(self.code(self.attempt),
                         "project.layout.recovery_attempts_exhausted")


class TerminalTests(DriverFixture):
    def opened(self):
        attempt, _ = self.attempt()
        hr._open_attempt(attempt, ["framework", "metadata"])
        return attempt

    def test_record_is_idempotent_and_no_historical_marker_is_written(self):
        attempt = self.opened()
        journal = self.root / "litai/.literate/framework-placement-x"
        journal.mkdir()
        self.assertFalse(hr.verify_terminal(attempt, "framework", journal))
        hr.record_terminal(attempt, "framework", journal)
        hr.record_terminal(attempt, "framework", journal)
        self.assertTrue(hr.verify_terminal(attempt, "framework", journal))
        self.assertEqual(list(journal.iterdir()), [])

    def test_crash_after_anchor_before_publish_resumes(self):
        attempt = self.opened()
        journal = Path("framework-placement-y")
        from literate_ai.adapters import exclusive_directory

        original = exclusive_directory.move_file_between_owned_parents_exclusive

        def crash(*args, **kwargs):
            raise OSError("crash before publish")

        exclusive_directory.move_file_between_owned_parents_exclusive = crash
        try:
            with self.assertRaises(OSError):
                hr.record_terminal(attempt, "framework", journal)
        finally:
            exclusive_directory.move_file_between_owned_parents_exclusive = original
        self.assertFalse(hr.verify_terminal(attempt, "framework", journal))
        hr.record_terminal(attempt, "framework", journal)
        self.assertTrue(hr.verify_terminal(attempt, "framework", journal))

    def test_same_bytes_replacement_of_a_terminal_refuses(self):
        attempt = self.opened()
        journal = Path("framework-placement-z")
        hr.record_terminal(attempt, "framework", journal)
        leaf = attempt.coordinates.progress("framework") / hr._terminal_name(
            "framework", journal)
        sibling = leaf.with_name("x.tmp")
        sibling.write_bytes(leaf.read_bytes())
        os.chmod(sibling, 0o600)
        os.replace(sibling, leaf)
        self.assertEqual(self.code(lambda: hr.verify_terminal(attempt, "framework",
                                                              journal)),
                         "project.layout.anchor_object_changed")

    def test_scope_redirects_owner_markers(self):
        from literate_ai.adapters import project_layout_historical_scope as scope

        seen = []
        self.assertFalse(scope.scoped_terminal("framework", "/j"))
        token = scope.enter(lambda owner, path: seen.append((owner, path.name)))
        try:
            self.assertTrue(scope.scoped_terminal("catalog-renewal", "/x/j"))
        finally:
            scope.leave(token)
        self.assertEqual(seen, [("catalog-renewal", "j")])
        self.assertFalse(scope.active())


class TransferEffectTests(DriverFixture):
    def opened_with_copy(self):
        attempt, _ = self.attempt()
        hr._open_attempt(attempt, ["metadata"])
        source = self.root / "litai/.literate/a.json"
        source.write_text("copy")
        os.chmod(source, 0o644)
        held = hr._live(self.root, "litai/.literate/a.json")
        fresh = {**held.facts(), "node": held.node}
        target = attempt.coordinates.held / "copies/.literate/a.json"
        return attempt, source, target, fresh

    def test_transfer_preserves_node_and_records_post_facts(self):
        attempt, source, target, fresh = self.opened_with_copy()
        post = hr._transfer(attempt, 0, source, target, fresh, lambda: None)
        self.assertFalse(source.exists())
        info = os.lstat(target)
        self.assertEqual([info.st_dev, info.st_ino, info.st_mode], fresh["node"])
        self.assertEqual(hr._transfer(attempt, 0, source, target, fresh, lambda: None),
                         post)  # resume after done

    def test_crash_after_rename_before_done_resumes(self):
        attempt, source, target, fresh = self.opened_with_copy()
        from literate_ai.adapters import exclusive_directory

        original = exclusive_directory.move_file_between_owned_parents_exclusive

        def rename_then_crash(src, dst, **kwargs):
            original(src, dst, **kwargs)
            raise OSError("crash after rename")

        exclusive_directory.move_file_between_owned_parents_exclusive = rename_then_crash
        try:
            with self.assertRaises(OSError):
                hr._transfer(attempt, 0, source, target, fresh, lambda: None)
        finally:
            exclusive_directory.move_file_between_owned_parents_exclusive = original
        hr._transfer(attempt, 0, source, target, fresh, lambda: None)
        self.assertTrue(target.is_file())

    def crash_after_done(self):
        """A crash after the DURABLE done record, before the facts record."""
        attempt, source, target, fresh = self.opened_with_copy()
        original = hr._write_exclusive

        def crash(directory, name, value):
            if name == "transfer-0.facts.json":
                raise OSError("crash after done, before facts")
            return original(directory, name, value)

        hr._write_exclusive = crash
        try:
            with self.assertRaises(OSError):
                hr._transfer(attempt, 0, source, target, fresh, lambda: None)
        finally:
            hr._write_exclusive = original
        _prepare, done = hr._move_names("transfer", 0)
        self.assertTrue((attempt.directory / done).exists())
        self.assertFalse((attempt.directory / "transfer-0.facts.json").exists())
        return attempt, source, target, fresh

    def test_crash_between_done_and_facts_resumes_to_completion(self):
        attempt, source, target, fresh = self.crash_after_done()
        _prepare, done = hr._move_names("transfer", 0)
        done_bytes = (attempt.directory / done).read_bytes()
        post = hr._transfer(attempt, 0, source, target, fresh, lambda: None)
        self.assertEqual((attempt.directory / done).read_bytes(), done_bytes)  # never re-signed
        self.assertEqual(hr.read_anchor(attempt.directory, "transfer-0.facts.json")["post"],
                         post)
        self.assertEqual(hr._transfer(attempt, 0, source, target, fresh, lambda: None), post)

    def test_crash_between_done_and_facts_tamper_negatives(self):
        _prepare, done = hr._move_names("transfer", 0)
        facts = "transfer-0.facts.json"
        # (1) the done record tampered
        attempt, source, target, fresh = self.crash_after_done()
        path = attempt.directory / done
        os.chmod(path, 0o600)
        path.write_bytes(b"{}\n")  # recomputed/forged: no longer binds its prepare
        with self.assertRaises(hr.HistoricalRecoveryError):
            hr._transfer(attempt, 0, source, target, fresh, lambda: None)
        self.assertFalse((attempt.directory / facts).exists())

    def test_foreign_node_at_target_after_done_refuses(self):
        attempt, source, target, fresh = self.crash_after_done()
        self.replace_same_bytes(target)
        before = _census(self.base)
        self.assertEqual(self.code(lambda: hr._transfer(attempt, 0, source, target,
                                                        fresh, lambda: None)),
                         "project.layout.anchor_coordinate_lost")
        self.assertEqual(_census(self.base), before)
        self.assertFalse((attempt.directory / "transfer-0.facts.json").exists())

    def test_target_missing_after_done_refuses(self):
        attempt, source, target, fresh = self.crash_after_done()
        target.unlink()
        before = _census(self.base)
        self.assertEqual(self.code(lambda: hr._transfer(attempt, 0, source, target,
                                                        fresh, lambda: None)),
                         "project.layout.anchor_coordinate_lost")
        self.assertEqual(_census(self.base), before)

    def test_changed_member_after_done_refuses_and_mismatched_facts_refuse(self):
        attempt, source, target, fresh = self.crash_after_done()
        os.chmod(target, 0o600)  # beyond ctime: refused, facts never published
        self.assertEqual(self.code(lambda: hr._transfer(attempt, 0, source, target,
                                                        fresh, lambda: None)),
                         "project.layout.source_changed")
        self.assertFalse((attempt.directory / "transfer-0.facts.json").exists())
        os.chmod(target, 0o644)
        hr._transfer(attempt, 0, source, target, fresh, lambda: None)
        os.utime(target, ns=(5, 5))  # facts present, live member mismatched
        self.assertEqual(self.code(lambda: hr._transfer(attempt, 0, source, target,
                                                        fresh, lambda: None)),
                         "project.layout.source_changed")

    @staticmethod
    def replace_same_bytes(path):
        sibling = path.with_name(path.name + ".new")
        sibling.write_bytes(path.read_bytes())
        os.chmod(sibling, stat.S_IMODE(os.lstat(path).st_mode))
        os.replace(sibling, path)

    def test_source_change_before_transfer_refuses_without_write(self):
        attempt, source, target, fresh = self.opened_with_copy()
        os.utime(source, ns=(5, 5))
        before = _census(self.base)
        self.assertEqual(self.code(lambda: hr._transfer(attempt, 0, source, target,
                                                        fresh, lambda: None)),
                         "project.layout.source_changed")
        self.assertEqual(_census(self.base), before)

    def test_held_membership_detects_foreign_and_replaced_members(self):
        attempt, source, target, fresh = self.opened_with_copy()
        post = hr._transfer(attempt, 0, source, target, fresh, lambda: None)
        rows = [{"to": str(target), "post": post}]
        held = attempt.coordinates.held
        self.assertEqual(hr._held_membership(held, rows), [])
        (held / "copies/extra").write_text("x")
        self.assertTrue(any("foreign" in p for p in hr._held_membership(held, rows)))
        (held / "copies/extra").unlink()
        sibling = target.with_name("t.tmp")
        sibling.write_bytes(target.read_bytes())
        os.chmod(sibling, 0o644)
        os.replace(sibling, target)
        self.assertTrue(any("changed" in p for p in hr._held_membership(held, rows)))


class FreshSelectionTests(ProjectionFixture):
    def restore(self):
        """Model M4: original/ slots renamed back to the root."""
        for path in self.intent["files"]:
            target = self.root / path
            target.parent.mkdir(parents=True, exist_ok=True)
            os.rename(self.journal / "original" / path, target)

    def test_closure_equal_after_m4(self):
        self.build()
        planned = self.project()
        # A manifest copy and the restored manifest coexist only in this
        # synthetic model; the selection compares facts, not discovery.
        self.restore()
        fresh = hr._fresh_selection(self.root, self.intent, planned)
        self.assertEqual(fresh, planned["binding"]["selection"])

    def test_copy_changed_after_planning_refuses(self):
        self.build()
        planned = self.project()
        self.restore()
        os.utime(self.root / "litai/.literate/a.json", ns=(7, 7))
        self.assertEqual(self.code(lambda: hr._fresh_selection(self.root, self.intent,
                                                               planned)),
                         "project.layout.source_changed")

    def test_restored_original_changed_refuses(self):
        self.build()
        planned = self.project()
        self.restore()
        self.replace_same_bytes(self.root / ".literate/a.json")
        self.assertEqual(self.code(lambda: hr._fresh_selection(self.root, self.intent,
                                                               planned)),
                         "project.layout.source_changed")


class AnchorStateTests(DriverFixture):
    class _Coordination:
        scope = "git-toplevel"

        def __init__(self, git):
            self.container = git
            self.journal = git / "literate-layout-migration"

    def test_absent_project_key_is_none_and_scope_is_typed(self):
        state_root = self.base / "state"
        state_root.mkdir(mode=0o700)
        environment = {"LITAI_STATE_DIR": str(state_root), "HOME": str(self.base)}
        coordination = self._Coordination(self.git)
        self.assertIsNone(hr.historical_anchor_state(self.root, coordination, environment))
        coordination.scope = "no-git"
        self.assertIsNone(hr.historical_anchor_state(self.root, coordination, environment))
        self.assertEqual(self.code(lambda: hr._key_directory(self.root, coordination,
                                                             environment)),
                         "project.layout.historical_coordination_scope")

    def test_active_then_protecting(self):
        state_root = self.base / "state"
        state_root.mkdir(mode=0o700)
        environment = {"LITAI_STATE_DIR": str(state_root), "HOME": str(self.base)}
        coordination = self._Coordination(self.git)
        anchor_root, _git, key = hr._key_directory(self.root, coordination, environment)
        body = {"schema": "x", "chain": []}
        from literate_ai.contracts import canonical_identity

        orphan = {**body, "update_plan_identity": canonical_identity(body).uri}
        udir = key / hr.plan_digest(orphan["update_plan_identity"])
        hr.create_anchor_suffix(anchor_root.parent, udir)
        hr._write_planned(udir, {"schema": hr.PLANNED_SCHEMA, "orphan": orphan,
                                 "projection": {}})
        state = hr.historical_anchor_state(self.root, coordination, environment)
        self.assertEqual(state["active"]["planned"]["orphan"], orphan)
        hr._write_exclusive(udir, hr.COMPLETE_NAME, {"U": orphan["update_plan_identity"]})
        state = hr.historical_anchor_state(self.root, coordination, environment)
        self.assertIsNone(state["active"])
        self.assertEqual(len(state["protecting"]), 1)


class ProtectingFixture(ProjectionFixture):
    """A SYNTHETIC completed historical recovery U (L5b transfer route):
    originals restored to the root (M4), the produced copies transferred into
    H, U's anchors and ``recovery-complete.json`` in a private state root.
    The fresh update V's effects are then modelled against it."""

    class _Coordination:
        scope = "git-toplevel"

        def __init__(self, git):
            self.container = git
            self.journal = git / "literate-layout-migration"

    def setUp(self):
        super().setUp()
        from literate_ai.adapters import project_layout_historical_retention as hp
        from literate_ai.contracts import canonical_identity

        self.hp = hp
        self.build()
        projection = self.project()
        for path in self.intent["files"]:  # M4: original/ -> root
            target = self.root / path
            target.parent.mkdir(parents=True, exist_ok=True)
            os.rename(self.journal / "original" / path, target)
        self.git = self.base / "git"
        self.state = self.base / "state"
        self.state.mkdir(mode=0o700)
        os.chmod(self.state, 0o700)
        self.environment = {"LITAI_STATE_DIR": str(self.state), "HOME": str(self.base)}
        self.coordination = self._Coordination(self.git)
        body = {"schema": "x", "reason": "historical", "chain": [["metadata", "m"]],
                "recoveries": [{"owner": "metadata"}],
                "compatibility": projection["binding"]}
        self.U = canonical_identity(body).uri
        orphan = {**body, "update_plan_identity": self.U}
        anchor_root, _git, key = hr._key_directory(self.root, self.coordination,
                                                   self.environment)
        self.udir = key / hr.plan_digest(self.U)
        hr.create_anchor_suffix(anchor_root.parent, self.udir)
        hr._write_planned(self.udir, {"schema": hr.PLANNED_SCHEMA, "orphan": orphan,
                                      "projection": projection})
        binding = {"project_key": key.name, "U": self.U,
                   "root_node": list(hr._node_at(self.root)),
                   "git_admin_node": list(hr._node_at(self.git))}
        attempt, _ = hr._attempt_for(
            self.udir, binding,
            lambda n: hr.Coordinates(self.root, self.git, hr.attempt_digest(self.U, n)))
        hr._open_attempt(attempt, ["metadata"])
        self.attempt = attempt
        for index, (path, row) in enumerate(sorted(projection["binding"]["selection"].items())):
            target = attempt.coordinates.held / "copies" / Path(path).relative_to("litai")
            hr._transfer(attempt, index, self.root / path, target, row, lambda: None)
        hr._write_exclusive(self.udir, hr.COMPLETE_NAME, {
            "schema": hr.COMPLETE_SCHEMA, **binding, "n": attempt.number})
        self.V = "urn:example:v-plan"

    def retention(self):
        return self.hp.load_retention(self.root, self.coordination, self.environment)

    def refused(self, call):
        before = _census(self.base)
        code = self.code(call)
        self.assertEqual(_census(self.base), before)  # a refusal writes nothing
        return code


class ProtectedRetentionTests(ProtectingFixture):
    def test_load_binds_u_and_revalidates(self):
        retention = self.retention()
        self.assertEqual([row["U"] for row in retention.binding()], [self.U])
        before = _census(self.base)
        self.hp.revalidate(retention)
        self.hp.rows_unchanged(retention)
        self.assertEqual(self.hp.classify(retention)["classification"],
                         "legacy-protected-retention")
        self.assertEqual(_census(self.base), before)  # read-only

    def test_foreign_extra_child_refuses_unless_v_proves_it(self):
        retention = self.retention()
        (self.root / "litai/.literate/foreign").mkdir()
        self.assertEqual(self.refused(lambda: self.hp.revalidate(retention)),
                         "project.layout.retained_member_changed")
        self.assertEqual(self.refused(lambda: self.hp.classify(retention)),
                         "project.layout.retained_member_changed")
        self.hp.revalidate(retention, {"litai/.literate": ["foreign"]})
        self.hp.rows_unchanged(retention)  # I3 rows: a new child is not a row change

    def test_q_tamper_refuses_every_check(self):
        retention = self.retention()
        self.replace_same_bytes(self.journal / "intent.json")
        for check in (self.hp.revalidate, self.hp.rows_unchanged, self.hp.classify):
            with self.subTest(check=check.__name__):
                self.assertEqual(self.refused(lambda check=check: check(retention)),
                                 "project.layout.retained_member_changed")

    def test_singleton_must_be_exactly_q(self):
        retention = self.retention()
        (self.journal / "planted").write_text("x")
        self.assertEqual(self.refused(lambda: self.hp.revalidate(retention)),
                         "project.layout.retained_member_changed")
        self.assertFalse(self.hp.excluded(retention, "git-admin",
                                          "literate-layout-migration"))

    def test_anchored_candidate_replacement_refuses(self):
        retention = self.retention()
        held = self.attempt.coordinates.held
        os.rename(held, held.with_name(held.name + ".old"))
        held.mkdir(mode=0o700)
        self.assertEqual(self.refused(lambda: self.hp.revalidate(retention)),
                         "project.layout.retained_member_changed")

    def test_vanished_protection_refuses_typed(self):
        self.assertEqual(self.code(lambda: self.hp.rows_unchanged(None)),
                         "project.layout.recovery_unanchored")

    def test_u_anchor_tamper_refuses(self):
        planned = self.udir / hr.PLANNED_NAME
        os.chmod(planned, 0o644)
        self.assertEqual(self.refused(self.retention), "project.layout.anchor_invalid")


class DiscoveryExclusionTests(ProtectingFixture):
    """A4: exclusion by EXACT retained identity only."""

    def test_exact_rows_and_anchored_candidates_are_excluded(self):
        retention = self.retention()
        self.assertTrue(self.hp.excluded(retention, "root",
                                         "litai/.literate/framework-placement-x"))
        self.assertTrue(self.hp.excluded(retention, "git-admin",
                                         "literate-layout-migration"))
        self.assertTrue(self.hp.excluded(retention, "git-admin",
                                         "literate-layout-migration/intent.json"))
        self.assertTrue(self.hp.excluded(retention, "git-admin",
                                         self.attempt.coordinates.held.name))
        self.assertFalse(self.hp.excluded(None, "root", "litai"))

    def test_partial_match_and_same_name_are_discovered(self):
        retention = self.retention()
        journal = self.root / "litai/.literate/framework-placement-x"
        (journal / "planted").write_text("x")  # child list (and ctime) differ
        self.assertFalse(self.hp.excluded(retention, "root",
                                          "litai/.literate/framework-placement-x"))
        (journal / "planted").unlink()
        os.rename(journal, journal.with_name("moved"))
        journal.mkdir()  # same name, new node
        self.assertFalse(self.hp.excluded(retention, "root",
                                          "litai/.literate/framework-placement-x"))
        self.replace_same_bytes(self.journal / "intent.json")
        self.assertFalse(self.hp.excluded(retention, "git-admin",
                                          "literate-layout-migration/intent.json"))
        self.assertFalse(self.hp.excluded(retention, "root", "litai/.literate/absent"))
        self.assertEqual(self.code(lambda: self.hp.excluded(retention, "root", "../x")),
                         "project.layout.coordinate_invalid")


class PlacementDisjointnessTests(ProtectingFixture):
    """A5 + the child-set rule before each V effect."""

    def test_targets_disjoint_from_q(self):
        retention = self.retention()
        self.assertEqual(self.hp.effect_problems(retention, "litai/src/new.py"), [])
        self.assertEqual(self.hp.effect_problems(retention, "litai", share=True), [])
        self.assertEqual(
            self.hp.effect_problems(retention, "litai/.literate", share=True), [])
        cases = {
            "litai/.literate/framework-placement-x": False,  # a Q member
            "litai": False,  # Q-ancestor not declared shared; Q below it
            "litai/.literate/framework-placement-x/new": False,  # strict Q dir
            "litai/.literate/framework-placement-x/x": False,
            "litai/src": True,  # shared only when it IS a retained directory
        }
        for target, share in cases.items():
            with self.subTest(target=target):
                self.assertTrue(self.hp.effect_problems(retention, target, share=share))
                self.assertEqual(
                    self.refused(lambda t=target, s=share: self.hp.require_effect(
                        retention, t, share=s)),
                    "project.layout.retained_target_conflict")

    def test_child_set_rule_runs_before_the_effect(self):
        retention = self.retention()
        (self.root / "litai/foreign").write_text("x")
        self.assertEqual(
            self.refused(lambda: self.hp.require_effect(retention, "litai/src/new.py")),
            "project.layout.retained_member_changed")
        self.hp.require_effect(retention, "litai/src/new.py",
                               v_created={"litai": ["foreign"]})

    def test_q_tamper_during_v_refuses_the_next_effect(self):
        retention = self.retention()
        self.hp.require_effect(retention, "litai/src/new.py")
        os.chmod(self.journal / "intent.json", 0o600)
        self.assertEqual(
            self.refused(lambda: self.hp.require_effect(retention, "litai/src/other.py")),
            "project.layout.retained_member_changed")

    def test_v_journal_coordinate_is_derived_and_disjoint(self):
        retention = self.retention()
        path = self.hp.v_journal_coordinate(retention, self.V)
        self.assertEqual(path, self.hp.v_journal_coordinate(retention, self.V))
        self.assertEqual(path.parent, self.git)
        self.assertTrue(path.name.startswith("literate-layout-migration-"))
        self.assertNotIn(path, {self.journal, self.attempt.coordinates.held,
                                self.attempt.coordinates.progress("metadata")})
        self.assertNotEqual(path, self.hp.v_journal_coordinate(retention, "urn:other"))


class VHistoryTests(ProtectingFixture):
    def test_created_witnessed_and_idempotent(self):
        retention = self.retention()
        node = self.hp.prepare_v_history(retention, self.V)
        history = self.root / "litai/.literate/history"
        self.assertEqual(list(hr._node_at(history)), node[:2])
        self.assertEqual(self.hp.prepare_v_history(retention, self.V), node)
        self.assertEqual(self.hp.v_history_node(retention, self.V), node)
        protects = hr.read_anchor(self.hp.v_directory(retention, self.V),
                                  self.hp.PROTECTS_NAME)
        self.assertEqual(protects["protects"], retention.binding())

    def test_crash_after_prepare_and_after_publish_resume(self):
        retention = self.retention()
        node = self.hp.prepare_v_history(retention, self.V)
        directory = self.hp.v_directory(retention, self.V)
        _prepare, done = hr._move_names(self.hp.V_HISTORY_KIND, 0)
        history = self.root / "litai/.literate/history"
        stage = self.root / "litai/.literate" / self.hp._stage_name(self.V)
        os.unlink(directory / done)  # crash after publish, before done
        self.assertEqual(self.hp.prepare_v_history(retention, self.V), node)
        os.unlink(directory / done)  # crash after prepare, before publish
        os.rename(history, stage)
        self.assertEqual(self.hp.prepare_v_history(retention, self.V), node)
        self.assertEqual(list(hr._node_at(history)), node[:2])

    def test_unwitnessed_history_refuses(self):
        retention = self.retention()
        (self.root / "litai/.literate/history").mkdir()
        self.assertEqual(
            self.code(lambda: self.hp.prepare_v_history(retention, self.V)),
            "project.layout.historical_archival_refused")


class ArchivalTests(ProtectingFixture):
    """§7: H and the metadata-recovery journal archived under V's committed
    boundary; the retained historical journal proved Git-admin-only and
    exactly its anchored Q (§7.5 as clarified): a CLEAN state."""

    def archive(self, node, committed=True):
        return hr.archive_historical(self.root, self.coordination, v_committed=committed,
                                     v_history_node=node, environment=self.environment)

    def test_archives_and_proves_git_admin_retention(self):
        retention = self.retention()
        node = self.hp.prepare_v_history(retention, self.V)
        coordinates = self.attempt.coordinates
        held_node = hr._node_at(coordinates.held)
        metadata_node = hr._node_at(coordinates.progress("metadata"))
        singleton = _census(self.journal)
        result = self.archive(node)
        self.assertEqual(result["retained"]["location"], "git-admin")
        self.assertEqual(result["retained"]["retained"], str(self.journal))
        self.assertEqual(sorted(row["kind"] for row in result["archived"]),
                         ["held", "metadata"])
        self.assertEqual(hr._node_at(coordinates.archived("held")), held_node)
        self.assertEqual(hr._node_at(coordinates.archived("metadata")), metadata_node)
        self.assertIsNone(hr._node_at(coordinates.held))
        self.assertEqual(_census(self.journal), singleton)  # Q never moved
        self.assertTrue(self.journal.is_dir())
        # Idempotent: a rerun is clean again and nothing moves.
        census = _census(self.base)
        self.assertEqual(self.archive(node)["retained"]["location"], "git-admin")
        self.assertEqual(_census(self.base), census)
        self.hp.revalidate(self.retention(), self.hp.v_created_names(self.V))

    def test_crash_after_prepare_before_rename_resumes(self):
        node = self.hp.prepare_v_history(self.retention(), self.V)
        self.archive(node)
        coordinates = self.attempt.coordinates
        _prepare, done = hr._move_names("archive-held", 0)
        os.unlink(self.attempt.directory / done)
        os.rename(coordinates.archived("held"), coordinates.held)
        self.assertEqual(self.archive(node)["retained"]["location"], "git-admin")
        self.assertIsNotNone(hr._node_at(coordinates.archived("held")))

    def test_refusals_write_nothing_and_leave_h_in_place(self):
        node = self.hp.prepare_v_history(self.retention(), self.V)
        self.assertEqual(self.refused(lambda: self.archive(node, committed=False)),
                         "project.layout.historical_archival_premature")
        self.assertEqual(self.refused(lambda: self.archive([0, 0])),
                         "project.layout.historical_archival_refused")
        (self.attempt.coordinates.held / "planted").write_text("x")
        self.assertEqual(self.refused(lambda: self.archive(node)),
                         "project.layout.historical_archival_refused")
        self.assertTrue(self.attempt.coordinates.held.is_dir())

    def test_q_row_change_refuses_archival(self):
        node = self.hp.prepare_v_history(self.retention(), self.V)
        self.replace_same_bytes(self.journal / "intent.json")
        self.assertEqual(self.refused(lambda: self.archive(node)),
                         "project.layout.retained_member_changed")

    def test_retained_journal_changed_after_archival_refuses(self):
        node = self.hp.prepare_v_history(self.retention(), self.V)
        self.archive(node)
        (self.journal / "planted").write_text("x")  # foreign top-level child
        self.assertEqual(self.refused(lambda: self.archive(node)),
                         "project.layout.retained_member_changed")

    def test_root_visible_retention_is_never_clean(self):
        from dataclasses import replace

        retention = self.retention()
        visible = self.root / ".literate-layout-migration"
        moved = replace(retention, git_admin=self.root, journal=visible)
        self.assertEqual(self.code(lambda: self.hp.require_git_admin_retention(moved)),
                         "project.layout.historical_journal_root_visible")
        nested = replace(retention, git_admin=self.root / "admin",
                         journal=self.root / "admin" / self.journal.name)
        self.assertEqual(self.code(lambda: self.hp.require_git_admin_retention(nested)),
                         "project.layout.historical_journal_root_visible")
        stray = replace(retention, journal=self.git / "sub" / self.journal.name)
        self.assertEqual(self.code(lambda: self.hp.require_git_admin_retention(stray)),
                         "project.layout.historical_journal_root_visible")
        # Under the root's OWN .git administration directory the location is
        # admissible; the journal must still be exactly its anchored Q.
        (self.root / ".git").mkdir()
        dotgit = replace(retention, git_admin=self.root / ".git",
                         journal=self.root / ".git" / self.journal.name)
        self.assertEqual(self.code(lambda: self.hp.require_git_admin_retention(dotgit)),
                         "project.layout.retained_member_changed")
        self.assertEqual(self.hp.require_git_admin_retention(retention)["location"],
                         "git-admin")

    def test_later_v_inherits_history_and_stays_clean(self):
        retention = self.retention()
        node = self.hp.prepare_v_history(retention, self.V)
        self.hp.record_v_members(retention, self.V, {"litai/.literate": ["history"]})
        self.archive(node)
        later = "urn:example:v-later"
        again = self.retention()
        self.assertEqual(self.hp.prepare_v_history(again, later), node)
        self.assertEqual(self.hp.v_history_node(again, later), node)
        census = _census(self.base)
        self.assertEqual(self.archive(node)["retained"]["location"], "git-admin")
        self.assertEqual(_census(self.base), census)
        # V1's history is admitted to V2's child-set rule ONLY by V1's record.
        self.hp.revalidate(again)


class AnchorLifetimeTests(ProtectingFixture):
    def test_never_retired_while_q_exists(self):
        retention = self.retention()
        self.assertEqual(self.refused(lambda: self.hp.retirement_refusal(retention)),
                         "project.layout.anchor_retirement_refused")
        self.assertTrue((self.udir / hr.COMPLETE_NAME).is_file())

    def test_protection_survives_v(self):
        retention = self.retention()
        node = self.hp.prepare_v_history(retention, self.V)
        hr.archive_historical(
            self.root, self.coordination, v_committed=True, v_history_node=node,
            environment=self.environment)
        again = self.retention()  # U's anchors still exist and validate after V
        self.assertEqual(again.binding(), retention.binding())
        self.hp.rows_unchanged(again)


class _Scoped:
    """Patches the coordination resolver and the PROCESS environment's state
    root, as the composer's own resolution would see them."""

    def scoped(self):
        from contextlib import ExitStack
        from unittest import mock

        from literate_ai.adapters import project_layout_migration as migration

        stack = ExitStack()
        stack.enter_context(mock.patch.object(
            migration, "layout_coordination", lambda root: self.coordination))
        stack.enter_context(mock.patch.dict(
            os.environ, {"LITAI_STATE_DIR": str(self.state)}))
        return stack


class ComposerProtectionTests(_Scoped, ProtectingFixture):
    """The composer seams: V metadata planning (A3), the metadata apply's
    typed refusal before any write, and the committed finalization reporting
    CLEAN success once the retained journal is proved Git-admin-only."""

    def test_a3_selection_returns_the_verified_retention(self):
        from literate_ai.adapters import project_layout_migration as migration

        with self.scoped():
            before = _census(self.base)
            retention = migration._protected_retention_selection(self.root)
            self.assertEqual(_census(self.base), before)  # read-only
            self.assertEqual(retention.binding(), self.retention().binding())
            os.chmod(self.journal / "intent.json", 0o600)
            code = self.refused(lambda: migration._protected_retention_selection(self.root))
            self.assertEqual(code, "project.layout.retained_member_changed")

    def test_metadata_apply_binds_the_protection_before_any_write(self):
        from literate_ai.adapters import project_layout_migration as migration

        binding = self.retention().binding()
        with self.scoped():
            self.assertIsNone(migration._protected_apply(self.root, {"plan_identity": "x"}))
            before = _census(self.base)
            retention = migration._protected_apply(
                self.root, {"historical_protects": binding})
            self.assertEqual(_census(self.base), before)  # read-only
            self.assertEqual(retention.binding(), binding)
            code = self.refused(lambda: migration._protected_apply(
                self.root, {"historical_protects": []}))
            self.assertEqual(code, "project.layout.anchor_invalid")
            os.chmod(self.journal / "intent.json", 0o600)
            code = self.refused(lambda: migration._protected_apply(
                self.root, {"historical_protects": binding}))
            self.assertEqual(code, "project.layout.retained_member_changed")

    def test_archival_wrapper_is_clean_only_with_the_git_admin_proof(self):
        from unittest import mock

        from literate_ai.adapters import project_layout_update as composer

        clean = {"archived": [], "retained": {"location": "git-admin", "retained": "j"}}

        def other(*_a, **_k):
            hr._fail("historical_archival_refused", "x")

        with mock.patch.object(hr, "archive_historical", lambda *a, **k: clean):
            result = composer._archive_historical(self.root, self.coordination, [1, 2])
        self.assertEqual(result["retained"]["location"], "git-admin")
        self.assertNotIn("unresolved", result)
        with mock.patch.object(hr, "archive_historical", other):
            with self.assertRaises(hr.HistoricalRecoveryError):
                composer._archive_historical(self.root, self.coordination, [1, 2])
        for bad in ({}, {"archived": [], "retained": {"location": "root"}}):
            with mock.patch.object(hr, "archive_historical", lambda *a, b=bad, **k: b):
                with self.assertRaises(ProjectLayoutPlanError):
                    composer._archive_historical(self.root, self.coordination, [1, 2])
        self.assertNotIn("historical_metadata_journal_retained", hr.UNRESOLVED)

    def test_committed_result_is_clean_success(self):
        from contextlib import ExitStack
        from unittest import mock

        from literate_ai.adapters import project_layout_update as composer

        plan = {"update_plan_identity": "urn:v", "pending_qualification": []}
        envelope = {"identity": "urn:e",
                    "historical_protects": self.retention().binding()}
        archived = {"historical": {"archived": [], "retained": {"location": "git-admin"}}}
        with mock.patch.object(composer, "_complete_archival", lambda *a, **k: archived), \
                mock.patch.object(composer, "_retire_composer_locks", lambda *a: []), \
                mock.patch.object(composer, "_historical_protection_rows",
                                  lambda *a: self.retention()), \
                mock.patch.object(composer, "containment_audit", lambda *a, **k: ()):
            result = composer._finalize_committed(
                self.root, (), plan, envelope, self.coordination, ExitStack(), [])
        self.assertEqual((result["status"], result["exit_status"]), ("applied", 0))
        self.assertNotIn("unresolved", result)
        with mock.patch.object(composer, "_complete_archival", lambda *a, **k: archived), \
                mock.patch.object(composer, "_retire_composer_locks", lambda *a: []), \
                mock.patch.object(composer, "_historical_protection_rows",
                                  lambda *a: self.retention()), \
                mock.patch.object(composer, "containment_audit",
                                  lambda *a, **k: ("residue",)):
            result = composer._finalize_committed(
                self.root, (), plan, envelope, self.coordination, ExitStack(), [])
        self.assertEqual(result["exit_status"], 1)  # a real residue stays nonzero


class RetainedSharedContractTests(_Scoped, ProtectingFixture):
    """The RETAINED-SHARED dimension of the issued predecessor contract."""

    def issue(self, **overrides):
        from literate_ai.adapters.exclusive_directory import directory_node
        from literate_ai.adapters.project_layout_predecessor import issue_predecessor

        values = dict(owner="metadata", plan_identity="urn:example:p", root=self.root,
                      root_node=tuple(directory_node(self.root)), created={},
                      contents={}, renamed={}, removed={}, snapshot=object(),
                      context=object(), current=lambda: None)
        values.update(overrides)
        return issue_predecessor(**values)

    def invalid(self, call):
        with self.assertRaises(ProjectLayoutPlanError) as raised:
            call()
        return raised.exception.code

    def test_non_protecting_contract_and_identity_bytes_unchanged(self):
        from literate_ai.adapters import project_layout_predecessor as pp
        from literate_ai.adapters.project_layout_planning import predecessor_created
        from literate_ai.contracts import canonical_identity

        plain = self.issue()
        self.assertEqual(plain.identity, canonical_identity(
            {"owner": "metadata", "plan_identity": "urn:example:p",
             "previous": None}).uri)
        default = pp.PlannedPredecessor.__dataclass_fields__["retained_shared"].default
        self.assertIs(plain.retained_shared, default)
        self.assertEqual(dict(plain.retained_shared), {})
        self.assertEqual(pp.predecessor_retained_shared(plain), {})
        child = self.issue(plan_identity="urn:example:c", previous=plain)
        self.assertEqual(child.identity, canonical_identity(
            {"owner": "metadata", "plan_identity": "urn:example:c",
             "previous": plain.identity}).uri)
        self.assertEqual(predecessor_created(child), {})
        with self.scoped():
            self.assertEqual(self.invalid(lambda: pp.planned_directory_token(plain, "litai")),
                             "project.layout.predecessor_invalid")

    def test_retained_shared_is_never_a_creation(self):
        from literate_ai.adapters import project_layout_predecessor as pp
        from literate_ai.adapters.project_layout_planning import predecessor_created

        with self.scoped():
            row = self.hp.shared_row(self.retention(), "litai")
            shared = self.issue(retained_shared={"litai": row})
            self.assertNotEqual(shared.identity, self.issue().identity)
            self.assertNotIn("litai", predecessor_created(shared))
            self.assertEqual(pp.predecessor_retained_shared(shared)["litai"]["node"],
                             row["node"])
            # Every closure proof that binds a CREATED directory refuses typed.
            self.assertEqual(self.refused(lambda: pp.planned_directory_token(shared, "litai")),
                             "project.layout.historical_retained_update_owners")
            token = pp.planned_directory_token(shared, "litai", retained=True)
            self.assertEqual(token["retained"], shared.identity)
            self.assertEqual(token["node"], row["node"])
            self.assertEqual(token["protects"], hr.plan_digest(self.U))

    def test_acceptance_revalidates_q_and_the_child_set_rule(self):
        from literate_ai.adapters import project_layout_predecessor as pp

        with self.scoped():
            row = self.hp.shared_row(self.retention(), "litai")
            shared = self.issue(retained_shared={"litai": row})
            pp.require_retained_shared(shared, "litai")
            (self.root / "litai/foreign").write_text("x")
            self.assertEqual(self.refused(lambda: pp.require_retained_shared(shared, "litai")),
                             "project.layout.retained_member_changed")
            (self.root / "litai/foreign").unlink()
            pp.require_retained_shared(shared, "litai")
            self.replace_same_bytes(self.journal / "intent.json")
            self.assertEqual(self.refused(lambda: pp.require_retained_shared(shared, "litai")),
                             "project.layout.retained_member_changed")

    def test_issue_validation(self):
        from literate_ai.adapters import project_layout_predecessor as pp

        with self.scoped():
            row = self.hp.shared_row(self.retention(), "litai")
            directory = {"kind": "directory", "mode": 0o755,
                         "security": row["security"]}
            cases = {
                "overlap": dict(retained_shared={"litai": row},
                                created={"litai": directory}),
                "applied": dict(retained_shared={"litai": row}, applied=True),
                "mode": dict(retained_shared={"litai": {**row, "mode": 0o777 ^ row["mode"]}}),
                "shape": dict(retained_shared={"litai": {**row, "extra": 1}}),
                "path": dict(retained_shared={"litai/../x": row}),
                "file": dict(retained_shared={"litai": {
                    **row, "node": [row["node"][0], row["node"][1], 0o100644],
                    "mode": 0o644}}),
            }
            for name, values in cases.items():
                with self.subTest(case=name):
                    self.assertEqual(self.invalid(lambda v=values: self.issue(**v)),
                                     "project.layout.predecessor_invalid")
            first = self.issue(retained_shared={"litai": row})
            later = self.issue(plan_identity="urn:example:l", previous=first,
                               created={"litai": directory})
            self.assertEqual(self.invalid(lambda: pp.predecessor_retained_shared(later)),
                             "project.layout.predecessor_invalid")

    def test_shared_row_requires_a_child_checked_q_directory(self):
        retention = self.retention()
        self.assertEqual(self.refused(lambda: self.hp.shared_row(retention, "litai/src")),
                         "project.layout.retained_target_conflict")
        self.assertEqual(
            self.refused(lambda: self.hp.shared_row(
                retention, "litai/.literate/framework-placement-x")),
            "project.layout.retained_target_conflict")
        (self.root / "litai/.literate/foreign").mkdir()
        self.assertEqual(self.refused(lambda: self.hp.shared_row(retention, "litai")),
                         "project.layout.retained_member_changed")

    def test_prospective_view_excludes_exact_q_and_binds_the_shared_node(self):
        from literate_ai.adapters import project_layout_predecessor as pp
        from literate_ai.adapters.project_layout_planning import _capture

        with self.scoped():
            retention = self.retention()
            rows = {path: self.hp.shared_row(retention, path)
                    for path in ("litai", "litai/.literate")}
            shared = self.issue(retained_shared=rows)
            observations, contents = _capture(self.root, selected_scopes=("litai",))
            self.assertIn("litai/.literate/framework-placement-x", observations)
            pp.prospective_view(shared, self.root, observations, contents, None)
            self.assertEqual(sorted(observations), ["litai", "litai/.literate"])
            # A shared directory that is not its bound node refuses.
            observations, contents = _capture(self.root, selected_scopes=("litai",))
            observations["litai"] = {**observations["litai"],
                                     "stamp": (0, 0, *observations["litai"]["stamp"][2:])}
            self.assertEqual(
                self.invalid(lambda: pp.prospective_view(
                    shared, self.root, observations, contents, None)),
                "project.layout.retained_member_changed")


class DiscoveryScanTests(ProtectingFixture):
    """A4 wired into the owners' discovery scans (scope-gated)."""

    def test_scope_excludes_exact_rows_only(self):
        from literate_ai.adapters import project_layout_historical_scope as scope

        journal = self.root / "litai/.literate/framework-placement-x"
        self.assertFalse(scope.retained_excluded(journal))  # no scope: unchanged
        with scope.protecting(self.retention()):
            self.assertTrue(scope.retained_excluded(journal))
            self.assertTrue(scope.retained_excluded(self.journal))
            self.assertTrue(scope.retained_excluded(self.journal / "intent.json"))
            self.assertFalse(scope.retained_excluded(self.root / "litai/.literate/x"))
            (journal / "planted").write_text("x")
            self.assertFalse(scope.retained_excluded(journal))  # partial: discovered
        self.assertIsNone(scope.protecting_retention())

    def test_owner_scans_skip_exact_q_and_see_replacements(self):
        from literate_ai.adapters import project_layout_historical_scope as scope
        from literate_ai.adapters import project_layout_update as composer
        from literate_ai.adapters.project_layout_framework_transaction import (
            completed_framework_prefix,
        )

        literate = self.root / "litai/.literate"
        journal = literate / "framework-placement-x"
        self.assertEqual(composer._owner_journals(literate, "framework-placement-", set()),
                         [journal])
        with self.assertRaises(ProjectLayoutPlanError):
            completed_framework_prefix(self.root)  # unscoped: it is "a journal"
        with scope.protecting(self.retention()):
            self.assertEqual(
                composer._owner_journals(literate, "framework-placement-", set()), [])
            self.assertIsNone(completed_framework_prefix(self.root))
            os.rename(journal, literate / "moved")
            journal.mkdir()  # same name, new node: discovered, refuses as today
            self.assertEqual(
                composer._owner_journals(literate, "framework-placement-", set()),
                [journal])
            with self.assertRaises(ProjectLayoutPlanError):
                completed_framework_prefix(self.root)


class C1Fixture(ProtectingFixture):
    """A kept coordination file at a fresh owner's coordinate is part of Q."""

    def build(self, *args, **kwargs):
        intent = super().build(*args, **kwargs)
        lock = self.root / "litai/component.lock"
        lock.write_bytes(b"held\n")
        os.chmod(lock, 0o644)
        return intent


class C1Tests(C1Fixture):
    def test_kept_coordination_is_preexisting_bound_to_q(self):
        retention = self.retention()
        row = self.hp.retained_coordination(retention, "litai/component.lock")
        self.assertTrue(row["preexisting"])
        self.assertEqual(row["node"][:2], list(hr._node_at(self.root / "litai/component.lock")))
        self.assertIsNone(self.hp.retained_coordination(retention, "litai/other.lock"))
        self.assertIsNone(self.hp.retained_coordination(None, "litai/component.lock"))
        self.assertTrue(self.hp.excluded(retention, "root", "litai/component.lock"))
        # Never residue, never deleted: a V effect on it refuses.
        self.assertEqual(self.refused(lambda: self.hp.require_not_retained(
            retention, "litai/component.lock")), "project.layout.retained_target_conflict")
        self.assertTrue(self.hp.effect_problems(retention, "litai/component.lock"))

    def test_replaced_or_directory_coordination_refuses(self):
        retention = self.retention()
        self.assertEqual(self.refused(lambda: self.hp.retained_coordination(
            retention, "litai/.literate/framework-placement-x")),
            "project.layout.retained_target_conflict")
        self.replace_same_bytes(self.root / "litai/component.lock")
        self.assertEqual(self.refused(lambda: self.hp.retained_coordination(
            retention, "litai/component.lock")), "project.layout.retained_member_changed")


class LaterVTests(ProtectingFixture):
    """A later V admits an earlier V's names only through its record."""

    def test_names_admitted_only_through_the_witnessed_record(self):
        retention = self.retention()
        (self.root / "litai/.literate/history").mkdir()  # observed only
        self.assertEqual(self.refused(lambda: self.hp.revalidate(retention)),
                         "project.layout.retained_member_changed")
        self.hp.record_v_members(retention, self.V, {"litai/.literate": ["history"]})
        self.assertEqual(self.hp.admitted_v_names(retention),
                         {"litai/.literate": ["history"]})
        self.hp.revalidate(self.retention())
        # Idempotent for the identical record; another one refuses.
        self.hp.record_v_members(retention, self.V, {"litai/.literate": ["history"]})
        self.assertEqual(self.refused(lambda: self.hp.record_v_members(
            retention, self.V, {"litai/.literate": ["other"]})),
            "project.layout.anchor_invalid")

    def test_tampered_record_refuses(self):
        retention = self.retention()
        self.hp.record_v_members(retention, self.V, {"litai/.literate": ["history"]})
        record = self.hp.v_directory(retention, self.V) / self.hp.MEMBERS_NAME
        os.chmod(record, 0o644)
        self.assertEqual(self.refused(lambda: self.hp.admitted_v_names(retention)),
                         "project.layout.anchor_invalid")

    def test_crash_after_record_resumes(self):
        retention = self.retention()
        node = self.hp.prepare_v_history(retention, self.V)
        self.hp.record_v_members(retention, self.V, {"litai/.literate": ["history"]})
        # A rerun of the committed boundary (crash after the record) is a no-op.
        self.assertEqual(self.hp.prepare_v_history(self.retention(), self.V), node)
        self.hp.record_v_members(self.retention(), self.V,
                                 {"litai/.literate": ["history"]})
        self.hp.revalidate(self.retention())


@unittest.skipUnless(
    os.environ.get("LITAI_LEGACY_LADDER_FIXTURES"),
    "HELD: authentic historical fixtures required; unexecuted, never a pass",
)
class AuthenticAcceptanceTests(unittest.TestCase):
    """P1-P4 (rev10): on the SAME authentic root, ``litai update`` reports
    recovery-required with U; ``--recover --acknowledge --expect-plan U``
    completes; a fresh plan and full apply run; H and the metadata-recovery
    journal are archived under V's commit, the retained historical journal is
    proved Git-admin-only and exactly Q (DESIGN-AMENDMENT-7.5), and the
    result is CLEAN success (exit 0, no ``unresolved``); a LATER update is
    clean too. Today the successors still refuse
    ``historical_retained_update_owners`` at their closure proofs (the
    framework directory is retained-shared) and the metadata apply refuses
    it before any write (A3 journal coordinate / A5 placement). Never
    reported as a pass while either stands."""

    def test_recover_then_full_update(self):
        from tests.critical.test_update_layout_cli import invoke

        manifest = json.loads(Path(os.environ["LITAI_LEGACY_LADDER_FIXTURES"]).read_bytes())
        for case, expected in sorted(manifest["cases"].items()):
            with self.subTest(case=case):
                root = expected["root"]
                _code, packet = invoke("update", root)
                self.assertEqual(packet.get("status"), "recovery-required", packet)
                identity = packet["update_plan_identity"]
                code, packet = invoke(
                    "update", root, "--recover", "--acknowledge", "--expect-plan", identity
                )
                self.assertEqual(code, 0, packet)
                _code, packet = invoke("update", root)
                self.assertNotEqual(packet.get("status"), "blocked", packet)
                fresh = packet["update_plan_identity"]
                code, packet = invoke(
                    "update", root, "--acknowledge", "--expect-plan", fresh
                )
                # §7.5 (clarified): clean success, no unresolved state.
                self.assertEqual(packet.get("status"), "applied", packet)
                self.assertEqual(code, 0, packet)
                self.assertNotIn("unresolved", packet)
                # A LATER update on the same root is clean as well.
                _code, packet = invoke("update", root)
                later = packet.get("update_plan_identity")
                if packet.get("status") not in ("current", "contained"):
                    code, packet = invoke(
                        "update", root, "--acknowledge", "--expect-plan", later
                    )
                    self.assertEqual(code, 0, packet)
                    self.assertNotIn("unresolved", packet)


class _ProtectedRootFixture(Base):
    """MODELLED end to end on a SYNTHETIC Git root (not an authentic
    producer run): a completed historical recovery U is modelled on a real
    legacy root (its retained metadata journal in ``.git``, the produced
    manifest copy transferred into H, U's host anchors complete), then the
    fresh update V runs through the composer's own APIs: detect, plan,
    apply (A3 journal coordinate, A5 member-wise placement), the committed
    archival (V history, owner journals, H), and a LATER update.

    The FULL default-step V (``test_protected_v_is_clean``) and a LATER V
    reach CLEAN success: every successor owner plans against the
    retained-shared ``litai`` (its Q node token) and applies with the A5
    proof and the child-set rule before each effect (item 2). The
    metadata-only V proves the A5 member-wise placement AND its member-wise
    compensation."""

    def setUp(self):
        super().setUp()
        self._make_root()
        self._model_u()

    def _make_root(self):
        """The legacy root (the REAL initializer's LEGACY_ROOT_FIXTURE),
        committed to a fresh Git repository."""
        from literate_ai.adapters.project_scaffold_placement import ScaffoldLayout
        from tests.support.fixtures_test_repository_initialization_e2e import (
            initialize_root,
        )

        self.root = self.base / "project"
        initialize_root(self.root, _layout=ScaffoldLayout.LEGACY_ROOT_FIXTURE)
        self._commit_root()

    def _commit_root(self):
        from tests.e2e import test_retained_harness_receipts as original

        self.git = lambda *arguments: original._fixture_git(self.root, *arguments)
        if not (self.root / ".git").exists():
            self.git("init", "-q", "-b", "main")
        self.git("add", "-A", ".")
        self.git("-c", "user.name=Fixture", "-c", "user.email=layout@example.invalid",
                 "commit", "-qm", "Original", "--allow-empty")

    def _model_u(self):
        from literate_ai.adapters import project_layout_migration as migration
        from literate_ai.contracts import canonical_identity

        self.state = self.base / "state"
        self.state.mkdir(mode=0o700)
        os.chmod(self.state, 0o700)
        from unittest import mock

        # The PROCESS environment's state root, as the composer resolves it.
        patcher = mock.patch.dict(os.environ, {"LITAI_STATE_DIR": str(self.state)})
        patcher.start()
        self.addCleanup(patcher.stop)
        coordination = migration.layout_coordination(self.root)
        self.coordination = coordination
        self.journal = coordination.journal
        # The historical producer's state: original/ slot, produced copy in
        # litai/, an unproven historical control member (Q) in litai/.literate.
        (self.journal / "original").mkdir(parents=True)
        (self.journal / "intent.json").write_text("{}\n")
        placement = self.root / "litai/.literate/framework-placement-x"
        placement.mkdir(parents=True)
        (placement / "intent.json").write_text("{}\n")
        path = "literate.project.json"
        os.rename(self.root / path, self.journal / "original" / path)
        copy = self.root / "litai" / path
        copy.write_bytes(b"copy")
        os.chmod(copy, stat.S_IMODE(os.lstat(self.journal / "original" / path).st_mode))
        o, c = os.lstat(self.journal / "original" / path), os.lstat(copy)
        rows = {path: {
            "from": hr.content_identity((self.journal / "original" / path).read_bytes()),
            "to": hr.content_identity(b"copy"),
            "mode": stat.S_IMODE(o.st_mode),
            "node": [o.st_dev, o.st_ino, o.st_mode],
            "placed_node": [c.st_dev, c.st_ino, c.st_mode],
        }}
        projection = hr.historical_projection(self.root, self.journal,
                                              {"files": rows, "edits": {}}, "L5b")
        os.rename(self.journal / "original" / path, self.root / path)  # M4
        body = {"schema": "x", "reason": "historical", "chain": [["metadata", "m"]],
                "recoveries": [{"owner": "metadata"}],
                "compatibility": projection["binding"]}
        self.U = canonical_identity(body).uri
        orphan = {**body, "update_plan_identity": self.U}
        anchor_root, git, key = hr._key_directory(self.root, coordination)
        udir = key / hr.plan_digest(self.U)
        hr.create_anchor_suffix(anchor_root.parent, udir)
        hr._write_planned(udir, {"schema": hr.PLANNED_SCHEMA, "orphan": orphan,
                                 "projection": projection})
        binding = {"project_key": key.name, "U": self.U,
                   "root_node": list(hr._node_at(self.root)),
                   "git_admin_node": list(hr._node_at(git))}
        attempt, _ = hr._attempt_for(
            udir, binding,
            lambda n: hr.Coordinates(self.root, git, hr.attempt_digest(self.U, n)))
        hr._open_attempt(attempt, ["metadata"])
        for index, (selected, row) in enumerate(
                sorted(projection["binding"]["selection"].items())):
            target = attempt.coordinates.held / "copies" / Path(selected).relative_to("litai")
            hr._transfer(attempt, index, self.root / selected, target, row, lambda: None)
        hr._write_exclusive(udir, hr.COMPLETE_NAME, {
            "schema": hr.COMPLETE_SCHEMA, **binding, "n": attempt.number})
        self.retained = _census(self.journal)
        self.placement = _census(placement)

    def update(self, steps=None):
        from literate_ai.adapters import project_layout_update as composer

        # The FULL default-step V (metadata plus every registered successor):
        # the composer requires full containment before it commits.
        steps = self.default_steps() if steps is None else steps
        decisions = {"rewrite_reference": ("docs/user/project-layout.md",)}
        from tests.critical.test_update_layout_framework_predecessor import (
            modeled_origin,
        )

        state = composer.detect_layout_state(self.root)
        # The fixture's initializing origin is the running initializer's
        # (the framework owner's resource proof), as the owner tests model it.
        with modeled_origin():
            plan = composer.plan_update_layout(self.root, decisions, steps=steps)
            if not plan.get("applicable"):
                return state, plan, None
            result = composer.apply_update_layout(
                self.root, plan["update_plan_identity"], decisions, steps=steps)
        return state, plan, result

    @staticmethod
    def default_steps():
        """Every registered owner; the content owner's INSTALLED origin is
        the fixture's initializing origin (as the composer's owner tests
        model it), never the running checkout's."""
        from literate_ai.adapters import project_layout_update as composer
        from literate_ai.adapters.project_layout_content_step import content_step
        from tests.support.fixtures_test_repository_initialization_e2e import origin

        registered = composer.default_steps()
        assert registered[-1].name == "content"
        return (*registered[:-1], content_step(origin_provider=origin))

    def plan_only(self, steps=None):
        from literate_ai.adapters import project_layout_update as composer
        from tests.critical.test_update_layout_framework_predecessor import (
            modeled_origin,
        )

        steps = self.default_steps() if steps is None else steps
        decisions = {"rewrite_reference": ("docs/user/project-layout.md",)}
        with modeled_origin():
            return composer.plan_update_layout(self.root, decisions, steps=steps)


class ProtectedFullVPlanTests(_ProtectedRootFixture):
    """Item 2 PLANNING (focused): every successor owner plans the FULL
    default-step V against the RETAINED-SHARED ``litai`` (its Q node token,
    Q re-proved below the unopened directory); nothing is written."""

    def test_full_v_plans_against_the_retained_litai(self):
        manifest = (self.root / "literate.project.json").read_bytes()
        litai = _census(self.root / "litai")
        plan = self.plan_only()
        self.assertTrue(plan["applicable"], json.dumps(
            {"blockers": plan.get("blockers"),
             "steps": [{k: row.get(k) for k in ("owner", "applicable", "blockers")}
                       for row in plan["steps"]]}, indent=1, default=str))
        self.assertIn("historical_protects", plan)
        framework = next(row for row in plan["steps"] if row["owner"] == "framework")
        token = framework["effects"][0]["token"]
        self.assertEqual(set(token), {"retained", "node", "mode", "protects"})
        self.assertEqual((self.root / "literate.project.json").read_bytes(), manifest)
        self.assertEqual(_census(self.root / "litai"), litai)
        self.assertEqual(_census(self.journal), self.retained)


class ProtectedFullVSafetyTests(_ProtectedRootFixture):
    """The safety refusals the full V KEEPS (replacing the former pin of the
    item-2 refusal): a foreign child of the retained ``litai`` and a Q member
    changed between plan and apply refuse typed, before any write."""

    def test_foreign_child_of_retained_litai_refuses_before_any_write(self):
        (self.root / "litai" / "foreign.txt").write_text("not Q\n")
        manifest = (self.root / "literate.project.json").read_bytes()
        litai = _census(self.root / "litai")
        try:
            plan = self.plan_only()
        except ProjectLayoutPlanError as exc:
            self.assertEqual(exc.code, "project.layout.retained_member_changed", exc)
        else:
            self.assertFalse(plan["applicable"], plan)
            codes = {row["code"] for row in plan["blockers"]}
            self.assertIn("project.layout.retained_member_changed", codes, plan)
        self.assertEqual((self.root / "literate.project.json").read_bytes(), manifest)
        self.assertEqual(_census(self.root / "litai"), litai)
        self.assertEqual(_census(self.journal), self.retained)

    @unittest.skipUnless(os.name == "posix", "member-wise placement is POSIX-only")
    def test_q_member_changed_after_plan_refuses_apply_before_any_write(self):
        from literate_ai.adapters import project_layout_update as composer
        from tests.critical.test_update_layout_framework_predecessor import (
            modeled_origin,
        )

        plan = self.plan_only()
        self.assertTrue(plan["applicable"], plan.get("blockers"))
        member = self.root / "litai/.literate/framework-placement-x/intent.json"
        member.write_text('{"changed": true}\n')
        manifest = (self.root / "literate.project.json").read_bytes()
        litai = _census(self.root / "litai")
        decisions = {"rewrite_reference": ("docs/user/project-layout.md",)}
        with modeled_origin():
            try:
                result = composer.apply_update_layout(
                    self.root, plan["update_plan_identity"], decisions,
                    steps=self.default_steps())
            except ProjectLayoutPlanError as exc:
                code = exc.code
            else:
                self.assertNotEqual(result.get("status"), "applied", result)
                code = result.get("error", {}).get("code")
        self.assertEqual(code, "project.layout.retained_member_changed")
        self.assertEqual((self.root / "literate.project.json").read_bytes(), manifest)
        self.assertEqual(_census(self.root / "litai"), litai)
        self.assertEqual(_census(self.journal), self.retained)


def _nodes(root: Path) -> dict:
    """Every path below ``root``: (inode, mode, bytes of a regular file).
    Directory timestamps are excluded (a member moved out and back changes
    its parent's mtime, never its identity)."""
    result = {}
    for current, dirs, files in os.walk(root):
        for name in [*dirs, *files]:
            path = Path(current) / name
            info = os.lstat(path)
            result[path.relative_to(root).as_posix()] = (
                info.st_ino, info.st_mode,
                path.read_bytes() if stat.S_ISREG(info.st_mode) else None,
            )
    return result


class _Crash(BaseException):
    """An injected process crash (never caught by the composer)."""


class ProtectedSuccessorCompensationTests(_ProtectedRootFixture):
    """Item 4 + successor rollback hooks (focused, MODELLED full V): a
    failure injected AFTER the successors placed their effects in the
    retained-shared ``litai`` compensates every owner; the metadata owner
    relocates the successors' residue (proved by each successor's OWN
    residue decoder) member-wise into its ``future`` and never moves a
    shared directory. Q is untouched and nothing foreign is adopted."""

    def _apply(self, plan, after_step):
        from literate_ai.adapters import project_layout_update as composer
        from tests.critical.test_update_layout_framework_predecessor import (
            modeled_origin,
        )

        decisions = {"rewrite_reference": ("docs/user/project-layout.md",)}
        with modeled_origin():
            return composer.apply_update_layout(
                self.root, plan["update_plan_identity"], decisions,
                steps=self.default_steps(), after_step=after_step)

    def _outside(self, result):
        """The root census outside ``.git`` and the composer's reported
        retained coordination (each listed with its witness)."""
        retained = [row["path"] for row in result.get("retained_coordination", ())]
        census = _nodes(self.root)
        return {path: value for path, value in census.items()
                if not (path == ".git" or path.startswith(".git/"))
                and not any(path == item or path.startswith(item + "/")
                            for item in retained)}

    def _assert_clean(self, before, litai, manifest, result):
        from literate_ai.adapters import project_layout_historical_retention as hp

        self.assertEqual((self.root / "literate.project.json").read_bytes(), manifest)
        self.assertEqual(_nodes(self.root / "litai"), litai)
        self.assertEqual(_census(self.journal), self.retained)
        self.assertEqual(_census(self.root / "litai/.literate/framework-placement-x"),
                         self.placement)
        self.assertEqual(self._outside(result), before)
        retained = [row["path"] for row in result.get("retained_coordination", ())]
        self.assertFalse([path for path in retained if path.startswith("litai")],
                         retained)
        hp.revalidate(hp.load_retention(self.root, self.coordination))

    def _residue_record(self, plan):
        from literate_ai.adapters import project_layout_historical_retention as hp
        from literate_ai.adapters import project_layout_migration as migration

        metadata = next(row for row in plan["steps"] if row["owner"] == "metadata")
        live = hp.v_journal_coordinate(hp.load_retention(self.root, self.coordination),
                                       metadata["plan_identity"])
        return live / migration.SUCCESSOR_RESIDUE

    @unittest.skipUnless(os.name == "posix", "member-wise placement is POSIX-only")
    def test_failure_after_output_config_compensates_member_wise(self):
        plan = self.plan_only()
        self.assertTrue(plan["applicable"], plan.get("blockers"))
        manifest = (self.root / "literate.project.json").read_bytes()
        litai = _nodes(self.root / "litai")
        seen = {}

        def boom(owner):
            if owner == "output/config":
                # The successors' effects are LIVE in the shared litai now.
                seen["litai"] = sorted(set(_nodes(self.root / "litai")) - set(litai))
                raise ValueError("injected after the successors placed")

        before = self._outside({})
        result = self._apply(plan, boom)
        self.assertTrue(seen["litai"], "no successor effect reached the shared litai")
        self.assertEqual((result["status"], result["exit_status"]), ("compensated", 1),
                         result)
        statuses = {row["owner"]: row["status"] for row in result["compensation"]}
        self.assertEqual(statuses["metadata"], "compensated", result)
        self.assertEqual(statuses["framework"], "compensated", result)
        self._assert_clean(before, litai, manifest, result)

    @unittest.skipUnless(os.name == "posix", "member-wise placement is POSIX-only")
    def test_crash_during_residue_relocation_resumes_clean(self):
        from unittest import mock

        from literate_ai.adapters import project_layout_migration as migration
        from literate_ai.adapters import project_layout_update as composer

        plan = self.plan_only()
        self.assertTrue(plan["applicable"], plan.get("blockers"))
        manifest = (self.root / "literate.project.json").read_bytes()
        litai = _nodes(self.root / "litai")
        original = migration._move_unit
        moved = []

        def crashing(source, target, row, *, namespace=None):
            original(source, target, row, namespace=namespace)
            if (Path(source).is_relative_to(self.root / "litai")
                    and "/future/" in str(target)):
                moved.append(row["path"])
                raise _Crash(row["path"])

        def boom(owner):
            if owner == "output/config":
                raise ValueError("injected after the successors placed")

        before = self._outside({})
        with mock.patch.object(migration, "_move_unit", crashing):
            with self.assertRaises(_Crash):
                self._apply(plan, boom)
        # The crash hit the FIRST member-wise move back, a residue unit
        # (relocated before the metadata units), after its record.
        record = self._residue_record(plan)
        self.assertTrue(record.is_file(), moved)
        units = json.loads(record.read_bytes())["units"]
        self.assertEqual(moved, [units[0]["path"]])
        self.assertEqual(_census(self.journal), self.retained)
        from tests.critical.test_update_layout_framework_predecessor import (
            modeled_origin,
        )

        with modeled_origin():
            result = composer.recover_update_layout(
                self.root, plan["update_plan_identity"], steps=self.default_steps())
        self.assertEqual(result["status"], "compensated", result)
        self._assert_clean(before, litai, manifest, result)

    @unittest.skipUnless(os.name == "posix", "member-wise placement is POSIX-only")
    def test_unproven_residue_refuses_typed_and_stays(self):
        from literate_ai.adapters import project_layout_update as composer

        plan = self.plan_only()
        self.assertTrue(plan["applicable"], plan.get("blockers"))
        foreign = self.root / "litai/.literate/foreign-residue"

        def boom(owner):
            if owner == "output/config":
                foreign.write_text("no decoder proves this\n")
                raise ValueError("injected after the successors placed")

        result = self._apply(plan, boom)
        self.assertNotEqual(result.get("status"), "compensated", result)
        self.assertNotEqual(result.get("exit_status"), 0, result)
        # Never adopted, never moved; Q untouched; no relocation recorded.
        self.assertEqual(foreign.read_text(), "no decoder proves this\n")
        self.assertEqual(_census(self.journal), self.retained)
        self.assertEqual(_census(self.root / "litai/.literate/framework-placement-x"),
                         self.placement)
        self.assertFalse(self._residue_record(plan).exists())
        self.assertEqual(composer.detect_layout_state(self.root).state,
                         composer.RECOVERY_REQUIRED)


class ResidueRecordWriteTests(Base):
    """Item 1 (focused): ``_write_complete_or_absent`` under a modelled OS
    whose ``os.write`` legally returns short counts and raises EINTR: the
    final record is complete, or the call refuses typed and links nothing."""

    def _record(self):
        return {"schema": "x", "units": [{"path": "litai/a" * 40, "n": i}
                                         for i in range(16)]}

    def _patched(self, behaviour):
        from unittest import mock

        from literate_ai.adapters import project_layout_migration as migration

        real = os.write
        calls = []

        def write(descriptor, data):
            calls.append(len(data))
            return behaviour(real, descriptor, bytes(data), len(calls))

        return mock.patch.object(migration.os, "write", write), calls

    def test_short_and_interrupted_writes_produce_the_complete_record(self):
        from literate_ai.adapters import project_layout_migration as migration
        from literate_ai.contracts import canonical_json_bytes

        def behaviour(real, descriptor, data, n):
            if n % 3 == 0:
                raise InterruptedError(4, "EINTR")
            return real(descriptor, data[:1])  # a legal short write

        patcher, calls = self._patched(behaviour)
        with patcher:
            migration._write_complete_or_absent(self.base, "record.json", self._record())
        expected = canonical_json_bytes(self._record()) + b"\n"
        self.assertGreater(len(calls), len(expected))
        self.assertEqual((self.base / "record.json").read_bytes(), expected)
        self.assertEqual(sorted(os.listdir(self.base)), ["record.json"])

    def test_zero_or_overlong_write_refuses_without_link(self):
        from literate_ai.adapters import project_layout_migration as migration

        for label, behaviour in (
            ("zero", lambda real, d, data, n: real(d, data[:1]) if n == 1 else 0),
            ("overlong", lambda real, d, data, n: len(data) + 1),
        ):
            with self.subTest(label):
                patcher, _calls = self._patched(behaviour)
                with patcher:
                    with self.assertRaises(ProjectLayoutPlanError) as raised:
                        migration._write_complete_or_absent(
                            self.base, "record.json", self._record())
                self.assertEqual(raised.exception.code, "project.layout.recovery_conflict")
                # Never linked; this call's own partial stage is gone.
                self.assertEqual(os.listdir(self.base), [])
        # A later run with an honest OS writes the complete record.
        migration._write_complete_or_absent(self.base, "record.json", self._record())
        self.assertEqual(os.listdir(self.base), ["record.json"])

    def test_foreign_or_partial_stage_refuses_and_stays(self):
        from literate_ai.adapters import project_layout_migration as migration

        stage = self.base / "record.json.stage"
        stage.write_bytes(b"{")
        os.chmod(stage, 0o600)
        with self.assertRaises(ProjectLayoutPlanError) as raised:
            migration._write_complete_or_absent(self.base, "record.json", self._record())
        self.assertEqual(raised.exception.code, "project.layout.recovery_conflict")
        self.assertEqual(stage.read_bytes(), b"{")
        self.assertFalse((self.base / "record.json").exists())

    # Finding 2 (MODELLED Windows): CPython reports a writable regular file
    # as 0666 on Windows, so a crash-left stage is resumed by the NATIVE
    # proof (held handle, owner SID, DACL, bytes from that one handle), not
    # by POSIX mode bits; anything unproven refuses typed and stays.

    def _windows_stage(self, content=None, security="private"):
        from literate_ai.adapters import project_layout_historical_native as native
        from literate_ai.contracts import canonical_json_bytes

        kernel = _ModelledWindowsKernel()
        context = native.modelled(kernel)
        context.__enter__()
        self.addCleanup(context.__exit__, None, None, None)
        stage = self.base / "record.json.stage"
        data = canonical_json_bytes(self._record()) + b"\n"
        stage.write_bytes(data if content is None else content)
        os.chmod(stage, 0o666)  # what os.lstat reports for a writable file
        kernel.set_security(stage, kernel.private if security == "private"
                            else kernel.foreign if security == "foreign"
                            else _ModelledWindowsKernel.identity("S-1-5-32-545"))
        return kernel, stage, data

    def test_windows_owned_stage_0666_resumes_through_the_native_proof(self):
        from literate_ai.adapters import project_layout_migration as migration

        _kernel, stage, data = self._windows_stage()
        migration._write_complete_or_absent(self.base, "record.json", self._record())
        self.assertEqual((self.base / "record.json").read_bytes(), data)
        self.assertFalse(os.path.lexists(stage))

    def test_windows_unproven_stage_refuses_and_stays(self):
        from literate_ai.adapters import project_layout_migration as migration

        for label, content, security in (
            ("foreign DACL", None, "foreign"),
            ("foreign owner", None, "owner"),
            ("other bytes", b"{}\n", "private"),
        ):
            with self.subTest(label):
                _kernel, stage, _data = self._windows_stage(content, security)
                before = stage.read_bytes()
                with self.assertRaises(ProjectLayoutPlanError) as raised:
                    migration._write_complete_or_absent(
                        self.base, "record.json", self._record())
                self.assertEqual(raised.exception.code,
                                 "project.layout.recovery_conflict")
                self.assertEqual(stage.read_bytes(), before)
                self.assertFalse((self.base / "record.json").exists())
                stage.unlink()

    def test_own_descriptor_closed_before_the_failure_unlink(self):
        """Windows refuses to delete a file this process still holds open
        (modelled: unlink of a still-open own stage is a sharing
        violation); the refusal must close first, then remove ONLY its own
        stage."""
        from unittest import mock

        from literate_ai.adapters import project_layout_migration as migration

        opened, closed, unlinked = [], set(), []
        real_open, real_close, real_unlink = os.open, os.close, os.unlink

        def tracked_open(path, flags, mode=0o777, **kwargs):
            descriptor = real_open(path, flags, mode, **kwargs)
            opened.append(descriptor)
            return descriptor

        def tracked_close(descriptor):
            closed.add(descriptor)
            return real_close(descriptor)

        def sharing_unlink(path, *args, **kwargs):
            if any(descriptor not in closed for descriptor in opened):
                raise PermissionError(32, "sharing violation (modelled)")
            unlinked.append(Path(path).name)
            return real_unlink(path, *args, **kwargs)

        with (
            mock.patch.object(migration.os, "open", tracked_open),
            mock.patch.object(migration.os, "close", tracked_close),
            mock.patch.object(migration.os, "unlink", sharing_unlink),
            mock.patch.object(migration.os, "write", lambda descriptor, data: 0),
        ):
            with self.assertRaises(ProjectLayoutPlanError) as raised:
                migration._write_complete_or_absent(
                    self.base, "record.json", self._record())
        self.assertEqual(raised.exception.code, "project.layout.recovery_conflict")
        self.assertEqual(unlinked, ["record.json.stage"])
        self.assertEqual(os.listdir(self.base), [])

    def test_failure_never_removes_a_foreign_stage(self):
        """A peer replaced the stage node during this call's write: the
        refusal removes nothing (the foreign node stays byte-exact)."""
        from unittest import mock

        from literate_ai.adapters import project_layout_migration as migration

        stage = self.base / "record.json.stage"

        def replaced(descriptor, data):
            os.rename(stage, self.base / "moved-own")
            stage.write_bytes(b"foreign")
            return 0

        with mock.patch.object(migration.os, "write", replaced):
            with self.assertRaises(ProjectLayoutPlanError):
                migration._write_complete_or_absent(
                    self.base, "record.json", self._record())
        self.assertEqual(stage.read_bytes(), b"foreign")
        self.assertFalse((self.base / "record.json").exists())


class ResidueDriftTests(_ProtectedRootFixture):
    """Item 1 (focused): a crash right after ``successor-residue.json`` (before
    the first move), then drift IN PLACE in a recorded residue unit. Resume
    re-proves the unit with its original owner's decoder before the move and
    refuses typed: nothing moves, the record and the drifted node stay."""

    _apply = ProtectedSuccessorCompensationTests._apply
    _residue_record = ProtectedSuccessorCompensationTests._residue_record

    def _crash_after_record(self):
        from unittest import mock

        from literate_ai.adapters import project_layout_migration as migration

        plan = self.plan_only()
        self.assertTrue(plan["applicable"], plan.get("blockers"))
        original = migration._move_unit

        def crashing(source, target, row, *, namespace=None):
            if (Path(source).is_relative_to(self.root / "litai")
                    and "/future/" in str(target)):
                raise _Crash(row["path"])
            return original(source, target, row, namespace=namespace)

        def boom(owner):
            if owner == "output/config":
                raise ValueError("injected after the successors placed")

        with mock.patch.object(migration, "_move_unit", crashing):
            with self.assertRaises(_Crash):
                self._apply(plan, boom)
        record = self._residue_record(plan)
        self.assertTrue(record.is_file())
        units = json.loads(record.read_bytes())["units"]
        self.assertTrue(units)
        return plan, record, units

    def _member(self, units, *, regular=True):
        """A member of the FIRST unit in relocation order (non-journal units
        first, then by path), so no unit may legitimately move before the
        drifted one is reached: a regular file inside it, or (``regular``
        False and no file) the unit itself."""
        first = sorted(units, key=lambda row: (
            (self.root / row["path"] / "intent.json").exists(), row["path"]))[0]
        unit = self.root / first["path"]
        if unit.is_file():
            return unit
        for current, _dirs, files in os.walk(unit):
            for name in sorted(files):
                return Path(current) / name
        if regular:
            self.fail(f"no regular member in the first residue unit {first}")
        return unit

    def _resume_refuses(self, plan, record, units, member):
        from literate_ai.adapters import project_layout_update as composer
        from tests.critical.test_update_layout_framework_predecessor import (
            modeled_origin,
        )

        record_bytes = record.read_bytes()
        litai = _nodes(self.root / "litai")
        future = record.parent / "future"
        moved = _nodes(future) if future.exists() else {}
        with modeled_origin():
            try:
                result = composer.recover_update_layout(
                    self.root, plan["update_plan_identity"], steps=self.default_steps())
            except ProjectLayoutPlanError as exc:
                code = exc.code
            else:
                # The typed recovery contract (``_compensate``): an owner that
                # cannot compensate is a ``recovery_required`` ROW carrying
                # its typed code; the result has no top-level error.
                self.assertNotEqual(result.get("status"), "compensated", result)
                self.assertEqual((result.get("status"), result.get("exit_status")),
                                 ("recovery_required", 1), result)
                rows = [row for row in result.get("compensation", ())
                        if row.get("status") == "recovery_required"]
                self.assertEqual(len(rows), 1, result)
                self.assertEqual(rows[0].get("owner"), "metadata", result)
                code = rows[0].get("error")
        self.assertIsInstance(code, str)
        self.assertIn(code, {"project.layout.recovery_conflict",
                             "project.layout.recovery_pending"}, code)
        # No move: litai and future are exactly as the crash left them
        # (plus the drift), and the record is unchanged.
        self.assertEqual(_nodes(self.root / "litai"), litai)
        self.assertEqual(_nodes(future) if future.exists() else {}, moved)
        self.assertEqual(record.read_bytes(), record_bytes)
        self.assertTrue(member.exists())
        self.assertEqual(_census(self.journal), self.retained)

    @unittest.skipUnless(os.name == "posix", "member-wise placement is POSIX-only")
    def test_in_place_content_drift_refuses_with_no_move(self):
        plan, record, units = self._crash_after_record()
        member = self._member(units)
        before = os.lstat(member)
        with open(member, "r+b") as handle:  # same node, new bytes
            content = handle.read()
            handle.seek(0)
            handle.write(bytes([content[0] ^ 1]) if content else b"x")
        self.assertEqual(os.lstat(member).st_ino, before.st_ino)
        self._resume_refuses(plan, record, units, member)

    @unittest.skipUnless(os.name == "posix", "member-wise placement is POSIX-only")
    def test_in_place_mode_drift_refuses_with_no_move(self):
        plan, record, units = self._crash_after_record()
        member = self._member(units, regular=False)
        mode = stat.S_IMODE(os.lstat(member).st_mode)
        os.chmod(member, mode ^ 0o004)
        self._resume_refuses(plan, record, units, member)

    @unittest.skipUnless(hasattr(os, "setxattr"), "POSIX ACL xattrs")
    def test_in_place_acl_drift_refuses_with_no_move(self):
        import errno
        import struct

        plan, record, units = self._crash_after_record()
        member = self._member(units)
        mode = stat.S_IMODE(os.lstat(member).st_mode)
        # A POSIX ACL (version 2) granting a NAMED user read: USER_OBJ,
        # USER(uid), GROUP_OBJ, MASK, OTHER.
        entries = [(0x01, (mode >> 6) & 7, 0xFFFFFFFF), (0x02, 4, os.getuid()),
                   (0x04, (mode >> 3) & 7, 0xFFFFFFFF), (0x10, 4, 0xFFFFFFFF),
                   (0x20, mode & 7, 0xFFFFFFFF)]
        raw = struct.pack("<I", 2) + b"".join(struct.pack("<HHI", *e) for e in entries)
        try:
            os.setxattr(member, "system.posix_acl_access", raw)
        except OSError as exc:
            if exc.errno in (errno.ENOTSUP, errno.EOPNOTSUPP, errno.EPERM):
                self.skipTest(f"the volume does not model POSIX ACLs ({exc})")
            raise
        self._resume_refuses(plan, record, units, member)

    @unittest.skipUnless(os.name == "posix" and os.geteuid() == 0,
                         "owner drift needs a second uid (root only)")
    def test_in_place_owner_drift_refuses_with_no_move(self):
        plan, record, units = self._crash_after_record()
        member = self._member(units)
        os.chown(member, 65534, -1)
        self._resume_refuses(plan, record, units, member)


class EndToEndProtectedUpdateTests(_ProtectedRootFixture):
    __doc__ = _ProtectedRootFixture.__doc__

    @unittest.skipUnless(os.name == "posix", "member-wise placement is POSIX-only")
    def test_metadata_only_v_compensates_member_wise(self):
        """A metadata-only V places member-wise (A5) and commits nothing: the
        composer's containment audit refuses (the successors never ran), and
        the metadata compensation is the A5 member-wise inverse. Clean
        compensation: the legacy root is back, Q untouched, U still protects."""
        from literate_ai.adapters import project_layout_historical_retention as hp
        from literate_ai.adapters import project_layout_migration as migration
        from literate_ai.adapters import project_layout_update as composer

        manifest = self.root / "literate.project.json"
        before = manifest.read_bytes()
        _state, plan, result = self.update(steps=(composer.MetadataStep(),))
        self.assertIsNotNone(result, plan)
        metadata = next(row for row in plan["steps"] if row["owner"] == "metadata")
        rows = result.get("compensation", [])
        if rows != [{"owner": "metadata", "status": "compensated"}]:
            # Surface the owner's own typed message (the result carries only
            # its code): re-enter the same recovery entry point.
            migration.recover_legacy_layout_migration(
                self.root, metadata["plan_identity"], acknowledge=True)
        self.assertEqual((result["status"], result["exit_status"]), ("compensated", 1),
                         result)
        self.assertEqual(result["error"]["code"], "project.layout.containment_incomplete")
        self.assertEqual(manifest.read_bytes(), before)
        self.assertFalse((self.root / "litai/literate.project.json").exists())
        self.assertEqual(_census(self.journal), self.retained)
        self.assertEqual(_census(self.root / "litai/.literate/framework-placement-x"),
                         self.placement)
        live = hp.v_journal_coordinate(hp.load_retention(self.root, self.coordination),
                                       metadata["plan_identity"])
        self.assertFalse(os.path.lexists(live))
        hp.revalidate(hp.load_retention(self.root, self.coordination))

    @unittest.skipUnless(os.name == "posix", "member-wise placement is POSIX-only")
    def test_protected_v_is_clean(self):
        self.first_v()

    @unittest.skipUnless(os.name == "posix", "member-wise placement is POSIX-only")
    def test_a_later_v_stays_clean(self):
        from literate_ai.adapters import project_layout_update as composer

        self.first_v()
        # A LATER V on the committed, up-to-date protecting root: a CLEAN
        # no-op (contained, no blocker, no step, nothing to apply), never a
        # refusal (a refusal is BLOCKED/RECOVERY_REQUIRED or carries
        # blockers) and never a pending migration or a foreign child.
        state, plan, result = self.update()
        self.assertIn(state.state, {composer.CONTAINED, composer.NATIVE}, state)
        self.assertIn("historical_protects", plan)
        self.assertEqual((plan["blockers"], plan["steps"], plan["applicable"]),
                         ([], [], False), plan)
        self.assertIsNone(result)
        self.assertEqual(_census(self.journal), self.retained)

    def first_v(self):
        from literate_ai.adapters import project_layout_historical_retention as hp
        from literate_ai.adapters import project_layout_migration as migration

        state, plan, result = self.update()
        self.assertIn("historical retention protected", state.reasons)
        self.assertIn("historical_protects", plan)
        self.assertIsNotNone(result, plan)
        self.assertEqual((result["status"], result["exit_status"]), ("applied", 0), result)
        self.assertNotIn("unresolved", result)
        # A5: V's own NEW manifest node in the shared litai/; Q untouched.
        manifest = self.root / "litai/literate.project.json"
        self.assertTrue(manifest.is_file())
        self.assertEqual(_census(self.journal), self.retained)
        self.assertEqual(_census(self.root / "litai/.literate/framework-placement-x"),
                         self.placement)
        # A3: V's metadata journal never used the singleton; archived (§7).
        metadata = next(row for row in plan["steps"] if row["owner"] == "metadata")
        archived = migration.history_path(self.root, metadata["plan_identity"])
        self.assertTrue((archived / migration.MEMBER_PLACEMENT).is_file())
        leftovers = [name for name in os.listdir(self.root / ".git")
                     if name.startswith("literate-layout-migration")]
        self.assertEqual(leftovers, ["literate-layout-migration"])
        retention = hp.load_retention(self.root, self.coordination)
        hp.revalidate(retention)  # V's names only through its members record
        self.assertIn("literate.project.json",
                      hp.admitted_v_names(retention).get("litai", []))




class LaterAppliedVTests(_ProtectedRootFixture):
    """Item 3 (focused, replaces the hand-written ``errors.log`` fixture,
    which had no owner facts): a SECOND APPLIED commit on the contained
    protecting root through the ORIGINAL public issuer. After the first V
    committed, the upstream template of a V-placed framework file changes
    (the fixture's upstream text, exactly as the contained root update
    tests model it); the PUBLIC ``litai update --apply`` routes to the
    contained root owner (three-way template update) and APPLIES it with
    exit 0, Q intact and the first V's members admitted only through its
    witnessed members record; the FOLLOWING update is a clean no-op."""

    first_v = EndToEndProtectedUpdateTests.first_v

    def invoke(self, *options):
        import io
        from unittest import mock

        from literate_ai.cli import dispatch

        output, error = io.StringIO(), io.StringIO()
        with (
            mock.patch.dict(os.environ, {"LITAI_NO_SELF_UPDATE": "1"}),
            mock.patch.object(dispatch, "maybe_host_self_update", return_value=None),
            mock.patch.object(dispatch, "ensure_user_mcp_catalog", return_value=False),
        ):
            status = dispatch.main(["--json", "update", str(self.root), *options],
                                   stdout=output, stderr=error)
        return status, output.getvalue(), error.getvalue()

    @unittest.skipUnless(os.name == "posix", "member-wise placement is POSIX-only")
    def test_later_template_change_commits_through_the_public_update(self):
        from unittest import mock

        from literate_ai.adapters import project_layout_historical_retention as hp
        from literate_ai.adapters import project_layout_update as composer
        from literate_ai.adapters import project_update_apply as publication
        from literate_ai.adapters import project_updates as updates
        from literate_ai.cli import project
        from tests.critical.test_update_layout_framework_predecessor import (
            modeled_origin,
        )
        from tests.support.fixtures_test_repository_initialization_e2e import origin

        self.first_v()
        retention = hp.load_retention(self.root, self.coordination)
        first = hp.admitted_v_names(retention)
        relative = "litai/SKILL.md"
        target = self.root / relative
        self.assertIn("SKILL.md", first.get("litai", []), first)
        before = target.read_bytes()
        after = before + b"\nLater upstream guidance.\n"
        render = updates._upstream_template

        def upstream(*args, **kwargs):
            content = dict(render(*args, **kwargs))
            content[relative] = after
            return content

        with (
            modeled_origin(),
            mock.patch.object(updates, "_upstream_template", side_effect=upstream),
            mock.patch.object(publication, "_upstream_template", side_effect=upstream),
            mock.patch.object(
                project, "FilesystemProjectUpdateAdapter",
                side_effect=lambda: updates.FilesystemProjectUpdateAdapter(
                    origin_provider=origin)),
        ):
            # The contained protecting root is CONTAINED: the layout stage is
            # a clean no-op and the public update reaches the contained owner.
            self.assertEqual(composer.detect_layout_state(self.root).state,
                             composer.CONTAINED)
            status, out, err = self.invoke("--apply")
            self.assertEqual(status, 0, out + err)
            result = json.loads(out)["result"]
            self.assertEqual(result["mode"], "applied", result)
            self.assertIn(relative, result["application"]["applied"], result)
            self.assertEqual(target.read_bytes(), after)
            self.assertEqual(_census(self.journal), self.retained)
            self.assertEqual(
                _census(self.root / "litai/.literate/framework-placement-x"),
                self.placement)
            hp.revalidate(hp.load_retention(self.root, self.coordination))
            # The FOLLOWING update: nothing upstream moved, nothing applied.
            status, out, err = self.invoke()
            self.assertEqual(status, 0, out + err)
            again = json.loads(out)["result"]
            self.assertEqual(again["mode"], "read-only-plan", again)
            rows = {row["path"]: row for row in again["framework"]["files"]}
            self.assertIn(rows.get(relative, {}).get("classification", "unchanged"),
                          {"unchanged", "already-current"}, rows.get(relative))
            self.assertFalse(
                [path for path, row in rows.items()
                 if row.get("classification") not in ("unchanged", "already-current",
                                                      "preserved-dynamic")],
                rows)
        later = hp.admitted_v_names(hp.load_retention(self.root, self.coordination))
        for directory, names in first.items():
            self.assertLessEqual(set(names), set(later.get(directory, ())))
        state, plan, result = self.update()
        self.assertEqual(state.state, composer.CONTAINED, state)
        self.assertEqual((plan["blockers"], plan["steps"], result), ([], [], None))


def _sid_bytes(text: str) -> bytes:
    parts = [int(part) for part in text.split("-")[2:]]
    authority, subs = parts[0], parts[1:]
    return (bytes([1, len(subs)]) + authority.to_bytes(6, "big")
            + b"".join(sub.to_bytes(4, "little") for sub in subs))


def _nt_identity(owner, grants, *, null_dacl=False) -> dict:
    """A modelled NT identity: ``grants`` is [(sid, mask[, type])]."""
    import struct

    aces = b""
    for grant in grants:
        sid, mask, kind = (*grant, 0)[:3]
        body = _sid_bytes(sid)
        aces += struct.pack("<BBHI", kind, 0x3, 8 + len(body), mask) + body
    dacl = struct.pack("<BBHHH", 2, 0, 8 + len(aces), len(grants), 0) + aces
    return {"kind": "nt", "owner": owner, "group": owner, "control": 0x1004,
            "dacl": None if null_dacl else dacl.hex()}


class _ModelledWindowsKernel:
    """POSIX-backed model of the Win32 anchor kernel (the test seam of
    ``project_layout_historical_native``): a handle is an ``O_NOFOLLOW``
    descriptor; a symlink is opened AS ITSELF and reported as a reparse
    point; identity is (st_dev, st_ino) as Python's Windows ``lstat``
    reports (volume serial, file index); security is a modelled NT identity
    per node, INHERITED from the parent at creation (``CreateDirectoryW`` /
    ``CREATE_NEW`` with no explicit descriptor)."""

    USER = "S-1-5-21-11-22-33-1001"
    EVERYONE = "S-1-1-0"

    def __init__(self, private_roots=()):
        self.private = self.identity(self.USER)
        self.foreign = _nt_identity(self.USER, [(self.USER, 0x1F01FF),
                                                (self.EVERYONE, 0x1200A9)])
        self.by_node, self.handles, self.next = {}, {}, 1
        self.private_roots = {os.path.realpath(path) for path in private_roots}
        self.write_behaviour, self.created_security = None, None
        self.opened = 0
        self.is_private_root = lambda path: False

    @classmethod
    def identity(cls, owner):
        return _nt_identity(owner, [(cls.USER, 0x1F01FF), ("S-1-5-18", 0x1F01FF)])

    def _node(self, path):
        info = os.lstat(path)
        return (info.st_dev, info.st_ino)

    def set_security(self, path, value):
        self.by_node[self._node(path)] = value

    def _security_at(self, path):
        node = self._node(path)
        if node not in self.by_node:
            private = (os.path.realpath(path) in self.private_roots
                       or self.is_private_root(path))
            return self.private if private else self.foreign
        return self.by_node[node]

    def _handle(self, value):
        self.handles[self.next] = value
        self.next += 1
        return self.next - 1

    def open(self, path, *, directory):
        info = os.lstat(path)  # FileNotFoundError propagates
        self.opened += 1
        if stat.S_ISLNK(info.st_mode):
            return self._handle(("link", path, info))
        return self._handle(("fd", path, os.open(path, os.O_RDONLY | os.O_NOFOLLOW)))

    def information(self, handle):
        kind, _path, value = self.handles[handle]
        info = value if kind == "link" else os.fstat(value)
        attributes = (0x400 if kind == "link"
                      else 0x10 if stat.S_ISDIR(info.st_mode) else 0x80)
        return {"attributes": attributes, "volume": info.st_dev, "index": info.st_ino,
                "links": info.st_nlink, "size": info.st_size,
                "written": info.st_mtime_ns}

    def read(self, handle, size):
        return os.read(self.handles[handle][2], size)

    def _inherit(self, path):
        inherited = self._security_at(Path(path).parent)
        self.by_node[self._node(path)] = (
            self.created_security if self.created_security is not None else inherited)

    def create_new(self, path):
        fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        self._inherit(path)
        return self._handle(("fd", path, fd))

    def create_directory(self, path):
        os.mkdir(path, 0o700)
        self._inherit(path)

    def write(self, handle, data):
        if self.write_behaviour is not None:
            return self.write_behaviour(self.handles[handle][2], data)
        return os.write(self.handles[handle][2], data)

    def flush(self, handle):
        os.fsync(self.handles[handle][2])

    def security(self, handle):
        return self._security_at(self.handles[handle][1])

    def user_sid(self):
        return self.USER

    def close(self, handle):
        kind, _path, value = self.handles.pop(handle)
        if kind == "fd":
            os.close(value)

    # FindFirstFileW / FindNextFileW / FindClose: ONE entry per call from a
    # streaming iterator (the model never reads ahead of the caller);
    # ``enumerated`` counts every entry handed out, ``searches`` the open
    # search handles.
    enumerated = 0

    def find_first(self, directory):
        # Win32 reports "." and ".." first (the product skips them).
        state = [os.scandir(directory), [".", ".."]]
        self.searches = getattr(self, "searches", 0) + 1
        search = self._handle(("search", directory, state))
        return search, self.find_next(search)

    def find_next(self, search):
        iterator, dots = self.handles[search][2]
        if dots:
            return dots.pop(0)
        entry = next(iterator, None)
        if entry is None:
            return None
        self.enumerated += 1
        return entry.name

    def find_close(self, search):
        kind, _path, (iterator, _dots) = self.handles.pop(search)
        assert kind == "search"
        iterator.close()
        self.searches -= 1


class WindowsAnchorPolicyTests(unittest.TestCase):
    """Item 3 (pure): SID and DACL decoding and the NT privacy decision."""

    def test_sid_and_ace_decoding(self):
        from literate_ai.adapters import project_layout_historical_native as native

        sid = "S-1-5-21-11-22-33-1001"
        self.assertEqual(native.sid_string(_sid_bytes(sid)), sid)
        self.assertIsNone(native.sid_string(b"\x01\x05"))
        triples = native.ace_triples(_nt_identity(sid, [(sid, 7), ("S-1-1-0", 1, 1)])["dacl"])
        self.assertEqual(triples, [(0, 7, sid), (1, 1, "S-1-1-0")])

    def test_privacy_decision(self):
        from literate_ai.adapters import project_layout_historical_native as native

        kernel = _ModelledWindowsKernel()
        user = kernel.USER
        with native.modelled(kernel):
            native.require_private(kernel.private, code="anchor_root_unsafe", label="x")
            for label, value in (
                ("other reader", kernel.foreign),
                ("administrators owner", _ModelledWindowsKernel.identity("S-1-5-32-544")),
                ("null dacl", _nt_identity(user, [], null_dacl=True)),
                ("posix identity", {"kind": "posix", "mode": 0o700}),
                ("undecodable allow", {**kernel.private, "dacl": (
                    __import__("struct").pack("<BBHHH", 2, 0, 16, 1, 0)
                    + __import__("struct").pack("<BBHI", 0, 0, 8, 1)).hex()}),
            ):
                with self.subTest(label):
                    with self.assertRaises(hr.HistoricalRecoveryError) as raised:
                        native.require_private(value, code="anchor_root_unsafe", label=label)
                    self.assertEqual(raised.exception.code, "project.layout.anchor_root_unsafe")
            # A DENY ACE for another principal narrows access: still private.
            native.require_private(
                _nt_identity(user, [(user, 0x1F01FF), ("S-1-1-0", 0x1F01FF, 1)]),
                code="anchor_root_unsafe", label="deny")


class WindowsAnchorCustodyTests(Base):
    """Item 3 (focused, MODELLED on Linux through the native seam): the
    Windows anchor chain, records and privacy run THROUGH
    ``project_layout_historical_native`` (held handles, NT owner/DACL from
    each node's own handle, inherited birth below a proven parent)."""

    def setUp(self):
        super().setUp()
        from literate_ai.adapters import project_layout_historical_native as native

        self.state = self.base / "state"
        self.state.mkdir(mode=0o700)
        self.kernel = _ModelledWindowsKernel(private_roots=[self.state])
        context = native.modelled(self.kernel)
        context.__enter__()
        self.addCleanup(context.__exit__, None, None, None)
        self.target = self.state / "layout-recovery" / "key" / "u"

    def test_chain_and_records_round_trip_through_native_custody(self):
        hr.create_anchor_suffix(self.state, self.target)
        self.assertEqual(hr.validate_anchor_chain(self.state, self.target), [])
        record = hr._write_exclusive(self.target, "attempt-0.json", {"schema": "x", "n": 0})
        self.assertEqual(hr.read_anchor(self.target, "attempt-0.json"), record)
        self.assertGreater(self.kernel.opened, 0)
        with hr.held_directory(self.target) as held:
            facts = hr.read_held_file(held, "attempt-0.json")
        self.assertEqual(facts.security["kind"], "nt")
        self.assertEqual(self.code(lambda: hr._write_exclusive(
            self.target, "attempt-0.json", {"schema": "x"})), "project.layout.anchor_conflict")
        hr._write_planned(self.target, {"schema": hr.PLANNED_SCHEMA, "orphan": {}})
        self.assertEqual(hr._read_planned(self.target)["schema"], hr.PLANNED_SCHEMA)

    def test_foreign_or_unowned_state_root_refuses_without_any_write(self):
        for label, value in (("readable", self.kernel.foreign),
                             ("owner", _ModelledWindowsKernel.identity("S-1-5-32-544"))):
            with self.subTest(label):
                self.kernel.set_security(self.state, value)
                self.assertEqual(self.code(lambda: hr.create_anchor_suffix(
                    self.state, self.target)), "project.layout.anchor_root_unsafe")
                self.assertEqual(os.listdir(self.state), [])

    def test_existing_component_not_private_refuses_and_is_never_repaired(self):
        hr.create_anchor_suffix(self.state, self.target)
        middle = self.state / "layout-recovery" / "key"
        self.kernel.set_security(middle, self.kernel.foreign)
        self.assertEqual(self.code(lambda: hr.validate_anchor_chain(self.state, self.target)),
                         "project.layout.anchor_root_unsafe")
        self.assertEqual(self.kernel._security_at(middle), self.kernel.foreign)

    def test_reparse_point_component_refuses(self):
        hr.create_anchor_suffix(self.state, self.state / "layout-recovery")
        elsewhere = self.state / "elsewhere"
        elsewhere.mkdir(mode=0o700)
        os.symlink(elsewhere, self.state / "layout-recovery" / "key")
        self.assertEqual(self.code(lambda: hr.create_anchor_suffix(self.state, self.target)),
                         "project.layout.anchor_root_unsafe")
        self.assertEqual(os.listdir(elsewhere), [])

    def test_record_not_private_at_birth_refuses_before_any_byte(self):
        hr.create_anchor_suffix(self.state, self.target)
        self.kernel.created_security = self.kernel.foreign
        self.assertEqual(self.code(lambda: hr._write_exclusive(
            self.target, "attempt-0.json", {"schema": "x"})), "project.layout.anchor_invalid")
        self.assertEqual((self.target / "attempt-0.json").read_bytes(), b"")
        self.assertEqual(self.code(lambda: hr.read_anchor(self.target, "attempt-0.json")),
                         "project.layout.anchor_invalid")

    def test_short_and_interrupted_writes_complete_or_refuse(self):
        hr.create_anchor_suffix(self.state, self.target)
        calls = []

        def short(fd, data):
            calls.append(len(data))
            if len(calls) % 4 == 0:
                raise InterruptedError(4, "EINTR")
            return os.write(fd, data[:3])

        self.kernel.write_behaviour = short
        record = hr._write_exclusive(self.target, "a.json", {"schema": "x", "pad": "y" * 64})
        self.assertEqual(hr.read_anchor(self.target, "a.json"), record)
        self.kernel.write_behaviour = lambda fd, data: 0
        self.assertEqual(self.code(lambda: hr._write_exclusive(
            self.target, "b.json", {"schema": "x"})), "project.layout.anchor_invalid")

    def test_held_node_renamed_under_the_model_refuses(self):
        # Native Windows refuses the rename itself (no delete sharing); the
        # model allows it, so the path re-binding check must refuse.
        hr.create_anchor_suffix(self.state, self.target)
        with self.assertRaises(hr.HistoricalRecoveryError):
            with hr.held_directory(self.target, code="anchor_invalid") as held:
                os.rename(self.target, self.target.with_name("moved"))
                os.mkdir(self.target, 0o700)
                hr.observe_held_directory(held, code="anchor_invalid")

    def test_separation_and_key_use_native_identity(self):
        project = self.base / "project"
        (project / ".git").mkdir(parents=True)
        hr.require_anchor_separation(self.state / "layout-recovery", project, project / ".git")
        key = hr.project_key(project, project / ".git")
        self.assertEqual(len(key), 64)
        self.assertEqual(self.code(lambda: hr.require_anchor_separation(
            project / "inside", project, project / ".git")), "project.layout.anchor_root_unsafe")


class WindowsBoundedEnumerationTests(Base):
    """Finding 3 (focused, MODELLED Windows): a held directory's children are
    STREAMED under held custody (FindFirstFileW/FindNextFileW): an
    over-budget directory refuses having read exactly ``maximum + 1``
    entries, never the whole listing, and the search handle is closed; a
    directory within budget is complete; ``os.listdir`` is never used."""

    def setUp(self):
        super().setUp()
        from literate_ai.adapters import project_layout_historical_native as native

        self.state = self.base / "state"
        self.state.mkdir(mode=0o700)
        self.kernel = _ModelledWindowsKernel(private_roots=[self.state])
        context = native.modelled(self.kernel)
        context.__enter__()
        self.addCleanup(context.__exit__, None, None, None)
        self.target = self.state / "layout-recovery" / "key" / "u"

    def _directory(self, count):
        hr.create_anchor_suffix(self.state, self.target)
        for index in range(count):
            (self.target / f"m{index:03d}").write_bytes(b"")
        return self.target

    def test_over_limit_refuses_without_reading_past_limit_plus_one(self):
        from unittest import mock

        directory = self._directory(40)
        with hr.held_directory(directory, code="anchor_invalid") as held:
            before = self.kernel.enumerated
            with mock.patch.object(os, "listdir",
                                   side_effect=AssertionError("listdir")):
                with self.assertRaises(hr.HistoricalRecoveryError) as raised:
                    hr.observe_held_directory(held, code="anchor_invalid", maximum=5)
        self.assertEqual(raised.exception.code, "project.layout.anchor_invalid")
        self.assertIn("entry budget", str(raised.exception))
        self.assertEqual(self.kernel.enumerated - before, 6)
        self.assertEqual(self.kernel.searches, 0)

    def test_within_budget_is_the_complete_child_set(self):
        from unittest import mock

        directory = self._directory(5)
        with hr.held_directory(directory, code="anchor_invalid") as held:
            with mock.patch.object(os, "listdir",
                                   side_effect=AssertionError("listdir")):
                observed = hr.observe_held_directory(held, code="anchor_invalid",
                                                     maximum=5)
        self.assertEqual(observed["children"], [f"m{i:03d}" for i in range(5)])
        self.assertEqual(self.kernel.searches, 0)


class WindowsModelledProtectedUpdateTests(_ProtectedRootFixture):
    """Item 3 + item 6 (focused, MODELLED Windows): the whole fixture (U's
    anchors, attempt, transfers into H) and the FULL protected V run with
    the anchors and every held primitive through the native Windows seam,
    and the member-wise placement inside the Windows LOCK HANDOFF
    (``_member_handoff``: native lock IDs recorded, framework + root L3/L4
    released, units moved, the same lock files re-acquired level by level
    and re-proved). Lock identity is modelled as (st_dev, st_ino)."""

    def setUp(self):
        from unittest import mock

        from literate_ai.adapters import project_layout_historical_native as native
        from literate_ai.adapters import project_layout_migration as migration

        self.kernel = _ModelledWindowsKernel()
        # The state root (created private by the fixture) is the one
        # provably private parent; everything else is modelled foreign.
        self.kernel.is_private_root = lambda path: hasattr(self, "base") and (
            os.path.realpath(path) == os.path.realpath(self.base / "state"))
        context = native.modelled(self.kernel)
        context.__enter__()
        self.addCleanup(context.__exit__, None, None, None)
        for name, value in (
            ("_windows_lock_handoff", lambda: True),
            ("_lock_file_identity",
             lambda path: (os.lstat(path).st_dev, os.lstat(path).st_ino)),
        ):
            patcher = mock.patch.object(migration, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)
        super().setUp()

    first_v = EndToEndProtectedUpdateTests.first_v

    def test_protected_v_applies_through_native_custody_and_lock_handoff(self):
        from unittest import mock

        from literate_ai.adapters import project_layout_migration as migration

        moves = []
        original = migration._Reservation.moving

        def moving(reservation, source, target):
            moves.append((Path(source).name, Path(target).name))
            return original(reservation, source, target)

        opened = self.kernel.opened
        with mock.patch.object(migration._Reservation, "moving", moving):
            self.first_v()
        self.assertIn(("future", "litai"), moves)
        self.assertGreater(self.kernel.opened, opened)

    def test_lock_replaced_during_the_handoff_refuses(self):
        from unittest import mock

        from literate_ai.adapters import project_layout_migration as migration

        original = migration._move_unit
        swapped = []

        def move(source, target, row, *, namespace=None):
            original(source, target, row, namespace=namespace)
            if swapped or not Path(target).is_relative_to(self.root / "litai"):
                return
            for lock in migration._known_locks(self.root, self.root / "litai"):
                if lock.exists() and lock.is_relative_to(target):
                    # A peer replaces a released lock file (same bytes) with a
                    # GENUINELY NEW node inside the handoff window: the new
                    # file is created while the old one still exists (so
                    # its identity cannot be the old one's), then renamed
                    # over it. The modelled identities must differ.
                    old = migration._lock_file_identity(lock)
                    peer = lock.with_name(lock.name + ".peer")
                    peer.write_bytes(lock.read_bytes())
                    os.replace(peer, lock)
                    new = migration._lock_file_identity(lock)
                    self.assertNotEqual(old, new)
                    swapped.append((lock, old, new))
                    return

        with mock.patch.object(migration, "_move_unit", move):
            _state, plan, result = self.update()
        self.assertTrue(swapped, "no lock unit moved inside the handoff")
        self.assertIsNotNone(result, plan)
        self.assertNotEqual(result.get("status"), "applied", result)
        self.assertEqual(_census(self.journal), self.retained)


class LaterContainedAdditionTests(_ProtectedRootFixture):
    """Item 4 (focused): a LATER public ``update --apply --adopt-added`` on
    the contained protecting root ADDS an upstream file directly below the
    child-checked Q directory ``litai``. The ORIGINAL contained owner's
    targets are admitted only through the host members record written
    before its first write (``contained_update_guard``); exit 0, Q intact,
    the name witnessed; a FOREIGN name in the same directory still refuses;
    the following update is a clean no-op. The journaled branch on the
    protecting root refuses outside the composer's scope, and inside it a Q
    tamper refuses the effect."""

    first_v = EndToEndProtectedUpdateTests.first_v
    invoke = LaterAppliedVTests.invoke

    @unittest.skipUnless(os.name == "posix", "member-wise placement is POSIX-only")
    def test_adopted_addition_below_q_is_witnessed_and_applies(self):
        from unittest import mock

        from literate_ai.adapters import project_layout_historical_retention as hp
        from literate_ai.adapters import project_layout_update as composer
        from literate_ai.adapters import project_update_apply as publication
        from literate_ai.adapters import project_updates as updates
        from literate_ai.cli import project
        from tests.critical.test_update_layout_framework_predecessor import (
            modeled_origin,
        )
        from tests.support.fixtures_test_repository_initialization_e2e import origin

        self.first_v()
        relative = "litai/ADDED-GUIDE.md"
        added = b"# Added upstream guide\n"
        render = updates._upstream_template

        def upstream(*args, **kwargs):
            content = dict(render(*args, **kwargs))
            content[relative] = added
            return content

        with (
            modeled_origin(),
            mock.patch.object(updates, "_upstream_template", side_effect=upstream),
            mock.patch.object(publication, "_upstream_template", side_effect=upstream),
            mock.patch.object(
                project, "FilesystemProjectUpdateAdapter",
                side_effect=lambda: updates.FilesystemProjectUpdateAdapter(
                    origin_provider=origin)),
        ):
            status, out, err = self.invoke("--apply", "--adopt-added")
            self.assertEqual(status, 0, out + err)
            result = json.loads(out)["result"]
            self.assertEqual(result["mode"], "applied", result)
            self.assertIn(relative, result["application"]["adopted"], result)
            self.assertEqual((self.root / relative).read_bytes(), added)
            self.assertEqual(_census(self.journal), self.retained)
            self.assertEqual(
                _census(self.root / "litai/.literate/framework-placement-x"),
                self.placement)
            retention = hp.load_retention(self.root, self.coordination)
            self.assertIn("ADDED-GUIDE.md", hp.admitted_v_names(retention)["litai"])
            # Admitted ONLY through the original owner's PUBLISHED record.
            self.assertEqual(
                [(state, record["added"]) for state, record in self._contained()],
                [("published", {"litai": ["ADDED-GUIDE.md"]})])
            hp.revalidate(retention)
            status, out, err = self.invoke()
            self.assertEqual(status, 0, out + err)
        state, plan, result = self.update()
        self.assertEqual(state.state, composer.CONTAINED, state)
        self.assertEqual((plan["blockers"], plan["steps"], result), ([], [], None))
        # A name no owner record witnesses is still foreign.
        (self.root / "litai" / "FOREIGN.md").write_text("foreign\n")
        with self.assertRaises(ProjectLayoutPlanError) as raised:
            hp.revalidate(hp.load_retention(self.root, self.coordination))
        self.assertEqual(raised.exception.code, "project.layout.retained_member_changed")

    @unittest.skipUnless(os.name == "posix", "member-wise placement is POSIX-only")
    def test_journaled_branch_requires_scope_and_refuses_q_tamper(self):
        from literate_ai.adapters import project_layout_historical_retention as hp
        from literate_ai.adapters.project_layout_historical_scope import protecting

        self.first_v()
        target = self.root / "litai/SKILL.md"
        before = target.read_bytes()
        with self.assertRaises(ProjectLayoutPlanError) as raised:
            hp.journaled_update_guard(self.root)
        self.assertEqual(raised.exception.code, "project.layout.retained_target_conflict")
        retention = hp.load_retention(self.root, self.coordination)
        with protecting(retention):
            hp.journaled_update_guard(self.root)  # in scope: admitted
            hp.scoped_effect(self.root, [target], ())
            member = self.root / "litai/.literate/framework-placement-x/intent.json"
            member.write_text('{"tampered": true}\n')
            with self.assertRaises(ProjectLayoutPlanError) as raised:
                hp.scoped_effect(self.root, [target], ())
            self.assertEqual(raised.exception.code,
                             "project.layout.retained_member_changed")
        self.assertEqual(target.read_bytes(), before)

    @unittest.skipUnless(os.name == "posix", "member-wise placement is POSIX-only")
    def test_journaled_apply_outside_scope_refuses_before_the_journal(self):
        from unittest import mock

        from literate_ai.adapters import project_update_apply as publication

        self.first_v()
        guard = mock.Mock(side_effect=ProjectLayoutPlanError(
            "retained_target_conflict", "outside scope"))
        with (
            mock.patch("literate_ai.adapters.project_layout_historical_retention"
                       ".journaled_update_guard", guard),
            mock.patch.object(publication, "_apply_journaled") as journaled,
        ):
            plan = self._fresh_plan()
            with self.assertRaises(ProjectLayoutPlanError):
                publication.apply_project_update(plan, self.root, _journal=object())
        guard.assert_called_once()
        journaled.assert_not_called()

    # -- Finding 1: admission is bound to the owner's publication facts ----

    def _contained(self):
        """(state, intent) of every contained update C on this protection."""
        from literate_ai.adapters import project_layout_historical_retention as hp

        retention = hp.load_retention(self.root, self.coordination)
        rows = []
        for directory, protects in hp._v_directories(retention):
            if hp.hr._exists_in(directory, hp.CONTAINED_INTENT):
                rows.append((hp.contained_update_state(retention, protects["V"]),
                             hp.hr.read_anchor(directory, hp.CONTAINED_INTENT)))
        return rows

    def _upstream(self, change):
        """The fixture's upstream template with ``change(content)`` applied,
        for the planner, the owner and the public CLI."""
        from contextlib import ExitStack
        from unittest import mock

        from literate_ai.adapters import project_update_apply as publication
        from literate_ai.adapters import project_updates as updates
        from literate_ai.cli import project
        from tests.critical.test_update_layout_framework_predecessor import (
            modeled_origin,
        )
        from tests.support.fixtures_test_repository_initialization_e2e import origin

        render = updates._upstream_template

        def upstream(*args, **kwargs):
            content = dict(render(*args, **kwargs))
            change(content)
            return content

        stack = ExitStack()
        stack.enter_context(modeled_origin())
        for module in (updates, publication):
            stack.enter_context(
                mock.patch.object(module, "_upstream_template", side_effect=upstream))
        stack.enter_context(mock.patch.object(
            project, "FilesystemProjectUpdateAdapter",
            side_effect=lambda: updates.FilesystemProjectUpdateAdapter(
                origin_provider=origin)))
        return stack

    def _plan(self):
        from literate_ai.adapters import project_updates as updates
        from tests.support.fixtures_test_repository_initialization_e2e import origin

        return updates.FilesystemProjectUpdateAdapter(origin_provider=origin).plan(
            self.root)

    def _foreign_same_name_refuses(self, relative):
        from literate_ai.adapters import project_layout_historical_retention as hp

        retention = hp.load_retention(self.root, self.coordination)
        parent, _, name = relative.rpartition("/")
        self.assertNotIn(name, hp.admitted_v_names(retention).get(parent, []))
        hp.revalidate(retention)  # nothing foreign yet
        (self.root / relative).write_text("foreign\n")
        with self.assertRaises(ProjectLayoutPlanError) as raised:
            hp.revalidate(hp.load_retention(self.root, self.coordination))
        self.assertEqual(raised.exception.code, "project.layout.retained_member_changed")

    def _failed_addition(self, **apply):
        from literate_ai.adapters import project_update_apply as publication

        self.first_v()
        relative = "litai/ADDED-GUIDE.md"

        def members():
            # Paths and bytes (the owner's checkpoint rollback rewrites its
            # checkpoint through a fresh node; that is the owner's contract).
            return {path: value[2] for path, value in _nodes(self.root / "litai").items()}

        litai = members()

        def add(content):
            content[relative] = b"# Added upstream guide\n"

        with self._upstream(add):
            plan = self._plan()
            with self.assertRaises(Exception) as raised:
                publication.apply_project_update(plan, self.root, adopt_added=True,
                                                 **apply)
        self.assertFalse(os.path.lexists(self.root / relative))
        self.assertEqual(members(), litai)
        self.assertEqual(_census(self.journal), self.retained)
        # The intent named the planned addition, but no publication fact
        # exists: the name is NOT admitted.
        rows = self._contained()
        self.assertEqual(len(rows), 1, rows)
        state, intent = rows[0]
        self.assertEqual(intent["added"], {"litai": ["ADDED-GUIDE.md"]})
        self.assertNotEqual(state, "published")
        self._foreign_same_name_refuses(relative)
        return state, raised.exception

    @unittest.skipUnless(os.name == "posix", "member-wise placement is POSIX-only")
    def test_failure_before_the_first_write_admits_nothing(self):
        from unittest import mock

        from literate_ai.adapters import project_update_apply as publication

        real, calls = publication._write_exact, []

        def failing(target, content, **kwargs):
            calls.append(Path(target).name)
            if len(calls) == 1:
                raise OSError("injected before the first byte")
            return real(target, content, **kwargs)

        with mock.patch.object(publication, "_write_exact", failing):
            state, error = self._failed_addition()
        self.assertEqual(calls[0], "ADDED-GUIDE.md", calls)
        self.assertIsInstance(error, OSError)
        self.assertEqual(state, "rolled-back")

    @unittest.skipUnless(os.name == "posix", "member-wise placement is POSIX-only")
    def test_rolled_back_addition_admits_nothing(self):
        def validator(root):
            self.assertTrue((Path(root) / "litai/ADDED-GUIDE.md").is_file())
            raise ValueError("injected after the owner's writes")

        state, error = self._failed_addition(validator=validator)
        self.assertIsInstance(error, ValueError)
        self.assertEqual(state, "rolled-back")

    # -- Finding 4: a supported catalog retirement below the retained Q ----

    @unittest.skipUnless(os.name == "posix", "member-wise placement is POSIX-only")
    def test_catalog_retirement_below_q_is_witnessed_and_applies(self):
        from literate_ai.adapters import project_layout_historical_retention as hp
        from literate_ai.adapters import project_layout_update as composer
        from literate_ai.contracts import ProjectUpdateClassification
        from literate_ai.projects import load_project

        self.first_v()
        definition = load_project(self.root).definition
        roots = {*definition.component_roots, *definition.flavor_roots,
                 *definition.skill_roots, *definition.workflow_roots,
                 *definition.routing_roots, *definition.mcp_roots}
        with self._upstream(lambda content: None):
            plan = self._plan()
        candidates = sorted(
            item.path for item in plan.files
            if item.classification is ProjectUpdateClassification.UNCHANGED
            and item.baseline_identity is not None
            and item.path.startswith("litai/")
            and any(item.path == root or item.path.startswith(root + "/")
                    for root in roots))
        self.assertTrue(candidates, (sorted(roots), sorted(
            (item.path, item.classification.value) for item in plan.files)))
        relative = candidates[0]
        before = _nodes(self.root / "litai")
        with self._upstream(lambda content: content.pop(relative, None)):
            retiring = self._plan()
            row = next(item for item in retiring.files if item.path == relative)
            self.assertIs(row.classification, ProjectUpdateClassification.UPSTREAM_ONLY)
            status, out, err = self.invoke("--apply")
            self.assertEqual(status, 0, out + err)
            result = json.loads(out)["result"]
            self.assertEqual(result["mode"], "applied", result)
            self.assertIn(relative, result["application"]["applied"], result)
            self.assertFalse(os.path.lexists(self.root / relative))
            # Only the retired file left litai; Q is intact.
            self.assertEqual(set(before) - set(_nodes(self.root / "litai")),
                             {relative.removeprefix("litai/")})
            self.assertEqual(_census(self.journal), self.retained)
            self.assertEqual(
                _census(self.root / "litai/.literate/framework-placement-x"),
                self.placement)
            hp.revalidate(hp.load_retention(self.root, self.coordination))
            # Witnessed through the ORIGINAL owner's own records.
            rows = self._contained()
            self.assertEqual([(state, record["retired"]) for state, record in rows],
                             [("published", [relative])], rows)
            status, out, err = self.invoke()
            self.assertEqual(status, 0, out + err)
        parent = relative.rpartition("/")[0]
        if parent in hp.q_directories(hp.load_retention(self.root, self.coordination)):
            self._foreign_same_name_refuses(relative)
        state, plan, result = self.update()
        self.assertEqual(state.state, composer.CONTAINED, state)
        self.assertEqual((plan["blockers"], plan["steps"], result), ([], [], None))

    def _fresh_plan(self):
        from literate_ai.adapters import project_updates as updates
        from tests.critical.test_update_layout_framework_predecessor import (
            modeled_origin,
        )
        from tests.support.fixtures_test_repository_initialization_e2e import origin

        with modeled_origin():
            return updates.FilesystemProjectUpdateAdapter(origin_provider=origin).plan(
                self.root)


class _CatalogProtectedRootFixture(_ProtectedRootFixture):
    """Item 2: the MODELLED U on a GENUINE catalog-import and Component
    ladder root: ``_initialize_component_catalog_project`` (the REAL
    initializer with an inherited imported Flavor and an inherited imported
    Component ``components/peer``, its lock/audit pair produced by the
    NORMAL producer; no hand-written records), then U modelled exactly as
    ``_ProtectedRootFixture`` models it. V runs with the full default steps
    and the content owner's modelled parent snapshot source (as
    ``ComponentCatalogPrefixTests.modeled``)."""

    DECISIONS = {"rewrite_reference": ("docs/user/project-layout.md",)}

    def _make_root(self):
        from tests.critical.test_update_layout_renewal_step import (
            _initialize_component_catalog_project,
        )

        # ``stale="flavor"``: the Component's lock was produced against an
        # earlier Flavor revision, so the renewal owner has a REAL renewal.
        _initialize_component_catalog_project(self, stale="flavor")
        self._commit_root()

    def modeled(self):
        from tests.critical.test_update_layout_catalog_pcat import (
            ComponentCatalogPrefixTests,
        )

        return ComponentCatalogPrefixTests.modeled(self)

    def default_steps(self):
        from literate_ai.adapters import project_layout_update as composer
        from literate_ai.adapters.project_layout_content_step import content_step
        from tests.critical.test_update_layout_content import _origin

        registered = composer.default_steps()
        origin = _origin(self.root)
        return (*registered[:-1], content_step(origin_provider=lambda: origin))

    def plan_only(self, steps=None):
        from literate_ai.adapters import project_layout_update as composer

        with self.modeled():
            return composer.plan_update_layout(
                self.root, self.DECISIONS, steps=steps or self.default_steps(),
                content=composer.content_decisions())

    def _apply(self, plan, after_step=None):
        from literate_ai.adapters import project_layout_update as composer

        with self.modeled():
            return composer.apply_update_layout(
                self.root, plan["update_plan_identity"], self.DECISIONS,
                steps=self.default_steps(), after_step=after_step,
                content=composer.content_decisions())

    def update(self, steps=None):
        from literate_ai.adapters import project_layout_update as composer

        state = composer.detect_layout_state(self.root)
        plan = self.plan_only(steps)
        if not plan.get("applicable"):
            return state, plan, None
        return state, plan, self._apply(plan)

    _outside = ProtectedSuccessorCompensationTests._outside
    _assert_clean = ProtectedSuccessorCompensationTests._assert_clean


class ProtectedCatalogComponentTests(_CatalogProtectedRootFixture):
    """Item 2 (focused): the catalog (with its Component transition),
    framework, renewal and finalization owners carry NON-EMPTY effects into
    the retained-shared ``litai`` of a protecting root; the full V commits
    clean, and a failure injected AFTER each of those owners runs every
    applied owner's rollback hook (member-wise residue relocation) back to
    the legacy root with Q untouched."""

    SUCCESSORS = ("catalog", "framework", "renewal", "finalization")

    def _effects(self, plan):
        return {row["owner"]: row.get("effects") or [] for row in plan["steps"]}

    @unittest.skipUnless(os.name == "posix", "member-wise placement is POSIX-only")
    def test_successors_carry_real_effects_and_v_commits_clean(self):
        plan = self.plan_only()
        self.assertTrue(plan["applicable"], json.dumps(
            {"blockers": plan.get("blockers"),
             "steps": [{k: row.get(k) for k in ("owner", "applicable", "blockers")}
                       for row in plan["steps"]]}, indent=1, default=str))
        effects = self._effects(plan)
        for owner in self.SUCCESSORS:
            self.assertTrue(effects.get(owner), (owner, sorted(effects)))
        catalog = json.dumps(effects["catalog"], default=str)
        self.assertIn("components/peer", catalog)
        result = self._apply(plan)
        self.assertEqual((result["status"], result["exit_status"]), ("applied", 0), result)
        self.assertNotIn("unresolved", result)
        statuses = {row.get("owner"): row.get("status") for row in result.get("steps", ())}
        for owner in self.SUCCESSORS:
            self.assertNotEqual(statuses.get(owner), "refused_before_write", result)
        self.assertTrue((self.root / "litai/components/peer").is_dir())
        self.assertTrue((self.root / "litai/flavors/lang-python").is_dir())
        self.assertFalse((self.root / "components/peer").exists())
        self.assertEqual(_census(self.journal), self.retained)
        self.assertEqual(_census(self.root / "litai/.literate/framework-placement-x"),
                         self.placement)

    def _fail_after(self, owner):
        plan = self.plan_only()
        self.assertTrue(plan["applicable"], plan.get("blockers"))
        manifest = (self.root / "literate.project.json").read_bytes()
        litai = _nodes(self.root / "litai")
        before = self._outside({})
        legacy = {path: _nodes(self.root / path) for path in ("components", "flavors")}
        seen, last, order = {}, {"litai": litai}, []

        def boom(name):
            # THIS owner's own effect in the shared litai: the change since
            # the PREVIOUS owner completed (a new, removed or changed
            # member), never the metadata placement's members.
            order.append(name)
            now = _nodes(self.root / "litai")
            if name == owner:
                previous = last["litai"]
                seen["litai"] = sorted(
                    path for path in set(previous) | set(now)
                    if previous.get(path) != now.get(path))
                raise ValueError(f"injected after {owner}")
            last["litai"] = now

        result = self._apply(plan, boom)
        self.assertEqual(order[-1], owner, order)
        self.assertIn("metadata", order[:-1], order)
        self.assertTrue(seen.get("litai"), f"no effect of {owner} reached the shared litai")
        self.assertEqual((result["status"], result["exit_status"]), ("compensated", 1),
                         result)
        statuses = {row["owner"]: row["status"] for row in result["compensation"]}
        applied = order
        for name in applied:
            self.assertEqual(statuses.get(name), "compensated", (name, result))
        for name, status in statuses.items():
            if name not in applied:
                self.assertEqual(status, "refused_before_write", (name, result))
        self.assertEqual(set(statuses), {row["owner"] for row in plan["steps"]}, result)
        self._assert_clean(before, litai, manifest, result)
        for path, nodes in legacy.items():
            self.assertEqual(_nodes(self.root / path), nodes, path)

    @unittest.skipUnless(os.name == "posix", "member-wise placement is POSIX-only")
    def test_failure_after_catalog_compensates(self):
        self._fail_after("catalog")

    @unittest.skipUnless(os.name == "posix", "member-wise placement is POSIX-only")
    def test_failure_after_framework_compensates(self):
        self._fail_after("framework")

    @unittest.skipUnless(os.name == "posix", "member-wise placement is POSIX-only")
    def test_failure_after_renewal_compensates(self):
        self._fail_after("renewal")

    @unittest.skipUnless(os.name == "posix", "member-wise placement is POSIX-only")
    def test_failure_after_finalization_compensates(self):
        self._fail_after("finalization")


if __name__ == "__main__":
    unittest.main()

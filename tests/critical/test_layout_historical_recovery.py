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
        self.assertNotIn("litai/.literate/a.json", retained)
        self.assertIn("litai/.literate/framework-placement-x", retained)
        self.assertIn("intent.json", retained)
        self.assertNotIn("original/.literate/a.json", retained)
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

    def test_historical_recover_refuses_before_effects(self):
        self.assertEqual(
            self.code(lambda: hr.refuse_historical_effects({"compatibility": {"case": "L4"}})),
            "project.layout.historical_recovery_not_integrated",
        )


@unittest.skipUnless(
    os.environ.get("LITAI_LEGACY_LADDER_FIXTURES"),
    "HELD: authentic historical fixtures required; unexecuted, never a pass",
)
class AuthenticAcceptanceTests(unittest.TestCase):
    """P1-P4 (rev10): on the SAME authentic root, ``litai update`` reports
    recovery-required with U; ``--recover --acknowledge --expect-plan U``
    completes; a fresh plan and full apply succeed. Expected to FAIL at the
    recover step (``historical_recovery_not_integrated``) until the scoped
    recoveries land and the UNRESOLVED items are closed; typed refusals stay
    separate negatives."""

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
                fresh = packet["update_plan_identity"]
                code, packet = invoke(
                    "update", root, "--acknowledge", "--expect-plan", fresh
                )
                self.assertEqual(code, 0, packet)


if __name__ == "__main__":
    unittest.main()

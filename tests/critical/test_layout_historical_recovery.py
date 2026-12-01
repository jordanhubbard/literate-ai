"""§7.3 historical compatibility primitives (SECTION-7.3-COMPAT-DESIGN rev10).

Unit tests use synthetic trees under the process temporary root (TMPDIR must
point at the volume). The authentic acceptance P1-P4 is HELD unless
``LITAI_LEGACY_LADDER_FIXTURES`` names a verified factory manifest; a HELD skip
is unexecuted, never a pass."""

from __future__ import annotations

import json
import os
import stat
import tempfile
import unittest
from pathlib import Path

from literate_ai.adapters import project_layout_historical_recovery as hr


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
        # A bind mount is modelled by the same (dev, ino): the realpath of a
        # hard alias is unavailable without privilege, so node identity of the
        # terminal is what N1/N2 compare (documented platform limit).
        project, git, _anchor = self.layout()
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
        self.assertEqual(_census(self.base), before)  # no chmod, no mkdir

    def test_missing_suffix_created_exclusively(self):
        state = self.base / "state"
        state.mkdir(mode=0o700)
        os.chmod(state, 0o700)
        target = state / "layout-recovery" / "key"
        missing = hr.validate_anchor_chain(state, target)
        self.assertEqual(missing, [state / "layout-recovery", target])
        hr.create_anchor_suffix(missing)
        self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o700)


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
        os.chmod(path, 0o600)
        path.write_text(json.dumps(record))
        self.assertEqual(self.code(lambda: hr.read_anchor(directory, "forged.json")),
                         "project.layout.anchor_invalid")
        self.assertEqual(self.code(lambda: hr.read_anchor(directory, "missing.json")),
                         "project.layout.recovery_unanchored")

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
        # Same-bytes control child, new node.
        data = (path / "intent.json").read_bytes()
        os.unlink(path / "intent.json")
        (path / "intent.json").write_bytes(data)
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
    def test_legal_transitions_and_resume(self):
        directory = self.base / "anchors"
        directory.mkdir(mode=0o700)
        source, target = self.base / "stage", self.base / "live"
        source.mkdir()
        node = (os.lstat(source).st_dev, os.lstat(source).st_ino, os.lstat(source).st_mode)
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

    def test_node_at_illegal_place_refuses(self):
        directory = self.base / "anchors"
        directory.mkdir(mode=0o700)
        source, target = self.base / "stage", self.base / "live"
        source.mkdir()
        info = os.lstat(source)
        hr.prepare_move(directory, "env", 0, source=source, target=target,
                        node=(info.st_dev, info.st_ino, info.st_mode), legal=(source, target))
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

    def test_produced_copy_predicates(self):
        path = self.base / "literate.project.json"
        path.write_bytes(b"{}")
        os.chmod(path, 0o644)
        info = os.lstat(path)
        row = {"placed_node": [info.st_dev, info.st_ino, info.st_mode], "to": "id:{}", "mode": 0o644}
        identity = lambda data: "id:" + data.decode()  # noqa: E731
        self.assertEqual(hr.produced_copy_problems(path, row, identity), [])
        self.assertIn("no recorded placed_node (B3)",
                      hr.produced_copy_problems(path, {"to": "id:{}", "mode": 0o644}, identity))
        self.assertIn("content differs from the planned after-content",
                      hr.produced_copy_problems(path, {**row, "to": "id:other"}, identity))

    def test_l5a_joins_never_bytes_only(self):
        self.assertTrue(hr.l5a_source_join_problems({"content_equals_to": True}))
        self.assertEqual(hr.l5a_source_join_problems(
            {"content_equals_to": True, "owner_decoder": True,
             "cross_checked_root_original": True}), [])


class UnresolvedTests(Base):
    def test_every_unresolved_item_is_a_typed_refusal(self):
        for item in hr.UNRESOLVED:
            with self.subTest(item=item):
                self.assertEqual(self.code(lambda item=item: hr.refuse_unresolved(item)),
                                 "project.layout." + item)

    def test_composer_route_is_not_integrated(self):
        self.assertEqual(self.code(hr.require_historical_recovery_integrated),
                         "project.layout.historical_recovery_not_integrated")


@unittest.skipUnless(
    os.environ.get("LITAI_LEGACY_LADDER_FIXTURES"),
    "HELD: authentic historical fixtures required; unexecuted, never a pass",
)
class AuthenticAcceptanceTests(unittest.TestCase):
    """P1-P4 (rev10): on the SAME authentic root, ``litai update`` reports
    recovery-required with U; ``--recover --acknowledge --expect-plan U``
    completes; a fresh plan and full apply succeed. Expected to FAIL until the
    composer integration lands (``historical_recovery_not_integrated``) and the
    UNRESOLVED items are closed; typed refusals stay separate negatives."""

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

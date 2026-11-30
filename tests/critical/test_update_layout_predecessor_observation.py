"""S6: the shared layout observation in predecessor mode (PROJECT-LAYOUT-001).

The prospective observation planned against the REAL metadata owner's issued
predecessor must equal the live observation after that owner applies, except
for the owner's own lock coordinates, which the journal's recorded custody
declares. Counters: forged/decoded predecessors, source change after issue,
foreign project, and a Git index that already names the planned directory.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from literate_ai.adapters import project_layout_predecessor as predecessor
from literate_ai.adapters.project_layout_planning import (
    ProjectLayoutPlanError,
    observe_project_layout,
)
from literate_ai.adapters.project_scaffold_placement import ScaffoldLayout
from tests.critical.test_update_layout_composer import census
from tests.support.fixtures_test_repository_initialization_e2e import initialize_root

_REFERENCE = "docs/user/project-layout.md"


def _git(root, *arguments):
    subprocess.run(
        ["git", "-C", str(root), *arguments], check=True, capture_output=True
    )


def _commit(root):
    _git(root, "init", "-q")
    _git(root, "add", ".")
    _git(
        root,
        "-c",
        "user.name=Layout Fixture",
        "-c",
        "user.email=layout@example.test",
        "-c",
        "commit.gpgsign=false",
        "commit",
        "-qm",
        "legacy fixture",
    )


def _partition(test, observation, declared) -> tuple[set[str], set[str]]:
    """Split journal-declared lock coordinates by the observation's ACTUAL
    capture scope (its framework root), with an explicit root exclusion.

    Since F3 the journal custody also declares the owner's ROOT lock
    coordinates. ``observe_project_layout`` of the contained project captures
    only its framework root, so those are outside its scope: they must be
    absent from the inventory (never silently admitted), and every one of
    them must be a root coordinate that still exists natively (the
    framework owner admits them through its own decoder, F3).
    """
    root = observation.snapshot.root
    scope = observation.context.framework_root.relative_to(root).as_posix()
    test.assertEqual(scope, "litai")
    inside = {p for p in declared if p == scope or p.startswith(scope + "/")}
    outside = set(declared) - inside
    test.assertTrue(outside)  # F3: the root coordinates ARE declared
    members = {row["path"] for row in observation.inventory["members"]}
    test.assertFalse(outside & members)
    for path in outside:
        test.assertNotEqual(path.split("/", 1)[0], scope)
        test.assertTrue(os.path.lexists(root / path), path)
    return inside, outside


def _without(inventory: dict, excluded: set[str]) -> dict:
    """The inventory without the owner's custody-declared lock coordinates."""
    result = dict(inventory)
    for key in ("members", "topology", "blockers"):
        result[key] = [row for row in inventory[key] if row["path"] not in excluded]
    result.pop("plan_identity")
    return result


class _LegacyFixture(unittest.TestCase):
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

    def code(self, call):
        with self.assertRaises(ProjectLayoutPlanError) as raised:
            call()
        return raised.exception.code

    def issue(self):
        return predecessor.metadata_predecessor(self.root, (_REFERENCE,))


@unittest.skipUnless(os.name == "posix", "metadata owner fixture")
class PredecessorObservationTests(_LegacyFixture):
    def roundtrip(self):
        from literate_ai.adapters.project_layout_migration import (
            _load_journal,
            apply_legacy_layout_migration,
            layout_coordination,
        )

        value, plan = self.issue()
        before = census(self.root)
        prospective = observe_project_layout(self.root, predecessor=value)
        self.assertEqual(census(self.root), before)  # planning wrote nothing
        self.assertIs(prospective.snapshot, value.snapshot)
        self.assertIs(prospective.context, value.context)
        self.assertEqual(
            prospective.inventory["manifest"], "litai/literate.project.json"
        )
        apply_legacy_layout_migration(
            self.root,
            plan["plan_identity"],
            acknowledge=True,
            references=(_REFERENCE,),
            place_forward_skills=False,
        )
        live = observe_project_layout(self.root)
        journal, _intent = _load_journal(
            layout_coordination(self.root), plan["plan_identity"]
        )
        declared = set(predecessor.metadata_lock_declarations(self.root, journal))
        locks, outside = _partition(self, live, declared)
        self.assertFalse(
            outside & {row["path"] for row in prospective.inventory["members"]}
        )
        self.assertTrue(locks)
        self.assertEqual(
            _without(prospective.inventory, locks), _without(live.inventory, locks)
        )
        # Nothing but the custody-declared lock coordinates differs.
        self.assertEqual(
            {row["path"] for row in live.inventory["members"]}
            - {row["path"] for row in prospective.inventory["members"]},
            {path for path in locks if not (self.root / path).is_dir()},
        )
        self.assertEqual(
            dict(prospective.contents),
            {k: v for k, v in live.contents.items() if k not in locks},
        )
        return prospective, live

    def test_prospective_observation_equals_the_applied_owner_without_git(self):
        prospective, live = self.roundtrip()
        self.assertIsNone(prospective.inventory["framework_git_state"])

    def test_prospective_observation_equals_the_applied_owner_in_git(self):
        _commit(self.root)
        prospective, live = self.roundtrip()
        self.assertEqual(
            prospective.inventory["framework_git_state"],
            live.inventory["framework_git_state"],
        )
        self.assertIsNotNone(prospective.inventory["framework_git_state"])

    def test_index_naming_the_planned_directory_refuses(self):
        _commit(self.root)
        staged = self.root / "litai" / "stale.txt"
        staged.parent.mkdir()
        staged.write_text("stale\n")
        _git(self.root, "add", "litai/stale.txt")
        staged.unlink()
        staged.parent.rmdir()
        value, _ = self.issue()
        self.assertEqual(
            self.code(lambda: observe_project_layout(self.root, predecessor=value)),
            "project.layout.capture_changed",
        )

    def test_forged_decoded_and_stale_predecessors_refuse(self):
        value, _ = self.issue()

        class Forged:
            snapshot = value.snapshot
            context = value.context
            created = value.created

        for forged in (Forged(), {"owner": "metadata"}):
            with self.subTest(forged=type(forged).__name__):
                self.assertEqual(
                    self.code(
                        lambda forged=forged: observe_project_layout(
                            self.root, predecessor=forged
                        )
                    ),
                    "project.layout.predecessor_invalid",
                )
        path = self.root / ".literate" / "initialization-origin.json"
        path.write_bytes(path.read_bytes() + b" ")
        self.assertEqual(
            self.code(lambda: observe_project_layout(self.root, predecessor=value)),
            "project.layout.plan_stale",
        )

    def test_foreign_project_predecessor_refuses(self):
        value, _ = self.issue()
        other = self.root.parent / "other"
        shutil.copytree(self.template, other)
        self.assertEqual(
            self.code(lambda: observe_project_layout(other, predecessor=value)),
            "project.layout.predecessor_invalid",
        )


@unittest.skipUnless(os.name == "posix", "metadata owner fixture")
class OwnerLockCustodyObservationTests(_LegacyFixture):
    """F1 (Codex decision a): the metadata owner's recorded lock coordinates.

    Fixture: CURRENT-source ``LEGACY_ROOT_FIXTURE`` real owner round-trips,
    not the published 1.3.1 fixtures.
    """

    def applied(self):
        from literate_ai.adapters.project_layout_migration import (
            _load_journal,
            apply_legacy_layout_migration,
            layout_coordination,
        )

        value, plan = self.issue()
        prospective = observe_project_layout(self.root, predecessor=value)
        apply_legacy_layout_migration(
            self.root,
            plan["plan_identity"],
            acknowledge=True,
            references=(_REFERENCE,),
            place_forward_skills=False,
        )
        journal, _intent = _load_journal(
            layout_coordination(self.root), plan["plan_identity"]
        )
        return prospective, journal

    def lock_paths(self, journal, kind="file"):
        return {
            path
            for path, row in predecessor.metadata_lock_declarations(
                self.root, journal
            ).items()
            if row["node_kind"] == kind and (self.root / path).exists()
        }

    def check_admitted(self):
        prospective, journal = self.applied()
        locks = self.lock_paths(journal)
        unadmitted = observe_project_layout(self.root)
        self.assertTrue(
            locks
            & {
                row["path"]
                for row in unadmitted.inventory["members"]
                if row["role"] != "coordination"
                or row["decision"] != "recorded owner lock custody"
            }
        )
        live = observe_project_layout(self.root, lock_custody=journal)
        inventory = live.inventory
        locks, _outside = _partition(self, live, locks)
        directories, _outside = _partition(
            self, live, self.lock_paths(journal, "directory")
        )
        self.assertEqual(
            sorted(inventory["owner_lock_custody"]),
            sorted(locks | directories),
        )
        rows = {row["path"]: row for row in inventory["members"]}
        for path in locks:
            self.assertEqual(rows[path]["role"], "coordination")
            self.assertEqual(rows[path]["decision"], "recorded owner lock custody")
            self.assertIsNone(rows[path]["identity"])
        self.assertFalse([row for row in inventory["blockers"] if row["path"] in locks])
        # Exactly the prospective blockers: the residue no longer blocks.
        self.assertEqual(prospective.inventory["blockers"], inventory["blockers"])
        self.assertEqual(
            {row["path"] for row in inventory["members"]}
            - {row["path"] for row in prospective.inventory["members"]},
            locks,
        )
        return journal, locks

    def test_recorded_owner_locks_are_coordination_without_git(self):
        self.check_admitted()

    def test_recorded_owner_locks_are_coordination_in_git(self):
        _commit(self.root)
        self.check_admitted()

    def test_substituted_owner_lock_refuses(self):
        _prospective, journal = self.applied()
        lock = self.root / "litai" / ".literate.project.json.write.lock"
        data = lock.read_bytes()
        lock.unlink()
        lock.write_bytes(data)
        self.assertEqual(
            self.code(lambda: observe_project_layout(self.root, lock_custody=journal)),
            "project.layout.foreign_state",
        )

    def test_unknown_entry_in_the_lock_directory_blocks(self):
        _prospective, journal = self.applied()
        (directory,) = (self.root / "litai" / ".litai-locks").iterdir()
        stray = directory / "stray.lock"
        stray.write_bytes(b"foreign\n")
        live = observe_project_layout(self.root, lock_custody=journal)
        relative = stray.relative_to(self.root).as_posix()
        self.assertNotIn(relative, live.inventory["owner_lock_custody"])
        self.assertIn(relative, {row["path"] for row in live.inventory["blockers"]})
        self.assertTrue(stray.exists())  # nothing is retired here

    def test_unknown_custody_record_refuses(self):
        import json

        from literate_ai.adapters.project_layout_migration import LOCK_CUSTODY

        _prospective, journal = self.applied()
        record_path = journal / LOCK_CUSTODY
        record = json.loads(record_path.read_bytes())
        row = next(iter(record["rows"].values()))
        record["rows"]["litai/.literate/foreign.lock"] = row
        os.chmod(record_path, 0o600)
        record_path.write_text(json.dumps(record))
        self.assertEqual(
            self.code(lambda: observe_project_layout(self.root, lock_custody=journal)),
            "project.layout.foreign_state",
        )

    def test_prospective_observation_takes_no_lock_custody(self):
        value, _plan = self.issue()
        self.assertEqual(
            self.code(
                lambda: observe_project_layout(
                    self.root, predecessor=value, lock_custody=self.root
                )
            ),
            "project.layout.predecessor_invalid",
        )


if __name__ == "__main__":
    unittest.main()

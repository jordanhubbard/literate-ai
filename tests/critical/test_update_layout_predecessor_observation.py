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


def _without(inventory: dict, excluded: set[str]) -> dict:
    """The inventory without the owner's custody-declared lock coordinates."""
    result = dict(inventory)
    for key in ("members", "topology", "blockers"):
        result[key] = [row for row in inventory[key] if row["path"] not in excluded]
    result.pop("plan_identity")
    return result


@unittest.skipUnless(os.name == "posix", "metadata owner fixture")
class PredecessorObservationTests(unittest.TestCase):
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
        locks = set(predecessor.metadata_lock_declarations(self.root, journal))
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
                        lambda: observe_project_layout(self.root, predecessor=forged)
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


if __name__ == "__main__":
    unittest.main()

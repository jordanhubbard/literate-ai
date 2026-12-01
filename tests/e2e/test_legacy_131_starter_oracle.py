"""Published-1.3.1 FIXTURE evidence: the starter acceptance oracle's owner (int12).

The published 1.3.1 initializer writes ONE verifier-owned acceptance oracle,
``verification/acceptance/hello-component.json``, recorded in the project's own
initialization baseline. Readers resolve it framework-relative
(``component_acceptance.oracle_path``), so the metadata owner moves it
byte-identical into ``litai/`` under the STARTER ACCEPTANCE ORACLE RULE
(``project_layout_migration._initializer_starter_oracle``). Positives and the
negative controls (edited bytes, foreign sibling, hard link, missing
initialization record, application partition, undeclared root) are here.

Projects come from the PINNED published 1.3.1 wheel through
``tests.support.legacy_131_projects`` (explicit ``LITAI_LEGACY_131_CACHE``).
Metadata-owner level only (no full composed plan). FIXTURE evidence only: not
native, not installed, not qualification. A missing cache is a typed FAILURE.
"""

from __future__ import annotations

import hashlib
import os
import shutil
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path

from tests.support import legacy_131_projects as legacy

_ORACLE = "verification/acceptance/hello-component.json"
_REFERENCE = "docs/user/project-layout.md"


def _sha(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


@unittest.skipUnless(os.name == "posix", "published 1.3.1 fixture builder")
class Legacy131StarterOracleTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temporary = tempfile.TemporaryDirectory(prefix="legacy131-oracle-")
        cls.addClassCleanup(temporary.cleanup)
        cls.work = Path(temporary.name).resolve()
        env = legacy.Legacy131Environment(cls.work / "env")
        cls.pristine = {
            "generated": env.generated(cls.work / "generated"),
            "generated-no-git": env.generated_without_git(
                cls.work / "generated-no-git"
            ),
        }

    def copy(self, name="generated") -> Path:
        project = self.pristine[name]
        if isinstance(project, legacy.Refusal):
            self.fail(f"published 1.3.1 refused the {name} shape: {project}")
        temporary = tempfile.TemporaryDirectory(dir=self.work)
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name) / name
        shutil.copytree(project.root, root, symlinks=True)
        return root

    def members(self, root):
        from literate_ai.adapters.project_layout_planning import plan_project_layout

        return {row["path"]: row for row in plan_project_layout(root)["members"]}

    def selected(self, root, members=None, definition=None):
        from literate_ai.adapters import project_layout_migration as migration
        from literate_ai.projects import ProjectConfigurationStore

        snapshot = ProjectConfigurationStore.discover(root)
        return migration._initializer_starter_oracle(
            root,
            definition or snapshot.definition,
            self.members(root) if members is None else members,
        )

    def plan(self, root):
        from literate_ai.adapters import project_layout_migration as migration

        return migration.plan_legacy_layout_migration(
            root, (_REFERENCE,), place_forward_skills=False
        )

    def test_published_initializer_wrote_and_recorded_the_oracle(self):
        root = self.copy()
        row = self.members(root)[_ORACLE]
        self.assertEqual(row["role"], "unresolved")
        self.assertEqual(row["provenance"]["initialization"], row["identity"])
        self.assertEqual(row["identity"], _sha((root / _ORACLE).read_bytes()))

    def test_oracle_moves_byte_identical_as_framework_metadata(self):
        for name in self.pristine:
            with self.subTest(name):
                root = self.copy(name)
                identity = _sha((root / _ORACLE).read_bytes())
                self.assertEqual(self.selected(root), {_ORACLE})
                plan = self.plan(root)
                self.assertEqual(
                    (plan["move"][_ORACLE]["from"], plan["move"][_ORACLE]["to"]),
                    (identity, identity),
                )
                self.assertNotIn(_ORACLE, {row["path"] for row in plan["held"]})

    def test_metadata_apply_places_the_oracle_where_readers_resolve_it(self):
        from literate_ai.adapters import project_layout_migration as migration
        from literate_ai.adapters.component_acceptance import oracle_path

        root = self.copy()
        before = (root / _ORACLE).read_bytes()
        plan = self.plan(root)
        migration.apply_legacy_layout_migration(
            root,
            plan["plan_identity"],
            acknowledge=True,
            references=(_REFERENCE,),
            place_forward_skills=False,
        )
        placed = root / "litai" / _ORACLE
        self.assertEqual(placed.read_bytes(), before)
        self.assertFalse(os.path.lexists(root / _ORACLE))
        self.assertEqual(oracle_path(root, "hello-component"), placed)

    def test_edited_oracle_stays_held(self):
        root = self.copy()
        path = root / _ORACLE
        path.write_bytes(path.read_bytes() + b"\n")
        self.assertEqual(self.selected(root), set())
        plan = self.plan(root)
        self.assertNotIn(_ORACLE, plan["move"])
        self.assertIn(_ORACLE, {row["path"] for row in plan["held"]})

    def test_foreign_sibling_stays_held_beside_the_placed_oracle(self):
        root = self.copy()
        foreign = "verification/acceptance/other-component.json"
        # The SAME oracle bytes under another name: no initialization record.
        (root / foreign).write_bytes((root / _ORACLE).read_bytes())
        self.assertEqual(self.selected(root), {_ORACLE})
        plan = self.plan(root)
        self.assertIn(_ORACLE, plan["move"])
        self.assertNotIn(foreign, plan["move"])
        self.assertIn(foreign, {row["path"] for row in plan["held"]})

    def test_hard_linked_oracle_stays_held(self):
        root = self.copy()
        from literate_ai.adapters.project_layout_planning import ProjectLayoutPlanError

        os.link(root / _ORACLE, root / "oracle-link.json")
        try:
            selected = self.selected(root)
        except ProjectLayoutPlanError as error:  # fail-closed observation
            self.assertTrue(error.code.startswith("project.layout."), error.code)
            selected = set()
        self.assertEqual(selected, set())

    def test_independent_child_ancestor_is_not_admitted(self):
        """Codex scope counter (B/codex-int12-starter-oracle-owner-scope-counter):
        ``verification`` or ``verification/acceptance`` with its own Git
        authority (directory or gitdir file), root manifest or canonical
        contained ``litai/`` manifest refuses selection (finite child guard).
        The inventory rows are taken BEFORE the marker appears so the selector
        itself is exercised."""
        for parent in ("verification", "verification/acceptance"):
            for marker in (
                ".git",
                ".git-file",
                "literate.project.json",
                "litai/literate.project.json",
            ):
                with self.subTest(parent=parent, marker=marker):
                    root = self.copy()
                    members = self.members(root)
                    if marker == ".git":
                        (root / parent / ".git").mkdir()
                    elif marker == ".git-file":
                        (root / parent / ".git").write_bytes(b"gitdir: elsewhere\n")
                    else:
                        target = root / parent / marker
                        target.parent.mkdir(exist_ok=True)
                        target.write_bytes(b"{}\n")
                    self.assertEqual(self.selected(root, members), set())

    def test_unrecorded_or_application_row_is_not_admitted(self):
        root = self.copy()
        members = self.members(root)
        row = members[_ORACLE]
        for changed in (
            {**row, "provenance": {**row["provenance"], "initialization": None}},
            {**row, "provenance": {**row["provenance"], "catalog_base": "x"}},
            {**row, "role": "application"},
            {**row, "identity": _sha(b"other")},
        ):
            with self.subTest(changed=changed):
                self.assertEqual(
                    self.selected(root, {**members, _ORACLE: changed}), set()
                )

    def test_undeclared_verification_or_samples_root_is_not_admitted(self):
        from literate_ai.projects import ProjectConfigurationStore

        root = self.copy()
        definition = ProjectConfigurationStore.discover(root).definition
        for changed in (
            replace(definition, test_receipt=None, test_receipt_policy=None),
            replace(
                definition,
                component_roots=tuple(
                    item for item in definition.component_roots if item != "samples"
                ),
                repository_policy=replace(
                    definition.repository_policy, sample_component_roots=()
                ),
            ),
        ):
            with self.subTest(changed=changed.test_receipt):
                self.assertEqual(self.selected(root, definition=changed), set())


if __name__ == "__main__":
    unittest.main()

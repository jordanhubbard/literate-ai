"""Scoped legacy observation never opens application trees (PROJECT-LAYOUT-001 S3).

Counters for design §9 and Codex's G3 review: a large converted retained
implementation and large mixed product documents/assets exceed the observer's
entry and byte bounds, so a plan can only succeed if neither is traversed.
"""

from __future__ import annotations

import hashlib
import os
import shutil
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path

from literate_ai.adapters.project_layout_migration import plan_legacy_layout_migration
from literate_ai.adapters.project_layout_planning import (
    _MAX_ENTRIES,
    _MAX_TOTAL_BYTES,
    plan_project_layout,
)
from literate_ai.adapters.project_scaffold_placement import ScaffoldLayout
from literate_ai.contracts import ContentIdentity
from literate_ai.contracts.testing import (
    PROJECT_TEST_RUNNER_EVIDENCE_KIND,
    ProjectTestReceiptPolicy,
)
from literate_ai.projects import (
    load_project,
    serialize_project_configuration,
)
from tests.critical.test_update_layout_generated_admission import commit_fixture
from tests.e2e import test_retained_harness_receipts as converted
from tests.support.fixtures_test_repository_initialization_e2e import initialize_root

_REFERENCE = "docs/user/project-layout.md"


def grow(directory: Path, *, entries: int, sparse_bytes: int) -> None:
    """Exceed both observer bounds without writing real payload bytes."""
    directory.mkdir(parents=True, exist_ok=True)
    for index in range(entries):
        (directory / f"f{index:05d}.txt").write_bytes(b"")
    with (directory / "large.bin").open("wb") as stream:
        stream.truncate(sparse_bytes)


class ScopedObservationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temporary = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temporary.cleanup)
        base = Path(temporary.name).resolve()
        cls.generated = base / "generated"
        initialize_root(cls.generated, _layout=ScaffoldLayout.LEGACY_ROOT_FIXTURE)
        cls.converted = base / "converted"
        converted._legacy_project(cls.converted)
        converted._adapter().initialize(
            cls.converted,
            flavor_selectors=converted._selectors(cls.converted),
            source_intelligence_provider="none",
            convert=True,
        )

    def copy(self, template: Path) -> Path:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name).resolve() / "project"
        shutil.copytree(template, root)
        return root

    def test_large_converted_implementation_is_pruned_as_application(self):
        root = self.copy(self.converted)
        inventory = plan_project_layout(root)
        retained = [
            row["path"] for row in inventory["members"] if row["role"] == "application"
        ]
        implementation = next(
            path for path in retained if path.endswith("/implementation")
        )
        grow(
            root / implementation / "bulk",
            entries=_MAX_ENTRIES + 64,
            sparse_bytes=_MAX_TOTAL_BYTES + 1024,
        )
        commit_fixture(root)
        inventory = plan_project_layout(root)
        members = {row["path"]: row for row in inventory["members"]}
        self.assertEqual(inventory["inventory_scope"], "scoped-legacy-framework")
        self.assertEqual(members[implementation]["role"], "application")
        self.assertIsNone(members[implementation]["identity"])
        self.assertFalse(
            any(path.startswith(implementation + "/") for path in members),
            "the retained implementation must never be descended",
        )
        self.assertNotIn(implementation + "/bulk", inventory["parent_census"])

    def test_large_mixed_product_documents_and_assets_are_not_read(self):
        root = self.copy(self.generated)
        grow(
            root / "docs/assets",
            entries=_MAX_ENTRIES + 64,
            sparse_bytes=_MAX_TOTAL_BYTES + 1024,
        )
        with (root / "docs/user/product-manual.pdf").open("wb") as stream:
            stream.truncate(_MAX_TOTAL_BYTES + 1024)
        (root / "docs/guide.md").write_text("# Product guide\n")
        commit_fixture(root)
        inventory = plan_project_layout(root)
        members = {row["path"] for row in inventory["members"]}
        self.assertEqual(inventory["application_partition"], "generated")
        self.assertFalse(any(path.startswith("docs/assets") for path in members))
        self.assertNotIn("docs/user/product-manual.pdf", members)
        self.assertNotIn("docs/assets", inventory["parent_census"])
        # The visited parents still prove name custody of the product files.
        self.assertIn("docs/user", inventory["parent_census"])
        self.assertIn(_REFERENCE, members)
        if os.name == "posix":
            # The documentation owner's reference walk is scoped to Markdown:
            # product assets are skipped by name, not charged to its bounds,
            # so the one-update migration plan succeeds on this fixture.
            plan = plan_legacy_layout_migration(
                root, (_REFERENCE,), place_forward_skills=False
            )
            self.assertTrue(plan["applicable"])
            self.assertNotIn("docs/user/product-manual.pdf", plan["move"])

    def test_producer_change_between_pruning_and_capture_refuses(self):
        from unittest.mock import patch

        from literate_ai.adapters import project_layout_planning as planning

        root = self.copy(self.generated)
        commit_fixture(root)
        original = planning._capture
        calls = 0

        def rewrite_after_pruning(directory, **scopes):
            nonlocal calls
            result = original(directory, **scopes)
            calls += 1
            if calls == 1:
                # Same bytes, new native identity: consistency between the
                # two reads cannot be inferred from the records' contents.
                path = root / ".literate/update-bases.json"
                content = path.read_bytes()
                path.unlink()
                path.write_bytes(content)
            return result

        with patch.object(planning, "_capture", side_effect=rewrite_after_pruning):
            with self.assertRaises(planning.ProjectLayoutPlanError) as raised:
                plan_project_layout(root)
        self.assertEqual(raised.exception.code, "project.layout.capture_changed")

    def test_mixed_product_documents_within_owner_bounds_are_kept(self):
        root = self.copy(self.generated)
        (root / "docs/assets").mkdir()
        (root / "docs/assets/diagram.svg").write_text("<svg/>\n")
        (root / "docs/guide.md").write_text("# Product guide\n")
        commit_fixture(root)
        members = {row["path"] for row in plan_project_layout(root)["members"]}
        self.assertNotIn("docs/guide.md", members)
        self.assertNotIn("docs/assets/diagram.svg", members)
        if os.name == "posix":
            plan = plan_legacy_layout_migration(
                root, (_REFERENCE,), place_forward_skills=False
            )
            self.assertTrue(plan["applicable"])
            self.assertNotIn("docs/guide.md", plan["move"])

    def test_root_application_files_are_named_not_read(self):
        root = self.copy(self.generated)
        (root / "application.py").write_text("print('native')\n")
        commit_fixture(root)
        first = plan_project_layout(root)
        self.assertNotIn("application.py", {row["path"] for row in first["members"]})
        (root / "application.py").write_text("print('changed native')\n")
        self.assertEqual(
            plan_project_layout(root)["plan_identity"], first["plan_identity"]
        )
        (root / "another.py").write_text("print('new')\n")
        second = plan_project_layout(root)
        self.assertNotEqual(second["parent_census"]["."], first["parent_census"]["."])

    def test_generated_project_with_custom_receipt_policy_stays_generated(self):
        root = self.copy(self.generated)
        project = load_project(root)
        policy = ProjectTestReceiptPolicy(
            suite_id="product-suite",
            suite_version="1.0.0",
            runner_identity=ContentIdentity.parse_uri(
                "sha256:" + hashlib.sha256(b"runner").hexdigest()
            ),
            required_evidence_kinds=(PROJECT_TEST_RUNNER_EVIDENCE_KIND,),
            minimum_test_count=1,
        )
        (root / "literate.project.json").write_bytes(
            serialize_project_configuration(
                replace(project.definition, test_receipt_policy=policy)
            )
        )
        commit_fixture(root)
        self.assertEqual(
            plan_project_layout(root)["application_partition"], "generated"
        )
        if os.name == "posix":
            plan = plan_legacy_layout_migration(
                root, (_REFERENCE,), place_forward_skills=False
            )
            self.assertIn("literate.project.json", plan["move"])


if __name__ == "__main__":
    unittest.main()

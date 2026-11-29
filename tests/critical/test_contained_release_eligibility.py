"""Contained release eligibility on real initializer output; no release jobs."""

import json
import shutil
import tempfile
import unittest
from pathlib import Path

from literate_ai import project_releases as release
from literate_ai.adapters.conversion_authority import (
    FilesystemConversionAuthorityStore,
)
from literate_ai.adapters.project_initialization import initialize_project
from literate_ai.contracts import (
    ContentIdentity,
    RepositoryParentSelection,
    canonical_json_bytes,
)

BASELINE = "litai/.literate/initialization-baseline.json"
ORIGIN = "litai/.literate/initialization-origin.json"


class ContainedReleaseEligibilityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        directory = tempfile.TemporaryDirectory()
        cls.addClassCleanup(directory.cleanup)
        cls.template = Path(directory.name).resolve() / "template"
        initialize_project(
            cls.template,
            parent_selection=RepositoryParentSelection.root(),
            bootstrap_tools=False,
            source_intelligence_provider="none",
        )

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.project = Path(directory.name).resolve() / "project"
        shutil.copytree(self.template, self.project, symlinks=True)

    def rewrite(self, relative, change):
        path = self.project / relative
        value = json.loads(path.read_text(encoding="utf-8"))
        change(value)
        path.write_bytes(canonical_json_bytes(value) + b"\n")

    def assert_refused(self, code):
        manifest = self.project / "litai/literate.project.json"
        before = manifest.read_bytes()
        with self.assertRaises(release.ProjectReleaseError) as caught:
            release._project_root(self.project)
        self.assertEqual(caught.exception.code, code)
        self.assertEqual(manifest.read_bytes(), before)

    def test_new_contained_generated_project_selects_its_release_policy(self):
        # ADR 0071: init produces the contained layout and release policy
        # discovery follows it. A new project is generated, not converted.
        self.assertIsNone(
            FilesystemConversionAuthorityStore(self.project).load_optional()
        )
        for selected in (self.project, self.project / "litai"):
            self.assertEqual(release._project_root(selected), self.project)

    def test_native_profile_still_keeps_release_with_native_tooling(self):
        self.rewrite(BASELINE, lambda value: value.update(profile="native"))
        self.assert_refused("release.native_profile_unsupported")

    def test_baseline_must_bind_recorded_origin(self):
        self.rewrite(ORIGIN, lambda value: value.update(git_revision="0" * 40))
        self.assert_refused("release.contained_profile_unavailable")

    def test_missing_origin_refuses(self):
        (self.project / ORIGIN).unlink()
        self.assert_refused("release.contained_profile_unavailable")

    def test_conversion_authority_must_name_this_project(self):
        evidence = ContentIdentity.from_dict(
            json.loads((self.project / BASELINE).read_text(encoding="utf-8"))[
                "origin_identity"
            ]
        )
        FilesystemConversionAuthorityStore(self.project).initialize(
            project_id="another-project", evidence_identity=evidence
        )
        self.assert_refused("release.contained_profile_unavailable")

    def test_matching_conversion_authority_remains_eligible(self):
        project_id = json.loads(
            (self.project / "litai/literate.project.json").read_text(encoding="utf-8")
        )["project_id"]
        evidence = ContentIdentity.from_dict(
            json.loads((self.project / BASELINE).read_text(encoding="utf-8"))[
                "origin_identity"
            ]
        )
        FilesystemConversionAuthorityStore(self.project).initialize(
            project_id=project_id, evidence_identity=evidence
        )
        self.assertEqual(release._project_root(self.project), self.project)


if __name__ == "__main__":
    unittest.main()

"""Real 1.3.1 legacy-layout projects from the pinned published wheel, offline.

Every project here is produced by the 1.3.1 CLI's own ``init`` or
``init --convert`` in a private virtual environment. A missing or mismatched
cache is a typed setup failure, never a skip. Nothing here migrates a project.
"""

from __future__ import annotations

import json
import subprocess
import tempfile
import unittest
from pathlib import Path

from literate_ai.adapters.retained_layout import resolve_structural_layout
from literate_ai.contracts import (
    ProjectInitializationBaseline,
    ProjectInitializationOrigin,
)
from tests.support import legacy_131_projects as legacy

IMPLEMENTATION = "components/legacy-project-wrapper/implementation"


class Legacy131ProjectTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temporary = tempfile.TemporaryDirectory(prefix="legacy131-")
        cls.addClassCleanup(temporary.cleanup)
        cls.work = Path(temporary.name).resolve()
        # Typed failure (LegacyCacheUnavailable / LegacyFixtureError) when the
        # pinned cache is absent or does not verify.
        cls.env = legacy.Legacy131Environment(cls.work / "env")
        w, env = cls.work, cls.env

        def build(_name, method, *args, **kwargs):
            # The "before" topology is captured by the environment immediately
            # before the 1.3.1 CLI call, after deliberate preparation.
            return method(*args, **kwargs)

        cls.projects = {}
        cls.projects["generated"] = build("generated", env.generated, w / "generated")
        cls.projects["generated-no-git"] = build(
            "generated-no-git", env.generated_without_git, w / "generated-no-git"
        )
        cls.projects["generated-derived"] = build(
            "generated-derived",
            env.generated,
            w / "generated-derived",
            parent=cls.projects["generated"],
        )
        cls.projects["converted"] = build("converted", env.converted, w / "converted")
        cls.projects["converted-no-git"] = build(
            "converted-no-git", env.converted_without_git, w / "converted-no-git"
        )
        cls.projects["converted-derived"] = build(
            "converted-derived",
            env.converted,
            w / "converted-derived",
            parent=cls.projects["generated"],
        )
        cls.projects["overlays"] = build(
            "overlays",
            env.inherited_with_overlays,
            w / "overlays",
            cls.projects["generated"],
        )
        cls.projects["monorepo"] = build(
            "monorepo", env.monorepo_subproject, w / "monorepo"
        )
        cls.projects["converted-subproject"] = build(
            "converted-subproject", env.converted_subproject, w / "converted-subproject"
        )
        cls.projects["large"] = build("large", env.large_application, w / "large")

    def project(self, name) -> legacy.LegacyProject:
        project = self.projects[name]
        if isinstance(project, legacy.Refusal):
            self.fail(
                f"1.3.1 refused {project.shape}: {project.error} {project.stderr}"
            )
        return project

    def git(self, root, *args):
        return subprocess.run(
            ("git", *args),
            cwd=root,
            check=True,
            capture_output=True,
            text=True,
            env=self.env.env,
        ).stdout

    def assert_legacy_root(self, project):
        root = project.root
        manifest = project.read_json("literate.project.json")
        self.assertNotIn("framework_directory", manifest)
        self.assertFalse((root / "litai").exists())
        origin = ProjectInitializationOrigin.from_dict(
            project.read_json(".literate/initialization-origin.json")
        )
        baseline = ProjectInitializationBaseline.from_dict(
            project.read_json(".literate/initialization-baseline.json")
        )
        self.assertEqual(origin.distribution_version, legacy.VERSION)
        self.assertEqual(origin.git_revision, legacy.FRAMEWORK_COMMIT)
        self.assertEqual(baseline.origin_identity, origin.identity)
        return manifest, origin, baseline

    def assert_parent(self, project, expected_url):
        selection = project.read_json(".literate/repository-parent.json")
        self.assertEqual(selection["mode"], "inherit")
        self.assertEqual(
            [parent["repository_url"] for parent in selection["parents"]],
            [expected_url],
        )
        lineage = project.read_json(".literate/repository-lineage.json")
        resolved = {node["resolved_revision"] for node in lineage["nodes"]}
        self.assertIn(legacy.FRAMEWORK_COMMIT, resolved)
        return lineage

    def framework_parent(self):
        return (self.env.cache / legacy.MIRROR_NAME).as_uri()

    def assert_converted(self, project):
        lift = project.lift_shift
        self.assertEqual(lift["implementation_directory"], IMPLEMENTATION)
        implementation = project.root / IMPLEMENTATION
        self.assertTrue((implementation / "Makefile").is_file())
        self.assertTrue((implementation / "src/main.py").is_file())
        self.assertFalse((project.root / "src").exists())
        self.assertTrue((project.root / "litai.harness.mk").is_file())
        # The current read-only resolver accepts the layout 1.3.1 produced.
        layout = resolve_structural_layout(project.root, lift)
        self.assertEqual(layout.implementation_directory, IMPLEMENTATION)
        self.assertEqual(layout.wrapper_component, "components/legacy-project-wrapper")

    def assert_committed_clean(self, toplevel):
        self.assertEqual(self.git(toplevel, "status", "--porcelain"), "")

    def test_generated_with_framework_parent_at_git_toplevel(self):
        project = self.project("generated")
        self.assert_legacy_root(project)
        self.assertFalse(
            (project.root / ".literate/conversion-authority.json").exists()
        )
        lineage = self.assert_parent(project, self.framework_parent())
        self.assertEqual(len(lineage["nodes"]), 1)
        self.assertEqual(project.git_toplevel, project.root.resolve())
        self.assertEqual(project.git_before, (".git",))
        self.assertEqual(self.env.git_directories(project.root), (".git",))
        self.assert_committed_clean(project.root)

    def test_generated_without_git(self):
        project = self.project("generated-no-git")
        self.assert_legacy_root(project)
        self.assert_parent(project, self.framework_parent())
        self.assertIsNone(project.git_toplevel)
        self.assertEqual(project.git_before, ())
        self.assertEqual(self.env.git_directories(project.root), ())

    def test_generated_with_derived_parent(self):
        project = self.project("generated-derived")
        parent = self.project("generated")
        self.assert_legacy_root(project)
        lineage = self.assert_parent(project, parent.root.as_uri())
        self.assertEqual(len(lineage["nodes"]), 2)
        self.assertTrue(project.read_json(".literate/imports.json")["imports"])
        self.assert_committed_clean(project.root)

    def test_converted_with_framework_parent_at_git_toplevel(self):
        project = self.project("converted")
        self.assert_legacy_root(project)
        self.assertTrue(
            (project.root / ".literate/conversion-authority.json").is_file()
        )
        self.assert_parent(project, self.framework_parent())
        self.assert_converted(project)
        self.assertEqual(project.git_before, (".git",))
        self.assertEqual(self.env.git_directories(project.root), (".git",))
        self.assert_committed_clean(project.root)

    def test_converted_without_git(self):
        project = self.project("converted-no-git")
        self.assert_legacy_root(project)
        self.assert_converted(project)
        self.assertIsNone(project.git_toplevel)
        self.assertEqual(project.git_before, ())
        self.assertEqual(self.env.git_directories(project.root), ())

    def test_converted_with_derived_parent(self):
        project = self.project("converted-derived")
        self.assert_legacy_root(project)
        self.assert_parent(project, self.project("generated").root.as_uri())
        self.assert_converted(project)
        self.assert_committed_clean(project.root)

    def test_inherited_catalog_with_local_overlays(self):
        project = self.project("overlays")
        self.assert_legacy_root(project)
        overlay, local = project.result["overlay_paths"]
        self.assertIn(
            "<!-- local overlay -->", (project.root / overlay).read_text("utf-8")
        )
        parent_bytes = (self.project("generated").root / overlay).read_bytes()
        self.assertNotEqual((project.root / overlay).read_bytes(), parent_bytes)
        self.assertTrue((project.root / local).is_file())
        recorded = {
            entry["path"]
            for item in project.read_json(".literate/imports.json")["imports"]
            for entry in item["files"]
        }
        self.assertIn(overlay, recorded)
        self.assert_committed_clean(project.root)

    def test_monorepo_subproject_below_git_toplevel(self):
        project = self.project("monorepo")
        outer = self.work / "monorepo"
        self.assert_legacy_root(project)
        self.assertEqual(project.root, outer / "services/app")
        self.assertEqual(project.git_toplevel, outer.resolve())
        self.assertEqual(project.git_before, (".git",))
        self.assertEqual(self.env.git_directories(outer), (".git",))
        self.assertTrue((outer / "services/other/main.py").is_file())
        self.assert_committed_clean(outer)

    def test_converted_subproject_below_git_toplevel(self):
        project = self.project("converted-subproject")
        outer = self.work / "converted-subproject"
        self.assert_legacy_root(project)
        self.assert_converted(project)
        self.assertEqual(project.git_toplevel, outer.resolve())
        self.assertEqual(project.git_before, (".git",))
        self.assertEqual(self.env.git_directories(outer), (".git",))
        self.assertTrue((outer / "services/other/main.py").is_file())
        self.assert_committed_clean(outer)

    def test_large_application_tree_exceeds_legacy_observer_bounds(self):
        project = self.project("large")
        self.assert_legacy_root(project)
        application = project.root / "application"
        files = [path for path in application.rglob("*") if path.is_file()]
        self.assertGreater(len(files), 8192)
        self.assertGreater(sum(path.stat().st_size for path in files), 64 * 1024**2)
        tracked = self.git(project.root, "ls-files", "application").splitlines()
        self.assertEqual(len(tracked), len(files))
        self.assert_committed_clean(project.root)

    def test_recorded_evidence_summary(self):
        summary = {}
        for name, project in sorted(self.projects.items()):
            if isinstance(project, legacy.Refusal):
                summary[name] = {"refused": project.error}
                continue
            selection = project.read_json(".literate/repository-parent.json")
            summary[name] = {
                "shape": project.shape,
                "converted": (
                    project.root / ".literate/conversion-authority.json"
                ).is_file(),
                "parents": [p["repository_url"] for p in selection["parents"]],
                "git_toplevel": None
                if project.git_toplevel is None
                else project.git_toplevel.relative_to(self.work).as_posix(),
                "implementation_directory": (project.lift_shift or {}).get(
                    "implementation_directory"
                ),
            }
        print(
            "\nlegacy-1.3.1-fixture-evidence "
            + json.dumps(summary, sort_keys=True).replace(str(self.work), "<work>")
        )
        self.assertFalse(
            [n for n, p in self.projects.items() if isinstance(p, legacy.Refusal)]
        )


if __name__ == "__main__":
    unittest.main()

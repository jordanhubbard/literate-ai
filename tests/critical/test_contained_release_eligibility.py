"""Contained release eligibility on real initializer output; no release jobs."""

import io
import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from literate_ai import project_releases as release
from literate_ai.adapters.conversion_authority import (
    FilesystemConversionAuthorityStore,
)
from literate_ai.adapters.project_initialization import initialize_project
from literate_ai.cli import main
from literate_ai.contracts import (
    ContentIdentity,
    RepositoryParentSelection,
    canonical_json_bytes,
)

BASELINE = "litai/.literate/initialization-baseline.json"
ORIGIN = "litai/.literate/initialization-origin.json"
CONVERSION = "litai/.literate/conversion-authority.json"
MANIFEST = "litai/literate.project.json"
ACTOR = "eligibility-release-engineer"


def _git(root, *arguments):
    subprocess.run(
        (
            "git",
            "-c",
            "user.email=eligibility@example.invalid",
            "-c",
            "user.name=Eligibility",
            *arguments,
        ),
        cwd=root,
        check=True,
        capture_output=True,
    )


def _initialize(target, *, convert=False):
    initialize_project(
        target,
        parent_selection=RepositoryParentSelection.root(),
        bootstrap_tools=False,
        source_intelligence_provider="none",
        convert=convert,
    )


class ContainedReleaseEligibilityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        directory = tempfile.TemporaryDirectory()
        cls.addClassCleanup(directory.cleanup)
        cls.template = Path(directory.name).resolve() / "template"
        _initialize(cls.template)

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.base = Path(directory.name).resolve()
        self.project = self.base / "project"
        shutil.copytree(self.template, self.project, symlinks=True)

    def read(self, relative):
        return json.loads((self.project / relative).read_text(encoding="utf-8"))

    def rewrite(self, relative, change):
        value = self.read(relative)
        change(value)
        (self.project / relative).write_bytes(canonical_json_bytes(value) + b"\n")

    def relocate_baseline_rows(self, moves):
        def change(value):
            for row in value["files"]:
                row["path"] = moves.get(row["path"], row["path"])
            value["files"].sort(key=lambda row: row["path"])

        self.rewrite(BASELINE, change)

    def assert_refused(self, code):
        manifest = self.project / MANIFEST
        before = manifest.read_bytes() if manifest.is_file() else None
        with self.assertRaises(release.ProjectReleaseError) as caught:
            release._project_root(self.project)
        self.assertEqual(caught.exception.code, code)
        if before is not None:
            self.assertEqual(manifest.read_bytes(), before)

    def evidence(self):
        return ContentIdentity.from_dict(self.read(BASELINE)["origin_identity"])

    # Admitted

    def test_new_contained_creation_selects_its_release_policy(self):
        # ADR 0071: init produces the contained layout and release policy
        # discovery follows it. The baseline records that contained creation.
        self.assertIsNone(
            FilesystemConversionAuthorityStore(self.project).load_optional()
        )
        recorded = {row["path"] for row in self.read(BASELINE)["files"]}
        self.assertIn(MANIFEST, recorded)
        for selected in (self.project, self.project / "litai"):
            self.assertEqual(release._project_root(selected), self.project)

    def test_matching_conversion_authority_remains_eligible(self):
        FilesystemConversionAuthorityStore(self.project).initialize(
            project_id=self.read(MANIFEST)["project_id"],
            evidence_identity=self.evidence(),
        )
        self.assertEqual(release._project_root(self.project), self.project)

    def test_public_cli_declares_pre_release_on_new_contained_project(self):
        (self.project / "README.md").write_text(
            f"# Eligibility\n\n## Release Engineers\n\n- `{ACTOR}`\n",
            encoding="utf-8",
        )
        _git(self.project, "init", "-q", "-b", "main")
        _git(self.project, "add", ".")
        _git(self.project, "commit", "-q", "-m", "Initialize")
        output, errors = io.StringIO(), io.StringIO()
        environment = {
            "PATH": os.environ.get("PATH", ""),
            "HOME": str(self.base),
            "LITAI_NO_SELF_UPDATE": "1",
        }
        previous = Path.cwd()
        try:
            os.chdir(self.project)
            with patch.dict(os.environ, environment, clear=True):
                status = main(
                    [
                        "--json",
                        "release",
                        "state",
                        "set",
                        "--mode",
                        "pre-release",
                        "--pre-release-version",
                        "0.1",
                        "--actor",
                        ACTOR,
                    ],
                    stdout=output,
                    stderr=errors,
                )
        finally:
            os.chdir(previous)
        self.assertEqual(status, 0, output.getvalue() + errors.getvalue())
        self.assertEqual(
            json.loads(output.getvalue())["result"]["main_state"], "pre-release"
        )
        policy = self.read(MANIFEST)["repository_policy"]
        self.assertEqual(
            (policy["main_state"], policy["pre_release_version"]),
            ("pre-release", "0.1"),
        )
        self.assertFalse((self.project / "literate.project.json").exists())

    # Refused: absence of conversion authority is not a positive signal

    def test_moved_generated_project_without_conversion_authority_refuses(self):
        # Layout migration moves the manifest and origin under litai/ without
        # rewriting initialization history, which keeps their root coordinates.
        self.relocate_baseline_rows(
            {
                MANIFEST: "literate.project.json",
                ORIGIN: ".literate/initialization-origin.json",
            }
        )
        self.assert_refused("release.contained_profile_unavailable")

    def test_partially_relocated_history_still_refuses(self):
        self.relocate_baseline_rows({ORIGIN: ".literate/initialization-origin.json"})
        self.assert_refused("release.contained_profile_unavailable")

    def test_conversion_output_without_conversion_authority_refuses(self):
        # A converted baseline records lift-and-shift output at either coordinate.
        original = (self.project / BASELINE).read_bytes()
        for recorded in (
            "litai/.literate/legacy-lift-shift.json",
            ".literate/harness-inventory.json",
            "litai/litai.harness.mk",
        ):
            with self.subTest(recorded=recorded):

                def add(value, recorded=recorded):
                    value["files"].append({**value["files"][0], "path": recorded})
                    value["files"].sort(key=lambda row: row["path"])

                self.rewrite(BASELINE, add)
                self.assert_refused("release.contained_profile_unavailable")
                (self.project / BASELINE).write_bytes(original)

    def test_conversion_authority_must_name_this_project(self):
        FilesystemConversionAuthorityStore(self.project).initialize(
            project_id="another-project", evidence_identity=self.evidence()
        )
        self.assert_refused("release.contained_profile_unavailable")

    # Refused: unavailable or unsafe authority

    def test_native_profile_refuses_before_reading_origin(self):
        self.rewrite(BASELINE, lambda value: value.update(profile="native"))
        (self.project / ORIGIN).unlink()
        self.assert_refused("release.native_profile_unsupported")

    def test_baseline_and_origin_records_must_agree(self):
        self.rewrite(ORIGIN, lambda value: value.update(git_revision="0" * 40))
        self.assert_refused("release.contained_profile_unavailable")

    def test_missing_origin_refuses(self):
        (self.project / ORIGIN).unlink()
        self.assert_refused("release.contained_profile_unavailable")

    def test_missing_baseline_refuses(self):
        (self.project / BASELINE).unlink()
        self.assert_refused("release.contained_profile_unavailable")

    def test_corrupt_conversion_authority_refuses(self):
        for content in (b"", b"{not json\n", b'{"schema": "other"}\n'):
            with self.subTest(content=content):
                (self.project / CONVERSION).write_bytes(content)
                self.assert_refused("release.contained_profile_unavailable")

    @unittest.skipUnless(os.name == "posix", "POSIX symlink control")
    def test_symlinked_conversion_authority_refuses(self):
        FilesystemConversionAuthorityStore(self.project).initialize(
            project_id=self.read(MANIFEST)["project_id"],
            evidence_identity=self.evidence(),
        )
        external = self.base / "conversion.json"
        shutil.move(self.project / CONVERSION, external)
        (self.project / CONVERSION).symlink_to(external)
        self.assert_refused("release.contained_profile_unavailable")

    @unittest.skipUnless(os.name == "posix", "POSIX symlink control")
    def test_symlinked_origin_refuses(self):
        external = self.base / "origin.json"
        shutil.move(self.project / ORIGIN, external)
        (self.project / ORIGIN).symlink_to(external)
        self.assert_refused("release.contained_profile_unavailable")

    @unittest.skipUnless(os.name == "posix", "POSIX symlink control")
    def test_symlinked_framework_directory_refuses(self):
        external = self.base / "external-litai"
        shutil.move(self.project / "litai", external)
        (self.project / "litai").symlink_to(external, target_is_directory=True)
        with self.assertRaises(release.ProjectReleaseError) as caught:
            release._project_root(self.project)
        self.assertIn(
            caught.exception.code,
            {"release.project_unavailable", "release.project_not_found"},
        )

    def test_missing_contained_release_policy_refuses(self):
        (self.project / "litai/literate.release.json").unlink()
        self.assert_refused("release.policy_unavailable")


@unittest.skipUnless(
    os.name == "posix" and shutil.which("make") and shutil.which("git"),
    "actual conversion",
)
class ConvertedContainedReleaseEligibilityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        directory = tempfile.TemporaryDirectory()
        cls.addClassCleanup(directory.cleanup)
        cls.template = Path(directory.name).resolve() / "converted"
        cls.template.mkdir()
        (cls.template / "Makefile").write_text(
            "all:\n\t@echo ok\ntest:\n\t@echo ok\n", encoding="utf-8"
        )
        (cls.template / "main.c").write_text(
            "int main(void) { return 0; }\n", encoding="utf-8"
        )
        _git(cls.template, "init", "-q", "-b", "main")
        _git(cls.template, "add", ".")
        _git(cls.template, "commit", "-q", "-m", "Native project")
        _initialize(cls.template, convert=True)

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.project = Path(directory.name).resolve() / "converted"
        shutil.copytree(self.template, self.project, symlinks=True)

    def test_converted_project_with_its_authority_is_eligible(self):
        self.assertIsNotNone(
            FilesystemConversionAuthorityStore(self.project).load_optional()
        )
        self.assertEqual(release._project_root(self.project), self.project)

    def test_deleting_conversion_authority_does_not_make_a_fresh_init(self):
        (self.project / CONVERSION).unlink()
        manifest = (self.project / MANIFEST).read_bytes()
        with self.assertRaises(release.ProjectReleaseError) as caught:
            release._project_root(self.project)
        self.assertEqual(caught.exception.code, "release.contained_profile_unavailable")
        self.assertEqual((self.project / MANIFEST).read_bytes(), manifest)


if __name__ == "__main__":
    unittest.main()

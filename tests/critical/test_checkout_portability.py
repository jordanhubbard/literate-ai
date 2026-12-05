"""Exercise checkout path policy from the Git-visible file census."""

import os
import subprocess
import tempfile
import unittest
from pathlib import Path

from scripts.check_checkout_portability import checkout_path_blockers


class CheckoutPortabilityTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.git("init", "--quiet")

    def git(self, *args):
        subprocess.run(("git", "-C", self.root, *args), check=True, capture_output=True)

    def write(self, path):
        file = self.root / path
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_text("fixture\n", encoding="utf-8")

    def test_valid_checkout_ignores_excluded_outputs_and_deleted_paths(self):
        (self.root / ".gitignore").write_text("ignored/\n", encoding="utf-8")
        self.write("First/file.md")
        self.write("first/obsolete.md")
        self.write("ignored/FIRST/file.md")
        self.git("add", "--", "First/file.md", "first/obsolete.md")
        (self.root / "first/obsolete.md").unlink()
        self.assertEqual(checkout_path_blockers(self.root), [])

    @unittest.skipIf(
        os.name == "nt", "adverse names require a permissive host filesystem"
    )
    def test_reserved_names_are_reported(self):
        self.write("manual/COM1.md")
        self.write("manual/trailing.")
        blockers = {
            row["path"]: row["reason"] for row in checkout_path_blockers(self.root)
        }
        self.assertEqual(blockers["manual/COM1.md"], "reserved device name")
        self.assertEqual(blockers["manual/trailing."], "trailing dot or space")

    def test_case_aliases_in_implicit_directories_are_reported(self):
        self.write("Guide/intro.md")
        if (self.root / "guide").exists():
            self.skipTest(
                "a case-sensitive checkout is needed to create both directories"
            )
        self.write("guide/related.md")
        blockers = checkout_path_blockers(self.root)
        self.assertEqual([row["path"] for row in blockers], ["guide"])
        self.assertIn("case or normalization alias", blockers[0]["reason"])

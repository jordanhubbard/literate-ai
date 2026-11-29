"""Source controls for the installed cache continuation and SSH harnesses."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from scripts import installed_cache_ssh_materialization as ssh_harness
from scripts import wheel_smoke

ROOT = Path(__file__).resolve().parents[2]


class CacheContinuationGateTests(unittest.TestCase):
    def test_make_on_any_host_selects_the_installed_continuation(self):
        for found in ({"make"}, {"gmake"}):
            with self.subTest(found=found):
                self.assertIsNone(
                    wheel_smoke.cache_continuation_gap(
                        required=True,
                        which=lambda name, found=found: (
                            f"/bin/{name}" if name in found else None
                        ),
                    )
                )

    def test_missing_make_is_reported_or_refused_when_required(self):
        gap = wheel_smoke.cache_continuation_gap(required=False, which=lambda _: None)
        self.assertIsNotNone(gap)
        self.assertFalse(gap["qualified"])
        self.assertIn("GNU Make", gap["reason"])
        with self.assertRaisesRegex(RuntimeError, "GNU Make is unavailable"):
            wheel_smoke.cache_continuation_gap(required=True, which=lambda _: None)

    def test_windows_cells_require_make_and_the_continuation(self):
        workflow = (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
        gates = workflow[
            workflow.index("# windows-gates") : workflow.index("# windows-tests")
        ]
        self.assertIn('Install-WhenMissing "make.exe" "make"', gates)
        self.assertIn('@{ Command = "make.exe"', gates)
        self.assertIn(
            "python scripts/wheel_smoke.py --require-cache-continuation", gates
        )
        gate = (ROOT / "scripts/windows_release_gate.py").read_text(encoding="utf-8")
        self.assertIn('"--require-cache-continuation"', gate)
        template = json.loads(
            (ROOT / "literate.worker-template.json").read_text(encoding="utf-8")
        )
        names = {
            item["name"] if isinstance(item, dict) else item
            for item in template["platforms"]["windows"]["commands"]
        }
        self.assertIn("make", names)

    def test_continuation_registers_every_target_and_component_scenario(self):
        source = (ROOT / "scripts/installed_cache_continuation_smoke.py").read_text(
            encoding="utf-8"
        )
        for name in (
            '"default": (scenario, False)',
            '"project-relative": (scenario, True)',
            '"multi-component-default": (multi_component_scenario, False)',
            '"multi-component-project-relative": (multi_component_scenario, True)',
        ):
            self.assertIn(name, source)


class SshMaterializationOwnershipTests(unittest.TestCase):
    def test_owned_directory_is_one_prefixed_child_of_the_workspace(self):
        self.assertEqual(
            ssh_harness.remote_owned_path("~/literate-ai/", "litai-cache-ssh-abc"),
            "~/literate-ai/litai-cache-ssh-abc",
        )
        for name in ("other", "litai-cache-ssh-a/b", ".."):
            with (
                self.subTest(name=name),
                self.assertRaises(ssh_harness.OwnershipRefusal),
            ):
                ssh_harness.remote_owned_path("~/literate-ai", name)

    def test_glibc_worker_selects_an_exact_manylinux_closure(self):
        self.assertEqual(
            ssh_harness.wheelhouse_target(
                {
                    "version": "3.14",
                    "implementation": "cpython",
                    "platform": "linux-x86_64",
                    "machine": "x86_64",
                    "libc": ["glibc", "2.43"],
                }
            ),
            {
                "platform": "manylinux_2_43_x86_64",
                "python_version": "3.14",
                "implementation": "cp",
                "abi": "cp314",
            },
        )
        with self.assertRaisesRegex(RuntimeError, "glibc"):
            ssh_harness.wheelhouse_target(
                {
                    "version": "3.14",
                    "implementation": "cpython",
                    "platform": "linux-x86_64",
                    "machine": "x86_64",
                    "libc": ["", ""],
                }
            )


@unittest.skipUnless(
    os.name == "posix" and shutil.which("sh"), "ownership commands are POSIX shell"
)
class SshOwnershipCommandTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.workspace = self.root / "workspace"
        self.owned = self.workspace / "litai-cache-ssh-0123456789ab"

    def sh(self, command):
        return subprocess.run(
            ("sh", "-c", command), capture_output=True, text=True, check=False
        )

    def test_claim_refuses_a_missing_workspace_without_creating_it(self):
        completed = self.sh(
            ssh_harness.claim_command(str(self.workspace), str(self.owned), "t")
        )
        self.assertEqual(completed.returncode, 3, completed.stderr)
        self.assertFalse(self.workspace.exists())

    def test_claim_refuses_existing_content_and_leaves_it_unchanged(self):
        self.owned.mkdir(parents=True)
        (self.owned / "foreign.txt").write_text("foreign")
        completed = self.sh(
            ssh_harness.claim_command(str(self.workspace), str(self.owned), "t")
        )
        self.assertEqual(completed.returncode, 4, completed.stderr)
        self.assertEqual((self.owned / "foreign.txt").read_text(), "foreign")
        self.assertFalse((self.owned / ".litai-harness-owner").exists())

    def test_release_removes_only_the_directory_carrying_this_token(self):
        self.workspace.mkdir()
        sibling = self.workspace / "foreign"
        sibling.mkdir()
        claimed = self.sh(
            ssh_harness.claim_command(str(self.workspace), str(self.owned), "token")
        )
        self.assertEqual(claimed.returncode, 0, claimed.stderr)
        self.assertEqual(Path(claimed.stdout.strip()), self.owned.resolve())
        (self.owned / "runtime").mkdir()
        refused = self.sh(ssh_harness.release_command(str(self.owned), "other"))
        self.assertEqual(refused.returncode, 5)
        self.assertTrue(self.owned.is_dir())
        released = self.sh(ssh_harness.release_command(str(self.owned), "token"))
        self.assertEqual(released.returncode, 0, released.stderr)
        self.assertFalse(self.owned.exists())
        self.assertTrue(sibling.is_dir())


if __name__ == "__main__":
    unittest.main()

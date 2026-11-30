"""Rendered initialized and native-adopted projects carry the batch policy."""

from __future__ import annotations

import io
import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from literate_ai.adapters import native_project_bootstrap, project_initialization
from literate_ai.adapters import project_updates as _project_updates  # noqa: F401
from literate_ai.adapters.project_initialization import initialize_project
from literate_ai.application.project_guidance import project_guidance
from literate_ai.cli.dispatch import main
from literate_ai.contracts import RepositoryParentSelection
from tests.support.native_repository import NativeRepositoryFixture

_POSTURE = Path("skills/agent/develop-in-production-workflow")
_DEV = (_POSTURE / "staging/dev/SKILL.md").as_posix()
_SECTION = "## Implementation batches"
_CUSTOM = "\nCustom project rule: keep this line.\n"


def _without_section(text: str, end: str) -> str:
    """Model an earlier release whose template predates the batch section."""
    start = text.index(_SECTION)
    return text[:start] + text[text.index(end, start) :]


def _update(root: Path, *options: str) -> dict:
    stdout, stderr = io.StringIO(), io.StringIO()
    with patch.dict(os.environ, {"LITAI_NO_SELF_UPDATE": "1"}):
        status = main(
            ["--json", "update", str(root), *options], stdout=stdout, stderr=stderr
        )
    if status != 0:
        raise AssertionError(stdout.getvalue() + stderr.getvalue())
    return json.loads(stdout.getvalue())["result"]


# Each batch record field and boundary the dev/staging skills must project.
_DEV_RECORD = (
    "**Scope:** a bounded, agreed scope and its dependency order",
    "**Ownership:** one owner per file within the batch",
    "**Exit:** implementation complete for the whole batch scope",
    "**Defects:** one consolidated list of findings",
    "**Identities:** freeze the candidate's source and artifact identities before\n"
    "  qualification",
    "record qualification against them only after its checks\n  pass",
    "**Results:** per independent planned check or cell",
    "Fail-fast\n  commands stay fail-fast",
    "Repair a defect immediately only when it blocks implementing",
)
_STAGING = (
    "one coordinated repair wave",
    "broad native,\n   platform and installed checks once",
    "every failure and every prerequisite that did not run",
    "Do not start repairs\n   on the first independent failure",
    "next consolidated\n   defect list",
    "This is not a promise of one pass.",
    "Batching never weakens quality, authorization, deadlines, coverage",
    "published state is never batched",
)
_PRODUCTION = (
    "published state never batched or force-pushed",
    "## Published state stays unbatched",
    "never relax, defer or combine a published-state gate",
)
_NATIVE_POLICY = (
    "## Implementation batches",
    "one owner per file and an implementation-complete exit",
    "one consolidated defect list and repair it in one coordinated wave",
    "Freeze the repaired candidate's source and artifact identities before",
    "record qualification against those identities only after the checks pass",
    "broad native, platform and installed checks once",
    "each prerequisite that did not run",
    "its own fail-fast, deadline and dependency rules",
    "this is not a promise of one pass",
    "Batching never weakens quality, authorization, deadlines or coverage.",
    "individually gated and is never batched",
)


class BatchPolicyPropagationTests(unittest.TestCase):
    def assert_contains(self, text: str, expected: tuple[str, ...]) -> None:
        for fragment in expected:
            with self.subTest(fragment=fragment):
                self.assertIn(fragment, text)

    def test_initialized_project_renders_batch_and_unbatched_published_state(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "derived"
            initialize_project(
                target,
                source_intelligence_provider="none",
                empty=True,
                bootstrap_tools=False,
                parent_selection=RepositoryParentSelection.root(),
            )
            skills = target / "litai" / _POSTURE
            self.assert_contains(
                (skills / "staging/dev/SKILL.md").read_text(encoding="utf-8"),
                _DEV_RECORD,
            )
            self.assert_contains(
                (skills / "staging/SKILL.md").read_text(encoding="utf-8"), _STAGING
            )
            self.assert_contains(
                (skills / "SKILL.md").read_text(encoding="utf-8"), _PRODUCTION
            )
            self.assertNotIn(
                "nothing batched", (skills / "SKILL.md").read_text(encoding="utf-8")
            )
            self.assertIn(
                "Batch implementation ahead of one coordinated repair wave",
                (target / "litai/SKILL.md").read_text(encoding="utf-8"),
            )
            self.assert_guidance(target)

    def test_native_adoption_renders_batch_policy_and_guidance(self) -> None:
        fixture = NativeRepositoryFixture()
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        root = fixture.root
        plan = fixture.cli("onboard", "adopt", root)["result"]
        fixture.cli(
            "onboard",
            "adopt",
            root,
            "--apply",
            "--acknowledge",
            "--expect-plan",
            plan["plan_identity"],
        )
        fixture.assert_original()
        entry = (root / "litai/SKILL.md").read_text(encoding="utf-8")
        self.assertIn("Batch implementation ahead of one coordinated repair", entry)
        self.assertIn("published state stays individually gated and unbatched", entry)
        self.assertIn("build commands and CI in their existing locations", entry)
        self.assert_contains(
            (root / "litai/docs/adoption.md").read_text(encoding="utf-8"),
            _NATIVE_POLICY,
        )
        self.assert_guidance(root)

    def test_update_merges_policy_into_existing_initialized_project(self) -> None:
        current = project_initialization._template_text

        def earlier(relative: str) -> str:
            text = current(relative)
            if relative == _DEV:
                text = _without_section(text, "This project's")
            return text

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "existing"
            # project_updates is imported above, so its upstream reader stays current.
            with patch.object(project_initialization, "_template_text", earlier):
                initialize_project(
                    root,
                    source_intelligence_provider="none",
                    empty=True,
                    bootstrap_tools=False,
                    parent_selection=RepositoryParentSelection.root(),
                )
            skill = root / "litai" / _DEV
            self.assertNotIn(_SECTION, skill.read_text(encoding="utf-8"))
            skill.write_text(
                skill.read_text(encoding="utf-8") + _CUSTOM, encoding="utf-8"
            )
            identity = ("-c", "user.name=Fixture", "-c", "user.email=f@example.test")
            for args in (
                ("init", "-q"),
                ("add", "."),
                (*identity, "commit", "-qm", "x"),
            ):
                subprocess.run(
                    ("git", "-C", str(root), *args), check=True, capture_output=True
                )
            planned = {
                item["path"]: item["classification"]
                for item in _update(root)["framework"]["files"]
            }
            self.assertEqual(planned[f"litai/{_DEV}"], "mergeable")
            applied = _update(root, "--apply")["application"]
            self.assertIn(f"litai/{_DEV}", applied["merged"])
            text = skill.read_text(encoding="utf-8")
            self.assert_contains(text, _DEV_RECORD)
            self.assertIn(_CUSTOM.strip(), text)

    def test_update_merges_policy_into_existing_native_adoption(self) -> None:
        current = native_project_bootstrap.native_template_files()
        earlier = dict(current)
        earlier["litai/docs/adoption.md"] = _without_section(
            current["litai/docs/adoption.md"].decode("utf-8"), "Read ["
        ).encode("utf-8")
        templates = {"value": earlier}
        fixture = NativeRepositoryFixture()
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        root = fixture.root
        with (
            patch.object(
                native_project_bootstrap,
                "native_template_files",
                side_effect=lambda: dict(templates["value"]),
            ),
            patch.dict(os.environ, {"LITAI_NO_SELF_UPDATE": "1"}),
        ):
            stdout = io.StringIO()
            self.assertEqual(
                main(
                    ["--json", "onboard", "adopt", str(root)],
                    stdout=stdout,
                    stderr=io.StringIO(),
                ),
                0,
            )
            plan = json.loads(stdout.getvalue())["result"]["plan_identity"]
            stdout = io.StringIO()
            status = main(
                [
                    "--json",
                    "onboard",
                    "adopt",
                    str(root),
                    "--apply",
                    "--acknowledge",
                    "--expect-plan",
                    plan,
                ],
                stdout=stdout,
                stderr=io.StringIO(),
            )
            self.assertEqual(status, 0, stdout.getvalue())
            policy = root / "litai/docs/adoption.md"
            self.assertNotIn(_SECTION, policy.read_text(encoding="utf-8"))
            policy.write_text(
                policy.read_text(encoding="utf-8") + _CUSTOM, encoding="utf-8"
            )
            templates["value"] = current
            applied = _update(root, "--apply")["application"]
        self.assertIn("litai/docs/adoption.md", applied["merged"])
        text = policy.read_text(encoding="utf-8")
        self.assert_contains(text, _NATIVE_POLICY)
        self.assertIn(_CUSTOM.strip(), text)
        self.assertEqual(
            (root / "AGENTS.md").read_bytes(),
            b"Custom project instructions: preserve this file.\n",
        )
        fixture.assert_original()

    def assert_guidance(self, root: Path) -> None:
        requirements = {
            item["id"]: item["text"]
            for item in project_guidance(root, operation="develop")["requirements"]
        }
        self.assert_contains(
            requirements["implementation-batch"],
            (
                "one owner per file and an implementation-complete exit",
                "one consolidated defect list for one coordinated repair wave",
                "aggregate every independent check's result, failure and "
                "not-run prerequisite",
                "own fail-fast, deadline and dependency rules",
            ),
        )
        self.assertIn(
            "never batch published state", requirements["published-state-unbatched"]
        )


if __name__ == "__main__":
    unittest.main()

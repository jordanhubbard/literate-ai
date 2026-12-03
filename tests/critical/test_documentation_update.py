"""Fail-closed documentation reconciliation tests."""

from __future__ import annotations

import argparse
import hashlib
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from literate_ai.adapters.documentation_update import (
    DocumentationUpdateError,
    apply_documentation_update,
    plan_documentation_update,
)
from literate_ai.application.cli_commands import TOP_LEVEL_COMMANDS
from literate_ai.projects import load_project


class ScriptedTaskRunner:
    def __init__(self, response: dict[str, object]) -> None:
        self.response = response
        self.prompt = ""

    def run_json_task(self, prompt: str, *, model: str | None = None):
        self.prompt = prompt
        return SimpleNamespace(
            response=self.response,
            request_identity="sha256:" + "1" * 64,
            response_identity="sha256:" + "2" * 64,
            selection_identity="sha256:" + "3" * 64,
            tool_binding_identity="sha256:" + "4" * 64,
        )


def identity(content: bytes) -> str:
    return "sha256:" + hashlib.sha256(content).hexdigest()


class DocumentationUpdateTests(unittest.TestCase):
    def project(self, root: Path):
        # macOS temporary roots traverse the /var -> /private/var redirect.
        root = root.resolve()
        (root / "docs").mkdir()
        (root / "docs" / "guide.md").write_text("# Old guide\n", encoding="utf-8")
        (root / "literate.project.json").write_text(
            """{
  "schema": "urn:literate-ai:schema:v2:project-definition",
  "project_id": "documentation-test",
  "version": "0.1.0",
  "profile": "canonical",
  "component_roots": ["components"],
  "flavor_roots": ["flavors"],
  "skill_roots": ["skills"],
  "workflow_roots": ["workflows"],
  "routing_roots": ["routing"],
  "documentation_roots": ["docs"],
  "agent_skill": "SKILL.md",
  "source_intelligence": {
    "schema": "urn:literate-ai:schema:v1:project-source-intelligence-policy",
    "provider_id": "none",
    "command": null,
    "minimum_version": null,
    "artifact_path": null,
    "stages": {
      "project-maintenance": "off",
      "source-generation": "off",
      "cache-consumption": "off",
      "source-to-specification": "off",
      "repository-source-admission": "off",
      "structural-review": "off"
    },
    "artifact_publication": "metadata-only"
  }
}
""",
            encoding="utf-8",
        )
        for directory in ("components", "flavors", "skills", "workflows", "routing"):
            (root / directory).mkdir()
        (root / "SKILL.md").write_text("# Agent\n", encoding="utf-8")
        return load_project(root)

    def proposal(self, path: str, before: bytes, content: str):
        return {
            "schema": "literate-ai/documentation-update-proposal@1",
            "changes": [
                {
                    "path": path,
                    "base_identity": identity(before),
                    "reasons": ["The guide is stale."],
                    "content": content,
                }
            ],
        }

    def document_plan(self, content, *, review=None):
        with tempfile.TemporaryDirectory() as directory:
            project = self.project(Path(directory))
            (project.root / "docs" / "guide.md").write_text(content, encoding="utf-8")
            return plan_documentation_update(
                project,
                review={"state": "current"} if review is None else review,
                receipt_state="unconfigured",
            )

    def registered_commands(self):
        from literate_ai.cli.dispatch import _parser

        return next(
            action.choices
            for action in _parser()._actions
            if isinstance(action, argparse._SubParsersAction)
        )

    def test_shared_inventory_matches_actual_registered_commands(self):
        self.assertEqual(TOP_LEVEL_COMMANDS, frozenset(self.registered_commands()))

    def test_registered_command_examples_are_not_obsolete(self):
        plan = self.document_plan(
            "\n".join(f"`litai {name} --help`" for name in self.registered_commands())
        )
        self.assertEqual(plan["findings"], [])

    def test_global_option_and_release_label_examples_are_not_commands(self):
        plan = self.document_plan(
            "\n".join(
                f"`litai {example}`"
                for example in (
                    "--discover-mcps",
                    "--json verify",
                    "--debug trace.log build",
                    "--verbose",
                    "-v",
                    "--version",
                    "1.4.0",
                    "v1.4.0-rc.1",
                )
            )
        )
        self.assertEqual(plan["findings"], [])

    def test_unknown_command_remains_a_drift_candidate(self):
        plan = self.document_plan("`litai retired-command --help`\n")
        self.assertEqual(len(plan["findings"]), 1)
        finding = plan["findings"][0]
        self.assertEqual(finding["kind"], "command-drift")
        self.assertEqual(finding["evidence"], ["`litai retired-command --help`"])

    def test_current_commands_do_not_hide_or_record_a_stale_review(self):
        plan = self.document_plan(
            "`litai doctor`\n",
            review={
                "state": "stale",
                "document": "docs/guide.md",
                "expected_marker": "<!-- literate-ai:authority-reviewed sha256:"
                + "a" * 64
                + " -->",
            },
        )
        self.assertEqual(
            [finding["kind"] for finding in plan["findings"]],
            ["authority-review-stale"],
        )
        self.assertEqual(plan["marker"]["after"], "stale")
        self.assertIs(plan["marker"]["recorded"], False)

    def test_rolls_back_when_post_apply_validation_fails(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            project = self.project(Path(directory))
            guide = project.root / "docs" / "guide.md"
            runner = ScriptedTaskRunner(
                self.proposal("docs/guide.md", guide.read_bytes(), "# Broken guide\n")
            )

            def reject():
                raise ValueError("broken documentation graph")

            with self.assertRaisesRegex(DocumentationUpdateError, "could not validate"):
                apply_documentation_update(
                    project,
                    review={"state": "current", "document": "docs/guide.md"},
                    receipt_state="unconfigured",
                    authority={"project_id": "documentation-test"},
                    task_runner=runner,
                    validate_result=reject,
                )
            self.assertEqual(guide.read_text(encoding="utf-8"), "# Old guide\n")

    def test_cyclic_proposal_rejects_whole_batch_before_any_replace(self):
        from unittest.mock import patch

        with tempfile.TemporaryDirectory() as directory:
            project = self.project(Path(directory))
            queue = project.root / "docs/roadmap/active-work.md"
            queue.parent.mkdir()
            before = b"# Work\n\n### [ ] AAA-001 -- Work\n"
            queue.write_bytes(before)
            guide = project.root / "docs/guide.md"
            proposal = self.proposal(
                "docs/guide.md", guide.read_bytes(), "# New guide\n"
            )
            proposal["changes"].extend(
                self.proposal(
                    "docs/roadmap/active-work.md",
                    before,
                    before.decode() + "- **Completion prerequisites:** AAA-001\n",
                )["changes"]
            )
            with patch(
                "literate_ai.adapters.documentation_update._atomic_replace"
            ) as replace:
                with self.assertRaises(DocumentationUpdateError) as caught:
                    apply_documentation_update(
                        project,
                        review={"state": "current", "document": "docs/guide.md"},
                        receipt_state="unconfigured",
                        authority={"project_id": "documentation-test"},
                        task_runner=ScriptedTaskRunner(proposal),
                    )
            self.assertEqual(caught.exception.code, "roadmap.dependency_cycle")
            replace.assert_not_called()
            self.assertEqual(queue.read_bytes(), before)
            self.assertEqual(guide.read_text(), "# Old guide\n")

    def test_rejects_secret_bearing_document_before_model_egress(self) -> None:
        secrets = (
            "api_key = abcdefghijklmnopqrstuvwxyz\n",
            "Authorization: Bearer abcdefghijklmnopqrstuvwxyz\n",
            "OPENAI_API_KEY=abcdefghijklmnop\n",
            "Use sk-abcdefghijklmnopqrstuvwx for testing.\n",
        )
        for secret in secrets:
            with self.subTest(secret=secret), tempfile.TemporaryDirectory() as raw:
                project = self.project(Path(raw))
                guide = project.root / "docs" / "guide.md"
                guide.write_text(secret, encoding="utf-8")
                runner = ScriptedTaskRunner(
                    {
                        "schema": "literate-ai/documentation-update-proposal@1",
                        "changes": [],
                    }
                )
                with self.assertRaisesRegex(DocumentationUpdateError, "cannot be sent"):
                    apply_documentation_update(
                        project,
                        review={"state": "stale", "document": "docs/guide.md"},
                        receipt_state="unconfigured",
                        authority={"project_id": "documentation-test"},
                        task_runner=runner,
                    )
                self.assertEqual(runner.prompt, "")


if __name__ == "__main__":
    unittest.main()

"""`litai update` runs the layout stage first (PROJECT-LAYOUT-001 S9 wiring)."""

from __future__ import annotations

import argparse
import io
import json
import os
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from literate_ai.adapters import project_layout_update as composer
from literate_ai.adapters.project_scaffold_placement import ScaffoldLayout
from literate_ai.cli import main
from literate_ai.cli.project import _update_layout_stage
from tests.critical.test_update_layout_composer import census
from tests.support.fixtures_test_repository_initialization_e2e import initialize_root
from tests.support.legacy_131_projects import framework_self_authoring_checkout


def invoke(*arguments):
    """Run the public CLI with host-wide side effects stubbed out."""
    from contextlib import nullcontext

    output, errors = io.StringIO(), io.StringIO()
    with (
        patch("literate_ai.cli.dispatch.maybe_host_self_update", return_value=None),
        patch("literate_ai.cli.dispatch.ensure_user_mcp_catalog", return_value=None),
        patch(
            "literate_ai.cli.dispatch._run_operator_mcp_discovery", return_value=None
        ),
        patch(
            "literate_ai.cli.dispatch.PerformanceRecorder.span",
            side_effect=lambda *a, **k: nullcontext(),
        ),
    ):
        code = main(["--json", *arguments], stdout=output, stderr=errors)
    return code, json.loads(output.getvalue() or errors.getvalue())


def namespace(path, **values):
    defaults = dict(
        path=str(path),
        apply=False,
        acknowledge=False,
        expect_plan=None,
        recover=False,
        rewrite_reference=[],
        declare_application=[],
    )
    defaults.update(values)
    return argparse.Namespace(**defaults)


class UpdateLayoutCliTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temporary = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temporary.cleanup)
        base = Path(temporary.name).resolve()
        cls.legacy = base / "legacy"
        initialize_root(cls.legacy, _layout=ScaffoldLayout.LEGACY_ROOT_FIXTURE)
        cls.contained = base / "contained"
        initialize_root(cls.contained)

    def copy(self, template):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name).resolve() / "project"
        shutil.copytree(template, root)
        return root

    def test_self_authoring_checkout_keeps_todays_update_and_writes_nothing(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = framework_self_authoring_checkout(Path(temporary.name).resolve())
        before = census(root)
        self.assertIsNone(_update_layout_stage(namespace(root)))
        self.assertEqual(census(root), before)

    @unittest.skipUnless(os.name == "posix", "exclusive migration POSIX writers")
    def test_legacy_update_returns_the_combined_plan_without_writes(self):
        root = self.copy(self.legacy)
        before = census(root)
        code, packet = invoke("update", str(root))
        self.assertEqual(code, 1, packet)
        result = packet["result"]
        self.assertEqual(result["schema"], composer.UPDATE_SCHEMA)
        self.assertEqual(result["layout"]["state"], composer.LEGACY)
        self.assertFalse(result["applicable"])
        self.assertEqual(census(root), before)
        code, packet = invoke("update", str(root / "docs"))
        self.assertEqual(packet["result"], result)

    @unittest.skipUnless(os.name == "posix", "exclusive migration POSIX writers")
    def test_legacy_apply_requires_acknowledged_identity(self):
        root = self.copy(self.legacy)
        code, packet = invoke("update", str(root), "--apply")
        self.assertEqual(code, 2)
        self.assertEqual(
            packet["error"]["code"], "project.layout.acknowledgement_required"
        )
        code, packet = invoke(
            "update",
            str(root),
            "--apply",
            "--acknowledge",
            "--expect-plan",
            "sha256:" + "0" * 64,
        )
        self.assertEqual(code, 2)
        self.assertIn(
            packet["error"]["code"],
            {"project.layout.plan_stale", "project.layout.plan_blocked"},
        )
        self.assertTrue((root / "literate.project.json").is_file())
        self.assertFalse((root / "litai").exists())

    def test_decision_on_a_non_blocker_is_refused(self):
        root = self.copy(self.legacy)
        code, packet = invoke("update", str(root), "--declare-application", "README.md")
        self.assertEqual(code, 2)
        self.assertEqual(
            packet["error"]["code"], "project.layout.decision_not_applicable"
        )

    def test_reparent_refuses_a_legacy_layout(self):
        root = self.copy(self.legacy)
        code, packet = invoke("reparent", "--project", str(root), "none")
        self.assertEqual(code, 2, packet)
        self.assertEqual(packet["error"]["code"], "project.layout.update_required")

    def test_contained_project_with_application_build_output_stays_contained(self):
        root = self.copy(self.contained)
        (root / "_build").mkdir()
        (root / "_build/index.html").write_text("<p>sphinx</p>\n")
        (root / "logs").mkdir()
        self.assertEqual(composer.detect_layout_state(root).state, composer.CONTAINED)
        self.assertIsNone(_update_layout_stage(namespace(root)))
        (root / "_build/.litai-cache-root.json").write_text("{}\n")
        state = composer.detect_layout_state(root)
        self.assertEqual(state.state, composer.PARTIAL)
        self.assertEqual(state.findings, ("_build",))


if __name__ == "__main__":
    unittest.main()

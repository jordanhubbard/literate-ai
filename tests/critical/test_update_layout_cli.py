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
from literate_ai.cli.errors import CliFailure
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

    def test_unbound_content_flags_are_refused_never_ignored(self):
        """Content FINDING: --follow/--allow-minor/--review-conflicts are not
        bound by the combined plan, so the layout stage refuses them typed
        before planning (no write, no silently ignored option)."""
        root = self.copy(self.legacy)
        before = census(root)
        code, packet = invoke("update", str(root), "--review-conflicts")
        self.assertNotEqual(code, 0, packet)
        self.assertEqual(
            packet["error"]["code"], "project.layout.update_option_unsupported"
        )
        for name in ("follow", "allow_minor", "review_conflicts"):
            with self.subTest(flag=name):
                with self.assertRaises(CliFailure) as raised:
                    _update_layout_stage(namespace(root, **{name: True}))
                self.assertEqual(
                    raised.exception.code, "project.layout.update_option_unsupported"
                )
        self.assertEqual(census(root), before)

    def test_combined_plan_binds_the_content_update_choices(self):
        """Codex 5f41174fc finding 2: one identity binds content choices."""
        root = self.copy(self.legacy)
        base = invoke("update", str(root))[1]["result"]["update_plan_identity"]
        code, packet = invoke("update", str(root), "--take-upstream", "skills/x.md")
        self.assertEqual(code, 1, packet)  # read-only combined plan, not refused
        chosen = packet["result"]["update_plan_identity"]
        self.assertNotEqual(chosen, base)
        self.assertEqual(
            packet["result"]["layout"]["content_decisions"]["take_upstream"],
            ["skills/x.md"],
        )
        again = invoke("update", str(root), "--take-upstream", "skills/x.md")[1]
        self.assertEqual(again["result"]["update_plan_identity"], chosen)
        identities = {base, chosen}
        for options in (
            ("--keep-local", "skills/x.md"),
            ("--adopt-added",),
            ("--follow-ref", "HEAD"),
            ("--unpin",),
            ("--allow-major",),
        ):
            with self.subTest(options=options):
                value = invoke("update", str(root), *options)[1]["result"]
                self.assertNotIn(value["update_plan_identity"], identities)
                identities.add(value["update_plan_identity"])
        reviews = root.parent / "reviews.json"
        reviews.write_text('{"conflict_reviews": []}\n')
        first = invoke("update", str(root), "--resolutions", str(reviews))[1]
        reviews.write_text('{"conflict_reviews": [1]}\n')
        second = invoke("update", str(root), "--resolutions", str(reviews))[1]
        self.assertNotEqual(
            first["result"]["update_plan_identity"],
            second["result"]["update_plan_identity"],
        )

    def test_apply_with_other_content_choices_is_stale(self):
        root = self.copy(self.legacy)
        planned = composer.plan_update_layout(
            root, content=composer.content_decisions(take_upstream=("a",))
        )
        with self.assertRaises(Exception) as raised:
            composer.apply_update_layout(
                root,
                planned["update_plan_identity"],
                content=composer.content_decisions(take_upstream=("b",)),
            )
        self.assertEqual(raised.exception.code, "project.layout.plan_stale")

    def test_contained_keeps_the_read_only_content_choice_contract(self):
        root = self.copy(self.contained)
        code, packet = invoke("update", str(root), "--take-upstream", "skills/x.md")
        self.assertEqual(code, 2, packet)
        self.assertEqual(
            packet["error"]["code"], "repository_update.resolution_requires_apply"
        )
        (root / "SKILL.md").write_text("# Unexpected root framework skill\n")
        state = composer.detect_layout_state(root)
        self.assertEqual(state.state, composer.PARTIAL)
        self.assertEqual(state.findings, ("SKILL.md",))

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

    def test_undecided_root_outputs_block_until_declared_application(self):
        """Codex lifecycle finding 4 (supersedes the earlier marker-only rule).

        An unmarked ``_build``/``logs`` at a contained root is UNDECIDED: it
        blocks unless the operator declares it application-owned. A cache
        root bearing this project's own cache-owner marker is framework
        clutter (partial); a foreign marker blocks even when declared.
        """
        from literate_ai.cache_directories import cache_root_ownership
        from literate_ai.contracts import canonical_json_bytes

        root = self.copy(self.contained)
        (root / "_build").mkdir()
        (root / "_build/index.html").write_text("<p>sphinx</p>\n")
        (root / "logs").mkdir()
        state = composer.detect_layout_state(root)
        self.assertEqual(state.state, composer.BLOCKED)
        self.assertEqual(state.reasons, ("project.layout.unknown_member",))
        self.assertEqual(state.unknown, ("_build", "logs"))
        with self.assertRaises(Exception) as raised:
            _update_layout_stage(namespace(root))
        self.assertEqual(raised.exception.code, "project.layout.unknown_member")
        declared = namespace(root, declare_application=["_build", "logs"])
        self.assertIsNone(_update_layout_stage(declared))
        with self.assertRaises(Exception) as raised:
            _update_layout_stage(
                namespace(root, declare_application=["_build", "logs", "src"])
            )
        self.assertEqual(
            raised.exception.code, "project.layout.decision_not_applicable"
        )
        from literate_ai.projects import ProjectConfigurationStore

        project_id = ProjectConfigurationStore(root).read().definition.project_id
        (root / "_build/.litai-cache-root.json").write_bytes(
            canonical_json_bytes(
                {
                    "schema": "literate-ai/cache-root@1",
                    "kind": "object",
                    "project_owner": f"project:{project_id}",
                }
            )
        )
        self.assertEqual(
            cache_root_ownership(root / "_build", project_root=root, kind="object"),
            "owned",
        )
        state = composer.detect_layout_state(root, declared=("logs",))
        self.assertEqual(state.state, composer.PARTIAL)
        self.assertEqual(state.findings, ("_build",))
        (root / "_build/.litai-cache-root.json").write_text("{}\n")
        state = composer.detect_layout_state(root, declared=("_build", "logs"))
        self.assertEqual(state.state, composer.BLOCKED)
        self.assertEqual(state.unknown, ("_build",))

    def test_native_profile_is_audited_before_it_is_reported(self):
        """A REAL native adoption (the onboard owner), asserted directly."""
        from tests.support.native_repository import NativeRepositoryFixture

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
        self.assertEqual(composer.detect_layout_state(root).state, composer.NATIVE)
        application_files = {
            "SKILL.md": b"# Application skill\n\nKeep the native commands.\n",
            "literate.release.json": b'{"application_release": true}\n',
            "scripts/bootstrap_litai.py": b"# Native application script.\n",
        }
        for name, content in application_files.items():
            path = root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(content)
        self.assertEqual(composer.detect_layout_state(root).state, composer.NATIVE)
        self.assertEqual(
            fixture.cli("update", root)["result"]["schema"],
            "literate-ai/native-project-update@1",
        )
        fixture.cli("update", root, "--apply")
        for name, content in application_files.items():
            self.assertEqual((root / name).read_bytes(), content)
        (root / "codegraph.db").write_bytes(b"")
        state = composer.detect_layout_state(root)
        self.assertEqual(state.state, composer.PARTIAL)
        self.assertEqual(state.findings, ("codegraph.db",))
        (root / ".literate.project.json.write.lock").write_bytes(b"")
        state = composer.detect_layout_state(root)
        self.assertEqual(state.state, composer.PARTIAL)
        self.assertEqual(
            state.findings, (".literate.project.json.write.lock", "codegraph.db")
        )

    def test_reparent_refuses_a_corrupt_envelope_without_mutation(self):
        """Codex 5f41174fc finding 1: typed layout failures are preserved."""
        from literate_ai.adapters.project_layout_migration import (
            _claim_container,
            layout_coordination,
        )
        from literate_ai.adapters.project_layout_update_envelope import (
            envelope_path,
            publish_envelope,
        )

        root = self.copy(self.legacy)
        coordination = layout_coordination(root)
        _claim_container(coordination)
        publish_envelope(
            coordination,
            {
                "pending_qualification": [],
                "project": str(root),
                "update_plan_identity": "x",
                "steps": [],
            },
        )
        (envelope_path(coordination) / "envelope.json").chmod(0o600)
        (envelope_path(coordination) / "envelope.json").write_text("{}")
        self.assertEqual(composer.detect_layout_state(root).state, composer.BLOCKED)
        before = census(root)
        code, packet = invoke("reparent", "--project", str(root), "none")
        self.assertEqual(code, 2, packet)
        self.assertEqual(packet["error"]["code"], "project.layout.recovery_conflict")
        code, packet = invoke("reparent", "--project", str(root), "none", "--apply")
        self.assertEqual(code, 2, packet)
        self.assertEqual(census(root), before)


if __name__ == "__main__":
    unittest.main()


class LayoutApplyCommandTests(unittest.TestCase):
    """Counter (Codex, content apply-command helper): the printed apply
    command, parsed again by the REAL parser from ANOTHER directory, selects
    the same explicit fetch deadlines and the same reviewed resolutions file
    as the original plan invocation. Helper scope with the real parser; no
    full update or network claim."""

    def setUp(self):
        self.base = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.base)
        self.root = self.base / "project"
        (self.root / "review").mkdir(parents=True)
        self.elsewhere = self.base / "elsewhere"
        self.elsewhere.mkdir()
        cwd = os.getcwd()
        self.addCleanup(os.chdir, cwd)

    def command(self, *arguments):
        import shlex

        from literate_ai.cli.dispatch import _parser
        from literate_ai.cli.project import _layout_apply_command

        os.chdir(self.root)
        args = _parser().parse_args(["update", ".", *arguments])
        identity = "sha256:" + "a" * 64
        words = shlex.split(_layout_apply_command(args, self.root, identity, None))
        self.assertEqual(words[:2], ["litai", "update"])
        os.chdir(self.elsewhere)
        return args, _parser().parse_args(words[1:])

    def test_explicit_fetch_deadlines_are_repeated(self):
        from literate_ai.cli.repository_fetch_deadlines import (
            repository_fetch_deadlines_from_args,
        )

        original, again = self.command(
            "--repository-fetch-total-seconds",
            "120",
            "--repository-fetch-no-progress-seconds",
            "60",
            "--repository-fetch-connect-seconds",
            "7",
        )
        self.assertEqual(
            (
                again.repository_fetch_total_seconds,
                again.repository_fetch_no_progress_seconds,
                again.repository_fetch_connect_seconds,
            ),
            (120, 60, 7),
        )
        selected = repository_fetch_deadlines_from_args(again)
        self.assertEqual(selected, repository_fetch_deadlines_from_args(original))
        self.assertNotEqual(
            selected,
            repository_fetch_deadlines_from_args(argparse.Namespace()),
            "the apply invocation must not fall back to the framework default",
        )

    def test_one_explicit_deadline_keeps_the_others_default(self):
        _original, again = self.command("--repository-fetch-connect-seconds", "7")
        self.assertEqual(again.repository_fetch_connect_seconds, 7)
        self.assertIsNone(again.repository_fetch_total_seconds)
        self.assertIsNone(again.repository_fetch_no_progress_seconds)

    def test_no_deadline_flags_when_none_were_given(self):
        _original, again = self.command()
        self.assertIsNone(again.repository_fetch_total_seconds)
        self.assertIsNone(again.repository_fetch_no_progress_seconds)
        self.assertIsNone(again.repository_fetch_connect_seconds)

    def test_relative_resolutions_become_absolute_against_the_invocation(self):
        reviewed = self.root / "review" / "resolutions.json"
        reviewed.write_bytes(b"{}\n")
        _original, again = self.command("--resolutions", "review/resolutions.json")
        self.assertTrue(os.path.isabs(again.resolutions), again.resolutions)
        self.assertEqual(Path(again.resolutions).resolve(), reviewed.resolve())
        # From another directory the coordinate is still the reviewed file.
        self.assertNotEqual(Path.cwd().resolve(), self.root.resolve())
        self.assertEqual(Path(again.resolutions).read_bytes(), b"{}\n")

    def test_bound_work_item_choices_are_repeated(self):
        _original, again = self.command(
            "--record-work-items", "--queue", "ops/queue.md"
        )
        self.assertTrue(again.record_work_items)
        self.assertEqual(again.queue, "ops/queue.md")

"""Roadmap mutation, import and gate-order regression contracts."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path, PurePosixPath, PureWindowsPath
from types import SimpleNamespace
from unittest.mock import patch

from literate_ai.adapters.project_update_work_items import (
    ProjectUpdateWorkItemError,
    record_work_items,
)
from literate_ai.adapters.roadmap_dependencies import require_project_roadmap_acyclic
from literate_ai.application import roadmap_dependencies as roadmap_application
from literate_ai.application.roadmap_dependencies import (
    RoadmapDependencyError,
    validate_project_roadmap,
    validate_roadmap_dependencies,
)
from literate_ai.application.roadmap_unit import posix_coordinate_unsafe
from literate_ai.application.roadmap_work import (
    RoadmapWorkError,
    RoadmapWorkRecord,
    close_work,
    record_work,
)
from literate_ai.cli.errors import CliFailure
from literate_ai.cli.work import work_from_args
from literate_ai.documentation import DocumentationError, validate_documentation_graph
from literate_ai.projects import ProjectConfigurationStore
from literate_ai.release_contributions import (
    ReleaseContributionsError,
    _roadmap_release_goals,
    require_release_contributions_ready,
)


def item(work_id, requires="none", target=None, state=" "):
    return (
        f"### [{state}] {work_id} — Work\n\n"
        + (f"- **Release target:** {target}\n" if target else "")
        + f"- **Completion prerequisites:** {requires}\n"
    )


class RoadmapDependencyTests(unittest.TestCase):
    def assert_cycle(self, content, expected, manifest=None):
        with self.assertRaises(RoadmapDependencyError) as caught:
            validate_roadmap_dependencies(content, manifest)
        self.assertEqual(caught.exception.code, "roadmap.dependency_cycle")
        self.assertIn(expected, caught.exception.message)

    def test_self_transitive_and_completed_cycles_have_actionable_paths(self):
        self.assert_cycle(item("AAA-001", "AAA-001"), "AAA-001 -> AAA-001")
        self.assert_cycle(
            item("AAA-001", "BBB-001", state="x")
            + item("BBB-001", "CCC-001", state="x")
            + item("CCC-001", "AAA-001", state="x"),
            "AAA-001 -> BBB-001 -> CCC-001 -> AAA-001",
        )

    def test_incident_exact_requirements_normalized_to_explicit_prerequisites(self):
        fixture = json.loads(
            (
                Path(__file__).parents[1] / "fixtures/roadmap-release-cycle-1.3.1.json"
            ).read_text(encoding="utf-8")
        )
        for case in fixture["cases"]:
            with self.subTest(goal=case["id"]):
                self.assert_cycle(
                    item(case["id"], case["modeled_prerequisite"], "1.3.1"),
                    case["cycle"],
                )

    def test_cross_release_cycle_includes_implicit_phase_edges(self):
        self.assert_cycle(
            item("AAA-001", "release:1.4.0:published", "1.3.1")
            + item("BBB-001", "release:1.3.1:verified", "1.4.0"),
            "AAA-001 -> release:1.4.0:published -> release:1.4.0:checked",
        )

    def test_manifest_membership_cannot_hide_implicit_cycle_by_omitting_target(self):
        manifest = {"releases": {"1.3.1": [{"id": "AAA-001"}]}}
        self.assert_cycle(
            item("AAA-001", "release:1.3.1:ready"),
            "AAA-001 -> release:1.3.1:ready -> AAA-001",
            manifest,
        )

    def test_valid_diamond_cross_release_and_separate_execution(self):
        content = (
            item("AAA-001", "BBB-001, CCC-001", "1.3.1")
            + item("BBB-001", "DDD-001")
            + item("CCC-001", "DDD-001")
            + item("DDD-001")
            + item("NEXT-001", "release:1.3.1:verified", "1.4.0")
            + item("EXEC-001", "release:1.4.0:synchronized")
        )
        validate_roadmap_dependencies(content)
        # A source qualification can precede readiness; `qualify_release` does
        # not require a prepared candidate. Do not invent an implicit cycle.
        validate_roadmap_dependencies(
            item("AAA-001", "release:1.3.1:qualified", "1.3.1")
        )

    def test_invalid_typed_references_fail_closed(self):
        for value in (
            "MISSING-001",
            "release:1.3.1:publshed",
            "release:9.9.9:ready",
            "",
        ):
            with self.subTest(value=value), self.assertRaises(RoadmapDependencyError):
                validate_roadmap_dependencies(item("AAA-001", value, "1.3.1"))

    def test_fences_comments_other_heading_and_legacy_inverse_prose(self):
        valid = (
            item("AAA-001")
            + "- **Depends on:** none (no dependency on BBB-001)\n"
            + item("BBB-001")
            + "- **Depends on:** AAA-001; required before CCC-001\n"
            + item("CCC-001", "BBB-001")
            + "\n### Other program\n- **Completion prerequisites:** MISSING-001\n"
        )
        hidden = item("BAD-001", "BAD-001")
        validate_roadmap_dependencies(valid + f"\n```markdown\n{hidden}```\n")
        validate_roadmap_dependencies(valid + f"\n<!--\n{hidden}-->\n")
        self.assert_cycle(
            "```text\n<!-- literal in code\n```\n" + hidden + "-->\n",
            "BAD-001 -> BAD-001",
        )
        # A would-be closing fence with an info string is still code content.
        validate_roadmap_dependencies("```text\n```not-a-close\n" + hidden + "```\n")

    def test_legacy_edges_remain_and_repeated_sections_refuse(self):
        content = item("AAA-001") + "- **Depends on:** BBB-001\n"
        content += item("BBB-001") + "- **Depends on:** AAA-001\n"
        self.assert_cycle(content, "AAA-001 -> BBB-001 -> AAA-001")
        with self.assertRaises(RoadmapDependencyError) as caught:
            validate_roadmap_dependencies(content + item("AAA-001"))
        self.assertEqual(caught.exception.code, "roadmap.duplicate_work_id")
        self.assert_cycle(
            item("AAA-001", target="1.3.1") + "- **Depends on:** release:1.3.1:ready\n",
            "AAA-001 -> release:1.3.1:ready -> AAA-001",
        )

    def test_deep_acyclic_graph_is_iterative(self):
        validate_roadmap_dependencies(
            "".join(
                item(f"TASK-{i:04}", f"TASK-{i + 1:04}" if i < 1200 else "none")
                for i in range(1201)
            )
        )

    def test_record_and_close_do_not_return_cyclic_proposals(self):
        record = RoadmapWorkRecord(
            "AAA-001",
            "work",
            "P0",
            "framework",
            "direction",
            "conclusion",
            ("AAA-001",),
            ("implement",),
            ("qualify",),
        )
        with self.assertRaises(RoadmapDependencyError):
            record_work("# Queue\n", record)
        with self.assertRaises(RoadmapDependencyError):
            close_work(item("AAA-001", "AAA-001", state="x"), "AAA-001")

    def test_work_id_is_exact_and_hidden_matches_do_not_reserve_it(self):
        record = RoadmapWorkRecord(
            "TASK-123",
            "Work",
            "P0",
            "core",
            "direction",
            "conclusion",
            (),
            ("implement",),
            ("qualify",),
        )
        content = (
            item("TASK-123-EXTRA", state="x") + "\n<!--\n" + item("TASK-123") + "-->\n"
        )
        with self.assertRaises(RoadmapWorkError) as caught:
            close_work(content, "TASK-123")
        self.assertEqual(caught.exception.code, "roadmap_work.not_found")
        recorded = record_work(content, record)
        self.assertTrue(recorded.startswith(content.rstrip()))
        self.assertTrue(recorded.endswith("  - [ ] qualify\n"))
        with self.assertRaises(RoadmapWorkError) as caught:
            record_work(content + "\n```markdown\n", record)
        self.assertEqual(caught.exception.code, "roadmap_work.hidden_entry")

    def test_close_changes_only_visible_marker_before_next_major_section(self):
        content = (
            "<!-- Example heading lives in a comment. -->\r\n"
            "### [~] TASK-123 — Actual work\r\n"
            "  - [x] Verified\r\n"
            "~~~text <!-- literal in fence info\r\n"
            "  - [ ] Example obligation\r\n"
            "~~~\r\n"
            "## Other program\r\n"
            "  - [ ] Unrelated obligation\r\n"
        )
        self.assertEqual(
            close_work(content, "TASK-123"), content.replace("[~]", "[x]", 1)
        )

    def project(self, root, content, *, custom=False):
        queue = "docs/roadmap/custom.md" if custom else "docs/roadmap/active-work.md"
        target = root / queue
        target.parent.mkdir(parents=True)
        target.write_text(content, encoding="utf-8")
        manifest = "docs/roadmap/goals.json"
        (root / manifest).write_text(
            json.dumps(
                {
                    "schema": "literate-ai/release-roadmap-goals@1",
                    "roadmap": queue,
                    "releases": {"1.3.1": [{"id": "AAA-001"}]},
                }
            ),
            encoding="utf-8",
        )
        (root / "literate.release.json").write_text(
            json.dumps(
                {
                    "contributions": {"roadmap_goal_manifest": manifest},
                }
            ),
            encoding="utf-8",
        )
        return queue, target

    def test_policy_selected_manifest_and_prospective_overlay_preserve_bytes(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            queue, target = self.project(root, item("AAA-001"), custom=True)
            before = target.read_bytes()
            with self.assertRaises(RoadmapDependencyError):
                require_project_roadmap_acyclic(
                    root,
                    {
                        queue: item("AAA-001", "release:1.3.1:published").encode(),
                    },
                )
            self.assertEqual(target.read_bytes(), before)
            require_project_roadmap_acyclic(root)

    def test_release_readiness_rejects_manual_cycle_even_with_checked_goals(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            self.project(root, item("AAA-001", "release:1.3.1:verified", state="x"))
            with self.assertRaises(ReleaseContributionsError) as caught:
                _roadmap_release_goals(
                    root, release="1.3.1", manifest_path="docs/roadmap/goals.json"
                )
            self.assertEqual(caught.exception.code, "roadmap.dependency_cycle")

    def test_documentation_validation_rejects_manual_cycle(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            skill = root / "SKILL.md"
            skill.write_text(
                "Read [queue](docs/roadmap/active-work.md).\n", encoding="utf-8"
            )
            with self.assertRaises(DocumentationError) as caught:
                validate_documentation_graph(
                    project_root=root,
                    agent_skill=skill,
                    documents={
                        "docs/roadmap/active-work.md": item(
                            "AAA-001", "AAA-001"
                        ).encode()
                    },
                    assets={},
                )
            self.assertEqual(caught.exception.code, "roadmap.dependency_cycle")

    def test_cli_rejected_write_has_no_temporary_or_partial_changes(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            _, target = self.project(root, item("AAA-001", state="x"))
            before = target.read_bytes()
            args = SimpleNamespace(
                project=str(root),
                work_command="record",
                work_id="BBB-001",
                title="work",
                priority="P0",
                owner="core",
                direction="direction",
                conclusion="conclusion",
                depends_on=[],
                implementation=["implement"],
                evidence=["qualify"],
                completion_prerequisite=["BBB-001"],
            )
            context = ProjectConfigurationStore.context(root)
            observed_project = SimpleNamespace(
                root=root,
                manifest_path=context.manifest_path,
                directory_binding=context.directory_binding,
            )
            with patch(
                "literate_ai.cli.work.ProjectConfigurationStore.discover",
                return_value=observed_project,
            ):
                with self.assertRaises(CliFailure):
                    work_from_args(args)
            self.assertEqual(target.read_bytes(), before)
            self.assertEqual(list(target.parent.glob("*.tmp")), [])
            args.completion_prerequisite = ["AAA-001"]
            with patch(
                "literate_ai.cli.work.ProjectConfigurationStore.discover",
                return_value=observed_project,
            ):
                result, status = work_from_args(args)
            self.assertEqual(status, 0)
            self.assertTrue(result["changed"])
            self.assertIn("BBB-001", target.read_text(encoding="utf-8"))

    def test_update_derived_import_rejects_bad_existing_data_without_writing(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            _, target = self.project(root, item("AAA-001", "AAA-001"))
            before = target.read_bytes()
            proposed = SimpleNamespace(
                item_id="UPSTREAM-12345678",
                title="Update",
                direction="Review",
                paths=("README.md",),
            )
            for items in ((proposed,), ()):
                with self.subTest(items=bool(items)):
                    with self.assertRaises(ProjectUpdateWorkItemError):
                        record_work_items(root, items)
                    self.assertEqual(target.read_bytes(), before)

    def test_current_repository_dependency_graph(self):
        require_project_roadmap_acyclic(Path(__file__).resolve().parents[2])

    def test_custom_import_queue_is_checked_without_conventional_queue(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            queue = root / "custom.md"
            queue.write_text(item("AAA-001", "AAA-001"), encoding="utf-8")
            before = queue.read_bytes()
            with self.assertRaises(ProjectUpdateWorkItemError):
                record_work_items(root, (), queue_path="custom.md")
            self.assertEqual(queue.read_bytes(), before)

    def test_cyclic_initialization_template_is_rejected_before_scaffold_writes(self):
        from literate_ai.adapters import project_initialization
        from tests.support.root_parent_adapter import (
            RootParentProjectInitializationAdapter,
        )

        original = project_initialization._template_text

        def template(path):
            if path == "docs/roadmap/active-work.md":
                return item("AAA-001", "AAA-001")
            return original(path)

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve() / "project"
            root.mkdir()
            sentinel = root / "README.md"
            sentinel.write_bytes(b"Existing user content\n")
            with patch.object(
                project_initialization, "_template_text", side_effect=template
            ):
                with self.assertRaises(
                    project_initialization.ProjectInitializationError
                ) as caught:
                    RootParentProjectInitializationAdapter(
                        standard_binding_provider=lambda: None,
                    ).initialize(root, empty=True, source_intelligence_provider="none")
            self.assertEqual(caught.exception.code, "roadmap.dependency_cycle")
            self.assertEqual(sentinel.read_bytes(), b"Existing user content\n")
            self.assertFalse((root / "literate.project.json").exists())
            self.assertFalse((root / "docs/roadmap/active-work.md").exists())
            self.assertFalse((root / "litai/literate.project.json").exists())
            self.assertFalse((root / "litai/docs/roadmap/active-work.md").exists())

    def test_project_authority_validation_rejects_manually_edited_cycle(self):
        from literate_ai.adapters.project_validation import (
            ProjectValidationError,
            validate_project,
        )
        from tests.support.root_parent_adapter import (
            RootParentProjectInitializationAdapter,
        )

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve() / "project"
            RootParentProjectInitializationAdapter(
                standard_binding_provider=lambda: None,
            ).initialize(root, empty=True, source_intelligence_provider="none")
            queue = ProjectConfigurationStore.context(root).framework_path(
                "docs/roadmap/active-work.md"
            )
            queue.write_text(item("AAA-001", "AAA-001"), encoding="utf-8")
            before = queue.read_bytes()
            with self.assertRaises(ProjectValidationError) as caught:
                validate_project(root, require_authority_review=False)
            self.assertEqual(caught.exception.code, "roadmap.dependency_cycle")
            self.assertEqual(queue.read_bytes(), before)

    def test_native_rewrite_adoption_rejects_before_any_companion_write(self):
        from literate_ai.adapters.harness_inventory import (
            prepare_native_rewrite_program,
        )

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            retained = "components/legacy-project-wrapper/implementation"
            (root / retained).mkdir(parents=True)
            (root / "docs/decisions").mkdir(parents=True)
            _, queue = self.project(root, item("AAA-001", "AAA-001"))
            decision = root / "docs/decisions/0002-native-literate-ai-rewrite.md"
            decision.write_bytes(b"Existing decision\n")
            before = {
                path.relative_to(root): path.read_bytes()
                for path in root.rglob("*")
                if path.is_file()
            }
            with self.assertRaises(RoadmapDependencyError) as caught:
                prepare_native_rewrite_program(
                    {"state": "passed", "implementation_directory": retained},
                    project_root=root,
                )
            self.assertEqual(caught.exception.code, "roadmap.dependency_cycle")
            self.assertEqual(
                queue.read_text(encoding="utf-8"), item("AAA-001", "AAA-001")
            )
            self.assertEqual(
                before,
                {
                    path.relative_to(root): path.read_bytes()
                    for path in root.rglob("*")
                    if path.is_file()
                },
            )

    def test_native_rewrite_refuses_unsafe_retained_path_before_writing(self):
        from literate_ai.adapters.harness_inventory import (
            prepare_native_rewrite_program,
        )

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve() / "project"
            (root / "retained").mkdir(parents=True)
            (root / "docs/roadmap").mkdir(parents=True)
            queue = root / "docs/roadmap/active-work.md"
            queue.write_bytes(b"# Active work\n")
            before = queue.read_bytes()
            with self.assertRaises(ValueError):
                prepare_native_rewrite_program(
                    {"state": "passed", "implementation_directory": "../project"},
                    project_root=root,
                )
            self.assertEqual(queue.read_bytes(), before)
            self.assertFalse((root / "docs/decisions").exists())


def execution(work_id, version, requires, box="Read back the published release"):
    return (
        f"### [ ] {work_id} — Post-publication readback\n\n"
        f"- **Release execution:** {version} (post-publication obligation)\n"
        f"- **Completion prerequisites:** {requires}\n"
        f"- **Evidence:**\n  - [ ] {box}\n"
    )


class ReleaseExecutionObligationTests(unittest.TestCase):
    """Post-publication readback stays required without gating its own release."""

    manifest = {"releases": {"1.3.1": [{"id": "AAA-001"}]}}

    def goal(self, *boxes, state="x"):
        return (
            item("AAA-001", target="1.3.1", state=state)
            + "- **Evidence:**\n"
            + "".join(f"  - [{mark}] {text}\n" for mark, text in boxes)
        )

    def split_roadmap(self, readback="[ ]"):
        return (
            self.goal(("x", "Verify the candidate collateral"))
            + execution(
                "READBACK-001", "1.3.1", "AAA-001, release:1.3.1:published"
            ).replace("- [ ] Read back", f"- {readback} Read back")
            + item("RELEASE-EXEC-001", "release:1.3.1:synchronized, READBACK-001")
        )

    def readiness(self, root, content):
        RoadmapDependencyTests.project(self, root, content)
        return _roadmap_release_goals(
            root, release="1.3.1", manifest_path="docs/roadmap/goals.json"
        )

    def assert_invalid(self, content, manifest=None):
        with self.assertRaises(RoadmapDependencyError) as caught:
            validate_roadmap_dependencies(content, manifest)
        self.assertEqual(caught.exception.code, "roadmap.release_execution_invalid")
        return caught.exception.message

    def test_separated_readback_is_acyclic_but_goal_readback_is_a_cycle(self):
        validate_roadmap_dependencies(self.split_roadmap(), self.manifest)
        with self.assertRaises(RoadmapDependencyError) as caught:
            validate_roadmap_dependencies(
                item("AAA-001", "release:1.3.1:published", "1.3.1"), self.manifest
            )
        self.assertEqual(caught.exception.code, "roadmap.dependency_cycle")
        self.assertIn("AAA-001 -> release:1.3.1:published", caught.exception.message)

    def test_post_publication_obligation_does_not_block_release_plan_gate(self):
        with tempfile.TemporaryDirectory() as directory:
            report = self.readiness(Path(directory).resolve(), self.split_roadmap())
        self.assertTrue(report["ready"])
        self.assertEqual(report["open"], [])
        require_release_contributions_ready({"roadmap_goals": report})
        # The same unfinished readback inside the goal blocks readiness instead.
        with tempfile.TemporaryDirectory() as directory:
            report = self.readiness(
                Path(directory).resolve(),
                self.goal(
                    ("x", "Verify the candidate collateral"),
                    (" ", "Complete the post-publication README/provider readback"),
                    state="~",
                ),
            )
        self.assertEqual(report["open"], ["AAA-001"])
        with self.assertRaises(ReleaseContributionsError) as caught:
            require_release_contributions_ready({"roadmap_goals": report})
        self.assertEqual(caught.exception.code, "release.roadmap_goals_incomplete")

    def test_readback_blocks_final_release_closure_until_its_evidence_exists(self):
        content = self.split_roadmap()
        with self.assertRaises(RoadmapWorkError) as caught:
            close_work(content, "READBACK-001")
        self.assertEqual(caught.exception.code, "roadmap_work.incomplete")
        with self.assertRaises(RoadmapWorkError) as caught:
            close_work(content, "RELEASE-EXEC-001")
        self.assertEqual(caught.exception.code, "roadmap_work.prerequisite_incomplete")
        self.assertIn("READBACK-001", caught.exception.message)
        evidenced = self.split_roadmap(readback="[x]")
        with self.assertRaises(RoadmapWorkError) as caught:
            close_work(evidenced, "RELEASE-EXEC-001")
        self.assertEqual(caught.exception.code, "roadmap_work.prerequisite_incomplete")
        closed = close_work(evidenced, "READBACK-001")
        self.assertIn("### [x] READBACK-001", closed)
        self.assertIn(
            "### [x] RELEASE-EXEC-001", close_work(closed, "RELEASE-EXEC-001")
        )

    def test_prepublication_goal_cannot_be_relabeled_post_publication(self):
        published = "release:1.3.1:published"
        # A manifest goal, with or without its target, cannot become execution.
        message = self.assert_invalid(
            execution("AAA-001", "1.3.1", published), self.manifest
        )
        self.assertIn("not a release goal", message)
        self.assert_invalid(
            execution("AAA-001", "1.3.1", published).replace(
                "- **Completion", "- **Release target:** 1.3.1\n- **Completion"
            )
        )
        # Execution must follow publication of the release it names.
        for requires in (
            "none",
            "AAA-001",
            "release:1.3.1:ready",
            "release:1.3.1:checked",
            "release:1.3.1:qualified",
            "release:1.3.0:published",
        ):
            with self.subTest(requires=requires):
                self.assert_invalid(
                    self.goal()
                    + item("OLD-001", target="1.3.0", state="x")
                    + execution("READBACK-001", "1.3.1", requires),
                    self.manifest,
                )
        for declaration in ("next release", "1.3"):
            with self.subTest(declaration=declaration):
                self.assert_invalid(execution("READBACK-001", declaration, published))
        self.assert_invalid(
            self.goal()
            + execution("READBACK-001", "1.3.1", published).replace(
                "- **Completion",
                "- **Release execution:** 1.3.1\n- **Completion",
            ),
            self.manifest,
        )
        # Goal acceptance has no per-box phase exemption: prose does not move it.
        with tempfile.TemporaryDirectory() as directory:
            report = self.readiness(
                Path(directory).resolve(),
                self.goal(
                    (" ", "(post-publication) Verify the candidate collateral"),
                    state="~",
                ).replace(
                    "- **Completion",
                    "- **Post-publication readback:** see READBACK-001\n- **Completion",
                ),
            )
        self.assertEqual(report["open"], ["AAA-001"])
        self.assertFalse(report["ready"])


_GOALS = "docs/roadmap/goals.json"
_CUSTOM = "docs/roadmap/custom.md"
_QUEUE = "docs/roadmap/active-work.md"
_POLICY = "literate.release.json"


def _policy(manifest=_GOALS):
    return json.dumps({"contributions": {"roadmap_goal_manifest": manifest}}).encode()


def _goals(queue=_CUSTOM):
    return json.dumps(
        {
            "schema": "literate-ai/release-roadmap-goals@1",
            "roadmap": queue,
            "releases": {"1.3.1": [{"id": "AAA-001"}]},
        }
    ).encode()


def _stdlib_path_type_error(value):
    """The running interpreter's own ``Path`` refusal, as the d50 adapter raised it.

    The previous adapter called ``Path(relative)`` on manifest coordinates, so its
    wrapped message is whatever this interpreter's pathlib says; it differs
    between Python versions and is derived here rather than hardcoded.
    """
    try:
        Path(value)
    except TypeError as exc:
        return str(exc)
    raise AssertionError(f"pathlib accepted a non-path coordinate: {value!r}")


_CYCLE = item("AAA-001", "AAA-001").encode()
_CLEAN = item("AAA-001").encode()
_CYCLE_MESSAGE = (
    "completion dependency cycle: AAA-001 -> AAA-001; separate deliverable "
    "completion from later release execution"
)

# (name, files, framework_directory, additional_queue, expected, reads)
# expected is None, or (exception type, code or None, exact message).
ROADMAP_READ_PORT_CASES = (
    ("empty", {}, None, None, None, [_POLICY, _QUEUE]),
    ("conventional", {_QUEUE: _CLEAN}, None, None, None, [_POLICY, _QUEUE]),
    (
        "conventional-cycle",
        {_QUEUE: _CYCLE},
        None,
        None,
        (RoadmapDependencyError, "roadmap.dependency_cycle", _CYCLE_MESSAGE),
        [_POLICY, _QUEUE],
    ),
    (
        "policy-invalid-json",
        {_POLICY: b"{"},
        None,
        None,
        (
            RoadmapDependencyError,
            "roadmap.dependency_authority_invalid",
            "cannot validate roadmap: Expecting property name enclosed in double "
            "quotes: line 1 column 2 (char 1)",
        ),
        [_POLICY],
    ),
    (
        "policy-not-object",
        {_POLICY: b"[]"},
        None,
        None,
        (
            RoadmapDependencyError,
            "roadmap.dependency_authority_invalid",
            "cannot validate roadmap: 'list' object has no attribute 'get'",
        ),
        [_POLICY],
    ),
    (
        "policy-default-queue",
        {_POLICY: b"{}", _QUEUE: _CYCLE},
        None,
        None,
        (RoadmapDependencyError, "roadmap.dependency_cycle", _CYCLE_MESSAGE),
        [_POLICY, _QUEUE],
    ),
    (
        "manifest-missing",
        {_POLICY: _policy()},
        None,
        None,
        (
            RoadmapDependencyError,
            "roadmap.dependency_authority_invalid",
            f"cannot validate roadmap: missing release goal manifest: {_GOALS}",
        ),
        [_POLICY, _GOALS],
    ),
    (
        "manifest-without-roadmap",
        {_POLICY: _policy(), _GOALS: b"{}"},
        None,
        None,
        (
            RoadmapDependencyError,
            "roadmap.dependency_authority_invalid",
            "cannot validate roadmap: 'roadmap'",
        ),
        [_POLICY, _GOALS],
    ),
    (
        "selected-queue-missing",
        {_POLICY: _policy(), _GOALS: _goals()},
        None,
        None,
        (
            RoadmapDependencyError,
            "roadmap.dependency_authority_invalid",
            f"cannot validate roadmap: missing roadmap: {_CUSTOM}",
        ),
        [_POLICY, _GOALS, _CUSTOM],
    ),
    (
        "manifest-parent-escape",
        {_POLICY: _policy("../goals.json")},
        None,
        None,
        (
            RoadmapDependencyError,
            "roadmap.dependency_path_invalid",
            "unsafe roadmap path: ../goals.json",
        ),
        [_POLICY],
    ),
    (
        "manifest-absolute",
        {_POLICY: _policy("/goals.json")},
        None,
        None,
        (
            RoadmapDependencyError,
            "roadmap.dependency_path_invalid",
            "unsafe roadmap path: /goals.json",
        ),
        [_POLICY],
    ),
    (
        "manifest-not-text",
        {_POLICY: _policy(5)},
        None,
        None,
        (
            RoadmapDependencyError,
            "roadmap.dependency_authority_invalid",
            "cannot validate roadmap: " + _stdlib_path_type_error(5),
        ),
        [_POLICY],
    ),
    (
        "selected-and-conventional",
        {_POLICY: _policy(), _GOALS: _goals(), _CUSTOM: _CLEAN, _QUEUE: _CYCLE},
        None,
        None,
        (RoadmapDependencyError, "roadmap.dependency_cycle", _CYCLE_MESSAGE),
        [_POLICY, _GOALS, _CUSTOM, _QUEUE],
    ),
    (
        "selected-only",
        {_POLICY: _policy(), _GOALS: _goals(), _CUSTOM: _CLEAN},
        None,
        None,
        None,
        [_POLICY, _GOALS, _CUSTOM, _QUEUE],
    ),
    (
        "every-queue",
        {
            _POLICY: _policy(),
            _GOALS: _goals(),
            _CUSTOM: _CLEAN,
            _QUEUE: _CLEAN,
            "extra.md": _CYCLE,
        },
        None,
        "extra.md",
        (RoadmapDependencyError, "roadmap.dependency_cycle", _CYCLE_MESSAGE),
        [_POLICY, _GOALS, _CUSTOM, _QUEUE, "extra.md"],
    ),
    (
        "additional-cycle",
        {_QUEUE: _CLEAN, "custom.md": _CYCLE},
        None,
        "custom.md",
        (RoadmapDependencyError, "roadmap.dependency_cycle", _CYCLE_MESSAGE),
        [_POLICY, _QUEUE, "custom.md"],
    ),
    (
        "additional-is-conventional",
        {_QUEUE: _CLEAN},
        None,
        _QUEUE,
        None,
        [_POLICY, _QUEUE],
    ),
    (
        "additional-is-selected",
        {_POLICY: _policy(), _GOALS: _goals(), _CUSTOM: _CLEAN},
        None,
        _CUSTOM,
        None,
        [_POLICY, _GOALS, _CUSTOM, _QUEUE],
    ),
    (
        "additional-escape",
        {},
        None,
        "../outside.md",
        (
            RoadmapDependencyError,
            "roadmap.dependency_path_invalid",
            "unsafe roadmap path: ../outside.md",
        ),
        [_POLICY, _QUEUE],
    ),
    (
        "queue-not-utf8",
        {_QUEUE: b"\xff"},
        None,
        None,
        (
            RoadmapDependencyError,
            "roadmap.dependency_authority_invalid",
            "cannot validate roadmap: 'utf-8' codec can't decode byte 0xff in "
            "position 0: invalid start byte",
        ),
        [_POLICY, _QUEUE],
    ),
    (
        "contained-framework",
        {"litai/" + _QUEUE: _CYCLE, _QUEUE: _CLEAN},
        "litai",
        None,
        (RoadmapDependencyError, "roadmap.dependency_cycle", _CYCLE_MESSAGE),
        ["litai/" + _POLICY, "litai/" + _QUEUE],
    ),
    (
        "contained-policy-goals",
        {
            "litai/" + _POLICY: _policy(),
            _GOALS: _goals(),
            _CUSTOM: _CLEAN,
            "litai/" + _QUEUE: _CYCLE,
        },
        "litai",
        None,
        (RoadmapDependencyError, "roadmap.dependency_cycle", _CYCLE_MESSAGE),
        ["litai/" + _POLICY, _GOALS, _CUSTOM, "litai/" + _QUEUE],
    ),
    (
        "unsupported-framework",
        {_QUEUE: _CYCLE},
        "other",
        None,
        (ValueError, None, "unsupported framework directory for roadmap authority"),
        [],
    ),
)


class _RecordingOverlay(dict):
    """A proposed overlay that records each coordinate the selection reads."""

    def __init__(self, files):
        super().__init__(files)
        self.reads = []

    def __bool__(self):
        return True

    def __contains__(self, relative):
        self.reads.append(relative)
        return True

    def __getitem__(self, relative):
        return self.get(relative)


class _RecordingObservation:
    def __init__(self, files):
        self.files, self.reads, self.decoded = files, [], []

    def read(self, relative, *, optional=False):
        if not optional:
            raise AssertionError("roadmap reads are always optional")
        self.reads.append(relative)
        return self.files.get(relative)

    def json_value(self, content, label):
        self.decoded.append(label)
        return json.loads(content)


class RoadmapReadPortParityTests(unittest.TestCase):
    """The adapter delegates every read selection to the application port."""

    def outcome(self, function, *arguments, **keywords):
        try:
            function(*arguments, **keywords)
        except Exception as exc:
            code = getattr(exc, "code", None)
            return type(exc), code, getattr(exc, "message", str(exc))
        return None

    def assert_case(self, case, observed, reads=None):
        _name, _files, _framework, _additional, expected, expected_reads = case
        if expected is None:
            self.assertIsNone(observed)
        else:
            self.assertIsNotNone(observed)
            self.assertIs(observed[0], expected[0])
            self.assertEqual(observed[1:], expected[1:])
        if reads is not None:
            self.assertEqual(reads, expected_reads)

    def test_port_selection_order_and_exact_errors(self):
        for case in ROADMAP_READ_PORT_CASES:
            name, files, framework, additional, _expected, _reads = case
            with self.subTest(name=name):
                reads = []

                def read(relative, files=files, reads=reads):
                    reads.append(relative)
                    return files.get(relative)

                observed = self.outcome(
                    validate_project_roadmap,
                    read,
                    framework_directory=framework,
                    additional_queue=additional,
                )
                self.assert_case(case, observed, reads)

    def test_adapter_overlay_matches_port(self):
        for case in ROADMAP_READ_PORT_CASES:
            name, files, framework, additional, _expected, _reads = case
            with self.subTest(name=name), tempfile.TemporaryDirectory() as raw:
                overlay = _RecordingOverlay(files)
                observed = self.outcome(
                    require_project_roadmap_acyclic,
                    Path(raw).resolve(),
                    overlay,
                    additional_queue=additional,
                    framework_directory=framework,
                )
                self.assert_case(case, observed, overlay.reads)

    def test_adapter_filesystem_matches_port(self):
        for case in ROADMAP_READ_PORT_CASES:
            name, files, framework, additional, _expected, _reads = case
            with self.subTest(name=name), tempfile.TemporaryDirectory() as raw:
                root = Path(raw).resolve()
                for relative, content in files.items():
                    (root / relative).parent.mkdir(parents=True, exist_ok=True)
                    (root / relative).write_bytes(content)
                keywords = {"additional_queue": additional}
                if framework is not None:
                    keywords["framework_directory"] = framework
                # The unselected default derives the framework from the context.
                observed = self.outcome(
                    require_project_roadmap_acyclic, root, **keywords
                )
                self.assert_case(case, observed)

    def test_adapter_observation_matches_port_and_decodes_through_owner(self):
        for case in ROADMAP_READ_PORT_CASES:
            name, files, framework, additional, _expected, expected_reads = case
            with self.subTest(name=name), tempfile.TemporaryDirectory() as raw:
                observation = _RecordingObservation(files)
                observed = self.outcome(
                    require_project_roadmap_acyclic,
                    Path(raw).resolve(),
                    additional_queue=additional,
                    framework_directory=framework,
                    _observation=observation,
                )
                self.assert_case(case, observed, observation.reads)
                json_reads = [
                    relative
                    for relative in expected_reads[:2]
                    if relative.endswith(".json") and files.get(relative) is not None
                ]
                self.assertEqual(observation.decoded, json_reads)

    def test_overlay_absence_hides_and_overlay_bytes_replace_files(self):
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw).resolve()
            queue = root / _QUEUE
            queue.parent.mkdir(parents=True)
            queue.write_bytes(_CYCLE)
            require_project_roadmap_acyclic(root, {_QUEUE: None})
            require_project_roadmap_acyclic(root, {_QUEUE: _CLEAN})
            with self.assertRaises(RoadmapDependencyError) as caught:
                require_project_roadmap_acyclic(root)
            self.assertEqual(caught.exception.message, _CYCLE_MESSAGE)
            self.assertEqual(queue.read_bytes(), _CYCLE)

    def test_read_port_failures_are_authority_errors(self):
        def read(relative):
            raise PermissionError(13, "Permission denied", relative)

        with self.assertRaises(RoadmapDependencyError) as caught:
            validate_project_roadmap(read, framework_directory=None)
        self.assertEqual(caught.exception.code, "roadmap.dependency_authority_invalid")
        self.assertEqual(
            caught.exception.message,
            "cannot validate roadmap: [Errno 13] Permission denied: "
            "'literate.release.json'",
        )


# Coordinates whose safety depends on the path flavor. Windows treats ``\\`` as a
# separator and a drive or root as leaving the project, even when the coordinate
# is not ``is_absolute()`` (rooted without a drive, or drive-relative).
_FLAVOR_COORDINATES = (
    "/goals.json",
    "\\goals.json",
    "C:goals.json",
    "C:/goals.json",
    "C:\\goals.json",
    "//server/share/goals.json",
    "\\\\server\\share\\goals.json",
    "..\\goals.json",
    "docs\\..\\..\\goals.json",
    "../goals.json",
    "docs/../goals.json",
    "goals.json",
    "docs/goals.json",
    "docs\\goals.json",
    "docs/..goals.json",
)


class RoadmapCoordinateFlavorTests(unittest.TestCase):
    """The read port refuses unsafe coordinates under each host path flavor.

    The application port's guard reads the host flavor through its module-level
    ``PurePath``; replacing it with ``PureWindowsPath`` runs the real port with
    Windows semantics on any host.
    """

    outcome = RoadmapReadPortParityTests.outcome

    def refusal(self, flavor, coordinate):
        with patch.object(roadmap_application, "PurePath", flavor):
            return roadmap_application._coordinate_unsafe(coordinate)

    def windows_unsafe(self, coordinate):
        path = PureWindowsPath(coordinate)
        return bool(path.drive or path.root) or ".." in path.parts

    def test_every_flavor_refuses_what_the_posix_unit_refuses(self):
        for flavor in (PurePosixPath, PureWindowsPath):
            for coordinate in _FLAVOR_COORDINATES:
                with self.subTest(flavor=flavor.__name__, coordinate=coordinate):
                    if posix_coordinate_unsafe(coordinate):
                        self.assertTrue(self.refusal(flavor, coordinate))

    def test_posix_flavor_equals_the_posix_unit(self):
        for coordinate in _FLAVOR_COORDINATES:
            with self.subTest(coordinate=coordinate):
                self.assertEqual(
                    self.refusal(PurePosixPath, coordinate),
                    posix_coordinate_unsafe(coordinate),
                )

    def test_windows_flavor_refuses_drive_root_unc_and_backslash_parent(self):
        for coordinate in _FLAVOR_COORDINATES:
            with self.subTest(coordinate=coordinate):
                self.assertEqual(
                    self.refusal(PureWindowsPath, coordinate),
                    self.windows_unsafe(coordinate)
                    or posix_coordinate_unsafe(coordinate),
                )
        for coordinate in ("/goals.json", "\\goals.json", "C:goals.json"):
            with self.subTest(not_absolute=coordinate):
                self.assertFalse(PureWindowsPath(coordinate).is_absolute())
                self.assertTrue(self.refusal(PureWindowsPath, coordinate))

    def test_windows_flavor_port_and_adapters_refuse_with_the_exact_error(self):
        refused = [
            coordinate
            for coordinate in _FLAVOR_COORDINATES
            if self.windows_unsafe(coordinate) or posix_coordinate_unsafe(coordinate)
        ]
        self.assertIn("/goals.json", refused)
        for coordinate in refused:
            expected = (
                RoadmapDependencyError,
                "roadmap.dependency_path_invalid",
                f"unsafe roadmap path: {coordinate}",
            )
            files = {_POLICY: _policy(coordinate)}
            with (
                self.subTest(coordinate=coordinate),
                patch.object(roadmap_application, "PurePath", PureWindowsPath),
                tempfile.TemporaryDirectory() as raw,
            ):
                reads = []

                def read(relative, files=files, reads=reads):
                    reads.append(relative)
                    return files.get(relative)

                observed = self.outcome(
                    validate_project_roadmap, read, framework_directory=None
                )
                self.assertIs(observed[0], expected[0])
                self.assertEqual(observed[1:], expected[1:])
                self.assertEqual(reads, [_POLICY])
                overlay = _RecordingOverlay(files)
                observed = self.outcome(
                    require_project_roadmap_acyclic,
                    Path(raw).resolve(),
                    overlay,
                    framework_directory=None,
                )
                self.assertIs(observed[0], expected[0])
                self.assertEqual(observed[1:], expected[1:])
                self.assertEqual(overlay.reads, [_POLICY])
                observation = _RecordingObservation(files)
                observed = self.outcome(
                    require_project_roadmap_acyclic,
                    Path(raw).resolve(),
                    framework_directory=None,
                    _observation=observation,
                )
                self.assertIs(observed[0], expected[0])
                self.assertEqual(observed[1:], expected[1:])
                self.assertEqual(observation.reads, [_POLICY])
                additional = self.outcome(
                    validate_project_roadmap,
                    {}.get,
                    framework_directory=None,
                    additional_queue=coordinate,
                )
                self.assertEqual(additional[1:], expected[1:])

    def test_windows_flavor_keeps_safe_relative_coordinates(self):
        files = {_POLICY: _policy("docs\\roadmap\\goals.json")}
        files["docs\\roadmap\\goals.json"] = _goals()
        files[_CUSTOM] = _CLEAN
        reads = []

        def read(relative):
            reads.append(relative)
            return files.get(relative)

        with patch.object(roadmap_application, "PurePath", PureWindowsPath):
            validate_project_roadmap(read, framework_directory=None)
        self.assertEqual(reads, [_POLICY, "docs\\roadmap\\goals.json", _CUSTOM, _QUEUE])

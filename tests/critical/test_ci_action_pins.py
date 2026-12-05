"""Release CI must not change when a third-party action tag moves."""

from __future__ import annotations

import importlib.util
import json
import re
import unittest
import xml.etree.ElementTree as ET
from fnmatch import fnmatchcase
from pathlib import Path
from unittest import mock

from literate_ai.compatibility.ova import load_yaml_subset

ROOT = Path(__file__).resolve().parents[2]
USES = re.compile(r"(?m)^\s*(?:-\s*)?uses:\s*([^\n#]+)")
PIN = re.compile(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+@[0-9a-f]{40}")


class CiActionPinTests(unittest.TestCase):
    @staticmethod
    def selector():
        spec = importlib.util.spec_from_file_location(
            "select_ci_profile", ROOT / "scripts/select_ci_profile.py"
        )
        selector = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(selector)
        return selector

    def test_schema_check_precedes_fanout_on_relevant_paths_and_full_profiles(
        self,
    ) -> None:
        selector = self.selector()
        for path in (
            "schemas/v2/index.json",
            "schemas/v2/project-release.schema.json",
            "src/literate_ai/schema_catalog.py",
            "tools/build_backend/literate_ai_build_backend.py",
        ):
            with self.subTest(path=path):
                self.assertTrue(
                    selector.select_schema_preflight(
                        "pull_request", "main", ("README.md", path)
                    )
                )
        self.assertFalse(
            selector.select_schema_preflight("pull_request", "main", ("README.md",))
        )
        self.assertFalse(
            selector.select_schema_preflight("push", "refs/heads/main", ("README.md",))
        )
        self.assertTrue(selector.select_schema_preflight("pull_request", "main", None))
        self.assertTrue(
            selector.select_schema_preflight("workflow_dispatch", "main", ())
        )
        self.assertTrue(
            selector.select_schema_preflight(
                "pull_request", "release/1.4", ("README.md",)
            )
        )

    def test_change_scoped_profiles_are_narrow_and_fail_closed(self) -> None:
        selector = self.selector()

        documentation = selector.select_matrix(
            "pull_request",
            "main",
            (
                "README.md",
                "CONTRIBUTING.md",
                "PROJECT.md",
                "docs/user/html-repository-explorer.md",
                "docs/presentations/release/deck.pptx",
            ),
        )["include"]
        self.assertEqual([row["task"] for row in documentation], ["documentation"])

        policy_and_documentation = selector.select_matrix(
            "pull_request",
            "main",
            (
                "README.md",
                "scripts/select_ci_profile.py",
                "tests/critical/test_ci_action_pins.py",
            ),
        )["include"]
        self.assertEqual(
            [row["task"] for row in policy_and_documentation],
            ["documentation", "ci-policy"],
        )

        elixir = selector.select_matrix(
            "pull_request",
            "main",
            (
                "flavors/build-mix/flavor.md",
                "tests/conformance/test_elixir_mix_qualification.py",
            ),
        )["include"]
        self.assertEqual(
            len([row for row in elixir if row["task"] == "elixir-native"]), 6
        )
        self.assertIn("conformance", {row["task"] for row in elixir})

        for changed_paths in ((), ("src/literate_ai/cli/render.py",)):
            with self.subTest(changed_paths=changed_paths):
                selected = selector.select_matrix(
                    "pull_request", "main", changed_paths
                )["include"]
                self.assertTrue(selected)
                self.assertNotIn("documentation", {row["task"] for row in selected})
                self.assertNotIn("ci-policy", {row["task"] for row in selected})
                self.assertIn("conformance", {row["task"] for row in selected})

        full = selector.select_matrix("push", "", ("README.md",))["include"]
        self.assertTrue(full)
        self.assertNotIn("scoped", {key for row in full for key in row})

        self.assertFalse(
            selector.select_freebsd_acl(
                "pull_request", "main", ("README.md", "docs/user/guide.md")
            )
        )
        self.assertFalse(
            selector.select_freebsd_acl(
                "pull_request", "main", ("src/literate_ai/cli/render.py",)
            )
        )
        self.assertTrue(
            selector.select_freebsd_acl(
                "pull_request",
                "main",
                ("src/literate_ai/adapters/retained_posix_acl.py",),
            )
        )
        self.assertTrue(selector.select_freebsd_acl("pull_request", "main", None))
        self.assertTrue(
            selector.select_freebsd_acl("pull_request", "release/1.3.x", ("README.md",))
        )
        self.assertTrue(selector.select_freebsd_acl("push", "", ("README.md",)))

    def test_conference_publication_changes_scope_without_hiding_product_code(
        self,
    ) -> None:
        selector = self.selector()
        paths = (
            "README.md",
            "labs/README.md",
            "docs/conference/attendee-setup.md",
            "scripts/build_conference_site.mjs",
            "scripts/verify_conference_browser.mjs",
            "verification/1.3.1-release-publication.json",
            "verification/1.3.1-windows-qualification-exception.json",
        )
        for event, ref in (("pull_request", "main"), ("push", "refs/heads/main")):
            with self.subTest(event=event):
                rows = selector.select_matrix(event, ref, paths)["include"]
                self.assertEqual([row["task"] for row in rows], ["documentation"])
                self.assertFalse(selector.select_full_qualification(event, ref, paths))
                self.assertFalse(selector.select_freebsd_acl(event, ref, paths))
                for product in (
                    "src/literate_ai/cli.py",
                    "verification/another-release.json",
                ):
                    mixed = paths + (product,)
                    tasks = {
                        row["task"]
                        for row in selector.select_matrix(event, ref, mixed)["include"]
                    }
                    self.assertIn("conformance", tasks)
                    if event == "push":
                        self.assertTrue(
                            selector.select_full_qualification(event, ref, mixed)
                        )

    def test_only_documentation_root_manifest_changes_are_documentation_scope(self):
        selector = self.selector()
        before = {
            "project_id": "test",
            "documentation_roots": ["docs", "labs"],
            "component_roots": ["components"],
        }
        after = {**before, "documentation_roots": ["docs"]}
        with mock.patch.dict(
            selector.os.environ, {"CI_BASE_SHA": "base", "CI_HEAD_SHA": "head"}
        ):
            for proposed, expected in (
                (after, "documentation"),
                ({**after, "component_roots": ["different"]}, None),
                ({**after, "project_id": "other"}, None),
                ({**after, "documentation_roots": []}, None),
                (before, None),
            ):
                with (
                    self.subTest(proposed=proposed),
                    mock.patch.object(selector.subprocess, "run") as run,
                ):
                    run.side_effect = [
                        mock.Mock(returncode=0, stdout=json.dumps(m).encode())
                        for m in (before, proposed)
                    ]
                    self.assertEqual(selector._scope("literate.project.json"), expected)
            with mock.patch.object(
                selector.subprocess, "run", side_effect=OSError("unavailable")
            ):
                self.assertIsNone(selector._scope("literate.project.json"))
            for malformed in (
                b"{",
                b"[]",
                b'{"documentation_roots":["docs"],"project_id":"a","project_id":"b"}',
            ):
                with (
                    self.subTest(malformed=malformed),
                    mock.patch.object(selector.subprocess, "run") as run,
                ):
                    run.side_effect = [
                        mock.Mock(returncode=0, stdout=json.dumps(before).encode()),
                        mock.Mock(returncode=0, stdout=malformed),
                    ]
                    self.assertIsNone(selector._scope("literate.project.json"))
        with mock.patch.dict(
            selector.os.environ, {"CI_BASE_SHA": "", "CI_HEAD_SHA": ""}
        ):
            self.assertIsNone(selector._scope("literate.project.json"))

    def test_lab_changes_select_browser_checks_and_keep_product_changes_broad(self):
        selector = self.selector()
        paths = ("labs/00-grumpy-counter/main.js", "labs/scripts/test_lab_media.cjs")
        for event, ref in (("pull_request", "main"), ("push", "refs/heads/main")):
            rows = selector.select_matrix(event, ref, paths)["include"]
            self.assertEqual([r["task"] for r in rows], ["labs"])
            self.assertFalse(selector.select_full_qualification(event, ref, paths))
            mixed = paths + ("src/literate_ai/cli.py",)
            self.assertIn(
                "conformance",
                {
                    r["task"]
                    for r in selector.select_matrix(event, ref, mixed)["include"]
                },
            )
        workflow = load_yaml_subset((ROOT / ".github/workflows/ci.yml").read_text())
        steps = [
            s
            for s in workflow["jobs"]["checks"]["steps"]
            if s.get("if") == "matrix.task == 'labs'"
        ]
        text = json.dumps(steps)
        self.assertIn("test_labs_browser.cjs", text)
        self.assertIn("test_lab_media.cjs", text)
        self.assertNotIn("make validate", text)
        self.assertNotIn("wheel-check", text)

    def test_scoped_workflow_steps_do_not_requalify_unchanged_freebsd_job(self):
        selector = self.selector()
        # CI selector tests run in ci-policy; the actual native fixture still
        # requires its target probe.
        self.assertFalse(
            selector.select_freebsd_acl(
                "pull_request", "main", ("tests/critical/test_ci_action_pins.py",)
            )
        )
        self.assertTrue(
            selector.select_freebsd_acl(
                "pull_request", "main", ("tests/critical/test_retained_posix_acl.py",)
            )
        )
        before = (
            "jobs:\n  profile:\n    runs-on: ubuntu-latest\n"
            "  checks:\n    steps:\n      - name: Docs\n"
            "        if: matrix.task == 'documentation'\n        run: old-check\n"
            "  freebsd-posix-acl:\n    runs-on: ubuntu-latest\n"
        )
        scoped = before.replace("run: old-check", "run: new-check")
        for after, expected in (
            (scoped, False),
            ("permissions:\n  contents: write\n" + scoped, True),
            (
                scoped.replace(
                    "run: new-check", "run: new-check\n        env: &shared {}"
                ),
                True,
            ),
            (
                scoped.replace(
                    "  freebsd-posix-acl:\n    runs-on: ubuntu-latest",
                    "  freebsd-posix-acl:\n    runs-on: different",
                ),
                True,
            ),
            (
                scoped.replace(
                    "  profile:\n    runs-on: ubuntu-latest",
                    "  profile:\n    runs-on: different",
                ),
                True,
            ),
        ):
            with (
                self.subTest(after=after),
                mock.patch.dict(
                    selector.os.environ, {"CI_BASE_SHA": "base", "CI_HEAD_SHA": "head"}
                ),
                mock.patch.object(selector.subprocess, "run") as run,
            ):
                run.side_effect = [
                    mock.Mock(returncode=0, stdout=t.encode()) for t in (before, after)
                ]
                self.assertEqual(
                    selector.select_freebsd_acl(
                        "pull_request", "main", (".github/workflows/ci.yml",)
                    ),
                    expected,
                )
        with mock.patch.dict(
            selector.os.environ, {"CI_BASE_SHA": "", "CI_HEAD_SHA": ""}
        ):
            self.assertTrue(
                selector.select_freebsd_acl(
                    "pull_request", "main", (".github/workflows/ci.yml",)
                )
            )

    def test_default_branch_pushes_scope_docs_but_preserve_qualification(self) -> None:
        selector = self.selector()
        for paths, tasks in (
            (("README.md", "docs/conference/README.md"), ["documentation"]),
            (
                ("docs/README.md", "scripts/select_ci_profile.py"),
                ["documentation", "ci-policy"],
            ),
        ):
            with self.subTest(paths=paths):
                selected = selector.select_matrix("push", "refs/heads/main", paths)
                self.assertEqual([row["task"] for row in selected["include"]], tasks)
                self.assertFalse(
                    selector.select_freebsd_acl("push", "refs/heads/main", paths)
                )
                self.assertFalse(
                    selector.select_full_qualification("push", "refs/heads/main", paths)
                )

        for event, ref, paths in (
            ("push", "refs/heads/main", None),
            ("push", "refs/heads/main", ()),
            ("push", "refs/heads/main", ("README.md", "src/literate_ai/cli.py")),
            ("push", "refs/heads/main", ("unclassified-input",)),
            ("push", "refs/heads/main", ("verification/current.json",)),
            ("push", "refs/heads/release/1.3.x", ("README.md",)),
            ("push", "refs/tags/v1.3.1", ("README.md",)),
            ("workflow_dispatch", "refs/heads/main", ("README.md",)),
        ):
            with self.subTest(event=event, ref=ref, paths=paths):
                rows = selector.select_matrix(event, ref, paths)["include"]
                self.assertTrue(rows)
                self.assertTrue(all("scoped" not in row for row in rows))
                self.assertEqual(
                    len([row for row in rows if row["task"] == "elixir-native"]), 6
                )
                self.assertTrue(selector.select_freebsd_acl(event, ref, paths))
                self.assertTrue(selector.select_full_qualification(event, ref, paths))

        self.assertTrue(
            selector.select_freebsd_acl(
                "push", "refs/heads/main", (".github/workflows/ci.yml",)
            )
        )

    def test_full_qualification_omits_platform_smoke_already_in_native_shards(
        self,
    ) -> None:
        selector = self.selector()
        paths = ("src/literate_ai/cli.py",)
        full = selector.select_matrix("push", "refs/heads/main", paths)["include"]
        tasks = {row["task"] for row in full}
        self.assertNotIn("platform-smoke", tasks)
        self.assertIn("windows-tests", tasks)
        self.assertIn("conformance", tasks)
        self.assertTrue(
            selector.select_full_qualification("push", "refs/heads/main", paths)
        )
        pull = selector.select_matrix("pull_request", "main", paths)["include"]
        self.assertIn("platform-smoke", {row["task"] for row in pull})
        workflow = (ROOT / ".github/workflows/ci.yml").read_text()
        for module in (
            "tests.critical.test_host_install",
            "tests.critical.test_host_self_update",
            "tests.e2e.test_cli_build_identity",
            "tests.critical.test_guarded_builder.GuardedCppBuilderTests",
        ):
            self.assertIn(module, workflow)
        self.assertIn("tests/critical", workflow)
        self.assertIn("tests/e2e", workflow)

    def test_fixture_only_changes_receive_three_native_scoped_cells(self):
        selector = self.selector()
        paths = (
            "tests/critical/test_roadmap_dependencies.py",
            "tests/critical/test_retained_posix_acl.py",
            "verification/windows-portable-fixtures-qualification.json",
            "docs/roadmap/active-work.md",
        )
        for event, ref in (("pull_request", "main"), ("push", "refs/heads/main")):
            with self.subTest(event=event):
                rows = selector.select_matrix(event, ref, paths)["include"]
                fixtures = [r for r in rows if r["task"] == "qualification-fixtures"]
                self.assertEqual(len(fixtures), 3)
                self.assertEqual(
                    {r["os"] for r in fixtures},
                    {
                        "windows-latest",
                        "macos-latest",
                        "ubuntu-latest",
                    },
                )
                self.assertTrue(all(r.get("scoped") for r in rows))
                self.assertFalse(selector.select_full_qualification(event, ref, paths))
                self.assertTrue(selector.select_freebsd_acl(event, ref, paths))
        for event, ref in (
            ("push", "refs/heads/release/1.3.x"),
            ("pull_request", "release/1.3.x"),
            ("workflow_dispatch", "refs/heads/main"),
        ):
            with self.subTest(event=event, ref=ref):
                rows = selector.select_matrix(event, ref, paths)["include"]
                self.assertTrue(all("scoped" not in r for r in rows))
                self.assertTrue(selector.select_full_qualification(event, ref, paths))

    def test_product_prs_retain_normal_cells_and_changed_fixture_cells(self):
        selector = self.selector()
        rows = selector.select_matrix(
            "pull_request",
            "main",
            (
                "src/literate_ai/application/roadmap_dependencies.py",
                "tests/critical/test_roadmap_dependencies.py",
            ),
        )["include"]
        self.assertIn("conformance", {r["task"] for r in rows})
        self.assertEqual(sum(r["task"] == "qualification-fixtures" for r in rows), 3)

    def test_native_sdk_harness_changes_select_policy_checks_not_product_builds(self):
        selector = self.selector()
        paths = (
            ".github/workflows/native-sdk-qualification.yml",
            ".github/qualifications/native_sdk/qualify_public_sdk.py",
            ".github/qualifications/native_sdk/source_transport.py",
            ".github/qualifications/native_sdk/run_cell.py",
            ".github/qualifications/native_sdk/collect_results.py",
            "tests/critical/test_native_sdk_qualification_harness.py",
            "verification/freebsd-native-sdk-qualification.json",
        )
        for event, ref in (("pull_request", "main"), ("push", "refs/heads/main")):
            with self.subTest(event=event):
                self.assertEqual(
                    [
                        r["task"]
                        for r in selector.select_matrix(event, ref, paths)["include"]
                    ],
                    ["ci-policy"],
                )
                self.assertFalse(selector.select_full_qualification(event, ref, paths))
        self.assertTrue(
            selector.select_full_qualification(
                "push",
                "refs/heads/release/1.3.x",
                paths,
            )
        )

    def test_push_diff_uses_both_endpoints_and_unknown_diff_fails_closed(self) -> None:
        selector = self.selector()
        with mock.patch.object(selector.subprocess, "run") as run:
            run.return_value = mock.Mock(returncode=0, stdout=b"README.md\0")
            self.assertEqual(selector._changed_paths("before", "after"), ("README.md",))
            self.assertEqual(run.call_args.args[0][-2:], ("before", "after"))
            # Retain the old path when a schema is moved out of its catalog.
            self.assertIn("--no-renames", run.call_args.args[0])
            run.return_value = mock.Mock(returncode=128, stdout=b"")
            self.assertIsNone(selector._changed_paths("before", "after"))
            run.side_effect = selector.subprocess.TimeoutExpired("git", 30)
            self.assertIsNone(selector._changed_paths("before", "after"))
            run.side_effect = OSError("git unavailable")
            self.assertIsNone(selector._changed_paths("before", "after"))
            run.side_effect = None
            run.return_value = mock.Mock(returncode=0, stdout=b"\xff\0")
            self.assertIsNone(selector._changed_paths("before", "after"))
            run.reset_mock()
            self.assertIsNone(selector._changed_paths("", "after"))
            run.assert_not_called()

    def test_pr_comparison_uses_one_merge_base(self):
        selector = self.selector()
        base = b"a" * 40
        head = "b" * 40
        with mock.patch.object(selector.subprocess, "run") as run:
            run.return_value = mock.Mock(returncode=0, stdout=base + b"\n")
            self.assertEqual(selector._merge_base("main", head), base.decode())
            self.assertEqual(
                run.call_args.args[0], ("git", "merge-base", "--all", "main", head)
            )
            run.return_value.stdout += b"c" * 40 + b"\n"
            self.assertEqual(selector._merge_base("main", head), "")

    def test_changed_action_pins_select_their_actual_runtime_cells(self):
        selector = self.selector()
        ci_path = ".github/workflows/ci.yml"
        sdk_path = ".github/workflows/native-sdk-qualification.yml"
        ci_before = (ROOT / ci_path).read_text()
        sdk_before = (ROOT / sdk_path).read_text()

        def update_pin(text, action, old_sha, new_sha):
            pattern = re.escape(action) + "@[0-9a-f]{40}"
            before, old_count = re.subn(pattern, action + "@" + old_sha, text)
            after, new_count = re.subn(pattern, action + "@" + new_sha, text)
            self.assertEqual((old_count, new_count), (1, 1))
            return before, after

        bazel = update_pin(
            ci_before,
            "bazel-contrib/setup-bazel",
            "104e3eea9447cdaa4b00d0fb46191a3985d26ab3",
            "f34d6a05eae3c24acab7fa54587492daeaeffdab",
        )
        old_sha = "c46abacb49f09938ca4e1702d15d836285d694cc"
        new_sha = "811efaaac0668df8bfb8308c3ec997b5ab50037b"
        freebsd = update_pin(ci_before, "vmactions/freebsd-vm", old_sha, new_sha)
        sdk = update_pin(sdk_before, "vmactions/freebsd-vm", old_sha, new_sha)
        for revisions, native_rows, expected_freebsd in (
            ({ci_path: bazel}, ["ubuntu-latest", "windows-latest"], False),
            ({ci_path: freebsd, sdk_path: sdk}, [], True),
        ):
            paths = tuple(revisions)
            with mock.patch.object(
                selector, "_workflow_versions", side_effect=revisions.__getitem__
            ):
                delta = selector._workflow_delta(paths)
            for event, ref in (("pull_request", "main"), ("push", "refs/heads/main")):
                with self.subTest(paths=paths, event=event):
                    matrix = selector.select_matrix(event, ref, paths, delta=delta)
                    self.assertEqual(
                        [row["task"] for row in matrix["include"]],
                        ["ci-policy"] + ["cpp-native"] * len(native_rows),
                    )
                    self.assertEqual(
                        [
                            row["os"]
                            for row in matrix["include"]
                            if row["task"] == "cpp-native"
                        ],
                        native_rows,
                    )
                    self.assertIs(
                        selector.select_freebsd_acl(event, ref, paths, delta=delta),
                        expected_freebsd,
                    )
                    self.assertIs(delta.freebsd_sdk, expected_freebsd)
                    self.assertFalse(
                        selector.select_full_qualification(
                            event, ref, paths, delta=delta
                        )
                    )

    def test_shared_or_unresolved_workflow_changes_use_full_coverage(self):
        selector = self.selector()
        path = ".github/workflows/ci.yml"
        baseline = (ROOT / path).read_text()
        changes = (
            None,
            (baseline, baseline.replace("contents: read", "contents: write", 1)),
            (
                baseline,
                baseline.replace("  checks:\n", "  checks:\n    env: {SHARED: true}\n"),
            ),
            (
                baseline,
                baseline.replace(
                    "if: matrix.task == 'cpp-native'", "if: matrix.task == 'unknown'", 1
                ),
            ),
            (
                baseline,
                baseline.replace(
                    "if: matrix.task == 'cpp-native'",
                    "if: matrix.task == 'cpp-native' || success()",
                    1,
                ),
            ),
        )
        for change in changes:
            with (
                self.subTest(change=changes.index(change)),
                mock.patch.object(selector, "_workflow_versions", return_value=change),
            ):
                delta = selector._workflow_delta((path,))
                for event, ref in (
                    ("pull_request", "main"),
                    ("push", "refs/heads/main"),
                ):
                    self.assertTrue(
                        selector.select_full_qualification(
                            event, ref, (path,), delta=delta
                        )
                    )
                    self.assertTrue(
                        selector.select_freebsd_acl(event, ref, (path,), delta=delta)
                    )
                    rows = selector.select_matrix(event, ref, (path,), delta=delta)[
                        "include"
                    ]
                    self.assertTrue(
                        all(
                            row in rows
                            for row in selector._matrix_rows()
                            if "scoped" not in row
                        )
                    )

    def test_scoped_workflow_edit_keeps_its_cell_in_a_mixed_main_push(self):
        selector = self.selector()
        path = ".github/workflows/ci.yml"
        baseline = (ROOT / path).read_text()
        changed = baseline.replace(
            "name: Validate framework documentation ownership",
            "name: Validate source documentation ownership",
        )
        paths = (path, "src/literate_ai/cli/render.py")
        with mock.patch.object(
            selector, "_workflow_versions", return_value=(baseline, changed)
        ):
            delta = selector._workflow_delta(paths)
        self.assertEqual(delta.tasks, {"documentation"})
        rows = selector.select_matrix("push", "refs/heads/main", paths, delta=delta)[
            "include"
        ]
        self.assertIn("documentation", {row["task"] for row in rows})
        self.assertTrue(
            selector.select_full_qualification(
                "push", "refs/heads/main", paths, delta=delta
            )
        )
        release = selector.select_matrix(
            "push", "refs/heads/release/1.4.x", paths, delta=delta
        )["include"]
        self.assertTrue(all("scoped" not in row for row in release))

    def test_broad_fallback_preserves_a_detected_documentation_action(self):
        selector = self.selector()
        path = ".github/workflows/ci.yml"
        baseline = (ROOT / path).read_text()
        edited = baseline.replace(
            "name: Validate framework documentation ownership",
            "name: Validate source documentation ownership",
        )
        shared_workflow_edit = edited.replace("contents: read", "contents: write", 1)
        mixed_step = edited.replace(
            "if: matrix.task == 'cpp-native'",
            "if: matrix.task == 'cpp-native' || success()",
            1,
        )
        for after, extra in (
            (edited, (".github/ci-matrix.json",)),
            (edited, (".github/workflows/unknown-review.yml",)),
            (shared_workflow_edit, ()),
            (mixed_step, ()),
        ):
            paths = (path, *extra)
            with mock.patch.object(
                selector, "_workflow_versions", return_value=(baseline, after)
            ):
                delta = selector._workflow_delta(paths)
            self.assertTrue(delta.broad)
            self.assertIn("documentation", delta.tasks)
            for event, ref in (("pull_request", "main"), ("push", "refs/heads/main")):
                with self.subTest(paths=paths, event=event):
                    rows = selector.select_matrix(event, ref, paths, delta=delta)[
                        "include"
                    ]
                    self.assertIn("documentation", {row["task"] for row in rows})
                    self.assertTrue(
                        all(
                            row in rows
                            for row in selector._matrix_rows()
                            if "scoped" not in row
                        )
                    )

    def test_sdk_caller_runtime_edits_select_separate_guest_but_metadata_does_not(self):
        selector = self.selector()
        path = ".github/workflows/ci.yml"
        sdk_path = ".github/workflows/native-sdk-qualification.yml"
        baseline = (ROOT / path).read_text()
        scoped = baseline.replace(
            "    uses: ./.github/workflows/native-sdk-qualification.yml",
            "    name: Native SDK control\n"
            "    uses: ./.github/workflows/native-sdk-qualification.yml",
        )
        changed = baseline.replace(
            "candidate_revision: ${{ github.sha }}",
            "candidate_revision: ${{ github.event.pull_request.head.sha }}",
        )
        for candidate, expected in ((scoped, False), (changed, True)):
            with (
                self.subTest(expected=expected),
                mock.patch.object(
                    selector, "_workflow_versions", return_value=(baseline, candidate)
                ),
            ):
                delta = selector._workflow_delta((path,))
                self.assertIs(delta.freebsd_sdk, expected)
                self.assertFalse(delta.freebsd_acl)
                self.assertFalse(delta.broad)
        unchanged_sdk = (ROOT / sdk_path).read_text()
        with mock.patch.object(
            selector,
            "_workflow_versions",
            side_effect=((baseline, changed), (unchanged_sdk, unchanged_sdk)),
        ):
            self.assertTrue(selector._workflow_delta((path, sdk_path)).freebsd_sdk)

    def test_unproved_workflow_routing_runs_every_matrix_row(self):
        selector = self.selector()
        path = ".github/workflows/ci.yml"
        baseline = (ROOT / path).read_text()
        added_condition = baseline.replace(
            "      # sample-composition",
            "      - name: Additional documentation check\n"
            "        if: ${{ matrix.task == 'documentation' }}\n"
            "        run: make documentation-check\n"
            "      # sample-composition",
        )
        anchored_caller = baseline.replace(
            "env:\n  PYTHONUNBUFFERED", "env: &review_env\n  PYTHONUNBUFFERED", 1
        ).replace(
            "candidate_revision: ${{ github.sha }}",
            "candidate_revision: ${{ github.event.pull_request.head.sha }}",
        )
        for edited, other_path, sdk in (
            (added_condition, (), False),
            (anchored_caller, (), True),
            (added_condition, (".github/workflows/unknown-review.yml",), True),
        ):
            paths = (path, *other_path)
            with mock.patch.object(
                selector, "_workflow_versions", return_value=(baseline, edited)
            ):
                delta = selector._workflow_delta(paths)
            self.assertTrue(delta.broad)
            self.assertIs(delta.freebsd_sdk, sdk)
            for event, ref in (("pull_request", "main"), ("push", "refs/heads/main")):
                with self.subTest(event=event, sdk=sdk, paths=paths):
                    self.assertEqual(
                        selector.select_matrix(event, ref, paths, delta=delta)[
                            "include"
                        ],
                        selector._matrix_rows(),
                    )
                    self.assertTrue(
                        selector.select_full_qualification(
                            event, ref, paths, delta=delta
                        )
                    )
            release_rows = selector.select_matrix(
                "pull_request", "release/1.4.x", paths, delta=delta
            )["include"]
            self.assertEqual(
                release_rows,
                [
                    row
                    for row in selector._matrix_rows()
                    if "scoped" not in row and row["task"] != "platform-smoke"
                ],
            )

    def test_sdk_qualification_remains_selected_after_shared_caller_changes(self):
        selector = self.selector()
        path = ".github/workflows/ci.yml"
        baseline = (ROOT / path).read_text()
        for after in (
            baseline.replace("  contents: read", "  contents: none", 1),
            baseline.replace(
                "  profile:\n    runs-on: ubuntu-latest",
                "  profile:\n    runs-on: ubuntu-24.04",
            ),
        ):
            self.assertNotEqual(after, baseline)
            with mock.patch.object(
                selector, "_workflow_versions", return_value=(baseline, after)
            ):
                delta = selector._workflow_delta((path,))
            self.assertTrue(delta.broad)
            self.assertTrue(delta.freebsd_sdk)
            self.assertTrue(delta.freebsd_acl)

    def test_sdk_policy_metadata_does_not_run_native_guest(self):
        selector = self.selector()
        path = ".github/workflows/native-sdk-qualification.yml"
        baseline = (ROOT / path).read_text()
        with mock.patch.object(
            selector,
            "_workflow_versions",
            return_value=(
                baseline,
                "# Scope note\n"
                + baseline.replace(
                    "name: Native FreeBSD SDK qualification", "name: Native SDK"
                ),
            ),
        ):
            self.assertFalse(selector._workflow_delta((path,)).freebsd_sdk)

    def test_sdk_caller_binds_read_only_integration_checkout(self):
        ci = load_yaml_subset((ROOT / ".github/workflows/ci.yml").read_text())
        caller = ci["jobs"]["freebsd-native-sdk"]
        self.assertEqual(caller["if"], "needs.profile.outputs.freebsd_sdk == 'true'")
        self.assertEqual(
            caller["uses"], "./.github/workflows/native-sdk-qualification.yml"
        )
        self.assertEqual(caller["permissions"], {"contents": "read"})
        self.assertNotIn("secrets", caller)
        self.assertEqual(caller["with"]["candidate_revision"], "${{ github.sha }}")
        sdk = load_yaml_subset((ROOT / caller["uses"]).read_text())
        self.assertIn("workflow_dispatch", sdk["on"])
        self.assertTrue(
            sdk["on"]["workflow_call"]["inputs"]["candidate_revision"]["required"]
        )
        self.assertEqual(sdk["permissions"], {"contents": "read"})
        steps = sdk["jobs"]["public-sdk"]["steps"]
        self.assertFalse(steps[0]["with"]["persist-credentials"])
        archive = next(
            step["run"]
            for step in steps
            if step.get("name", "").startswith("Build the exact")
        )
        self.assertIn('test "$(git rev-parse HEAD)" = "$GITHUB_SHA"', archive)
        self.assertIn('test "$(git rev-parse HEAD^2)" = "$PULL_REQUEST_HEAD"', archive)
        self.assertIn(
            '"qualification_harness_revision": os.environ["GITHUB_SHA"]', archive
        )
        self.assertIn(
            '"pull_request_head": os.environ.get("PULL_REQUEST_HEAD")', archive
        )

    def test_workflow_runs_only_the_checks_owned_by_each_scoped_profile(self) -> None:
        workflow = load_yaml_subset((ROOT / ".github/workflows/ci.yml").read_text())
        profile_steps = workflow["jobs"]["profile"]["steps"]
        profile = next(step for step in profile_steps if step.get("id") == "select")
        # The inactive receipt-evidence discovery job is a need whose result is
        # never consulted; checks still require only a successful profile.
        self.assertEqual(
            workflow["jobs"]["checks"]["needs"],
            ["profile", "receipt-evidence-discovery"],
        )
        self.assertEqual(
            workflow["jobs"]["checks"]["if"],
            "${{ !cancelled() && needs.profile.result == 'success' }}",
        )
        [schema_check] = [
            step for step in profile_steps if "make schema-check" in step.get("run", "")
        ]
        self.assertEqual(
            schema_check["if"], "steps.select.outputs.schema_preflight == 'true'"
        )
        self.assertLess(profile_steps.index(profile), profile_steps.index(schema_check))
        self.assertEqual(
            profile["env"]["CI_BASE_REF"], "${{ github.base_ref || github.ref }}"
        )
        self.assertEqual(
            profile["env"]["CI_BASE_SHA"],
            "${{ github.event.pull_request.base.sha || github.event.before }}",
        )
        self.assertEqual(
            profile["env"]["CI_HEAD_SHA"],
            "${{ github.event.pull_request.head.sha || github.sha }}",
        )
        freebsd = workflow["jobs"]["freebsd-posix-acl"]
        self.assertEqual(freebsd["needs"], "profile")
        self.assertEqual(freebsd["if"], "needs.profile.outputs.freebsd_acl == 'true'")
        macos = workflow["jobs"]["macos-qualification"]
        self.assertEqual(
            macos["needs"], ["profile", "receipt-evidence-discovery-macos"]
        )
        self.assertEqual(
            macos["if"],
            "${{ !cancelled() && needs.profile.result == 'success' && "
            "needs.profile.outputs.full_qualification == 'true' }}",
        )
        steps = workflow["jobs"]["checks"]["steps"]
        documentation_steps = [
            step for step in steps if step.get("if") == "matrix.task == 'documentation'"
        ]
        policy_steps = [
            step for step in steps if step.get("if") == "matrix.task == 'ci-policy'"
        ]
        self.assertTrue(documentation_steps)
        self.assertTrue(policy_steps)
        documentation_text = json.dumps(documentation_steps)
        self.assertIn("documentation-check", documentation_text)
        self.assertIn("public-export-check", documentation_text)
        self.assertIn("test_roadmap_goal_gate", documentation_text)
        policy_text = json.dumps(policy_steps)
        self.assertIn("tests.critical.test_ci_action_pins", policy_text)
        self.assertNotIn("make validate", documentation_text + policy_text)
        self.assertNotIn("wheel-check", documentation_text + policy_text)

    def test_windows_native_receiver_runs_once_without_xdist_contention(self) -> None:
        workflow = load_yaml_subset((ROOT / ".github/workflows/ci.yml").read_text())
        steps = workflow["jobs"]["checks"]["steps"]
        shard = next(
            step for step in steps if step.get("name") == "Run this shard's tests"
        )
        receiver = next(
            step
            for step in steps
            if step.get("name")
            == "Qualify the native receiver without xdist contention"
        )
        upload = next(
            step
            for step in steps
            if step.get("name") == "Upload the profiling trace and hotspot report"
        )
        test_id = (
            "tests/smoke/test_remote_standard_toolchains.py::"
            "RemoteStandardToolchainTests::"
            "test_actual_admitted_receiver_supplies_discovery_and_live_profile_guard"
        )
        self.assertIn(f"--deselect={test_id}", shard["run"])
        self.assertEqual(
            receiver["if"], "matrix.task == 'windows-tests' && matrix.group == 3"
        )
        self.assertEqual(receiver["timeout-minutes"], 45)
        self.assertIn("-o addopts=''", receiver["run"])
        self.assertIn(test_id, receiver["run"])
        self.assertIn(
            "profile-${{ matrix.group }}-receiver.ndjson", upload["with"]["path"]
        )
        self.assertLess(steps.index(shard), steps.index(receiver))
        self.assertLess(steps.index(receiver), steps.index(upload))

    def test_all_external_actions_use_full_commit_ids(self) -> None:
        references = []
        for path in sorted((ROOT / ".github/workflows").glob("*.y*ml")):
            for match in USES.finditer(path.read_text()):
                reference = match[1].strip().strip("\"'")
                if reference.startswith("./"):
                    continue
                references.append(reference)
                with self.subTest(workflow=path.name, reference=reference):
                    self.assertRegex(reference, "^" + PIN.pattern + "$")
        self.assertTrue(references, "pin check must inspect actual action references")

    def test_policy_rejects_tags_short_hashes_and_expressions(self) -> None:
        for reference in (
            "actions/checkout@v6",
            "actions/checkout@abcdef0",
            "${{ matrix.action }}",
        ):
            self.assertIsNone(PIN.fullmatch(reference))

    def test_elixir_matrix_requires_explicit_hex_and_unskipped_native_mix(self):
        workflow = load_yaml_subset((ROOT / ".github/workflows/ci.yml").read_text())
        all_steps = workflow["jobs"]["checks"]["steps"]
        steps = [
            step
            for step in all_steps
            if str(step.get("if", "")).startswith("matrix.task == 'elixir-native'")
        ]
        for step in all_steps:
            text = json.dumps(step)
            if any(
                marker in text
                for marker in ("elixir", "setup-beam", "LITAI_HEX", "Hex")
            ):
                with self.subTest(step=step.get("name") or step.get("uses")):
                    self.assertIn(step, steps, "Elixir steps stay in Elixir cells")
        stage = next(
            step for step in steps if "stage_elixir_hex.py" in step.get("run", "")
        )
        native = next(step for step in steps if "--junitxml=" in step.get("run", ""))
        self.assertLess(steps.index(stage), steps.index(native))
        self.assertIn("${{ matrix.hex_args }}", stage["run"])
        self.assertEqual(
            native["env"]["LITAI_ELIXIR_EXPECT_OTP"], "${{ matrix.otp_major }}"
        )
        rows = json.loads((ROOT / ".github/ci-matrix.json").read_text())
        elixir_rows = [row for row in rows if row["task"] == "elixir-native"]
        self.assertEqual(len(elixir_rows), 6)
        self.assertEqual(
            {(row["os"].split("-")[0], row["elixir"]) for row in elixir_rows},
            {
                (os_name, version)
                for os_name in ("ubuntu", "macos", "windows")
                for version in ("1.18.0", "1.20.4")
            },
        )
        for row in elixir_rows:
            self.assertEqual(row["otp_major"], row["otp"].split(".")[0])
            self.assertEqual(
                row["hex_args"],
                "--build-from-source" if row["otp_major"] == "29" else "",
            )
        selector = self.selector()
        selected = selector.select_matrix("pull_request", "main")["include"]
        selected_elixir = [row for row in selected if row["task"] == "elixir-native"]
        self.assertEqual(len(selected_elixir), 1)
        self.assertEqual(selected_elixir[0]["os"], "ubuntu-24.04")
        self.assertEqual(selected_elixir[0]["elixir"], "1.18.0")

        for event, base in (("pull_request", "release/1.2"), ("push", "")):
            with self.subTest(event=event, base=base):
                selected = selector.select_matrix(event, base)["include"]
                self.assertEqual(
                    [row for row in selected if row["task"] == "elixir-native"],
                    elixir_rows,
                    "release qualification runs every native Elixir cell",
                )
        self.assertEqual(native["env"]["LITERATE_AI_ELIXIR_MIX_QUALIFICATION"], "1")
        self.assertEqual(native["env"]["LITERATE_AI_ELIXIR_BUILD_SYSTEMS"], "1")
        self.assertEqual(
            native["env"]["LITAI_HEX_EBIN"],
            "${{ github.workspace }}/_build/elixir/hex/hex-2.5.1/ebin",
        )
        self.assertIn("test_elixir_mix_qualification.py", native["run"])
        self.assertIn("test_elixir_mix_graph_qualification.py", native["run"])
        self.assertIn("test_elixir_mix_shared_qualification.py", native["run"])
        self.assertIn("-o addopts=''", native["run"])
        gate = next(step for step in steps if step.get("shell") == "python")
        probe = compile(gate["run"], "ci.yml:elixir-native-gate", "exec")
        for counts, accepted in (
            ((18, 0, 0, 0), True),
            ((18, 0, 0, 1), False),
            ((17, 0, 0, 0), False),
            ((18, 1, 0, 0), False),
            ((18, 0, 1, 0), False),
        ):
            root = ET.Element("testsuites")
            suite = ET.SubElement(
                root,
                "testsuite",
                dict(
                    zip(
                        ("tests", "failures", "errors", "skipped"),
                        map(str, counts),
                        strict=True,
                    )
                ),
            )
            for index in range(counts[0]):
                ET.SubElement(suite, "testcase", {"name": f"fixture-{index}"})
            with (
                self.subTest(counts=counts),
                mock.patch.object(ET, "parse", return_value=ET.ElementTree(root)),
                mock.patch("builtins.print"),
            ):
                if accepted:
                    exec(probe, {})
                else:
                    with self.assertRaises(SystemExit):
                        exec(probe, {})

    def test_macos_partitions_preserve_exact_original_module_coverage(self):
        workflow = load_yaml_subset((ROOT / ".github/workflows/ci.yml").read_text())
        cells = workflow["jobs"]["macos-qualification"]["strategy"]["matrix"]["include"]
        original = {
            "3.11": (
                "test_[!nr]*.py",
                "test_r[!e]*.py",
                "test_n*.py",
                "test_re[!p]*.py",
                "test_repository_[!r]*.py",
                "test_repository_r*.py",
            ),
            # 3.14 additionally runs the retained-interpreter module (E owner F1).
            "3.14": ("test_[!nr]*.py", "test_retained_python_interpreter.py"),
        }
        modules = []
        for path in (ROOT / "tests").rglob("test*.py"):
            directory = path.parent
            while directory != ROOT / "tests":
                if not (directory / "__init__.py").is_file():
                    break
                directory = directory.parent
            else:
                modules.append(path)
        self.assertTrue(modules)
        for version, prior_patterns in original.items():
            patterns = [
                pattern
                for cell in cells
                if cell["python"] == version
                for pattern in cell["test_patterns"].split()
            ]
            for pattern in patterns:
                self.assertTrue(
                    any(fnmatchcase(path.name, pattern) for path in modules),
                    f"empty {version} partition pattern: {pattern}",
                )
            for path in modules:
                expected = int(any(fnmatchcase(path.name, p) for p in prior_patterns))
                selected = sum(fnmatchcase(path.name, p) for p in patterns)
                with self.subTest(version=version, module=path.relative_to(ROOT)):
                    self.assertEqual(selected, expected)

    def test_macos_311_former_group_3_is_split_exactly_into_three_parts(self):
        """D66: the former 3.11 "3 of 4" set, split into whole-module parts."""

        workflow = load_yaml_subset((ROOT / ".github/workflows/ci.yml").read_text())
        job = workflow["jobs"]["macos-qualification"]
        cells = [
            cell
            for cell in job["strategy"]["matrix"]["include"]
            if cell["python"] == "3.11" and cell["group"] in (3, 11, 12)
        ]
        self.assertEqual(sorted(cell["group"] for cell in cells), [3, 11, 12])
        for cell in cells:
            self.assertEqual(cell.get("gates"), "tests")
            self.assertNotIn("worker_timeout", cell)
        (run_step,) = [
            step
            for step in job["steps"]
            if step.get("name") == "Run full macOS conformance partition"
        ]
        self.assertEqual(int(run_step["timeout-minutes"]), 120)
        former = ("test_re[!p]*.py", "test_repository_[!r]*.py")
        names = [
            path.name
            for path in (ROOT / "tests").rglob("test*.py")
            if (path.parent / "__init__.py").is_file()
        ]
        expected = {n for n in names if any(fnmatchcase(n, p) for p in former)}
        self.assertTrue(expected)
        owners: dict[str, list[int]] = {}
        for cell in cells:
            for pattern in cell["test_patterns"].split():
                matched = [n for n in names if fnmatchcase(n, pattern)]
                self.assertTrue(matched, f"empty part pattern: {pattern}")
                for name in matched:
                    owners.setdefault(name, []).append(cell["group"])
        self.assertEqual(set(owners), expected)  # no omission, nothing extra
        duplicated = {
            name: groups for name, groups in owners.items() if len(groups) > 1
        }
        self.assertEqual(duplicated, {})  # no duplicates

    def test_macos_authored_native_families_have_separate_whole_module_owners(self):
        workflow = load_yaml_subset((ROOT / ".github/workflows/ci.yml").read_text())
        cells = workflow["jobs"]["macos-qualification"]["strategy"]["matrix"]["include"]
        representatives = (
            "test_authored_qualification_planning.py",
            "test_authored_reopened_native_execution.py",
            "test_authored_retained_cargo_completion_files.py",
            "test_authored_retained_cargo_native_completion.py",
        )
        for version in ("3.11", "3.14"):
            owners = []
            for module in representatives:
                matches = [
                    cell
                    for cell in cells
                    if cell["python"] == version
                    and any(
                        fnmatchcase(module, p) for p in cell["test_patterns"].split()
                    )
                ]
                self.assertEqual(len(matches), 1, (version, module))
                self.assertEqual(matches[0].get("gates"), "tests")
                owners.append(matches[0]["name"])
            self.assertEqual(len(set(owners)), len(representatives))

    def test_macos_catalog_and_project_layout_families_have_dedicated_owners(self):
        workflow = load_yaml_subset((ROOT / ".github/workflows/ci.yml").read_text())
        cells = workflow["jobs"]["macos-qualification"]["strategy"]["matrix"]["include"]
        modules = []
        for path in (ROOT / "tests").rglob("test*.py"):
            directory = path.parent
            while directory != ROOT / "tests":
                if not (directory / "__init__.py").is_file():
                    break
                directory = directory.parent
            else:
                modules.append(path.name)
        families = ("test_catalog_*.py", "test_project_layout_*.py")
        for version in ("3.11", "3.14"):
            base = [
                cell
                for cell in cells
                if cell["python"] == version and cell.get("gates") != "tests"
            ]
            self.assertEqual(len(base), 1, version)
            family_owners = []
            for family in families:
                members = [name for name in modules if fnmatchcase(name, family)]
                self.assertTrue(members, f"empty {family}")
                owners = set()
                for name in members:
                    matches = [
                        cell
                        for cell in cells
                        if cell["python"] == version
                        and any(
                            fnmatchcase(name, pattern)
                            for pattern in cell["test_patterns"].split()
                        )
                    ]
                    with self.subTest(version=version, module=name):
                        self.assertEqual(len(matches), 1)
                        self.assertEqual(matches[0].get("gates"), "tests")
                        self.assertNotIn("worker_timeout", matches[0])
                    owners.update(cell["name"] for cell in matches)
                # Each family is owned whole by one tests-only cell.
                self.assertEqual(len(owners), 1, (version, family, owners))
                family_owners.extend(owners)
            self.assertEqual(len(set(family_owners)), len(families), version)
            self.assertNotIn(base[0]["name"], family_owners)

    def test_macos_base_check_names_and_finite_failure_boundaries_remain(self):
        workflow = load_yaml_subset((ROOT / ".github/workflows/ci.yml").read_text())
        job = workflow["jobs"]["macos-qualification"]
        cells = job["strategy"]["matrix"]["include"]
        names = [cell["name"] for cell in cells]
        self.assertEqual(len(names), len(set(names)))
        # Artifact names derive from (python, group); each cell needs its own.
        identities = [(cell["python"], cell["group"]) for cell in cells]
        self.assertEqual(len(identities), len(set(identities)))
        for group in range(1, 5):
            self.assertIn(f"macos-latest / Python 3.11 ({group} of 4)", names)
        self.assertIn("macos-latest / Python 3.14 (smoke)", names)
        self.assertIs(job["continue-on-error"], False)
        self.assertEqual(job["timeout-minutes"], 240)
        run = next(
            step
            for step in job["steps"]
            if step.get("name") == "Run full macOS conformance partition"
        )
        self.assertEqual(run["timeout-minutes"], 120)
        self.assertEqual(
            run["env"]["PYTHON_TEST_WORKER_TIMEOUT"],
            "${{ matrix.worker_timeout || 3600 }}",
        )
        for cell in cells:
            owns_native_execution = any(
                fnmatchcase(module, pattern)
                for module in (
                    "test_authored_reopened_native_execution.py",
                    "test_authored_owning_admission.py",
                )
                for pattern in cell["test_patterns"].split()
            )
            expected_timeout = 6600 if owns_native_execution else 3600
            self.assertEqual(cell.get("worker_timeout", 3600), expected_timeout)
        self.assertIn("make validate", run["run"])
        self.assertIn("make python-check", run["run"])
        self.assertEqual(
            {
                (cell["python"], cell["group"])
                for cell in cells
                if cell.get("gates") != "tests"
            },
            {("3.11", 1), ("3.14", 0)},
        )

    def test_macos_diagnostics_retain_every_pattern_checkpoint_and_report(self):
        workflow = load_yaml_subset((ROOT / ".github/workflows/ci.yml").read_text())
        steps = workflow["jobs"]["macos-qualification"]["steps"]
        run = next(
            step
            for step in steps
            if step.get("name") == "Run full macOS conformance partition"
        )
        upload = next(
            step
            for step in steps
            if step.get("name") == "Upload full qualification diagnostics"
        )
        self.assertIn(
            'PYTHON_TEST_CHECKPOINT="$PWD/_build/python-test-checkpoint-$index.json"',
            run["run"],
        )
        self.assertIn(
            'PYTHON_TEST_REPORT="$PWD/_build/python-test-report-$index.json"',
            run["run"],
        )
        self.assertIn("_build/python-test-checkpoint*.json", upload["with"]["path"])
        self.assertIn("_build/python-test-report*.json", upload["with"]["path"])
        self.assertEqual(upload["if"], "always()")

    def test_linux_partitions_cover_every_whole_module_exactly_once(self):
        rows = json.loads((ROOT / ".github/ci-matrix.json").read_text())
        cells = [row for row in rows if row["task"] == "conformance"]
        modules = []
        for path in (ROOT / "tests").rglob("test*.py"):
            directory = path.parent
            while directory != ROOT / "tests":
                if not (directory / "__init__.py").is_file():
                    break
                directory = directory.parent
            else:
                modules.append(path)
        for version in ("3.11", "3.14"):
            selected = [row for row in cells if row["python"] == version]
            self.assertEqual(len(selected), 8)
            self.assertEqual({row["group"] for row in selected}, set(range(8)))
            self.assertEqual(len({row["name"] for row in selected}), 8)
            self.assertTrue(all(row["pr"] is (version == "3.11") for row in selected))
            self.assertTrue(all(row["os"] == "ubuntu-latest" for row in selected))
            base = next(row for row in selected if row["group"] == 0)
            self.assertEqual(base["name"], f"ubuntu-latest / Python {version}")
            self.assertNotIn("gates", base)
            self.assertTrue(
                all(
                    row.get("gates") == "tests" for row in selected if row["group"] != 0
                )
            )
            patterns = [
                pattern
                for cell in selected
                for pattern in cell["test_patterns"].split()
            ]
            for pattern in patterns:
                self.assertTrue(
                    any(fnmatchcase(path.name, pattern) for path in modules), pattern
                )
            for path in modules:
                with self.subTest(version=version, module=path.relative_to(ROOT)):
                    self.assertEqual(
                        sum(fnmatchcase(path.name, pattern) for pattern in patterns), 1
                    )

    def test_native_owning_cells_budget_the_complete_serial_module(self):
        workflow = load_yaml_subset((ROOT / ".github/workflows/ci.yml").read_text())
        linux = [
            row
            for row in json.loads((ROOT / ".github/ci-matrix.json").read_text())
            if row.get("task") == "conformance" and row.get("os") == "ubuntu-latest"
        ]
        macos = workflow["jobs"]["macos-qualification"]["strategy"]["matrix"]["include"]
        for cells in (linux, macos):
            owners = []
            for version in ("3.11", "3.14"):
                selected = [
                    cell
                    for cell in cells
                    if cell["python"] == version
                    and any(
                        fnmatchcase("test_authored_owning_admission.py", pattern)
                        for pattern in cell["test_patterns"].split()
                    )
                ]
                self.assertEqual(len(selected), 1, version)
                self.assertEqual(selected[0]["worker_timeout"], 6600)
                owners.extend(selected)
            self.assertEqual(len(owners), 2)
        for cell in linux:
            owns_native = any(
                fnmatchcase("test_authored_owning_admission.py", pattern)
                for pattern in cell["test_patterns"].split()
            )
            self.assertEqual(
                cell.get("worker_timeout", 3600), 6600 if owns_native else 3600
            )
        run = next(
            step
            for step in workflow["jobs"]["checks"]["steps"]
            if step.get("name") == "Run conformance gates"
        )
        self.assertEqual(
            run["env"]["PYTHON_TEST_WORKER_TIMEOUT"],
            "${{ matrix.worker_timeout || 3600 }}",
        )

    def test_linux_partition_gates_and_raw_evidence_remain_complete_and_bounded(self):
        workflow = load_yaml_subset((ROOT / ".github/workflows/ci.yml").read_text())
        job = workflow["jobs"]["checks"]
        self.assertEqual(job["timeout-minutes"], 240)
        run = next(
            step for step in job["steps"] if step.get("name") == "Run conformance gates"
        )
        self.assertEqual(run["timeout-minutes"], 180)
        self.assertEqual(run["if"], "matrix.task == 'conformance'")
        self.assertEqual(
            run["env"]["TEST_PATTERNS"], "${{ matrix.test_patterns || 'test*.py' }}"
        )
        self.assertEqual(run["env"]["GATES"], "${{ matrix.gates || 'validate' }}")
        self.assertIn("make validate PYTHON=python RUFF=ruff", run["run"])
        self.assertIn("make python-check", run["run"])
        makefile = (ROOT / "Makefile").read_text()
        self.assertIn("validate: validate-preflight", makefile)
        self.assertIn("$(MAKE) python-check skills-check installed-e2e", makefile)
        for name in (
            "Verify the installed wheel outside the checkout",
            "Upload the smoke-tested wheel and exact manifest",
        ):
            step = next(step for step in job["steps"] if step.get("name") == name)
            self.assertEqual(
                step["if"], "matrix.task == 'conformance' && matrix.gates != 'tests'"
            )
        wheel = next(
            step
            for step in job["steps"]
            if step.get("name") == "Upload the smoke-tested wheel and exact manifest"
        )
        self.assertEqual(
            wheel["with"]["name"],
            "qualified-wheel-${{ matrix.os }}-${{ matrix.python }}",
        )
        upload = next(
            step
            for step in job["steps"]
            if step.get("name") == "Upload release evidence"
        )
        self.assertEqual(upload["if"], "matrix.task == 'conformance' && (always())")
        self.assertIn("matrix.gates == 'tests'", upload["with"]["name"])
        self.assertIn("format('-partition-{0}', matrix.group)", upload["with"]["name"])
        for path in (
            "_build/evidence",
            "_build/python-test-checkpoint*.json",
            "_build/python-test-report*.json",
        ):
            self.assertIn(path, upload["with"]["path"])
        for value in (
            'PYTHON_TEST_CHECKPOINT="$PWD/_build/python-test-checkpoint-$index.json"',
            'PYTHON_TEST_REPORT="$PWD/_build/python-test-report-$index.json"',
        ):
            self.assertIn(value, run["run"])

    def test_ci_profiles_keep_all_required_linux314_partitions_together(self):
        selector = self.selector()
        all_rows = json.loads((ROOT / ".github/ci-matrix.json").read_text())
        expected = {
            row["name"]
            for row in all_rows
            if row["task"] == "conformance" and row["python"] == "3.14"
        }
        self.assertEqual(len(expected), 8)
        full = (
            ("workflow_dispatch", "main", (), selector.WorkflowDelta()),
            ("pull_request", "release/1.4", (), selector.WorkflowDelta()),
            ("push", "refs/tags/v1.4.0", (), selector.WorkflowDelta()),
            (
                "push",
                "refs/heads/main",
                ("src/literate_ai/cli.py",),
                selector.WorkflowDelta(),
            ),
            ("pull_request", "main", None, selector.WorkflowDelta(broad=True)),
            (
                "pull_request",
                "main",
                (".github/workflows/ci.yml",),
                selector.WorkflowDelta(tasks=frozenset({"conformance"})),
            ),
        )
        for event, ref, paths, delta in full:
            rows = selector.select_matrix(event, ref, paths, delta=delta)["include"]
            with self.subTest(event=event, ref=ref, paths=paths, delta=delta):
                self.assertEqual(
                    {
                        row["name"]
                        for row in rows
                        if row["task"] == "conformance" and row["python"] == "3.14"
                    },
                    expected,
                )
        delta = selector._workflow_delta((".github/ci-matrix.json",))
        self.assertTrue(delta.broad)
        rows = selector.select_matrix(
            "pull_request", "main", (".github/ci-matrix.json",), delta=delta
        )["include"]
        self.assertTrue(expected <= {row["name"] for row in rows})
        for paths in (
            ("README.md",),
            ("tests/critical/test_retained_posix_acl.py",),
            ("tests/critical/test_ci_action_pins.py",),
            ("src/literate_ai/cli.py",),
        ):
            rows = selector.select_matrix(
                "pull_request", "main", paths, delta=selector.WorkflowDelta()
            )["include"]
            with self.subTest(paths=paths):
                self.assertFalse(expected & {row["name"] for row in rows})

    def test_linux311_partitions_stay_together_on_source_prs_and_full_profiles(self):
        selector = self.selector()
        rows = json.loads((ROOT / ".github/ci-matrix.json").read_text())
        expected = {
            row["name"]
            for row in rows
            if row["task"] == "conformance" and row["python"] == "3.11"
        }
        self.assertEqual(len(expected), 8)
        for event, ref, paths, delta in (
            (
                "pull_request",
                "main",
                ("src/literate_ai/cli.py",),
                selector.WorkflowDelta(),
            ),
            ("pull_request", "main", None, selector.WorkflowDelta()),
            ("pull_request", "main", (), selector.WorkflowDelta(broad=True)),
            (
                "pull_request",
                "main",
                (".github/workflows/ci.yml",),
                selector.WorkflowDelta(tasks=frozenset({"conformance"})),
            ),
            ("workflow_dispatch", "main", (), selector.WorkflowDelta()),
            (
                "push",
                "refs/heads/main",
                ("src/literate_ai/cli.py",),
                selector.WorkflowDelta(),
            ),
            ("push", "refs/tags/v1.4.0", (), selector.WorkflowDelta()),
        ):
            with self.subTest(event=event, ref=ref, paths=paths, delta=delta):
                selected = selector.select_matrix(event, ref, paths, delta=delta)[
                    "include"
                ]
                self.assertEqual(
                    {
                        row["name"]
                        for row in selected
                        if row["task"] == "conformance" and row["python"] == "3.11"
                    },
                    expected,
                )
        for paths in (("README.md",), ("tests/critical/test_ci_action_pins.py",)):
            selected = selector.select_matrix(
                "pull_request", "main", paths, delta=selector.WorkflowDelta()
            )["include"]
            self.assertFalse(expected & {row["name"] for row in selected})


class NativeLadderCellTests(unittest.TestCase):
    """D21: the real-Bazel ladder runs in the covered Linux native cell, loudly."""

    def test_the_native_ladder_runs_with_the_opt_in_in_the_linux_native_cell(self):
        workflow = load_yaml_subset((ROOT / ".github/workflows/ci.yml").read_text())
        self.assertNotIn("native-ladder", workflow["jobs"])
        steps = workflow["jobs"]["checks"]["steps"]
        condition = "matrix.task == 'cpp-native' && (runner.os != 'Windows')"
        order = [
            "Install the framework for the real-Bazel ladder",
            "Require a direct Bazel or Bazelisk executable before the ladder",
            "Run the real-Bazel sample ladder",
            "Require the real-Bazel ladder cases to have passed",
        ]
        selected = [s for s in steps if s.get("name") in order]
        self.assertEqual([s["name"] for s in selected], order)
        for step in selected:
            self.assertEqual(step["if"], condition)
            self.assertFalse(step.get("continue-on-error"))
        ladder = selected[2]
        self.assertEqual(ladder["env"]["LITERATE_AI_NATIVE_TOOLCHAIN_TESTS"], "1")
        self.assertIn("PYTHON_TEST_PATTERN=test_sample_ladder.py", ladder["run"])
        self.assertEqual(ladder["timeout-minutes"], 90)
        guard = selected[3]["run"]
        for case in (
            "test_service_stack_uses_standard_three_node_lifecycle_with_real_bazel",
            "test_service_stack_bazel_target_produces_bytecode_and_hits_cache",
        ):
            self.assertIn(case, guard)
        # The native cell's own steps stay before the ladder.
        names = [s.get("name") for s in steps]
        self.assertLess(
            names.index("Upload native qualification evidence"), names.index(order[0])
        )


class WindowsGateLaunchTests(unittest.TestCase):
    """The step harness launches argv without a shell, so the npm shim is explicit."""

    def test_windows_npm_gates_launch_the_cmd_shim_explicitly(self):
        workflow = load_yaml_subset((ROOT / ".github/workflows/ci.yml").read_text())
        step = next(
            s
            for s in workflow["jobs"]["checks"]["steps"]
            if s.get("name") == "Validate OpenSpec and documentation"
        )
        lines = [line for line in step["run"].splitlines() if "litai_step" in line]
        self.assertEqual(len(lines), 2)
        for line in lines:
            self.assertIn(" -- cmd.exe /d /s /c npm.cmd --prefix ", line)
        self.assertEqual(
            step["run"].count("if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }"), 2
        )

    def test_windows_agent_entrypoint_and_checkout_checks_are_fail_fast(self):
        workflow = load_yaml_subset((ROOT / ".github/workflows/ci.yml").read_text())
        step = next(
            step
            for step in workflow["jobs"]["checks"]["steps"]
            if step.get("name")
            == "Validate agent entry points and portable checkout paths"
        )
        self.assertEqual(step["if"], "matrix.task == 'windows-gates'")
        self.assertEqual(step["shell"], "pwsh")
        self.assertEqual(
            step["run"].splitlines(),
            [
                "python scripts/litai_step.py --name agent-entrypoints-check -- "
                "python -m literate_ai.cli --json project agent-entrypoints .",
                "if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }",
                "python scripts/litai_step.py --name checkout-portability-check -- "
                "python -m scripts.check_checkout_portability",
                "if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }",
            ],
        )


class ReleaseGateInputTests(unittest.TestCase):
    """The E4 job checks its pre-E4 inputs before the long gate, never fakes them."""

    def test_pre_e4_inputs_are_required_on_release_workers(self):
        workflow = load_yaml_subset((ROOT / ".github/workflows/ci.yml").read_text())
        job = workflow["jobs"]["release-gate"]
        # Only the single-use runner minted for this exact run and platform
        # matches, and the job refuses any other run, head, ref or checkout.
        self.assertEqual(
            job["runs-on"],
            ["self-hosted", "litai-e4-${{ github.run_id }}-${{ matrix.platform }}"],
        )
        names = [step.get("name") for step in job["steps"]]
        self.assertEqual(names[0], "Require the run this runner was minted for")
        self.assertEqual(names[1], None)  # the checkout
        self.assertEqual(
            names[2], "Require the checkout to be the minted execution commit"
        )
        run_check, checkout_check = job["steps"][0]["run"], job["steps"][2]["run"]
        # D82: the execution commit/ref (github.sha / github.ref: a pull
        # request's merge commit) and the API head are separate names.
        for line in (
            'test "${LITAI_E4_EXPECTED_RUN_ID:-}" = "${{ github.run_id }}"',
            'test "${LITAI_E4_EXPECTED_RUN_ATTEMPT:-}" = "${{ github.run_attempt }}"',
            'test "${LITAI_E4_EXPECTED_EVENT:-}" = "${{ github.event_name }}"',
            'test "${LITAI_E4_EXPECTED_EXECUTION_SHA:-}" = "${{ github.sha }}"',
            'test "${LITAI_E4_EXPECTED_EXECUTION_REF:-}" = "${{ github.ref }}"',
            'test "${LITAI_E4_EXPECTED_HEAD_SHA:-}" = '
            '"${{ github.event.pull_request.head.sha }}"',
            'test "${LITAI_E4_EXPECTED_BASE_SHA:-}" = '
            '"${{ github.event.pull_request.base.sha }}"',
            'test "${LITAI_E4_EXPECTED_HEAD_SHA:-}" = "${{ github.sha }}"',
            'test -z "${LITAI_E4_EXPECTED_BASE_SHA:-}"',
        ):
            self.assertIn(line, run_check)
        for line in (
            'test "$(git rev-parse HEAD)" = "${LITAI_E4_EXPECTED_EXECUTION_SHA}"',
            'test "$(git rev-list --parents -n1 HEAD | wc -w)" -eq 3',
            'test "$(git rev-parse HEAD^1)" = "${LITAI_E4_EXPECTED_BASE_SHA}"',
            'test "$(git rev-parse HEAD^2)" = "${LITAI_E4_EXPECTED_HEAD_SHA}"',
            'test -z "$(git status --porcelain --untracked-files=all)"',
        ):
            self.assertIn(line, checkout_check)
        # The overloaded @1 names (one value for two commits) are gone.
        text = (ROOT / ".github/workflows/ci.yml").read_text()
        for removed in ("LITAI_E4_EXPECTED_SHA", "LITAI_E4_EXPECTED_REF"):
            self.assertIsNone(re.search(rf"{removed}(?![A-Z_])", text))
        # Every variable the job reads is one the single producer sets.
        from literate_ai.adapters.release_runner_admission import (
            expected_job_environment,
        )
        from tests.critical.test_release_runner_admission import MINTED_PR

        produced = set(expected_job_environment(MINTED_PR))
        read = set(re.findall(r"LITAI_E4_EXPECTED_[A-Z_]+", run_check + checkout_check))
        self.assertEqual(read, produced)
        assertion = (
            "Require the committed current test assertion before the release gate"
        )
        cli = "Require the live coding CLI the samples gate runs"
        self.assertLess(names.index(assertion), names.index("Run the release gate"))
        self.assertLess(names.index(cli), names.index("Run the release gate"))
        steps = {step.get("name"): step for step in job["steps"]}
        self.assertEqual(
            steps[assertion]["run"],
            "python -m literate_ai.cli project test-receipt require-current "
            "--project .",
        )
        # Nothing in the job writes or updates a receipt.
        text = (ROOT / ".github/workflows/ci.yml").read_text()
        job_text = text[text.index("\n  release-gate:\n") :]
        for forbidden in ("test-receipt update", "test-receipt finalize", "--update"):
            self.assertNotIn(forbidden, job_text)

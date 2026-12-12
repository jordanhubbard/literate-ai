"""End-to-end baseline, clean-merge, reviewed-resolution and rollback proofs."""

from __future__ import annotations

import json
import os
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from literate_ai.adapters.project_update_apply import apply_project_update
from literate_ai.adapters.project_updates import (
    FilesystemProjectUpdateAdapter,
    ProjectUpdateError,
)
from literate_ai.adapters.update_merge import (
    CHECKPOINT,
    UpdateBases,
    digest,
    recover_bases,
)
from literate_ai.contracts import (
    ContentIdentity,
    ProjectUpdateClassification,
)
from tests.support.fixtures_test_project_update_adapter import _origin
from tests.support.root_parent_adapter import RootParentProjectInitializationAdapter

BASE = b"first\n" + b"context\n" * 10 + b"last\n"
OURS = BASE.replace(b"first", b"local first")
THEIRS = BASE.replace(b"last", b"upstream last")
MERGED = OURS.replace(b"last", b"upstream last")


class HistoricalTransportRecoveryTests(unittest.TestCase):
    REVISION = "a" * 40

    def recover(self, url, scope):
        """Run base recovery for one recorded locator; return calls and bases."""
        from types import SimpleNamespace

        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        root = Path(directory.name)
        bases = UpdateBases(root)
        origin = replace(_origin("a", "1.0.0"), repository_url=url)
        ref = f"git:{url}@{self.REVISION}"
        if scope == "catalog":
            bases.sources[".gitignore"] = ref
        item = SimpleNamespace(
            path=".gitignore",
            classification=ProjectUpdateClassification.CONFLICT,
            baseline_identity=ContentIdentity.parse_uri(digest(BASE)),
        )
        calls = []

        def read(reference, paths):
            calls.append((reference, paths))
            return {"wrong": b"wrong bytes", "exact": BASE}

        recover_bases(
            root,
            (item,),
            bases,
            read,
            origin=origin if scope == "framework" else None,
        )
        self.assertEqual(origin.repository_url, url)
        if scope == "catalog":
            self.assertEqual(bases.sources[".gitignore"], ref)
        self.assertFalse((root / CHECKPOINT).exists())
        return calls, bases, item

    def test_scp_initialization_and_catalog_recover_only_exact_historical_bytes(self):
        for scope in ("framework", "catalog"):
            with self.subTest(scope=scope):
                calls, bases, item = self.recover(
                    "git@github.com:NVIDIA-dev/literate-ai.git", scope
                )
                self.assertEqual(len(calls), 1)
                reference, paths = calls[0]
                self.assertEqual(
                    reference.repository_url,
                    "ssh://git@github.com/NVIDIA-dev/literate-ai",
                )
                self.assertEqual(reference.requested_revision, self.REVISION)
                self.assertIn(".gitignore", paths)
                self.assertEqual(bases.get(item.baseline_identity), BASE)
                self.assertNotIn(digest(b"wrong bytes"), bases.blobs)

    def test_recorded_urls_keep_their_transport(self):
        for url in (
            "ssh://git@github.com/owner/private.git",
            "https://github.com/owner/public.git",
            "ssh://git@git.example.com/team/repo.git",
        ):
            for scope in ("framework", "catalog"):
                with self.subTest(url=url, scope=scope):
                    calls, bases, item = self.recover(url, scope)
                    self.assertEqual(
                        [reference.repository_url for reference, _ in calls], [url]
                    )
                    self.assertEqual(bases.get(item.baseline_identity), BASE)

    def test_unusable_historical_locator_leaves_conflict_unresolved(self):
        for url in (
            "git@git.example.com:team/repo.git",
            "deploy@github.com:owner/repo.git",
            "git@github.com:owner/repo/extra.git",
            "relative/path",
        ):
            for scope in ("framework", "catalog"):
                with self.subTest(url=url, scope=scope):
                    calls, bases, item = self.recover(url, scope)
                    self.assertEqual(calls, [])
                    self.assertIsNone(bases.get(item.baseline_identity))


class FrameworkMergeTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name) / "project"
        self.origin = _origin("a", "0.2.0")
        RootParentProjectInitializationAdapter(
            standard_binding_provider=lambda: None,
            initialization_origin_provider=lambda: self.origin,
        ).initialize(self.root, empty=True, source_intelligence_provider="none")
        self.target = self.root / "litai" / ".gitignore"
        self.checkpoint = self.root / "litai" / CHECKPOINT
        self.target.write_bytes(OURS)
        bases = UpdateBases(self.root)
        bases.advance("framework", "litai/.gitignore", BASE)
        bases.write()
        self.upstream = {"litai/.gitignore": THEIRS}
        self.addCleanup(patch.stopall)
        patch(
            "literate_ai.adapters.project_updates._upstream_template",
            side_effect=lambda _: self.upstream,
        ).start()
        patch(
            "literate_ai.adapters.project_update_apply._upstream_template",
            side_effect=lambda _: self.upstream,
        ).start()
        self.adapter = FilesystemProjectUpdateAdapter(
            origin_provider=lambda: self.origin
        )

    def item(self, plan):
        return next(item for item in plan.files if item.path == "litai/.gitignore")

    def test_two_consecutive_updates_preserve_overlay_and_advance_base(self):
        before = self.checkpoint.read_bytes()
        plan = self.adapter.plan(self.root)
        self.assertEqual(
            self.item(plan).classification, ProjectUpdateClassification.MERGEABLE
        )
        self.assertEqual(self.checkpoint.read_bytes(), before)
        self.assertEqual(self.target.read_bytes(), OURS)
        if os.name != "nt":
            self.target.chmod(0o755)
        applied = apply_project_update(plan, self.root)
        self.assertEqual(applied.merged, ("litai/.gitignore",))
        self.assertEqual(self.target.read_bytes(), MERGED)
        if os.name != "nt":
            self.assertEqual(self.target.stat().st_mode & 0o777, 0o755)
        self.assertEqual(
            self.item(self.adapter.plan(self.root)).classification,
            ProjectUpdateClassification.LOCAL_ONLY,
        )
        self.upstream["litai/.gitignore"] = THEIRS.replace(
            b"upstream last", b"new last"
        )
        apply_project_update(self.adapter.plan(self.root), self.root)
        self.assertEqual(
            self.target.read_bytes(), MERGED.replace(b"upstream last", b"new last")
        )
        bases = UpdateBases(self.root)
        self.assertEqual(
            bases.get(bases.identities("framework")["litai/.gitignore"]),
            self.upstream["litai/.gitignore"],
        )

    def test_failed_validation_restores_files_and_checkpoint_exactly(self):
        before = self.checkpoint.read_bytes()

        def reject(_root):
            self.assertEqual(self.target.read_bytes(), MERGED)
            raise ValueError("invalid prospective authority")

        with self.assertRaisesRegex(ValueError, "invalid prospective"):
            apply_project_update(
                self.adapter.plan(self.root), self.root, validator=reject
            )
        self.assertEqual(self.target.read_bytes(), OURS)
        self.assertEqual(self.checkpoint.read_bytes(), before)

    def test_stale_input_refuses_before_writes(self):
        plan = self.adapter.plan(self.root)
        self.target.write_bytes(b"concurrent edit\n")
        with self.assertRaises(ProjectUpdateError) as caught:
            apply_project_update(plan, self.root)
        self.assertEqual(caught.exception.code, "project.update_local_changed")
        self.assertEqual(self.target.read_bytes(), b"concurrent edit\n")

    def test_cyclic_upstream_roadmap_is_rejected_before_files_or_baseline_change(self):
        queue = "litai/docs/roadmap/active-work.md"
        before_queue = (self.root / queue).read_bytes()
        self.upstream[queue] = (
            b"# Work\n\n### [ ] AAA-001 -- Cyclic\n"
            b"- **Completion prerequisites:** AAA-001\n"
        )
        before_checkpoint = self.checkpoint.read_bytes()
        plan = self.adapter.plan(self.root)
        with self.assertRaises(ProjectUpdateError) as caught:
            apply_project_update(plan, self.root)
        self.assertEqual(caught.exception.code, "roadmap.dependency_cycle")
        self.assertEqual((self.root / queue).read_bytes(), before_queue)
        self.assertEqual(self.target.read_bytes(), OURS)
        self.assertEqual(self.checkpoint.read_bytes(), before_checkpoint)

    def test_tampered_base_fails_closed(self):
        path = self.checkpoint
        document = json.loads(path.read_bytes())
        document["blobs"][digest(BASE)] = "d3Jvbmc="
        path.write_text(json.dumps(document))
        with self.assertRaises(ProjectUpdateError) as caught:
            self.adapter.plan(self.root)
        self.assertEqual(caught.exception.code, "project.update_base_invalid")

    def _review_file(self, reviews: list[dict]) -> Path:
        path = Path(self.temporary.name) / "resolutions.json"
        path.write_text(json.dumps({"conflict_reviews": reviews}), encoding="utf-8")
        return path

    def test_conflict_diffs_supply_verified_base_unavailable_and_binary_placeholders(
        self,
    ):
        from literate_ai.adapters.project_update_conflicts import (
            framework_conflict_diffs,
        )

        # Overlapping edits on line 1 produce CONFLICT with verified base bytes.
        local_overlap = BASE.replace(b"first", b"local overlap")
        upstream_overlap = BASE.replace(b"first", b"upstream overlap")
        self.target.write_bytes(local_overlap)
        self.upstream["litai/.gitignore"] = upstream_overlap
        with patch(
            "literate_ai.adapters.project_update_conflicts._upstream_template",
            side_effect=lambda *_a, **_kw: self.upstream,
        ):
            plan = self.adapter.plan(self.root)
            item = self.item(plan)
            self.assertEqual(item.classification, ProjectUpdateClassification.CONFLICT)
            self.assertEqual(item.base_text, BASE.decode("utf-8"))
            self.assertIsNone(item.merged_text)
            diffs = framework_conflict_diffs(self.root, plan)
            self.assertEqual(len(diffs), 1)
            self.assertEqual(diffs[0]["path"], "litai/.gitignore")
            self.assertEqual(diffs[0]["base_status"], "verified")
            self.assertEqual(diffs[0]["base"], BASE.decode("utf-8"))
            self.assertEqual(diffs[0]["ours"], local_overlap.decode("utf-8"))
            self.assertEqual(diffs[0]["theirs"], upstream_overlap.decode("utf-8"))
            self.assertIn("||||||| base", diffs[0]["unified_diff"])
            self.assertEqual(diffs[0]["file_identity"], item.identity.to_dict())

            # Unavailable base stays CONFLICT with base_status=unavailable.
            document = json.loads(self.checkpoint.read_bytes())
            document["blobs"].pop(digest(BASE), None)
            self.checkpoint.write_text(json.dumps(document))
            self.target.write_bytes(OURS)
            self.upstream["litai/.gitignore"] = THEIRS
            unavailable_plan = self.adapter.plan(self.root)
            unavailable_item = self.item(unavailable_plan)
            self.assertEqual(
                unavailable_item.classification, ProjectUpdateClassification.CONFLICT
            )
            self.assertIsNone(unavailable_item.base_text)
            unavailable_diffs = framework_conflict_diffs(self.root, unavailable_plan)
            self.assertEqual(unavailable_diffs[0]["base_status"], "unavailable")
            self.assertIsNone(unavailable_diffs[0]["base"])

            # Binary payloads (NUL, invalid UTF-8) stay CONFLICT and omit bytes.
            for payload in (b"\x00binary-ours", b"\xff\xfeinvalid-utf8"):
                with self.subTest(payload=payload):
                    bases = UpdateBases(self.root)
                    bases.advance("framework", "litai/.gitignore", b"\x00binary-base")
                    bases.write()
                    self.target.write_bytes(payload)
                    self.upstream["litai/.gitignore"] = b"\x00binary-theirs"
                    binary_plan = self.adapter.plan(self.root)
                    self.assertEqual(
                        self.item(binary_plan).classification,
                        ProjectUpdateClassification.CONFLICT,
                    )
                    binary_diffs = framework_conflict_diffs(self.root, binary_plan)
                    self.assertEqual(
                        binary_diffs[0]["ours"], "(binary content omitted)\n"
                    )
                    self.assertEqual(
                        binary_diffs[0]["theirs"], "(binary content omitted)\n"
                    )

    def test_reviewed_resolutions_apply_all_decisions_and_advance_base(self):
        from literate_ai.adapters.update_merge import load_resolutions

        local_overlap = BASE.replace(b"first", b"local first")
        upstream_overlap = BASE.replace(b"first", b"upstream first")

        for decision, expected_bytes, next_class in (
            (
                "merge",
                BASE.replace(b"first", b"local + upstream first"),
                ProjectUpdateClassification.LOCAL_ONLY,
            ),
            ("keep-local", local_overlap, ProjectUpdateClassification.LOCAL_ONLY),
            ("take-upstream", upstream_overlap, ProjectUpdateClassification.UNCHANGED),
        ):
            with self.subTest(decision=decision):
                bases = UpdateBases(self.root)
                bases.advance("framework", "litai/.gitignore", BASE)
                bases.write()
                self.target.write_bytes(local_overlap)
                self.upstream["litai/.gitignore"] = upstream_overlap
                plan = self.adapter.plan(self.root)
                item = self.item(plan)
                self.assertEqual(
                    item.classification, ProjectUpdateClassification.CONFLICT
                )
                review = {
                    "schema": "literate-ai/project-update-conflict-review@1",
                    "path": "litai/.gitignore",
                    "file_identity": item.identity.to_dict(),
                    "decision": decision,
                    "rationale": f"Reviewed {decision} choice",
                    "merged_text": (
                        expected_bytes.decode("utf-8") if decision == "merge" else None
                    ),
                }
                resolutions = load_resolutions(self._review_file([review]), plan.files)
                applied = apply_project_update(plan, self.root, resolutions=resolutions)
                self.assertEqual(self.target.read_bytes(), expected_bytes)
                self.assertEqual(len(applied.resolutions), 1)
                self.assertTrue(applied.resolutions[0]["applied"])
                if decision == "merge":
                    self.assertEqual(applied.merged, ("litai/.gitignore",))
                else:
                    self.assertEqual(applied.merged, ())
                self.assertEqual(
                    self.item(self.adapter.plan(self.root)).classification, next_class
                )
                # Consecutive non-overlapping upstream edit merges cleanly on top.
                upstream_v2 = upstream_overlap.replace(b"last", b"upstream v2 last")
                self.upstream["litai/.gitignore"] = upstream_v2
                plan_v2 = self.adapter.plan(self.root)
                expected_v2_class = (
                    ProjectUpdateClassification.UPSTREAM_ONLY
                    if decision == "take-upstream"
                    else ProjectUpdateClassification.MERGEABLE
                )
                self.assertEqual(self.item(plan_v2).classification, expected_v2_class)
                apply_project_update(plan_v2, self.root)
                self.assertEqual(
                    self.target.read_bytes(),
                    expected_bytes.replace(b"last", b"upstream v2 last"),
                )

    def test_refusals_preserve_overlapping_binary_unsafe_paths_and_stale_resolutions(
        self,
    ):
        from literate_ai.adapters.update_merge import load_resolutions, safe_path

        # Overlapping conflict is refused without writing conflict markers.
        local_overlap = BASE.replace(b"first", b"local first")
        upstream_overlap = BASE.replace(b"first", b"upstream first")
        self.target.write_bytes(local_overlap)
        self.upstream["litai/.gitignore"] = upstream_overlap
        plan = self.adapter.plan(self.root)
        applied = apply_project_update(plan, self.root)
        self.assertIn("litai/.gitignore", applied.refused["conflict"])
        self.assertEqual(self.target.read_bytes(), local_overlap)
        self.assertNotIn(b"<<<<<<<", self.target.read_bytes())

        # Unsafe paths fail closed.
        for bad_path in (
            "../escape",
            ".git/config",
            "a\\b",
            "C:drive",
            "",
        ):
            with self.assertRaises(ProjectUpdateError) as caught:
                safe_path(self.root, bad_path)
            self.assertEqual(caught.exception.code, "project.update_path_unsafe")

        if os.name != "nt":
            # Symlink on a tracked UpdateBases target fails during base loading;
            # a symlink on a non-base target fails with project.update_path_unsafe.
            self.target.write_bytes(BASE)
            self.upstream["litai/.gitignore"] = THEIRS
            symlink_plan = self.adapter.plan(self.root)
            other = self.root / "other.txt"
            other.write_bytes(b"other\n")
            self.target.unlink()
            self.target.symlink_to(other)
            try:
                with self.assertRaises(ProjectUpdateError) as caught:
                    apply_project_update(symlink_plan, self.root)
                self.assertEqual(caught.exception.code, "project.update_base_invalid")
            finally:
                self.target.unlink()
                self.target.write_bytes(local_overlap)
                self.upstream["litai/.gitignore"] = upstream_overlap

            # Direct symlink check on an apply target outside UpdateBases.
            link_rel = "litai/link-target.md"
            link_path = self.root / link_rel
            link_path.symlink_to(other)
            try:
                from literate_ai.contracts.project_updates import (
                    ProjectUpdateFile,
                    ProjectUpdatePlan,
                )

                link_plan = ProjectUpdatePlan(
                    project_identity=symlink_plan.project_identity,
                    baseline_identity=symlink_plan.baseline_identity,
                    previous_origin=symlink_plan.previous_origin,
                    upstream_origin=symlink_plan.upstream_origin,
                    files=(
                        ProjectUpdateFile(
                            path=link_rel,
                            classification=ProjectUpdateClassification.UPSTREAM_ONLY,
                            baseline_identity=ContentIdentity.parse_uri(digest(BASE)),
                            local_identity=ContentIdentity.parse_uri(digest(BASE)),
                            upstream_identity=ContentIdentity.parse_uri(digest(THEIRS)),
                        ),
                    ),
                )
                self.upstream[link_rel] = THEIRS
                with self.assertRaises(ProjectUpdateError) as caught:
                    apply_project_update(link_plan, self.root)
                self.assertEqual(caught.exception.code, "project.update_path_unsafe")
            finally:
                self.upstream.pop(link_rel, None)
                link_path.unlink(missing_ok=True)

        # Invalid/stale resolution envelopes fail closed.
        item = self.item(plan)
        valid_review = {
            "schema": "literate-ai/project-update-conflict-review@1",
            "path": "litai/.gitignore",
            "file_identity": item.identity.to_dict(),
            "decision": "merge",
            "rationale": "valid rationale",
            "merged_text": "clean merged\n",
        }
        bad_cases = [
            [
                {
                    **valid_review,
                    "file_identity": {"algorithm": "sha256", "digest": "0" * 64},
                }
            ],
            [{**valid_review, "path": "litai/nonexistent.md"}],
            [valid_review, valid_review],
            [{**valid_review, "rationale": "   "}],
            [{**valid_review, "merged_text": "bad\x00nul"}],
            [{**valid_review, "decision": "delete-everything"}],
            [{**valid_review, "schema": "literate-ai/wrong@1"}],
        ]
        for reviews in bad_cases:
            with self.assertRaises(ProjectUpdateError) as caught:
                load_resolutions(self._review_file(reviews), plan.files)
            self.assertEqual(caught.exception.code, "project.update_resolution_invalid")

        # Resolution targeting a non-conflict (LOCAL_ONLY) item is rejected.
        self.upstream["litai/.gitignore"] = BASE
        local_only_plan = self.adapter.plan(self.root)
        local_only_item = self.item(local_only_plan)
        self.assertEqual(
            local_only_item.classification, ProjectUpdateClassification.LOCAL_ONLY
        )
        with self.assertRaises(ProjectUpdateError) as caught:
            load_resolutions(
                self._review_file(
                    [
                        {
                            **valid_review,
                            "file_identity": local_only_item.identity.to_dict(),
                        }
                    ]
                ),
                local_only_plan.files,
            )
        self.assertEqual(caught.exception.code, "project.update_resolution_invalid")

    def test_contained_root_cli_exposes_conflict_diffs_and_applies_reviewed_resolution(
        self,
    ):
        import io

        from literate_ai.cli.dispatch import main

        local_overlap = BASE.replace(b"first", b"local first")
        upstream_overlap = BASE.replace(b"first", b"upstream first")
        merged_overlap = BASE.replace(b"first", b"reviewed merged first")
        self.target.write_bytes(local_overlap)
        self.upstream["litai/.gitignore"] = upstream_overlap

        def run_cli(*argv):
            stdout, stderr = io.StringIO(), io.StringIO()
            with (
                patch.dict(os.environ, {"LITAI_NO_SELF_UPDATE": "1"}),
                patch(
                    "literate_ai.cli.project.FilesystemProjectUpdateAdapter",
                    side_effect=lambda **kw: FilesystemProjectUpdateAdapter(
                        origin_provider=lambda: self.origin, **kw
                    ),
                ),
                patch(
                    "literate_ai.adapters.project_update_conflicts._upstream_template",
                    side_effect=lambda *_a, **_kw: self.upstream,
                ),
            ):
                code = main(
                    ["--json", "update", str(self.root), *argv],
                    stdout=stdout,
                    stderr=stderr,
                )
            return code, json.loads(stdout.getvalue() or stderr.getvalue())

        before_checkpoint = self.checkpoint.read_bytes()
        code, planned = run_cli()
        self.assertEqual(code, 0, planned)
        result = planned["result"]
        self.assertEqual(result["mode"], "read-only-plan")
        diffs = result["framework"]["conflict_diffs"]
        self.assertEqual(len(diffs), 1)
        self.assertEqual(diffs[0]["base_status"], "verified")
        self.assertEqual(diffs[0]["base"], BASE.decode("utf-8"))
        self.assertEqual(self.target.read_bytes(), local_overlap)
        self.assertEqual(self.checkpoint.read_bytes(), before_checkpoint)

        review_path = self._review_file(
            [
                {
                    "schema": "literate-ai/project-update-conflict-review@1",
                    "path": "litai/.gitignore",
                    "file_identity": diffs[0]["file_identity"],
                    "decision": "merge",
                    "rationale": "Combine local and upstream ignore rules",
                    "merged_text": merged_overlap.decode("utf-8"),
                }
            ]
        )

        # --resolutions without --apply fails closed.
        code, rejected = run_cli("--resolutions", str(review_path))
        self.assertEqual(code, 2, rejected)
        self.assertEqual(
            rejected["error"]["code"], "repository_update.resolution_requires_apply"
        )
        self.assertEqual(self.target.read_bytes(), local_overlap)

        # Validation failure during apply rolls back file and checkpoint.
        with patch(
            "literate_ai.cli.project.validate_project",
            side_effect=ProjectUpdateError("project.invalid", "rejected"),
        ):
            code, failed = run_cli("--apply", "--resolutions", str(review_path))
        self.assertEqual(code, 2, failed)
        self.assertEqual(self.target.read_bytes(), local_overlap)
        self.assertEqual(self.checkpoint.read_bytes(), before_checkpoint)

        # Successful apply writes reviewed merge and advances UpdateBases.
        with patch("literate_ai.cli.project.validate_project", return_value={}):
            code, applied = run_cli("--apply", "--resolutions", str(review_path))
        self.assertEqual(code, 0, applied)
        self.assertEqual(applied["result"]["mode"], "applied")
        self.assertEqual(
            applied["result"]["framework"]["applied"]["merged"], ["litai/.gitignore"]
        )
        self.assertEqual(self.target.read_bytes(), merged_overlap)
        bases = UpdateBases(self.root)
        self.assertEqual(
            bases.get(bases.identities("framework")["litai/.gitignore"]),
            upstream_overlap,
        )


class CatalogMergeTests(unittest.TestCase):
    def setUp(self):
        from literate_ai.adapters.project_initialization import (
            FilesystemProjectInitializationAdapter,
        )
        from literate_ai.adapters.repository_catalogs import InheritedCatalogPlan
        from literate_ai.adapters.repository_updates import (
            FilesystemRepositoryUpdateAdapter,
        )
        from tests.support.fixtures_test_repository_updates import (
            fixture,
            flavor_item,
            origin,
        )

        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name) / "project"
        selection, _root_node, child, lineage = fixture()
        self.item = flavor_item(child, "lang-python", "lang-python")
        self.catalogs = InheritedCatalogPlan(lineage, (self.item,))
        FilesystemProjectInitializationAdapter(
            standard_binding_provider=lambda: None,
            initialization_origin_provider=origin,
            repository_lineage_resolver=lambda _: lineage,
            repository_catalog_planner=lambda _: self.catalogs,
        ).initialize(
            self.root,
            empty=True,
            source_intelligence_provider="none",
            parent_selection=selection,
            flavor_selectors=("+python", "+macos"),
        )
        self.adapter = FilesystemRepositoryUpdateAdapter(
            lineage_resolver=lambda _: self.catalogs.lineage,
            catalog_planner=lambda _: self.catalogs,
        )
        self.source_path = "flavors/lang-python/flavor.md"
        self.path = "litai/flavors/lang-python/flavor.md"
        self.target = self.root / self.path
        self.base = self.target.read_bytes()
        # Separate edits by the entire original document. Both remain valid Markdown.
        self.ours = self.base + b"\nLocal policy\n"
        self.target.write_bytes(self.ours)

    def upstream(self, prefix):
        self.catalogs = replace(
            self.catalogs,
            items=(
                replace(
                    self.item,
                    files=tuple(
                        replace(
                            file, content=file.content.replace(b"\n", b"\n" + prefix, 1)
                        )
                        if file.destination == self.source_path
                        else file
                        for file in self.item.files
                    ),
                ),
            ),
        )

    def test_public_cli_merges_framework_and_catalog_in_one_transaction(self):
        from argparse import Namespace
        from types import SimpleNamespace

        from literate_ai.cli.project import update_project_from_args
        from tests.support.fixtures_test_repository_updates import origin

        self.upstream(b"# Parent\n")
        framework_target = self.root / "litai" / ".gitignore"
        framework_target.write_bytes(OURS)
        bases = UpdateBases(self.root)
        bases.advance("framework", "litai/.gitignore", BASE)
        bases.write()
        before = {
            path.relative_to(self.root): path.read_bytes()
            for path in self.root.rglob("*")
            if path.is_file()
        }
        should_fail = True

        def validate(_root, **_kwargs):
            self.assertEqual(framework_target.read_bytes(), MERGED)
            self.assertIn(b"Parent", self.target.read_bytes())
            if should_fail:
                raise ValueError("reject complete prospective project")
            return {}

        def framework_adapter(**kwargs):
            return FilesystemProjectUpdateAdapter(origin_provider=origin, **kwargs)

        args = Namespace(
            path=self.root,
            apply=True,
            adopt_added=False,
            record_work_items=False,
            review_conflicts=False,
        )
        with (
            patch(
                "literate_ai.cli.project._repository_fetch_provider",
                return_value=SimpleNamespace(
                    deadline_evidence={}, update_blobs=lambda *_: {}
                ),
            ),
            patch(
                "literate_ai.cli.project.resolve_repository_lineage",
                return_value=self.catalogs.lineage,
            ),
            patch(
                "literate_ai.cli.project.plan_inherited_catalogs",
                side_effect=lambda *_: self.catalogs,
            ),
            patch(
                "literate_ai.cli.project.FilesystemProjectUpdateAdapter",
                side_effect=framework_adapter,
            ),
            patch(
                "literate_ai.adapters.project_updates._upstream_template",
                return_value={"litai/.gitignore": THEIRS},
            ),
            patch(
                "literate_ai.adapters.project_update_apply._upstream_template",
                return_value={"litai/.gitignore": THEIRS},
            ),
            patch(
                "literate_ai.adapters.project_update_conflicts._upstream_template",
                return_value={"litai/.gitignore": THEIRS},
            ),
            patch("literate_ai.cli.project.validate_project", side_effect=validate),
        ):
            from literate_ai.cli.errors import CliFailure

            with self.assertRaises(CliFailure):
                update_project_from_args(args)
            after = {
                path.relative_to(self.root): path.read_bytes()
                for path in self.root.rglob("*")
                if path.is_file()
            }
            self.assertEqual(after, before)
            should_fail = False
            result = update_project_from_args(args)
        self.assertEqual(result["framework"]["applied"]["merged"], ["litai/.gitignore"])
        self.assertEqual(result["repository_lineage"]["applied"]["merged"], [self.path])
        self.assertTrue(self.target.read_bytes().endswith(b"Local policy\n"))

    def test_catalog_reviewed_resolution_advances_base_and_rejects_conflicting_flags(
        self,
    ):
        from argparse import Namespace
        from types import SimpleNamespace

        from literate_ai.adapters.project_update_conflicts import lineage_conflict_diffs
        from literate_ai.cli.errors import CliFailure
        from literate_ai.cli.project import update_project_from_args
        from tests.support.fixtures_test_repository_updates import origin

        # Make overlapping edits at the exact same location in the flavor doc.
        local_overlap = self.base.replace(b"\n", b"\n# Local overlap\n", 1)
        self.target.write_bytes(local_overlap)
        self.upstream(b"# Upstream overlap\n")

        planned = self.adapter.plan(self.root)
        diffs = lineage_conflict_diffs(self.root, planned)
        self.assertEqual(len(diffs), 1)
        self.assertEqual(diffs[0]["path"], self.path)
        self.assertEqual(diffs[0]["base_status"], "verified")
        self.assertEqual(diffs[0]["base"], self.base.decode("utf-8"))

        merged_text = self.base.replace(
            b"\n", b"\n# Local + Upstream overlap\n", 1
        ).decode("utf-8")
        review_path = Path(self.temporary.name) / "catalog-resolutions.json"
        review_path.write_text(
            json.dumps(
                {
                    "conflict_reviews": [
                        {
                            "schema": "literate-ai/project-update-conflict-review@1",
                            "path": self.path,
                            "file_identity": diffs[0]["file_identity"],
                            "decision": "merge",
                            "rationale": "Preserve local and upstream flavor notes",
                            "merged_text": merged_text,
                        }
                    ]
                }
            ),
            encoding="utf-8",
        )

        def invoke(*, take_upstream=(), apply=True, validate_fn=lambda _r, **_kw: {}):
            args = Namespace(
                path=self.root,
                apply=apply,
                adopt_added=False,
                record_work_items=False,
                review_conflicts=False,
                resolutions=str(review_path),
                take_upstream=take_upstream,
            )
            with (
                patch(
                    "literate_ai.cli.project._repository_fetch_provider",
                    return_value=SimpleNamespace(
                        deadline_evidence={}, update_blobs=lambda *_: {}
                    ),
                ),
                patch(
                    "literate_ai.cli.project.resolve_repository_lineage",
                    return_value=self.catalogs.lineage,
                ),
                patch(
                    "literate_ai.cli.project.plan_inherited_catalogs",
                    side_effect=lambda *_: self.catalogs,
                ),
                patch(
                    "literate_ai.cli.project.FilesystemProjectUpdateAdapter",
                    side_effect=lambda **kw: FilesystemProjectUpdateAdapter(
                        origin_provider=origin, **kw
                    ),
                ),
                patch(
                    "literate_ai.cli.project.validate_project", side_effect=validate_fn
                ),
            ):
                return update_project_from_args(args)

        # Conflicting --resolutions + --take-upstream for the same path fails closed.
        with self.assertRaises(CliFailure) as conflict_err:
            invoke(take_upstream=(self.path,))
        self.assertEqual(
            conflict_err.exception.code, "project.update_resolution_invalid"
        )
        self.assertEqual(self.target.read_bytes(), local_overlap)

        # Validation failure rolls back catalog files, imports, lineage, and bases.
        before = {
            path.relative_to(self.root): path.read_bytes()
            for path in self.root.rglob("*")
            if path.is_file()
        }
        with self.assertRaises(CliFailure):
            invoke(
                validate_fn=lambda _r, **_kw: (_ for _ in ()).throw(
                    ValueError("reject catalog resolution")
                )
            )
        after_rollback = {
            path.relative_to(self.root): path.read_bytes()
            for path in self.root.rglob("*")
            if path.is_file()
        }
        self.assertEqual(after_rollback, before)

        # Successful apply writes merged_text and advances catalog UpdateBases.
        applied = invoke()
        self.assertEqual(applied["mode"], "applied")
        self.assertEqual(
            applied["repository_lineage"]["applied"]["merged"], [self.path]
        )
        self.assertEqual(self.target.read_bytes(), merged_text.encode("utf-8"))
        bases = UpdateBases(self.root)
        upstream_v1 = self.catalogs.items[0].files[0].content
        self.assertEqual(bases.get(bases.identities("catalog")[self.path]), upstream_v1)

        # Consecutive non-overlapping catalog update merges cleanly on top.
        self.catalogs = replace(
            self.catalogs,
            items=(
                replace(
                    self.item,
                    files=tuple(
                        replace(
                            file,
                            content=upstream_v1
                            + b"\n## Consecutive upstream section\n",
                        )
                        if file.destination == self.source_path
                        else file
                        for file in self.item.files
                    ),
                ),
            ),
        )
        plan_v2 = self.adapter.plan(self.root)
        item_v2 = next(
            item for item in plan_v2.contract.files if item.path == self.path
        )
        self.assertEqual(item_v2.classification, ProjectUpdateClassification.MERGEABLE)
        self.assertIn("# Local + Upstream overlap", item_v2.merged_text)
        self.assertIn("## Consecutive upstream section", item_v2.merged_text)


class UnmockedGitUpdateMergeE2ETests(unittest.TestCase):
    """Unmocked local-Git consecutive three-way updates, resolutions, and rollback."""

    def test_real_git_consecutive_clean_merge_reviewed_resolution_and_rollback(self):
        import io

        from literate_ai.adapters.project_initialization import (
            FilesystemProjectInitializationAdapter,
        )
        from literate_ai.adapters.repository_lineage import (
            FilesystemRepositoryLineageStore,
            repository_parent_reference,
        )
        from literate_ai.cli.dispatch import main
        from literate_ai.contracts import RepositoryParentSelection
        from tests.support.fixtures_test_repository_initialization_e2e import (
            commit_project,
            git,
        )
        from tests.support.fixtures_test_repository_updates import origin

        with tempfile.TemporaryDirectory() as directory:
            temporary = Path(directory)
            parent = temporary / "parent"
            child = temporary / "derived"
            with patch.dict(
                os.environ,
                {
                    "OBJ_DIR": str(temporary / "objects"),
                    "LITAI_NO_SELF_UPDATE": "1",
                },
            ):
                adapter = FilesystemProjectInitializationAdapter(
                    standard_binding_provider=lambda: None,
                    initialization_origin_provider=origin,
                )
                adapter.initialize(
                    parent,
                    flavor_selectors=("+python", "+macos"),
                    source_intelligence_provider="none",
                    parent_selection=RepositoryParentSelection.root(),
                    empty=True,
                )

                def write_skill(name: str, body: str) -> str:
                    target = parent / "litai" / "skills" / name / "SKILL.md"
                    target.parent.mkdir(parents=True, exist_ok=True)
                    target.write_text(
                        f"---\nname: {name}\n"
                        "description: Anonymous three-way merge skill fixture.\n---\n\n"
                        f"# {name}\n\n{body}\n",
                        encoding="utf-8",
                        newline="\n",
                    )
                    return target.relative_to(parent).as_posix()

                context_lines = "\n".join(f"Stable line {i}." for i in range(1, 12))
                clean_path = write_skill(
                    "git-merge-clean",
                    f"Top line A.\n\n{context_lines}\n\nBottom line A.",
                )
                conflict_path = write_skill(
                    "git-merge-conflict",
                    f"Shared line A.\n\n{context_lines}\n\nTail line A.",
                )
                commit_project(parent)
                rev_a = git(parent, "rev-parse", "HEAD")

                adapter.initialize(
                    child,
                    flavor_selectors=("+python", "+macos"),
                    source_intelligence_provider="none",
                    parent_selection=RepositoryParentSelection.inherit(
                        (repository_parent_reference(f"{parent}#{rev_a}"),)
                    ),
                    empty=True,
                )

                # Local edits: non-overlapping on clean_path, overlapping on conflict.
                child_clean = child / clean_path
                child_clean.write_text(
                    child_clean.read_text(encoding="utf-8").replace(
                        "Top line A.", "Local top overlay."
                    ),
                    encoding="utf-8",
                    newline="\n",
                )
                child_conflict = child / conflict_path
                child_conflict.write_text(
                    child_conflict.read_text(encoding="utf-8").replace(
                        "Shared line A.", "Local shared line."
                    ),
                    encoding="utf-8",
                    newline="\n",
                )

                # Advance parent to revision B.
                write_skill(
                    "git-merge-clean",
                    f"Top line A.\n\n{context_lines}\n\nBottom line B.",
                )
                write_skill(
                    "git-merge-conflict",
                    f"Upstream shared line B.\n\n{context_lines}\n\nTail line A.",
                )
                git(parent, "add", "litai/skills")
                git(parent, "commit", "-m", "Advance skills to revision B")
                rev_b = git(parent, "rev-parse", "HEAD")

                def run_cli(*argv):
                    stdout, stderr = io.StringIO(), io.StringIO()
                    with patch(
                        "literate_ai.cli.project.FilesystemProjectUpdateAdapter",
                        side_effect=lambda **kw: FilesystemProjectUpdateAdapter(
                            origin_provider=origin, **kw
                        ),
                    ):
                        code = main(
                            ["--json", "update", str(child), *argv],
                            stdout=stdout,
                            stderr=stderr,
                        )
                    return code, json.loads(stdout.getvalue() or stderr.getvalue())

                before_b = {
                    p.relative_to(child).as_posix(): p.read_bytes()
                    for p in child.rglob("*")
                    if p.is_file()
                }
                code, plan_b = run_cli("--follow-ref", rev_b)
                self.assertEqual(code, 0, plan_b)
                self.assertEqual(
                    before_b,
                    {
                        p.relative_to(child).as_posix(): p.read_bytes()
                        for p in child.rglob("*")
                        if p.is_file()
                    },
                )
                lineage_files = {
                    f["path"]: f
                    for f in plan_b["result"]["repository_lineage"]["files"]
                }
                self.assertEqual(
                    lineage_files[clean_path]["classification"], "mergeable"
                )
                self.assertEqual(
                    lineage_files[conflict_path]["classification"], "conflict"
                )
                diffs = plan_b["result"]["repository_lineage"]["conflict_diffs"]
                self.assertEqual(len(diffs), 1)
                self.assertEqual(diffs[0]["base_status"], "verified")
                self.assertIn("Shared line A.", diffs[0]["base"])

                reviewed_merged = child_conflict.read_text(encoding="utf-8").replace(
                    "Local shared line.", "Reviewed local + upstream B."
                )
                resolution_file = temporary / "res-b.json"
                review_schema = "literate-ai/project-update-conflict-review@1"
                resolution_file.write_text(
                    json.dumps(
                        {
                            "conflict_reviews": [
                                {
                                    "schema": review_schema,
                                    "path": conflict_path,
                                    "file_identity": diffs[0]["file_identity"],
                                    "decision": "merge",
                                    "rationale": "Combine local and upstream B text",
                                    "merged_text": reviewed_merged,
                                }
                            ]
                        }
                    ),
                    encoding="utf-8",
                )

                code, applied_b = run_cli(
                    "--follow-ref",
                    rev_b,
                    "--apply",
                    "--resolutions",
                    str(resolution_file),
                )
                self.assertEqual(code, 0, applied_b)
                self.assertIn(
                    "Local top overlay.", child_clean.read_text(encoding="utf-8")
                )
                self.assertIn("Bottom line B.", child_clean.read_text(encoding="utf-8"))
                self.assertEqual(
                    child_conflict.read_text(encoding="utf-8"), reviewed_merged
                )

                # Consecutive update to rev C: non-overlapping edits on both skills.
                write_skill(
                    "git-merge-clean",
                    f"Top line A.\n\n{context_lines}\n\nBottom line C.",
                )
                write_skill(
                    "git-merge-conflict",
                    f"Upstream shared line B.\n\n{context_lines}\n\nTail line C.",
                )
                git(parent, "add", "litai/skills")
                git(parent, "commit", "-m", "Advance skills to revision C")
                rev_c = git(parent, "rev-parse", "HEAD")

                code, applied_c = run_cli("--follow-ref", rev_c, "--apply")
                self.assertEqual(code, 0, applied_c)
                self.assertIn(
                    "Local top overlay.", child_clean.read_text(encoding="utf-8")
                )
                self.assertIn("Bottom line C.", child_clean.read_text(encoding="utf-8"))
                conflict_after_c = child_conflict.read_text(encoding="utf-8")
                self.assertIn("Reviewed local + upstream B.", conflict_after_c)
                self.assertIn("Tail line C.", conflict_after_c)
                self.assertEqual(
                    FilesystemRepositoryLineageStore(child)
                    .load()[0]
                    .parents[0]
                    .requested_revision,
                    rev_c,
                )

                # Corrupt an unmodified skill upstream in rev_d so the update is
                # UPSTREAM_ONLY and triggers real prospective validation rollback.
                unmodified_path = write_skill(
                    "git-merge-rollback", "Valid revision C2."
                )
                git(parent, "add", unmodified_path)
                git(parent, "commit", "-m", "Add unmodified skill C2")
                rev_c2 = git(parent, "rev-parse", "HEAD")
                code, applied_c2 = run_cli(
                    "--follow-ref", rev_c2, "--apply", "--adopt-added"
                )
                self.assertEqual(code, 0, applied_c2)
                before_d = {
                    p.relative_to(child).as_posix(): p.read_bytes()
                    for p in child.rglob("*")
                    if p.is_file()
                }
                bad_skill = parent / unmodified_path
                bad_skill.write_text("not valid yaml frontmatter\n", encoding="utf-8")
                git(parent, "add", unmodified_path)
                git(parent, "commit", "-m", "Invalid skill frontmatter D")
                rev_d = git(parent, "rev-parse", "HEAD")

                code, failed_d = run_cli("--follow-ref", rev_d, "--apply")
                self.assertNotEqual(code, 0, failed_d)
                after_d = {
                    p.relative_to(child).as_posix(): p.read_bytes()
                    for p in child.rglob("*")
                    if p.is_file()
                }
                self.assertEqual(after_d, before_d)


if __name__ == "__main__":
    unittest.main()

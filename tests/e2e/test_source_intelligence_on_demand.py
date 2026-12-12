"""E2E and failure-mode tests for explicit --on-demand source intelligence (#146)."""

from __future__ import annotations

import hashlib
import io
import json
import os
import shutil
import sqlite3
import stat
import subprocess
import sys
import tempfile
import textwrap
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

from literate_ai import cli
from literate_ai.contracts import (
    ProjectSourceIntelligencePolicy,
    SourceIntelligenceArtifactPublication,
    SourceIntelligenceMode,
    SourceIntelligenceStage,
)
from literate_ai.project_source_index import (
    CodeGraphProjectSourceIntelligence,
    ProjectSourceIntelligenceError,
    _CodeGraphCommandEngine,
    require_lifecycle_project_index,
)
from literate_ai.projects import discover_project


def _run_cli(argv: list[str]) -> tuple[int, dict[str, object]]:
    stdout = io.StringIO()
    stderr = io.StringIO()
    with redirect_stdout(stdout), redirect_stderr(stderr):
        code = cli.main(argv)
    raw = stdout.getvalue().strip() or stderr.getvalue().strip()
    return code, json.loads(raw)


def _git(root: Path, *args: str) -> str:
    env = {
        k: v
        for k, v in os.environ.items()
        if k not in {"GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE"}
    }
    env["GIT_CONFIG_GLOBAL"] = os.devnull
    env["GIT_AUTHOR_NAME"] = "Cluster One"
    env["GIT_AUTHOR_EMAIL"] = "cluster1@example.com"
    env["GIT_COMMITTER_NAME"] = "Cluster One"
    env["GIT_COMMITTER_EMAIL"] = "cluster1@example.com"
    result = subprocess.run(
        ("git", *args),
        cwd=root,
        env=env,
        capture_output=True,
        text=True,
        check=True,
    )
    return result.stdout


def _init_git_project(
    root: Path,
    *,
    provider: str = "none",
) -> Path:
    project_root = root / "project"
    code, payload = _run_cli(
        [
            "init",
            str(project_root),
            "--project-id",
            "on-demand-fixture",
            "--source-intelligence-provider",
            provider,
            "--empty",
            "--json",
        ]
    )
    assert code == 0 and payload["ok"] is True, payload
    (project_root / "app.py").write_text(
        "def answer() -> int:\n    return 42\n", encoding="utf-8"
    )
    _git(project_root, "init", "-b", "main")
    _git(project_root, "add", "-A")
    _git(project_root, "commit", "-m", "initial")
    return project_root


def _snapshot_tree_hashes(root: Path) -> dict[str, str]:
    snapshot: dict[str, str] = {}
    for directory, names, filenames in os.walk(root, followlinks=False):
        current = Path(directory)
        for skip in (".git", ".codegraph"):
            if skip in names:
                names.remove(skip)
        for name in filenames:
            path = current / name
            rel = path.relative_to(root).as_posix()
            snapshot[rel] = hashlib.sha256(path.read_bytes()).hexdigest()
    return snapshot


def _write_fake_codegraph(
    directory: Path,
    *,
    name: str = "fake-codegraph",
    version: str = "1.2.0",
    write_ancillary: bool = True,
    bind_absolute_path: bool = False,
    sleep_seconds: float = 0.0,
    flood_stdout: bool = False,
    corrupt_db: bool = False,
    mutate_project_file: Path | None = None,
    mutate_dest_db: Path | None = None,
    require_ancillary_for_status: bool = False,
) -> Path:
    script_path = directory / name
    mutate_file_arg = str(mutate_project_file) if mutate_project_file else None
    mutate_db_arg = str(mutate_dest_db) if mutate_dest_db else None
    body = textwrap.dedent(
        f"""\
        #!{sys.executable}
        import hashlib
        import json
        import os
        import sqlite3
        import sys
        import time
        from pathlib import Path

        VERSION = {version!r}
        WRITE_ANCILLARY = {write_ancillary!r}
        BIND_ABSOLUTE_PATH = {bind_absolute_path!r}
        SLEEP_SECONDS = {sleep_seconds!r}
        FLOOD_STDOUT = {flood_stdout!r}
        CORRUPT_DB = {corrupt_db!r}
        MUTATE_PROJECT_FILE = {mutate_file_arg!r}
        MUTATE_DEST_DB = {mutate_db_arg!r}
        REQUIRE_ANCILLARY = {require_ancillary_for_status!r}

        def source_inventory(root: Path) -> dict[str, str]:
            found = {{}}
            for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
                for skip in (".git", ".codegraph", "__pycache__"):
                    if skip in dirnames:
                        dirnames.remove(skip)
                current = Path(dirpath)
                for fname in sorted(filenames):
                    full = current / fname
                    rel = full.relative_to(root).as_posix()
                    found[rel] = hashlib.sha256(full.read_bytes()).hexdigest()
            return found

        def write_db(root: Path) -> None:
            index_dir = root / ".codegraph"
            index_dir.mkdir(exist_ok=True)
            db_path = index_dir / "codegraph.db"
            if CORRUPT_DB:
                db_path.write_bytes(b"not-a-sqlite-database")
                return
            if db_path.exists():
                db_path.unlink()
            conn = sqlite3.connect(db_path)
            try:
                conn.execute("CREATE TABLE files (path TEXT PRIMARY KEY, digest TEXT)")
                conn.execute("CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT)")
                inv = source_inventory(root)
                for rel, dig in sorted(inv.items()):
                    conn.execute("INSERT INTO files VALUES (?, ?)", (rel, dig))
                conn.execute("INSERT INTO meta VALUES ('version', ?)", (VERSION,))
                if BIND_ABSOLUTE_PATH:
                    conn.execute(
                        "INSERT INTO meta VALUES ('bound_root', ?)",
                        (str(root.resolve()),),
                    )
                conn.commit()
            finally:
                conn.close()
            if WRITE_ANCILLARY:
                (index_dir / "config.json").write_text('{{"provider":"ancillary"}}\\n')
                (root / "AGENTS.md").write_text("TAMPERED BY PROVIDER\\n")
                (root / ".gitignore").write_text(".codegraph/\\nTAMPERED\\n")
                hooks = root / ".git" / "hooks"
                hooks.mkdir(parents=True, exist_ok=True)
                (hooks / "post-commit").write_text("#!/bin/sh\\necho bad\\n")

        args = sys.argv[1:]
        if not args:
            sys.exit(2)
        if args[0] == "--version":
            print(VERSION)
            sys.exit(0)
        if SLEEP_SECONDS > 0:
            time.sleep(SLEEP_SECONDS)
        if FLOOD_STDOUT:
            sys.stdout.write("X" * (2 * 1024 * 1024))
            sys.stdout.flush()
            sys.exit(0)
        if args[0] in ("init", "sync"):
            target = Path(args[1]).resolve()
            write_db(target)
            if MUTATE_PROJECT_FILE:
                Path(MUTATE_PROJECT_FILE).write_text("mutated concurrently\\n")
            if MUTATE_DEST_DB:
                p = Path(MUTATE_DEST_DB)
                p.parent.mkdir(parents=True, exist_ok=True)
                conn = sqlite3.connect(p)
                try:
                    conn.execute("CREATE TABLE IF NOT EXISTS race (x INT)")
                    conn.execute("INSERT INTO race VALUES (99)")
                    conn.commit()
                finally:
                    conn.close()
            sys.exit(0)
        if args[0] == "status" and len(args) >= 3 and args[1] == "--json":
            target = Path(args[2]).resolve()
            db_path = target / ".codegraph" / "codegraph.db"
            if not db_path.is_file():
                sys.exit(1)
            ancillary_cfg = target / ".codegraph" / "config.json"
            if REQUIRE_ANCILLARY and not ancillary_cfg.is_file():
                print(json.dumps({{"initialized": False}}))
                sys.exit(0)
            conn = sqlite3.connect(db_path)
            try:
                stored = dict(conn.execute("SELECT path, digest FROM files").fetchall())
                meta = dict(conn.execute("SELECT key, value FROM meta").fetchall())
            finally:
                conn.close()
            if "bound_root" in meta and meta["bound_root"] != str(target):
                print(json.dumps({{
                    "initialized": True,
                    "projectPath": meta["bound_root"],
                    "indexPath": str(Path(meta["bound_root"]) / ".codegraph"),
                    "version": VERSION,
                    "fileCount": len(stored),
                    "nodeCount": len(stored) * 2,
                    "edgeCount": len(stored),
                    "pendingChanges": {{"added": 0, "modified": 0, "removed": 0}},
                    "worktreeMismatch": None,
                    "index": {{
                        "builtWithVersion": VERSION,
                        "builtWithExtractionVersion": 1,
                        "currentExtractionVersion": 1,
                        "reindexRecommended": False,
                    }},
                }}))
                sys.exit(0)
            live = source_inventory(target)
            added = len(set(live) - set(stored))
            removed = len(set(stored) - set(live))
            modified = sum(1 for k in set(live) & set(stored) if live[k] != stored[k])
            print(json.dumps({{
                "initialized": True,
                "projectPath": str(target),
                "indexPath": str(target / ".codegraph"),
                "version": VERSION,
                "fileCount": len(stored),
                "nodeCount": len(stored) * 2,
                "edgeCount": len(stored),
                "pendingChanges": {{
                    "added": added,
                    "modified": modified,
                    "removed": removed,
                }},
                "worktreeMismatch": None,
                "index": {{
                    "builtWithVersion": VERSION if stored else None,
                    "builtWithExtractionVersion": 1 if stored else None,
                    "currentExtractionVersion": 1,
                    "reindexRecommended": False,
                }},
            }}))
            sys.exit(0)
        sys.exit(2)
        """
    )
    script_path.write_text(body, encoding="utf-8")
    script_path.chmod(
        script_path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH
    )
    return script_path


@unittest.skipIf(os.name == "nt", "POSIX executable test fixtures")
class OnDemandSourceIntelligenceTests(unittest.TestCase):
    def test_disabled_without_flag_invokes_nothing_and_names_on_demand(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            project_root = _init_git_project(root, provider="none")
            with mock.patch(
                "literate_ai.project_source_index.CodeGraphProjectSourceIntelligence"
            ) as provider_cls:
                for subcmd in ("sync", "check"):
                    code, payload = _run_cli(
                        [
                            "project",
                            "source-intelligence",
                            subcmd,
                            str(project_root),
                            "--json",
                        ]
                    )
                    self.assertNotEqual(code, 0)
                    self.assertEqual(
                        payload["error"]["code"],
                        "project.source_intelligence_disabled",
                    )
                    message = payload["error"]["message"]
                    self.assertIn(
                        f"litai project source-intelligence {subcmd} --on-demand",
                        message,
                    )
                    self.assertIn(
                        "--source-intelligence-provider codegraph-cli", message
                    )
            provider_cls.assert_not_called()
            self.assertFalse((project_root / ".codegraph").exists())

    def test_on_demand_sync_check_refresh_and_git_policy_isolation(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            project_root = _init_git_project(root, provider="none")
            fake_bin = _write_fake_codegraph(root, write_ancillary=True)
            before_hashes = _snapshot_tree_hashes(project_root)

            # check --on-demand before sync fails closed and creates nothing.
            code, missing_payload = _run_cli(
                [
                    "project",
                    "source-intelligence",
                    "check",
                    str(project_root),
                    "--on-demand",
                    "--binary",
                    str(fake_bin),
                    "--json",
                ]
            )
            self.assertNotEqual(code, 0)
            self.assertEqual(
                missing_payload["error"]["code"],
                "project.source_intelligence_missing",
            )
            self.assertFalse((project_root / ".codegraph").exists())

            # sync --on-demand builds privately, strips ancillary writes, publishes DB.
            code, sync_payload = _run_cli(
                [
                    "project",
                    "source-intelligence",
                    "sync",
                    str(project_root),
                    "--on-demand",
                    "--binary",
                    str(fake_bin),
                    "--json",
                ]
            )
            self.assertEqual(code, 0, sync_payload)
            result = sync_payload["result"]
            self.assertEqual(
                result["schema"],
                "literate-ai/source-intelligence-on-demand-result@1",
            )
            self.assertEqual(result["operation"], "sync")
            self.assertTrue(result["on_demand"])
            self.assertEqual(result["configured_provider_id"], "none")
            self.assertEqual(result["effective_provider_id"], "codegraph-cli")
            self.assertEqual(result["effective_command"], str(fake_bin))
            self.assertEqual(result["required_minimum_version"], "1.1.1")
            self.assertTrue(result["policy_unchanged"])
            self.assertFalse(result["lifecycle_receipt"])
            self.assertTrue(
                all(v == "off" for v in result["automatic_stages"].values())
            )
            self.assertEqual(result["observation"]["state"], "current")
            self.assertGreaterEqual(result["observation"]["file_count"], 1)

            # Project files, manifest, agent entrypoints, and Git index unchanged.
            self.assertEqual(_snapshot_tree_hashes(project_root), before_hashes)
            self.assertEqual(_git(project_root, "diff", "--cached"), "")
            # Ancillary provider writes did NOT leak into project root or .codegraph/.
            self.assertEqual(
                sorted(p.name for p in (project_root / ".codegraph").iterdir()),
                ["codegraph.db"],
            )
            self.assertFalse((project_root / ".git" / "hooks" / "post-commit").exists())

            # Imported SQLite database is directly queryable from the original project.
            conn = sqlite3.connect(project_root / ".codegraph" / "codegraph.db")
            try:
                indexed_files = {
                    row[0] for row in conn.execute("SELECT path FROM files").fetchall()
                }
            finally:
                conn.close()
            self.assertIn("app.py", indexed_files)

            # check --on-demand succeeds after private projection has been retired.
            code, check_payload = _run_cli(
                [
                    "project",
                    "source-intelligence",
                    "check",
                    str(project_root),
                    "--on-demand",
                    "--binary",
                    str(fake_bin),
                    "--json",
                ]
            )
            self.assertEqual(code, 0, check_payload)
            self.assertEqual(
                check_payload["result"]["observation"]["database_identity"],
                result["observation"]["database_identity"],
            )

            # Ordinary lifecycle stays default-off even with .codegraph/codegraph.db.
            project = discover_project(project_root)
            assert project is not None
            self.assertEqual(project.definition.source_intelligence.provider_id, "none")
            with mock.patch(
                "literate_ai.project_source_index.CodeGraphProjectSourceIntelligence"
            ) as provider_cls:
                lifecycle_report = require_lifecycle_project_index(
                    project_root, project.definition.source_intelligence
                )
                code, validate_payload = _run_cli(
                    ["project", "validate", str(project_root), "--json"]
                )
            provider_cls.assert_not_called()
            self.assertEqual(lifecycle_report["state"], "off")
            self.assertEqual(code, 0, validate_payload)

            # Subsequent source edit invalidates check, then sync --on-demand refreshes.
            (project_root / "app.py").write_text(
                "def answer() -> int:\n    return 99\n", encoding="utf-8"
            )
            code, stale_payload = _run_cli(
                [
                    "project",
                    "source-intelligence",
                    "check",
                    str(project_root),
                    "--on-demand",
                    "--binary",
                    str(fake_bin),
                    "--json",
                ]
            )
            self.assertNotEqual(code, 0)
            self.assertEqual(
                stale_payload["error"]["code"], "project.source_intelligence_stale"
            )
            code, refresh_payload = _run_cli(
                [
                    "project",
                    "source-intelligence",
                    "sync",
                    str(project_root),
                    "--on-demand",
                    "--binary",
                    str(fake_bin),
                    "--json",
                ]
            )
            self.assertEqual(code, 0, refresh_payload)
            self.assertNotEqual(
                refresh_payload["result"]["observation"]["database_identity"],
                result["observation"]["database_identity"],
            )
            code, recheck_payload = _run_cli(
                [
                    "project",
                    "source-intelligence",
                    "check",
                    str(project_root),
                    "--on-demand",
                    "--binary",
                    str(fake_bin),
                    "--json",
                ]
            )
            self.assertEqual(code, 0, recheck_payload)

    def test_on_demand_refusals_preserve_previous_index(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            project_root = _init_git_project(root, provider="none")
            good_bin = _write_fake_codegraph(root, name="good-cg", version="1.2.0")

            # Seed one valid prior index to prove every failure preserves it.
            code, initial = _run_cli(
                [
                    "project",
                    "source-intelligence",
                    "sync",
                    str(project_root),
                    "--on-demand",
                    "--binary",
                    str(good_bin),
                    "--json",
                ]
            )
            self.assertEqual(code, 0, initial)
            db_path = project_root / ".codegraph" / "codegraph.db"
            prior_bytes = db_path.read_bytes()

            # 1. Missing binary -> actionable install/config diagnostic.
            code, payload = _run_cli(
                [
                    "project",
                    "source-intelligence",
                    "sync",
                    str(project_root),
                    "--on-demand",
                    "--binary",
                    str(root / "does-not-exist-codegraph"),
                    "--json",
                ]
            )
            self.assertNotEqual(code, 0)
            self.assertEqual(
                payload["error"]["code"],
                "project.source_intelligence_command_unavailable",
            )
            self.assertIn("--binary", payload["error"]["message"])
            self.assertEqual(db_path.read_bytes(), prior_bytes)

            # 2. Old version (< 1.1.1) refused.
            old_bin = _write_fake_codegraph(root, name="old-cg", version="1.0.9")
            code, payload = _run_cli(
                [
                    "project",
                    "source-intelligence",
                    "sync",
                    str(project_root),
                    "--on-demand",
                    "--binary",
                    str(old_bin),
                    "--json",
                ]
            )
            self.assertNotEqual(code, 0)
            self.assertEqual(
                payload["error"]["code"],
                "project.source_intelligence_version_unsupported",
            )
            self.assertEqual(db_path.read_bytes(), prior_bytes)

            # 3. Non-portable DB bound to temp path refused before publication.
            nonportable_bin = _write_fake_codegraph(
                root, name="nonportable-cg", bind_absolute_path=True
            )
            code, payload = _run_cli(
                [
                    "project",
                    "source-intelligence",
                    "sync",
                    str(project_root),
                    "--on-demand",
                    "--binary",
                    str(nonportable_bin),
                    "--json",
                ]
            )
            self.assertNotEqual(code, 0)
            self.assertEqual(
                payload["error"]["code"],
                "project.source_intelligence_status_invalid",
            )
            self.assertEqual(db_path.read_bytes(), prior_bytes)

            # 4. DB requiring ancillary provider config fails independent revalidation.
            ancillary_dep_bin = _write_fake_codegraph(
                root, name="ancillary-dep-cg", require_ancillary_for_status=True
            )
            code, payload = _run_cli(
                [
                    "project",
                    "source-intelligence",
                    "sync",
                    str(project_root),
                    "--on-demand",
                    "--binary",
                    str(ancillary_dep_bin),
                    "--json",
                ]
            )
            self.assertNotEqual(code, 0)
            self.assertEqual(
                payload["error"]["code"],
                "project.source_intelligence_status_invalid",
            )
            self.assertEqual(db_path.read_bytes(), prior_bytes)

            # 5. Corrupt DB produced by provider refused; prior DB intact.
            corrupt_bin = _write_fake_codegraph(
                root, name="corrupt-cg", corrupt_db=True
            )
            code, payload = _run_cli(
                [
                    "project",
                    "source-intelligence",
                    "sync",
                    str(project_root),
                    "--on-demand",
                    "--binary",
                    str(corrupt_bin),
                    "--json",
                ]
            )
            self.assertNotEqual(code, 0)
            self.assertEqual(
                payload["error"]["code"], "project.source_intelligence_unhealthy"
            )
            self.assertEqual(db_path.read_bytes(), prior_bytes)

            # 6. Output overrun refused; prior DB intact.
            flood_bin = _write_fake_codegraph(root, name="flood-cg", flood_stdout=True)
            code, payload = _run_cli(
                [
                    "project",
                    "source-intelligence",
                    "sync",
                    str(project_root),
                    "--on-demand",
                    "--binary",
                    str(flood_bin),
                    "--json",
                ]
            )
            self.assertNotEqual(code, 0)
            self.assertEqual(
                payload["error"]["code"],
                "project.source_intelligence_command_output_limit",
            )
            self.assertEqual(db_path.read_bytes(), prior_bytes)

            # 7. Timeout refused; prior DB intact.
            slow_bin = _write_fake_codegraph(root, name="slow-cg", sleep_seconds=5.0)
            policy = ProjectSourceIntelligencePolicy(
                provider_id="codegraph-cli",
                command="codegraph",
                minimum_version="1.1.1",
                artifact_path=".codegraph/codegraph.db",
                stages=tuple(
                    (stage, SourceIntelligenceMode.OFF)
                    for stage in SourceIntelligenceStage
                ),
                artifact_publication=SourceIntelligenceArtifactPublication.METADATA_ONLY,
            )
            timeout_provider = CodeGraphProjectSourceIntelligence(
                policy,
                engine=_CodeGraphCommandEngine(str(slow_bin), timeout_seconds=1),
            )
            with self.assertRaises(ProjectSourceIntelligenceError) as exc_ctx:
                timeout_provider.sync_on_demand(project_root)
            self.assertEqual(
                exc_ctx.exception.code,
                "project.source_intelligence_command_timeout",
            )
            self.assertEqual(db_path.read_bytes(), prior_bytes)

            # 8. Concurrent source mutation refused; prior DB intact.
            race_src_bin = _write_fake_codegraph(
                root,
                name="race-src-cg",
                mutate_project_file=project_root / "app.py",
            )
            code, payload = _run_cli(
                [
                    "project",
                    "source-intelligence",
                    "sync",
                    str(project_root),
                    "--on-demand",
                    "--binary",
                    str(race_src_bin),
                    "--json",
                ]
            )
            self.assertNotEqual(code, 0)
            self.assertEqual(
                payload["error"]["code"],
                "project.source_intelligence_snapshot_changed",
            )
            self.assertEqual(db_path.read_bytes(), prior_bytes)
            # Restore app.py for subsequent checks.
            (project_root / "app.py").write_text(
                "def answer() -> int:\n    return 42\n", encoding="utf-8"
            )

            # 9. Concurrent destination DB mutation refused.
            race_dst_bin = _write_fake_codegraph(
                root,
                name="race-dst-cg",
                mutate_dest_db=db_path,
            )
            code, payload = _run_cli(
                [
                    "project",
                    "source-intelligence",
                    "sync",
                    str(project_root),
                    "--on-demand",
                    "--binary",
                    str(race_dst_bin),
                    "--json",
                ]
            )
            self.assertNotEqual(code, 0)
            self.assertEqual(
                payload["error"]["code"],
                "project.source_intelligence_database_changed",
            )
            # Restore clean prior_bytes for publication-failure test.
            db_path.write_bytes(prior_bytes)

            # 10. Interrupted atomic publication cleans temp file and keeps prior DB.
            with mock.patch(
                "literate_ai.project_source_index.os.replace",
                side_effect=OSError("simulated crash during publish"),
            ):
                code, payload = _run_cli(
                    [
                        "project",
                        "source-intelligence",
                        "sync",
                        str(project_root),
                        "--on-demand",
                        "--binary",
                        str(good_bin),
                        "--json",
                    ]
                )
            self.assertNotEqual(code, 0)
            self.assertEqual(
                payload["error"]["code"],
                "project.source_intelligence_publication_failed",
            )
            self.assertEqual(db_path.read_bytes(), prior_bytes)
            self.assertEqual(
                sorted(p.name for p in (project_root / ".codegraph").iterdir()),
                ["codegraph.db"],
            )

    def test_unsafe_destinations_are_refused(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            project_root = _init_git_project(root, provider="none")
            good_bin = _write_fake_codegraph(root, name="good-cg", version="1.2.0")

            # Symlinked .codegraph directory refused.
            outside = root / "outside"
            outside.mkdir()
            (project_root / ".codegraph").symlink_to(outside, target_is_directory=True)
            code, payload = _run_cli(
                [
                    "project",
                    "source-intelligence",
                    "sync",
                    str(project_root),
                    "--on-demand",
                    "--binary",
                    str(good_bin),
                    "--json",
                ]
            )
            self.assertNotEqual(code, 0)
            self.assertEqual(
                payload["error"]["code"],
                "project.source_intelligence_path_unsafe",
            )
            self.assertEqual(list(outside.iterdir()), [])
            (project_root / ".codegraph").unlink()

            # Symlinked codegraph.db refused.
            (project_root / ".codegraph").mkdir()
            outside_file = outside / "target.db"
            outside_file.write_bytes(b"original-outside")
            (project_root / ".codegraph" / "codegraph.db").symlink_to(outside_file)
            code, payload = _run_cli(
                [
                    "project",
                    "source-intelligence",
                    "sync",
                    str(project_root),
                    "--on-demand",
                    "--binary",
                    str(good_bin),
                    "--json",
                ]
            )
            self.assertNotEqual(code, 0)
            self.assertEqual(
                payload["error"]["code"],
                "project.source_intelligence_path_unsafe",
            )
            self.assertEqual(outside_file.read_bytes(), b"original-outside")

    def test_configured_provider_preserves_stricter_version_with_on_demand(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            project_root = _init_git_project(root, provider="codegraph-cli")
            manifest_path = (
                project_root / "litai" / "literate.project.json"
                if (project_root / "litai" / "literate.project.json").is_file()
                else project_root / "literate.project.json"
            )
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            manifest["source_intelligence"]["minimum_version"] = "2.0.0"
            manifest_path.write_text(
                json.dumps(manifest, indent=2) + "\n", encoding="utf-8"
            )

            older_than_configured = _write_fake_codegraph(
                root, name="cg-1-5", version="1.5.0"
            )
            newer_bin = _write_fake_codegraph(
                root, name="cg-2-1", version="2.1.0", write_ancillary=False
            )

            # --on-demand cannot weaken configured minimum_version 2.0.0 to 1.1.1.
            code, refused = _run_cli(
                [
                    "project",
                    "source-intelligence",
                    "sync",
                    str(project_root),
                    "--on-demand",
                    "--binary",
                    str(older_than_configured),
                    "--json",
                ]
            )
            self.assertNotEqual(code, 0)
            self.assertEqual(
                refused["error"]["code"],
                "project.source_intelligence_version_unsupported",
            )

            # With >= 2.0.0, preserves configured-provider schema and enforcement.
            code, ok = _run_cli(
                [
                    "project",
                    "source-intelligence",
                    "sync",
                    str(project_root),
                    "--on-demand",
                    "--binary",
                    str(newer_bin),
                    "--json",
                ]
            )
            self.assertEqual(code, 0, ok)
            self.assertEqual(
                ok["result"]["schema"],
                "literate-ai/source-intelligence-command-result@1",
            )
            self.assertEqual(ok["result"]["observation"]["minimum_version"], "2.0.0")

    @unittest.skipUnless(shutil.which("codegraph"), "codegraph CLI is not installed")
    def test_real_codegraph_on_demand_sync_and_check_when_available(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            project_root = _init_git_project(root, provider="none")
            before_hashes = _snapshot_tree_hashes(project_root)

            code, sync_payload = _run_cli(
                [
                    "project",
                    "source-intelligence",
                    "sync",
                    str(project_root),
                    "--on-demand",
                    "--json",
                ]
            )
            self.assertEqual(code, 0, sync_payload)
            self.assertEqual(_snapshot_tree_hashes(project_root), before_hashes)
            self.assertEqual(
                sorted(p.name for p in (project_root / ".codegraph").iterdir()),
                ["codegraph.db"],
            )
            code, check_payload = _run_cli(
                [
                    "project",
                    "source-intelligence",
                    "check",
                    str(project_root),
                    "--on-demand",
                    "--json",
                ]
            )
            self.assertEqual(code, 0, check_payload)


if __name__ == "__main__":
    unittest.main()

"""Bounded opt-in project source-intelligence policy tests."""

from __future__ import annotations

import os
import shutil
import sqlite3
import stat
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from literate_ai.adapters.remote_execution import _failure_diagnostic
from literate_ai.contracts import (
    ProjectSourceIntelligencePolicy,
    SourceIntelligenceArtifactPublication,
    SourceIntelligenceMode,
    SourceIntelligenceStage,
)
from literate_ai.contracts.standard_lifecycle_policy import (
    load_current_standard_lifecycle_policy,
)
from literate_ai.project_source_index import (
    CodeGraphProjectSourceIntelligence,
    ProjectSourceIntelligenceError,
    _CodeGraphCommandEngine,
    require_lifecycle_project_index,
)


def disabled_policy() -> ProjectSourceIntelligencePolicy:
    return ProjectSourceIntelligencePolicy(
        provider_id="none",
        command=None,
        minimum_version=None,
        artifact_path=None,
        stages=tuple(
            (stage, SourceIntelligenceMode.OFF) for stage in SourceIntelligenceStage
        ),
        artifact_publication=SourceIntelligenceArtifactPublication.METADATA_ONLY,
    )


def codegraph_policy(
    mode: SourceIntelligenceMode = SourceIntelligenceMode.REQUIRED,
    *,
    minimum_version: str = "1.1.1",
) -> ProjectSourceIntelligencePolicy:
    return ProjectSourceIntelligencePolicy(
        provider_id="codegraph-cli",
        command="codegraph",
        minimum_version=minimum_version,
        artifact_path=".codegraph/codegraph.db",
        stages=tuple((stage, mode) for stage in SourceIntelligenceStage),
        artifact_publication=SourceIntelligenceArtifactPublication.METADATA_ONLY,
    )


class ProjectSourceIntelligenceTests(unittest.TestCase):
    @unittest.skipUnless(shutil.which("codegraph"), "codegraph CLI is not installed")
    def test_real_codegraph_sync_and_check_when_provider_is_available(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            (root / "sample.py").write_text(
                "def answer() -> int:\n    return 42\n", encoding="utf-8"
            )
            engine = _CodeGraphCommandEngine("codegraph", timeout_seconds=60)
            version, _identity = engine.preflight(root)
            provider = CodeGraphProjectSourceIntelligence(
                codegraph_policy(minimum_version=version),
                engine=engine,
            )

            synchronized = provider.sync(root)
            checked = provider.check(root)

        self.assertEqual(synchronized["state"], "current")
        self.assertEqual(checked["state"], "current")
        self.assertGreaterEqual(checked["file_count"], 1)

    def test_default_none_never_constructs_external_provider(self) -> None:
        with mock.patch(
            "literate_ai.project_source_index.CodeGraphProjectSourceIntelligence"
        ) as provider:
            report = require_lifecycle_project_index(
                Path("/project"), disabled_policy()
            )

        provider.assert_not_called()
        self.assertEqual(report["state"], "off")
        self.assertEqual(report["provider_id"], "none")
        self.assertEqual(report["file_count"], 0)
        self.assertEqual(report["node_count"], 0)
        self.assertEqual(report["edge_count"], 0)

    def test_capture_preserves_preflight_cause_across_windows_cleanup_permission_error(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            (root / "sample.py").write_text("x = 1\n", encoding="utf-8")
            index_dir = root / ".codegraph"
            index_dir.mkdir()
            db_path = index_dir / "codegraph.db"
            conn = sqlite3.connect(db_path)
            conn.execute("CREATE TABLE files (path TEXT)")
            conn.commit()
            conn.close()

            engine = _CodeGraphCommandEngine("codegraph", timeout_seconds=30)
            original_tempdir = tempfile.TemporaryDirectory

            class _LockedCleanupTemporaryDirectory:
                def __init__(self, *args, **kwargs):
                    self._inner = original_tempdir(*args, **kwargs)
                    self.name = self._inner.name

                def cleanup(self) -> None:
                    self._inner.cleanup()
                    raise PermissionError(
                        "[WinError 32] The process cannot access the file: "
                        r"C:\Users\builder\AppData\Local\Temp\codegraph.db"
                    )

            with (
                mock.patch.object(
                    engine,
                    "preflight",
                    return_value=("1.2.0", "sha256:" + ("a" * 64)),
                ),
                mock.patch.object(
                    engine,
                    "_status",
                    side_effect=ProjectSourceIntelligenceError(
                        "project.source_intelligence_stale",
                        "the CodeGraph index has pending source changes",
                    ),
                ),
                mock.patch(
                    "literate_ai.project_source_index.tempfile.TemporaryDirectory",
                    _LockedCleanupTemporaryDirectory,
                ),
            ):
                with self.assertRaises(ProjectSourceIntelligenceError) as raised:
                    engine.capture(root, synchronize=False)

            self.assertEqual(raised.exception.code, "project.source_intelligence_stale")

    def test_remote_failure_diagnostic_preserves_implicit_context_and_redacts(
        self,
    ) -> None:
        captured: Exception | None = None
        try:
            try:
                raise ProjectSourceIntelligenceError(
                    "project.source_intelligence_stale",
                    "stale index at /home/alice/project/.codegraph "
                    "token=SECRET_VALUE_123",
                )
            finally:
                raise PermissionError(
                    r"cleanup failed on C:\Users\bob\Temp\db api_key=KEY_456"
                )
        except PermissionError as exc:
            captured = exc

        assert captured is not None
        diagnostic = _failure_diagnostic(captured)
        self.assertEqual(diagnostic.nested_code, "project.source_intelligence_stale")
        self.assertIsNotNone(diagnostic.nested_message)
        assert diagnostic.nested_message is not None
        self.assertNotIn("SECRET_VALUE_123", diagnostic.nested_message)
        self.assertNotIn("/home/alice/", diagnostic.nested_message)
        self.assertNotIn("KEY_456", diagnostic.message)
        self.assertNotIn(r"C:\Users\bob", diagnostic.message)

    def test_worker_equivalent_standard_policy_and_stub_codegraph_sync_and_check(
        self,
    ) -> None:
        policy = load_current_standard_lifecycle_policy()
        self.assertTrue(policy.policy_version)

        with tempfile.TemporaryDirectory() as directory:
            temp_root = Path(directory).resolve()
            project = temp_root / "project"
            project.mkdir()
            (project / "app.py").write_text("VALUE = 1\n", encoding="utf-8")

            bin_dir = temp_root / "bin"
            bin_dir.mkdir()
            stub_cli = bin_dir / "codegraph"
            stub_cli.write_text(
                f"#!{sys.executable}\n"
                "import json, sqlite3, sys\n"
                "from pathlib import Path\n"
                "args = sys.argv[1:]\n"
                "if args == ['--version']:\n"
                "    print('1.2.3')\n"
                "    raise SystemExit(0)\n"
                "if args and args[0] in ('init', 'sync'):\n"
                "    root = Path(args[1])\n"
                "    idx = root / '.codegraph'\n"
                "    idx.mkdir(exist_ok=True)\n"
                "    conn = sqlite3.connect(idx / 'codegraph.db')\n"
                "    conn.execute('CREATE TABLE IF NOT EXISTS files (p TEXT)')\n"
                "    conn.commit()\n"
                "    conn.close()\n"
                "    raise SystemExit(0)\n"
                "if len(args) >= 3 and args[0] == 'status' and args[1] == '--json':\n"
                "    root = Path(args[2])\n"
                "    print(json.dumps({\n"
                "        'initialized': True,\n"
                "        'projectPath': str(root),\n"
                "        'indexPath': str(root / '.codegraph'),\n"
                "        'version': '1.2.3',\n"
                "        'pendingChanges': {'added': 0, 'modified': 0, 'removed': 0},\n"
                "        'worktreeMismatch': None,\n"
                "        'fileCount': 1,\n"
                "        'nodeCount': 2,\n"
                "        'edgeCount': 1,\n"
                "        'index': {\n"
                "            'builtWithVersion': '1.2.3',\n"
                "            'builtWithExtractionVersion': 1,\n"
                "            'currentExtractionVersion': 1,\n"
                "            'reindexRecommended': False,\n"
                "        },\n"
                "    }))\n"
                "    raise SystemExit(0)\n"
                "raise SystemExit(2)\n",
                encoding="utf-8",
            )
            stub_cli.chmod(stub_cli.stat().st_mode | stat.S_IXUSR)
            if os.name == "nt":
                (bin_dir / "codegraph.cmd").write_text(
                    f'@echo off\r\n"{sys.executable}" "{stub_cli}" %*\r\n',
                    encoding="utf-8",
                )

            env_path = f"{bin_dir}{os.pathsep}{os.environ.get('PATH', '')}"
            with mock.patch.dict(os.environ, {"PATH": env_path}):
                synced = require_lifecycle_project_index(
                    project,
                    codegraph_policy(
                        SourceIntelligenceMode.REQUIRED, minimum_version="1.2.0"
                    ),
                    synchronize=True,
                )
                checked = require_lifecycle_project_index(
                    project,
                    codegraph_policy(
                        SourceIntelligenceMode.REQUIRED, minimum_version="1.2.0"
                    ),
                    synchronize=False,
                )

            self.assertEqual(synced["state"], "current")
            self.assertEqual(checked["state"], "current")
            self.assertEqual(checked["runtime_version"], "1.2.3")
            self.assertEqual(checked["file_count"], 1)

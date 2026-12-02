"""C2 contained check: explicit stage/writer custody of SQLite's own changes.

CodeGraph 1.6.2 ``status`` opens the staged database read-write in WAL mode.
On the sealed rollback-journal copy, SQLite commits a journal-mode transition
(creating and removing ``-journal``, ``-wal`` and ``-shm``, and rewriting
header fields only). These controls prove that change is admitted exactly,
while tampering, a remaining transient, a replaced node and an unknown entry
are each still refused. The real-provider controls run only when the pinned
CodeGraph 1.6.2 is on PATH.
"""

from __future__ import annotations

import os
import shutil
import sqlite3
import subprocess
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from literate_ai import project_source_index as psi
from literate_ai.adapters.evidence_staging import (
    EvidenceStageRewriteRefused,
    EvidenceStagingError,
    evidence_staging,
)


def _rollback_database(path: Path) -> bytes:
    connection = sqlite3.connect(path)
    try:
        connection.execute("create table t(a, b)")
        connection.executemany(
            "insert into t values(?, ?)", [(i, "x" * 40) for i in range(200)]
        )
        connection.commit()
        assert connection.execute("pragma journal_mode").fetchone() == ("delete",)
    finally:
        connection.close()
    return path.read_bytes()


def _wal_open_and_close(path: Path) -> None:
    """What the unmodified provider does: open read-write, select WAL, read."""
    connection = sqlite3.connect(path)
    try:
        assert connection.execute("pragma journal_mode=wal").fetchone() == ("wal",)
        connection.execute("select count(*) from t").fetchone()
    finally:
        connection.close()


class SqliteTransitionRuleTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.path = Path(temporary.name) / "codegraph.db"
        self.before = _rollback_database(self.path)

    def test_native_wal_transition_is_admitted_and_nothing_else_changes(self):
        _wal_open_and_close(self.path)
        after = self.path.read_bytes()
        self.assertNotEqual(after, self.before)
        self.assertEqual(after[18:20], b"\x02\x02")
        self.assertTrue(psi._sqlite_journal_mode_transition(self.before, after))

    def test_any_page_or_unlisted_header_byte_change_is_refused(self):
        _wal_open_and_close(self.path)
        after = bytearray(self.path.read_bytes())
        for offset in (20, 56, 99 + 101, len(after) - 1):
            tampered = bytearray(after)
            tampered[offset] ^= 0x5A
            self.assertFalse(
                psi._sqlite_journal_mode_transition(self.before, bytes(tampered)),
                offset,
            )
        self.assertFalse(
            psi._sqlite_journal_mode_transition(self.before, bytes(after) + b"\0")
        )
        unequal = bytearray(after)
        unequal[95] ^= 1  # version-valid-for no longer equals the change counter
        self.assertFalse(
            psi._sqlite_journal_mode_transition(self.before, bytes(unequal))
        )


class StageRewriteCustodyTests(unittest.TestCase):
    TRANSIENTS = ("codegraph.db-journal", "codegraph.db-wal", "codegraph.db-shm")

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.parent = Path(temporary.name).resolve()
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.content = _rollback_database(Path(scratch.name) / "seed.db")

    def stage_database(self, stage):
        stage.write("project/litai/codegraph.db", self.content)
        return stage.path / "project" / "litai" / "codegraph.db"

    def rewritten(self, stage):
        return stage.rewritten(
            "project/litai/codegraph.db",
            transients=self.TRANSIENTS,
            admit=psi._sqlite_journal_mode_transition,
            limit=1 << 24,
        )

    def test_unchanged_database_transition_is_admitted_and_disposal_is_exact(self):
        with evidence_staging(self.parent, prefix=".cg-") as stage:
            database = self.stage_database(stage)
            with self.rewritten(stage):
                _wal_open_and_close(database)
            self.assertEqual(database.read_bytes()[18:20], b"\x02\x02")
            stage.verify()
            root = stage.path
        self.assertTrue(stage.retired)
        self.assertFalse(root.exists())

    def test_tampered_database_is_refused_for_the_tampering_and_retained(self):
        with self.assertRaises(EvidenceStageRewriteRefused):
            with evidence_staging(self.parent, prefix=".cg-") as stage:
                database = self.stage_database(stage)
                with self.rewritten(stage):
                    _wal_open_and_close(database)
                    with open(database, "r+b") as handle:
                        handle.seek(200)
                        handle.write(b"FOREIGN-PEER-MARKER")
        self.assertFalse(stage.retired)
        self.assertIn(b"FOREIGN-PEER-MARKER", database.read_bytes())

    def test_unknown_extra_entry_is_still_refused(self):
        with self.assertRaisesRegex(
            EvidenceStagingError, "unknown or missing stage entry"
        ):
            with evidence_staging(self.parent, prefix=".cg-") as stage:
                database = self.stage_database(stage)
                with self.rewritten(stage):
                    _wal_open_and_close(database)
                    (database.parent / "codegraph.lock").write_bytes(b"")
        self.assertFalse(stage.retired)
        self.assertTrue((database.parent / "codegraph.lock").exists())

    def test_remaining_transient_is_refused_and_retained(self):
        with self.assertRaisesRegex(EvidenceStagingError, "left a transient entry"):
            with evidence_staging(self.parent, prefix=".cg-") as stage:
                database = self.stage_database(stage)
                with self.rewritten(stage):
                    (database.parent / "codegraph.db-wal").write_bytes(b"")
        self.assertFalse(stage.retired)

    def test_replaced_node_is_refused(self):
        with self.assertRaisesRegex(EvidenceStagingError, "replaced|changed under"):
            with evidence_staging(self.parent, prefix=".cg-") as stage:
                database = self.stage_database(stage)
                with self.rewritten(stage):
                    replacement = database.with_name("swap")
                    replacement.write_bytes(self.content)
                    os.replace(replacement, database)
        self.assertFalse(stage.retired)

    def test_transient_present_before_the_writer_is_refused(self):
        with self.assertRaisesRegex(
            EvidenceStagingError, "exists before the writer|unknown"
        ):
            with evidence_staging(self.parent, prefix=".cg-") as stage:
                database = self.stage_database(stage)
                (database.parent / "codegraph.db-shm").write_bytes(b"")
                with self.rewritten(stage):
                    pass

    def test_read_bound_is_exact_and_checked_before_reading(self):
        with self.assertRaisesRegex(EvidenceStagingError, "read bound"):
            with evidence_staging(self.parent, prefix=".cg-") as stage:
                self.stage_database(stage)
                with stage.rewritten(
                    "project/litai/codegraph.db",
                    transients=self.TRANSIENTS,
                    admit=psi._sqlite_journal_mode_transition,
                    limit=len(self.content) - 1,
                ):
                    pass

    def test_only_an_original_closed_created_file_can_be_rewritten(self):
        with evidence_staging(self.parent, prefix=".cg-") as stage:
            stage.prepare("project/litai/x", directory=True)
            with self.assertRaisesRegex(EvidenceStagingError, "closed created file"):
                with stage.rewritten(
                    "project/litai/missing.db",
                    transients=(),
                    admit=psi._sqlite_journal_mode_transition,
                    limit=1,
                ):
                    pass


def _pinned_codegraph():
    executable = shutil.which("codegraph")
    if executable is None:
        return None
    try:
        version = subprocess.run(
            (executable, "--version"), capture_output=True, text=True, timeout=60
        ).stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return None
    return executable if version == "1.6.2" else None


@unittest.skipUnless(_pinned_codegraph(), "the pinned CodeGraph 1.6.2 is not on PATH")
class ContainedCheckRealProviderTests(unittest.TestCase):
    """The real `check` on a contained project whose published database has
    the broker's sealed rollback-journal form (as ``_seal_bytes`` writes it)."""

    def setUp(self):
        from literate_ai.adapters import project_initialization as initializer
        from literate_ai.projects import ProjectConfigurationStore
        from tests.support import fixtures_test_project_configuration

        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.policy = replace(
            initializer._source_intelligence_policy("codegraph-cli"),
            artifact_path="litai/codegraph.db",
            minimum_version="1.6.0",
        )
        definition = replace(
            fixtures_test_project_configuration._definition(),
            framework_directory="litai",
            source_intelligence=self.policy,
        )
        ProjectConfigurationStore(self.root).create(definition)
        (self.root / "src").mkdir()
        (self.root / "src" / "c2_app.py").write_text(
            "def alpha(x):\n    return beta(x) + 1\n\n\ndef beta(y):\n    r"
            "eturn y * 2\n"
        )
        self.provider = psi.CodeGraphProjectSourceIntelligence(self.policy)
        self.provider.sync(self.root)
        database = self.root / "litai" / "codegraph.db"
        connection = sqlite3.connect(database)
        try:
            self.assertEqual(
                connection.execute("pragma journal_mode=delete").fetchone(), ("delete",)
            )
        finally:
            connection.close()
        self.assertEqual(database.read_bytes()[18:20], b"\x01\x01")
        self.staged = []

    def observe_stage(self, mutate=None):
        original = psi._CodeGraphCommandEngine._status

        def status(engine, shadow):
            result = original(engine, shadow)
            self.staged.append(shadow)
            if mutate is not None:
                mutate(shadow / "litai")
            return result

        return patch.object(psi._CodeGraphCommandEngine, "_status", status)

    def test_unchanged_sealed_database_passes_and_the_stage_is_disposed(self):
        with self.observe_stage():
            first = self.provider.check(self.root)
            second = self.provider.check(self.root)
        self.assertEqual(first["state"], "current")
        self.assertEqual(first["database_identity"], second["database_identity"])
        self.assertEqual(len(self.staged), 2)
        self.assertFalse(any(path.exists() for path in self.staged))
        self.assertEqual(
            (self.root / "litai" / "codegraph.db").read_bytes()[18:20], b"\x01\x01"
        )

    def test_tampered_staged_database_is_refused_for_the_tampering(self):
        def tamper(index):
            with open(index / "codegraph.db", "r+b") as handle:
                handle.seek(4096 + 64)
                handle.write(b"FOREIGN-PEER-MARKER")

        with (
            self.observe_stage(tamper),
            self.assertRaises(psi.ProjectSourceIntelligenceError) as caught,
        ):
            self.provider.check(self.root)
        self.assertEqual(
            caught.exception.code, "project.source_intelligence_database_changed"
        )
        self.assertIsInstance(caught.exception.__cause__, EvidenceStageRewriteRefused)
        self.assertTrue(self.staged[0].exists())  # retained, not cleaned

    def test_unknown_extra_entry_is_still_refused(self):
        def extra(index):
            (index / "codegraph.lock").write_bytes(b"")

        with (
            self.observe_stage(extra),
            self.assertRaises(psi.ProjectSourceIntelligenceError) as caught,
        ):
            self.provider.check(self.root)
        self.assertEqual(
            caught.exception.code, "project.source_intelligence_snapshot_unsafe"
        )
        chain, cause = [], caught.exception
        while cause is not None:
            chain.append(str(cause))
            cause = cause.__cause__ or cause.__context__
        self.assertTrue(
            any("unknown or missing stage entry" in text for text in chain), chain
        )
        self.assertTrue((self.staged[0] / "litai" / "codegraph.lock").exists())


if __name__ == "__main__":
    unittest.main()

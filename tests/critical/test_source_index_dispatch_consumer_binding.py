"""C2 postlin (ADR 0082 §10): the dispatch consumer detects a post-commit change by currentness.

The ONE supported consumer that binds the project database identity is remote
execution dispatch: ``create_execution_dispatch_request`` calls the real
``require_lifecycle_project_index`` (default ``synchronize=True``) and binds its
``database_identity`` into ``ExecutionDispatchRequest.source_index_identity``,
which is part of ``identity()`` and ``authority_identity``. A dispatch result
bound to another request is refused by ``_validated_result``
(``execution.dispatcher_request_mismatch``).

Differential, on a contained project with the real CodeGraph 1.6.2:

* control: two requests on the unchanged committed database bind the SAME
  index, request and authority identities, and the matching result is accepted;
* peer change (the Q4b peer's by-path write, and a well-formed SQLite write):
  the SAME real route binds NEW identities, and the old well-formed result is
  refused as not current;
* a legitimate post-commit source edit is NOT refused: a request forms and binds
  the new identity.

Nothing is frozen. The consumer is never told the change happened.

FIXTURE SEAMS (not the index): the lifecycle ``plan_from_args`` returns one fixed
plan dictionary for every call (the plan authority is held constant); the worker
is an implicit local ``SelectedExecutionWorker``; the dispatch handler returns a
prepared ``ExecutionDispatchResult`` (no worker traffic). The project index,
CodeGraph, the custody, the request construction and the result validation are
the real production code.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import sqlite3
import subprocess
import tempfile
import unittest
from argparse import Namespace
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from literate_ai import project_source_index as psi
from literate_ai.adapters.execution_dispatch import (
    ExecutionDispatchAdapterError,
    LocalExecutionDispatcher,
)
from literate_ai.cli.errors import CliFailure
from literate_ai.cli.execution_workers import (
    SelectedExecutionWorker,
    create_execution_dispatch_request,
)
from literate_ai.contracts import (
    ContentIdentity,
    ContentReference,
    DispatchResultStatus,
    ExecutionDispatchResult,
    ExecutionWorker,
    ExecutionWorkerKind,
    HashAlgorithm,
    LifecycleDispatchAction,
    ObservedExecutionEnvironment,
    canonical_identity,
)
from literate_ai.contracts.projects import (
    SourceIntelligenceMode,
    SourceIntelligenceStage,
)

MARK = b"FOREIGN-PEER-MARKER\n"  # the Q4b peer8 marker, written at the same offset
EVIDENCE = os.environ.get("C2_POSTLIN_EVIDENCE")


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


def _identity(character: str) -> ContentIdentity:
    return ContentIdentity(HashAlgorithm.SHA256, character * 64)


_PLAN = {
    "project": {"identity": _identity("1").uri},
    "component": {"coordinate": "component://c2/app"},
    "resolution": {"root_revision_identity": _identity("2").uri},
    "input_closure": {"identity": _identity("3").uri},
    "selected_flavors": [{"axis": "platform.os", "value": "host"}],
    "model_scopes": [],
    "toolchain_constraints": [],
}


def _fixed_plan(*_args, **_kwargs):
    return json.loads(json.dumps(_PLAN))  # the same plan authority every call


@unittest.skipUnless(_pinned_codegraph(), "the pinned CodeGraph 1.6.2 is not on PATH")
class DispatchConsumerPostlinTests(unittest.TestCase):
    MODE = SourceIntelligenceMode.REQUIRED

    def setUp(self):
        from literate_ai.adapters import project_initialization as initializer
        from literate_ai.projects import ProjectConfigurationStore
        from tests.support import fixtures_test_project_configuration

        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        base = initializer._source_intelligence_policy("codegraph-cli")
        stages = tuple(
            (stage, self.MODE if stage is SourceIntelligenceStage.SOURCE_GENERATION else mode)
            for stage, mode in base.stages
        )
        self.policy = replace(
            base, artifact_path="litai/codegraph.db", minimum_version="1.6.0", stages=stages
        )
        self.assertIs(self.policy.mode_for(SourceIntelligenceStage.SOURCE_GENERATION), self.MODE)
        definition = replace(
            fixtures_test_project_configuration._definition(),
            framework_directory="litai",
            source_intelligence=self.policy,
        )
        ProjectConfigurationStore(self.root).create(definition)
        (self.root / "src").mkdir()
        (self.root / "src" / "c2_app.py").write_text(
            "def alpha(x):\n    return beta(x) + 1\n\n\ndef beta(y):\n    return y * 2\n"
        )
        (self.root / "components" / "app").mkdir(parents=True)
        # Commit the published database (the broker's sealed rollback-journal form).
        psi.CodeGraphProjectSourceIntelligence(self.policy).sync(self.root)
        self.database = self.root / "litai" / "codegraph.db"
        connection = sqlite3.connect(self.database)
        try:
            connection.execute("pragma journal_mode=delete").fetchone()
        finally:
            connection.close()
        self.worker = SelectedExecutionWorker(
            ExecutionWorker("local", ExecutionWorkerKind.LOCAL),
            (),
            canonical_identity("c2 postlin dispatch-consumer fixture local catalog"),
            None,
        )
        self.rows: list[dict[str, object]] = []

    def tearDown(self):
        if EVIDENCE:
            Path(EVIDENCE).mkdir(parents=True, exist_ok=True)
            out = Path(EVIDENCE) / f"{self.MODE.value}-{self._testMethodName}.json"
            out.write_text(json.dumps(self.rows, indent=1, sort_keys=True))

    def fingerprint(self, label: str) -> dict[str, object]:
        row = {
            "label": label,
            "raw_sha256": "sha256:" + hashlib.sha256(self.database.read_bytes()).hexdigest(),
            "canonical": psi._CodeGraphCommandEngine._database_identity(self.database),
            "sidecars": sorted(p.name for p in self.database.parent.glob("codegraph.db-*")),
        }
        self.rows.append(row)
        return row

    def request(self, label: str):
        """The REAL consumer route: create_execution_dispatch_request (index unpatched)."""

        before = self.fingerprint(f"{label}:before")
        with patch("literate_ai.cli.generation.plan_from_args", side_effect=_fixed_plan):
            request = create_execution_dispatch_request(
                Namespace(target="host", flavor=(), model=None),
                project_root=self.root,
                component="components/app",
                selected=self.worker,
                action=LifecycleDispatchAction.BUILD,
            )
        after = self.fingerprint(f"{label}:after")
        self.rows.append(
            {
                "label": label,
                "source_index_identity": request.source_index_identity.uri,
                "request_identity": request.identity.uri,
                "authority_identity": request.authority_identity.uri,
                "db_canonical_before": before["canonical"],
                "db_canonical_after": after["canonical"],
            }
        )
        return request

    def result_for(self, request) -> ExecutionDispatchResult:
        """A well-formed PASSED result bound to ``request`` (as a remote worker returns)."""

        return ExecutionDispatchResult(
            request.identity,
            self.worker.worker.identity,
            "c2-postlin-task",
            DispatchResultStatus.PASSED,
            ObservedExecutionEnvironment(
                "linux", "26.04", os.uname().machine, 1, 1024,
                toolchain_identities=(_identity("5"),),
            ),
            0,
            ContentReference("artifact-export", f"cas:{_identity('7').uri}", _identity("7")),
            _identity("8"),
        )

    def dispatch(self, request, result):
        class Handler:
            def execute(self, _request, *, cwd):
                return result

        return LocalExecutionDispatcher(Handler()).dispatch(
            self.worker.worker, request, cwd=self.root
        )

    def assert_control(self):
        first = self.request("control-1")
        second = self.request("control-2")
        self.assertEqual(first.source_index_identity, second.source_index_identity)
        self.assertEqual(first.identity, second.identity)
        self.assertEqual(first.authority_identity, second.authority_identity)
        old = self.result_for(first)
        self.assertIs(self.dispatch(second, old).request_identity, old.request_identity)
        self.rows.append({"label": "control-result", "accepted": True})
        return first, old

    def assert_stale_refused(self, first, old, label):
        changed = self.request(label)
        self.assertNotEqual(changed.source_index_identity, first.source_index_identity)
        self.assertNotEqual(changed.identity, first.identity)
        self.assertNotEqual(changed.authority_identity, first.authority_identity)
        with self.assertRaises(ExecutionDispatchAdapterError) as caught:
            self.dispatch(changed, old)
        self.assertEqual(caught.exception.code, "execution.dispatcher_request_mismatch")
        self.rows.append({"label": f"{label}-stale-result", "refused": caught.exception.code})
        current = self.result_for(changed)
        self.assertIs(self.dispatch(changed, current), current)  # current evidence binds
        self.rows.append({"label": f"{label}-current-result", "accepted": True})
        return changed

    def test_unchanged_control_binds_equal_identities(self):
        self.assert_control()

    def test_peer_by_path_write_rebinds_and_the_stale_result_is_refused(self):
        first, old = self.assert_control()
        with open(self.database, "r+b") as stream:  # the Q4b peer8 pathwrite, offset 200
            stream.seek(200)
            stream.write(MARK)
        self.fingerprint("peer-pathwrite:written")
        try:
            self.assert_stale_refused(first, old, "after-peer-pathwrite")
        except CliFailure as exc:
            # A refusal of the corrupted database is detection too, but record it as such.
            self.rows.append({"label": "after-peer-pathwrite", "refused": exc.code})
            self.assertTrue(exc.code.startswith("project.source_intelligence_"), exc.code)

    def test_peer_sqlite_write_rebinds_and_the_stale_result_is_refused(self):
        first, old = self.assert_control()
        connection = sqlite3.connect(self.database)
        try:
            tables = [row[0] for row in connection.execute(
                "select name from sqlite_master where type='table' and name not like 'sqlite_%'"
            )]
            connection.execute("create table c2_peer_marker(value text)")
            connection.execute("insert into c2_peer_marker values ('FOREIGN-PEER-MARKER')")
            connection.commit()
            connection.execute("pragma journal_mode=delete").fetchone()
        finally:
            connection.close()
        self.fingerprint("peer-sqlite:written")
        self.rows.append({"label": "peer-sqlite:tables-before", "tables": tables})
        self.assert_stale_refused(first, old, "after-peer-sqlite")

    def test_legitimate_source_edit_is_not_refused_and_rebinds(self):
        first, old = self.assert_control()
        (self.root / "src" / "c2_app.py").write_text(
            "def alpha(x):\n    return beta(x) + 2\n\n\ndef beta(y):\n    return y * 3\n\n\n"
            "def gamma(z):\n    return alpha(z)\n"
        )
        self.assert_stale_refused(first, old, "after-source-edit")


class DispatchConsumerPostlinPreferredTests(DispatchConsumerPostlinTests):
    """The initializer's default SOURCE_GENERATION mode (PREFERRED)."""

    MODE = SourceIntelligenceMode.PREFERRED


if __name__ == "__main__":
    unittest.main()

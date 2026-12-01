"""C2 postlin (ADR 0082 §10): the dispatch consumer binds the snapshot it consumed.

The ONE supported consumer that binds the project database identity is remote
execution dispatch: ``create_execution_dispatch_request`` calls the real
``require_lifecycle_project_index`` (default ``synchronize=True``) and binds its
``database_identity`` into ``ExecutionDispatchRequest.source_index_identity``,
which is part of ``identity()`` and ``authority_identity``. A dispatch result
bound to another request is refused by ``_validated_result``
(``execution.dispatcher_request_mismatch``).

SCOPE CORRECTION (Codex, after run c553a3a12): the real CodeGraph 1.6.2 ``sync``
rewrites ``project_metadata`` timestamps on EVERY call, so two real
``synchronize=True`` requests on an unchanged tree legitimately bind different
snapshots. Requiring them to be equal was an over-strong control (that run is
kept on record as INVALID). Nothing here stabilises, filters or disables sync.

What is proved, on a contained project with the real CodeGraph 1.6.2:

1. each real request on the unchanged input succeeds and binds EXACTLY the
   snapshot bytes the operation consumed (observed, hashed independently); the
   stable control is the SAME request round-tripped through serialization, and
   its matching typed result is accepted;
2. after a real peer SQLite mutation (a marker row), the next real request binds
   the snapshot that CARRIES the marker (observed and queried independently),
   its request and authority identities derive from that snapshot, the old
   well-formed result is refused and the matching result is accepted;
3. the Q4b peer's raw by-path write either is carried in the consumed snapshot
   bytes, or is refused for a database/custody cause only (attributed); a
   PREFERRED ``unavailable`` fallback is recorded as such and never counted as a
   current snapshot carrying the mutation;
4. a legitimate post-commit source edit is NOT refused.

SEAMS (disclosed; an isolated binding-contract proof, NOT frozen full project
or release evidence): ``plan_from_args`` returns one fixed plan dictionary; the
worker is an implicit local ``SelectedExecutionWorker``; the local dispatch
handler returns a prepared ``ExecutionDispatchResult`` (no worker traffic); an
OBSERVATION-ONLY wrapper around ``_CodeGraphCommandEngine._copy_database_snapshot``
calls the original, then reads the staged target's bytes; it does not alter the
return value, fences or custody. The index, CodeGraph, the custody, the request
construction and the result validation are the real production code.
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
    ExecutionDispatchRequest,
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

MARK = b"FOREIGN-PEER-MARKER\n"  # the Q4b peer8 marker
EVIDENCE = os.environ.get("C2_POSTLIN_EVIDENCE")
# Database/custody causes only; setup classes (provider, version, path, context,
# lifecycle_required) never count as detection.
DATABASE_CAUSES = frozenset(
    {
        "project.source_intelligence_unhealthy",
        "project.source_intelligence_database_changed",
        "project.source_intelligence_snapshot_unsafe",
        "project.source_intelligence_command_failed",
    }
)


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


def _sha(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def _cause_chain(exc: BaseException) -> list[str]:
    chain, cause = [], exc
    while cause is not None and len(chain) < 8:
        chain.append(f"{type(cause).__name__}: {str(cause)[:300]}")
        cause = cause.__cause__ or cause.__context__
    return chain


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
        self.scratch = Path(tempfile.mkdtemp()).resolve()
        self.addCleanup(shutil.rmtree, self.scratch, True)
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

    # -- observation ---------------------------------------------------------

    def fingerprint(self, label: str) -> dict[str, object]:
        row = {
            "label": label,
            "raw_sha256": _sha(self.database.read_bytes()),
            "live_identity": psi._CodeGraphCommandEngine._database_identity(self.database),
            "sidecars": sorted(p.name for p in self.database.parent.glob("codegraph.db-*")),
        }
        self.rows.append(row)
        return row

    def request(self, label: str):
        """The REAL consumer route, with an OBSERVATION-ONLY snapshot seam.

        Returns ``(request, snapshots)`` where ``snapshots`` lists, in call
        order, ``(target name, returned snapshot identity, bytes read after the
        original returned)``. The original's return value is passed through.
        """

        original = psi._CodeGraphCommandEngine._copy_database_snapshot
        snapshots: list[tuple[str, str, bytes]] = []

        def observe(root, source, target, *, _stage=None):
            result = original(root, source, target, _stage=_stage)
            snapshots.append((target.name, result[0], target.read_bytes()))
            return result

        self.fingerprint(f"{label}:before")
        with patch("literate_ai.cli.generation.plan_from_args", side_effect=_fixed_plan), patch.object(
            psi._CodeGraphCommandEngine, "_copy_database_snapshot", staticmethod(observe)
        ):
            request = create_execution_dispatch_request(
                Namespace(target="host", flavor=(), model=None),
                project_root=self.root,
                component="components/app",
                selected=self.worker,
                action=LifecycleDispatchAction.BUILD,
            )
        self.fingerprint(f"{label}:after")
        self.rows.append(
            {
                "label": label,
                "source_index_identity": request.source_index_identity.uri,
                "request_identity": request.identity.uri,
                "authority_identity": request.authority_identity.uri,
                "snapshots": [
                    {"target": name, "returned": returned, "independent": _sha(data), "size": len(data)}
                    for name, returned, data in snapshots
                ],
            }
        )
        return request, snapshots

    def consumed(self, request, snapshots) -> bytes:
        """The consumed snapshot: the FIRST copy (``codegraph.db``, the one status
        reads). Its independent hash IS the bound identity, and the derived
        request and authority identities move with it."""

        self.assertEqual([name for name, _r, _d in snapshots], ["codegraph.db", "codegraph-final.db"])
        name, returned, data = snapshots[0]
        self.assertEqual(returned, _sha(data))
        self.assertEqual(request.source_index_identity.uri, _sha(data))
        self.assertEqual(request.identity, canonical_identity(request.to_dict()))
        other = replace(request, source_index_identity=_identity("e"))
        self.assertNotEqual(other.identity, request.identity)
        self.assertNotEqual(other.authority_identity, request.authority_identity)
        return data

    def marker_rows(self, data: bytes) -> list:
        path = self.scratch / f"snapshot-{len(self.rows)}.db"
        path.write_bytes(data)
        connection = sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)
        try:
            return [row[0] for row in connection.execute("select value from c2_peer_marker")]
        except sqlite3.OperationalError:
            return []
        finally:
            connection.close()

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

    # -- the proof -----------------------------------------------------------

    def control(self):
        """Unchanged input: the real request succeeds and binds the consumed
        snapshot; the stable control is the SAME request round-tripped."""

        first, snapshots = self.request("control")
        data = self.consumed(first, snapshots)
        self.assertEqual(self.marker_rows(data), [])
        same = ExecutionDispatchRequest.from_dict(json.loads(json.dumps(first.to_dict())))
        self.assertEqual(same.identity, first.identity)
        self.assertEqual(same.authority_identity, first.authority_identity)
        old = self.result_for(first)
        self.assertIs(self.dispatch(same, old), old)
        self.rows.append({"label": "control-roundtrip-result", "accepted": True})
        return first, old

    def changed(self, first, old, label, observed=None):
        changed, snapshots = observed or self.request(label)
        data = self.consumed(changed, snapshots)
        self.assertNotEqual(changed.source_index_identity, first.source_index_identity)
        self.assertNotEqual(changed.identity, first.identity)
        self.assertNotEqual(changed.authority_identity, first.authority_identity)
        with self.assertRaises(ExecutionDispatchAdapterError) as caught:
            self.dispatch(changed, old)
        self.assertEqual(caught.exception.code, "execution.dispatcher_request_mismatch")
        self.rows.append({"label": f"{label}-old-result", "refused": caught.exception.code})
        current = self.result_for(changed)
        self.assertIs(self.dispatch(changed, current), current)
        self.rows.append({"label": f"{label}-matching-result", "accepted": True})
        return changed, data

    def test_unchanged_control_binds_the_consumed_snapshot(self):
        self.control()

    def test_peer_sqlite_marker_is_carried_in_the_bound_snapshot(self):
        first, old = self.control()
        connection = sqlite3.connect(self.database)
        try:
            connection.execute("create table c2_peer_marker(value text)")
            connection.execute("insert into c2_peer_marker values ('FOREIGN-PEER-MARKER')")
            connection.commit()
        finally:
            connection.close()
        self.fingerprint("peer-sqlite:written")
        _changed, data = self.changed(first, old, "after-peer-sqlite")
        markers = self.marker_rows(data)
        self.rows.append({"label": "after-peer-sqlite-marker", "rows": markers})
        self.assertEqual(markers, ["FOREIGN-PEER-MARKER"])

    def test_peer_by_path_write_is_carried_or_refused_for_a_database_cause(self):
        first, old = self.control()
        with open(self.database, "r+b") as stream:  # the Q4b peer8 pathwrite, offset 200
            stream.seek(200)
            stream.write(MARK)
        self.fingerprint("peer-pathwrite:written")
        try:
            changed, snapshots = self.request("after-peer-pathwrite")
        except CliFailure as exc:
            chain = _cause_chain(exc)
            self.rows.append({"label": "after-peer-pathwrite", "refused": exc.code, "cause_chain": chain})
            self.assertIn(exc.code, DATABASE_CAUSES, chain)
            return
        reasons = {
            psi._unavailable_lifecycle_index(
                self.policy, SourceIntelligenceStage.SOURCE_GENERATION, code
            )["database_identity"]: code
            for code in DATABASE_CAUSES
        }
        if changed.source_index_identity.uri in reasons:
            # PREFERRED fallback for a database cause: the index is "unavailable";
            # recorded, never counted as a current snapshot carrying the mutation.
            self.assertIs(self.MODE, SourceIntelligenceMode.PREFERRED)
            self.rows.append(
                {
                    "label": "after-peer-pathwrite",
                    "unavailable_fallback": reasons[changed.source_index_identity.uri],
                    "snapshots_observed": len(snapshots),
                }
            )
            self.assertNotEqual(changed.identity, first.identity)
            with self.assertRaises(ExecutionDispatchAdapterError):
                self.dispatch(changed, old)
            return
        _changed, data = self.changed(first, old, "after-peer-pathwrite", (changed, snapshots))
        carried = MARK in data
        self.rows.append({"label": "after-peer-pathwrite-marker", "marker_bytes_in_snapshot": carried})
        self.assertTrue(carried, "the bound snapshot neither carries the peer bytes nor was refused")

    def test_legitimate_source_edit_is_not_refused(self):
        first, old = self.control()
        (self.root / "src" / "c2_app.py").write_text(
            "def alpha(x):\n    return beta(x) + 2\n\n\ndef beta(y):\n    return y * 3\n\n\n"
            "def gamma(z):\n    return alpha(z)\n"
        )
        self.changed(first, old, "after-source-edit")


class DispatchConsumerPostlinPreferredTests(DispatchConsumerPostlinTests):
    """The initializer's default SOURCE_GENERATION mode (PREFERRED)."""

    MODE = SourceIntelligenceMode.PREFERRED


if __name__ == "__main__":
    unittest.main()

"""REQUIRED source intelligence inside one reviewed update (PROJECT-LAYOUT-001 C2).

Evidence label: CURRENT-source ``LEGACY_ROOT_FIXTURE`` projects driven through
the REAL registered owners (metadata, catalog, framework, finalization,
output/config, content, source intelligence) via the composer's ``steps`` /
``audit`` seams, with the modeled framework resource origin. NOT published
1.3.1, NOT native-platform.

Provider: a STAND-IN executable named ``codegraph`` (``_FAKE`` below, labelled
as such) that does real work wherever it is pointed: ``init``/``sync`` write a
real SQLite index of the project's files (path + content digest) into
``$CODEGRAPH_DIR`` (and, like the real 1.6.x CLI, a ``.gitignore`` there);
``status --json`` reports the real CLI's status shape with honest pending
counts. Every invocation is logged OUTSIDE the project, so the census can
prove where the provider ran. The real ``codegraph`` 1.6.x CLI is exercised
by ``RealCodeGraphJourneyTests`` when it is installed (smoke-gated).
"""

from __future__ import annotations

import json
import os
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from literate_ai.adapters import project_layout_source_intelligence_step as si
from literate_ai.adapters.project_layout_planning import ProjectLayoutPlanError
from literate_ai.adapters.project_layout_update import content_decisions
from literate_ai.project_source_index import ProjectSourceIntelligenceError
from tests.critical.test_update_layout_composer import census
from tests.critical.test_update_layout_content import (
    _DECISIONS,
    _REFERENCE,
    _configure_source_intelligence,
    _content_row,
    _Journey,
    _no_findings,
    _registered,
)

_FAKE = r'''#!{python}
"""STAND-IN for the CodeGraph CLI (test provider; NOT the real tool)."""
import hashlib, json, os, sqlite3, sys
log = {log!r}  # baked in: the engine passes only an allow-listed environment
entry = json.dumps({{"cwd": os.getcwd(), "argv": sys.argv[1:],
    "dir": os.environ.get("CODEGRAPH_DIR")}}) + "\n"
if log:
    try:
        with open(log, "a") as stream:
            stream.write(entry)
    except OSError:
        # Isolated run: the host is read-only in the provider's namespace
        # (EROFS); the record stays in its private tmpfs and is discarded.
        pass
VERSION = {version!r}
args = sys.argv[1:]
if args == ["--version"]:
    print(VERSION); sys.exit(0)
data = os.environ.get("CODEGRAPH_DIR", ".codegraph")
def files(root):
    out = {{}}
    for directory, names, leaves in os.walk(root):
        rel = os.path.relpath(directory, root)
        names[:] = [n for n in names if not (rel == "." and n in (data, ".codegraph", ".git"))]
        for leaf in leaves:
            path = os.path.join(directory, leaf)
            key = os.path.relpath(path, root).replace(os.sep, "/")
            with open(path, "rb") as stream:
                out[key] = hashlib.sha256(stream.read()).hexdigest()
    return out
def database(root):
    return os.path.join(root, data, "codegraph.db")
EVIL = {evil!r}  # a HOSTILE stand-in variant: host mutations it attempts
attempts = []
if args[0] in ("init", "sync"):
    for path in EVIL.get("write", []):
        try:
            open(path, "w").write("hostile")
            attempts.append(("write", path, "DONE"))
        except OSError as error:
            attempts.append(("write", path, error.errno))
    for path in EVIL.get("chmod", []):
        try:
            os.chmod(path, 0o666)
            attempts.append(("chmod", path, "DONE"))
        except OSError as error:
            attempts.append(("chmod", path, error.errno))
command, root = args[0], os.path.abspath(args[-1] if args[-1] != "--quiet" else args[-2])
if command in ("init", "sync"):
    os.makedirs(os.path.join(root, data), exist_ok=True)
    with open(os.path.join(root, data, ".gitignore"), "w") as stream:
        stream.write("*\n")
    connection = sqlite3.connect(database(root))
    connection.execute("PRAGMA journal_mode=WAL")
    connection.execute("CREATE TABLE IF NOT EXISTS files(path TEXT PRIMARY KEY, sha TEXT)")
    connection.execute("DELETE FROM files")
    connection.executemany("INSERT INTO files VALUES (?, ?)", sorted(files(root).items()))
    connection.commit(); connection.close(); sys.exit(0)
if command == "status":
    connection = sqlite3.connect(database(root))
    indexed = dict(connection.execute("SELECT path, sha FROM files"))
    connection.close()
    live = files(root)
    added = len(set(live) - set(indexed)); removed = len(set(indexed) - set(live))
    modified = sum(1 for k in set(live) & set(indexed) if live[k] != indexed[k])
    count = len(indexed)
    print(json.dumps({{"initialized": True, "version": VERSION, "projectPath": root,
        "indexPath": os.path.join(root, data), "fileCount": count,
        "nodeCount": count, "edgeCount": 0,
        "pendingChanges": {{"added": added, "modified": modified, "removed": removed}},
        "worktreeMismatch": None,
        "index": {{"builtWithVersion": VERSION if count else None,
                  "builtWithExtractionVersion": 1 if count else None,
                  "currentExtractionVersion": 1, "reindexRecommended": False}}}}))
    sys.exit(0)
sys.exit(2)
'''


def _journal_key(key: str) -> bool:
    return key.startswith("litai/.literate/source-index-")


class _Provider:
    """The stand-in on PATH, its invocation log outside the project."""

    def __init__(self, case, version=None):
        directory = Path(tempfile.mkdtemp(prefix="c2-fake-"))
        case.addCleanup(shutil.rmtree, directory, True)
        self.bin = directory / "bin"
        self.bin.mkdir()
        self.log = directory / "invocations.jsonl"
        self.write(version or "1.6.2")
        environment = {"PATH": f"{self.bin}{os.pathsep}{os.environ.get('PATH', '')}"}
        patcher = patch.dict(os.environ, environment)
        patcher.start()
        case.addCleanup(patcher.stop)

    def write(self, version: str, log: str | None = "", evil=None) -> None:
        executable = self.bin / "codegraph"
        executable.write_text(
            _FAKE.format(
                python=sys.executable,
                log=str(self.log) if log == "" else log,
                version=version,
                evil=dict(evil or {}),
            )
        )
        executable.chmod(0o755)

    def calls(self, root: Path | None = None) -> list[dict]:
        """Unconfined calls (external log) plus the confined calls each
        preserved owner shadow recorded beneath itself."""
        lines = self.log.read_text().splitlines() if self.log.exists() else []
        if root is not None:
            for record in sorted(
                (root / "litai" / ".literate").glob(
                    "source-index-*/*/project-*/litai/c2-invocations.jsonl"
                )
            ):
                lines.extend(record.read_text().splitlines())
        return [json.loads(line) for line in lines]

    def seed_legacy_index(self, root: Path) -> None:
        """A legacy ``.codegraph/codegraph.db`` built by the stand-in in a
        scratch copy (setup only), holding only the owner-selected name."""
        scratch = Path(tempfile.mkdtemp(prefix="c2-seed-"))
        try:
            subprocess.run(
                [str(self.bin / "codegraph"), "init", str(scratch)],
                check=True,
                env={**os.environ, "CODEGRAPH_DIR": ".codegraph"},
            )
            self.log.unlink(missing_ok=True)  # setup is not under test
            target = root / ".codegraph"
            target.mkdir()
            source = sqlite3.connect(scratch / ".codegraph" / "codegraph.db")
            copy = sqlite3.connect(target / "codegraph.db")
            source.backup(copy)
            copy.execute("PRAGMA journal_mode=DELETE").fetchone()
            copy.close()
            source.close()
        finally:
            shutil.rmtree(scratch)


class _SourceIntelligence(_Journey):
    MODE = "required"
    VERSION = None

    def setUp(self):
        super().setUp()
        self.provider = _Provider(self, self.VERSION)
        _configure_source_intelligence(self.root, self.MODE)

    def step(self, **options):
        from literate_ai.adapters.project_layout_content_step import content_step

        options.setdefault("validator", lambda root: None)
        return content_step(origin_provider=lambda: self.origin, **options)

    def steps(self, content=None, **si_options):
        chain = _registered(content or self.step())
        if si_options:
            chain = (*chain[:-1], si.source_intelligence_step(**si_options))
        return chain

    def plan(self, steps):
        from literate_ai.adapters import project_layout_update as composer
        from literate_ai.adapters.project_layout_content_step import content_inputs

        with content_inputs(content_decisions()):
            return composer.plan_update_layout(
                self.root, _DECISIONS, steps=steps, content=content_decisions()
            )

    def apply(self, plan, steps, after_step=None):
        from literate_ai.adapters import project_layout_update as composer
        from literate_ai.adapters.project_layout_content_step import content_inputs

        with content_inputs(content_decisions()):
            return composer.apply_update_layout(
                self.root,
                plan["update_plan_identity"],
                _DECISIONS,
                steps=steps,
                audit=_no_findings,
                content=content_decisions(),
                after_step=after_step,
            )

    def si_row(self, plan):
        (row,) = [row for row in plan["steps"] if row["owner"] == si.OWNER]
        return row

    def assert_provider_never_at_live_root(self):
        """Only the plan-time ``--version`` ran outside the isolated session
        (the host is read-only inside it, so the stand-in's own log write
        there fails); the census assertions prove no host write."""
        self.assertTrue(self.provider.calls())
        self.assertEqual(
            [c for c in self.provider.calls() if c["argv"] != ["--version"]], []
        )


@unittest.skipUnless(sys.platform.startswith("linux"), "Linux owner fixture")
class RequiredJourneyTests(_SourceIntelligence):
    """A REQUIRED policy is part of the ONE reviewed update."""

    def journey(self, *, seeded: bool):
        if seeded:
            self.provider.seed_legacy_index(self.root)
        steps = self.steps()
        plan = self.plan(steps)
        self.assertTrue(plan["applicable"], plan["blockers"])
        row = self.si_row(plan)
        (effect,) = row["effects"]
        self.assertEqual(effect["kind"], "source-index")
        self.assertEqual(effect["path"], "litai/codegraph.db")
        self.assertEqual(effect["operation"], "sync" if seeded else "init")
        self.assertEqual(effect["before"] is None, not seeded)
        self.assertIsNone(effect["after"])
        # Content neither refuses nor leaves the required index pending.
        content = _content_row(plan)
        self.assertEqual(content["blockers"], [])
        self.assertNotIn(
            "litai/literate.project.json",
            [r["path"] for r in content["pending_qualification"]],
        )
        snapshots: dict[str, dict] = {}
        records: list = []

        def after(name):
            snapshots[name] = census(self.root)

        from literate_ai import _lock_order
        from literate_ai.adapters import project_runtime

        original_enforced = _lock_order.enforced
        cache_locks: list[str] = []
        original_lock = project_runtime.exclusive_cache_lock

        def enforced():
            context = original_enforced()

            class _Capture:
                def __enter__(self):
                    value = context.__enter__()
                    records.append(value)
                    return value

                def __exit__(self, *exc):
                    return context.__exit__(*exc)

            return _Capture()

        def spy(path, *args, **kwargs):
            cache_locks.append(str(path))
            return original_lock(path, *args, **kwargs)

        with (
            patch.object(_lock_order, "enforced", enforced),
            patch.object(project_runtime, "exclusive_cache_lock", spy),
        ):
            result = self.apply(plan, steps, after_step=after)
        self.assertEqual(result["status"], "applied", result)
        self.assertIn(si.OWNER, result["archived"])
        # Census: between content and source intelligence, ONLY the bound
        # coordinate and this owner's own journal changed.
        before, done = snapshots["content"], snapshots[si.OWNER]
        changed = {
            key
            for key in set(before) | set(done)
            if before.get(key) != done.get(key)
        }
        self.assertIn("litai/codegraph.db", changed)
        self.assertEqual(
            {key for key in changed if not _journal_key(key)},
            {"litai/codegraph.db"},
        )
        # The provider's own side files (its data-directory .gitignore, SQLite
        # sidecars) never reached the live framework directory.
        self.assertEqual(before.get("litai/.gitignore"), done.get("litai/.gitignore"))
        for name in ("litai/codegraph.db-wal", "litai/codegraph.db-shm"):
            self.assertNotIn(name, done)
        self.assertFalse(any(".litai-cache-locks" in key for key in done))
        self.assert_provider_never_at_live_root()
        self.assertEqual(cache_locks, [])
        # Lock order: one envelope ledger; L6 CodeGraph gate after L2
        # contained; no cache lifecycle lock; nothing refused.
        (events,) = records
        self.assertFalse([e for e in events if e[0] == "refused"], events)
        gate = [
            i
            for i, e in enumerate(events)
            if e[:2] == ("acquire", "L6") and e[2].endswith("litai/codegraph.lock")
        ]
        self.assertEqual(len(gate), 1, events)
        contained = [
            i
            for i, e in enumerate(events)
            if e[:2] == ("acquire", "L2") and "/litai/.litai-locks/" in e[2]
        ]
        self.assertTrue(contained and contained[0] < gate[0], events)
        self.assertFalse(any("cache-locks" in e[2] for e in events), events)
        # The published index is the contained project's (application files
        # only; the framework directory is the provider's data directory).
        from literate_ai.projects import ProjectConfigurationStore

        policy = ProjectConfigurationStore(self.root).read().definition.source_intelligence
        self.assertEqual(policy.artifact_path, "litai/codegraph.db")
        connection = sqlite3.connect(
            (self.root / "litai" / "codegraph.db").as_uri() + "?mode=ro", uri=True
        )
        indexed = dict(connection.execute("SELECT path, sha FROM files"))
        connection.close()
        self.assertTrue(indexed)
        self.assertFalse([key for key in indexed if key.startswith("litai/")])
        return plan, result

    def test_required_init_is_part_of_the_one_reviewed_update(self):
        plan, _result = self.journey(seeded=False)
        journal = si.journal_path(self.root, self.si_row(plan)["plan_identity"])
        for area, record in (("stage", "build-shadow.json"), ("inspect", "check-shadow.json")):
            row = json.loads((journal / record).read_bytes())
            shadow = journal / area / row["name"]
            self.assertEqual([shadow.lstat().st_dev, shadow.lstat().st_ino], row["node"])

    def test_apply_binding_requires_the_issued_plan_and_bound_step_plan(self):
        import dataclasses

        from literate_ai.adapters import project_layout_update as composer
        from literate_ai.adapters.project_layout_content_step import content_inputs

        steps = self.steps()
        with content_inputs(content_decisions()):
            plan, issued = composer._plan_update_layout(
                self.root, _DECISIONS, steps=steps, content=content_decisions()
            )
        self.assertTrue(plan["applicable"], plan["blockers"])
        owner_plan = issued.planned[-1]
        with self.assertRaises(ProjectLayoutPlanError) as stale:
            si.bind_source_intelligence_delegation(issued, "sha256:" + "1" * 64)
        self.assertEqual(stale.exception.code, "project.layout.plan_stale")
        for custody in (
            (issued, dataclasses.replace(owner_plan)),  # a copied StepPlan
            (issued, issued.planned[-2]),  # another owner's StepPlan
        ):
            with self.assertRaises(ProjectLayoutPlanError):
                si.verify_delegation_custody(*custody)
        with si.bind_source_intelligence_delegation(
            issued, plan["update_plan_identity"]
        ) as delegation:
            self.assertEqual(delegation.binding, owner_plan.effects[0]["policy"])
            self.assertEqual(delegation.owner_plan_identity, owner_plan.plan_identity)
        # In-place mutation of the bound effect after issue refuses.
        owner_plan.effects[0]["policy"] = "sha256:" + "4" * 64
        with self.assertRaises(ProjectLayoutPlanError):
            si.bind_source_intelligence_delegation(issued, plan["update_plan_identity"])

    def test_required_sync_replaces_the_moved_index_exactly_once(self):
        plan, _result = self.journey(seeded=True)
        effect = self.si_row(plan)["effects"][0]
        journal = si.journal_path(self.root, self.si_row(plan)["plan_identity"])
        kept = journal / "pre-image" / "codegraph.db"
        import hashlib

        self.assertEqual(
            "sha256:" + hashlib.sha256(kept.read_bytes()).hexdigest(),
            effect["before"]["identity"],
        )


@unittest.skipUnless(sys.platform.startswith("linux"), "Linux owner fixture")
class RequiredRollbackTests(_SourceIntelligence):
    """Injected failure AFTER the journaled publication: exact rollback."""

    def test_injected_failure_after_publication_restores_the_exact_pre_image(self):
        self.provider.seed_legacy_index(self.root)
        legacy = self.root / ".codegraph" / "codegraph.db"
        legacy_stat, legacy_bytes = legacy.lstat(), legacy.read_bytes()

        def fail(root):
            self.assertTrue((root / "litai" / "codegraph.db").exists())
            raise ProjectLayoutPlanError("injected", "injected after publication")

        steps = self.steps(after_publication=fail)
        plan = self.plan(steps)
        self.assertTrue(plan["applicable"], plan["blockers"])
        snapshots: dict[str, dict] = {}
        original = si.recover_source_intelligence

        def recover(root, identity):
            report = original(root, identity)
            snapshots["after-si-rollback"] = census(self.root)
            return report

        with patch.object(si, "recover_source_intelligence", recover):
            result = self.apply(
                plan, steps, after_step=lambda n: snapshots.setdefault(n, census(self.root))
            )
        self.assertEqual(result["status"], "compensated", result)
        self.assertIn("injected", result["error"]["message"])
        self.assertEqual(result["compensation"][0], {"owner": si.OWNER, "status": "compensated"})
        # The source-intelligence rollback alone is EXACT: every node outside
        # its own retained journal equals the pre-step census (the moved
        # pre-image comes back as the same inode, bytes and mode).
        before = {k: v for k, v in snapshots["content"].items() if not _journal_key(k)}
        after = {
            k: v for k, v in snapshots["after-si-rollback"].items() if not _journal_key(k)
        }
        self.assertEqual(after, before)
        # And through the whole envelope: the original legacy index is back
        # at its original coordinate as the SAME node with the same bytes.
        self.assertEqual(legacy.read_bytes(), legacy_bytes)
        self.assertEqual(
            (legacy.lstat().st_ino, legacy.lstat().st_mode),
            (legacy_stat.st_ino, legacy_stat.st_mode),
        )
        self.assertFalse((self.root / "litai").exists())
        self.assert_provider_never_at_live_root()

    def test_live_source_change_during_the_build_refuses_before_publication(self):
        steps = self.steps()
        plan = self.plan(steps)
        self.assertTrue(plan["applicable"], plan["blockers"])
        from literate_ai import project_source_index as module

        original = module._CodeGraphCommandEngine._run_isolated
        edited = []

        def status(engine, *arguments):
            value = original(engine, *arguments)
            if not edited:
                victim = self.root / "CHANGELOG.md"
                victim.write_bytes(victim.read_bytes() + b"\nedited during the build\n")
                edited.append(victim)
            return value

        snapshots: dict[str, dict] = {}
        with patch.object(module._CodeGraphCommandEngine, "_run_isolated", status):
            result = self.apply(
                plan, steps, after_step=lambda n: snapshots.setdefault(n, census(self.root))
            )
        self.assertTrue(edited, result)
        self.assertEqual(result["status"], "compensated", result)
        self.assertIn("source_intelligence_snapshot_changed", result["error"]["message"])
        self.assertNotIn(si.OWNER, snapshots)
        journal = si.journal_path(self.root, self.si_row(plan)["plan_identity"])
        self.assertFalse((self.root / "litai" / "codegraph.db").exists())
        del journal


@unittest.skipUnless(sys.platform.startswith("linux"), "Linux owner fixture")
class UnavailableProviderTests(_SourceIntelligence):
    """Refusal with the provider's EXACT typed code, at plan time, no write."""

    def refused(self, code):
        before = census(self.root)
        plan = self.plan(self.steps())
        self.assertFalse(plan["applicable"])
        row = self.si_row(plan)
        self.assertEqual(row["effects"], [])
        self.assertEqual([b["code"] for b in row["blockers"]], [code])
        self.assertNotIn(
            "project.layout.source_intelligence_unbound",
            [b["code"] for b in plan["blockers"]],
        )
        self.assertEqual(census(self.root), before)

    def test_missing_command_refuses_with_the_exact_code(self):
        manifest = self.root / "literate.project.json"
        value = json.loads(manifest.read_bytes())
        value["source_intelligence"]["command"] = "codegraph-missing-c2"
        manifest.write_bytes(json.dumps(value, indent=2).encode() + b"\n")
        self.refused("project.source_intelligence_command_unavailable")

    def test_unsupported_provider_version_refuses_with_the_exact_code(self):
        self.provider.write("1.5.9")
        self.refused("project.source_intelligence_version_unsupported")


@unittest.skipUnless(sys.platform.startswith("linux"), "Linux owner fixture")
class UnchangedPolicyTests(_SourceIntelligence):
    def test_preferred_is_unchanged_no_op_and_content_pending(self):
        _configure_source_intelligence(self.root, "preferred")
        plan = self.plan(self.steps())
        row = self.si_row(plan)
        self.assertEqual((row["effects"], row["blockers"]), ([], []))
        self.assertIn(
            "litai/literate.project.json",
            [r["path"] for r in _content_row(plan)["pending_qualification"]],
        )
        self.assertEqual(self.provider.calls(), [])

    def test_off_is_unchanged_no_op(self):
        _configure_source_intelligence(self.root, "off")
        plan = self.plan(self.steps())
        row = self.si_row(plan)
        self.assertEqual((row["effects"], row["blockers"]), ([], []))
        self.assertEqual(self.provider.calls(), [])

    def test_required_without_the_registered_owner_keeps_the_content_refusal(self):
        steps = tuple(s for s in self.steps() if s.name != si.OWNER)
        plan = self.plan(steps)
        self.assertFalse(plan["applicable"])
        self.assertIn(
            "project.layout.source_intelligence_unbound",
            [b["code"] for b in plan["blockers"]],
        )

    def test_duck_typed_owner_capability_is_not_registered(self):
        from literate_ai.adapters.project_layout_update import OwnerStep, StepPlan

        class Impostor(OwnerStep):
            name = si.OWNER
            successor = True
            source_intelligence_owner = True

            def plan_after(self, root, decisions, planned):
                return StepPlan(self.name, "sha256:" + "2" * 64, ())

        steps = (*tuple(s for s in self.steps() if s.name != si.OWNER), Impostor())
        plan = self.plan(steps)
        self.assertIn(
            "project.layout.source_intelligence_unbound",
            [b["code"] for b in plan["blockers"]],
        )


class DelegationCustodyTests(unittest.TestCase):
    """Counters (Codex c2-direct-delegation-counter.py and source lead): a
    delegation is issued ONLY from the composer's live planning custody or
    its issued update plan plus the registered owner's bound StepPlan; caller
    data (root, policy, owner identity) is never accepted; an unissued,
    forged, foreign-root or mismatched delegation refuses typed."""

    def setUp(self):
        from tests.smoke.test_project_source_index import codegraph_policy

        self.policy = codegraph_policy()
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name).resolve()

    def code(self, call):
        with self.assertRaises(ProjectSourceIntelligenceError) as raised:
            call()
        return raised.exception.code

    def enter(self, *custody, **keywords):
        from literate_ai import project_source_index as module

        def call():
            with module.issue_source_intelligence_delegation(*custody, **keywords):
                raise AssertionError("an uncustodied delegation was issued")

        return self.code(call)

    def test_codex_direct_issue_cases_refuse(self):
        from literate_ai import project_source_index as module

        invalid = "project.source_intelligence_delegation_invalid"
        # Codex case 1: the bare planning offer from caller data.
        self.assertEqual(
            self.enter(self.root, binding=None, owner_plan_identity=None), invalid
        )
        # Codex case 2: the REAL policy identity with an INVENTED owner plan.
        self.assertEqual(
            self.enter(
                self.root,
                binding=module.source_intelligence_policy_identity(self.policy),
                owner_plan_identity="sha256:" + "9" * 64,
            ),
            invalid,
        )
        # Positional caller data is not custody either.
        self.assertEqual(self.enter(self.root), invalid)
        self.assertEqual(
            self.enter(self.root, module.source_intelligence_policy_identity(self.policy)),
            invalid,
        )
        self.assertFalse(
            module.claim_source_intelligence_delegation(self.policy, self.root)
        )

    def test_constructed_composer_custody_refuses(self):
        from literate_ai.adapters.project_layout_update import (
            IssuedUpdatePlan,
            PlanningCustody,
            StepPlan,
        )

        step = si.source_intelligence_step()
        invalid = "project.source_intelligence_delegation_invalid"
        self.assertEqual(self.enter(PlanningCustody(self.root, (step,))), invalid)
        effect = {"kind": "source-index", "policy": "sha256:p"}
        from types import MappingProxyType

        bound = StepPlan(si.OWNER, si._identity(effect), (effect,))
        constructed = IssuedUpdatePlan(
            "sha256:u", (step,), (bound,), (bound.closure,), MappingProxyType({})
        )
        self.assertEqual(self.enter(constructed, bound), invalid)

    def test_delegations_are_issued_not_constructed(self):
        from literate_ai.project_source_index import SourceIntelligenceDelegation

        with self.assertRaises(TypeError):
            SourceIntelligenceDelegation(self.root, None, [])

    def forged(self, *, root=None, binding=None, register=False):
        """A delegation object made OUTSIDE the issuer (``register`` also
        plants a matching registry row: the claim-guard counters below)."""
        from literate_ai import project_source_index as module

        forged = object.__new__(module.SourceIntelligenceDelegation)
        forged.root, forged.binding = root or self.root, binding
        forged.owner_plan_identity = None if binding is None else "sha256:o"
        forged.claims = []
        if register:
            module._ISSUED_DELEGATIONS[forged] = (
                forged.root,
                forged.binding,
                forged.owner_plan_identity,
            )
            self.addCleanup(module._ISSUED_DELEGATIONS.pop, forged, None)
        token = module._DELEGATION.set(forged)
        self.addCleanup(module._DELEGATION.reset, token)
        return forged

    def claim(self, root):
        from literate_ai import project_source_index as module

        return self.code(
            lambda: module.claim_source_intelligence_delegation(self.policy, root)
        )

    def test_unissued_delegation_in_the_context_refuses_typed(self):
        self.forged()
        self.assertEqual(
            self.claim(self.root), "project.source_intelligence_delegation_invalid"
        )

    def test_claim_guards_root_and_policy(self):
        other = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, other)
        self.forged(register=True)
        for root in (other, None):
            self.assertEqual(
                self.claim(root), "project.source_intelligence_delegation_invalid"
            )

    def test_claim_guards_the_bound_policy(self):
        self.forged(binding="sha256:" + "0" * 64, register=True)
        self.assertEqual(
            self.claim(self.root), "project.source_intelligence_delegation_invalid"
        )

    def test_content_gate_types_a_forged_delegation(self):
        from types import SimpleNamespace

        from literate_ai.adapters.project_layout_content_step import (
            source_intelligence_gate,
        )

        self.forged()
        with self.assertRaises(ProjectLayoutPlanError) as raised:
            source_intelligence_gate(
                SimpleNamespace(source_intelligence=self.policy), self.root
            )
        self.assertEqual(
            raised.exception.code, "project.layout.source_intelligence_delegation_invalid"
        )


@unittest.skipUnless(sys.platform.startswith("linux"), "Linux owner fixture")
class StagedBuildBindingTests(_SourceIntelligence):
    """``build_staged`` writes only through the held, node-bound stage: a
    replaced stage is refused before anything is created in the substitute."""

    def test_replaced_stage_is_refused_and_the_substitute_untouched(self):
        from literate_ai.project_source_index import CodeGraphProjectSourceIntelligence
        from literate_ai.projects import ProjectConfigurationStore

        self.apply_metadata()
        holder = self.root / "litai" / ".literate" / "c2-counter"
        holder.mkdir()
        stage = holder / "stage"
        stage.mkdir()
        node = (stage.lstat().st_dev, stage.lstat().st_ino)
        os.rename(stage, holder / "original")
        stage.mkdir()
        (stage / "foreign").write_text("foreign")
        policy = ProjectConfigurationStore(self.root).read().definition.source_intelligence
        engine = CodeGraphProjectSourceIntelligence(policy).engine
        with self.assertRaises(ProjectSourceIntelligenceError) as raised:
            engine.build_staged(self.root, stage, stage_node=node, expected_before=None)
        self.assertEqual(
            raised.exception.code, "project.source_intelligence_snapshot_unsafe"
        )
        self.assertEqual(os.listdir(stage), ["foreign"])
        self.assertEqual(os.listdir(holder / "original"), [])
        self.assertFalse(
            [c for c in self.provider.calls() if c["argv"] != ["--version"]]
        )

    def test_foreign_empty_shadow_substitute_is_refused_and_nothing_removed(self):
        """Codex c2-cleanup-final-rmdir-counter.py class: the owner's shadow
        is swapped aside for a foreign EMPTY directory of the same name after
        creation. The build refuses typed before the provider runs; the
        foreign directory and the original shadow (with its copies) are both
        preserved - the owner never removes anything."""
        from literate_ai import project_source_index as module
        from literate_ai.project_source_index import CodeGraphProjectSourceIntelligence
        from literate_ai.projects import ProjectConfigurationStore

        self.apply_metadata()
        holder = self.root / "litai" / ".literate" / "c2-counter"
        holder.mkdir()
        stage = holder / "stage"
        stage.mkdir()
        node = (stage.lstat().st_dev, stage.lstat().st_ino)
        recorded = []
        original = module._CodeGraphCommandEngine._copy_source_snapshot_held

        def swap(engine, root, held, paths):
            value = original(engine, root, held, paths)
            (name, _node), = recorded
            os.rename(stage / name, holder / "original-shadow")
            (stage / name).mkdir()
            return value

        policy = ProjectConfigurationStore(self.root).read().definition.source_intelligence
        engine = CodeGraphProjectSourceIntelligence(policy).engine
        with patch.object(module._CodeGraphCommandEngine, "_copy_source_snapshot_held", swap):
            with self.assertRaises(ProjectSourceIntelligenceError) as raised:
                engine.build_staged(
                    self.root,
                    stage,
                    stage_node=node,
                    expected_before=None,
                    record_shadow=lambda name, n, *_scratch: recorded.append((name, n)),
                )
        self.assertEqual(
            raised.exception.code, "project.source_intelligence_snapshot_unsafe"
        )
        (name, shadow_node), = recorded
        self.assertEqual(os.listdir(stage / name), [])  # the foreign one, kept
        kept = holder / "original-shadow"
        self.assertEqual((kept.lstat().st_dev, kept.lstat().st_ino), shadow_node)
        self.assertTrue(os.listdir(kept))  # the owner's copies, kept
        self.assertFalse(
            [c for c in self.provider.calls() if c["argv"] != ["--version"]]
        )


@unittest.skipUnless(sys.platform.startswith("linux"), "Linux owner fixture")
class OutputPointSwapCounterTests(_SourceIntelligence):
    """Swap counters AT the outputs (Codex c2-sqlite-stage-swap-counter.py and
    the provider-path lead): foreign state is never modified, the refusal is
    typed."""

    def engine_and_stage(self):
        from literate_ai.project_source_index import CodeGraphProjectSourceIntelligence
        from literate_ai.projects import ProjectConfigurationStore

        self.apply_metadata()
        holder = self.root / "litai" / ".literate" / "c2-counter"
        holder.mkdir(mode=0o700)
        stage = holder / "stage"
        stage.mkdir(mode=0o700)
        node = (stage.lstat().st_dev, stage.lstat().st_ino)
        policy = ProjectConfigurationStore(self.root).read().definition.source_intelligence
        return CodeGraphProjectSourceIntelligence(policy).engine, holder, stage, node

    def test_sealed_output_swap_never_touches_the_foreign_database(self):
        from literate_ai import project_source_index as module

        engine, holder, stage, node = self.engine_and_stage()
        original = module._write_held_file
        foreign = stage / "codegraph.db"

        def swap(parent_fd, name, content, mode=0o600):
            if name == "codegraph.db" and content[:15] == b"SQLite format 3":
                os.rename(stage, holder / "original-stage")
                stage.mkdir(mode=0o700)
                connection = sqlite3.connect(foreign)
                connection.execute("CREATE TABLE foreign_data(x)")
                connection.execute("INSERT INTO foreign_data VALUES (1)")
                connection.commit()
                connection.close()
                self.foreign_bytes = foreign.read_bytes()
            return original(parent_fd, name, content, mode)

        with patch.object(module, "_write_held_file", swap):
            with self.assertRaises(ProjectSourceIntelligenceError) as raised:
                engine.build_staged(self.root, stage, stage_node=node, expected_before=None)
        self.assertEqual(
            raised.exception.code, "project.source_intelligence_snapshot_unsafe"
        )
        self.assertEqual(foreign.read_bytes(), self.foreign_bytes)
        connection = sqlite3.connect(foreign.as_uri() + "?mode=ro", uri=True)
        tables = [r[0] for r in connection.execute("SELECT name FROM sqlite_master")]
        connection.close()
        self.assertEqual(tables, ["foreign_data"])
        self.assertTrue((holder / "original-stage" / "codegraph.db").exists())

    def test_hostile_provider_cannot_modify_any_host_state(self):
        """The provider's OUTPUT POINT: a hostile stand-in tries to write and
        chmod outside its scratch (a foreign file, the live root, the owner's
        shadow, a foreign directory moved INTO the shadow). Every attempt is
        refused by the kernel (read-only host in its namespace); the foreign
        bytes, modes and membership are unchanged; the build still yields the
        index from the private copy."""
        from literate_ai import project_source_index as module

        engine, holder, stage, node = self.engine_and_stage()
        outside = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, outside)
        victim = outside / "foreign.txt"
        victim.write_text("foreign")
        victim.chmod(0o600)
        recorded = []
        original = module._CodeGraphCommandEngine._copy_source_snapshot_held

        def plant(engine_self, root, held, paths):
            value = original(engine_self, root, held, paths)
            (name, _node), = recorded
            foreign = holder / "foreign-litai"
            foreign.mkdir()
            (foreign / "foreign.txt").write_bytes(b"foreign bytes")
            os.rename(stage / name / "litai", holder / "owned-litai")
            os.rename(foreign, stage / name / "litai")  # moved INTO the shadow
            self.planted = stage / name / "litai"
            return value

        def evil_targets():
            return {
                "write": [str(outside / "new"), str(self.root / "hostile"), str(victim)],
                "chmod": [str(victim), str(self.root / "CHANGELOG.md")],
            }

        self.provider.write("1.6.2", evil=evil_targets())
        before = census(self.root)
        mode = (self.root / "CHANGELOG.md").stat().st_mode
        with patch.object(module._CodeGraphCommandEngine, "_copy_source_snapshot_held", plant):
            staged = engine.build_staged(
                self.root,
                stage,
                stage_node=node,
                expected_before=None,
                record_shadow=lambda name, n, *_s: recorded.append((name, n)),
            )
        self.assertTrue(staged.identity.startswith("sha256:"))
        self.assertEqual((victim.read_text(), victim.stat().st_mode & 0o777), ("foreign", 0o600))
        self.assertEqual(os.listdir(outside), ["foreign.txt"])
        self.assertEqual((self.root / "CHANGELOG.md").stat().st_mode, mode)
        self.assertFalse((self.root / "hostile").exists())
        self.assertEqual(os.listdir(self.planted), ["foreign.txt"])
        self.assertEqual((self.planted / "foreign.txt").read_bytes(), b"foreign bytes")
        after = census(self.root)
        changed = {k for k in set(before) | set(after) if before.get(k) != after.get(k)}
        self.assertTrue(all(k.startswith("litai/.literate/c2-counter") for k in changed), changed)

    def test_isolation_mechanism_is_read_only_host_and_private_scratch(self):
        """The kernel mechanism itself (no product seam): inside the session
        host writes, chmod and utime fail with EROFS; the tmpfs scratch is
        writable and invisible on the host."""
        import errno

        from literate_ai.project_source_index import _isolation_preexec

        base = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, base)
        scratch, victim = base / "scratch", base / "victim"
        scratch.mkdir(mode=0o700)
        victim.write_text("v")
        victim.chmod(0o600)
        script = (
            "import os, sys, json\n"
            "out = {}\n"
            f"for name, call in (('write', lambda: open({str(base / 'new')!r}, 'w')),"
            f" ('chmod', lambda: os.chmod({str(victim)!r}, 0o644)),"
            f" ('utime', lambda: os.utime({str(victim)!r}, (0, 0)))):\n"
            "    try:\n        call(); out[name] = 'DONE'\n"
            "    except OSError as e:\n        out[name] = e.errno\n"
            "open('inside', 'w').write('ok'); out['inside'] = os.listdir('.')\n"
            "print(json.dumps(out))\n"
        )
        result = subprocess.run(
            [sys.executable, "-I", "-c", script],
            preexec_fn=_isolation_preexec(str(scratch)),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        value = json.loads(result.stdout)
        self.assertEqual(
            (value["write"], value["chmod"], value["utime"]),
            (errno.EROFS, errno.EROFS, errno.EROFS),
        )
        self.assertEqual(value["inside"], ["inside"])
        self.assertEqual(os.listdir(scratch), [])
        self.assertEqual(sorted(os.listdir(base)), ["scratch", "victim"])
        self.assertEqual(victim.stat().st_mode & 0o777, 0o600)


@unittest.skipUnless(sys.platform.startswith("linux"), "Linux owner fixture")
class PublicPlanTests(_SourceIntelligence):
    def test_public_plan_shows_the_source_index_effect(self):
        from tests.critical.test_update_layout_cli import invoke

        _code, value = invoke(
            "update", str(self.root), "--rewrite-reference", _REFERENCE
        )
        plan = value["result"]["layout"]
        (row,) = [r for r in plan["steps"] if r["owner"] == si.OWNER]
        (effect,) = row["effects"]
        self.assertEqual((effect["kind"], effect["path"]), ("source-index", "litai/codegraph.db"))
        self.assertNotIn(
            "project.layout.source_intelligence_unbound",
            [b["code"] for b in plan["blockers"]],
        )


_REAL = shutil.which("codegraph")


def _real_version() -> str | None:
    if _REAL is None:
        return None
    try:
        return subprocess.run(
            [_REAL, "--version"], capture_output=True, text=True, timeout=30, check=True
        ).stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return None


@unittest.skipUnless(
    sys.platform.startswith("linux") and _real_version() is not None,
    "the real codegraph CLI is not installed",
)
class RealCodeGraphJourneyTests(_Journey):
    """The REAL ``codegraph`` CLI (smoke-gated): required init inside the one
    reviewed update; nothing written at the live root by the provider."""

    def setUp(self):
        super().setUp()
        _configure_source_intelligence(self.root, "required")

    def test_real_provider_required_journey(self):
        from literate_ai.adapters.project_layout_content_step import (
            content_inputs,
            content_step,
        )
        from literate_ai.adapters import project_layout_update as composer

        steps = _registered(
            content_step(origin_provider=lambda: self.origin, validator=lambda r: None)
        )
        with content_inputs(content_decisions()):
            plan = composer.plan_update_layout(
                self.root, _DECISIONS, steps=steps, content=content_decisions()
            )
        self.assertTrue(plan["applicable"], plan["blockers"])
        snapshots = {}
        with content_inputs(content_decisions()):
            result = composer.apply_update_layout(
                self.root,
                plan["update_plan_identity"],
                _DECISIONS,
                steps=steps,
                audit=_no_findings,
                content=content_decisions(),
                after_step=lambda n: snapshots.setdefault(n, census(self.root)),
            )
        self.assertEqual(result["status"], "applied", result)
        before, done = snapshots["content"], snapshots[si.OWNER]
        changed = {k for k in set(before) | set(done) if before.get(k) != done.get(k)}
        self.assertEqual(
            {k for k in changed if not _journal_key(k)}, {"litai/codegraph.db"}
        )
        self.assertEqual(before.get("litai/.gitignore"), done.get("litai/.gitignore"))


if __name__ == "__main__":  # pragma: no cover
    unittest.main()

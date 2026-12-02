"""REQUIRED source intelligence inside one reviewed update (PROJECT-LAYOUT-001 C2).

Evidence label: CURRENT-source ``LEGACY_ROOT_FIXTURE`` projects driven through
the REAL registered owners (metadata, catalog, framework, finalization,
output/config, content, source intelligence) via the composer's ``steps`` /
``audit`` seams, with the modeled framework resource origin. NOT published
1.3.1, NOT native-platform.

Provider (ADR 0082): the REAL configured ``codegraph`` chain (case A,
identity only) bound to case C and executed ONLY under the closed provider
broker inside a PROTECTED owner. The REQUIRED journeys therefore run inside
``c2_protected_runner`` (``ProtectedRunnerTests``); in an ordinary test
process they are skipped and the unprotected apply refuses typed
(``UnprotectedApplyTests``). The STAND-IN ``codegraph`` (``_FAKE``, labelled
as such) remains only for plan-time refusals: its shim is not a reviewed
shape, and as configured case A it must NEVER be executed (its marker log
stays empty through plan and apply).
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
from contextlib import ExitStack
from pathlib import Path
from unittest.mock import patch

from literate_ai.adapters import project_layout_source_intelligence_step as si
from literate_ai.adapters.project_layout_planning import ProjectLayoutPlanError
from literate_ai.adapters.project_layout_update import content_decisions
from literate_ai.project_source_index import ProjectSourceIntelligenceError
from literate_ai.protected_owner import protected_owner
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


def _real_chain() -> bool:
    import platform

    if not sys.platform.startswith("linux") or platform.machine() != "aarch64":
        return False
    try:
        from literate_ai.source_intelligence_binding import derive_case_c

        derive_case_c("codegraph")
    except Exception:  # noqa: BLE001 - absent or unreviewed: skipped
        return False
    return True


_REAL_CHAIN = _real_chain()
_PROTECTED = protected_owner() is not None and _REAL_CHAIN
_PROTECTED_ONLY = unittest.skipUnless(
    _PROTECTED, "runs only inside the protected owner (c2_protected_runner)"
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
        names[:] = [
            n for n in names
            if not (rel == "." and n in (data, ".codegraph", ".git"))
        ]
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
command, root = (
    args[0], os.path.abspath(args[-1] if args[-1] != "--quiet" else args[-2])
)
if command in ("init", "sync"):
    os.makedirs(os.path.join(root, data), exist_ok=True)
    with open(os.path.join(root, data, ".gitignore"), "w") as stream:
        stream.write("*\n")
    connection = sqlite3.connect(database(root))
    connection.execute("PRAGMA journal_mode=WAL")
    connection.execute(
        "CREATE TABLE IF NOT EXISTS files(path TEXT PRIMARY KEY, sha TEXT)"
    )
    connection.execute("DELETE FROM files")
    connection.executemany(
        "INSERT INTO files VALUES (?, ?)", sorted(files(root).items())
    )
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
    FAKE = False  # the stand-in only for plan-time refusals

    def setUp(self):
        super().setUp()
        self.provider = _Provider(self, self.VERSION) if self.FAKE else None
        _configure_source_intelligence(self.root, self.MODE)
        if not self.FAKE:
            # Application source the real provider indexes (non-empty graph).
            (self.root / "src").mkdir(exist_ok=True)
            (self.root / "src" / "c2_app.py").write_text(
                "def alpha(x):\n    return beta(x) + 1\n\n\ndef beta(y):\n "
                "   return y * 2\n"
            )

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

    def seed_real_legacy_index(self) -> None:
        """SETUP ONLY (not the C2 route): a legacy ``.codegraph/codegraph.db``
        built by the configured CLI in a scratch copy of the application
        source, outside the project."""
        scratch = Path(tempfile.mkdtemp(prefix="c2-seed-"))
        try:
            project, home = scratch / "project", scratch / "home"
            home.mkdir()
            shutil.copytree(self.root / "src", project / "src")
            (project / "seed.py").write_text("def seeded():\n    return 1\n")
            done = subprocess.run(
                [shutil.which("codegraph"), "init", str(project)],
                capture_output=True,
                text=True,
                timeout=300,
                env={
                    **os.environ,
                    "CODEGRAPH_DIR": ".codegraph",
                    "HOME": str(home),
                    "CODEGRAPH_NO_DAEMON": "1",
                    "CODEGRAPH_TELEMETRY": "0",
                    "DO_NOT_TRACK": "1",
                },
            )
            self.assertEqual(
                done.returncode, 0, done.stdout[-2000:] + done.stderr[-2000:]
            )
            scratch = project
            target = self.root / ".codegraph"
            target.mkdir()
            source = sqlite3.connect(scratch / ".codegraph" / "codegraph.db")
            copy = sqlite3.connect(target / "codegraph.db")
            source.backup(copy)
            copy.execute("PRAGMA journal_mode=DELETE").fetchone()
            copy.close()
            source.close()
        finally:
            shutil.rmtree(scratch)

    def forbid_case_a(self):
        """Traps (Codex counter codex-c2-case-a-preflight-execution-counter):
        the REQUIRED route never runs the configured command (no
        ``identify``/``preflight``/``_run``)."""
        from literate_ai import project_source_index as module

        def trap(*_args, **_kwargs):
            raise AssertionError("case A executed on the REQUIRED C2 route")

        stack = ExitStack()
        for name in ("_run", "identify", "preflight"):
            stack.enter_context(
                patch.object(module._CodeGraphCommandEngine, name, trap)
            )
        return stack


@_PROTECTED_ONLY
class RequiredJourneyTests(_SourceIntelligence):
    """A REQUIRED policy is part of the ONE reviewed update."""

    def journey(self, *, seeded: bool):
        if seeded:
            self.seed_real_legacy_index()
        steps = self.steps()
        with self.forbid_case_a():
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
            self.forbid_case_a(),
        ):
            result = self.apply(plan, steps, after_step=after)
        self.assertEqual(result["status"], "applied", result)
        self.assertIn(si.OWNER, result["archived"])
        # Census: between content and source intelligence, ONLY the bound
        # coordinate and this owner's own journal changed.
        before, done = snapshots["content"], snapshots[si.OWNER]
        changed = {
            key for key in set(before) | set(done) if before.get(key) != done.get(key)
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

        policy = (
            ProjectConfigurationStore(self.root).read().definition.source_intelligence
        )
        self.assertEqual(policy.artifact_path, "litai/codegraph.db")
        connection = sqlite3.connect(
            (self.root / "litai" / "codegraph.db").as_uri() + "?mode=ro", uri=True
        )
        paths = {row[0] for row in connection.execute("SELECT file_path FROM nodes")}
        self.assertEqual(
            connection.execute("PRAGMA integrity_check").fetchone(), ("ok",)
        )
        connection.close()
        self.assertTrue(paths)
        self.assertFalse([p for p in paths if "/litai/" in p or p.startswith("litai/")])
        # No shadow project and no host scratch exist under the broker.
        journal = si.journal_path(self.root, self.si_row(plan)["plan_identity"])
        self.assertEqual(os.listdir(journal / "stage"), [])
        self.assertEqual(os.listdir(journal / "inspect"), [])
        return plan, result

    def test_required_init_is_part_of_the_one_reviewed_update(self):
        plan, _result = self.journey(seeded=False)
        journal = si.journal_path(self.root, self.si_row(plan)["plan_identity"])
        self.assertFalse((journal / "build-shadow.json").exists())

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


@_PROTECTED_ONLY
class RequiredRollbackTests(_SourceIntelligence):
    """Injected failure AFTER the journaled publication: exact rollback."""

    def test_injected_failure_after_publication_restores_the_exact_pre_image(self):
        self.seed_real_legacy_index()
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
                plan,
                steps,
                after_step=lambda n: snapshots.setdefault(n, census(self.root)),
            )
        self.assertEqual(result["status"], "compensated", result)
        self.assertIn("injected", result["error"]["message"])
        self.assertEqual(
            result["compensation"][0], {"owner": si.OWNER, "status": "compensated"}
        )
        # The source-intelligence rollback alone is EXACT: every node outside
        # its own retained journal equals the pre-step census (the moved
        # pre-image comes back as the same inode, bytes and mode).
        before = {k: v for k, v in snapshots["content"].items() if not _journal_key(k)}
        after = {
            k: v
            for k, v in snapshots["after-si-rollback"].items()
            if not _journal_key(k)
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

    def test_live_source_change_during_the_build_refuses_before_publication(self):
        steps = self.steps()
        plan = self.plan(steps)
        self.assertTrue(plan["applicable"], plan["blockers"])
        from literate_ai import source_intelligence_broker as module

        original = module.run_provider
        edited = []

        def status(*arguments, **options):
            value = original(*arguments, **options)
            if not edited:
                victim = self.root / "CHANGELOG.md"
                victim.write_bytes(victim.read_bytes() + b"\nedited during the build\n")
                edited.append(victim)
            return value

        snapshots: dict[str, dict] = {}
        with patch.object(module, "run_provider", status):
            result = self.apply(
                plan,
                steps,
                after_step=lambda n: snapshots.setdefault(n, census(self.root)),
            )
        self.assertTrue(edited, result)
        self.assertEqual(result["status"], "compensated", result)
        self.assertIn(
            "source_intelligence_snapshot_changed", result["error"]["message"]
        )
        self.assertNotIn(si.OWNER, snapshots)
        journal = si.journal_path(self.root, self.si_row(plan)["plan_identity"])
        self.assertFalse((self.root / "litai" / "codegraph.db").exists())
        del journal


@unittest.skipUnless(sys.platform.startswith("linux"), "Linux owner fixture")
class UnavailableProviderTests(_SourceIntelligence):
    """Refusal with the provider's EXACT typed code, at plan time, no write."""

    FAKE = True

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

    def test_unreviewed_configured_chain_refuses_and_case_a_never_runs(self):
        """The configured case A is a stand-in that logs every invocation:
        planning refuses its unreviewed shape and the marker log stays EMPTY
        (not even ``--version`` ran)."""
        self.provider.write("1.5.9")
        self.refused("project.source_intelligence_provider_shape_unsupported")
        self.assertEqual(self.provider.calls(), [])
        self.assertFalse(self.provider.log.exists())


@unittest.skipUnless(sys.platform.startswith("linux"), "Linux owner fixture")
class UnchangedPolicyTests(_SourceIntelligence):
    FAKE = True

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


@_PROTECTED_ONLY
class LinearizationTests(_SourceIntelligence):
    """ADR 0082 §10 through the CANONICAL journal: a write into the published
    node by path (a same-uid path channel) after publication is refused at the
    linearization re-read before the commit record, and the composer's
    canonical compensation moves the published node out by its recorded node
    (no unlink); the pre-image (absence) is restored exactly."""

    def test_path_write_after_publication_is_unauthentic_and_compensated(self):
        def tamper(root):
            with open(root / "litai" / "codegraph.db", "r+b") as stream:
                stream.seek(200)
                stream.write(b"FOREIGN-PATH-WRITE")

        steps = self.steps(after_publication=tamper)
        plan = self.plan(steps)
        self.assertTrue(plan["applicable"], plan["blockers"])
        snapshots: dict[str, dict] = {}
        decoded: dict = {}
        original = si.recover_source_intelligence

        def recover(root, identity):
            # The OWNER-DECODED journal at its own compensation (before the
            # composer relocates litai/): the rolled-back node is recorded by
            # node, bytes and mode, then located again in the retained result.
            report = original(root, identity)
            rolled = Path(report["journal"]) / "rolled-back" / "codegraph.db"
            status = rolled.lstat()
            decoded.update(
                report=report,
                node=(status.st_dev, status.st_ino),
                mode=status.st_mode,
                data=rolled.read_bytes(),
            )
            return report

        with patch.object(si, "recover_source_intelligence", recover):
            result = self.apply(
                plan,
                steps,
                after_step=lambda n: snapshots.setdefault(n, census(self.root)),
            )
        self.assertEqual(result["status"], "compensated", result)
        # Detected at the first post-publication currentness point (the
        # by-path digest) or at the held-descriptor linearization re-read.
        self.assertTrue(
            "output_unauthentic" in result["error"]["message"]
            or "published CodeGraph database changed" in result["error"]["message"],
            result["error"],
        )
        self.assertEqual(
            result["compensation"][0], {"owner": si.OWNER, "status": "compensated"}
        )
        self.assertTrue(decoded["report"]["complete"], decoded["report"])
        self.assertIn(
            b"FOREIGN-PATH-WRITE", decoded["data"]
        )  # the tampered node, kept as evidence
        # After the WHOLE envelope compensation the SAME node (inode, mode,
        # bytes) is retained under one of the result's retained coordinates.
        found = []
        for retained in result.get("retained") or ():
            base = Path(retained) if os.path.isabs(retained) else self.root / retained
            for directory, _dirs, files in os.walk(base):
                for name in files:
                    status = os.lstat(os.path.join(directory, name))
                    if (status.st_dev, status.st_ino) == decoded["node"]:
                        found.append(Path(directory) / name)
        self.assertEqual(len(found), 1, result.get("retained"))
        self.assertEqual(found[0].lstat().st_mode, decoded["mode"])
        self.assertEqual(found[0].read_bytes(), decoded["data"])
        self.assertFalse(
            (self.root / "litai" / "codegraph.db").exists()
        )  # pre-image: absence
        self.assertNotIn(si.OWNER, snapshots)


@_PROTECTED_ONLY
class DeadlinePlumbingTests(_SourceIntelligence):
    """Codex counter codex-c2-binding-deadline-plumbing-counter: the step's
    ONE original Deadline object reaches every applied site, and its expiry
    during the applied re-binding is a typed timeout with no later effect."""

    def recorders(self, mutate=None):
        from literate_ai import project_source_index as psi
        from literate_ai import source_intelligence_binding as binding
        from literate_ai import source_intelligence_broker as broker

        seen: list[tuple[str, object]] = []
        originals = {
            "derive": binding.derive_case_c,
            "seal": binding.seal_binding,
            "read": psi.read_finite,
            "run": broker.run_provider,
            "support": broker.require_support,
        }

        def derive(command, *, deadline=None, **options):
            seen.append(("derive", deadline))
            if mutate is not None:
                mutate(deadline)
            return originals["derive"](command, deadline=deadline, **options)

        def seal(item, deadline=None):
            seen.append(("seal", deadline))
            return originals["seal"](item, deadline)

        def read(path, **options):
            # The STEP's own reads (pre-image, published, records) are
            # labelled separately (Codex counter
            # codex-c2-step-preimage-budget-and-fifo-counter): they too must
            # carry the ONE original budget inside the apply interval.
            step = str(path).endswith("litai/codegraph.db") or "source-index-" in str(
                path
            )
            seen.append(("step-read" if step else "read", options.get("deadline")))
            return originals["read"](path, **options)

        def run(*arguments, **options):
            seen.append(("run", options.get("deadline")))
            return originals["run"](*arguments, **options)

        def support(deadline, **options):
            seen.append(("support", deadline))
            return originals["support"](deadline, **options)

        original_apply = si.apply_source_intelligence

        def owner(*arguments, **options):
            # The C2 APPLY owner's interval: entered and returned (or raised).
            seen.append(("owner-enter", None))
            try:
                return original_apply(*arguments, **options)
            finally:
                seen.append(("owner-exit", None))

        def bounded(label, original_owner):
            # The archive / recovery owners run OUTSIDE apply with their OWN
            # fresh finite budget: their interval is recorded explicitly so
            # their reads are never confused with the apply owner's.
            def wrapped(*arguments, **options):
                seen.append((f"{label}-enter", None))
                try:
                    return original_owner(*arguments, **options)
                finally:
                    seen.append((f"{label}-exit", None))

            return wrapped

        stack = ExitStack()
        stack.enter_context(patch.object(si, "apply_source_intelligence", owner))
        stack.enter_context(
            patch.object(
                si,
                "archive_source_intelligence",
                bounded("archive", si.archive_source_intelligence),
            )
        )
        stack.enter_context(
            patch.object(
                si,
                "recover_source_intelligence",
                bounded("recover", si.recover_source_intelligence),
            )
        )
        stack.enter_context(patch.object(binding, "derive_case_c", derive))
        stack.enter_context(patch.object(binding, "seal_binding", seal))
        stack.enter_context(patch.object(binding, "read_finite", read))
        stack.enter_context(patch.object(psi, "read_finite", read))
        stack.enter_context(patch.object(broker, "run_provider", run))
        stack.enter_context(patch.object(broker, "require_support", support))
        return stack, seen

    def test_the_same_original_deadline_reaches_every_site(self):
        steps = self.steps()
        plan = self.plan(steps)
        self.assertTrue(plan["applicable"], plan["blockers"])
        stack, seen = self.recorders()
        with stack:
            result = self.apply(plan, steps)
        self.assertEqual(result["status"], "applied", result)
        # BOUNDARY: the composer's identity re-plan is a separate read-only
        # planning operation OUTSIDE the C2 apply owner's interval; INSIDE
        # it, every site carries the ONE original Deadline object.
        names = [name for name, _d in seen]
        self.assertEqual(names.count("owner-enter"), 1)
        self.assertEqual(names.count("owner-exit"), 1)
        start, end = names.index("owner-enter"), names.index("owner-exit")
        inside = seen[start + 1 : end]
        self.assertEqual(inside[0][0], "derive")  # the applied re-binding first
        original = inside[0][1]
        self.assertIsNotNone(original)
        self.assertEqual([(n, d) for n, d in inside if d is not original], [])
        self.assertTrue(
            {"derive", "seal", "read", "step-read", "run", "support"}
            <= {n for n, _d in inside}
        )
        # AFTER apply: only the archive owner's interval, whose reads (its
        # own journal records) carry ONE fresh, unexpired budget of its own,
        # never the apply budget. Nothing runs outside a recorded interval.
        after = seen[end + 1 :]
        names_after = [n for n, _d in after]
        self.assertEqual(names_after[:1], ["archive-enter"], names_after)
        self.assertEqual(names_after.count("archive-enter"), 1)
        self.assertEqual(names_after[-1], "archive-exit")
        archive_reads = after[1:-1]
        self.assertTrue(archive_reads)
        self.assertEqual({n for n, _d in archive_reads}, {"step-read"})
        budgets = {id(d) for _n, d in archive_reads}
        self.assertEqual(len(budgets), 1)
        archive_budget = archive_reads[0][1]
        self.assertIsNot(archive_budget, original)
        self.assertFalse(archive_budget.expired())
        self.assertEqual(archive_budget.seconds, si._RECOVERY_SECONDS)
        self.assertEqual(
            {n for n, _d in seen[:start]} - {"derive", "read", "step-read"}, set()
        )

    def test_expiry_during_the_applied_binding_is_typed_with_no_later_effect(self):
        steps = self.steps()
        plan = self.plan(steps)
        self.assertTrue(plan["applicable"], plan["blockers"])

        derives = []

        def expire(deadline):
            derives.append(deadline)
            if len(derives) == 2:  # the step's applied re-binding (1 = re-plan)
                deadline.expires = deadline.started

        stack, seen = self.recorders(mutate=expire)
        snapshots: dict[str, dict] = {}
        before = census(self.root)
        with stack:
            result = self.apply(
                plan,
                steps,
                after_step=lambda n: snapshots.setdefault(n, census(self.root)),
            )
        self.assertEqual(result["status"], "compensated", result)
        self.assertIn("command_timeout", result["error"]["message"])
        # WHOLE-ENVELOPE EXACT CENSUS: OPEN HERE. The canonical helper
        # (int4 ``census_delta``/``secure_census``) needs the composer's
        # ``retained_coordination``/``retained_residue`` rows and the native
        # security decoders that exist only on the integration branch; this
        # C2 branch's ``_Journey.assert_compensated_exactly`` has a retained
        # PREFIX filter and is therefore NOT used. This case asserts the C2
        # owner's exact facts; the whole-envelope census runs after the
        # integration merge with the canonical helper.
        after = census(self.root)
        delta = {
            "added": sorted(set(after) - set(before))[:40],
            "removed": sorted(set(before) - set(after))[:40],
            "changed": sorted(
                k for k in set(before) & set(after) if before[k] != after[k]
            )[:40],
            "retained": result.get("retained"),
        }
        sys.stderr.write(
            "C2-CENSUS-DELTA " + json.dumps(delta) + "\n"
        )  # compact diagnostics
        # C2-owner exact facts: no published database, no source-index journal
        # anywhere in the tree, and every pre-existing file is byte-, mode-
        # and inode-identical (directories and new coordinates: see above).
        self.assertFalse((self.root / "litai" / "codegraph.db").exists())
        self.assertEqual(list(self.root.rglob("source-index-*")), [])
        for key, value in before.items():
            if value[2] is not None:  # every pre-existing FILE, no prefix exemption
                self.assertEqual(after.get(key), value, key)
        names = [name for name, _d in seen]
        start, end = names.index("owner-enter"), names.index("owner-exit")
        # derive_case_c checks the original budget at ENTRY: no discovery
        # read, no support probe, no seal, no provider, no journal and no
        # publication follow.
        self.assertEqual(names[start + 1 : end], ["derive"])
        # After the failed apply, any step read belongs to a recorded
        # recovery/archive interval with its OWN fresh budget, never the
        # expired apply budget.
        depth = 0
        for name, budget in seen[end + 1 :]:
            if name.endswith("-enter"):
                depth += 1
            elif name.endswith("-exit"):
                depth -= 1
            else:
                self.assertGreater(depth, 0, name)
                self.assertIsNot(budget, derives[1])
                self.assertFalse(budget.expired())
        self.assertIs(seen[start + 1][1], derives[1])
        self.assertFalse((self.root / "litai" / "codegraph.db").exists())
        self.assertEqual(snapshots.get(si.OWNER), None)
        self.assertEqual(
            list((self.root / "litai" / ".literate").glob("source-index-*"))
            if (self.root / "litai").exists()
            else [],
            [],
        )


@_PROTECTED_ONLY
class OutputPointTests(_SourceIntelligence):
    """Ported canonical output-point controls (formerly StagedBuildBinding /
    OutputPointSwap): at the EXACT output point (after the brokered build,
    before the sealed write) the journal's held stage is renamed away and a
    substitute put at its path. The owner refuses typed; the sealed node
    exists only in the HELD original (preserved, never removed); the
    substitute (and a foreign database in it) is never written; nothing is
    deleted and the canonical compensation leaves no published database."""

    def swap_after_build(self, foreign: bytes | None):
        from literate_ai import source_intelligence_broker as module

        original = module.run_provider
        calls, moved = [], {}

        def swapping(*arguments, **options):
            value = original(*arguments, **options)
            calls.append(arguments[2:] if len(arguments) > 2 else options.get("argv"))
            if len(calls) == 2 and not moved:  # build: init then status
                (stage,) = (self.root / "litai" / ".literate").glob(
                    "source-index-*/stage"
                )
                held = stage.with_name("stage-held-original")
                os.rename(stage, held)
                stage.mkdir(mode=0o700)
                if foreign is not None:
                    (stage / "codegraph.db").write_bytes(foreign)
                moved.update(stage=stage, held=held, node=stage.stat().st_ino)
            return value

        return patch.object(module, "run_provider", swapping), moved

    def run_swapped(self, foreign):
        steps = self.steps()
        plan = self.plan(steps)
        self.assertTrue(plan["applicable"], plan["blockers"])
        patcher, moved = self.swap_after_build(foreign)
        with patcher:
            result = self.apply(plan, steps)
        self.assertTrue(moved, result)
        # The substituted area is FOREIGN to the owner's recovery: it is
        # preserved and reported (recovery_required), or compensated; never
        # removed or adopted.
        self.assertIn(result["status"], ("compensated", "recovery_required"), result)
        self.assertIn("snapshot_unsafe", result["error"]["message"])
        (journal,) = (self.root / "litai" / ".literate").glob("source-index-*")
        self.assertFalse((journal / "published.json").exists())
        self.assertFalse((self.root / "litai" / "codegraph.db").exists())
        held = moved["held"]
        # The sealed node was written ONLY into the held original stage.
        self.assertTrue((held / "codegraph.db").is_file())
        self.assertEqual(
            (held / "codegraph.db").read_bytes()[:16], b"SQLite format 3\x00"
        )
        return moved

    def test_stage_swapped_at_the_output_point_refuses_and_preserves_both(self):
        moved = self.run_swapped(None)
        self.assertEqual(os.listdir(moved["stage"]), [])
        self.assertEqual(moved["stage"].stat().st_ino, moved["node"])

    def test_foreign_database_swapped_at_the_output_point_is_never_written(self):
        foreign = b"FOREIGN-DATABASE-BYTES" * 64
        moved = self.run_swapped(foreign)
        target = moved["stage"] / "codegraph.db"
        self.assertEqual(target.read_bytes(), foreign)
        self.assertEqual(sorted(os.listdir(moved["stage"])), ["codegraph.db"])


@unittest.skipUnless(_REAL_CHAIN, "the configured CodeGraph chain")
class UnprotectedApplyTests(_SourceIntelligence):
    """Outside a protected owner the REQUIRED owner refuses typed BEFORE the
    envelope and before any of its custody; nothing changes."""

    def test_unprotected_apply_refuses_before_any_custody(self):
        if _PROTECTED:
            self.skipTest("this process is the protected owner")
        steps = self.steps()
        with self.forbid_case_a():
            plan = self.plan(steps)
        self.assertTrue(plan["applicable"], plan["blockers"])
        before = census(self.root)
        with self.assertRaises(ProjectLayoutPlanError) as raised:
            self.apply(plan, steps)
        self.assertEqual(
            raised.exception.code, "project.layout.source_intelligence_refused"
        )
        self.assertIn("confinement_unavailable", raised.exception.message)
        after = census(self.root)
        changed = {k for k in set(before) | set(after) if before.get(k) != after.get(k)}
        # Only the composer's own L1/L2 lock coordinates (taken before it
        # plans) may differ: no litai/, no envelope, no source-index journal.
        self.assertEqual(
            {k for k in changed if not k.startswith(".litai-locks")}, set()
        )
        self.assertFalse((self.root / "litai").exists())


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
            self.enter(
                self.root, module.source_intelligence_policy_identity(self.policy)
            ),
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
            raised.exception.code,
            "project.layout.source_intelligence_delegation_invalid",
        )


@unittest.skipUnless(_REAL_CHAIN, "the configured CodeGraph chain")
class PublicPlanTests(_SourceIntelligence):
    def test_public_plan_shows_the_source_index_effect(self):
        from tests.critical.test_update_layout_cli import invoke

        _code, value = invoke(
            "update", str(self.root), "--rewrite-reference", _REFERENCE
        )
        plan = value["result"]["layout"]
        (row,) = [r for r in plan["steps"] if r["owner"] == si.OWNER]
        (effect,) = row["effects"]
        self.assertEqual(
            (effect["kind"], effect["path"]), ("source-index", "litai/codegraph.db")
        )
        self.assertNotIn(
            "project.layout.source_intelligence_unbound",
            [b["code"] for b in plan["blockers"]],
        )


class ProtectedRunnerTests(unittest.TestCase):
    """The REQUIRED journeys run ONLY inside a real protected owner (ADR 0082
    §10). EACH case gets its OWN original protected process (the production
    ``reexec_protected`` entry: sealed execute-only loader, fresh mm, exact
    entry descriptor table), so the one-plan owner lifetime binds exactly that
    case's plan. Every selected case must report that it actually RAN, once,
    with no failure, error or skip."""

    CASES = (
        "RequiredJourneyTests.test_required_init_is_part_of_the_one_reviewed_update",
        "RequiredJourneyTests.test_required_sync_replaces_the_moved_index_exactly_once",
        "RequiredJourneyTests.test_apply_binding_requires_the_issued_plan_a"
        "nd_bound_step_plan",
        "RequiredRollbackTests.test_injected_failure_after_publication_rest"
        "ores_the_exact_pre_image",
        "RequiredRollbackTests.test_live_source_change_during_the_build_ref"
        "uses_before_publication",
        "LinearizationTests.test_path_write_after_publication_is_unauthenti"
        "c_and_compensated",
        "OutputPointTests.test_stage_swapped_at_the_output_point_refuses_an"
        "d_preserves_both",
        "OutputPointTests.test_foreign_database_swapped_at_the_output_point"
        "_is_never_written",
        "DeadlinePlumbingTests.test_the_same_original_deadline_reaches_every_site",
        "DeadlinePlumbingTests.test_expiry_during_the_applied_binding_is_ty"
        "ped_with_no_later_effect",
    )

    @unittest.skipUnless(_REAL_CHAIN, "the configured CodeGraph chain on Linux aarch64")
    def test_protected_cases_each_in_their_own_owner(self):
        for case in self.CASES:
            with self.subTest(case=case):
                from tests.critical.c2_protected_runner import run_bound_to_parent

                done = run_bound_to_parent(
                    [
                        sys.executable,
                        "-m",
                        "tests.critical.c2_protected_runner",
                        f"{__name__}.{case}",
                    ],
                    timeout=900,
                )
                sys.stderr.write(f"--- {case}\n" + done.stderr[-3000:])
                self.assertIn(
                    "PROTECTED-WITNESS true", done.stdout, done.stdout[-1000:]
                )
                self.assertIn(
                    f"CASE {__name__}.{case} RAN 1 FAILURES 0 ERRORS 0 SKIPPED 0",
                    done.stdout,
                    done.stdout[-1000:] + done.stderr[-3000:],
                )
                self.assertEqual(done.returncode, 0)


if __name__ == "__main__":  # pragma: no cover
    unittest.main()

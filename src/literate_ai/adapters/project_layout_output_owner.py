"""Output and operator-config step of the layout UPDATE (PROJECT-LAYOUT-001 S8).

Design §3.1 row 16 and §3.2 rows 22-26. Every effect is decided by the
EXISTING owner of that state, never by name:

- ``_build``/``generated``: the cache owner's marker decision
  (``cache_directories.cache_root_move_ownership``) and its lifecycle locks;
- ``logs``: the project's declared ``log_dir`` and the profile writer's own
  file names (``diagnostics.PROFILE_LOG_NAMES``);
- CodeGraph state: the source-intelligence owner's state names
  (``project_source_index.CODEGRAPH_STATE_NAMES``); a sidecar or tool lock
  means a writer may be live;
- repo-local operator configs: the loader owner's P8 proof
  (``user_config_migration.issue_repo_local_config_proof``), plus the native
  access-control identity (``project_layout_native_security``);
- idle lock files: the lock owner's identity-checked retirement
  (``_cache_lock.retire_idle_lock``).

Moves use only the existing exclusive no-replace movers with recorded native
nodes, inside Windows namespace custody where the platform needs it. This
owner journals its intent under ``litai/.literate/`` before its first write;
recovery moves every still-owned node back by native identity and refuses
foreign state. Idle-lock retirement is not reversed: lock owners recreate
their coordinates on demand. Live, foreign and unknown state is BLOCKED before
any write; nothing is swept or deleted.
"""

from __future__ import annotations

import os
import stat
import tempfile
from contextlib import ExitStack, contextmanager, nullcontext
from pathlib import Path
from typing import Any

from literate_ai._filesystem import require_safe_directory, stat_is_link_or_reparse
from literate_ai.adapters.exclusive_directory import (
    directory_node,
    move_file_between_owned_parents_exclusive,
    publish_directory_between_owned_parents_exclusive,
)
from literate_ai.adapters.project_layout_filesystem import (
    flush_migration_directory,
    write_migration_file,
)
from literate_ai.adapters.project_layout_native_security import (
    native_security_identity,
)
from literate_ai.adapters.project_layout_planning import ProjectLayoutPlanError
from literate_ai.contracts import canonical_identity, canonical_json_bytes

OWNER = "output/config"
PLAN_SCHEMA = "literate-ai/project-layout-output-config-plan@1"
JOURNAL_SCHEMA = "literate-ai/project-layout-output-config-journal@1"
JOURNAL_PREFIX = "output-config-"

CACHE_ROOTS = (("_build", "object"), ("generated", "generated-source"))
LOG_ROOT = "logs"
CODEGRAPH_DIRECTORY = ".codegraph"
IDLE_LOCK_FILES = (
    ".literate.project.json.write.lock",
    ".literate/conversion-authority.lock",
    ".literate/repository-lineage.lock",
)
IDLE_LOCK_ROOTS = (".litai-cache-locks", ".litai-locks")
_MAX_LOCK_ENTRIES = 4096
_RETIRED = "retired"
_LOCKS = "retired-locks"


def _fail(suffix: str, message: str) -> None:
    raise ProjectLayoutPlanError(suffix, message)


def _exists(path: Path) -> bool:
    return os.path.lexists(path)


def _file_node(path: Path) -> list[int]:
    node = path.lstat()
    if (
        stat_is_link_or_reparse(node)
        or not stat.S_ISREG(node.st_mode)
        or node.st_nlink != 1
    ):
        _fail("path_unsafe", f"not a direct regular file: {path.name}")
    return [node.st_dev, node.st_ino, node.st_mode]


def _node(path: Path, kind: str) -> list[int]:
    if kind == "directory":
        try:
            return list(directory_node(path))
        except ValueError as exc:
            raise ProjectLayoutPlanError(
                "path_unsafe", f"not a direct directory: {path.name}"
            ) from exc
    return _file_node(path)


def _configs() -> tuple[str, ...]:
    from literate_ai.adapters.user_config_migration import (
        LEGACY_TEST_CONFIG,
        LEGACY_WORKER_CONFIG,
        LEGACY_WORKER_OBSERVATIONS,
    )

    return (LEGACY_TEST_CONFIG, LEGACY_WORKER_CONFIG, LEGACY_WORKER_OBSERVATIONS)


# --------------------------------------------------------------------------
# Plan (read-only: no lock, no file)


class _Plan:
    def __init__(self, root: Path) -> None:
        self.root = root
        self.effects: list[dict[str, Any]] = []
        self.blockers: list[dict[str, Any]] = []
        self.pending: list[dict[str, Any]] = []
        self.manifest: dict[str, str] = {}

    def block(self, code: str, path: str, reason: str, **extra) -> None:
        self.blockers.append(
            {"code": "project.layout." + code, "path": path, "reason": reason, **extra}
        )

    def target_free(self, source: str, target: str) -> bool:
        if _exists(self.root / target):
            self.block(
                "target_occupied",
                source,
                f"the contained coordinate {target} is occupied",
                decision="manual",
            )
            return False
        return True

    def move(self, path: str, kind: str, owner: str, proof: str, **extra) -> None:
        source = self.root / path
        target = "litai/" + path.split("/")[-1]
        if not self.target_free(path, target):
            return
        self.effects.append(
            {
                "kind": "move",
                "node_kind": kind,
                "path": path,
                "to": target,
                "node": _node(source, kind),
                "security": native_security_identity(source),
                "owner": owner,
                "proof": proof,
                **extra,
            }
        )


def _plan_cache_roots(plan: _Plan) -> None:
    """The cache owner's marker is the ONLY move authority (same decision as
    the containment audit's ``cache_root_ownership``). An unmarked root, even
    at the conventional ``_build`` coordinate with a safe tree, is UNDECIDED:
    it may be application build output (for example Sphinx ``_build``)."""
    from literate_ai.cache_directories import cache_root_ownership

    for name, kind in CACHE_ROOTS:
        path = plan.root / name
        if not _exists(path):
            continue
        decision = cache_root_ownership(path, project_root=plan.root, kind=kind)
        if decision == "owned":
            plan.move(
                name,
                "directory",
                "cache_directories",
                "P7",
                cache_kind=kind,
                decision=decision,
            )
        elif decision == "foreign":
            plan.block(
                "foreign_state",
                name,
                "the cache root's marker names another project or kind",
                decision="manual",
            )
        else:
            plan.block(
                "unknown_member",
                name,
                "unmarked: no cache-owner provenance for this root; it may be "
                "application output and is kept in place",
                decision="--declare-application (keep) or manual",
            )


def _plan_logs(plan: _Plan) -> None:
    from literate_ai.diagnostics import PROFILE_LOG_NAMES
    from literate_ai.projects import ProjectConfigurationStore, ProjectError

    path = plan.root / LOG_ROOT
    if not _exists(path):
        return
    try:
        log_dir = ProjectConfigurationStore(plan.root).read().definition.log_dir
    except ProjectError as exc:
        raise ProjectLayoutPlanError(
            "provenance_invalid", "the manifest cannot decide the log owner"
        ) from exc
    if log_dir not in {LOG_ROOT, "litai/" + LOG_ROOT}:
        plan.block(
            "unknown_member",
            LOG_ROOT,
            "the project's declared log directory is elsewhere",
            decision="--declare-application or manual",
        )
        return
    try:
        _node(path, "directory")
    except ProjectLayoutPlanError:
        plan.block("path_unsafe", LOG_ROOT, "the log root is not a direct directory")
        return
    unknown = []
    with os.scandir(path) as entries:
        for index, entry in enumerate(entries):
            if index >= _MAX_LOCK_ENTRIES:
                _fail("entry_limit", "log directory exceeds the owner bound")
            node = os.lstat(entry.path)
            if (
                entry.name not in PROFILE_LOG_NAMES
                or stat_is_link_or_reparse(node)
                or not stat.S_ISREG(node.st_mode)
                or node.st_nlink != 1
            ):
                unknown.append(entry.name)
    if unknown:
        plan.block(
            "unknown_member",
            LOG_ROOT,
            "the log root holds members the log owner never writes",
            members=sorted(unknown),
            decision="manual",
        )
        return
    plan.move(LOG_ROOT, "directory", "profile log", "P7")
    plan.manifest["log_dir"] = "litai/" + LOG_ROOT


def _plan_codegraph(plan: _Plan) -> None:
    from literate_ai.project_source_index import (
        CODEGRAPH_LIVE_NAMES,
        CODEGRAPH_STATE_NAMES,
    )

    directory = plan.root / CODEGRAPH_DIRECTORY
    present: dict[str, str] = {}
    if _exists(directory):
        try:
            _node(directory, "directory")
        except ProjectLayoutPlanError:
            plan.block("path_unsafe", CODEGRAPH_DIRECTORY, "not a direct directory")
            return
        unknown = []
        for name in sorted(os.listdir(directory)):
            if name in CODEGRAPH_STATE_NAMES:
                present[name] = f"{CODEGRAPH_DIRECTORY}/{name}"
            else:
                unknown.append(name)
        if unknown:
            plan.block(
                "unknown_member",
                CODEGRAPH_DIRECTORY,
                "the CodeGraph directory holds state this owner does not select",
                members=unknown,
                decision="manual",
            )
            return
    for name in CODEGRAPH_STATE_NAMES:
        if _exists(plan.root / name):
            if name in present:
                plan.block(
                    "ownership_ambiguous",
                    name,
                    f"CodeGraph state {name} exists at the root and in "
                    f"{CODEGRAPH_DIRECTORY}",
                    decision="manual",
                )
                return
            present[name] = name
    if not present and not _exists(directory):
        return
    live = sorted(name for name in present if name in CODEGRAPH_LIVE_NAMES)
    if live:
        plan.block(
            "live_state",
            present[live[0]],
            "a CodeGraph writer may be live (sidecar or tool lock present)",
            members=live,
            decision="retry when idle",
        )
        return
    for name in CODEGRAPH_STATE_NAMES:
        if name in present:
            plan.move(present[name], "file", "source intelligence", "P7")
    if _exists(directory):
        plan.effects.append(
            {
                "kind": "retire-directory",
                "path": CODEGRAPH_DIRECTORY,
                "node": _node(directory, "directory"),
                "owner": "source intelligence",
                "proof": "P7",
            }
        )
    if present:
        plan.manifest["source_intelligence.artifact_path"] = "litai/codegraph.db"
        plan.pending.append(
            {
                "path": "litai/codegraph.db",
                "owner": "source intelligence",
                "reason": "the status binding names the old database coordinate",
                "renewal_command": "litai project source-intelligence status",
            }
        )


def _plan_configs(plan: _Plan) -> None:
    from literate_ai.adapters.user_config_migration import (
        UserConfigMigrationError,
        issue_repo_local_config_proof,
    )

    for name in _configs():
        source = plan.root / name
        if not _exists(source):
            continue
        try:
            proof = issue_repo_local_config_proof(plan.root, name, source)
        except UserConfigMigrationError as exc:
            plan.block(
                "unknown_member",
                name,
                f"the config loader owner did not issue a proof: {exc.message}",
                owner_code=exc.code,
                decision="manual",
            )
            continue
        plan.move(name, "file", "operator config loader", "P8", proof_record=proof)


def plan_output_config(
    start: Path,
    *,
    declared: tuple[str, ...] = (),
) -> dict[str, Any]:
    """Read-only owner plan. Its identity is independent of the manifest's
    current location, so the pre-metadata plan and the live plan after the
    metadata step bind the same closure (exact equality, design §6.2)."""
    root = Path(start).absolute()
    require_safe_directory(root)
    plan = _Plan(root)
    _plan_cache_roots(plan)
    _plan_logs(plan)
    _plan_codegraph(plan)
    _plan_configs(plan)
    plan.effects.append(
        {
            "kind": "retire-idle-locks",
            "paths": [*IDLE_LOCK_FILES, *IDLE_LOCK_ROOTS],
            "owner": "_cache_lock",
            "proof": "lock owner identity",
        }
    )
    # An operator declaration (design §5.5) settles ONLY an unknown member;
    # live, foreign, ambiguous or unsafe state can never be declared away.
    declared = tuple(sorted(set(declared)))
    plan.blockers = [
        row
        for row in plan.blockers
        if not (
            row["code"] == "project.layout.unknown_member" and row["path"] in declared
        )
    ]
    value: dict[str, Any] = {
        "schema": PLAN_SCHEMA,
        "declared_application": list(declared),
        "owner": OWNER,
        "project": str(root),
        "effects": plan.effects,
        "blockers": plan.blockers,
        "manifest_requirements": dict(sorted(plan.manifest.items())),
        "pending_qualification": plan.pending,
        "applicable": not plan.blockers,
        "writes": False,
    }
    value["plan_identity"] = canonical_identity(value).uri
    return value


# --------------------------------------------------------------------------
# Journal coordinates


def journal_path(root: Path, expected: str) -> Path:
    return (
        Path(root)
        / "litai/.literate"
        / (JOURNAL_PREFIX + canonical_identity({"output_plan": expected}).digest)
    )


def history_path(root: Path, expected: str) -> Path:
    from literate_ai.adapters.project_layout_migration import HISTORY

    return Path(root) / HISTORY / journal_path(root, expected).name


def _load_intent(journal: Path, root: Path, expected: str) -> dict:
    import json

    from literate_ai.adapters.project_layout_migration import _file

    try:
        intent = json.loads(_file(journal / "intent.json")[1])
        identity = intent.pop("identity")
    except (KeyError, TypeError, ValueError) as exc:
        raise ProjectLayoutPlanError(
            "recovery_conflict", "output/config journal intent is invalid"
        ) from exc
    if (
        canonical_identity(intent).uri != identity
        or intent.get("schema") != JOURNAL_SCHEMA
        or intent.get("project") != str(root)
        or intent.get("plan_identity") != expected
    ):
        _fail("recovery_conflict", "output/config journal binds another plan")
    return intent


# --------------------------------------------------------------------------
# Custody


@contextmanager
def _custody(root: Path):
    """Windows namespace custody through the existing migration owner."""
    from literate_ai.adapters.project_layout_migration import (
        bind_coordination_custody,
        layout_coordination,
    )
    from literate_ai.adapters.project_layout_operation_custody import (
        hold_migration_namespaces,
    )

    coordination = layout_coordination(root)
    with hold_migration_namespaces(
        root, git_marker=not coordination.project_scoped
    ) as namespace:
        bind_coordination_custody(namespace, coordination)
        yield namespace


def _scope(namespace, source: Path, target: Path):
    return (
        namespace.mutation_parents(source.parent, target.parent)
        if namespace is not None
        else nullcontext()
    )


def _hold_cache_locks(stack: ExitStack, root: Path, effects: list[dict]) -> None:
    """The cache owner's lifecycle locks for every moved root, timeout 0.

    The legacy coordinate is locked only if it exists (creating it would add
    root clutter); the contained coordinate is created inside ``litai``.
    """
    from literate_ai._cache_lock import CacheLockError, exclusive_cache_lock
    from literate_ai.cache_directories import cache_root_lock_coordinates

    for effect in effects:
        if effect.get("owner") != "cache_directories":
            continue
        for source_or_target in (effect["path"], effect["to"]):
            legacy, contained = cache_root_lock_coordinates(
                root, root / source_or_target, (root, root / "litai")
            )
            try:
                if _exists(legacy):
                    stack.enter_context(
                        exclusive_cache_lock(
                            legacy, timeout_seconds=0, existing_only=True
                        )
                    )
                stack.enter_context(exclusive_cache_lock(contained, timeout_seconds=0))
            except CacheLockError as exc:
                raise ProjectLayoutPlanError(
                    "live_state",
                    f"the cache root {effect['path']} is in use; retry when idle",
                ) from exc


def _require_source(root: Path, effect: dict) -> None:
    source = root / effect["path"]
    if _node(source, effect["node_kind"]) != effect["node"]:
        _fail("foreign_state", f"{effect['path']} was replaced after review")
    if native_security_identity(source) != effect["security"]:
        _fail(
            "foreign_state",
            f"{effect['path']} access control changed after review",
        )


def _move(root: Path, effect: dict, namespace, *, back: bool = False) -> None:
    source = root / (effect["to"] if back else effect["path"])
    target = root / (effect["path"] if back else effect["to"])
    expected = tuple(effect["node"])
    mover = (
        publish_directory_between_owned_parents_exclusive
        if effect["node_kind"] == "directory"
        else move_file_between_owned_parents_exclusive
    )
    with _scope(namespace, source, target):
        mover(
            source,
            target,
            expected_source=expected,
            expected_source_parent=directory_node(source.parent),
            expected_destination_parent=directory_node(target.parent),
        )
    flush_migration_directory(source.parent)
    flush_migration_directory(target.parent)
    if native_security_identity(target) != effect["security"]:
        _fail(
            "foreign_state",
            f"{effect['path']} access control differs after the move",
        )


def _retire_directory(root: Path, journal: Path, effect: dict, namespace) -> None:
    source = root / effect["path"]
    if os.listdir(source):
        _fail("foreign_state", f"{effect['path']} gained members during the move")
    target = journal / _RETIRED / Path(effect["path"]).name
    with _scope(namespace, source, target):
        publish_directory_between_owned_parents_exclusive(
            source,
            target,
            expected_source=tuple(effect["node"]),
            expected_source_parent=directory_node(source.parent),
            expected_destination_parent=directory_node(target.parent),
        )
    flush_migration_directory(source.parent)
    flush_migration_directory(target.parent)


def _idle_lock_candidates(root: Path, held: tuple[str, ...]):
    """(files, directories bottom-up) under the fixed lock coordinates."""
    files, directories = [], []
    for name in IDLE_LOCK_FILES:
        if name not in held and _exists(root / name):
            files.append(root / name)
    for name in IDLE_LOCK_ROOTS:
        base = root / name
        if name in held or not _exists(base):
            continue
        require_safe_directory(base)
        count = 0
        for current, subdirectories, names in os.walk(base, topdown=False):
            for _entry in (*names, *subdirectories):
                count += 1
                if count > _MAX_LOCK_ENTRIES:
                    _fail("entry_limit", f"{name} exceeds the lock owner bound")
            files.extend(Path(current) / entry for entry in sorted(names))
            directories.append(Path(current))
    return files, directories


def _retire_idle_locks(
    root: Path, held: tuple[str, ...], archive: Path, namespace
) -> list[dict]:
    """Retire idle lock coordinates INTO this owner's journal (row 26).

    Files go through the lock owner's identity-checked retirement
    (``_cache_lock.retire_idle_lock``). Emptied lock directories are moved by
    their observed native node with the exclusive mover; emptiness plus an
    earlier lstat is never deletion authority, nothing is unlinked, and a
    substituted node is refused and preserved where it is.
    """
    from literate_ai._cache_lock import IdleLockRetirementError, retire_idle_lock

    files, directories = _idle_lock_candidates(root, held)
    rows = []
    for index, path in enumerate(files):
        destination = archive / f"{index:05d}-{path.name}"
        try:
            with _scope(namespace, path, destination):
                state = retire_idle_lock(path, destination)
        except IdleLockRetirementError as exc:
            code = "live_state" if exc.state == "live" else "foreign_state"
            raise ProjectLayoutPlanError(code, str(exc)) from exc
        rows.append(
            {
                "path": path.relative_to(root).as_posix(),
                "state": state,
                "retained": destination.name if state == "retired" else None,
            }
        )
    for index, path in enumerate(directories, start=len(files)):
        node = _node(path, "directory")
        if os.listdir(path):
            _fail("live_state", f"{path.name} gained lock members; retry when idle")
        destination = archive / f"{index:05d}-{path.name}"
        try:
            with _scope(namespace, path, destination):
                publish_directory_between_owned_parents_exclusive(
                    path,
                    destination,
                    expected_source=tuple(node),
                    expected_source_parent=directory_node(path.parent),
                    expected_destination_parent=directory_node(archive),
                )
        except ValueError as exc:
            raise ProjectLayoutPlanError(
                "foreign_state",
                f"{path.relative_to(root).as_posix()} was replaced during "
                "retirement; the substitute is preserved",
            ) from exc
        if os.listdir(destination):
            # A peer created a lock meanwhile: put the node back, refuse live.
            with _scope(namespace, destination, path):
                publish_directory_between_owned_parents_exclusive(
                    destination,
                    path,
                    expected_source=tuple(node),
                    expected_source_parent=directory_node(archive),
                    expected_destination_parent=directory_node(path.parent),
                )
            _fail("live_state", f"{path.name} gained lock members; retry when idle")
        rows.append(
            {
                "path": path.relative_to(root).as_posix(),
                "state": "retired",
                "retained": destination.name,
            }
        )
    return rows


# --------------------------------------------------------------------------
# Apply / recover / archive


def apply_output_config(
    start: Path,
    expected: str,
    *,
    held: tuple[str, ...] = (),
    declared: tuple[str, ...] = (),
    after_effect=None,
) -> dict[str, Any]:
    """Apply the reviewed owner plan; the composer compensates any failure.

    ``held`` names root lock coordinates the caller holds (they are retired by
    their owners after release). ``after_effect`` is a test seam (crash and
    substitution points), called after each completed effect.
    """
    root = Path(start).absolute()
    with _custody(root) as namespace, ExitStack() as locks:
        plan = plan_output_config(root, declared=declared)
        if plan["plan_identity"] != expected:
            _fail("plan_stale", "output/config inputs changed after review")
        if not plan["applicable"]:
            _fail("plan_blocked", "the reviewed output/config plan is blocked")
        _hold_cache_locks(locks, root, plan["effects"])
        journal = journal_path(root, expected)
        if _exists(journal):
            _fail("recovery_pending", "an output/config journal already exists")
        parent = journal.parent
        require_safe_directory(parent)
        with _scope(namespace, parent / "x", parent / "x"):
            incoming = Path(tempfile.mkdtemp(prefix=".output-config-", dir=parent))
            (incoming / _RETIRED).mkdir(mode=0o700)
            (incoming / _LOCKS).mkdir(mode=0o700)
        intent = {
            "schema": JOURNAL_SCHEMA,
            "project": str(root),
            "plan_identity": expected,
            "effects": plan["effects"],
            "retired_node": list(directory_node(incoming / _RETIRED)),
            "locks_node": list(directory_node(incoming / _LOCKS)),
        }
        write_migration_file(
            incoming / "intent.json",
            canonical_json_bytes({**intent, "identity": canonical_identity(intent).uri})
            + b"\n",
        )
        flush_migration_directory(incoming / _RETIRED)
        flush_migration_directory(incoming / _LOCKS)
        flush_migration_directory(incoming)
        with _scope(namespace, incoming, journal):
            publish_directory_between_owned_parents_exclusive(
                incoming,
                journal,
                expected_source=directory_node(incoming),
                expected_source_parent=directory_node(parent),
                expected_destination_parent=directory_node(parent),
            )
        flush_migration_directory(parent)
        retired = []
        for effect in plan["effects"]:
            if effect["kind"] == "move":
                _require_source(root, effect)
                _move(root, effect, namespace)
            elif effect["kind"] == "retire-directory":
                _retire_directory(root, journal, effect, namespace)
            else:
                # The cache owner's own lifecycle locks are released first:
                # retirement proves idleness by winning each lock itself.
                locks.close()
                if list(directory_node(journal / _LOCKS)) != intent["locks_node"]:
                    _fail("recovery_conflict", "the lock retirement area was replaced")
                retired = _retire_idle_locks(root, held, journal / _LOCKS, namespace)
                write_migration_file(
                    journal / "retired-locks.json",
                    canonical_json_bytes(retired) + b"\n",
                )
            if after_effect is not None:
                after_effect(effect)
        write_migration_file(journal / "completed", b"output/config complete\n")
        flush_migration_directory(journal)
    return {
        **plan,
        "writes": True,
        "applied": True,
        "journal": str(journal),
        "retired_locks": retired,
    }


def applied_output_config(root: Path, expected: str) -> bool:
    return _exists(journal_path(Path(root).absolute(), expected))


def recover_output_config(start: Path, expected: str) -> dict[str, Any]:
    """Move every still-owned node back by native identity; foreign refuses.

    Idempotent across a crash during recovery: each node is checked at its
    source and target coordinates; exactly one must hold the recorded node.
    """
    root = Path(start).absolute()
    journal = journal_path(root, expected)
    if not _exists(journal):
        _fail("recovery_unavailable", "no output/config journal is retained")
    intent = _load_intent(journal, root, expected)
    if list(directory_node(journal / _RETIRED)) != intent["retired_node"]:
        _fail("recovery_conflict", "the output/config retirement area was replaced")
    restored, foreign = [], []
    with _custody(root) as namespace:
        for effect in reversed(intent["effects"]):
            if effect["kind"] == "retire-directory":
                retired = journal / _RETIRED / Path(effect["path"]).name
                live = root / effect["path"]
                if _exists(retired):
                    if _exists(live):
                        _fail("recovery_conflict", f"{effect['path']} is occupied")
                    with _scope(namespace, retired, live):
                        publish_directory_between_owned_parents_exclusive(
                            retired,
                            live,
                            expected_source=tuple(effect["node"]),
                            expected_source_parent=directory_node(retired.parent),
                            expected_destination_parent=directory_node(live.parent),
                        )
                    restored.append(effect["path"])
                elif _node(live, "directory") != effect["node"]:
                    _fail("foreign_state", f"{effect['path']} was replaced")
                continue
            if effect["kind"] != "move":
                continue  # idle-lock retirement is not reversed (design §7.1)
            source, target = root / effect["path"], root / effect["to"]
            at_source = (
                _exists(source) and _node(source, effect["node_kind"]) == effect["node"]
            )
            at_target = (
                _exists(target) and _node(target, effect["node_kind"]) == effect["node"]
            )
            if at_source and at_target:
                _fail("recovery_conflict", f"{effect['path']} is at both coordinates")
            if not at_source and not at_target:
                # Never moved (a foreign change replaced it first) or replaced
                # after the move: not this owner's node any more. Preserved and
                # reported; still-owned nodes are restored exactly (row 27).
                foreign.append(effect["path"])
                continue
            if at_target:
                if _exists(source):
                    _fail("recovery_conflict", f"{effect['path']} is occupied")
                _move(root, effect, namespace, back=True)
                restored.append(effect["path"])
        if not _exists(journal / "rolled-back"):
            write_migration_file(
                journal / "rolled-back", b"output/config rolled back\n"
            )
            flush_migration_directory(journal)
    return {
        "rolled_back": True,
        "restored": restored,
        "foreign_preserved": foreign,
        "journal": str(journal),
    }


def archive_output_config(root: Path, expected: str) -> dict[str, Any]:
    """Post-commit only: move the completed journal into history (idempotent)."""
    from literate_ai.adapters.lifecycle_lock import require_lifecycle_owner
    from literate_ai.adapters.project_layout_lease import (
        current_layout_lease,
        require_layout_lease,
    )
    from literate_ai.adapters.project_layout_migration import (
        _history_directory,
        layout_coordination,
    )
    from literate_ai.adapters.project_layout_update_envelope import (
        require_committed_step_anywhere,
    )

    root = Path(root).absolute()
    try:
        require_layout_lease(current_layout_lease(root), root)
        require_lifecycle_owner(root)
    except Exception as exc:
        raise ProjectLayoutPlanError(
            "recovery_conflict", "archival requires the live lease and lifecycle owner"
        ) from exc
    require_committed_step_anywhere(layout_coordination(root), root, OWNER, expected)
    live, target = journal_path(root, expected), history_path(root, expected)
    at_live, at_history = _exists(live), _exists(target)
    if at_live == at_history:
        _fail(
            "recovery_conflict", "the output/config journal must occupy one coordinate"
        )
    journal = live if at_live else target
    _load_intent(journal, root, expected)
    if not _exists(journal / "completed") or _exists(journal / "rolled-back"):
        _fail("recovery_conflict", "only a completed output/config journal is archived")
    if at_live:
        _history_directory(root)
        publish_directory_between_owned_parents_exclusive(
            live,
            target,
            expected_source=directory_node(live),
            expected_source_parent=directory_node(live.parent),
            expected_destination_parent=directory_node(target.parent),
        )
    return {"journal": str(target)}


def output_config_step():
    """The composer's ``OwnerStep`` for this owner (registered by core, S9)."""
    from literate_ai.adapters.project_layout_update import (
        OwnerStep,
        StepPlan,
        _held_root_coordination,
    )

    class OutputConfigStep(OwnerStep):
        name = OWNER

        def plan(self, root: Path, decisions: dict) -> StepPlan:
            plan = plan_output_config(
                root, declared=tuple(decisions.get("declare_application", ()))
            )
            return StepPlan(
                self.name,
                plan["plan_identity"],
                tuple(plan["effects"]),
                plan["applicable"],
                tuple(plan["blockers"]),
                plan,
            )

        def apply(self, root: Path, plan: StepPlan, decisions: dict) -> dict:
            return apply_output_config(
                root,
                plan.plan_identity,
                held=_held_root_coordination(root),
                declared=tuple(decisions.get("declare_application", ())),
            )

        def applied(self, root: Path, plan_identity: str) -> bool:
            return applied_output_config(root, plan_identity)

        def compensate(self, root: Path, plan_identity: str) -> dict:
            return recover_output_config(root, plan_identity)

        def archive(self, root: Path, plan_identity: str) -> dict:
            return archive_output_config(root, plan_identity)

    return OutputConfigStep()


__all__ = [
    "CACHE_ROOTS",
    "IDLE_LOCK_FILES",
    "IDLE_LOCK_ROOTS",
    "OWNER",
    "applied_output_config",
    "apply_output_config",
    "archive_output_config",
    "history_path",
    "journal_path",
    "output_config_step",
    "plan_output_config",
    "recover_output_config",
]

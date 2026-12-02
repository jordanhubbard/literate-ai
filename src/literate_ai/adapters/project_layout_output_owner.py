"""Output and operator-config step of the layout UPDATE (PROJECT-LAYOUT-001 S8).

Design §3.1 row 16 and §3.2 rows 22-26. Every effect is decided by the
EXISTING owner of that state, never by name:

- ``_build``/``generated``: the cache owner's marker
  (``cache_directories.cache_root_ownership``), and that owner's lifecycle
  locks of BOTH layout generations held across the move;
- ``logs``: the project's declared ``log_dir`` and the profile writer's own
  file names (``diagnostics.PROFILE_LOG_NAMES``);
- CodeGraph state: the project's source-intelligence policy (provider and
  artifact coordinate) and the owner's state names; a sidecar or tool lock
  means a writer may be live;
- repo-local operator configs: the loader owner's P8 proof
  (``user_config_migration.issue_repo_local_config_proof``) re-issued before
  and after the move, plus the full native access-control identity;
- idle lock files: a CLOSED, preflighted list of the lock owners' own
  coordinates, each retired by ``_cache_lock.retire_idle_lock``.

Every mutating entrypoint requires the live layout lease (L1) and a lifecycle
owner of the project (L2, either layout generation). The full owner plan is
journaled under ``litai/.literate/`` before the first write and decoded by ONE
finite decoder for apply, recovery and archival. Live, foreign and unknown
state is BLOCKED before any write; nothing is swept, deleted or discovered at
apply time.
"""

from __future__ import annotations

import json
import os
import re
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
    charge_access,
    charged_lexists,
    charged_listdir,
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
JOURNAL_SCHEMA = "literate-ai/project-layout-output-config-journal@2"
JOURNAL_PREFIX = "output-config-"

CACHE_ROOTS = (("_build", "object"), ("generated", "generated-source"))
LOG_ROOT = "logs"
CODEGRAPH_DIRECTORY = ".codegraph"
_CODEGRAPH_ARTIFACTS = {
    ".codegraph/codegraph.db": CODEGRAPH_DIRECTORY,
    "codegraph.db": ".",
}
# The metadata owner's reservation coordinates at the legacy root (its
# ``_known_locks(root, root)`` minus the composer-held lifecycle lock). Their
# owners create them on demand during the update.
IDLE_LOCK_FILES = (
    ".literate.project.json.write.lock",
    ".literate/conversion-authority.lock",
    ".literate/repository-lineage.lock",
)
CACHE_LOCK_ROOT = ".litai-cache-locks"
_HEX = r"[0-9a-f]{64}"
# The cache lock owner's closed coordinate shapes (``cache_lock_path`` callers).
_CACHE_LOCK_FILE = re.compile(
    rf"\.litai-cache-locks/{_HEX}/(lifecycle\.lock|ledger-write|node-counter|"
    rf"build-results/{_HEX}\.lock|artifacts/{_HEX}\.lock|"
    rf"generated-source/[A-Za-z0-9._-]+\.lock|{_HEX}/publication\.lock)"
)
_CACHE_LOCK_DIRECTORY = re.compile(
    rf"\.litai-cache-locks(/{_HEX}(/(build-results|artifacts|generated-source|{_HEX}))?)?"
)
_MAX_LOCK_ENTRIES = 4096
_RETIRED = "retired"
_LOCKS = "retired-locks"
_CUSTODY = "custody"
_CREATED = "created"
CUSTODY_SCHEMA = "literate-ai/project-layout-output-config-custody@1"
_MAX_CUSTODY_BYTES = 64
_MAX_CUSTODY_RECORDS = 128
_PID = re.compile(rb"[0-9]{1,20}")
CODEGRAPH_WRITER_LOCK_NAME = "codegraph.lock"
_JOURNAL_NAME = re.compile(re.escape(JOURNAL_PREFIX) + r"[0-9a-f]{64}")
_CHAIN_INFIX = "-after-"  # project_layout_rolled_back.INFIX
_RECORD_NAME = re.compile(r"([0-9]{5})\.(intent|issued)\.json")
_JOURNAL_MEMBERS = {
    "intent.json",
    _RETIRED,
    _LOCKS,
    _CUSTODY,
    _CREATED,
    "retired-locks.json",
    "completed",
    "rolled-back",
}


def _fail(suffix: str, message: str) -> None:
    raise ProjectLayoutPlanError(suffix, message)


def _exists(path: Path) -> bool:
    return charged_lexists(path)


def _file_node(path: Path) -> list[int]:
    charge_access(path)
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


def _codegraph_names() -> tuple[tuple[str, ...], tuple[str, ...]]:
    from literate_ai.project_source_index import (
        CODEGRAPH_LIVE_NAMES,
        CODEGRAPH_STATE_NAMES,
    )

    return CODEGRAPH_STATE_NAMES, CODEGRAPH_LIVE_NAMES


def _require_update_custody(root: Path) -> None:
    """L1 (live layout lease) and L2 (lifecycle owner, either generation)."""
    from literate_ai.adapters.lifecycle_lock import (
        require_lifecycle_owner_of_generations,
    )
    from literate_ai.adapters.project_layout_lease import (
        current_layout_lease,
        require_layout_lease,
    )

    try:
        require_layout_lease(current_layout_lease(root), root)
        require_lifecycle_owner_of_generations(root)
    except Exception as exc:
        raise ProjectLayoutPlanError(
            "recovery_conflict",
            "the output/config owner requires the live layout lease and lifecycle "
            "owner of this project",
        ) from exc


# --------------------------------------------------------------------------
# Plan (read-only: no lock, no file)


class _Plan:
    def __init__(self, root: Path, own=None) -> None:
        self.root = root
        # Coordinates of gates THIS update holds (observed under them).
        self.own: dict[str, int | None] = dict(own or {})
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


def _codegraph_provenance(root: Path) -> str | None:
    """The legacy location the project's policy binds, else None.

    Before or after the manifest rewrite (``litai/codegraph.db``) the decision
    is the same; the legacy coordinate then follows the files present.
    """
    from literate_ai.projects import ProjectConfigurationStore, ProjectError

    try:
        policy = ProjectConfigurationStore(root).read().definition.source_intelligence
    except ProjectError:
        return None
    if policy.provider_id != "codegraph-cli":
        return None
    if policy.artifact_path in _CODEGRAPH_ARTIFACTS:
        return _CODEGRAPH_ARTIFACTS[policy.artifact_path]
    if policy.artifact_path == "litai/codegraph.db":
        return "contained"
    return None


def _plan_codegraph(plan: _Plan) -> None:
    names, live_names = _codegraph_names()
    own = plan.own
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
            if f"{CODEGRAPH_DIRECTORY}/{name}" in own:
                continue  # this update's own writer gate (held)
            if name in names:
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
    for name in names:
        if name not in own and _exists(plan.root / name):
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
    bound = _codegraph_provenance(plan.root)
    locations = {
        CODEGRAPH_DIRECTORY if path.startswith(CODEGRAPH_DIRECTORY + "/") else "."
        for path in present.values()
    }
    if bound is None or (bound != "contained" and locations - {bound}):
        plan.block(
            "unknown_member",
            CODEGRAPH_DIRECTORY if _exists(directory) else sorted(present.values())[0],
            "CodeGraph state is not bound by this project's source-intelligence "
            "policy (provider and artifact coordinate)",
            decision="--declare-application or manual",
        )
        return
    live = sorted(name for name in present if name in live_names)
    if live:
        plan.block(
            "live_state",
            present[live[0]],
            "a CodeGraph writer may be live (sidecar or tool lock present)",
            members=live,
            decision="retry when idle",
        )
        return
    for name in names:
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
                "renewal_command": "litai project source-intelligence sync",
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


def _on_demand_coordinates(root: Path, effects: list[dict]) -> set[str]:
    """Lock coordinates that owners in THIS update create on demand: the
    metadata reservations, and the legacy-generation cache lifecycle gates
    this step itself acquires for every moved cache root (source and
    target). Their nodes are not bound (they may not exist at review); the
    lock owner's identity-checked retirement proves each one at apply."""
    from literate_ai.cache_directories import cache_root_lock_coordinates

    coordinates = set(IDLE_LOCK_FILES)
    for effect in effects:
        if effect.get("owner") != "cache_directories":
            continue
        for path in (effect["path"], effect["to"]):
            (lock,) = cache_root_lock_coordinates(root, root / path, (root,))
            relative = lock.relative_to(root).as_posix()
            coordinates.add(relative)
            coordinates.add(Path(relative).parent.as_posix())
            coordinates.add(CACHE_LOCK_ROOT)
    return coordinates


def _held_security(path: Path, held: int | None) -> dict:
    """Security identity of a lock, read through the descriptor this update
    holds for it when it holds one (a second Windows open with no write
    sharing would conflict with the held O_RDWR handle)."""
    if held is None:
        return native_security_identity(path)
    from literate_ai.adapters.project_layout_native_security import (
        native_security_identity_of_handle,
    )

    if os.name == "nt":
        import msvcrt

        return native_security_identity_of_handle(msvcrt.get_osfhandle(held))
    return native_security_identity_of_handle(held)


def _lock_content(path: Path, held: int | None = None) -> tuple[str | None, str | None]:
    """(content hex, refusal code) read WITHOUT taking any lock, or through
    the descriptor this update already holds for it (Windows locks are
    mandatory, so a held byte is read only through its holder)."""
    if held is not None:
        position = os.lseek(held, 0, os.SEEK_CUR)
        try:
            os.lseek(held, 0, os.SEEK_SET)
            content = os.read(held, 2)
        finally:
            os.lseek(held, position, os.SEEK_SET)
        if content not in (b"", b"\0"):
            return None, "foreign_state"
        return content.hex(), None
    try:
        descriptor = os.open(
            path,
            os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0),
        )
    except PermissionError:
        return None, "live_state"  # a mandatory Windows lock is held
    try:
        content = os.read(descriptor, 2)
    except PermissionError:
        return None, "live_state"
    finally:
        os.close(descriptor)
    if content not in (b"", b"\0"):
        return None, "foreign_state"
    return content.hex(), None


def _plan_idle_locks(plan: _Plan, held: tuple[str, ...]) -> None:
    """A COMPLETE, finite retirement list of the lock owners' coordinates.

    Every present member of ``.litai-cache-locks`` must match the cache lock
    owner's closed shapes; anything else BLOCKS (it is never moved). Present
    members that are not on-demand coordinates bind node, bytes and security.
    """
    on_demand = _on_demand_coordinates(plan.root, plan.effects)
    rows: dict[str, dict[str, Any]] = {}
    present_files, present_directories = [], []
    for name in IDLE_LOCK_FILES:
        if name not in held and _exists(plan.root / name):
            present_files.append(name)
    base = plan.root / CACHE_LOCK_ROOT
    if CACHE_LOCK_ROOT not in held and _exists(base):
        try:
            require_safe_directory(base)
        except Exception:
            plan.block("path_unsafe", CACHE_LOCK_ROOT, "not a direct directory")
            return
        count = 0
        for current, subdirectories, names in os.walk(base):
            for entry in (*names, *subdirectories):
                count += 1
                if count > _MAX_LOCK_ENTRIES:
                    _fail("entry_limit", "cache lock root exceeds the owner bound")
                relative = (Path(current) / entry).relative_to(plan.root).as_posix()
                node = (Path(current) / entry).lstat()
                if entry in subdirectories and stat.S_ISDIR(node.st_mode):
                    if not _CACHE_LOCK_DIRECTORY.fullmatch(relative):
                        plan.block(
                            "unknown_member",
                            relative,
                            "not a coordinate of the cache lock owner; kept",
                            decision="manual",
                        )
                        subdirectories.remove(entry)
                        continue
                elif not _CACHE_LOCK_FILE.fullmatch(relative):
                    plan.block(
                        "unknown_member",
                        relative,
                        "not a coordinate of the cache lock owner; kept",
                        decision="manual",
                    )
                    continue
            present_directories.append(Path(current).relative_to(plan.root).as_posix())
            present_files.extend(
                (Path(current) / name).relative_to(plan.root).as_posix()
                for name in names
                if _CACHE_LOCK_FILE.fullmatch(
                    (Path(current) / name).relative_to(plan.root).as_posix()
                )
            )
    for relative in sorted({*present_files, *(on_demand - {CACHE_LOCK_ROOT})}):
        if _CACHE_LOCK_DIRECTORY.fullmatch(relative):
            continue
        row: dict[str, Any] = {
            "kind": "retire-lock",
            "path": relative,
            "on_demand": relative in on_demand,
            "owner": "_cache_lock",
            "proof": "lock owner coordinate",
        }
        path = plan.root / relative
        if _exists(path):
            # Present rows prove type and owner bytes whether or not they are
            # on-demand coordinates: live or foreign facts are never waived.
            if stat_is_link_or_reparse(path.lstat()) or not stat.S_ISREG(
                path.lstat().st_mode
            ):
                plan.block("foreign_state", relative, "not a direct lock file")
                continue
            content, refusal = _lock_content(path, plan.own.get(relative))
            if refusal is not None:
                plan.block(
                    refusal,
                    relative,
                    "the lock is held"
                    if refusal == "live_state"
                    else "the lock file holds data its owner never writes",
                    decision="retry when idle" if refusal == "live_state" else "manual",
                )
                continue
            if not row["on_demand"]:
                row.update(
                    node=_file_node(path),
                    content=content,
                    security=_held_security(path, plan.own.get(relative)),
                )
        elif not row["on_demand"]:
            continue
        rows[relative] = row
    directories = {
        *present_directories,
        *(item for item in on_demand if _CACHE_LOCK_DIRECTORY.fullmatch(item)),
    }
    if CACHE_LOCK_ROOT in held:
        directories = set()
    for relative in sorted(directories, key=lambda item: (-item.count("/"), item)):
        row = {
            "kind": "retire-lock-directory",
            "path": relative,
            "on_demand": relative in on_demand,
            "owner": "_cache_lock",
            "proof": "lock owner coordinate",
        }
        if not row["on_demand"]:
            row["node"] = _node(plan.root / relative, "directory")
        rows["/" + relative] = row  # directories after files, deepest first
    plan.effects.extend(
        rows[key] for key in sorted(k for k in rows if not k.startswith("/"))
    )
    plan.effects.extend(rows[key] for key in rows if key.startswith("/"))


def plan_output_config(
    start: Path,
    *,
    declared: tuple[str, ...] = (),
    held: tuple[str, ...] = (),
    _own: dict | None = None,
) -> dict[str, Any]:
    """Read-only owner plan. Its identity is independent of the manifest's
    current location and of on-demand lock coordinates, so the pre-metadata
    plan and the live plan after the metadata step bind the same closure."""
    root = Path(start).absolute()
    require_safe_directory(root)
    plan = _Plan(root, _own)
    _plan_cache_roots(plan)
    _plan_logs(plan)
    _plan_codegraph(plan)
    _plan_configs(plan)
    _plan_idle_locks(plan, tuple(held))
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
        "owner": OWNER,
        "project": str(root),
        "declared_application": list(declared),
        "held": sorted(set(held)),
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
# One canonical, finite decoder for journaled plans (live and archived)


def _move_sources() -> dict[str, str]:
    """Every source coordinate this owner may move, with its node kind."""
    names, _live = _codegraph_names()
    value = {name: "directory" for name, _kind in CACHE_ROOTS}
    value[LOG_ROOT] = "directory"
    value.update({name: "file" for name in _configs()})
    value.update({name: "file" for name in names})
    value.update({f"{CODEGRAPH_DIRECTORY}/{name}": "file" for name in names})
    return value


def _vector(value: Any) -> list[int]:
    if (
        type(value) is not list
        or len(value) != 3
        or any(type(part) is not int or part < 0 for part in value)
    ):
        _fail("recovery_conflict", "invalid journaled native node")
    return value


def _security(value: Any) -> dict:
    keys = {
        "posix": {"kind", "mode", "uid", "gid", "acl"},
        "nt": {"kind", "owner", "group", "control", "dacl"},
    }
    if type(value) is not dict or set(value) != keys.get(value.get("kind"), set()):
        _fail("recovery_conflict", "invalid journaled security identity")
    return value


def decode_output_plan(value: Any, *, root: Path, expected: str) -> dict:
    """Recompute the acknowledged plan identity from the saved plan and accept
    only finite, confined effect shapes. Used for apply journals, recovery
    and archival alike (never a caller's string alone)."""
    if type(value) is not dict or value.get("schema") != PLAN_SCHEMA:
        _fail("recovery_conflict", "journaled output/config plan schema differs")
    body = {key: item for key, item in value.items() if key != "plan_identity"}
    if (
        value.get("plan_identity") != expected
        or canonical_identity(body).uri != expected
        or value.get("project") != str(root)
        or value.get("owner") != OWNER
        or value.get("applicable") is not True
        or value.get("blockers") != []
        or type(value.get("effects")) is not list
        or len(value["effects"]) > 2 * _MAX_LOCK_ENTRIES
    ):
        _fail("recovery_conflict", "journaled output/config plan is not the bound one")
    sources = _move_sources()
    for effect in value["effects"]:
        if type(effect) is not dict:
            _fail("recovery_conflict", "invalid journaled effect")
        kind, path = effect.get("kind"), effect.get("path")
        if kind == "move":
            if (
                sources.get(path) != effect.get("node_kind")
                or effect.get("to") != "litai/" + str(path).split("/")[-1]
            ):
                _fail("recovery_conflict", "journaled move escapes its coordinates")
            _vector(effect.get("node"))
            _security(effect.get("security"))
        elif kind == "retire-directory":
            if path != CODEGRAPH_DIRECTORY:
                _fail("recovery_conflict", "journaled retirement escapes its owner")
            _vector(effect.get("node"))
        elif kind == "retire-lock":
            if not (path in IDLE_LOCK_FILES or _CACHE_LOCK_FILE.fullmatch(str(path))):
                _fail("recovery_conflict", "journaled lock escapes its owner")
            if effect.get("on_demand") is False:
                _vector(effect.get("node"))
                _security(effect.get("security"))
            elif effect.get("on_demand") is not True:
                _fail("recovery_conflict", "invalid journaled lock row")
        elif kind == "retire-lock-directory":
            if not _CACHE_LOCK_DIRECTORY.fullmatch(str(path)):
                _fail("recovery_conflict", "journaled lock directory escapes its owner")
            if effect.get("on_demand") is False:
                _vector(effect.get("node"))
            elif effect.get("on_demand") is not True:
                _fail("recovery_conflict", "invalid journaled lock row")
        else:
            _fail("recovery_conflict", "unknown journaled effect kind")
    return value


# --------------------------------------------------------------------------
# Journal coordinates


def journal_path(root: Path, expected: str) -> Path:
    """The ACTIVE coordinate of this plan's attempt chain (int7)."""
    from literate_ai.adapters.project_layout_rolled_back import active

    return active(Path(root) / "litai/.literate", _canonical_name(expected))


def _canonical_name(expected: str) -> str:
    return JOURNAL_PREFIX + canonical_identity({"output_plan": expected}).digest


def history_path(root: Path, expected: str) -> Path:
    from literate_ai.adapters.project_layout_migration import HISTORY

    return Path(root) / HISTORY / journal_path(root, expected).name


def _load_intent(journal: Path, root: Path, expected: str) -> dict:
    from literate_ai.adapters.project_layout_migration import _file

    try:
        intent = json.loads(_file(journal / "intent.json")[1])
        identity = intent.pop("identity")
    except (KeyError, TypeError, ValueError, AttributeError) as exc:
        raise ProjectLayoutPlanError(
            "recovery_conflict", "output/config journal intent is invalid"
        ) from exc
    if (
        type(intent) is not dict
        or set(intent)
        != {
            "schema",
            "project",
            "plan",
            "journal_node",
            "retired_node",
            "locks_node",
            "custody_node",
            "created_node",
        }
        or canonical_identity(intent).uri != identity
        or intent["schema"] != JOURNAL_SCHEMA
        or intent["project"] != str(root)
    ):
        _fail("recovery_conflict", "output/config journal binds another plan")
    for name in (
        "journal_node",
        "retired_node",
        "locks_node",
        "custody_node",
        "created_node",
    ):
        _vector(intent[name])
    intent["plan"] = decode_output_plan(intent["plan"], root=root, expected=expected)
    return intent


# --------------------------------------------------------------------------
# Custody and gates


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


class _Issuer:
    """Owner-issued custody of every node this update creates outside its
    planned effects (gates, stages, contained cache lock coordinates).

    Each creation is preceded by a durable ``NNNNN.intent.json`` (path, owner,
    kind) and followed, as soon as the node exists, by ``NNNNN.issued.json``
    with its native node, bytes and security. Only issued records grant
    admission (``admit_output_config_residue``); an intent without an issued
    record grants nothing (fail closed).
    """

    def __init__(self, root: Path, journal: Path, plan_identity: str) -> None:
        self.root, self.directory = root, journal / _CREATED
        self.plan_identity = plan_identity
        self.sequence = 0

    def _write(self, name: str, value: dict) -> None:
        write_migration_file(self.directory / name, canonical_json_bytes(value) + b"\n")
        flush_migration_directory(self.directory)

    def intent(self, path: Path, owner: str, kind: str) -> int:
        self.sequence += 1
        self._write(
            f"{self.sequence:05d}.intent.json",
            {
                "schema": CUSTODY_SCHEMA,
                "project": str(self.root),
                "plan_identity": self.plan_identity,
                "sequence": self.sequence,
                "owner": owner,
                "kind": kind,
                "path": Path(path).relative_to(self.root).as_posix(),
            },
        )
        return self.sequence

    def issue(
        self,
        sequence: int,
        path: Path,
        owner: str,
        kind: str,
        *,
        node: list[int] | tuple,
        content: bytes | None = None,
        descriptor: int | None = None,
        security: dict | None = None,
    ) -> None:
        """Record the ORIGINAL creation witness: the native node from the
        creating (or holding) descriptor, the exact bytes written, and the
        security read through that descriptor when it is still open. A later
        pathname is never classified: it must still BE that node."""
        path = Path(path)
        node = list(node)
        if kind == "file":
            if descriptor is not None:
                opened = os.fstat(descriptor)
                if [opened.st_dev, opened.st_ino, opened.st_mode] != node:
                    _fail("foreign_state", f"{path.name} is not the created node")
                if content is None:
                    content = _bounded_read(descriptor)
            if content is None or len(content) > _MAX_CUSTODY_BYTES:
                _fail("recovery_conflict", "custody requires exact bounded bytes")
        if _node(path, kind) != node:
            _fail("foreign_state", f"{path.name} was replaced before its custody")
        if security is None:
            security = (
                _held_security(path, descriptor)
                if kind == "file" and descriptor is not None
                else native_security_identity(path)
            )
        if _node(path, kind) != node:
            _fail("foreign_state", f"{path.name} was replaced during its custody")
        self._write(
            f"{sequence:05d}.issued.json",
            {
                "schema": CUSTODY_SCHEMA,
                "project": str(self.root),
                "plan_identity": self.plan_identity,
                "sequence": sequence,
                "owner": owner,
                "kind": kind,
                "path": path.relative_to(self.root).as_posix(),
                "node": node,
                "content": None if content is None else content.hex(),
                "security": security,
            },
        )


def _create_directory_witnessed(path: Path, staging: Path) -> tuple[list[int], dict]:
    """Create ONE directory through private owned staging and publish it.

    The directory is created inside ``staging`` (this update's own journal
    custody area, whose native node is bound in the journal intent), where no
    other party may act, and its ORIGINAL witness is taken there. It is then
    published to ``path`` with the existing exclusive NO-REPLACE mover
    (``publish_directory_between_owned_parents_exclusive``), which requires
    the staged node to be that witness before the rename and the published
    node after it. An occupied name refuses; nothing is replaced. The same
    path serves POSIX and Windows (the mover's no-replace rename).
    """
    import secrets

    path, staging = Path(path), Path(staging)
    staged = staging / f".directory-{secrets.token_hex(8)}"
    os.mkdir(staged, 0o700)
    witness = tuple(directory_node(staged))
    try:
        publish_directory_between_owned_parents_exclusive(
            staged,
            path,
            expected_source=witness,
            expected_source_parent=directory_node(staging),
            expected_destination_parent=directory_node(path.parent),
        )
    except FileExistsError as exc:
        raise ProjectLayoutPlanError(
            "foreign_state", f"{path.name} appeared before this owner published it"
        ) from exc
    except ValueError as exc:
        raise ProjectLayoutPlanError(
            "foreign_state", f"{path.name} changed during owned publication"
        ) from exc
    flush_migration_directory(path.parent)
    if _node(path, "directory") != list(witness):
        _fail("foreign_state", f"{path.name} was replaced after publication")
    security = native_security_identity(path)
    if _node(path, "directory") != list(witness):
        _fail("foreign_state", f"{path.name} was replaced during its custody")
    return list(witness), security


def _identity_matches_path(path: Path, descriptor: int) -> bool:
    from literate_ai._cache_lock import _identity_matches

    return _identity_matches(path, path.lstat(), descriptor, os.fstat(descriptor))


def _bounded_read(descriptor: int) -> bytes:
    position = os.lseek(descriptor, 0, os.SEEK_CUR)
    try:
        os.lseek(descriptor, 0, os.SEEK_SET)
        value = os.read(descriptor, _MAX_CUSTODY_BYTES + 1)
    finally:
        os.lseek(descriptor, position, os.SEEK_SET)
    if len(value) > _MAX_CUSTODY_BYTES:
        _fail("recovery_conflict", "custody content exceeds its bound")
    return value


class _Gates:
    """Owner gates this update holds before its first write.

    ``holds`` maps a legacy-generation lock coordinate (root relative) to its
    own ExitStack and held descriptor, so retirement can BORROW the lock that
    was won in preflight (POSIX) instead of releasing it. ``own`` names the
    coordinates the re-plan observes as this update's own held gates.
    """

    def __init__(self, stack: ExitStack) -> None:
        self.stack = stack
        self.holds: dict[str, tuple[ExitStack, int]] = {}
        self.own: set[str] = set()
        self.codegraph: ExitStack | None = None
        # (name, native node) of the legacy CodeGraph gate, held across the
        # retirement of its directory so writer exclusion survives the cutover.
        self.codegraph_gate: tuple[str, tuple] | None = None

    def hold(self, relative: str, enter) -> int:
        local = ExitStack()
        self.stack.callback(local.close)
        descriptor = enter(local)
        self.holds[relative] = (local, descriptor)
        return descriptor


def _live(effect_path: str, exc: Exception) -> ProjectLayoutPlanError:
    error = ProjectLayoutPlanError(
        "live_state", f"{effect_path} is in use by its owner; retry when idle"
    )
    error.__cause__ = exc
    return error


@contextmanager
def _typed_codegraph_gate(gate):
    """Typed results for CodeGraph's gate: refusal to acquire is live state;
    a gate replaced while held is foreign state (the substitute is kept)."""
    from literate_ai.project_source_index import ProjectSourceIntelligenceError

    entered = False
    try:
        with gate as node:
            entered = True
            yield node
    except ProjectSourceIntelligenceError as exc:
        if not entered:
            raise _live("CodeGraph state", exc) from exc
        raise ProjectLayoutPlanError("foreign_state", exc.message) from exc


def _acquire_gates(
    stack: ExitStack, root: Path, plan: dict, journal: Path, issuer: _Issuer
) -> _Gates:
    """Win every owner gate and every existing lock row BEFORE the first write.

    - The cache owner's lifecycle gates of BOTH generations for each moved
      cache root (source and target), created when absent (absence is not
      exclusion), then every existing entry/attempt lock under those gates'
      lock directories, and the owner's unknown-entry tree check, all under
      the gates (rows 22-23).
    - CodeGraph's own writer gate (``codegraph.lock`` pid protocol) in the
      legacy and the contained metadata directory (row 25).
    - Every present retire-lock row, won without waiting (row 26).
    Any held lock refuses ``live_state``; any non-owner node ``foreign_state``.
    """
    from literate_ai._cache_lock import (
        CacheLockError,
        IdleLockRetirementError,
        exclusive_cache_lock,
        hold_idle_lock,
    )
    from literate_ai.cache_directories import (
        CacheDirectoryError,
        _require_disposable_tree_safe,
        cache_root_lock_coordinates,
    )
    from literate_ai.project_source_index import (
        CODEGRAPH_WRITER_LOCK,
        hold_codegraph_writer_gate,
    )

    gates = _Gates(stack)
    effects = plan["effects"]

    def relative(path: Path) -> str | None:
        try:
            value = path.relative_to(root).as_posix()
        except ValueError:
            return None
        return None if value.startswith("litai/") else value

    held_paths: set[Path] = set()

    def hold_idle(path: Path, label: str) -> None:
        key = relative(path)
        if path in held_paths or (key is not None and key in gates.holds):
            return
        held_paths.add(path)
        try:
            if key is None:
                stack.enter_context(hold_idle_lock(path))
            else:
                gates.hold(key, lambda local: local.enter_context(hold_idle_lock(path)))
        except IdleLockRetirementError as exc:
            if exc.state == "live":
                raise _live(label, exc) from exc
            raise ProjectLayoutPlanError("foreign_state", str(exc)) from exc

    cache = [e for e in effects if e.get("owner") == "cache_directories"]
    coordinates = [
        (effect, coordinate)
        for effect in cache
        for path in (effect["path"], effect["to"])
        for coordinate in cache_root_lock_coordinates(
            root, root / path, (root, root / "litai")
        )
    ]

    def entry_locks() -> None:
        # Entry/attempt locks of a live runtime under each cache gate.
        for effect, coordinate in coordinates:
            if not _exists(coordinate.parent):
                continue
            for current, _subdirectories, names in os.walk(coordinate.parent):
                for name in sorted(names):
                    member = Path(current) / name
                    if member != coordinate:
                        hold_idle(member, effect["path"])

    # 1. Win every EXISTING lock first, creating nothing: a live holder or a
    #    foreign node refuses with the root exactly as it was.
    for effect in effects:
        if effect["kind"] == "retire-lock" and _exists(root / effect["path"]):
            hold_idle(root / effect["path"], effect["path"])
    entry_locks()
    # 2. The cache owner's lifecycle gates of BOTH generations, created when
    #    absent (absence is not exclusion), then the runtime and unknown-entry
    #    preflight again UNDER those gates.
    for effect, coordinate in coordinates:
        key = relative(coordinate)
        if key is not None and key in gates.holds:
            gates.own.add(key)
            continue
        captured: list[int] = []

        def enter(local, coordinate=coordinate, captured=captured):
            from literate_ai._lock_order import acquiring

            local.enter_context(acquiring("L6", coordinate))  # S7: cache/runtime
            local.enter_context(
                exclusive_cache_lock(
                    coordinate, timeout_seconds=0, on_locked=captured.append
                )
            )
            return captured[0]

        if coordinate in held_paths:
            continue
        held_paths.add(coordinate)
        try:
            if key is None:
                # A contained coordinate this update may CREATE: durable
                # intent before creation, native custody right after.
                created = [
                    item
                    for item in (
                        coordinate.parent.parent,
                        coordinate.parent,
                        coordinate,
                    )
                    if not _exists(item)
                ]
                pending = [
                    (
                        item,
                        "file" if item == coordinate else "directory",
                        issuer.intent(
                            item,
                            "cache lock gate",
                            "file" if item == coordinate else "directory",
                        ),
                    )
                    for item in created
                ]
                # Directories are created HERE (the creating call), and each
                # is issued from the witness of that creation: an fd opened on
                # the new directory, verified against the name.
                for item, kind, sequence in pending:
                    if kind != "directory":
                        continue
                    node, security = _create_directory_witnessed(
                        item, journal / _CUSTODY
                    )
                    issuer.issue(
                        sequence,
                        item,
                        "cache lock gate",
                        "directory",
                        node=node,
                        security=security,
                    )
                descriptor = enter(stack)
                opened = os.fstat(descriptor)
                if not _identity_matches_path(coordinate, descriptor):
                    _fail("foreign_state", "the cache lock gate was replaced")
                for item, kind, sequence in pending:
                    if kind != "file":
                        continue
                    issuer.issue(
                        sequence,
                        item,
                        "cache lock gate",
                        "file",
                        node=[opened.st_dev, opened.st_ino, opened.st_mode],
                        descriptor=descriptor,
                    )
            else:
                gates.hold(key, enter)
                gates.own.add(key)
        except CacheLockError as exc:
            raise _live(effect["path"], exc) from exc
    entry_locks()
    for effect in cache:
        try:
            _require_disposable_tree_safe(root / effect["path"])
        except CacheDirectoryError as exc:
            raise ProjectLayoutPlanError(
                "foreign_state",
                f"{effect['path']} holds entries its cache owner never writes",
            ) from exc
    # 3. CodeGraph's own writer gate (pid lock protocol), both directories.
    codegraph = [e for e in effects if e.get("owner") == "source intelligence"]
    if codegraph:
        legacy = (
            root / CODEGRAPH_DIRECTORY
            if any(e["path"].startswith(CODEGRAPH_DIRECTORY + "/") for e in codegraph)
            else root
        )
        # Gates are staged privately in this update's journal (custody/),
        # each stage and gate is owner-issued (intent before creation, native
        # custody after), and released by native identity into the journal —
        # never unlinked.
        staging = journal / _CUSTODY

        def retire_to():
            return journal / _LOCKS

        def issue_for(owner):
            pending = {}

            def issue(event, path, *, node, content, descriptor):
                if event == "stage-intent":
                    pending["stage"] = issuer.intent(path, owner + " stage", "file")
                elif event == "stage":
                    issuer.issue(
                        pending["stage"],
                        path,
                        owner + " stage",
                        "file",
                        node=node,
                        content=content,
                        descriptor=descriptor,
                    )
                else:
                    sequence = issuer.intent(path, owner, "file")
                    issuer.issue(
                        sequence, path, owner, "file", node=node, content=content
                    )

            return issue

        gates.codegraph = ExitStack()
        stack.callback(gates.codegraph.close)

        def locate():
            moved = journal / _RETIRED / CODEGRAPH_DIRECTORY
            return moved if legacy != root and _exists(moved) else legacy

        gate_node = gates.codegraph.enter_context(
            _typed_codegraph_gate(
                hold_codegraph_writer_gate(
                    legacy,
                    staging=staging,
                    retire_to=retire_to,
                    locate=locate,
                    issue=issue_for("codegraph gate"),
                )
            )
        )
        gates.codegraph_gate = (CODEGRAPH_WRITER_LOCK, tuple(gate_node))
        gates.own.add((legacy / CODEGRAPH_WRITER_LOCK).relative_to(root).as_posix())
        stack.enter_context(
            _typed_codegraph_gate(
                hold_codegraph_writer_gate(
                    root / "litai",
                    staging=staging,
                    retire_to=retire_to,
                    issue=issue_for("codegraph gate"),
                )
            )
        )
    return gates


def _require_proof_current(root: Path, effect: dict, coordinate: Path) -> None:
    """P8: the loader owner re-issues its proof (bytes, contract, project) at
    the coordinate; it must equal the plan's bound proof exactly."""
    from literate_ai.adapters.user_config_migration import (
        UserConfigMigrationError,
        issue_repo_local_config_proof,
    )

    try:
        proof = issue_repo_local_config_proof(root, effect["path"], coordinate)
    except UserConfigMigrationError as exc:
        raise ProjectLayoutPlanError(
            "foreign_state",
            f"{effect['path']}: the loader owner refused: {exc.message}",
        ) from exc
    if proof != effect["proof_record"]:
        _fail("foreign_state", f"{effect['path']} content changed after review")


def _require_source(root: Path, effect: dict) -> None:
    source = root / effect["path"]
    if _node(source, effect["node_kind"]) != effect["node"]:
        _fail("foreign_state", f"{effect['path']} was replaced after review")
    if native_security_identity(source) != effect["security"]:
        _fail(
            "foreign_state",
            f"{effect['path']} access control changed after review",
        )
    if effect.get("proof") == "P8":
        _require_proof_current(root, effect, source)
        if _node(source, effect["node_kind"]) != effect["node"]:
            _fail("foreign_state", f"{effect['path']} was replaced during review")


def _own_paths(root: Path, journal: Path, plan: dict, *, issued: bool) -> list:
    """Every coordinate THIS owner's witnessed records name: its journal,
    its plan's move destinations and (``issued``) each node it ISSUED inside
    ``litai`` (its ONE canonical residue decoder over its custody records)."""
    own = [journal]
    own += [root / row["to"] for row in plan["effects"] if row["kind"] == "move"]
    if issued:
        own += [
            root / "litai" / name
            for name in admit_output_config_residue(root, root / "litai")
        ]
    return own


def _retained_effect(root, journal, plan, paths, *extra, issued=False) -> None:
    """§7.3 A5 + rev4 §4 before ONE effect, inside the composer's protecting
    scope for this root ONLY (a constant no-op elsewhere)."""
    from literate_ai.adapters.project_layout_historical_scope import (
        protecting_retention,
    )

    retention = protecting_retention()
    if retention is None or Path(retention.root) != Path(root):
        return
    from literate_ai.adapters.project_layout_historical_retention import (
        scoped_effect,
    )

    scoped_effect(
        root,
        paths,
        [*_own_paths(Path(root), journal, plan, issued=issued), *extra],
    )


def protected_names(root: Path, expected: str) -> dict:
    """§7.3 rev4 §4: THIS owner's names in protected directories, from its
    OWN journal (intent plan, issued custody records) for ``expected``."""
    from literate_ai.adapters.project_layout_historical_retention import (
        scoped_names,
    )

    root = Path(root)
    journal = journal_path(root, expected)
    if not _exists(journal):
        return {}
    intent = _load_intent(journal, root, expected)
    return scoped_names(root, _own_paths(root, journal, intent["plan"], issued=True))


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
    if not back and effect.get("proof") == "P8":
        _require_proof_current(root, effect, target)
        if _node(target, "file") != effect["node"]:
            _fail("foreign_state", f"{effect['path']} was replaced during the move")


def _membership(directory: Path, gate) -> None:
    """The directory holds exactly this update's held gate (or nothing)."""
    names = sorted(os.listdir(directory))
    expected = [] if gate is None else [gate[0]]
    if names != expected or (
        gate is not None and tuple(_file_node(directory / gate[0])) != gate[1]
    ):
        raise ProjectLayoutPlanError(
            "foreign_state",
            f"{directory.name} gained foreign members during the update: {names}",
        )


def _retire_directory(
    root: Path, journal: Path, effect: dict, namespace, gate=None
) -> None:
    """Retire the emptied CodeGraph directory into the journal by its node.

    Its membership is re-verified at the rename boundary (only this update's
    held writer gate may remain), and again after the move; a foreign entry
    that appeared in between makes the directory move BACK by its node, so
    foreign live state stays in place and the result is a refusal.
    """
    source = root / effect["path"]
    _membership(source, gate)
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
    try:
        _membership(target, gate)
    except ProjectLayoutPlanError:
        with _scope(namespace, target, source):
            publish_directory_between_owned_parents_exclusive(
                target,
                source,
                expected_source=tuple(effect["node"]),
                expected_source_parent=directory_node(target.parent),
                expected_destination_parent=directory_node(source.parent),
            )
        raise


def _require_lock_namespace_exact(root: Path, rows: list[dict]) -> None:
    """At retirement time the lock namespace holds ONLY planned rows: this
    owner never discovers additional moves or deletions."""
    planned = {row["path"] for row in rows}
    base = root / CACHE_LOCK_ROOT
    if not _exists(base) or CACHE_LOCK_ROOT not in planned:
        return
    for current, subdirectories, names in os.walk(base):
        for entry in (*subdirectories, *names):
            relative = (Path(current) / entry).relative_to(root).as_posix()
            if relative not in planned:
                _fail(
                    "foreign_state",
                    f"{relative} appeared in the lock namespace after review; kept",
                )


def _retire_idle_locks(
    root: Path, rows: list[dict], archive: Path, namespace, holds: dict
) -> list:
    """Retire EXACTLY the planned rows into this owner's journal (row 26)."""
    from literate_ai._cache_lock import IdleLockRetirementError, retire_idle_lock

    _require_lock_namespace_exact(root, rows)
    results = []
    for index, row in enumerate(rows):
        path = root / row["path"]
        destination = archive / f"{index:05d}-{path.name}"
        if not _exists(path):
            if not row["on_demand"]:
                _fail("foreign_state", f"{row['path']} vanished after review")
            results.append({"path": row["path"], "state": "absent"})
            continue
        if row["kind"] == "retire-lock":
            if not row["on_demand"] and (
                _file_node(path) != row["node"]
                or _held_security(
                    path, holds[row["path"]][1] if row["path"] in holds else None
                )
                != row["security"]
            ):
                _fail("foreign_state", f"{row['path']} changed after review")
            try:
                with _scope(namespace, path, destination):
                    held = holds.get(row["path"])
                    if held is None:
                        state = retire_idle_lock(path, destination)
                    elif os.name == "nt":
                        # Windows retirement reopens with no sharing; the
                        # preflight handle must close first.
                        held[0].close()
                        state = retire_idle_lock(path, destination)
                    else:
                        # BORROW the lock won in preflight: never released.
                        state = retire_idle_lock(path, destination, held=held[1])
            except IdleLockRetirementError as exc:
                code = "live_state" if exc.state == "live" else "foreign_state"
                raise ProjectLayoutPlanError(code, str(exc)) from exc
        else:
            node = _node(path, "directory")
            if not row["on_demand"] and node != row["node"]:
                _fail("foreign_state", f"{row['path']} was replaced after review")
            if os.listdir(path):
                _fail(
                    "live_state", f"{row['path']} gained lock members; retry when idle"
                )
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
                    f"{row['path']} was replaced during retirement; the substitute "
                    "is preserved",
                ) from exc
            if os.listdir(destination):
                with _scope(namespace, destination, path):
                    publish_directory_between_owned_parents_exclusive(
                        destination,
                        path,
                        expected_source=tuple(node),
                        expected_source_parent=directory_node(archive),
                        expected_destination_parent=directory_node(path.parent),
                    )
                _fail(
                    "live_state", f"{row['path']} gained lock members; retry when idle"
                )
            state = "retired"
        kind = "file" if row["kind"] == "retire-lock" else "directory"
        results.append(
            {
                "path": row["path"],
                "state": state,
                "retained": destination.name,
                "kind": kind,
                "node": _node(destination, kind) if state == "retired" else None,
                # Core-16: the retired ORIGINAL's access control, bound so
                # compensation can refuse a changed node BEFORE moving it back.
                "security": native_security_identity(destination)
                if state == "retired"
                else None,
            }
        )
    return results


# --------------------------------------------------------------------------
# Apply / recover / archive


def _successor_attempt(root: Path, journal: Path, expected: str) -> Path:
    """Compensated PARTIAL resume (int7): an occupied ACTIVE coordinate is
    admitted ONLY as this owner's OWN rolled-back journal for exactly this
    plan (the ONE canonical decoder, ``admit_output_config_residue``: name and
    root node bound to the decoded plan, exact member closure, every issued
    node, the exact rolled-back marker) issued as a successor step of a
    retained compensated envelope that preserved the live completed metadata
    placement; the new journal takes the chain's successor coordinate and the
    earlier evidence is never moved. Anything else keeps the original
    ``recovery_pending`` refusal."""
    from literate_ai.adapters.project_layout_migration import _file
    from literate_ai.adapters.project_layout_rolled_back import next_attempt

    def refuse(message):
        _fail(
            "recovery_pending",
            f"an output/config journal already exists: {message}",
        )

    marker = journal / "rolled-back"
    if not _exists(marker) or _file(marker)[1] != b"output/config rolled back\n":
        refuse("not rolled back")
    base = journal.parent.parent
    prefix = journal.relative_to(base).as_posix()
    if prefix not in admit_output_config_residue(root, base):
        refuse("not decoded as this owner's journal")
    intent = _load_intent(journal, root, expected)
    return next_attempt(
        root, "output/config", expected, journal, intent["journal_node"], refuse
    )


def apply_output_config(
    start: Path,
    expected: str,
    *,
    held: tuple[str, ...] = (),
    declared: tuple[str, ...] = (),
    after_effect=None,
) -> dict[str, Any]:
    """Apply the reviewed owner plan; the composer compensates any failure.

    Requires L1 and L2. ``held`` names root lock coordinates the caller holds
    (retired by their owners after release). ``after_effect`` is a test seam
    (crash and substitution points), called after each completed effect.
    """
    root = Path(start).absolute()
    _require_update_custody(root)
    with _custody(root) as namespace, ExitStack() as locks:
        plan = plan_output_config(root, declared=declared, held=held)
        if plan["plan_identity"] != expected:
            if plan["blockers"]:
                first = plan["blockers"][0]
                _fail(
                    first["code"].removeprefix("project.layout."),
                    f"{first['path']}: {first['reason']} (appeared after review)",
                )
            _fail("plan_stale", "output/config inputs changed after review")
        if not plan["applicable"]:
            _fail("plan_blocked", "the reviewed output/config plan is blocked")
        decode_output_plan(plan, root=root, expected=expected)
        # The journal (intent + custody directories) exists BEFORE any gate,
        # stage or lock coordinate is created, so every node this update
        # creates is owner-issued in it (G8), including on preflight refusal.
        journal = journal_path(root, expected)
        if _exists(journal):
            journal = _successor_attempt(root, journal, expected)
        if _exists(journal):
            _fail("recovery_pending", "an output/config journal already exists")
        parent = journal.parent
        require_safe_directory(parent)
        # §7.3 A5 + rev4 §4 (protecting roots ONLY; a no-op elsewhere).
        _retained_effect(root, journal, plan, (journal,))
        with _scope(namespace, parent / "x", parent / "x"):
            incoming = Path(tempfile.mkdtemp(prefix=".output-config-", dir=parent))
            for name in (_RETIRED, _LOCKS, _CUSTODY, _CREATED):
                (incoming / name).mkdir(mode=0o700)
        intent = {
            "schema": JOURNAL_SCHEMA,
            "project": str(root),
            "plan": plan,
            # The journal ROOT's own native node (a same-parent exclusive
            # publication keeps it), so a replaced journal never decodes.
            "journal_node": list(directory_node(incoming)),
            "retired_node": list(directory_node(incoming / _RETIRED)),
            "locks_node": list(directory_node(incoming / _LOCKS)),
            "custody_node": list(directory_node(incoming / _CUSTODY)),
            "created_node": list(directory_node(incoming / _CREATED)),
        }
        write_migration_file(
            incoming / "intent.json",
            canonical_json_bytes({**intent, "identity": canonical_identity(intent).uri})
            + b"\n",
        )
        for name in (_RETIRED, _LOCKS, _CUSTODY, _CREATED):
            flush_migration_directory(incoming / name)
        flush_migration_directory(incoming)
        _retained_effect(root, journal, plan, (journal,), incoming)
        with _scope(namespace, incoming, journal):
            publish_directory_between_owned_parents_exclusive(
                incoming,
                journal,
                expected_source=directory_node(incoming),
                expected_source_parent=directory_node(parent),
                expected_destination_parent=directory_node(parent),
            )
        flush_migration_directory(parent)
        issuer = _Issuer(root, journal, expected)
        gates = _acquire_gates(locks, root, plan, journal, issuer)
        # Observe again UNDER every owner gate: the closure must be unchanged.
        observed = plan_output_config(
            root,
            declared=declared,
            held=held,
            _own={
                **{key: None for key in gates.own},
                **{key: value[1] for key, value in gates.holds.items()},
            },
        )
        if observed["plan_identity"] != expected:
            _fail(
                "plan_stale", "output/config state changed while its gates were taken"
            )
        retired: list = []
        lock_rows = [
            effect
            for effect in plan["effects"]
            if effect["kind"] in {"retire-lock", "retire-lock-directory"}
        ]
        for effect in plan["effects"]:
            if effect["kind"] == "move":
                _require_source(root, effect)
                _retained_effect(
                    root,
                    journal,
                    plan,
                    (root / effect["path"], root / effect["to"]),
                    issued=True,
                )
                _move(root, effect, namespace)
            elif effect["kind"] == "retire-directory":
                # The directory moves WITH CodeGraph's writer gate still held
                # inside it; the gate is released only afterwards, from its
                # retired location, by identity.
                _retire_directory(
                    root, journal, effect, namespace, gates.codegraph_gate
                )
                if gates.codegraph is not None:
                    gates.codegraph.close()
            else:
                continue
            if after_effect is not None:
                after_effect(effect)
        if lock_rows:
            if list(directory_node(journal / _LOCKS)) != intent["locks_node"]:
                _fail("recovery_conflict", "the lock retirement area was replaced")
            retired = _retire_idle_locks(
                root, lock_rows, journal / _LOCKS, namespace, gates.holds
            )
            write_migration_file(
                journal / "retired-locks.json", canonical_json_bytes(retired) + b"\n"
            )
        write_migration_file(journal / "completed", b"output/config complete\n")
        flush_migration_directory(journal)
    return {
        **plan,
        "writes": True,
        "applied": True,
        "journal": str(journal),
        "retired_locks": retired,
    }


# --------------------------------------------------------------------------
# G8: the ONE canonical decoder of this owner's residue inside ``litai``


def _custody_domain(root: Path, journal: Path, plan: dict) -> dict:
    """The CLOSED owner domain of creatable coordinates for one decoded plan:
    exact relative path -> (owner, kind), plus the stage pattern of THIS
    journal. Nothing outside it is ever admitted, whatever a record says."""
    from literate_ai.cache_directories import cache_root_lock_coordinates

    domain: dict[str, tuple[str, str]] = {}
    effects = plan["effects"]
    for effect in effects:
        if effect.get("owner") != "cache_directories":
            continue
        for path in (effect["path"], effect["to"]):
            (lock,) = cache_root_lock_coordinates(root, root / path, (root / "litai",))
            relative = lock.relative_to(root)
            domain[relative.as_posix()] = ("cache lock gate", "file")
            domain[relative.parent.as_posix()] = ("cache lock gate", "directory")
            domain["litai/" + CACHE_LOCK_ROOT] = ("cache lock gate", "directory")
    if any(effect.get("owner") == "source intelligence" for effect in effects):
        for path in (
            f"{CODEGRAPH_DIRECTORY}/codegraph.lock",
            "codegraph.lock",
            "litai/codegraph.lock",
        ):
            domain[path] = ("codegraph gate", "file")
    return {"exact": domain, "journal": journal.name}


def _in_domain(record: dict, domain: dict) -> bool:
    exact = domain["exact"].get(record["path"])
    if exact is not None:
        return exact == (record["owner"], record["kind"])
    return (
        record["owner"] == "codegraph gate stage"
        and record["kind"] == "file"
        and re.fullmatch(
            r"litai/\.literate/"
            + re.escape(domain["journal"])
            + r"/custody/\.codegraph-gate-[0-9]{1,10}-[0-9a-f]{16}",
            record["path"],
        )
        is not None
    )


def _issued_records(
    directory: Path, root: Path, plan_identity: str, domain: dict
) -> list[dict]:
    """Decode ``created/``: only intent/issued pairs of this plan, each path
    canonical and inside the owner's CLOSED domain (checked BEFORE any I/O on
    the path), content an exact bounded owner value. An intent without an
    issued record grants nothing."""
    from literate_ai.adapters.project_layout_migration import _file
    from literate_ai.contracts.paths import canonical_relative_posix_path

    names = sorted(charged_listdir(directory))
    if len(names) > 2 * _MAX_CUSTODY_RECORDS:
        _fail("recovery_conflict", "output/config custody records exceed the bound")
    sequences: dict[int, set[str]] = {}
    for name in names:
        match = _RECORD_NAME.fullmatch(name)
        if match is None:
            _fail("recovery_conflict", f"unknown output/config custody record {name}")
        sequences.setdefault(int(match[1]), set()).add(match[2])
    records = []
    common = ("schema", "project", "plan_identity", "sequence", "owner", "kind")
    for sequence in sorted(sequences):
        kinds = sequences[sequence]
        if "intent" not in kinds:
            _fail("recovery_conflict", "an issued custody record has no intent")
        intent = json.loads(_file(directory / f"{sequence:05d}.intent.json")[1])
        if "issued" not in kinds:
            continue  # created-or-not unknown: never grants admission
        value = json.loads(_file(directory / f"{sequence:05d}.issued.json")[1])
        if (
            type(value) is not dict
            or type(intent) is not dict
            or set(value) != {*common, "path", "node", "content", "security"}
            or set(intent) != {*common, "path"}
            or any(value[key] != intent[key] for key in (*common, "path"))
            or value["schema"] != CUSTODY_SCHEMA
            or value["project"] != str(root)
            or value["plan_identity"] != plan_identity
            or value["sequence"] != sequence
            or value["kind"] not in {"file", "directory"}
            or type(value["path"]) is not str
        ):
            _fail("recovery_conflict", "output/config custody record is invalid")
        try:
            canonical_relative_posix_path(value["path"], label="custody path")
        except (TypeError, ValueError) as exc:
            raise ProjectLayoutPlanError(
                "recovery_conflict", "custody path is not canonical"
            ) from exc
        if not _in_domain(value, domain):
            _fail(
                "recovery_conflict",
                f"custody record outside the owner's creation domain: {value['path']}",
            )
        _vector(value["node"])
        _security(value["security"])
        if value["kind"] == "file":
            content = value["content"]
            if type(content) is not str or len(content) > 2 * _MAX_CUSTODY_BYTES:
                _fail("recovery_conflict", "invalid custody content")
            raw = bytes.fromhex(content)
            lock = value["owner"] == "cache lock gate"
            if (lock and raw not in (b"", b"\0")) or (
                not lock and _PID.fullmatch(raw) is None
            ):
                _fail("recovery_conflict", "custody content is not the owner's value")
        elif value["content"] is not None:
            _fail("recovery_conflict", "a directory record holds content")
        records.append(value)
    return records


def _read_bounded_file(path: Path) -> bytes:
    charge_access(path)
    node = path.lstat()
    if (
        stat_is_link_or_reparse(node)
        or not stat.S_ISREG(node.st_mode)
        or node.st_nlink != 1
        or node.st_size > _MAX_CUSTODY_BYTES
    ):
        _fail("foreign_state", f"{path.name} is not a bounded direct file")
    descriptor = os.open(
        path, os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    )
    try:
        value = os.read(descriptor, _MAX_CUSTODY_BYTES + 1)
        after = os.fstat(descriptor)
    finally:
        os.close(descriptor)
    if (after.st_dev, after.st_ino) != (node.st_dev, node.st_ino) or len(
        value
    ) != node.st_size:
        _fail("foreign_state", f"{path.name} changed while read")
    return value


def _require_issued(path: Path, record: dict) -> None:
    """The present node IS the issued one: native, FULL bytes and security."""
    if _node(path, record["kind"]) != record["node"]:
        _fail("foreign_state", f"{path.name} is not the owner-issued node")
    if record["kind"] == "file" and _read_bounded_file(path).hex() != record["content"]:
        _fail("foreign_state", f"{path.name} bytes differ from the issued custody")
    if native_security_identity(path) != record["security"]:
        _fail("foreign_state", f"{path.name} access control differs from custody")


def admit_output_config_residue(root: Path, base: Path) -> set[str]:
    """Names (relative to ``base``, the placed ``litai`` directory or the
    metadata journal's ``future``) the metadata rollback may carry as THIS
    owner's residue (G8).

    Only exact, decoded, owner-issued custody admits: each output/config
    journal must decode canonically (plan identity recomputed, name and ROOT
    native node bound to it) with exact member closure; every file in its
    custody and retirement areas must be an issued node at its issued place
    with its full bytes and security; every created lock coordinate outside
    the journal must be inside the owner's closed domain and be the issued
    node. Anything unissued, replaced, foreign, escaping or unknown is NOT
    admitted (the caller then refuses with it still in place). No journal
    grants nothing.
    """
    from literate_ai.adapters.project_layout_migration import _file

    root, base = Path(root), Path(base)
    literate = base / ".literate"
    admitted: set[str] = set()
    if not _exists(literate):
        return admitted
    from literate_ai.adapters.project_layout_historical_scope import (
        retained_excluded,
    )
    from literate_ai.adapters.project_layout_rolled_back import chain

    for journal in sorted(literate / name for name in charged_listdir(literate)):
        canonical = journal.name.split(_CHAIN_INFIX, 1)[0]
        if not _JOURNAL_NAME.fullmatch(canonical):
            continue
        if retained_excluded(journal):
            continue  # A4 (§7.3): exactly a protecting U's Q row
        if canonical != journal.name and journal not in chain(literate, canonical):
            # int7: a sibling off its plan's attempt chain is never admitted.
            _fail("recovery_conflict", "output/config journal is off its chain")
        try:
            raw = json.loads(_file(journal / "intent.json")[1])
            identity = raw["plan"]["plan_identity"]
        except (KeyError, TypeError, ValueError) as exc:
            raise ProjectLayoutPlanError(
                "recovery_conflict", "output/config journal intent is invalid"
            ) from exc
        if type(identity) is not str or canonical != _canonical_name(identity):
            _fail("recovery_conflict", "output/config journal name binds another plan")
        intent = _load_intent(journal, root, identity)
        if _node(journal, "directory") != intent["journal_node"]:
            _fail("recovery_conflict", "the output/config journal was replaced")
        names = set(charged_listdir(journal))
        required = {"intent.json", _RETIRED, _LOCKS, _CUSTODY, _CREATED}
        if not required <= names <= _JOURNAL_MEMBERS:
            _fail("recovery_conflict", "output/config journal membership differs")
        for name, key in (
            (_RETIRED, "retired_node"),
            (_LOCKS, "locks_node"),
            (_CUSTODY, "custody_node"),
            (_CREATED, "created_node"),
        ):
            if _node(journal / name, "directory") != intent[key]:
                _fail("recovery_conflict", f"output/config {name} area was replaced")
        domain = _custody_domain(root, journal, intent["plan"])
        records = _issued_records(journal / _CREATED, root, identity, domain)
        by_node = {
            tuple(record["node"]): record
            for record in records
            if record["kind"] == "file"
        }
        retired_rows = []
        if _exists(journal / "retired-locks.json"):
            retired_rows = json.loads(_file(journal / "retired-locks.json")[1])
            if type(retired_rows) is not list or len(retired_rows) > (
                2 * _MAX_LOCK_ENTRIES
            ):
                _fail("recovery_conflict", "invalid retired lock record")

        def issued_at(path: Path, allowed, by_node=by_node) -> None:
            charge_access(path)
            node = path.lstat()
            record = by_node.get((node.st_dev, node.st_ino, node.st_mode))
            if record is None or not allowed(record):
                _fail("foreign_state", f"{path.name} has no owner-issued custody here")
            _require_issued(path, record)

        custody = sorted(charged_listdir(journal / _CUSTODY))
        if len(custody) > _MAX_CUSTODY_RECORDS:
            _fail("recovery_conflict", "custody area exceeds its bound")
        for member in custody:
            path = journal / _CUSTODY / member
            relative = path.relative_to(base).as_posix()
            issued_at(
                path,
                lambda record, relative=relative: (
                    record["owner"] == "codegraph gate stage"
                    and record["path"] == "litai/" + relative
                ),
            )
        rows = {
            row.get("retained"): row
            for row in retired_rows
            if type(row) is dict and row.get("state") == "retired"
        }
        locks = sorted(charged_listdir(journal / _LOCKS))
        if len(locks) > 2 * _MAX_LOCK_ENTRIES:
            _fail("recovery_conflict", "retired lock area exceeds its bound")
        for member in locks:
            path = journal / _LOCKS / member
            row = rows.get(member)
            if row is None:  # a released CodeGraph gate, named by its node
                issued_at(
                    path,
                    lambda record, member=member: (
                        record["owner"] in {"codegraph gate", "codegraph gate stage"}
                        and member == f"codegraph-gate-{record['node'][1]}.lock"
                    ),
                )
                continue
            if row.get("kind") not in {"file", "directory"}:
                _fail("recovery_conflict", "invalid retired lock row")
            if _node(path, row["kind"]) != _vector(row.get("node")):
                _fail("foreign_state", f"retired lock {member} was replaced")
            if row["kind"] == "directory" and charged_listdir(path):
                _fail(
                    "foreign_state", f"retired lock directory {member} gained members"
                )
            if row["kind"] == "file" and _read_bounded_file(path) not in (b"", b"\0"):
                _fail("foreign_state", f"retired lock {member} holds foreign data")
        retire = [
            effect
            for effect in intent["plan"]["effects"]
            if effect["kind"] == "retire-directory"
        ]
        for member in sorted(charged_listdir(journal / _RETIRED)):
            path = journal / _RETIRED / member
            if not retire or member != CODEGRAPH_DIRECTORY:
                _fail("foreign_state", f"unexpected retired member {member}")
            if _node(path, "directory") != retire[0]["node"]:
                _fail("foreign_state", "the retired CodeGraph directory was replaced")
            for inner in sorted(charged_listdir(path)):
                issued_at(
                    path / inner,
                    lambda record, inner=inner: (
                        record["owner"] == "codegraph gate"
                        and inner == CODEGRAPH_WRITER_LOCK_NAME
                    ),
                )
        charge_access(journal)
        for current, directories, files in os.walk(journal):
            for name in (*directories, *files):
                # Top-down: each entry is charged before ``os.walk`` lists a
                # directory entry's own members (its next step).
                charge_access(Path(current) / name)
                admitted.add((Path(current) / name).relative_to(base).as_posix())
        admitted.add(journal.relative_to(base).as_posix())
        # Created coordinates OUTSIDE the journal and inside ``base``: only
        # domain paths (already canonical, checked before this I/O).
        for record in records:
            if not record["path"].startswith("litai/") or record["path"].startswith(
                f"litai/.literate/{journal.name}/"
            ):
                continue
            relative = record["path"][len("litai/") :]
            path = base / relative
            require_safe_directory(path.parent, allow_missing=True)
            if not _exists(path):
                continue
            _require_issued(path, record)
            admitted.add(relative)
    return admitted


def applied_output_config(root: Path, expected: str) -> bool:
    return _exists(journal_path(Path(root).absolute(), expected))


def _restore_retired_locks(
    root: Path, journal: Path, intent: dict, namespace
) -> list[str]:
    """Move every idle lock node this owner retired BACK to its coordinate.

    Core-16 (compensation census): the retirement moved ORIGINAL nodes (a
    pre-existing ``.literate/repository-lineage.lock`` among them) into this
    journal; leaving them there made the later metadata rollback create a
    REPLACEMENT node at the old coordinate. Compensation is now the exact
    inverse: each ``retired`` row of ``retired-locks.json`` (the node recorded
    at retirement) moves back with the exclusive no-replace movers, in reverse
    retirement order (directories before the files inside them), and must be
    that node at its coordinate afterwards with unchanged access control.

    Idempotent across a crash: a row whose node is already at its coordinate
    is done. A coordinate occupied by another node, a retired node that was
    replaced, or retired members without their record refuse typed; nothing
    is overwritten, deleted or adopted.
    """
    locks = journal / _LOCKS
    record = journal / "retired-locks.json"
    if not _exists(record):
        unrecorded = [
            name
            for name in (os.listdir(locks) if _exists(locks) else ())
            if not name.startswith("codegraph-gate-")
        ]
        if unrecorded:
            _fail(
                "recovery_conflict",
                "retired idle locks have no retirement record; their original "
                "nodes cannot be restored: " + ", ".join(sorted(unrecorded)),
            )
        return []
    if list(directory_node(locks)) != intent["locks_node"]:
        _fail("recovery_conflict", "the lock retirement area was replaced")
    from literate_ai.adapters.project_layout_migration import _file

    try:
        rows = json.loads(_file(record)[1])  # the residue decoder's reader
    except ValueError as exc:
        raise ProjectLayoutPlanError(
            "recovery_conflict", "invalid retired lock record"
        ) from exc
    if type(rows) is not list or len(rows) > 2 * _MAX_LOCK_ENTRIES:
        _fail("recovery_conflict", "invalid retired lock record")
    planned = {
        effect["path"]: effect
        for effect in intent["plan"]["effects"]
        if effect["kind"] in {"retire-lock", "retire-lock-directory"}
    }
    restored = []
    for row in reversed(rows):
        if type(row) is not dict or row.get("state") != "retired":
            continue
        path, kind, name = row.get("path"), row.get("kind"), row.get("retained")
        if (
            path not in planned
            or kind not in {"file", "directory"}
            or type(name) is not str
            or "/" in name
            or name in {"", ".", ".."}
        ):
            _fail("recovery_conflict", "invalid retired lock row")
        node = _vector(row.get("node"))
        retained, live = locks / name, root / path
        # The ORIGINAL bound access control: recorded at retirement and, when
        # the reviewed plan bound one, the plan's. Required on EVERY path,
        # including the already-restored one (Codex restored-ACL counter).
        bound = [row["security"]] if row.get("security") is not None else []
        if "security" in planned[path]:
            bound.append(planned[path]["security"])
        if _exists(live):
            if _node(live, kind) == node and not _exists(retained):
                # Restored before a crash: the same node must still carry the
                # bound security, else refuse and preserve it as it is.
                if any(native_security_identity(live) != value for value in bound):
                    _fail(
                        "foreign_state",
                        f"the restored original of {path} changed access "
                        "control; it is preserved as found",
                    )
                continue
            _fail(
                "recovery_conflict",
                f"{path} is occupied; its retired original node is kept in "
                "the output/config journal",
            )
        if not _exists(retained) or _node(retained, kind) != node:
            _fail(
                "foreign_state",
                f"the retired original of {path} was replaced or removed",
            )
        # BEFORE the move: the retired node's access control must still be
        # the bound one (recorded at retirement; the reviewed plan's too when
        # it bound one). A mismatch refuses with the node left where it is.
        security = native_security_identity(retained)
        if any(security != value for value in bound):
            _fail(
                "foreign_state",
                f"the retired original of {path} changed access control; it "
                "stays in the output/config journal",
            )
        require_safe_directory(live.parent)
        mover = (
            publish_directory_between_owned_parents_exclusive
            if kind == "directory"
            else move_file_between_owned_parents_exclusive
        )
        with _scope(namespace, retained, live):
            mover(
                retained,
                live,
                expected_source=tuple(node),
                expected_source_parent=directory_node(locks),
                expected_destination_parent=directory_node(live.parent),
            )
        flush_migration_directory(locks)
        flush_migration_directory(live.parent)
        if _node(live, kind) != node or native_security_identity(live) != security:
            _fail("foreign_state", f"{path} changed while it was restored")
        restored.append(path)
    return restored


def recover_output_config(start: Path, expected: str) -> dict[str, Any]:
    """Move every still-owned node back by native identity (requires L1/L2).

    Idempotent across a crash during recovery: each node is checked at its
    source and target coordinates. A node at neither coordinate is no longer
    this owner's (a foreign change); it is preserved and reported (row 27).
    """
    root = Path(start).absolute()
    _require_update_custody(root)
    journal = journal_path(root, expected)
    if not _exists(journal):
        _fail("recovery_unavailable", "no output/config journal is retained")
    intent = _load_intent(journal, root, expected)
    if list(directory_node(journal / _RETIRED)) != intent["retired_node"]:
        _fail("recovery_conflict", "the output/config retirement area was replaced")
    restored, foreign = [], []
    with _custody(root) as namespace:
        # The idle-lock retirement ran LAST in apply, so it is reversed FIRST:
        # each retired node goes back to its original coordinate (core-16,
        # compensation census; amends design §7.1's "not reversed" row).
        restored.extend(_restore_retired_locks(root, journal, intent, namespace))
        for effect in reversed(intent["plan"]["effects"]):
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
                continue  # idle locks were restored above (_restore_retired_locks)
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
                foreign.append(effect["path"])
                continue
            if at_target:
                if _exists(source):
                    _fail("recovery_conflict", f"{effect['path']} is occupied")
                _retained_effect(
                    root, journal, intent["plan"], (target, source), issued=True
                )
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
    from literate_ai.adapters.project_layout_migration import (
        _history_directory,
        layout_coordination,
    )
    from literate_ai.adapters.project_layout_update_envelope import (
        require_committed_step_anywhere,
    )

    root = Path(root).absolute()
    _require_update_custody(root)
    require_committed_step_anywhere(layout_coordination(root), root, OWNER, expected)
    live, target = journal_path(root, expected), history_path(root, expected)
    at_live, at_history = _exists(live), _exists(target)
    if at_live == at_history:
        _fail(
            "recovery_conflict",
            "the output/config journal must occupy exactly one coordinate",
        )
    journal = live if at_live else target
    _load_intent(journal, root, expected)
    if not _exists(journal / "completed") or _exists(journal / "rolled-back"):
        _fail("recovery_conflict", "only a completed output/config journal is archived")
    if at_live:
        with _custody(root) as namespace:
            _history_directory(root)
            with _scope(namespace, live, target):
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
                root,
                declared=tuple(decisions.get("declare_application", ())),
                held=_held_root_coordination(root),
            )
            return StepPlan(
                self.name,
                plan["plan_identity"],
                tuple(plan["effects"]),
                plan["applicable"],
                tuple(plan["blockers"]),
                plan,
                pending_qualification=tuple(plan["pending_qualification"]),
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

        def protected_names(self, root: Path, plan_identity: str) -> dict:
            return protected_names(Path(root), plan_identity)

        def archived_names(self, root: Path, plan_identity: str) -> dict:
            """§7.3 item 5: the name THIS owner's archival moves out of the
            protected ``litai/.literate`` (its completed journal, into
            history); never in V's recorded members."""
            return {"litai/.literate": [journal_path(Path(root), plan_identity).name]}

        def compensate(self, root: Path, plan_identity: str) -> dict:
            return recover_output_config(root, plan_identity)

        def archive(self, root: Path, plan_identity: str) -> dict:
            return archive_output_config(root, plan_identity)

    return OutputConfigStep()


__all__ = [
    "CACHE_LOCK_ROOT",
    "CACHE_ROOTS",
    "IDLE_LOCK_FILES",
    "OWNER",
    "applied_output_config",
    "apply_output_config",
    "archive_output_config",
    "admit_output_config_residue",
    "decode_output_plan",
    "history_path",
    "journal_path",
    "output_config_step",
    "plan_output_config",
    "recover_output_config",
]

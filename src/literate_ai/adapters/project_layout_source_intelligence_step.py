"""REQUIRED source intelligence inside one reviewed ``litai update`` (C2).

PROJECT-LAYOUT-001 C2 (BATCH-PLAN "CONTENT->CORE C2 SPEC rev2"). The
source-intelligence owner step is registered after content in
``project_layout_update.default_steps()``. Only a project whose
PROJECT-MAINTENANCE source-intelligence mode is ``required`` gets an effect;
``none``/``off`` and ``preferred`` plan the canonical no-op (their behaviour,
including content's ``preferred`` pending renewal row, is unchanged).

Plan (read-only; runs only the provider's ``--version``):

- the planned policy is the metadata owner's contained manifest mapping of the
  live policy (``_contained_output_requirements``: the CodeGraph artifact moves
  to ``litai/codegraph.db``);
- the provider must be constructible for the contained coordinate and
  available; any refusal is a typed blocker carrying the provider's EXACT code
  (``project.source_intelligence_command_unavailable``,
  ``..._version_unsupported``, ``..._provider_unsupported``, ...);
- ONE bound effect row ``{kind: "source-index", path: "litai/codegraph.db",
  before: <pre-image bytes identity and mode, or null>, sidecars absent,
  after: null (apply-produced), operation, provider identity, policy}``. The
  pre-image is the database the output/config owner's bound row moves to
  ``litai/codegraph.db`` (or one already there).

Apply (inside the composer's envelope, L1 and L2-contained held):

1. the owner's native re-plan must equal the bound row and identity exactly
   (``closure_changed`` otherwise, before any write);
2. the journal ``litai/.literate/source-index-<digest>/`` is created
   exclusively with its intent;
3. CodeGraph's OWN writer gate (``litai/codegraph.lock``, declared L6, after
   L2; no cache lifecycle lock) is held through publication and the check;
4. the provider builds the index in a SHADOW project under the journal's own
   ``stage/`` (``build_staged``): never at the live root, never in ``obj_dir``;
   the live pre-image, sidecars, manifest, custody and source inventory are
   re-proved at every boundary;
5. publication is journaled: the pre-image node is moved no-replace into
   ``pre-image/`` (exact original inode), then the sealed staged database is
   moved no-replace to ``litai/codegraph.db``; each move is recorded before and
   after;
6. the REQUIRED maintenance check (``check``, non-strict) runs after
   publication with BORROWED inspection staging under the journal's
   ``inspect/`` parent (the composer's live L2; no L6 cache lock, no obj_dir).

Compensation (reverse order, first because the step is last) moves the
published node, by its recorded node, into ``rolled-back/`` and the pre-image
node back to ``litai/codegraph.db`` (exact inode, bytes and mode). A replaced
or removed node is foreign: refused, preserved, reported. Nothing is unlinked
except this owner's own build staging inside its own journal.
``admit_source_index_residue`` is the canonical decoder the metadata rollback
uses to carry the rolled-back journal as this owner's residue.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import weakref
from collections.abc import Callable
from contextlib import ExitStack, contextmanager
from pathlib import Path
from typing import Any

from literate_ai._filesystem import stat_is_link_or_reparse
from literate_ai.adapters.project_layout_planning import ProjectLayoutPlanError
from literate_ai.contracts import canonical_json_bytes
from literate_ai.contracts.identity import canonical_identity

OWNER = "source intelligence"
EFFECT_KIND = "source-index"
TARGET = "litai/codegraph.db"
SIDECARS = ("litai/codegraph.db-wal", "litai/codegraph.db-shm")
SCHEMA = "literate-ai/project-layout-source-index-journal@1"
_PREFIX = "source-index-"
_AREAS = ("gates", "gates-retired", "stage", "inspect", "pre-image", "rolled-back")
_RECORDS = (
    "gate.json",
    "staged.json",
    "retire-intent.json",
    "retired.json",
    "publish-intent.json",
    "published.json",
    "applied.json",
    "rolled-back.json",
    "completed.json",
)
# The RETIRED prototype's shadow records (ADR 0082: no shadow project, no
# host scratch). The production owner never issues them, so they carry NO
# authority: their presence refuses admission and nothing under a named node
# is waived (Codex counter codex-c2-retired-shadow-residue-decoder-counter).
_RETIRED_RECORDS = ("build-shadow.json", "check-shadow.json")
_MAX_RECORD = 64 * 1024
_MAX_DATABASE = 1024 * 1024 * 1024  # project_source_index's snapshot bound
_RECOVERY_SECONDS = 120.0
_DATABASE = "codegraph.db"


def _fail(suffix: str, message: str):
    raise ProjectLayoutPlanError(suffix, message)


def _sha(content: bytes) -> str:
    return "sha256:" + hashlib.sha256(content).hexdigest()


def _digest(identity: str) -> str:
    if type(identity) is not str or not identity:
        _fail("recovery_conflict", "source-index journal identity must be text")
    return hashlib.sha256(identity.encode()).hexdigest()[:24]


def journal_name(identity: str) -> str:
    return _PREFIX + _digest(identity)


def _journal_in(literate: Path, identity: str) -> Path:
    """The ONE journal ``source-index-<digest>-<token>`` (the core held
    stage's unpredictable suffix) for ``identity`` under ``literate``; the
    absent coordinate when there is none; two refuse."""
    prefix = journal_name(identity) + "-"
    try:
        names = [
            name
            for name in os.listdir(literate)
            if name.startswith(prefix)
            and re.fullmatch(r"[0-9a-f]{32}", name[len(prefix) :])
        ]
    except FileNotFoundError:
        names = []
    if len(names) > 1:
        _fail("recovery_conflict", "two source-index journals for one plan")
    return literate / (names[0] if names else prefix + "absent")


def journal_path(root: Path, identity: str) -> Path:
    return _journal_in(Path(root) / "litai" / ".literate", identity)


def _file_node(path: Path) -> tuple[int, int, int]:
    value = path.lstat()
    if stat_is_link_or_reparse(value) or not stat.S_ISREG(value.st_mode):
        _fail("foreign_state", f"not a direct regular file: {path}")
    return value.st_dev, value.st_ino, value.st_mode


def _dir_node(path: Path) -> list[int]:
    value = path.lstat()
    if stat_is_link_or_reparse(value) or not stat.S_ISDIR(value.st_mode):
        _fail("foreign_state", f"not a direct directory: {path}")
    return [value.st_dev, value.st_ino]


def _read_file(
    path: Path,
    deadline,
    *,
    limit: int = _MAX_DATABASE,
    failure: str = "foreign_state",
    expected: tuple | None = None,
) -> bytes:
    """EVERY step read (applied, pre-image, published, record) is the finite
    reader (Codex counter codex-c2-step-preimage-budget-and-fifo-counter):
    the caller's budget is checked BEFORE the open (an expired budget never
    opens), the open is O_NONBLOCK|O_NOFOLLOW (a FIFO swapped in refuses, it
    never blocks), the read is bounded by the OBSERVED size and by ``limit``
    (checked before any byte is read), each chunk is charged, and a growth
    probe plus a closing identity check must hold. Expiry stays the typed
    ``command_timeout``; any other refusal is ``failure``."""
    from literate_ai import project_source_index as psi
    from literate_ai.source_intelligence_broker import DEADLINE_EXPIRED

    if deadline is None:
        raise TypeError("a source-index step read requires its operation's budget")
    try:
        return psi.read_finite(
            path,
            limit=limit,
            code="project.source_intelligence_database_changed",
            deadline=deadline,
            expected=expected,
        )
    except psi.ProjectSourceIntelligenceError as exc:
        if exc.code == DEADLINE_EXPIRED:
            raise
        raise ProjectLayoutPlanError(
            failure, f"{exc.code}: {exc.message}: {path}"
        ) from exc


def _recovery_budget():
    """Recovery, archive and residue admission run OUTSIDE any apply
    interval (often after it expired or died): each such operation gets its
    OWN fresh finite budget, never a reused, possibly expired apply budget."""
    from literate_ai.source_intelligence_broker import Deadline

    return Deadline(_RECOVERY_SECONDS)


def _flush(directory: Path) -> None:
    if os.name == "nt":  # pragma: no cover - directory fsync is POSIX
        return
    descriptor = os.open(directory, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def _write_record(path: Path, value: dict, *, journal_node=None) -> None:
    """One exclusive, durable record (never replaced). Inside the held
    journal (apply) it is created by core's ``write_migration_file``
    RELATIVE TO the held journal/area descriptor; outside it (recovery,
    archive) ``journal_node`` is required and the record is created relative
    to the journal directory opened no-follow and bound to that node."""
    from literate_ai.adapters.project_layout_filesystem import write_migration_file

    data = canonical_json_bytes(value)
    if journal_node is None:
        write_migration_file(path, data, 0o600)
        return
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    directory = os.open(path.parent, flags)
    try:
        opened = os.fstat(directory)
        if [opened.st_dev, opened.st_ino] != list(journal_node[:2]):
            _fail(
                "foreign_state", f"the source-index journal was replaced: {path.parent}"
            )
        descriptor = os.open(
            path.name,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0),
            0o600,
            dir_fd=directory,
        )
        try:
            os.write(descriptor, data)
            os.fsync(descriptor)
        finally:
            os.close(descriptor)
        os.fsync(directory)
    finally:
        os.close(directory)


def _read_record(path: Path, deadline) -> dict:
    # The 64 KiB bound is enforced on the OBSERVED size BEFORE any byte is
    # read (no unbounded read first).
    data = _read_file(path, deadline, limit=_MAX_RECORD, failure="recovery_conflict")
    if len(data) > _MAX_RECORD:
        _fail("recovery_conflict", f"oversized source-index record: {path.name}")
    try:
        value = json.loads(data)
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise ProjectLayoutPlanError(
            "recovery_conflict", f"undecodable source-index record: {path.name}"
        ) from exc
    if type(value) is not dict or canonical_json_bytes(value) != data:
        _fail("recovery_conflict", f"non-canonical source-index record: {path.name}")
    return value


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
            "the source-intelligence owner requires the live layout lease and "
            "lifecycle owner of this project",
        ) from exc


# --------------------------------------------------------------------------
# Plan


def _maintenance_mode(policy):
    from literate_ai.contracts.projects import SourceIntelligenceStage

    return policy.mode_for(SourceIntelligenceStage.PROJECT_MAINTENANCE)


def _required(policy) -> bool:
    from literate_ai.contracts.projects import SourceIntelligenceMode

    return policy.provider_id != "none" and (
        _maintenance_mode(policy) is SourceIntelligenceMode.REQUIRED
    )


def _noop(StepPlan):
    identity = canonical_identity({"owner": OWNER, "effects": []}).uri
    return StepPlan(OWNER, identity, (), True)


def _image(path: Path, deadline) -> dict | None:
    if not os.path.lexists(path):
        return None
    value = path.lstat()
    if stat_is_link_or_reparse(value) or not stat.S_ISREG(value.st_mode):
        _fail("foreign_state", f"not a direct regular file: {path}")
    # Bound to the OBSERVED node and size: a swap after the lstat (another
    # inode, a FIFO, growth) refuses typed and never blocks.
    content = _read_file(
        path, deadline, expected=(value.st_dev, value.st_ino, value.st_size)
    )
    return {"identity": _sha(content), "mode": stat.S_IMODE(value.st_mode)}


def _provider(policy):
    """The contained provider (construction refuses unsupported providers,
    coordinates and version floors with their exact codes) and its live
    identity. Returns (provider, runtime_version, executable_identity)."""
    from literate_ai.project_source_index import (
        CodeGraphProjectSourceIntelligence,
        ProjectSourceIntelligenceError,
    )

    if policy.provider_id != "codegraph-cli":
        raise ProjectSourceIntelligenceError(
            "project.source_intelligence_provider_unsupported",
            "required project source-intelligence provider is unsupported",
        )
    provider = CodeGraphProjectSourceIntelligence(policy)
    return provider


def _effect(policy, before: dict | None, runtime: str, executable: str) -> dict:
    from literate_ai.project_source_index import source_intelligence_policy_identity

    return {
        "kind": EFFECT_KIND,
        "path": TARGET,
        "owner": OWNER,
        "operation": "sync" if before is not None else "init",
        "before": before,
        "sidecars": {name: None for name in SIDECARS},
        "after": None,
        "provider": {
            "provider_id": policy.provider_id,
            "command": policy.command,
            "minimum_version": policy.minimum_version,
            "runtime_version": runtime,
            "executable_identity": executable,
        },
        "policy": source_intelligence_policy_identity(policy),
    }


def _identity(effect: dict) -> str:
    return canonical_identity({"owner": OWNER, "effects": [effect]}).uri


def _blocked(StepPlan, code: str, message: str):
    rows = (
        {
            "code": code,
            "path": TARGET,
            "owner": OWNER,
            "owners": [OWNER],
            "reason": message,
        },
    )
    identity = canonical_identity({"owner": OWNER, "blockers": list(rows)}).uri
    return StepPlan(OWNER, identity, (), False, rows)


def _predicted_pre_image(root: Path, planned, deadline) -> dict | None:
    """The database the earlier owners leave at ``litai/codegraph.db``: the
    source of a bound ``move`` row to it (the output/config owner), else a
    database already there, else absent."""
    sources = [
        effect["path"]
        for item in planned
        for effect in item.effects
        if type(effect) is dict
        and effect.get("kind") == "move"
        and effect.get("to") == TARGET
        and type(effect.get("path")) is str
    ]
    if len(sources) > 1:
        _fail("ownership_ambiguous", "two owners move a database to litai/codegraph.db")
    if sources:
        return _image(root / sources[0], deadline)
    return _image(root / TARGET, deadline)


def _sidecars_present(root: Path, planned=()) -> list[str]:
    moved = {
        effect.get("to")
        for item in planned
        for effect in item.effects
        if type(effect) is dict and effect.get("kind") == "move"
    }
    return [name for name in SIDECARS if name in moved or os.path.lexists(root / name)]


def plan_source_intelligence(root: Path, planned, StepPlan):
    from literate_ai.adapters.project_layout_migration import (
        _contained_output_requirements,
    )
    from literate_ai.project_source_index import ProjectSourceIntelligenceError
    from literate_ai.projects import ProjectConfigurationStore, ProjectError

    root = Path(root)
    try:
        definition = ProjectConfigurationStore(root).read().definition
    except ProjectError as exc:
        return _blocked(StepPlan, exc.code, exc.message)
    policy = _contained_output_requirements(definition).source_intelligence
    if not _required(policy):
        return _noop(StepPlan)
    try:
        provider = _provider(policy)
        # Case A is identity-only: the reviewed case C binding (no execution),
        # bounded by the PLANNING operation's own budget.
        from literate_ai.source_intelligence_broker import (
            Deadline,
            require_qualified_profile,
        )

        # An implemented but UNQUALIFIED architecture profile blocks the plan
        # typed (no binding, no execution).
        require_qualified_profile()
        # Planning's OWN budget (read-only, outside any apply interval): the
        # same object bounds the binding and the predicted pre-image read.
        planning = Deadline(provider.engine.timeout_seconds)
        binding = provider.engine.provider_binding(planning)
        runtime = provider._validated_version(binding.version)
        executable = binding.identity
        before = _predicted_pre_image(root, planned, planning)
    except ProjectSourceIntelligenceError as exc:
        return _blocked(StepPlan, exc.code, exc.message)
    except ProjectLayoutPlanError as exc:
        return _blocked(StepPlan, exc.code, exc.message)
    live = _sidecars_present(root, planned)
    if live:
        return _blocked(
            StepPlan,
            "project.layout.live_state",
            "a CodeGraph writer may be live (SQLite sidecar present): "
            + ", ".join(live),
        )
    effect = _effect(policy, before, runtime, executable)
    return StepPlan(OWNER, _identity(effect), (effect,), True)


def source_intelligence_requirements(delegation, selected, planned) -> list[dict]:
    """Composer check (data, never a name): every REQUIRED policy a validator
    or gate CLAIMED during planning must be bound by exactly one reviewed
    ``source-index`` row of the registered owner step, with the same policy
    identity. If the owner step itself refused (its exact provider code),
    that refusal stands alone."""
    if delegation is None or not delegation.claims:
        return []
    owners = [
        item
        for step, item in zip(selected, planned, strict=False)
        if _registered_owner(step)
    ]
    if any(not item.applicable for item in owners):
        return []
    bound = {
        effect.get("policy")
        for item in owners
        for effect in item.effects
        if type(effect) is dict and effect.get("kind") == EFFECT_KIND
    }
    if len(bound) == 1 and set(delegation.claims) <= bound:
        return []
    return [
        {
            "code": "project.layout.source_intelligence_unbound",
            "path": TARGET,
            "owner": OWNER,
            "owners": [OWNER],
            "reason": (
                "the required source-intelligence policy read by the update's "
                "validators is not bound by the source-intelligence owner "
                "step's reviewed effect"
            ),
        }
    ]


_ISSUED_STEPS: weakref.WeakSet = weakref.WeakSet()


def _registered_owner(step) -> bool:
    """An owner step object THIS module's factory issued (registry by object
    identity; a duck-typed capability or a constructed object never
    qualifies)."""
    return step in _ISSUED_STEPS


def verify_delegation_custody(*custody):
    """The delegation issuer's verifier: ``(planning,)`` or ``(issued,
    bound_plan)`` composer custody -> ``(root, binding, owner_plan_identity)``
    derived from it; anything else refuses typed."""
    from literate_ai.adapters.project_layout_update import (
        issued_update_plan_root,
        require_issued_update_plan,
        require_live_planning,
    )

    if len(custody) == 1:
        planning = require_live_planning(custody[0])
        if not planning.selected or not _registered_owner(planning.selected[-1]):
            _fail("issuer_custody_invalid", "no registered source-intelligence owner")
        return planning.root.resolve(strict=True), None, None
    if len(custody) != 2:
        _fail("issuer_custody_invalid", "unrecognised delegation custody")
    issued, bound_plan = custody
    issued = require_issued_update_plan(issued)
    positions = [i for i, item in enumerate(issued.planned) if item is bound_plan]
    if len(positions) != 1:
        _fail("issuer_custody_invalid", "the bound step plan is not in the issued plan")
    (index,) = positions
    step = issued.selected[index]
    rows = [
        effect
        for item in issued.planned
        for effect in item.effects
        if type(effect) is dict and effect.get("kind") == EFFECT_KIND
    ]
    if (
        index != len(issued.selected) - 1
        or not _registered_owner(step)
        or step.name != OWNER
        or bound_plan.owner != OWNER
        or not bound_plan.applicable
        or len(rows) != 1
        or len(bound_plan.effects) != 1
        or bound_plan.effects[0] is not rows[0]
        or bound_plan.plan_identity != _identity(rows[0])
        or type(rows[0].get("policy")) is not str
    ):
        _fail(
            "issuer_custody_invalid",
            "the bound source-index row is not the registered owner step's",
        )
    root = issued_update_plan_root(issued).resolve(strict=True)
    return root, rows[0]["policy"], bound_plan.plan_identity


def offer_source_intelligence_delegation(planning):
    """The composer's planning OFFER from its live planning custody, only
    when the last selected step is a registered owner. Returns a context
    manager (or None)."""
    from literate_ai.adapters.project_layout_update import require_live_planning
    from literate_ai.project_source_index import (
        issue_source_intelligence_delegation,
    )

    planning = require_live_planning(planning)
    if not planning.selected or not _registered_owner(planning.selected[-1]):
        return None
    return issue_source_intelligence_delegation(planning)


def bind_source_intelligence_delegation(issued, expected: str):
    """The composer's apply BINDING from its ISSUED, identity-checked plan and
    the registered owner's actual bound StepPlan object. None when the plan
    binds no ``source-index`` row."""
    from literate_ai.adapters.project_layout_update import require_issued_update_plan
    from literate_ai.project_source_index import (
        issue_source_intelligence_delegation,
    )

    issued = require_issued_update_plan(issued)
    if issued.update_plan_identity != expected:
        _fail("plan_stale", "a delegation binds only the reviewed update plan")
    carriers = [
        item
        for item in issued.planned
        if any(
            type(effect) is dict and effect.get("kind") == EFFECT_KIND
            for effect in item.effects
        )
    ]
    if not carriers:
        return None
    if len(carriers) != 1:
        _fail("source_intelligence_unbound", "more than one source-index carrier")
    try:
        verify_delegation_custody(issued, carriers[0])
    except ProjectLayoutPlanError as exc:
        raise ProjectLayoutPlanError(
            "source_intelligence_unbound", exc.message
        ) from exc
    return issue_source_intelligence_delegation(issued, carriers[0])


# --------------------------------------------------------------------------
# Apply


def _move(
    source: Path, destination: Path, node, source_parent, destination_parent
) -> None:
    """No-replace move pinned to the RECORDED parent nodes (never parents
    recaptured by path at the move)."""
    from literate_ai.adapters.exclusive_directory import (
        move_file_between_owned_parents_exclusive,
    )

    move_file_between_owned_parents_exclusive(
        source,
        destination,
        expected_source=tuple(node),
        expected_source_parent=tuple(source_parent),
        expected_destination_parent=tuple(destination_parent),
    )
    _flush(source.parent)
    _flush(destination.parent)


@contextmanager
def _held_journal(root: Path, identity: str, effect: dict, litai_node):
    """The journal is core's HELD witnessed stage (creating witness, areas
    created relative to the held stage descriptor, all held for the block):
    ``litai/.literate/source-index-<digest>-<token>``. The intent records the
    stage and area witnesses and the ``litai`` directory node."""
    from literate_ai.adapters.project_layout_filesystem import hold_witnessed_staging

    literate = Path(root) / "litai" / ".literate"
    if os.path.lexists(journal_path(root, identity)):
        _fail(
            "recovery_conflict", "a source-index journal for this plan already exists"
        )
    with hold_witnessed_staging(literate, journal_name(identity) + "-", _AREAS) as (
        journal,
        _parent,
        witnesses,
    ):
        journal = Path(journal)
        areas = {area: list(witnesses[area][0][:2]) for area in _AREAS}
        _write_record(
            journal / "intent.json",
            {
                "schema": SCHEMA,
                "plan_identity": identity,
                "effect": effect,
                "journal": list(witnesses["."][0][:2]),
                "areas": areas,
                "litai": list(litai_node[:3]),
            },
        )
        yield journal, witnesses


def _decode_intent(journal: Path, identity: str, deadline) -> dict:
    intent = _read_record(journal / "intent.json", deadline)
    if (
        intent.get("schema") != SCHEMA
        or intent.get("plan_identity") != identity
        or not journal.name.startswith(journal_name(identity) + "-")
        or intent.get("journal") != _dir_node(journal)
        or set(intent.get("areas") or {}) != set(_AREAS)
        or _identity(intent.get("effect")) != identity
    ):
        _fail("recovery_conflict", f"source-index journal intent differs: {journal}")
    return intent


@contextmanager
def _typed_gate(gate):
    from literate_ai.project_source_index import ProjectSourceIntelligenceError

    entered = False
    try:
        with gate as node:
            entered = True
            yield node
    except ProjectSourceIntelligenceError as exc:
        if not entered:
            raise ProjectLayoutPlanError("live_state", exc.message) from exc
        raise


def _live_effect(root: Path, policy, deadline, provider=None) -> dict:
    """The provider identity is the CASE C BINDING (ADR 0082 §1): the whole
    bound bundle chain derived from the configured command, never the shim
    digest alone; an unreviewed shape refuses typed at planning."""
    provider = provider or _provider(policy)
    # CASE A IS NEVER EXECUTED, not even ``--version`` (Codex counter
    # codex-c2-case-a-preflight-execution-counter): the runtime version is
    # the one bound from the REVIEWED bundle metadata (package.json, pinned
    # by the reviewed shape table); the broker's ``status`` must later report
    # exactly it.
    binding = provider.engine.provider_binding(deadline)
    runtime = provider._validated_version(binding.version)
    # The SAME original budget bounds the pre-image read: expiry inside the
    # binding return refuses here BEFORE any open.
    return _effect(policy, _image(root / TARGET, deadline), runtime, binding.identity)


def require_protected_update_owner(expected: str) -> None:
    """The composer's precondition BEFORE any source-intelligence custody:
    this process is the protected owner recorded at its entry, still
    non-dumpable, carrying the ORIGINAL reviewed plan identity."""
    from literate_ai.project_source_index import ProjectSourceIntelligenceError
    from literate_ai.protected_owner import require_protected_owner

    try:
        require_protected_owner(expected)
    except ProjectSourceIntelligenceError as exc:
        raise ProjectLayoutPlanError(
            "source_intelligence_refused", f"{exc.code}: {exc.message}"
        ) from exc


def apply_source_intelligence(
    root: Path,
    bound: dict,
    *,
    after_publication: Callable[[Path], None] | None = None,
) -> dict[str, Any]:
    from literate_ai.project_source_index import ProjectSourceIntelligenceError

    try:
        return _apply(Path(root), bound, after_publication)
    except ProjectSourceIntelligenceError as exc:
        raise ProjectLayoutPlanError(
            "source_intelligence_refused", f"{exc.code}: {exc.message}"
        ) from exc


def _apply(root: Path, bound: dict, after_publication) -> dict[str, Any]:
    from literate_ai.projects import ProjectConfigurationStore
    from literate_ai.protected_owner import require_protected_owner
    from literate_ai.source_intelligence_broker import Deadline, require_support

    _require_update_custody(root)
    store = ProjectConfigurationStore(root)
    snapshot = store.read()
    policy = snapshot.definition.source_intelligence
    if not bound["effects"]:
        live_identity = _noop(_Plan).plan_identity if not _required(policy) else None
        if live_identity != bound["plan_identity"]:
            _fail(
                "closure_changed",
                "the source-intelligence owner's native plan differs from the "
                "reviewed no-op",
            )
        return {"owner": OWNER, "noop": True}
    # ONE original budget, created BEFORE the applied revalidation (the full
    # bundle re-binding) and passed as the SAME object to every later read,
    # seal, provider command, transfer, witness and final check (Codex
    # counter codex-c2-binding-deadline-plumbing-counter). The protected
    # owner is checked first (cheap; before any custody of this step).
    provider = _provider(policy)
    require_protected_owner()
    from literate_ai.source_intelligence_broker import require_qualified_profile

    require_qualified_profile()  # before the applied re-binding (no probe)
    deadline = Deadline(provider.engine.timeout_seconds)
    effect = (
        _live_effect(root, policy, deadline, provider) if _required(policy) else None
    )
    (expected,) = bound["effects"]
    if effect != expected or _identity(effect) != bound["plan_identity"]:
        _fail(
            "closure_changed",
            "the source-intelligence owner's native plan differs from the "
            "reviewed plan; refused before it wrote",
        )
    identity = bound["plan_identity"]
    # Unsupported refuses here, before any execution and any custody.
    require_support(deadline)
    litai = root / "litai"
    target = root / TARGET
    before = effect["before"]

    def require_live():
        """Currentness at each boundary: custody, manifest, pre-image."""
        _require_update_custody(root)
        current = store.read()
        if (
            current.content != snapshot.content
            or current.manifest_path != snapshot.manifest_path
        ):
            _fail("plan_stale", "the project manifest changed during the build")
        if _image(target, deadline) != before:
            _fail("plan_stale", "the bound litai/codegraph.db pre-image changed")
        for name in SIDECARS:
            if os.path.lexists(root / name):
                _fail("live_state", f"a CodeGraph writer appeared: {name}")

    require_live()
    from literate_ai.adapters.exclusive_directory import directory_node

    litai_node = directory_node(litai)
    with _held_journal(root, identity, effect, litai_node) as (journal, witnesses):
        return _apply_held(
            root,
            journal,
            witnesses,
            identity,
            effect,
            litai_node,
            provider,
            store,
            snapshot,
            require_live,
            after_publication,
            deadline,
        )


def _apply_held(
    root,
    journal,
    witnesses,
    identity,
    effect,
    litai_node,
    provider,
    store,
    snapshot,
    require_live,
    after_publication,
    deadline,
) -> dict[str, Any]:
    from literate_ai._lock_order import acquiring
    from literate_ai.project_source_index import (
        CODEGRAPH_WRITER_LOCK,
        hold_codegraph_writer_gate,
    )

    litai = root / "litai"
    target = root / TARGET
    before = effect["before"]
    area = {name: tuple(witnesses[name][0][:3]) for name in _AREAS}

    def record_gate(event, path, *, node, content, descriptor):
        del descriptor
        if event == "gate":
            _write_record(
                journal / "gate.json",
                {"path": str(path), "node": list(node), "content": content.decode()},
            )

    with ExitStack() as held:
        # Design §8.3: L6 after L2-contained; never the cache lifecycle lock.
        held.enter_context(acquiring("L6", litai / CODEGRAPH_WRITER_LOCK))
        held.enter_context(
            _typed_gate(
                hold_codegraph_writer_gate(
                    litai,
                    staging=journal / "gates",
                    retire_to=lambda: journal / "gates-retired",
                    issue=record_gate,
                )
            )
        )
        require_live()
        staged = provider.engine.build_staged(
            root,
            journal / "stage",
            stage_node=area["stage"][:2],
            expected_before=None if before is None else before["identity"],
            deadline=deadline,
            expected_binding=effect["provider"]["executable_identity"],
            require_live=require_live,
            sealed_mode=0o644 if before is None else before["mode"],
        )
        # The HELD read descriptor of the sealed node: kept through the
        # publication, the check, the linearization re-read and the commit.
        held.callback(os.close, staged.held_fd)
        if (
            staged.runtime_version != effect["provider"]["runtime_version"]
            or staged.executable_identity != effect["provider"]["executable_identity"]
            or staged.operation != effect["operation"]
        ):
            _fail("closure_changed", "the source-intelligence provider changed")
        # The sealed node is the one the engine CREATED (its creating
        # descriptor's node); the path must still name it.
        staged_node = _file_node(staged.path)
        if tuple(staged_node[:2]) != tuple(staged.sealed_node):
            _fail("foreign_state", "the sealed source index is not the owner's node")
        # The sealed size, observed ONCE on the held descriptor: every later
        # by-path re-read of the published name is bounded by it.
        sealed_size = os.fstat(staged.held_fd).st_size
        _write_record(
            journal / "staged.json",
            {"node": list(staged_node), "identity": staged.identity},
        )
        require_live()
        deadline.require("publication")
        if before is not None:
            pre_node = _file_node(target)
            _write_record(journal / "retire-intent.json", {"node": list(pre_node)})
            _move(
                target,
                journal / "pre-image" / _DATABASE,
                pre_node,
                litai_node,
                area["pre-image"],
            )
            _write_record(journal / "retired.json", {"node": list(pre_node)})
        _write_record(
            journal / "publish-intent.json",
            {"node": list(staged_node), "identity": staged.identity},
        )
        _move(staged.path, target, staged_node, area["stage"], litai_node)
        _write_record(
            journal / "published.json",
            {"node": list(staged_node), "identity": staged.identity},
        )
        if after_publication is not None:
            after_publication(root)

        def require_published():
            _require_update_custody(root)
            if store.read().content != snapshot.content:
                _fail("plan_stale", "the project manifest changed during the check")
            published = _file_node(target)
            if (
                published != staged_node
                or _sha(
                    _read_file(
                        target, deadline, expected=(*staged_node[:2], sealed_size)
                    )
                )
                != staged.identity
            ):
                _fail("foreign_state", "the published CodeGraph database changed")
            for name in SIDECARS:
                if os.path.lexists(root / name):
                    _fail("live_state", f"a CodeGraph writer appeared: {name}")

        # The REQUIRED maintenance check, non-strict, AFTER publication, in
        # this owner's own staging (``inspect/``), provider write-confined:
        # no cache lifecycle lock, no obj_dir allocation, never the live root.
        checked = provider.engine.check_published(
            root,
            journal / "inspect",
            stage_node=area["inspect"][:2],
            expected=staged.identity,
            deadline=deadline,
            expected_binding=effect["provider"]["executable_identity"],
            require_live=require_published,
        )
        require_published()
        # LINEARIZATION (ADR 0082 §10), before the commit record: the
        # published name must still be the sealed node and that node's bytes,
        # re-read through the HELD descriptor, must be the acceptance digest.
        # A mismatch refuses; the composer's canonical compensation moves the
        # published node out by its recorded node (no unlink).
        deadline.require("final publication checks")
        if not _linearized(
            target, staged.held_fd, staged_node, staged.identity, deadline=deadline
        ):
            _fail(
                "output_unauthentic",
                "project.source_intelligence_output_unauthentic: the published "
                "database is not the provider's sealed bytes",
            )
    report = {
        "owner": OWNER,
        "path": TARGET,
        "operation": staged.operation,
        "before": before,
        "after": staged.identity,
        "file_count": staged.file_count,
        "node_count": staged.node_count,
        "edge_count": staged.edge_count,
        "inventory_identity": staged.inventory_identity,
        "check": {
            "state": "current",
            "runtime_version": checked.runtime_version,
            "file_count": checked.file_count,
        },
    }
    deadline.require("commit")
    _write_record(journal / "applied.json", report)
    return {**report, "journal": str(journal)}


def _linearized(target: Path, held_fd: int, node, identity: str, *, deadline) -> bool:
    """The held-descriptor re-read, FINITE: bounded by the size observed on
    the held descriptor, each chunk charged to the ORIGINAL budget, a growth
    probe past that size and a closing identity check (Codex counter
    codex-c2-step-preimage-budget-and-fifo-counter). Any change is False."""
    deadline.require("linearization")
    status = os.fstat(held_fd)
    if not stat.S_ISREG(status.st_mode):
        return False
    try:
        named = os.stat(target, follow_symlinks=False)
    except OSError:
        return False
    if (named.st_dev, named.st_ino) != (status.st_dev, status.st_ino) or (
        status.st_dev,
        status.st_ino,
    ) != tuple(node[:2]):
        return False
    digest, offset, size = hashlib.sha256(), 0, status.st_size
    while offset < size:
        deadline.require("linearization read")
        chunk = os.pread(held_fd, min(1 << 20, size - offset), offset)
        if not chunk:
            return False  # shrank while read
        digest.update(chunk)
        offset += len(chunk)
    deadline.require("linearization growth probe")
    if os.pread(held_fd, 1, size):
        return False  # grew beyond the observed size
    closing = os.fstat(held_fd)
    if (closing.st_size, closing.st_mtime_ns, closing.st_ino) != (
        status.st_size,
        status.st_mtime_ns,
        status.st_ino,
    ):
        return False
    return "sha256:" + digest.hexdigest() == identity


class _Plan:  # a minimal StepPlan stand-in for the no-op identity
    def __init__(self, owner, plan_identity, effects, applicable=True, blockers=()):
        self.plan_identity = plan_identity


# --------------------------------------------------------------------------
# Recovery


def applied_source_intelligence(root: Path, identity: str) -> bool:
    return os.path.lexists(journal_path(root, identity))


def recover_source_intelligence(root: Path, identity: str) -> dict[str, Any]:
    """Reverse only still-owned exact states; anything else is foreign."""
    root = Path(root)
    journal = journal_path(root, identity)
    if not os.path.lexists(journal):
        return {"complete": True, "restored": [], "foreign": []}
    budget = _recovery_budget()
    intent = _decode_intent(journal, identity, budget)
    if os.path.lexists(journal / "completed.json"):
        _fail("recovery_conflict", "a completed source-index journal never rolls back")
    target = root / TARGET
    foreign: list[str] = []
    restored: list[str] = []

    def record(name):
        path = journal / name
        return _read_record(path, budget) if os.path.lexists(path) else None

    def node_at(path):
        return list(_file_node(path)) if os.path.lexists(path) else None

    from literate_ai.adapters.exclusive_directory import directory_node

    def recorded(path, expected):
        """The directory's node, required equal to the RECORDED one."""
        node = directory_node(path)
        if list(node[:2]) != list(expected[:2]):
            _fail(
                "recovery_conflict", f"a recorded source-index parent changed: {path}"
            )
        return node

    litai_node = recorded(root / "litai", intent["litai"])
    areas = {name: recorded(journal / name, intent["areas"][name]) for name in _AREAS}
    journal_node = intent["journal"]

    # A gate a killed process left: moved by its recorded node into history.
    gate = record("gate.json")
    lock = root / "litai" / "codegraph.lock"
    if gate is not None and node_at(lock) == gate["node"]:
        _move(
            lock,
            journal / "gates-retired" / f"codegraph-gate-{gate['node'][1]}.lock",
            gate["node"],
            litai_node,
            areas["gates-retired"],
        )
    # An unpublished sealed database is PRESERVED in this journal (never
    # removed; reported as residue). There are no shadows (retired).
    stage = journal / "stage"
    if _dir_node(stage) != intent["areas"]["stage"]:
        _fail("recovery_conflict", "the source-index stage was replaced")
    # The published post-image goes back into this journal.
    published = record("published.json") or record("publish-intent.json")
    rolled = journal / "rolled-back" / _DATABASE
    if published is not None:
        if node_at(target) == published["node"]:
            _move(target, rolled, published["node"], litai_node, areas["rolled-back"])
        elif node_at(rolled) == published["node"]:
            pass
        elif record("published.json") is not None or os.path.lexists(target):
            if node_at(stage / _DATABASE) != published["node"]:
                foreign.append(TARGET)
    # The pre-image node comes back to its coordinate.
    retired = record("retired.json") or record("retire-intent.json")
    if retired is not None and not foreign:
        kept = journal / "pre-image" / _DATABASE
        if node_at(kept) == retired["node"]:
            if os.path.lexists(target):
                foreign.append(TARGET)
            else:
                _move(kept, target, retired["node"], areas["pre-image"], litai_node)
                restored.append(TARGET)
        elif node_at(target) != retired["node"]:
            foreign.append(TARGET)
    if not foreign:
        before = intent["effect"]["before"]
        if _image(target, budget) != before:
            foreign.append(TARGET)
    complete = not foreign
    if complete and not os.path.lexists(journal / "rolled-back.json"):
        _write_record(
            journal / "rolled-back.json",
            {"plan_identity": identity},
            journal_node=journal_node,
        )
    return {
        "complete": complete,
        "restored": restored,
        "foreign": foreign,
        "journal": str(journal),
    }


def archive_source_intelligence(root: Path, identity: str) -> dict[str, Any]:
    journal = journal_path(root, identity)
    if not os.path.lexists(journal):
        return {"journal": None, "retained": False}
    intent = _decode_intent(journal, identity, _recovery_budget())
    if os.path.lexists(journal / "rolled-back.json"):
        _fail("recovery_conflict", "a rolled-back source-index journal never commits")
    if not os.path.lexists(journal / "applied.json"):
        _fail("recovery_conflict", "the source-index journal never applied")
    if not os.path.lexists(journal / "completed.json"):
        _write_record(
            journal / "completed.json",
            {"plan_identity": identity},
            journal_node=intent["journal"],
        )
    return {"journal": str(journal), "retained": True}


def admit_source_index_residue(root: Path, base: Path, expected: str) -> set[str]:
    """Names (relative to ``base``: the placed ``litai`` or the metadata
    journal's ``future``) a metadata rollback may carry as THIS owner's
    residue: only the EXPECTED identity's journal, ROLLED BACK, decoded by its
    canonical intent, with exactly its issued membership and recorded nodes.
    Anything else is not admitted (the caller refuses with it in place)."""
    base = Path(base)
    if type(expected) is not str or not expected:
        return set()
    try:
        journal = _journal_in(base / ".literate", expected)
    except ProjectLayoutPlanError:
        return set()
    if not os.path.lexists(journal):
        return set()
    try:
        budget = _recovery_budget()
        intent = _decode_intent(journal, expected, budget)
        if not os.path.lexists(journal / "rolled-back.json"):
            return set()
        members = _issued_members(journal, intent, budget)
    except (ProjectLayoutPlanError, KeyError, TypeError, ValueError, OSError):
        return set()
    prefix = journal.relative_to(base).as_posix()
    return {prefix, *(f"{prefix}/{member}" for member in members)}


def _issued_members(journal: Path, intent: dict, deadline) -> set[str]:
    names = set(os.listdir(journal))
    if names & set(_RETIRED_RECORDS):
        _fail(
            "foreign_state",
            "a retired shadow record is not issued by the production owner",
        )
    if not names <= {"intent.json", *_AREAS, *_RECORDS}:
        _fail("foreign_state", "source-index journal membership differs")
    for area in _AREAS:
        if _dir_node(journal / area) != intent["areas"][area]:
            _fail("foreign_state", f"source-index area replaced: {area}")

    def record(name):
        path = journal / name
        return _read_record(path, deadline) if os.path.lexists(path) else None

    expected_leaves = {area: {} for area in _AREAS}
    gate = record("gate.json")
    if gate is not None:
        expected_leaves["gates-retired"][f"codegraph-gate-{gate['node'][1]}.lock"] = (
            gate["node"]
        )
    staged = record("staged.json")
    published = record("published.json") or record("publish-intent.json")
    if published is not None:
        expected_leaves["rolled-back"][_DATABASE] = published["node"]
    elif staged is not None:
        expected_leaves["stage"][_DATABASE] = staged["node"]
    # No shadow authority: a self-asserted record naming CURRENT nodes is not
    # issuance; every leaf must be an issued node recorded by this owner.
    members = set(names)
    for area in _AREAS:
        for leaf in os.listdir(journal / area):
            path = journal / area / leaf
            node = expected_leaves[area].get(leaf)
            if node is None or list(_file_node(path)) != node:
                _fail("foreign_state", f"unissued source-index member: {area}/{leaf}")
            members.add(f"{area}/{leaf}")
    return members


# --------------------------------------------------------------------------
# Step


def source_intelligence_step(*, after_publication=None):
    """The source-intelligence owner step (registered after content).
    ``after_publication`` is an internal composition seam (tests inject a
    failure after the journaled publication)."""
    from literate_ai.adapters.project_layout_update import OwnerStep, StepPlan

    class SourceIntelligenceStep(OwnerStep):
        name = OWNER
        successor = True
        # The composer offers the REQUIRED delegation while planning and
        # binds it to this step's reviewed row only for an instance of this
        # registered class (``_registered_owner``), checked by data.

        def plan(self, root: Path, decisions: dict) -> StepPlan:
            raise ProjectLayoutPlanError(
                "predecessor_unavailable",
                "the source-intelligence step plans only after its predecessors",
            )

        def plan_after(self, root: Path, decisions: dict, planned) -> StepPlan:
            return plan_source_intelligence(root, planned, StepPlan)

        def apply_bound(self, root: Path, bound: dict, decisions: dict, plan) -> dict:
            return apply_source_intelligence(
                root, bound, after_publication=self._after_publication
            )

        def applied(self, root: Path, plan_identity: str) -> bool:
            return applied_source_intelligence(Path(root), plan_identity)

        def compensate(self, root: Path, plan_identity: str) -> dict:
            report = recover_source_intelligence(Path(root), plan_identity)
            if not report["complete"]:
                raise ProjectLayoutPlanError(
                    "foreign_state",
                    "source-intelligence recovery preserved foreign changes: "
                    + ", ".join(report["foreign"]),
                )
            return report

        def archive(self, root: Path, plan_identity: str) -> dict:
            return archive_source_intelligence(Path(root), plan_identity)

    step = SourceIntelligenceStep()
    step._after_publication = after_publication
    _ISSUED_STEPS.add(step)
    return step


__all__ = [
    "EFFECT_KIND",
    "OWNER",
    "TARGET",
    "admit_source_index_residue",
    "apply_source_intelligence",
    "archive_source_intelligence",
    "bind_source_intelligence_delegation",
    "verify_delegation_custody",
    "offer_source_intelligence_delegation",
    "journal_path",
    "plan_source_intelligence",
    "recover_source_intelligence",
    "source_intelligence_requirements",
    "source_intelligence_step",
]


# Register this owner's original decoder from its defining module, matching
# the metadata owner's closed, source-bound successor registry.
__import__(
    "literate_ai.adapters.project_layout_migration", fromlist=["_"]
).register_successor_residue("source intelligence", admit_source_index_residue)

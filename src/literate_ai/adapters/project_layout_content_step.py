"""The update composer's content ``OwnerStep`` (PROJECT-LAYOUT-001 S6/S9, G7).

PLAN: the existing three-way content owner (``FilesystemProjectUpdateAdapter``)
plans through ``PredecessorUpdateObservation`` against the LATEST issued
predecessor of the composer's planning chain. The content choices the operator
reviewed (``content_decisions``: take-upstream, keep-local, the resolutions
file's bytes identity, adopt-added, unpin, follow-ref, allow-major and
work-item recording) are joined to that real owner here, before any write:

- the contained root-project contract keeps refusing every choice that changes
  parent selectors or records work (``project.native_update_options``);
- resolutions are parsed from the exact bound bytes by the owner's own review
  loader against the planned files, and the overlap/unknown-path validation is
  the owner's (``apply_project_update``);
- a project with repository parents is planned as the COMPOSITE content
  (``project_layout_composite_content``): the follow-ref / unpin / allow-major
  parent-selector change through the reparent owner (modeled, never staged
  ahead), the inherited-catalog plan, the one take-upstream / keep-local /
  overlap validation, and the complete framework plan over the prospective
  catalog; ONE journaled write list (catalog files with their modes,
  imports.json, the lineage pair, the framework files and the one merged
  checkpoint).

The prospective plan is marked prospective (the mutator refuses it). Its
identity binds the whole public plan, the choices and the selected effects.

The renewal owner issues no predecessor: a Component lock/audit record it
RENEWS (or proves CURRENT) in the same update is classified at the renewal
row's recorded post-renewal identity (``renewed_producer_records``: joined
exactly to the framework owner's original-component-producer placement rows),
prospectively and natively alike, contained and composite alike, and is kept
as producer-owned (``local-only``), never retired as untouched framework
authority.

APPLY (successor; the composer holds L1 and L2): the owner re-plans NATIVELY
after its predecessors published; the fresh plan's identity and effects must
equal the bound ones exactly (no normalization: the content plan carries no
native node). Only then does ``apply_project_update`` run, through the content
journal keyed by the BOUND identity (G7), with the owner's validator. Recovery
and archival locate the journal from that bound identity.
"""

from __future__ import annotations

import hashlib
from contextlib import contextmanager
from contextvars import ContextVar
from pathlib import Path

from literate_ai.adapters.project_layout_planning import ProjectLayoutPlanError
from literate_ai.contracts import canonical_identity

OWNER = "content"

_DEFAULT_CHOICES = {
    "take_upstream": [],
    "keep_local": [],
    "adopt_added": False,
    "unpin": False,
    "follow_ref": None,
    "allow_major": False,
    "record_work_items": False,
    "queue": None,
    "resolutions": None,
}
_PARENT_CHOICES = (
    "take_upstream",
    "keep_local",
    "unpin",
    "follow_ref",
    "allow_major",
    "record_work_items",
)
_INPUTS: ContextVar = ContextVar("literate_ai_content_inputs", default=None)
_PROVIDER: ContextVar = ContextVar("literate_ai_content_provider", default=None)
_PROVENANCE: ContextVar = ContextVar("literate_ai_content_provenance", default=None)


def canonical_provenance_time(value: str) -> str:
    """The reviewed import provenance time: a canonical ISO-8601 UTC instant
    (``datetime.isoformat`` of an aware UTC value, exactly as the owner
    stamps ``copied_at``). Anything else is refused, never normalized."""
    from datetime import UTC, datetime

    try:
        parsed = datetime.fromisoformat(value) if type(value) is str else None
    except ValueError:
        parsed = None
    if (
        parsed is None
        or parsed.tzinfo is None
        or parsed.utcoffset() != UTC.utcoffset(None)
        or parsed.astimezone(UTC).isoformat() != value
    ):
        raise ProjectLayoutPlanError(
            "provenance_time_invalid",
            "the provenance time must be the reviewed plan's canonical UTC "
            "ISO-8601 instant",
        )
    return value


@contextmanager
def content_inputs(
    choices: dict,
    resolutions: bytes | None = None,
    *,
    provider=None,
    provenance_time: str | None = None,
):
    """Hand the front door's reviewed content inputs to the content step.

    ``choices`` is exactly ``project_layout_update.content_decisions(...)``;
    ``resolutions`` the resolutions file's bytes, read ONCE by the front door.
    The step re-derives the bytes identity and requires it to equal the bound
    choice; nothing here is trusted beyond that equality. ``provider`` is the
    front door's repository fetch provider (its deadline policy); it only
    fetches parent snapshots whose identities the plans bind.

    ``provenance_time``: the ONE import provenance instant (``copied_at``) of
    every plan made in this context (the front door fixes it once per
    invocation, or takes the reviewed plan's value from the operator). It is
    bound in the provenance effect row, so the update plan identity binds it:
    a re-plan with any other instant is a different plan (``plan_stale``)."""
    if resolutions is not None and type(resolutions) is not bytes:
        raise TypeError("resolution inputs must be the reviewed bytes")
    if provenance_time is not None:
        canonical_provenance_time(provenance_time)
    token = _INPUTS.set((dict(choices), resolutions))
    fetch = _PROVIDER.set(provider)
    stamp = _PROVENANCE.set(provenance_time)
    try:
        yield
    finally:
        _PROVENANCE.reset(stamp)
        _PROVIDER.reset(fetch)
        _INPUTS.reset(token)


def _provider():
    from literate_ai.adapters.repository_updates import _provider as default

    return _PROVIDER.get() or default()


def _inputs(bound: dict | None = None) -> tuple[dict, bytes | None]:
    value = _INPUTS.get()
    choices, resolutions = (dict(_DEFAULT_CHOICES), None) if value is None else value
    if set(choices) != set(_DEFAULT_CHOICES):
        raise ProjectLayoutPlanError(
            "content_choices_invalid", "content choices are not the bound record"
        )
    digest = (
        None
        if resolutions is None
        else "sha256:" + hashlib.sha256(resolutions).hexdigest()
    )
    if choices["resolutions"] != digest:
        raise ProjectLayoutPlanError(
            "plan_stale", "the resolutions bytes differ from the reviewed choice"
        )
    if bound is not None and (bound or _DEFAULT_CHOICES) != choices:
        raise ProjectLayoutPlanError(
            "plan_stale", "content choices differ from the reviewed plan"
        )
    return choices, resolutions


def _blocked(code: str, message: str, path: str = ".") -> tuple[str, tuple[dict, ...]]:
    blockers = ({"code": code, "path": path, "owner": OWNER, "reason": message},)
    identity = canonical_identity({"owner": OWNER, "blockers": list(blockers)}).uri
    return identity, blockers


def _effects(plan, root, choices: dict, resolutions: dict, observation=None):
    """The owner's CLOSED effect set: every write the journaled apply performs
    (selected files with their derived post-image bytes, and the advanced
    update-base checkpoint, including advances for unchanged files), by
    bytes identity."""
    from literate_ai.adapters.project_update_apply import planned_content_writes
    from literate_ai.adapters.project_update_journal import effect_rows

    return tuple(
        effect_rows(
            planned_content_writes(
                plan,
                Path(root),
                adopt_added=choices["adopt_added"],
                resolutions=resolutions,
                observation=observation,
            )
        )
    )


_LOCAL_EDIT_DISPOSITIONS = ("local-only", "mergeable", "conflict")


_P2_LOCAL_OWNER = "local-edit-framework-file"


def _chain(previous) -> tuple:
    links, link = [], previous
    while link is not None:
        links.append(link)
        link = link.previous
    return tuple(links)


def _p2_local_row(effect) -> tuple[str, str] | None:
    """(source, destination) of ONE proved P2-local placement effect in the
    framework owner's EXACT P_fw shape, or None when the effect is not a
    P2-local placement. A row that claims the P2-local owner but does not
    have that exact shape refuses typed (never silently dropped)."""
    if type(effect) is not dict:
        return None
    row = effect.get("row")
    if type(row) is not dict or row.get("owner") != _P2_LOCAL_OWNER:
        return None
    source = effect.get("path")
    if (
        effect.get("kind") != "placements"
        or effect.get("proof") != "P_fw"
        or type(source) is not str
        or source.startswith("litai/")
        or row.get("destination") != "litai/" + source
        or row.get("logical") != source
        or row.get("projection") != "original-bytes"
        or type(row.get("to")) is not str
        or row.get("from") != row.get("to")
    ):
        raise ProjectLayoutPlanError(
            "local_edit_binding_invalid",
            f"malformed P2-local placement row: {source!r}",
        )
    return source, row["destination"]


def local_edit_placements(steps, previous=None) -> dict[str, str]:
    """The PROVED P2-local placements of the issued chain, as
    ``{destination: source}``: the content owner's classification is keyed by
    the contained destination (``litai/<path>``, where the predecessor shows
    the moved bytes), and the composer's requirement by the old source
    coordinate. The join is EXACTLY the framework placement row (source path
    and ``destination``), never a prefix rule, a name or baseline membership.

    ``steps`` are the planned StepPlans (``plan_after``; ``previous`` is the
    predecessor content plans against) or the bound update plan's step dicts
    (``apply_bound``; the composer re-planned and identity-checked them).
    At plan time every placement must ALSO be the issued P_fw link in
    ``previous``'s chain: that link's step identity, the source removed, the
    destination created with exactly the row's bytes. Two rows for one
    destination or one source refuse typed."""
    out: dict[str, str] = {}
    sources: set[str] = set()
    chain = None if previous is None else _chain(previous)
    for item in steps or ():
        effects = (
            item.get("effects", ())
            if type(item) is dict
            else getattr(item, "effects", ())
        )
        for effect in effects:
            pair = _p2_local_row(effect)
            if pair is None:
                continue
            source, destination = pair
            if destination in out or source in sources:
                raise ProjectLayoutPlanError(
                    "local_edit_binding_invalid",
                    f"two P2-local placements share {source} or {destination}",
                )
            if chain is not None:
                _require_issued_placement(item, chain, source, destination, effect)
            out[destination] = source
            sources.add(source)
    return dict(sorted(out.items()))


def _require_issued_placement(item, chain, source, destination, effect) -> None:
    link = getattr(item, "predecessor", None)
    if (
        link is None
        or not any(link is member for member in chain)
        or link.owner != getattr(item, "owner", None)
        or link.plan_identity != getattr(item, "plan_identity", None)
        or source not in link.removed
        or destination not in link.created
        or destination not in link.contents
        or "sha256:" + hashlib.sha256(link.contents[destination]).hexdigest()
        != effect["row"]["to"]
    ):
        raise ProjectLayoutPlanError(
            "local_edit_binding_invalid",
            f"P2-local placement {source} is not the issued predecessor's",
        )


_RENEWAL_OWNER = "renewal"
_RENEWAL_KIND = "producer-renewal"
_PRODUCER_OWNER = "original-component-producer"
_PRODUCER_GROUPS = ("placements", "owned_placements")


def _owner_effects(item) -> tuple[str | None, tuple]:
    if type(item) is dict:
        return item.get("owner"), tuple(item.get("effects", ()))
    return getattr(item, "owner", None), tuple(getattr(item, "effects", ()))


def _sha256_uri(value) -> bool:
    return (
        type(value) is str
        and value.startswith("sha256:")
        and len(value) == 71
        and all(c in "0123456789abcdef" for c in value[7:])
    )


def renewed_producer_records(steps) -> dict[str, tuple[str, str]]:
    """The Component producer records the renewal owner of THIS update
    RENEWS, as ``{placed coordinate: (before, after)}`` bytes identities.

    The authority is the bound chain itself, never a name: each output of a
    framework-placed ``renew`` row of the renewal step (its own recorded
    ``before``/``after``, ``project_layout_renewal_step._after``) must be the
    ``destination`` of exactly one ORIGINAL-COMPONENT-PRODUCER placement row of
    the framework step of the same chain (the same join the renewal owner
    planned under, ``_producer_rows``), and must not be a successor consumer
    the framework owner requires this owner to retire. A ``current`` row binds
    its pair exactly the same way, at ``before == after``: the initializer's
    current lock/audit pair is still exactly the original Component
    producer's output (the producer's own check proved it current), never
    untouched catalog authority, so the content owner keeps it (local-only)
    and never retires it even when local equals the baseline and upstream
    lacks it. ``steps`` are the planned StepPlans (``plan_after``) or the
    bound update plan's step dicts (``apply_bound``; the composer re-planned
    and identity-checked them). A completed framework prefix carries the same
    original placement and consumer facts inside its single already-applied
    effect, bound in the closure and re-proved by the framework decoder before
    prefix apply. A malformed or ambiguous row refuses typed."""
    producer: dict[str, int] = {}
    consumers: set[str] = set()
    rows = []
    for item in steps or ():
        owner, effects = _owner_effects(item)
        if owner == "framework":
            if (
                len(effects) == 1
                and type(effects[0]) is dict
                and effects[0].get("kind") == "already-applied"
            ):
                producer_effects = effects[0].get("producer_effects", [])
                if type(producer_effects) is not list:
                    raise ProjectLayoutPlanError(
                        "producer_renewal_binding_invalid",
                        "malformed completed framework producer bindings",
                    )
                effects = tuple(producer_effects)
            for effect in effects:
                if type(effect) is not dict:
                    continue
                if effect.get("kind") == "successor-consumer":
                    consumers.add(effect.get("path"))
                    continue
                row = effect.get("row")
                if (
                    effect.get("kind") in _PRODUCER_GROUPS
                    and type(row) is dict
                    and row.get("owner") == _PRODUCER_OWNER
                    and type(row.get("destination")) is str
                ):
                    destination = row["destination"]
                    producer[destination] = producer.get(destination, 0) + 1
        elif owner == _RENEWAL_OWNER:
            rows.extend(
                effect
                for effect in effects
                if type(effect) is dict and effect.get("kind") == _RENEWAL_KIND
            )
    out: dict[str, tuple[str, str]] = {}
    for effect in rows:
        if effect.get("placed_by") != "framework" or effect.get("action") not in (
            "renew",
            "current",
        ):
            continue
        outputs = effect.get("outputs")
        before, after = effect.get("before"), effect.get("after")
        if (
            type(outputs) is not list
            or not outputs
            or type(before) is not dict
            or type(after) is not dict
            or set(before) != set(outputs)
            or set(after) != set(outputs)
            or len(set(outputs)) != len(outputs)
            or not all(
                _sha256_uri(before[path]) and _sha256_uri(after[path])
                for path in outputs
            )
            or (effect["action"] == "current" and before != after)
        ):
            raise ProjectLayoutPlanError(
                "producer_renewal_binding_invalid",
                f"malformed producer renewal row: {effect.get('path')!r}",
            )
        for path in outputs:
            if producer.get(path) != 1:
                raise ProjectLayoutPlanError(
                    "producer_renewal_binding_invalid",
                    f"renewed {path} is not exactly one original Component "
                    "producer placement of the framework owner",
                )
            if path in consumers or path in out:
                raise ProjectLayoutPlanError(
                    "producer_renewal_binding_invalid",
                    f"renewed {path} has another binding in this update",
                )
            out[path] = (before[path], after[path])
    return dict(sorted(out.items()))


def local_edit_coordinates(steps) -> frozenset[str]:
    """The old source coordinates of the chain's P2-local placements (the
    composer's required keys)."""
    return frozenset(local_edit_placements(steps).values())


def unresolved_local_edit_conflicts(files, resolutions, placements) -> list[str]:
    return sorted(
        item.path
        for item in files
        if item.path in placements
        and str(item.classification) == "conflict"
        and item.path not in resolutions
    )


def local_edit_dispositions(files, resolutions, placements) -> dict[str, str]:
    """The content owner's three-way disposition of every P2-local file,
    keyed by the composer's OLD source coordinate. ``placements`` is
    ``{destination: source}`` (``local_edit_placements``); the classification
    and the resolution are the content owner's own, at the contained
    destination. ``local-only`` (no content write, explicit), ``mergeable``
    (merged write at the destination) and ``conflict`` ONLY when a reviewed
    resolution for that path is bound; an unresolved conflict is never a
    binding (the composer's ``local_edit_disposition_pending`` stays).
    A destination the owner did not classify binds nothing."""
    out = {}
    for item in files:
        source = placements.get(item.path)
        if source is None:
            continue
        if source in out:
            raise ProjectLayoutPlanError(
                "local_edit_binding_invalid",
                f"two classifications map to {source}",
            )
        value = str(item.classification)
        if value in ("local-only", "mergeable"):
            out[source] = value
        elif value == "conflict" and item.path in resolutions:
            out[source] = value
    return dict(sorted(out.items()))


# Issued-plan custody: id(issued owner plan object) -> (weakref to THAT
# object, the identity inputs). Written only by ``plan_after``; an identity
# alone is never authority. ``binds_local_edits`` requires the exact issued
# object and RECOMPUTES the dispositions and the plan identity from it.
_ISSUED_PLANS: dict[int, tuple] = {}


def _local_edit_conflict_blocked(StepPlan, paths):
    identity, blockers = _blocked(
        "project.layout.local_edit_conflict_unresolved",
        "a locally edited framework file (P2-local) conflicts with upstream; "
        "bind a reviewed resolution (keep-local, take-upstream or merge) "
        "before it can move: " + ", ".join(paths),
        paths[0],
    )
    return StepPlan(OWNER, identity, (), False, blockers)


def _issue(private, identity: str, recompute) -> None:
    import weakref

    key = id(private)

    def retire(ref, key=key):
        # Only THIS entry retires (an id may be reused by a later issue).
        if _ISSUED_PLANS.get(key, (None,))[0] is ref:
            del _ISSUED_PLANS[key]

    # ``recompute`` captures no private object: it receives the live one.
    _ISSUED_PLANS[key] = (weakref.ref(private, retire), identity, recompute)


def _issued_dispositions(plan) -> dict[str, str]:
    entry = _ISSUED_PLANS.get(id(plan.private))
    if entry is None or entry[0]() is not plan.private:
        raise ProjectLayoutPlanError(
            "local_edit_binding_invalid",
            "the content plan was not issued by this content owner",
        )
    _ref, identity, recompute = entry
    # The LIVE private object (from the weakref, never captured) and the
    # OUTER StepPlan's actual effects: a copy with changed effects refuses.
    dispositions, recomputed = recompute(plan.private, tuple(plan.effects))
    if identity != plan.plan_identity or recomputed != plan.plan_identity:
        raise ProjectLayoutPlanError(
            "local_edit_binding_invalid",
            "the content plan identity does not bind these dispositions",
        )
    return dispositions


def _local_record(local_edits, placements, renewals=None) -> dict:
    # Bound only when the chain carries P2-local placements (or renewed
    # producer records), so every other content identity is unchanged.
    record = {"local_edit_dispositions": dict(local_edits or {})}
    if placements:
        record["local_edit_placements"] = dict(placements)
    if renewals:
        record["producer_renewals"] = {
            path: list(pair) for path, pair in sorted(renewals.items())
        }
    return record


def _identity(
    plan,
    choices: dict,
    effects,
    pending=(),
    local_edits=None,
    placements=None,
    renewals=None,
) -> str:
    return canonical_identity(
        {
            "owner": OWNER,
            "plan": plan.to_dict(),
            "choices": choices,
            "effects": list(effects),
            "pending_qualification": list(pending),
            **_local_record(local_edits, placements, renewals),
        }
    ).uri


def _validator(root: Path):
    from literate_ai.adapters.project_validation import (
        FilesystemProjectValidationAdapter,
    )
    from literate_ai.adapters.readonly_authority import strict_readonly_authority

    # include_test_receipt=False is the original no-parent validator's
    # setting (``_update_contained_root_project``). The source-intelligence
    # provider is NEVER invoked inside the envelope: ``sync`` writes the index
    # and ``check`` stages shadow files and a cache lock under the project,
    # both outside the journaled effect set (see ``source_intelligence_gate``).
    with strict_readonly_authority():
        return FilesystemProjectValidationAdapter().validate(
            root,
            require_authority_review=False,
            include_test_receipt=False,
            synchronize_source_intelligence=False,
        )


# The owner's real refresh command (``dispatch.py`` registers only ``sync``
# and ``check``), run at the project root after the update.
SOURCE_INTELLIGENCE_RENEWAL = "litai project source-intelligence sync"


def source_intelligence_gate(
    definition, root: Path | None = None
) -> tuple[tuple[dict, ...], dict | None]:
    """The content validator's source-intelligence decision for the PLANNED
    project definition, made by the validation owner's own policy reading
    (``mode_for(PROJECT_MAINTENANCE)``) before any write.

    Inside the envelope the validator runs under the owner's strict read-only
    authority: the provider is not invoked. The owner's own outcomes then are
    ``required`` -> refusal (``project.source_intelligence_readonly_unsupported``)
    and ``preferred`` -> ``unavailable``. A required policy is refused HERE, at
    plan time, typed, instead of after the journal wrote and rolled back; a
    preferred policy is reported as pending renewal by its owner. A required
    policy DELEGATED to the registered source-intelligence owner step (C2)
    is neither refused nor pending here. Returns (blockers, pending)."""
    from literate_ai.contracts.projects import (
        SourceIntelligenceMode,
        SourceIntelligenceStage,
    )

    policy = definition.source_intelligence
    mode = policy.mode_for(SourceIntelligenceStage.PROJECT_MAINTENANCE)
    if mode is SourceIntelligenceMode.OFF or policy.provider_id == "none":
        return (), None
    if mode is SourceIntelligenceMode.REQUIRED:
        from literate_ai.project_source_index import (
            ProjectSourceIntelligenceError,
            claim_source_intelligence_delegation,
        )

        # C2: a REQUIRED policy the composer's registered source-intelligence
        # owner step binds (its own reviewed ``source-index`` row; the
        # composer refuses an unbound claim at plan time) is that step's
        # effect, not content's: no content refusal and no pending row.
        try:
            delegated = root is not None and claim_source_intelligence_delegation(
                policy, root
            )
        except ProjectSourceIntelligenceError as exc:
            raise ProjectLayoutPlanError(
                "source_intelligence_delegation_invalid", exc.message
            ) from exc
        if delegated:
            return (), None
        _identity, blockers = _blocked(
            "project.layout.source_intelligence_unbound",
            "the project requires source intelligence for project maintenance; "
            "inside the containment update its provider cannot run without "
            "writes outside the bound effect set (sync writes the index; check "
            "stages shadow files and a cache lock under the project), and the "
            "index binding is pending renewal by its owner",
        )
        return blockers, None
    return (), {
        # The policy's contained coordinate (stable across the output owner's
        # artifact_path rewrite, which the native re-plan's identity sees).
        "path": "litai/literate.project.json",
        "owner": "source intelligence",
        "reason": "not invoked inside the containment update (read-only "
        "authority); renewed by its owner afterwards",
        "renewal_command": SOURCE_INTELLIGENCE_RENEWAL,
    }


def _composite_identity(
    composite,
    choices: dict,
    effects,
    pending=(),
    local_edits=None,
    placements=None,
    renewals=None,
) -> str:
    return canonical_identity(
        {
            "owner": OWNER,
            "composite": composite.record(),
            "choices": choices,
            "effects": list(effects),
            "pending_qualification": list(pending),
            **_local_record(local_edits, placements, renewals),
        }
    ).uri


def _composite_framework_resolutions(composite) -> dict:
    paths = {item.path for item in composite.framework.files}
    return {p: r for p, r in composite.resolutions.items() if p in paths}


def _composite_local_edits(composite, placements) -> dict[str, str]:
    return local_edit_dispositions(
        composite.framework.files,
        _composite_framework_resolutions(composite),
        placements,
    )


def _live_parents(root: Path) -> bool:
    from literate_ai.adapters.repository_lineage import (
        FilesystemRepositoryLineageStore,
    )

    recorded = FilesystemRepositoryLineageStore(root).load_optional()
    return bool(recorded and recorded[0].parents)


def _parents(root: Path, observation) -> bool:
    """Whether the PLANNED project has repository parents: the lineage store's
    own contract reads (``repository_lineage._read_contract``), answered by
    the planned namespace."""
    from literate_ai.adapters.repository_updates import planned_lineage_authority

    selection, _lineage = planned_lineage_authority(root, observation)
    return bool(selection.parents)


def _live_pending(root: Path) -> tuple[dict, ...]:
    """The pending renewal of the LIVE (native) policy, for the native
    re-plan's identity (equal to the bound prospective one, or refused)."""
    from literate_ai.projects import ProjectConfigurationStore

    _refused, pending = source_intelligence_gate(
        ProjectConfigurationStore(Path(root)).read().definition, Path(root)
    )
    return () if pending is None else (pending,)


def _step_plan(StepPlan, *args, pending=()):
    """The content StepPlan. Its pending-qualification rows are BOUND in the
    plan identity here; the composer surfaces them in ``update_plan`` /
    the public result through ``StepPlan.pending_qualification`` (core
    composer channel, BATCH-PLAN content-4 spec C1) when that field exists."""
    fields = getattr(StepPlan, "__dataclass_fields__", {})
    if "pending_qualification" in fields:
        return StepPlan(*args, pending_qualification=tuple(pending))
    return StepPlan(*args)


def issued_lineage_lock(root: Path, plan: dict, lock: Path) -> dict:
    """The metadata owner's RECORDED custody of the lineage writer's lock
    coordinate (``metadata_lock_declarations``: the canonical decoder of its
    journal's lock-custody record, bound to project and plan). The coordinate
    is the lineage writer's own (``_lineage_writer_lock_path``); the record,
    not its name, grants it."""
    from literate_ai.adapters.project_layout_framework_step import (
        _metadata_admissions,
    )
    from literate_ai.adapters.project_layout_predecessor import (
        metadata_lock_declarations,
    )

    identities = {
        row.get("owner"): row.get("plan_identity")
        for row in (plan or {}).get("steps", ())
        if isinstance(row, dict)
    }
    if type(identities.get("metadata")) is not str:
        raise ProjectLayoutPlanError(
            "lineage_lock_unissued",
            "the lineage writer's lock needs the bound metadata owner's custody",
        )
    journal = _metadata_admissions(Path(root), identities["metadata"])["lock_custody"]
    relative = Path(lock).relative_to(Path(root)).as_posix()
    row = metadata_lock_declarations(Path(root), journal).get(relative)
    if row is None or row["node_kind"] != "file":
        raise ProjectLayoutPlanError(
            "lineage_lock_unissued",
            "the lineage writer's lock coordinate is not in the metadata owner's "
            "recorded lock custody",
        )
    return row


def require_lineage_lock(lock: Path, issued: dict, descriptor: int | None = None):
    """The live lock endpoint IS the issued node: (device, inode, mode) and
    native security equal the record; with ``descriptor`` the witness is the
    HELD handle (the metadata owner's own held-witness readers)."""
    import stat as _stat

    from literate_ai._filesystem import stat_is_link_or_reparse
    from literate_ai.adapters.project_layout_migration import (
        _held_lock_security,
        _held_witness,
    )

    try:
        node = (
            Path(lock).lstat()
            if descriptor is None
            else _held_witness(Path(lock), descriptor)
        )
    except FileNotFoundError as exc:
        raise ProjectLayoutPlanError(
            "foreign_state", "the issued lineage writer lock is gone"
        ) from exc
    if (
        stat_is_link_or_reparse(node)
        or not _stat.S_ISREG(node.st_mode)
        or [node.st_dev, node.st_ino, _stat.S_IMODE(node.st_mode)] != issued["node"]
        or _held_lock_security(Path(lock), descriptor) != issued["security"]
    ):
        raise ProjectLayoutPlanError(
            "foreign_state",
            "the lineage writer lock is not the metadata owner's issued node",
        )


def _replacement_candidates(steps) -> tuple:
    """S1a: the (kind, name) pairs whose reviewed replacement the CATALOG
    owner bound (its ``catalog-replacement`` effect rows), in plan order.
    Candidates only: the content owner admits each again itself."""
    from literate_ai.adapters.project_layout_catalog_replacement import KIND

    result = []
    for item in steps or ():
        if type(item) is dict:
            owner, effects = item.get("owner"), item.get("effects", ())
        else:
            owner = getattr(item, "owner", None)
            effects = getattr(item, "effects", ())
        if owner != "catalog":
            continue
        for row in effects:
            if type(row) is dict and row.get("kind") == KIND:
                kind, _sep, name = str(row.get("item")).partition(":")
                if (kind, name) not in result:
                    result.append((kind, name))
    return tuple(result)


def content_step(*, origin_provider=None, validator=None, after_phase=None):
    """The content owner step. Arguments are internal composition seams
    (tests model the initializing origin and inject validator outcomes and
    crash points); the public composer uses the defaults."""
    from literate_ai.adapters.project_layout_update import OwnerStep, StepPlan

    class ContentStep(OwnerStep):
        name = OWNER
        successor = True

        def _origin(self):
            from literate_ai.adapters.project_initialization import (
                discover_installed_initialization_origin,
            )

            return origin_provider or discover_installed_initialization_origin

        def _adapter(self, observation=None, renewals=None):
            from literate_ai.adapters.project_updates import (
                FilesystemProjectUpdateAdapter,
            )

            options = {"origin_provider": self._origin()}
            if observation is not None:
                options["_observation"] = observation
            if renewals:
                options["_producer_renewals"] = dict(renewals)
            return FilesystemProjectUpdateAdapter(**options)

        def plan(self, root: Path, decisions: dict) -> StepPlan:
            raise ProjectLayoutPlanError(
                "predecessor_unavailable",
                "the content step plans only after its layout predecessors",
            )

        def binds_local_edits(self, plan):
            """The dispositions THIS step's ISSUED plan bound into its own
            identity (``local_edit_dispositions`` in the identity record).
            Custody: ``plan.private`` must be the exact owner plan object
            this step issued; the dispositions AND the plan identity are
            recomputed from it and must equal ``plan.plan_identity``. A
            foreign owner, an unissued (copied/fabricated) plan object or a
            forged identity refuses typed (``local_edit_binding_invalid``);
            a blocked plan binds nothing. The native re-plan recomputes the
            dispositions from the moved bytes at the contained coordinate, so
            drift is ``closure_changed`` before any write."""
            from types import MappingProxyType

            if getattr(plan, "owner", None) != self.name:
                raise ProjectLayoutPlanError(
                    "local_edit_binding_invalid",
                    "the plan does not belong to the content owner",
                )
            if not plan.applicable or plan.private is None:
                return MappingProxyType({})
            return MappingProxyType(_issued_dispositions(plan))

        def plan_after(self, root: Path, decisions: dict, planned) -> StepPlan:
            """Plan inside the operation's shared G3 read ledger (a nested
            entry reuses an active one): every live node the content
            observation reads is charged there before the I/O."""
            from literate_ai.adapters.project_layout_framework_observation import (
                framework_read_budget,
            )

            with framework_read_budget():
                return self._plan_after(root, decisions, planned)

        def _plan_after(self, root: Path, decisions: dict, planned) -> StepPlan:
            from literate_ai.adapters.catalog_import import CatalogImportError
            from literate_ai.adapters.project_layout_composite_content import (
                plan_composite_content,
            )
            from literate_ai.adapters.project_layout_content_observation import (
                PredecessorUpdateObservation,
            )
            from literate_ai.adapters.project_layout_predecessor import (
                mark_prospective,
            )
            from literate_ai.adapters.project_reparenting import (
                RepositoryReparentError,
            )
            from literate_ai.adapters.project_update_journal import effect_rows
            from literate_ai.adapters.project_updates import ProjectUpdateError
            from literate_ai.adapters.repository_lineage import (
                GitRepositoryLineageError,
                RepositoryLineageStoreError,
            )
            from literate_ai.adapters.repository_updates import RepositoryUpdateError
            from literate_ai.adapters.update_merge import parse_resolutions
            from literate_ai.projects import ProjectError

            previous = next(
                (
                    item.predecessor
                    for item in reversed(tuple(planned))
                    if getattr(item, "predecessor", None) is not None
                ),
                None,
            )
            if previous is None:
                identity, blockers = _blocked(
                    "project.layout.predecessor_unavailable",
                    "no issued layout predecessor to plan content against",
                )
                return StepPlan(self.name, identity, (), False, blockers)
            choices, raw = _inputs()
            try:
                observation = PredecessorUpdateObservation(previous)
                # The validator's provider decision over the PLANNED policy
                # (the predecessor's own manifest), before any write.
                refused, pending = source_intelligence_gate(
                    observation.project(Path(root)).definition, Path(root)
                )
                pending = () if pending is None else (pending,)
                placements = local_edit_placements(planned, previous)
                # The producer records the renewal owner of this chain renews
                # (it issues no predecessor): classified at its recorded
                # post-renewal identity, as the native re-plan sees them.
                renewals = renewed_producer_records(planned)
                if refused:
                    observation.close()
                    identity = canonical_identity(
                        {"owner": OWNER, "blockers": list(refused)}
                    ).uri
                    return StepPlan(self.name, identity, (), False, refused)
                if _parents(Path(root), observation):
                    composite = plan_composite_content(
                        Path(root),
                        choices,
                        raw,
                        provider=_provider(),
                        origin_provider=self._origin(),
                        observation=observation,
                        materialized_at=_PROVENANCE.get(),
                        replacement_candidates=_replacement_candidates(planned),
                        producer_renewals=renewals,
                    )
                    effects = tuple(effect_rows(list(composite.writes)))
                    observation.close()
                    unresolved = unresolved_local_edit_conflicts(
                        composite.framework.files,
                        _composite_framework_resolutions(composite),
                        placements,
                    )
                    if unresolved:
                        return _local_edit_conflict_blocked(StepPlan, unresolved)
                    local_edits = _composite_local_edits(composite, placements)
                    identity = _composite_identity(
                        composite,
                        choices,
                        effects,
                        pending,
                        local_edits,
                        placements,
                        renewals,
                    )

                    composite_choices = dict(choices)
                    composite_placements = dict(placements)
                    composite_renewals = dict(renewals)

                    def recompute(
                        private,
                        effects,
                        choices=None,
                        pending=pending,
                        placements=None,
                    ):
                        if choices is None:
                            choices = composite_choices
                        if placements is None:
                            placements = composite_placements
                        mine = _composite_local_edits(private, placements)
                        return mine, _composite_identity(
                            private,
                            choices,
                            effects,
                            pending,
                            mine,
                            placements,
                            composite_renewals,
                        )

                    _issue(composite, identity, recompute)
                    return _step_plan(
                        StepPlan,
                        self.name,
                        identity,
                        effects,
                        True,
                        (),
                        composite,
                        pending=pending,
                    )
                refused = [key for key in _PARENT_CHOICES if choices[key]]
                if refused:
                    identity, blockers = _blocked(
                        "project.native_update_options",
                        "contained template updates do not change parent "
                        "selectors or create generation work: " + ", ".join(refused),
                    )
                    return StepPlan(self.name, identity, (), False, blockers)
                plan = self._adapter(observation, renewals).plan(Path(root))
                resolutions = {} if raw is None else parse_resolutions(raw, plan.files)
                effects = _effects(plan, root, choices, resolutions, observation)
                observation.close()
            except (
                ProjectUpdateError,
                ProjectError,
                ProjectLayoutPlanError,
                RepositoryLineageStoreError,
                RepositoryUpdateError,
                RepositoryReparentError,
                GitRepositoryLineageError,
                CatalogImportError,
            ) as exc:
                identity, blockers = _blocked(
                    exc.code, getattr(exc, "message", None) or str(exc)
                )
                return StepPlan(self.name, identity, (), False, blockers)
            mark_prospective(plan, previous)
            unresolved = unresolved_local_edit_conflicts(
                plan.files, resolutions, placements
            )
            if unresolved:
                return _local_edit_conflict_blocked(StepPlan, unresolved)
            local_edits = local_edit_dispositions(plan.files, resolutions, placements)
            identity = _identity(
                plan, choices, effects, pending, local_edits, placements, renewals
            )

            plan_choices = dict(choices)
            plan_resolutions = dict(resolutions)
            plan_placements = dict(placements)
            plan_renewals = dict(renewals)

            def recompute(
                private,
                effects,
                choices=None,
                pending=pending,
                resolutions=None,
                placements=None,
            ):
                if choices is None:
                    choices = plan_choices
                if resolutions is None:
                    resolutions = plan_resolutions
                if placements is None:
                    placements = plan_placements
                mine = local_edit_dispositions(private.files, resolutions, placements)
                return mine, _identity(
                    private, choices, effects, pending, mine, placements, plan_renewals
                )

            _issue(plan, identity, recompute)
            return _step_plan(
                StepPlan,
                self.name,
                identity,
                effects,
                True,
                (),
                plan,
                pending=pending,
            )

        def apply_bound(self, root: Path, bound: dict, decisions: dict, plan) -> dict:
            from literate_ai.adapters.project_update_apply import (
                apply_project_update,
            )
            from literate_ai.adapters.project_update_journal import (
                ContentJournal,
                _require_custody,
            )
            from literate_ai.adapters.project_updates import ProjectUpdateError
            from literate_ai.adapters.project_validation import ProjectValidationError
            from literate_ai.adapters.update_merge import parse_resolutions

            root = Path(root)
            choices, raw = _inputs(plan.get("content_decisions") or None)
            try:
                _require_custody(root)
                if _live_parents(root):
                    return self._apply_composite(root, bound, choices, raw, plan)
                # The bound renewal step's recorded post-renewal identities
                # (re-planned and identity-checked by the composer): the live
                # renewed records must already BE them (else typed refusal).
                renewals = renewed_producer_records((plan or {}).get("steps"))
                live = self._adapter(None, renewals).plan(root)
                resolutions = {} if raw is None else parse_resolutions(raw, live.files)
                effects = _effects(live, root, choices, resolutions)
                # The bound (re-planned, identity-checked) framework rows; the
                # dispositions are recomputed from the MOVED bytes at each
                # destination, so drift there is closure_changed here.
                placements = local_edit_placements((plan or {}).get("steps"))
                if _identity(
                    live,
                    choices,
                    effects,
                    _live_pending(root),
                    local_edit_dispositions(live.files, resolutions, placements),
                    placements,
                    renewals,
                ) != bound["plan_identity"] or list(effects) != list(bound["effects"]):
                    raise ProjectLayoutPlanError(
                        "closure_changed",
                        "the content owner's fresh native plan differs from the "
                        "bound prospective plan",
                    )
                applied = apply_project_update(
                    live,
                    root,
                    adopt_added=choices["adopt_added"],
                    resolutions=resolutions,
                    validator=validator or _validator,
                    _journal=ContentJournal(
                        root,
                        bound["plan_identity"],
                        expected=list(bound["effects"]),
                        after_phase=after_phase,
                    ),
                )
            except (ProjectUpdateError, ProjectValidationError) as exc:
                raise ProjectLayoutPlanError(
                    "content_refused", f"{exc.code}: {exc.message}"
                ) from exc
            return applied.to_dict()

        def _apply_composite(
            self, root: Path, bound: dict, choices, raw, plan: dict
        ) -> dict:
            """The composite content's NATIVE re-plan (predecessors published),
            exact identity and effect equality with the bound plan, the owners'
            pre-write checks, then ONE journaled apply under the lineage
            writer's lock, with the composite validator (no side writes)."""
            from literate_ai._cache_lock import CacheLockError, exclusive_cache_lock
            from literate_ai.adapters.catalog_import import CatalogImportError
            from literate_ai.adapters.project_layout_composite_content import (
                composite_validator,
                plan_composite_content,
            )
            from literate_ai.adapters.project_reparenting import (
                RepositoryReparentError,
            )
            from literate_ai.adapters.project_update_compatibility import (
                require_selected_skill_closure,
            )
            from literate_ai.adapters.project_update_journal import (
                ContentJournal,
                effect_rows,
            )
            from literate_ai.adapters.project_updates import ProjectUpdateError
            from literate_ai.adapters.project_validation import ProjectValidationError
            from literate_ai.adapters.repository_lineage import (
                GitRepositoryLineageError,
                RepositoryLineageStoreError,
                _lineage_writer_lock_path,
            )
            from literate_ai.adapters.repository_updates import RepositoryUpdateError
            from literate_ai.adapters.roadmap_dependencies import (
                require_project_roadmap_acyclic,
            )
            from literate_ai.application.roadmap_dependencies import (
                RoadmapDependencyError,
            )

            # The ONE bound provenance timestamp (owner input fixed at planning).
            stamps = [
                row["bound"]["materialized_at"]
                for row in bound["effects"]
                if row.get("proof") == "provenance" and "bound" in row
            ]
            try:
                # The bound renewal step's recorded producer pairs, exactly
                # as the contained apply binds them (the live pair must
                # already BE the recorded post-renewal identity).
                renewals = renewed_producer_records((plan or {}).get("steps"))
                composite = plan_composite_content(
                    root,
                    choices,
                    raw,
                    provider=_provider(),
                    origin_provider=self._origin(),
                    materialized_at=stamps[0] if len(stamps) == 1 else None,
                    replacement_candidates=_replacement_candidates(
                        (plan or {}).get("steps")
                    ),
                    producer_renewals=renewals,
                )
                effects = effect_rows(list(composite.writes))
                placements = local_edit_placements((plan or {}).get("steps"))
                if _composite_identity(
                    composite,
                    choices,
                    effects,
                    _live_pending(root),
                    _composite_local_edits(composite, placements),
                    placements,
                    renewals,
                ) != bound["plan_identity"] or effects != list(bound["effects"]):
                    raise ProjectLayoutPlanError(
                        "closure_changed",
                        "the composite content's fresh native plan differs from "
                        "the bound prospective plan",
                    )
                # The owners' pre-write checks over the one prospective tree
                # (catalog and framework writes together, as the sequential
                # composite sees them after its catalog stage).
                require_selected_skill_closure(root, composite.write_content)
                try:
                    require_project_roadmap_acyclic(root, composite.write_content)
                except RoadmapDependencyError as exc:
                    raise ProjectUpdateError(exc.code, exc.message) from exc
                # The lineage writer's lock endpoint is the METADATA owner's
                # issued L3 coordinate (its recorded lock custody), never
                # created or replaced here: opened existing-only, the held
                # descriptor and the named node equal that record before,
                # while held, and after release.
                lock = _lineage_writer_lock_path(root)
                issued = issued_lineage_lock(root, plan, lock)
                held: list[int] = []
                require_lineage_lock(lock, issued)
                with exclusive_cache_lock(
                    lock, existing_only=True, on_locked=held.append
                ):
                    require_lineage_lock(lock, issued, held[0])
                    journal = ContentJournal(
                        root,
                        bound["plan_identity"],
                        expected=list(bound["effects"]),
                        after_phase=after_phase,
                    ).apply(
                        list(composite.writes),
                        validator=validator or composite_validator,
                    )
                    require_lineage_lock(lock, issued, held[0])
                require_lineage_lock(lock, issued)
            except (
                ProjectUpdateError,
                ProjectValidationError,
                RepositoryUpdateError,
                RepositoryReparentError,
                RepositoryLineageStoreError,
                GitRepositoryLineageError,
                CatalogImportError,
                CacheLockError,
            ) as exc:
                raise ProjectLayoutPlanError(
                    "content_refused",
                    f"{getattr(exc, 'code', 'cache_lock')}: "
                    f"{getattr(exc, 'message', None) or exc}",
                ) from exc
            return {
                **composite.record(),
                "applied": [write["path"] for write in composite.writes],
                "journal": journal,
            }

        def applied(self, root: Path, plan_identity: str) -> bool:
            from literate_ai.adapters.project_update_journal import (
                applied_content_update,
            )
            from literate_ai.projects import ProjectConfigurationStore

            context = ProjectConfigurationStore.context(Path(root))
            if context.framework_root == context.root:
                return False  # no contained framework root: nothing was written
            return applied_content_update(Path(root), plan_identity)

        def protected_names(self, root: Path, plan_identity: str) -> dict:
            from literate_ai.adapters.project_update_journal import protected_names

            return protected_names(Path(root), plan_identity)

        def compensate(self, root: Path, plan_identity: str) -> dict:
            from literate_ai.adapters.project_update_journal import (
                recover_content_update,
            )

            report = recover_content_update(Path(root), plan_identity)
            if not report["complete"]:
                raise ProjectLayoutPlanError(
                    "foreign_state",
                    "content recovery preserved foreign changes: "
                    + ", ".join(row["path"] for row in report["foreign"]),
                )
            return report

        def archive(self, root: Path, plan_identity: str) -> dict:
            import os

            from literate_ai.adapters.project_update_journal import (
                _decode_intent,
                _marker,
                journal_path,
            )

            journal = journal_path(Path(root), plan_identity)
            if not os.path.lexists(journal):
                return {"journal": None, "retained": False}  # nothing to write
            intent = _decode_intent(journal, plan_identity)
            if os.path.lexists(journal / "rolled-back"):
                raise ProjectLayoutPlanError(
                    "recovery_conflict", "a rolled-back content journal never commits"
                )
            _marker(journal, "completed", plan_identity, intent["digest"])
            return {"journal": str(journal), "retained": True}

    return ContentStep()


__all__ = [
    "OWNER",
    "local_edit_coordinates",
    "local_edit_placements",
    "local_edit_dispositions",
    "SOURCE_INTELLIGENCE_RENEWAL",
    "canonical_provenance_time",
    "content_inputs",
    "content_step",
    "issued_lineage_lock",
    "require_lineage_lock",
    "source_intelligence_gate",
]

"""The update composer's renewal ``OwnerStep`` (PROJECT-LAYOUT-001 S6, D1 = A).

The renewal owner renews the framework-placed Component lock/audit pairs
through the NORMAL producer (``FilesystemComponentLockPlanner`` preparation,
``operate_component_lock`` check, ``renew_placed_framework_component``
publication). It plans after the framework step, against the framework
owner's issued predecessor P_fw.

PLAN (read-only). For every placed Component endpoint of the framework owner's
own prospective selection, and each of its producer targets, the owner issues
ONE closed semantic input set, the complete input evidence of the normal
producer:

- ``inputs``: the producer's own resolution plan identity (which binds every
  authoring, Flavor revision and source, the effective authority graph, i.e.
  the catalog and its lineage, the defaults it consumed and the resolver), and
  its named parts: target, target profile, selection policy, catalog, catalog
  audit, root authoring, resolver; plus the producer's DERIVED lock and audit
  identities of that preparation;
- ``context``: project id, default Flavor selectors, the requested selectors
  (none: the producer's defaults) and the Flavor roots at their CONTAINED
  coordinates (from P_fw's planned manifest);
- ``producer``: the code identity of the deterministic producer action;
- ``outputs``: the lock/audit coordinates, derived from the framework owner's
  own original-producer placement rows for this Component and target;
- ``before``: the bytes identity each output will hold when the framework
  owner has placed it (P_fw's planned bytes, equal to the live pair);
- ``action``: ``current`` or ``renew``, the producer's own check result;
- ``after``: the bytes identity each output holds once the action ran
  (``before`` for ``current``; the original publication's exact after-images
  for ``renew``). The content owner of the same update classifies a renewed
  output by this record (``renewed_producer_records``), never by its name.

The preparation runs over the LIVE (pre-placement) Component nodes the
framework owner will place; the prepared object is marked prospective, so the
renewal mutators refuse it (``refuse_prospective``). Nothing is written.

APPLY (``apply_bound``, under the composer's L1, after the framework step
placed): the SAME producer prepares NATIVELY at each placed coordinate; the
whole native effect list must EQUAL the bound list (no normalization at all).
Only then does each pair renew through ``renew_placed_framework_component``
(its journal binds this step's bound identity). The outcome reports the
ACTUAL after identities read from the published pair, never a prediction.

Recovery is the framework owner's: ``recover_framework_authority`` already
recovers its renewals (design §7.1, no double renewal recovery).
"""

from __future__ import annotations

import hashlib
import os
from pathlib import Path

from literate_ai.adapters.project_layout_planning import ProjectLayoutPlanError
from literate_ai.contracts import canonical_identity

OWNER = "renewal"
_PROOF = "P7"
_EFFECT = "literate-ai/project-layout-renewal-input@1"
_RENEWAL_PREFIX = "framework-renewal-"


def _fail(code, message):
    raise ProjectLayoutPlanError(code, message)


def _blocked(code: str, message: str, rows=()) -> tuple[str, tuple[dict, ...]]:
    blockers = (
        {"code": code, "path": "litai", "owner": OWNER, "reason": message},
        *rows,
    )
    identity = canonical_identity({"owner": OWNER, "blockers": list(blockers)}).uri
    return identity, blockers


def producer_identity() -> str:
    """Code identity of the deterministic producer action (no callbacks)."""
    from literate_ai.adapters import component_lock_operations as operations
    from literate_ai.adapters import project_layout_catalog_renewal as catalog
    from literate_ai.adapters import project_layout_framework_renewal as renewal
    from literate_ai.adapters import project_layout_pair_publication as publication
    from literate_ai.adapters import project_layout_renewal_security as renewal_security
    from literate_ai.adapters.component_lock_planning import (
        FilesystemComponentLockPlanner,
    )
    from literate_ai.application.component_lock_resolution import (
        ComponentLockResolver,
    )

    functions = (
        operations.prepare_component_lock,
        operations.operate_component_lock,
        operations._operate_component_lock,
        FilesystemComponentLockPlanner.snapshot,
        FilesystemComponentLockPlanner.plan_with_snapshot,
        FilesystemComponentLockPlanner.plan_snapshot,
        ComponentLockResolver.resolve,
        # The framework-placed path ...
        renewal.renew_placed_framework_component,
        renewal._renew_prepared_component,
        renewal._stage,
        renewal._decode,
        renewal._write_marker,
        renewal._marker_current,
        # ... and the catalog-placed path actually invoked for P_cat pairs.
        catalog.renew_placed_catalog_component,
        catalog._stage,
        catalog._decode,
        catalog._guard,
        catalog._write_marker,
        catalog._marker_present,
        publication.publish_prepared_pair,
    )
    digest = hashlib.sha256()
    # One pass, memoized for THIS call only (shared closure DAGs).
    fingerprinter = renewal_security.Fingerprinter()
    for function in functions:
        invoked = getattr(function, "__wrapped__", function)
        digest.update(function.__qualname__.encode("utf-8") + b"\0")
        # Deterministic (``marshal`` output varies with live refcounts) and
        # complete: code (incl. exception table, consts recursively),
        # defaults, keyword defaults and closure cell contents.
        digest.update(
            renewal_security.function_fingerprint(invoked, fingerprinter).encode()
        )
    # Constraint 4: the rewrite-security path both owners invoke, as its
    # CURRENT whole closure: functions (code and defaults), private helpers,
    # policy VALUES and module references (a changed global changes this).
    for part in renewal_security.closure_identity_parts(fingerprinter):
        digest.update(part + b"\0")
    return "sha256:" + digest.hexdigest()


def _inputs(prepared) -> dict:
    plan = prepared.plan
    return {
        "resolution_plan": plan.identity.uri,
        "target": plan.target_name,
        "target_profile": plan.target_profile_identity.uri,
        "selection_policy": plan.selection_policy_identity.uri,
        "catalog": plan.catalog_identity.uri,
        "catalog_audit": prepared.catalog_snapshot.catalog_audit_identity.uri,
        "root_authoring": plan.root_authoring_identity.uri,
        "resolver": plan.resolver_identity.uri,
        "derived_lock": prepared.result.lock.identity.uri,
        "derived_audit": prepared.result.catalog_audit.identity.uri,
    }


def _context(definition) -> dict:
    return {
        "project_id": definition.project_id,
        "default_flavors": list(definition.default_flavor_selectors),
        "flavors": [],
        "flavor_roots": list(definition.flavor_roots),
        "lineage_catalog_reuse": False,
    }


def _prepare(component_root: Path, target: str, root: Path, flavor_roots):
    from literate_ai.adapters import component_lock_operations as operations
    from literate_ai.adapters.component_lock_planning import (
        FilesystemComponentLockPlanner,
    )

    planner = FilesystemComponentLockPlanner()
    roots = tuple(root / path for path in flavor_roots)
    prepared = operations.prepare_component_lock(
        component_root,
        target=target,
        flavors=(),
        flavor_roots=roots,
        planner=planner,
    )
    return prepared, planner, roots


def _check(prepared, planner, roots, target) -> str:
    """The producer's own check (no writes, no locks): ``current``/``renew``."""
    from literate_ai.adapters import component_lock_operations as operations

    report, status = operations.operate_component_lock(
        prepared,
        target=target,
        flavors=(),
        flavor_roots=roots,
        planner=planner,
        check=True,
        difference=False,
    )
    if (
        type(status) is not int
        or status not in (0, 1)
        or type(report) is not dict
        or report.get("mode") != "check"
        or report.get("target") != target
        or report.get("current") is not (status == 0)
    ):
        _fail(
            "closure_changed",
            "the normal producer check contradicts its preparation",
        )
    return "current" if status == 0 else "renew"


def _bytes_identity(path: Path) -> str:
    from literate_ai.adapters import project_layout_migration as filesystem

    return filesystem._identity(filesystem._file(path)[1])


def _after(prepared, *, lock: str, audit: str, before: dict, action: str) -> dict:
    """The bytes identity each output holds once this owner's action ran.

    ``current``: the producer writes nothing, so each output keeps ``before``.
    ``renew``: the exact after-images the ORIGINAL renewal publication stages
    for this preparation (``renew_placed_framework_component`` /
    ``renew_placed_catalog_component``: the canonical lock and catalog-audit
    bytes plus one newline; their publication refuses any other bytes). The
    preparation is the one ``derived_lock``/``derived_audit`` bind, so the
    prospective and native rows agree exactly. A later owner of the SAME
    update (content) reads these post-renewal identities from this row, never
    from names; the live pair is re-proved against them at its apply."""
    if action == "current":
        return dict(sorted(before.items()))
    from literate_ai.contracts import canonical_json_bytes

    payloads = {
        lock: canonical_json_bytes(prepared.result.lock.to_dict()) + b"\n",
        audit: canonical_json_bytes(prepared.result.catalog_audit.to_dict()) + b"\n",
    }
    if set(payloads) != set(before):
        _fail("closure_changed", "the producer pair is not this row's outputs")
    return {
        path: "sha256:" + hashlib.sha256(payload).hexdigest()
        for path, payload in sorted(payloads.items())
    }


def _row(
    *,
    destination,
    source,
    target,
    prepared,
    definition,
    outputs,
    before,
    action,
    lock,
    audit,
):
    return {
        "kind": "producer-renewal",
        "schema": _EFFECT,
        "path": destination,
        "source": source,
        "target": target,
        "inputs": _inputs(prepared),
        "context": _context(definition),
        "producer": producer_identity(),
        "outputs": sorted(outputs),
        "before": dict(sorted(before.items())),
        "action": action,
        # The post-renewal identity of every output (``_after``).
        "after": _after(prepared, lock=lock, audit=audit, before=before, action=action),
        "proof": _PROOF,
    }


def _framework_plan(planned):
    rows = [item for item in planned if item.owner == "framework"]
    return rows[0] if len(rows) == 1 else None


def _endpoints(root: Path, framework):
    """The framework owner's OWN prospective selection, re-observed against
    the predecessor it planned against; it must be the same plan."""
    from literate_ai.adapters.project_layout_framework_ingress import (
        close_observed_framework_selection,
        observe_existing_framework_authority,
    )
    from literate_ai.adapters.project_layout_planning import observe_project_layout
    from literate_ai.adapters.project_layout_predecessor import (
        require_original_predecessor,
    )

    value = require_original_predecessor(framework.predecessor)
    if value.owner != "framework" or value.previous is None:
        _fail("predecessor_invalid", "renewal needs the issued P_fw")
    from literate_ai.adapters.project_layout_framework_step import (
        applied_admissions,
    )

    public, selection = observe_existing_framework_authority(
        observe_project_layout(root, predecessor=value.previous),
        **applied_admissions(root, value.previous),
        # The framework step's own composed mode (S1b), so the identity is
        # the SAME selection's.
        successor_consumers=True,
    )
    try:
        if public["plan_identity"] != framework.plan_identity or (
            value.plan_identity != framework.plan_identity
        ):
            _fail(
                "closure_changed",
                "the framework owner's selection changed during renewal planning",
            )
        rows = []
        for endpoint in selection.component_endpoints:
            rows.append(
                (
                    endpoint.source_root,
                    endpoint.destination_root,
                    tuple(endpoint.target_names),
                )
            )
        return public, tuple(rows)
    finally:
        close_observed_framework_selection(selection)


def _producer_rows(public, source_root):
    """The framework owner's original-producer placement rows of one
    Component: source coordinate -> placed coordinate."""
    rows = {}
    for group in ("placements", "owned_placements"):
        for source, row in public.get(group, {}).items():
            if row.get("owner") == "original-component-producer" and source.startswith(
                source_root + "/"
            ):
                rows[source] = row
    return rows


def _catalog_endpoints(root: Path, catalog, decisions):
    """The catalog owner's OWN prospective selection, re-planned against the
    predecessor P_cat was planned against, with the same reference approval
    rule as its step (the operator's approvals this owner's plan requires);
    it must be the same plan."""
    from literate_ai.adapters.project_layout_planning import (
        plan_contained_catalog_continuation,
    )
    from literate_ai.adapters.project_layout_predecessor import (
        require_original_predecessor,
    )

    value = require_original_predecessor(catalog.predecessor)
    if value.owner != "catalog" or value.previous is None:
        _fail("predecessor_invalid", "catalog renewal needs the issued P_cat")
    approved = tuple(decisions.get("rewrite_reference", ()))
    public, selection = plan_contained_catalog_continuation(
        root, (), predecessor=value.previous
    )
    wanted = {row["path"] for row in public.get("blocked_references", ())}
    references = tuple(path for path in approved if path in wanted)
    if references:
        public, selection = plan_contained_catalog_continuation(
            root, references, predecessor=value.previous
        )
    if (
        public["plan_identity"] != catalog.plan_identity
        or value.plan_identity != catalog.plan_identity
    ):
        _fail(
            "closure_changed",
            "the catalog owner's selection changed during renewal planning",
        )
    return public, tuple(
        (e.source_root, e.destination_root, tuple(e.target_names))
        for e in selection.component_endpoints
    )


def _placed_rows(owner, public, source_root):
    """The placing owner's own rows for one Component's producer pair."""
    if owner == "framework":
        return _producer_rows(public, source_root)
    return {
        source: row
        for source, row in public.get("placements", {}).items()
        if source.startswith(source_root + "/")
    }


def plan_renewal(root: Path, planned, decisions=None):
    """The renewal owner's prospective plan (read-only); returns
    ``(identity, effects, blockers)``. Framework renewals follow P_fw;
    catalog renewals (when the catalog owner issued P_cat) follow P_cat."""
    from literate_ai.adapters import component_lock_operations as operations
    from literate_ai.adapters.project_layout_predecessor import mark_prospective
    from literate_ai.projects import ProjectConfigurationStore

    root = Path(root)
    decisions = dict(decisions or {})
    framework = _framework_plan(planned)
    if framework is None or not framework.applicable or framework.predecessor is None:
        identity, blockers = _blocked(
            "project.layout.predecessor_unavailable",
            "renewal plans only after the framework owner issued P_fw",
        )
        return identity, (), blockers
    catalogs = [item for item in planned if item.owner == "catalog"]
    catalog = catalogs[0] if catalogs and catalogs[0].predecessor is not None else None
    if catalogs and not catalogs[0].applicable:
        identity, blockers = _blocked(
            "project.layout.predecessor_unavailable",
            "renewal plans only after an applicable catalog step",
        )
        return identity, (), blockers
    if _already_applied(framework):
        # int8 completed framework PREFIX: the placing journals already
        # exist natively, so the renewal input set is the SAME native producer
        # rows the bound apply re-derives (``native_renewal_rows``), never a
        # prospective re-observation of an applied owner.
        catalog_identity = None
        if catalogs:
            if _already_applied(catalogs[0]):
                catalog_identity = catalogs[0].plan_identity
            elif catalogs[0].predecessor is not None:
                _fail(
                    "predecessor_invalid",
                    "a prospective catalog step cannot precede an applied framework",
                )
        framework.predecessor.require_current()
        rows, _prepared = native_renewal_rows(
            root, framework.plan_identity, catalog_identity
        )
        return (
            _identity(framework.plan_identity, catalog_identity, rows),
            tuple(rows),
            (),
        )
    value = framework.predecessor
    value.require_current()
    native_catalog = []
    if catalogs and _already_applied(catalogs[0]):
        # int9 completed CATALOG-ONLY PREFIX under the default steps: the
        # catalog owner's placed journal already exists natively (its APPLIED
        # link), so its renewal rows are the SAME native producer rows the
        # bound apply re-derives from that journal (``native_renewal_rows``
        # catalog branch); the applied catalog is never re-planned
        # prospectively. Only the framework owner plans prospectively.
        # int11: under the framework predecessor's PLANNED definition (the
        # manifest the bound apply re-derives these rows under, after the
        # framework owner rewrote it), never the live pre-framework manifest.
        catalogs[0].predecessor.require_current()
        native_catalog, _prepared = native_renewal_rows(
            root,
            None,
            catalogs[0].plan_identity,
            definition=value.snapshot.definition,
        )
        catalog = None
    owners = []
    if catalog is not None:
        catalog.predecessor.require_current()
        owners.append(
            (
                "catalog",
                catalog.predecessor,
                *_catalog_endpoints(root, catalog, decisions),
            )
        )
    owners.append(("framework", value, *_endpoints(root, framework)))
    live = ProjectConfigurationStore.discover(root)
    planned_definition = value.snapshot.definition
    if live is None or live.root != root:
        _fail("closure_changed", "renewal project root changed")
    if live.definition.project_id != planned_definition.project_id or tuple(
        live.definition.default_flavor_selectors
    ) != tuple(planned_definition.default_flavor_selectors):
        _fail(
            "closure_changed",
            "the planned project context differs from the producer's live context",
        )
    effects = list(native_catalog)
    for owner, issued, public, endpoints in owners:
        for source, destination, targets in endpoints:
            producer = _placed_rows(owner, public, source)
            for target in targets:
                prepared, planner, roots = _prepare(
                    root / source, target, root, live.definition.flavor_roots
                )
                # The PROSPECTIVE preparation never applies (constraint 2).
                mark_prospective(prepared, issued)
                lock = operations.ComponentLockStore(root / source).path
                audit = operations.ComponentResolutionAuditStore(
                    root / source, target
                ).path
                coordinates = {
                    path.relative_to(root).as_posix() for path in (lock, audit)
                }
                if not coordinates <= set(producer):
                    _fail(
                        "closure_changed",
                        f"the producer pair is outside the {owner} owner's "
                        "placement inventory",
                    )
                outputs, before = [], {}
                for coordinate in sorted(coordinates):
                    placed = producer[coordinate]["destination"]
                    planned_bytes = issued.contents.get(placed)
                    if planned_bytes is None:
                        _fail(
                            "predecessor_invalid",
                            f"the {owner} predecessor does not place {placed}",
                        )
                    identity = "sha256:" + hashlib.sha256(planned_bytes).hexdigest()
                    if identity != _bytes_identity(root / coordinate):
                        _fail(
                            "closure_changed",
                            "the live producer pair differs from the placed bytes",
                        )
                    outputs.append(placed)
                    before[placed] = identity
                lock_at = producer[lock.relative_to(root).as_posix()]["destination"]
                audit_at = producer[audit.relative_to(root).as_posix()]["destination"]
                effects.append(
                    {
                        **_row(
                            destination=destination,
                            source=source,
                            target=target,
                            prepared=prepared,
                            definition=planned_definition,
                            outputs=outputs,
                            before=before,
                            action=_check(prepared, planner, roots, target),
                            lock=lock_at,
                            audit=audit_at,
                        ),
                        "placed_by": owner,
                    }
                )
    if catalogs and _already_applied(catalogs[0]):
        catalog_identity = catalogs[0].plan_identity
    else:
        catalog_identity = None if catalog is None else catalog.plan_identity
    identity = _identity(framework.plan_identity, catalog_identity, effects)
    return identity, tuple(effects), ()


def _already_applied(item) -> bool:
    return [row.get("kind") for row in item.effects] == ["already-applied"]


def _identity(framework, catalog, effects) -> str:
    return canonical_identity(
        {
            "owner": OWNER,
            "framework": framework,
            "catalog": catalog,
            "effects": list(effects),
        }
    ).uri


def _framework_marker(journal: Path, intent: dict, name: str) -> bool:
    """The framework owner's canonical marker reader: False when absent, True
    only for its owner-issued marker of THIS intent (v4: its own creation
    witness; older: exact owner bytes); anything else refuses."""
    from literate_ai.adapters import project_layout_framework_transaction as tx

    if not os.path.lexists(journal / name):
        return False
    tx.marker_witness(journal, intent, name)
    return True


def _native_pairs(root: Path, framework_identity: str, catalog_identity):
    """(placing owner, source, destination, target) from each placing
    owner's PLACED journal, in the planning order (catalog, framework).
    Placement is proved by each owner's ONE canonical marker reader."""
    from literate_ai.adapters import project_layout_continuation as continuation
    from literate_ai.adapters import project_layout_framework_transaction as tx

    pairs = []
    if catalog_identity is not None:
        if not os.path.lexists(continuation.journal_path(root, catalog_identity)):
            # No catalog journal binds this identity: typed, before the
            # owner's decoder walks a coordinate that does not exist.
            _fail("closure_changed", "renewal needs the catalog owner's placement")
        parent, intent = continuation._decode_intent(root, catalog_identity)
        if not continuation.marker_present(
            parent, intent, "completed"
        ) or continuation.marker_present(parent, intent, "rolled-back"):
            _fail("closure_changed", "renewal needs the catalog owner's placement")
        pairs.extend(
            ("catalog", row["source_root"], row["destination_root"], target)
            for row in intent["components"]
            for target in row["target_names"]
        )
    if framework_identity is None:
        # Catalog-only native rows (a completed catalog prefix before a
        # prospective framework step); the framework rows follow P_fw.
        return pairs
    journal, frame = tx._decode(root, framework_identity)
    if not _framework_marker(journal, frame, "placed") or _framework_marker(
        journal, frame, "rolled-back"
    ):
        _fail("closure_changed", "renewal needs the framework owner's placed journal")
    pairs.extend(
        ("framework", row["source_root"], row["destination_root"], target)
        for row in frame["components"]
        for target in row["target_names"]
    )
    return pairs


def native_renewal_rows(
    root: Path, framework_identity: str, catalog_identity=None, *, definition=None
):
    """The SAME producer, natively at each Component the placing owners'
    journals record (read-only). ``definition``: the planned project
    definition a prospective framework predecessor will make live (catalog-
    only prefix planning); None = the live manifest (the bound apply)."""
    from literate_ai.adapters import component_lock_operations as operations
    from literate_ai.projects import ProjectConfigurationStore

    root = Path(root)
    live = ProjectConfigurationStore(root).read().definition
    if definition is None:
        definition = live
    elif framework_identity is not None:
        _fail("closure_changed", "a planned definition binds catalog-only rows")
    rows, prepared_rows = [], []
    for owner, source, destination, target in _native_pairs(
        root, framework_identity, catalog_identity
    ):
        # The producer prepares under the LIVE flavor roots (as the
        # prospective framework rows do); the row records ``definition``.
        prepared, planner, roots = _prepare(
            root / destination, target, root, live.flavor_roots
        )
        lock = operations.ComponentLockStore(prepared.component_root)
        audit = operations.ComponentResolutionAuditStore(
            prepared.component_root, target
        )
        outputs = [
            path.relative_to(root).as_posix() for path in (lock.path, audit.path)
        ]
        before = {path: _bytes_identity(root / path) for path in outputs}
        rows.append(
            {
                **_row(
                    destination=destination,
                    source=source,
                    target=target,
                    prepared=prepared,
                    definition=definition,
                    outputs=outputs,
                    before=before,
                    action=_check(prepared, planner, roots, target),
                    lock=outputs[0],
                    audit=outputs[1],
                ),
                "placed_by": owner,
            }
        )
        prepared_rows.append(prepared)
    return rows, prepared_rows


def _framework_identity(plan) -> str:
    identities = {row["owner"]: row["plan_identity"] for row in plan["steps"]}
    if "framework" not in identities:
        _fail("predecessor_unavailable", "no bound framework step")
    return identities["framework"]


def _catalog_identity(plan):
    """The bound catalog step's identity when it PLACES (issued P_cat), else
    None (absent, or its owner-issued no-op statement)."""
    rows = [row for row in plan["steps"] if row["owner"] == "catalog"]
    if not rows:
        return None
    effects = rows[0]["effects"]
    if len(effects) == 1 and effects[0].get("kind") == "catalog-no-op":
        return None
    return rows[0]["plan_identity"]


def renewal_journals(root: Path, plan_identity: str) -> list[Path]:
    """Renewal journals bound to THIS step identity (catalog, then framework),
    each through its renewal owner's ORIGINAL canonical decoders and shared
    native witness proof; foreign data under either prefix refuses."""
    catalog, framework = _bound_journals(Path(root), plan_identity)
    return [*catalog, *framework]


def _bound_journals(root: Path, plan_identity: str):
    from literate_ai.adapters.project_layout_catalog_renewal import (
        bound_catalog_renewal_journals,
    )
    from literate_ai.adapters.project_layout_framework_renewal import (
        bound_renewal_journals,
    )

    return (
        bound_catalog_renewal_journals(root, plan_identity),
        bound_renewal_journals(root, plan_identity),
    )


def admit_renewal_residue(root: Path, base: Path, expected: str) -> set[str]:
    """Names (relative to ``base``: the placed ``litai`` or the metadata
    journal's ``future``) the metadata rollback may carry as THIS step's
    retained residue after the placing owners' recoveries ROLLED BACK its
    renewals (G8, design §7.2).

    Only the renewal journals bound to ``expected`` (the renewal step
    identity), discovered at ``base`` and proved by each renewal owner's
    ORIGINAL decoders (each placing owner's journal decoded at the SAME base)
    and shared canonical predicates; each must carry its canonical
    ``rolled-back`` marker with every preimage restored, and its CLOSING
    membership must be exactly the validated members. Unbound or foreign
    journals are never admitted.
    """
    from literate_ai.adapters.project_layout_catalog_renewal import (
        rolled_back_catalog_renewal_residue,
    )
    from literate_ai.adapters.project_layout_framework_renewal import (
        rolled_back_renewal_residue,
    )

    root, base = Path(root).absolute(), Path(base).absolute()
    moved = None if base == root / "litai" else base
    names = set()
    for residue in (
        rolled_back_catalog_renewal_residue(root, expected, moved),
        rolled_back_renewal_residue(root, expected, moved),
    ):
        for journal, members in residue:
            prefix = journal.relative_to(base).as_posix()
            names |= {prefix} | {f"{prefix}/{name}" for name in members}
    return names


def renewal_step():
    from literate_ai.adapters.project_layout_update import OwnerStep, StepPlan

    class RenewalStep(OwnerStep):
        name = OWNER
        successor = True

        def plan(self, root: Path, decisions: dict) -> StepPlan:
            raise ProjectLayoutPlanError(
                "predecessor_unavailable",
                "the renewal step plans only after the framework predecessor",
            )

        def plan_after(self, root: Path, decisions: dict, planned) -> StepPlan:
            try:
                identity, effects, blockers = plan_renewal(
                    Path(root), planned, decisions
                )
            except ProjectLayoutPlanError as exc:
                identity, blockers = _blocked(exc.code, str(exc))
                effects = ()
            return StepPlan(
                self.name, identity, tuple(effects), not blockers, tuple(blockers)
            )

        def apply_bound(self, root: Path, bound: dict, decisions: dict, plan) -> dict:
            from literate_ai.adapters.project_layout_catalog_renewal import (
                renew_placed_catalog_component,
            )
            from literate_ai.adapters.project_layout_framework_renewal import (
                renew_placed_framework_component,
            )
            from literate_ai.adapters.project_layout_lease import (
                current_layout_lease,
            )

            root = Path(root)
            framework = _framework_identity(plan)
            catalog = _catalog_identity(plan)
            rows, prepared = native_renewal_rows(root, framework, catalog)
            if (
                rows != list(bound["effects"])
                or _identity(framework, catalog, rows) != bound["plan_identity"]
            ):
                raise ProjectLayoutPlanError(
                    "closure_changed",
                    "the renewal owner's fresh native input set differs from the "
                    "bound prospective input set",
                )
            lease = current_layout_lease(root)
            pairs = []
            for row, value in zip(rows, prepared, strict=True):
                if row["placed_by"] == "catalog":
                    # The catalog renewal journal (@3) binds this step, the
                    # catalog journal it names, and its framework successor.
                    result = renew_placed_catalog_component(
                        root,
                        catalog,
                        prepared=value,
                        layout_lease=lease,
                        successor_plan_identity=framework,
                        bound=bound["plan_identity"],
                    )
                else:
                    result = renew_placed_framework_component(
                        root,
                        framework,
                        prepared=value,
                        layout_lease=lease,
                        bound=bound["plan_identity"],
                    )
                # The producer's result: ``current`` is the pair's state AFTER
                # the call (always True on success); ``writes`` is the action
                # it actually took. The bound action ``renew`` must be exactly
                # a write and ``current`` exactly none (rs1: comparing
                # ``current`` to the PRE-call action refused every renewal).
                if result.get("current") is not True or result.get("writes") is not (
                    row["action"] == "renew"
                ):
                    raise ProjectLayoutPlanError(
                        "closure_changed",
                        "the producer action differs from the bound action",
                    )
                pairs.append(
                    {
                        "component": row["path"],
                        "placed_by": row["placed_by"],
                        "target": row["target"],
                        "action": row["action"],
                        "journal": result["journal"],
                        # ACTUAL after identities, read from the published pair.
                        "after": {
                            path: _bytes_identity(root / path)
                            for path in row["outputs"]
                        },
                    }
                )
            return {"renewed": pairs, "qualification": False}

        def applied(self, root: Path, plan_identity: str) -> bool:
            return bool(renewal_journals(Path(root), plan_identity))

        def protected_names(self, root: Path, plan_identity: str) -> dict:
            """§7.3 rev4 §4: the names of THIS step's bound renewal journals
            (found by its bound plan identity through the owners' own
            decoders, never by a name pattern) in protected directories."""
            from literate_ai.adapters.project_layout_historical_retention import (
                scoped_names,
            )

            catalog, framework = _bound_journals(Path(root), plan_identity)
            return scoped_names(Path(root), [*catalog, *framework])

        def compensate(self, root: Path, plan_identity: str) -> dict:
            # design §7.1: the framework owner's recovery restores its
            # renewals and the catalog owner's recovery restores its
            # renewals; no renewal is recovered twice.
            catalog, framework = _bound_journals(Path(root), plan_identity)
            return {
                "delegated": {
                    "catalog": [str(path) for path in catalog],
                    "framework": [str(path) for path in framework],
                },
                "journals": [str(path) for path in (*catalog, *framework)],
            }

        def archive(self, root: Path, plan_identity: str) -> dict:
            # Renewal journals stay in place as history, like the placed
            # framework journal they are bound to; each must be TERMINALLY
            # renewed (canonical ``renewed`` marker, no ``rolled-back``).
            from literate_ai.adapters.project_layout_catalog_renewal import (
                terminal_catalog_renewal_journals,
            )
            from literate_ai.adapters.project_layout_framework_renewal import (
                terminal_renewal_journals,
            )

            return {
                "retained": [
                    str(path)
                    for path in (
                        *terminal_catalog_renewal_journals(Path(root), plan_identity),
                        *terminal_renewal_journals(Path(root), plan_identity),
                    )
                ]
            }

    return RenewalStep()


__all__ = [
    "OWNER",
    "admit_renewal_residue",
    "native_renewal_rows",
    "plan_renewal",
    "producer_identity",
    "renewal_journals",
    "renewal_step",
]


# int17: register the ORIGINAL residue decoder with the metadata owner from
# THIS module body (never baselined at a callback).
__import__(
    "literate_ai.adapters.project_layout_migration", fromlist=["_"]
).register_successor_residue("renewal", admit_renewal_residue)

"""The update composer's framework ``OwnerStep`` (PROJECT-LAYOUT-001 S6/S9).

PLAN: the framework owner's REAL prospective selection against the metadata
step's issued predecessor (P_meta, carried by the metadata ``StepPlan``) issues
P_fw; the step's bound identity is that prospective plan's identity and its
first effect binds the planned framework token.

APPLY (under the composer's L1): after the metadata step published, the owner
re-plans NATIVELY with exactly the admissions the metadata journal grants
(``lock_custody`` and, for a project-scoped coordination, ``metadata_journal``)
and the fresh plan must equal the bound plan under the ONE declared
normalization (``framework_node`` -> the bound token, identity recomputed). Only
then does the native selection apply, and its journal is NAMED and decoded by
the bound identity (``bound``), so recovery and archival locate it from the
envelope's bound step, never by a name prefix.
"""

from __future__ import annotations

from pathlib import Path

from literate_ai.adapters.project_layout_planning import ProjectLayoutPlanError
from literate_ai.contracts import canonical_identity

OWNER = "framework"
_PROOF = "P_fw"
SUCCESSOR_CONSUMER = "successor-consumer"


def _effects(public: dict) -> tuple[dict, ...]:
    from literate_ai.adapters.project_layout_framework_plan import ACTION_GROUPS

    rows = [{"kind": "framework-node", "path": "litai", "token": None}]
    for group in ACTION_GROUPS:
        for source, row in sorted(public[group].items()):
            rows.append({"kind": group, "path": source, "row": row, "proof": _PROOF})
    # S1b: bound successor consumers (never edited by this owner); the
    # composer requires a later owner's exact retirement of each.
    for row in public.get("successor_consumers", ()):
        rows.append(
            {
                "kind": SUCCESSOR_CONSUMER,
                "path": row["path"],
                "identity": row["identity"],
                "proof": _PROOF,
            }
        )
    return tuple(rows)


# Design §3.3 ("never edited"): the original initializer resource owner's
# ROOT roles. ``application-seed`` (CHANGELOG.md) keeps its root coordinate in
# the contained scaffold too (``project_scaffold_placement``); the legacy root
# ``framework-ignore`` (.gitignore) stays application-owned while this owner
# creates ``litai/.gitignore`` (design §3.1 row 21).
_RETAINED_ROLES = {
    "application-seed": lambda logical: logical,
    "framework-ignore": lambda logical: "litai/" + logical,
}


def _retained(selection) -> tuple[dict, ...]:
    """Retained-in-place rows from the framework owner's OWN issued selection:
    the pinned original resource roles (``require_original_framework_resources``)
    joined to the selection's exact captured bytes and native observation of
    the ROOT coordinate. A coordinate that is not an exact regular single-link
    file is not retained (it stays a typed blocker)."""
    import hashlib
    import stat

    from literate_ai.adapters.project_layout_framework_resources import (
        require_original_framework_resources,
    )

    resources = selection.resources
    require_original_framework_resources(resources)
    rows = []
    for logical, role in sorted(resources.roles.items()):
        if role not in _RETAINED_ROLES or "/" in logical:
            continue
        content = selection.original_contents.get(logical)
        row = selection.observations.get(logical)
        if content is None or row is None:
            continue
        identity = "sha256:" + hashlib.sha256(content).hexdigest()
        stamp = row.get("stamp")
        if (
            type(content) is not bytes
            or row.get("kind") != "file"
            or row.get("identity") != identity
            or row.get("size") != len(content)
            or type(stamp) is not tuple
            or len(stamp) != 7
            or not stat.S_ISREG(stamp[2])
            or stamp[6] != 1
        ):
            continue
        rows.append(
            {
                "kind": "retain",
                "path": logical,
                "owner": OWNER,
                "role": role,
                "proof": "original-initializer-resource-role",
                "resource_identity": resources.resource_identities[logical],
                "identity": identity,
                "mode": row["mode"],
                "contained_coordinate": _RETAINED_ROLES[role](logical),
            }
        )
    return tuple(rows)


def _blocked(code: str, message: str, rows=()) -> tuple[str, tuple[dict, ...]]:
    blockers = (
        {"code": code, "path": "litai", "owner": OWNER, "reason": message},
        *rows,
    )
    identity = canonical_identity({"owner": OWNER, "blockers": list(blockers)}).uri
    return identity, blockers


def _metadata_admissions(root: Path, metadata_identity: str) -> dict:
    from literate_ai.adapters.project_layout_migration import (
        _load_journal,
        layout_coordination,
        protected_coordination,
    )

    # §7.3 A3 (protecting roots ONLY): THIS plan's metadata journal is at its
    # own coordinate beside the retained singleton; unchanged elsewhere.
    coordination, _retention = protected_coordination(
        Path(root), layout_coordination(root), metadata_identity
    )
    journal, _intent = _load_journal(coordination, metadata_identity)
    options = {"lock_custody": journal}
    if coordination.project_scoped:
        options["metadata_journal"] = metadata_identity
    return options


def applied_admissions(root: Path, previous) -> dict:
    """PARTIAL continuation: under the metadata owner's APPLIED link (the
    chain's first link) a framework walk admits that owner's COMPLETED
    journal and lock custody, by the link's own plan identity (never by
    name); otherwise nothing."""
    from literate_ai.adapters.project_layout_predecessor import applied_root

    applied = applied_root(previous)
    if applied is None:
        return {}
    return _metadata_admissions(Path(root), applied.plan_identity)


def already_applied_link(owner, root: Path, previous, custody, decoder):
    """int8 PARTIAL prefix: the owner ISSUES, through the same predecessor
    registry, an APPLIED link for its COMPLETED journal after an applied
    chain (the metadata owner's completed placement first). No prospective
    effect; its currentness is the owner's ONE canonical decoder re-proving
    the SAME custody, plus the root node and project authority."""
    from literate_ai.adapters.exclusive_directory import directory_node
    from literate_ai.adapters.project_layout_predecessor import issue_predecessor
    from literate_ai.projects import ProjectConfigurationStore, ProjectContext

    root = Path(root)
    snapshot = ProjectConfigurationStore.discover(root)
    live = ProjectConfigurationStore.context(root)
    if (
        snapshot is None
        or snapshot.root != root
        or live.framework_root != root / "litai"
    ):
        raise ProjectLayoutPlanError(
            "predecessor_invalid", f"completed {owner} journal lost its project"
        )
    root_node = tuple(directory_node(root))
    expected = dict(custody)

    def current():
        if decoder(root) != expected:
            raise ProjectLayoutPlanError(
                "plan_stale", f"the completed {owner} journal changed"
            )
        again = ProjectConfigurationStore.discover(root)
        if (
            again is None
            or again.content != snapshot.content
            or ProjectConfigurationStore.context(root) != live
            or tuple(directory_node(root)) != root_node
        ):
            raise ProjectLayoutPlanError(
                "plan_stale", f"the completed {owner} journal's project changed"
            )

    current()
    return issue_predecessor(
        owner=owner,
        plan_identity=custody["plan_identity"],
        root=root,
        root_node=root_node,
        created={},
        contents={},
        renamed={},
        removed={},
        snapshot=snapshot,
        context=ProjectContext(root, live.framework_root, None),
        current=current,
        previous=previous,
        applied=True,
    )


def _completed_producer_effects(owner, custody):
    """Read-only producer bindings from the canonical completed owner plan.

    A completed framework step still owns its original producer placements.
    Keep their consumer exclusions alongside them; these facts never request
    another placement and remain inside the single already-applied effect.
    """
    if owner != OWNER:
        return ()
    return tuple(
        effect
        for effect in _effects(custody["public_plan"])
        if effect["kind"] == SUCCESSOR_CONSUMER
        or (
            effect["kind"] in ("placements", "owned_placements")
            and effect["row"].get("owner") == "original-component-producer"
        )
    )


def already_applied_plan(owner, root: Path, previous, decoder, proof):
    """The owner's typed already-applied ``StepPlan`` (or ``None``): only
    after an APPLIED chain, only for its own decoded completed journal."""
    from literate_ai.adapters.project_layout_update import StepPlan

    if previous is None or not previous.applied:
        return None
    custody = decoder(Path(root))
    if custody is None:
        return None
    effect = {
        "kind": "already-applied",
        "path": "litai",
        "journal": custody["journal_identity"],
        "proof": proof,
    }
    producer_effects = _completed_producer_effects(owner, custody)
    if producer_effects:
        effect["producer_effects"] = list(producer_effects)
    return StepPlan(
        owner,
        custody["plan_identity"],
        (effect,),
        True,
        (),
        {"already_applied": custody, **custody["public_plan"]},
        already_applied_link(owner, root, previous, custody, decoder),
    )


def require_already_applied(owner, root: Path, bound: dict, decoder) -> dict:
    """Composer apply of an already-applied step: re-proved, never re-applied."""
    custody = decoder(Path(root))
    if (
        custody is None
        or custody["plan_identity"] != bound["plan_identity"]
        or [
            {
                "kind": "already-applied",
                "path": "litai",
                "journal": custody["journal_identity"],
            }
        ]
        != [
            {key: row.get(key) for key in ("kind", "path", "journal")}
            for row in bound["effects"]
        ]
    ):
        raise ProjectLayoutPlanError(
            "closure_changed", f"the completed {owner} journal changed"
        )
    if bound["effects"][0].get("producer_effects", []) != list(
        _completed_producer_effects(owner, custody)
    ):
        raise ProjectLayoutPlanError(
            "closure_changed", f"the completed {owner} producer bindings changed"
        )
    return {"owner": owner, "status": "already-applied"}


def framework_step():
    from literate_ai.adapters.project_layout_update import OwnerStep, StepPlan

    class FrameworkStep(OwnerStep):
        name = OWNER
        successor = True

        def plan(self, root: Path, decisions: dict) -> StepPlan:
            raise ProjectLayoutPlanError(
                "predecessor_unavailable",
                "the framework step plans only after its metadata predecessor",
            )

        def plan_after(self, root: Path, decisions: dict, planned) -> StepPlan:
            from literate_ai.adapters.project_layout_catalog_step import (
                latest_predecessor,
            )
            from literate_ai.adapters.project_layout_framework_ingress import (
                close_observed_framework_selection,
                observe_existing_framework_authority,
            )
            from literate_ai.adapters.project_layout_framework_predecessor import (
                framework_predecessor,
            )
            from literate_ai.adapters.project_layout_planning import (
                observe_project_layout,
            )

            # The LATEST issued link of the chain (a no-op catalog step issues
            # none, so this is P_meta until the catalog owner issues P_cat).
            previous = latest_predecessor(planned)
            if previous is None:
                identity, blockers = _blocked(
                    "project.layout.predecessor_unavailable",
                    "no issued predecessor to plan against",
                )
                return StepPlan(self.name, identity, (), False, blockers)
            from literate_ai.adapters.project_layout_framework_transaction import (
                completed_framework_prefix,
            )

            try:
                already = already_applied_plan(
                    self.name,
                    root,
                    previous,
                    completed_framework_prefix,
                    "P_fw-journal",
                )
            except ProjectLayoutPlanError as exc:
                identity, blockers = _blocked(exc.code, str(exc))
                return StepPlan(self.name, identity, (), False, blockers)
            if already is not None:
                return already
            options = applied_admissions(Path(root), previous)
            try:
                public, selection = observe_existing_framework_authority(
                    observe_project_layout(Path(root), predecessor=previous),
                    **options,
                    # S1b: composed mode records bound successor consumers;
                    # the composer admits them only when a later owner in
                    # this graph retires exactly that path/identity.
                    successor_consumers=True,
                )
            except ProjectLayoutPlanError as exc:
                identity, blockers = _blocked(exc.code, str(exc))
                return StepPlan(self.name, identity, (), False, blockers)
            issued = False
            try:
                if not public["applicable"]:
                    identity, blockers = _blocked(
                        "project.layout.framework_owner_required",
                        "framework members need their required owners",
                        tuple(
                            {
                                "code": "project.layout.owner_planning_pending",
                                **row,
                            }
                            for row in public["required_owners"]
                        ),
                    )
                    return StepPlan(self.name, identity, (), False, blockers)
                value = framework_predecessor(public, selection)
                issued = True
            finally:
                # P_fw's ``current`` re-proves THIS selection: its custody stays
                # live for the composer's whole planning chain (StepPlan.close).
                if not issued:
                    close_observed_framework_selection(selection)
            effects = list(_effects(public))
            effects[0] = {**effects[0], "token": public["framework_node"]}
            return StepPlan(
                self.name,
                public["plan_identity"],
                tuple(effects),
                True,
                (),
                public,
                value,
                lambda: close_observed_framework_selection(selection),
                retained=_retained(selection),
            )

        def apply_bound(
            self,
            root: Path,
            bound: dict,
            decisions: dict,
            plan,
            local_edits=None,
            consumer_retirement=None,
        ) -> dict:
            from literate_ai.adapters.project_layout_framework_ingress import (
                close_observed_framework_selection,
                read_existing_framework_authority,
            )
            from literate_ai.adapters.project_layout_framework_transaction import (
                apply_framework_authority,
                bound_plan_identity,
            )

            identities = {row["owner"]: row["plan_identity"] for row in plan["steps"]}
            token = bound["effects"][0]["token"]
            from literate_ai.adapters.project_layout_framework_transaction import (
                _require_retained_token_live,
            )

            # §7.3 A5: a RETAINED-SHARED token is re-proved live (Q row,
            # node, child-set rule) before the native re-plan binds it.
            _require_retained_token_live(Path(root), token)
            options = _metadata_admissions(Path(root), identities["metadata"])
            live, selection = read_existing_framework_authority(
                Path(root), **options, successor_consumers=True
            )
            try:
                effects = list(_effects(live))
                effects[0] = {**effects[0], "token": token}
                # PARTIAL continuation: under the metadata owner's APPLIED
                # link the bound token IS the native framework node and the
                # declared normalization is the identity (``bound_plan_identity``).
                if (
                    bound_plan_identity(live, token) != bound["plan_identity"]
                    or effects != bound["effects"]
                    or list(_retained(selection)) != bound.get("retained", [])
                ):
                    raise ProjectLayoutPlanError(
                        "closure_changed",
                        "the framework owner's fresh native plan differs from the "
                        "bound prospective plan under the declared normalization",
                    )
                return apply_framework_authority(
                    selection,
                    live["plan_identity"],
                    bound={
                        "plan_identity": bound["plan_identity"],
                        "framework_node": token,
                    },
                    local_edit_authorization=local_edits,
                    consumer_retirement=consumer_retirement,
                    **options,
                )
            finally:
                close_observed_framework_selection(selection)

        def applied(self, root: Path, plan_identity: str) -> bool:
            import os

            from literate_ai.adapters.project_layout_framework_transaction import (
                _decode,
                journal_path,
            )

            if not os.path.lexists(journal_path(Path(root), plan_identity)):
                return False
            _decode(Path(root), plan_identity)
            return True

        def protected_names(self, root: Path, plan_identity: str) -> dict:
            from literate_ai.adapters.project_layout_framework_transaction import (
                protected_names,
            )

            return protected_names(Path(root), plan_identity)

        def compensate(self, root: Path, plan_identity: str) -> dict:
            from literate_ai.adapters.project_layout_framework_transaction import (
                recover_framework_authority,
            )

            return recover_framework_authority(Path(root), plan_identity)

        def archive(self, root: Path, plan_identity: str) -> dict:
            # The placed journal is RETAINED in place: the Component finalizer
            # and renewal owners locate it by this bound identity later.
            import os

            from literate_ai.adapters.project_layout_framework_transaction import (
                _decode,
            )

            journal, _intent = _decode(Path(root), plan_identity)
            if not os.path.lexists(journal / "placed") or os.path.lexists(
                journal / "rolled-back"
            ):
                raise ProjectLayoutPlanError(
                    "recovery_conflict",
                    "only a placed framework journal is retained after commit",
                )
            return {"journal": str(journal), "retained": True}

    return FrameworkStep()


__all__ = [
    "OWNER",
    "SUCCESSOR_CONSUMER",
    "already_applied_link",
    "already_applied_plan",
    "applied_admissions",
    "framework_step",
    "require_already_applied",
]

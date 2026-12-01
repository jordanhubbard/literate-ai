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


def _effects(public: dict) -> tuple[dict, ...]:
    from literate_ai.adapters.project_layout_framework_plan import ACTION_GROUPS

    rows = [{"kind": "framework-node", "path": "litai", "token": None}]
    for group in ACTION_GROUPS:
        for source, row in sorted(public[group].items()):
            rows.append({"kind": group, "path": source, "row": row, "proof": _PROOF})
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
    )

    coordination = layout_coordination(root)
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
            options = applied_admissions(Path(root), previous)
            try:
                public, selection = observe_existing_framework_authority(
                    observe_project_layout(Path(root), predecessor=previous),
                    **options,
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
            self, root: Path, bound: dict, decisions: dict, plan, local_edits=None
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
            options = _metadata_admissions(Path(root), identities["metadata"])
            live, selection = read_existing_framework_authority(Path(root), **options)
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


__all__ = ["OWNER", "applied_admissions", "framework_step"]

"""P2-local conditional admission: the composer-issued authorization.

A P2-local placement (a locally edited initialized framework file) moves only
when the content owner bound a three-way disposition for it (content §5 b).
The composer, having re-planned the WHOLE reviewed update (identity checked),
hands its ISSUED update plan custody and the framework and binding StepPlan
objects to ``issue_local_edit_authorization``, which recomputes every
disposition itself (it calls the binding step's ``binds_local_edits``) and
issues one in-process ``LocalEditAuthorization`` binding the update plan
identity, the framework step's bound plan identity and every coordinate's
explicit disposition. No caller-supplied identity or mapping is accepted.
The mutating framework owner requires an ISSUED token
(identity registry; never a bool, decision flag or JSON value) whose
coordinates equal its live P2-local placements exactly.
"""

from __future__ import annotations

import weakref
from dataclasses import dataclass
from types import MappingProxyType

from literate_ai.adapters.project_layout_planning import ProjectLayoutPlanError
from literate_ai.contracts import canonical_identity

# The content owner's three-way classes (FilesystemProjectUpdateAdapter):
# no-write ``local-only`` is bound EXPLICITLY like the writing classes.
DISPOSITIONS = frozenset({"local-only", "mergeable", "conflict"})
_ISSUED: dict[int, weakref.ref] = {}


def _refuse(message):
    raise ProjectLayoutPlanError("local_edit_disposition_pending", message)


@dataclass(frozen=True, slots=True, weakref_slot=True)
class LocalEditAuthorization:
    update_plan_identity: str
    framework_plan_identity: str
    dispositions: MappingProxyType
    identity: str


def issue_local_edit_authorization(
    update_plan=None, framework_plan=None, binding_plan=None, /, **claimed
):
    """The SINGLE point of P2-local authority (CORE ISSUER CUSTODY).

    Accepts only OBJECTS in the composer's custody, never IDs, owners or a
    disposition mapping:

    - ``update_plan``: the composer's ISSUED ``IssuedUpdatePlan`` (registry
      by object identity; every StepPlan closure recomputed equal to the one
      ``update_plan_identity`` bound);
    - ``framework_plan``: the very StepPlan object, inside that custody,
      whose effects carry the ``local-edit-framework-file`` placements (the
      only such plan);
    - ``binding_plan``: the very StepPlan object, inside that custody and
      planned AFTER ``framework_plan``, of the step (the content owner) whose
      ``binds_local_edits`` binds them.

    The issuer itself calls the paired step's ``binds_local_edits
    (binding_plan)`` and the composer's whole ``_local_edit_requirements``;
    both must cover exactly the required coordinates and equal the
    dispositions the issued update plan identity bound. Anything else
    (invented IDs or owners, a keyword claim, a copied plan) refuses typed.
    """
    from literate_ai.adapters.project_layout_update import (
        _local_edit_requirements,
        require_issued_update_plan,
    )

    if claimed:
        _refuse(
            "a local edit authorization is issued only from the composer's "
            "issued plan objects, never from supplied identities"
        )
    issued = require_issued_update_plan(update_plan)

    def position(item):
        found = [i for i, plan in enumerate(issued.planned) if plan is item]
        if len(found) != 1:
            _refuse("plan object is not in the composer's issued update plan")
        return found[0]

    framework_index = position(framework_plan)
    binding_index = position(binding_plan)
    required = {
        effect["path"]
        for effect in framework_plan.effects
        if type(effect) is dict
        and effect.get("kind") == "placements"
        and type(effect.get("row")) is dict
        and effect["row"].get("owner") == "local-edit-framework-file"
    }
    if not required or binding_index <= framework_index:
        _refuse("no local edit placement bound after the framework plan")
    step = issued.selected[binding_index]
    if step.name != binding_plan.owner:
        _refuse("binding step and plan pairing differs")
    mine = step.binds_local_edits(binding_plan)
    if type(mine) not in (dict, MappingProxyType) or any(
        type(path) is not str or value not in DISPOSITIONS
        for path, value in mine.items()
    ):
        _refuse("malformed local edit disposition")
    if not required <= set(mine):
        _refuse("the binding step does not bind every local edit placement")
    blockers, recomputed = _local_edit_requirements(issued.selected, issued.planned)
    rows = {
        path: {
            "disposition": mine[path],
            "owner": binding_plan.owner,
            "plan_identity": binding_plan.plan_identity,
        }
        for path in sorted(required)
    }
    if (
        blockers
        or recomputed != rows
        or {path: dict(row) for path, row in issued.local_edit_dispositions.items()}
        != rows
    ):
        _refuse("local edit dispositions differ from the issued update plan")
    frozen = MappingProxyType(
        {path: MappingProxyType(row) for path, row in rows.items()}
    )
    identity = canonical_identity(
        {
            "domain": "local-edit-authorization-v1",
            "update": issued.update_plan_identity,
            "framework": framework_plan.plan_identity,
            "dispositions": rows,
        }
    ).uri
    token = LocalEditAuthorization(
        issued.update_plan_identity, framework_plan.plan_identity, frozen, identity
    )
    key = id(token)

    def _drop(ref, key=key):
        # Captures only the key; removes only its OWN entry.
        if _ISSUED.get(key) is ref:
            del _ISSUED[key]

    _ISSUED[key] = weakref.ref(token, _drop)
    return token


def require_local_edit_authorization(token, *, framework_plan_identity, paths):
    """The MUTATING framework owner's boundary: an issued token for exactly
    this bound framework plan and exactly these P2-local coordinates."""
    if token is None:
        _refuse("locally edited framework files need a bound content disposition")
    issued = _ISSUED.get(id(token))
    if (
        type(token) is not LocalEditAuthorization
        or issued is None
        or issued() is not token
        or token.framework_plan_identity != framework_plan_identity
        or set(token.dispositions) != set(paths)
        or canonical_identity(
            {
                "domain": "local-edit-authorization-v1",
                "update": token.update_plan_identity,
                "framework": token.framework_plan_identity,
                "dispositions": {
                    path: dict(row) for path, row in token.dispositions.items()
                },
            }
        ).uri
        != token.identity
    ):
        _refuse("local edit authorization does not bind this framework plan")
    return token

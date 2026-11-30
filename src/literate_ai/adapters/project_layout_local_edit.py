"""P2-local conditional admission: the composer-issued authorization.

A P2-local placement (a locally edited initialized framework file) moves only
when the content owner bound a three-way disposition for it (content §5 b).
The composer, having re-planned the WHOLE reviewed update (identity checked),
issues one in-process ``LocalEditAuthorization`` binding the update plan
identity, the framework step's bound plan identity and every coordinate's
explicit disposition. The mutating framework owner requires an ISSUED token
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
    *, update_plan_identity, framework_plan_identity, dispositions
):
    """Composer only, after its whole-plan identity check (see module doc)."""
    rows = {}
    for path, row in dict(dispositions).items():
        if (
            type(path) is not str
            or type(row) is not dict
            or set(row) != {"disposition", "owner", "plan_identity"}
            or row["disposition"] not in DISPOSITIONS
            or type(row["owner"]) is not str
            or type(row["plan_identity"]) is not str
        ):
            _refuse("malformed local edit disposition")
        rows[path] = MappingProxyType(dict(row))
    if not rows or type(framework_plan_identity) is not str:
        _refuse("no local edit disposition to authorize")
    frozen = MappingProxyType(dict(sorted(rows.items())))
    identity = canonical_identity(
        {
            "domain": "local-edit-authorization-v1",
            "update": update_plan_identity,
            "framework": framework_plan_identity,
            "dispositions": {path: dict(row) for path, row in frozen.items()},
        }
    ).uri
    token = LocalEditAuthorization(
        update_plan_identity, framework_plan_identity, frozen, identity
    )
    key = id(token)
    _ISSUED[key] = weakref.ref(token, lambda _dead: _ISSUED.pop(key, None))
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

"""S1b bound successor consumers: the composer-issued retirement capability.

A resident file that consumes a moved framework coordinate (for example a
generated Component lock naming ``routing/sample-host.json``) is never edited
by the framework owner. In a COMPOSED update the framework owner records it as
a bound successor consumer row (path + exact captured identity) and the
framework plan may apply ONLY when a later owner of the SAME update graph (the
content owner) retires exactly that path and identity.

That proof is not data. Following the P2-local pattern
(``project_layout_local_edit``), the composer, after re-planning the WHOLE
reviewed update (identity checked), hands its ISSUED update plan custody and
the framework and content StepPlan objects to
``issue_consumer_retirement_authorization``. The issuer recomputes every
requirement itself and issues one in-process token binding the operation, the
project root, the update plan identity, the framework and content plan
identities and every consumer path/identity. The mutating framework owner
requires an ISSUED, OPEN token (identity registry; never a bool, mapping,
bound dict or JSON value) for exactly its bound plan, root and live consumer
rows. Issuance, admission and close are bound to ONE live composer APPLY
operation (``consumer_retirement_operation``: its root, process id, thread
and the immutable facts captured at issue, held by the registry, never read
back from the token). Read-only planning has no such operation and cannot
issue; a closed, constructed, copied, mutated, foreign-thread or forked token
refuses typed. Compensation keeps the framework journal's own recovery
authority (no token).
"""

from __future__ import annotations

import os
import threading
import weakref
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType

from literate_ai.adapters.project_layout_planning import ProjectLayoutPlanError
from literate_ai.contracts import canonical_identity

# Live composer apply operations (registry by object identity) and issued
# tokens with the IMMUTABLE facts captured at issue (never read back from the
# token object, so a mutated or copied token cannot match).
_OPERATIONS: dict[int, _Operation] = {}
_ISSUED: dict[int, tuple] = {}
# The CURRENT original apply operation of this context: a token of an outer
# operation is never admitted while a distinct (nested) operation is current.
_CURRENT: ContextVar = ContextVar("consumer_retirement_operation", default=None)


def _refuse(message):
    raise ProjectLayoutPlanError("successor_consumer_unretired", message)


class _Operation:
    """One live composer APPLY operation: its root, process and thread."""

    __slots__ = ("root", "pid", "thread", "active", "__weakref__")

    def __init__(self, root: Path):
        self.root = Path(root)
        self.pid = os.getpid()
        self.thread = threading.get_ident()
        self.active = True


def _require_live(operation) -> _Operation:
    if (
        type(operation) is not _Operation
        or _OPERATIONS.get(id(operation)) is not operation
        or operation.active is not True
        or operation.pid != os.getpid()
        or operation.thread != threading.get_ident()
        or _CURRENT.get() is not operation
    ):
        _refuse("no live composer apply operation in this process and thread")
    return operation


@contextmanager
def consumer_retirement_operation(root: Path):
    """The composer's apply scope (entered under its L1 lock). Every token
    issued in it is admitted only inside it, by the same process and thread,
    and is dead once it ends."""
    operation = _Operation(root)
    _OPERATIONS[id(operation)] = operation
    current = _CURRENT.set(operation)
    try:
        yield operation
    finally:
        _CURRENT.reset(current)
        operation.active = False
        _OPERATIONS.pop(id(operation), None)
        for key in [key for key, facts in _ISSUED.items() if facts[0] is operation]:
            _ISSUED.pop(key, None)


@dataclass(frozen=True, slots=True, weakref_slot=True)
class ConsumerRetirementAuthorization:
    operation: object
    root: str
    update_plan_identity: str
    framework_plan_identity: str
    content_plan_identity: str
    consumers: MappingProxyType
    identity: str


def _identity(values) -> str:
    return canonical_identity(
        {"domain": "successor-consumer-retirement-v1", **values}
    ).uri


def issue_consumer_retirement_authorization(
    operation=None,
    update_plan=None,
    framework_plan=None,
    content_plan=None,
    /,
    **claimed,
):
    """The SINGLE point of successor-consumer authority (composer custody).

    Accepts only the composer's LIVE apply ``operation`` and OBJECTS in its
    custody, never identities, a root or a consumer mapping: ``update_plan``
    (the ISSUED ``IssuedUpdatePlan`` the apply re-planned), ``framework_plan``
    (the very framework StepPlan carrying ``successor-consumer`` effects) and
    ``content_plan`` (the very content StepPlan planned AFTER it whose
    effects retire them). The issuer re-runs the composer's
    ``_successor_consumer_requirements`` over the whole issued plan."""
    from literate_ai.adapters.project_layout_framework_step import (
        SUCCESSOR_CONSUMER,
    )
    from literate_ai.adapters.project_layout_update import (
        _successor_consumer_requirements,
        require_issued_update_plan,
    )

    if claimed:
        _refuse(
            "a consumer retirement authorization is issued only from the "
            "composer's live operation and issued plan objects"
        )
    operation = _require_live(operation)
    issued = require_issued_update_plan(update_plan)

    def position(item):
        found = [i for i, plan in enumerate(issued.planned) if plan is item]
        if len(found) != 1:
            _refuse("plan object is not in the composer's issued update plan")
        return found[0]

    framework_index = position(framework_plan)
    content_index = position(content_plan)
    if (
        framework_plan.owner != "framework"
        or content_plan.owner != "content"
        or issued.selected[framework_index].name != "framework"
        or issued.selected[content_index].name != "content"
        or content_index <= framework_index
    ):
        _refuse("consumers are retired only by a LATER content step")
    consumers = {}
    for effect in framework_plan.effects:
        if type(effect) is dict and effect.get("kind") == SUCCESSOR_CONSUMER:
            if effect["path"] in consumers:
                _refuse("duplicate successor consumer row")
            consumers[effect["path"]] = effect["identity"]
    if not consumers:
        _refuse("no bound successor consumer in the framework plan")
    for path, identity in consumers.items():
        retiring = [
            row
            for row in content_plan.effects
            if type(row) is dict
            and set(row) == {"path", "before", "after", "proof"}
            and row["path"] == path
            and row["proof"] == "content"
            and row["before"] == identity
            and row["after"] is None
        ]
        if len(retiring) != 1:
            _refuse(f"the content step does not retire exactly {path}")
    if _successor_consumer_requirements(issued.planned):
        _refuse("the issued update plan leaves a successor consumer unretired")
    consumers = dict(sorted(consumers.items()))
    values = {
        "root": str(operation.root),
        "pid": operation.pid,
        "thread": operation.thread,
        "update": issued.update_plan_identity,
        "framework": framework_plan.plan_identity,
        "content": content_plan.plan_identity,
        "consumers": consumers,
    }
    identity = _identity(values)
    token = ConsumerRetirementAuthorization(
        operation,
        str(operation.root),
        issued.update_plan_identity,
        framework_plan.plan_identity,
        content_plan.plan_identity,
        MappingProxyType(dict(consumers)),
        identity,
    )
    key = id(token)

    def _drop(_ref, key=key):
        _ISSUED.pop(key, None)

    _ISSUED[key] = (operation, weakref.ref(token, _drop), _facts(token))
    return token


def _facts(token) -> tuple:
    """ALL issued token facts, captured immutably by the registry."""
    return (
        id(token.operation),
        token.root,
        token.update_plan_identity,
        token.framework_plan_identity,
        token.content_plan_identity,
        tuple(token.consumers.items()),
        token.identity,
    )


def _registered(token):
    facts = _ISSUED.get(id(token))
    if facts is None or type(token) is not ConsumerRetirementAuthorization:
        _refuse("consumer retirement authorization was not issued or is closed")
    operation, ref, issued = facts
    _require_live(operation)
    if (
        ref() is not token
        or token.operation is not operation
        or type(token.consumers) is not MappingProxyType
        or _facts(token) != issued
    ):
        _refuse("consumer retirement authorization facts changed after issue")
    return operation, issued


def close_consumer_retirement_authorization(token) -> None:
    """Retire one token early, only from its OWN current operation (the
    operation's end retires all of them); a foreign or nested operation never
    revokes another operation's token."""
    _registered(token)
    _ISSUED.pop(id(token), None)


def require_consumer_retirement_authorization(
    token, *, root, framework_plan_identity, consumers
):
    """The MUTATING framework owner's boundary: an ISSUED token of the LIVE
    composer apply operation (same process and thread), for exactly that
    operation's root, this bound framework plan and exactly these live
    consumer rows (path -> identity). Facts come from the registry."""
    if token is None:
        _refuse(
            "a resident consumer of a moved framework coordinate needs the "
            "composer's retirement authorization from the same update"
        )
    operation, issued = _registered(token)
    rows = tuple(sorted(dict(consumers).items()))
    if (
        operation.root != Path(root)
        or issued[1] != str(operation.root)
        or issued[3] != framework_plan_identity
        or issued[5] != rows
        or issued[6]
        != _identity(
            {
                "root": issued[1],
                "pid": operation.pid,
                "thread": operation.thread,
                "update": issued[2],
                "framework": issued[3],
                "content": issued[4],
                "consumers": dict(issued[5]),
            }
        )
    ):
        _refuse("consumer retirement authorization does not bind this apply")
    return token


__all__ = [
    "ConsumerRetirementAuthorization",
    "close_consumer_retirement_authorization",
    "consumer_retirement_operation",
    "issue_consumer_retirement_authorization",
    "require_consumer_retirement_authorization",
]

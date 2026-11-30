"""Actual canonical roles under fresh recovered and staged control descriptors.

This owner does not classify, move or restore source/metadata. Its role proposal
and records grant no qualification, old receipt admission or saved ownership.
"""

from __future__ import annotations

import os
import threading
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
from pathlib import Path

from literate_ai.contracts.identity import canonical_identity, canonical_json_bytes

from .exclusive_entry import _from_stat
from .repository_refresh_reservations import _custody_wire
from .retained_layout_control_roles import (
    _KEY as _NORMAL_ROLE_KEY,
)
from .retained_layout_control_roles import _ControlRolesLease, _project_roles
from .retained_layout_description_pass import description_pass, description_scope
from .retained_layout_git_controls import observe_layout_git_controls
from .retained_layout_journal import _directory
from .retained_layout_recovery_controls import (
    _close_dependencies,
    _close_dependency_facts,
    _close_retirement,
    _close_retirement_facts,
    _RecoveredControlSet,
)
from .retained_layout_reservations import (
    _HeldDirectories,
    _preflight,
    _StagedReservationSet,
    acquire_staged_layout_reservations,
)

_LEASE_KEY = object()
_CREATED_ROLES = {}
_READ_ADVANCES = {}


def _fail(message):
    raise ValueError("layout.recovery-roles: " + message)


class _RecoveryReservations:
    def __init__(self, pool, recovered, incoming=None):
        if (
            type(recovered) is not tuple
            or not 1 <= len(recovered) <= 32
            or len({id(owner) for owner in recovered}) != len(recovered)
            or any(
                type(owner) is not _RecoveredControlSet or owner._pool is not pool
                for owner in recovered
            )
            or (
                incoming is not None
                and (
                    type(incoming) is not _StagedReservationSet
                    or incoming._pool is not pool
                )
            )
        ):
            _fail("actual same-producer recovered descriptor sets required")
        self._pool, self._recovered, self._incoming = pool, recovered, incoming
        self._active, self._receiver = True, os.getpid()
        self._required = ()
        self._inventory = self._current_inventory()
        paths = [item[0] for item in self._inventory]
        nodes = [(item[3].device, item[3].inode) for item in self._inventory]
        if len(set(paths)) != len(paths) or len(set(nodes)) != len(nodes):
            _fail("recovered descriptors alias; canonical mutexes must be held once")
        self.verify_all()

    @description_pass
    def _live(self):
        if not self._active or self._receiver != os.getpid():
            _fail("canonical recovery descriptor context ended")
        from .retained_layout_recovery_controls import _require_legacy_recovery_profile

        _require_legacy_recovery_profile(self._pool)
        self._pool._guard()
        _require_legacy_recovery_profile(self._pool)

    @description_pass
    def _current_inventory(self):
        inventory = []
        for owner in self._recovered:
            owner._live()
            for marker, record in zip(owner._markers, owner._plan.markers, strict=True):
                inventory.append(
                    (
                        record.named,
                        id(marker),
                        marker.descriptor,
                        record.node,
                        record.target,
                        record.content,
                    )
                )
        if self._incoming is not None:
            self._incoming._live()
            for marker in self._incoming._markers:
                node = self._incoming._expected[marker.target.path]
                inventory.append(
                    (
                        marker.target.path,
                        id(marker),
                        marker.descriptor,
                        node,
                        marker.target,
                        marker.content,
                    )
                )
        return tuple(inventory)

    @description_pass
    def verify_all(self):
        self._live()
        for owner in self._recovered:
            owner.verify_all()
        if self._incoming is not None:
            self._incoming.verify_all()
        if self._current_inventory() != self._inventory:
            _fail("actual canonical descriptor inventory changed")
        self._require_coverage(self._required, complete=True)
        self._close_currentness()

    def _require_coverage(self, targets, *, complete):
        named = {item[0]: item for item in self._inventory}
        for target in targets:
            current = named.get(target.path)
            if current is None:
                if complete:
                    _fail("actual canonical descriptor coverage is incomplete")
                continue
            observed = current[4]
            if observed.path != target.path or observed.advisory is not target.advisory:
                _fail("actual canonical role disagrees with recovered descriptor type")

    @description_pass
    def _close_currentness(self):
        self._live()
        retirements = []
        for owner in self._recovered:
            retirements.extend(_close_retirement(owner._plan))
        if self._incoming is not None:
            self._incoming._close_currentness()
        producers = _close_dependencies(self._pool)
        self._close_marker_inputs()
        _close_retirement_facts(tuple(retirements))
        _close_dependency_facts(self._pool, producers)
        for owner in self._recovered:
            owner._live()
        self._live()
        return tuple(retirements)

    @description_pass
    def _close_marker_inputs(self):
        """Close actual bindings/FDs without revisiting retirement namespaces."""
        self._live()
        if self._current_inventory() != self._inventory:
            _fail("actual canonical descriptor inventory changed during closure")
        for owner in self._recovered:
            for marker, record in zip(owner._markers, owner._plan.markers, strict=True):
                fd = owner._held.nodes[record.named.parent][0]
                if (
                    _from_stat(
                        os.stat(record.named.name, dir_fd=fd, follow_symlinks=False)
                    )
                    != record.node
                    or _from_stat(os.fstat(marker.descriptor)) != record.node
                ):
                    _fail("recovered native descriptor changed during role closure")
        if self._incoming is not None:
            self._incoming._close_marker_inputs()

    @description_pass
    def owns(self, path):
        self.verify_all()
        return any(item[0] == path for item in self._inventory)

    @property
    def native_inputs(self):
        self._live()
        return _NativeMarkerInputs(self)


@dataclass(frozen=True, slots=True)
class _NativeMarkerInputs:
    """Only current existing descriptor facts, never roles or writer authority."""

    catalog: _RecoveryReservations

    @description_pass
    def owns(self, path):
        if type(self.catalog) is not _RecoveryReservations:
            _fail("actual catalog descriptor facts required")
        self.catalog._close_marker_inputs()
        return any(item[0] == path == item[4].path for item in self.catalog._inventory)


@dataclass(frozen=True, slots=True)
class _RecoveryRolePlan:
    root: Path
    pool_root: Path
    seed: object
    git: object
    recovery_identities: tuple
    missing: tuple
    parents: tuple
    header: bytes
    history: tuple
    reserved_events: int
    reserved_storage: int

    @property
    def identity(self):
        return canonical_identity(
            {
                "schema": "literate-ai/layout-recovery-roles@1",
                "plan": _custody_wire(self),
            }
        )


def _remaining_budget(pool, events, storage):
    journal = pool._journal
    if (
        len(journal._events) + events > journal._budget.maximum_events
        or sum(len(raw) for _, raw in journal._known.values()) + storage
        > journal._budget.maximum_storage_bytes
    ):
        _fail("complete canonical recovery acquisition exceeds journal budget")


def plan_recovered_layout_roles(project_root, pool, recovered):
    """Read current roles under actual OS mutexes, without publishing controls."""
    root = Path(project_root)
    if not root.is_absolute() or ".." in root.parts:
        _fail("direct absolute project root required")
    from .retained_layout_recovery_controls import _require_legacy_recovery_profile

    _require_legacy_recovery_profile(pool)
    catalog = _RecoveryReservations(pool, recovered)
    try:
        seed = _project_roles(root)
        recorded = {m.target for owner in recovered for m in owner._plan.markers}
        if any(target not in recorded for target in seed.targets()):
            _fail("actual project controls disagree with recovered original project")
        if any(not catalog.owns(t.path) for t in seed.targets() if t.advisory):
            _fail("actual current canonical project mutexes must already be held")
        git = observe_layout_git_controls(root, reservations=catalog)
        targets = tuple(dict.fromkeys(seed.targets() + git.targets()))
        catalog._require_coverage(targets, complete=False)
        missing = tuple(target for target in targets if not catalog.owns(target.path))
        parents, events, storage = (), 2, 256 * 1024
        if missing:
            with ExitStack() as stack:
                held = _HeldDirectories(stack)
                plans, directories = _preflight(pool, missing, held)
                parents = tuple((path, node) for path, (_, node) in held.nodes.items())
                count = sum(node is None for node in directories.values())
                count += sum(plan.node is None for plan in plans)
                events += 2 * count + 2 * len(plans) + 1
                handoffs = sum(
                    bool(
                        {t.path for t in missing}.intersection(
                            path
                            for path, node in owner._plan.public_nodes
                            if node is None
                        )
                    )
                    for owner in recovered
                )
                events += handoffs
                storage = events * 128 * 1024 + sum(len(plan.content) for plan in plans)
                _remaining_budget(pool, events, storage)
                held.current()
        else:
            _remaining_budget(pool, events, storage)
        journal = pool._journal
        plan = _RecoveryRolePlan(
            root,
            pool.root,
            seed,
            git,
            tuple(owner._plan.identity for owner in recovered),
            missing,
            parents,
            journal._known["header.json"][1],
            tuple(journal._known[name][1] for name in journal._events),
            events,
            storage,
        )
        _require_role_inputs(plan, catalog)
        return plan
    finally:
        catalog._active = False


def _require_role_inputs(plan, catalog):
    catalog.verify_all()
    plan.seed.require_initial_inputs()
    plan.git.require_unchanged(catalog)
    for path, expected in plan.parents:
        if _directory(path.lstat()) != expected:
            _fail("acknowledged canonical control ancestry changed")
    plan.git.close_native_inputs(catalog)
    plan.seed.close_native_inputs()
    catalog._close_currentness()


class _RecoveryRoleLease(_ControlRolesLease):
    def __init__(self, plan, reservations, *, _factory_key=None):
        if _factory_key is not _LEASE_KEY:
            _fail(
                "canonical recovery role lease requires its actual acquisition factory"
            )
        self._bound_git = plan.git
        self._bound_reservations = reservations
        super().__init__(
            _NORMAL_ROLE_KEY, plan.seed, plan.git, reservations, reservations._pool
        )
        self._plan = plan

    @property
    def git(self):
        return self._bound_git

    @git.setter
    def git(self, value):
        if value is not self._bound_git:
            _fail("acknowledged canonical Git binding is immutable")

    @property
    def reservations(self):
        return self._bound_reservations

    @reservations.setter
    def reservations(self, value):
        if value is not self._bound_reservations:
            _fail("acknowledged canonical descriptor binding is immutable")

    @description_pass
    def _require_created(self):
        # Preserve the normal role API's ended-context diagnostic before the
        # independent provenance check for an otherwise active proposed lease.
        if (
            getattr(self, "_active", True) is False
            or getattr(self, "_receiver", os.getpid()) != os.getpid()
        ):
            raise ValueError("layout.control-roles: control role context ended")
        original = _CREATED_ROLES.get(self)
        if (
            original is None
            or self._active is not True
            or self._receiver != os.getpid()
            or original[0] is not self._plan
            or self._seed is not original[6]
            or self._bound_git is not original[7]
            or self._plan.seed is not original[6]
            or self._plan.git is not original[7]
            or original[1] is not self._bound_reservations
            or original[2] is not self._pool
            or self._bound_reservations._pool is not self._pool
            or self._bound_reservations._active is not True
            or self._bound_reservations._receiver != os.getpid()
            or self._bound_reservations._recovered is not original[8]
            or self._bound_reservations._incoming is not original[9]
            or self._bound_reservations._inventory is not original[10]
            or original[3:5] != (os.getpid(), threading.get_ident())
            or self._plan.identity.uri != original[5]
        ):
            _fail("actual creating canonical recovery role lifetime required")
        from .retained_layout_recovery_controls import (
            _require_legacy_recovery_profile,
            _require_recovered_creation,
        )

        _require_legacy_recovery_profile(self._pool)
        for owner in original[8]:
            _require_recovered_creation(owner)
        if original[9] is not None and (
            original[9]._active is not True
            or original[9]._receiver != os.getpid()
            or original[9]._pool is not self._pool
        ):
            _fail("actual incoming recovered-role descriptor lifetime required")

    def require_current(self):
        # The scope is inline so the method's own frame performs each closure.
        with description_scope():
            self._require_created()
            if (
                self.git is not self._plan.git
                or self.reservations is not self._bound_reservations
            ):
                _fail("live acknowledged canonical role binding changed")
            # Share the normal owner's actual project/Git post-read native guards.
            # A key or proposal alone cannot satisfy missing canonical descriptors.
            super().require_current()
            current = self._seed.require_roles_current()
            targets = tuple(dict.fromkeys(self._seed.targets() + self.git.targets()))
            self.reservations._require_coverage(targets, complete=True)
            retirements = self.reservations._close_currentness()
            producers = _close_dependencies(self._pool)
            self.git.close_native_inputs(self.reservations.native_inputs)
            current.close_native_inputs()
            self.reservations._close_marker_inputs()
            _close_retirement_facts(retirements)
            _close_dependency_facts(self._pool, producers)
            self._require_created()

    def require_initial_inputs(self):
        # The scope is inline so the method's own frame performs each closure.
        with description_scope():
            self._require_created()
            super().require_initial_inputs()
            current = self._seed.require_initial_inputs()
            targets = tuple(dict.fromkeys(self._seed.targets() + self.git.targets()))
            self.reservations._require_coverage(targets, complete=True)
            # Complete retirement observations precede final Git/project facts; the
            # final descriptor-only pass must not reopen those observations.
            retirements = self.reservations._close_currentness()
            producers = _close_dependencies(self._pool)
            self.git.close_native_inputs(self.reservations.native_inputs)
            current.close_native_inputs()
            self.reservations._close_marker_inputs()
            _close_retirement_facts(retirements)
            _close_dependency_facts(self._pool, producers)
            self._require_created()

    def begin_finalization(self, retirement_root):
        _fail("recovery control dispositions require the recovery effect owner")

    @property
    def identity(self):
        self.require_current()
        return canonical_identity(
            {
                "schema": "literate-ai/layout-recovery-role-owner@1",
                "proposal": self._plan.identity.to_dict(),
            }
        )


@contextmanager
def acquire_recovered_layout_roles(
    pool, recovered, plan, *, acknowledged_recovery_identity, allow_host_execution
):
    """Acquire all actual current canonical roles; source recovery is separate."""
    if type(plan) is not _RecoveryRolePlan or allow_host_execution is not True:
        _fail("explicit current canonical recovery execution authority required")
    current = plan_recovered_layout_roles(plan.root, pool, recovered)
    if current != plan or acknowledged_recovery_identity != current.identity:
        _fail("exact fresh canonical recovery proposal acknowledgement required")
    journal = pool._journal
    catalog = _RecoveryReservations(pool, recovered)
    lease = None
    try:
        _remaining_budget(pool, plan.reserved_events, plan.reserved_storage)
        data = canonical_json_bytes(
            {
                "recovery_role_identity": plan.identity.uri,
                "project_root": str(plan.root),
                "grants_source_effects": False,
            }
        )
        journal.append("recovery-canonical-roles-intent", data)
        _require_role_inputs(plan, catalog)
        with ExitStack() as stack:
            incoming = None
            if plan.missing:
                incoming = stack.enter_context(
                    acquire_staged_layout_reservations(pool, plan.missing)
                )
                for owner in recovered:
                    owner.relinquish_public_observations(incoming)
            catalog._active = False
            catalog = _RecoveryReservations(pool, recovered, incoming)
            catalog._required = tuple(
                dict.fromkeys(plan.seed.targets() + plan.git.targets())
            )
            lease = _RecoveryRoleLease(plan, catalog, _factory_key=_LEASE_KEY)
            _CREATED_ROLES[lease] = (
                plan,
                catalog,
                pool,
                os.getpid(),
                threading.get_ident(),
                plan.identity.uri,
                plan.seed,
                plan.git,
                catalog._recovered,
                incoming,
                catalog._inventory,
            )
            try:
                from .retained_layout_forest_control_read import (
                    advance_incoming_control_reads,
                )

                advance_key = object()
                _READ_ADVANCES[lease] = advance_key
                try:
                    advance_incoming_control_reads(lease, advance_key)
                finally:
                    _READ_ADVANCES.pop(lease, None)
                lease.require_initial_inputs()
                journal.append("recovery-canonical-roles-observed", data)
                lease.require_initial_inputs()
                yield lease
                disposition = getattr(lease, "_disposition", None)
                if disposition is None:
                    lease.require_current()
                else:
                    from .retained_layout_recovery_disposition import (
                        _RecoveryDisposition,
                    )

                    if type(disposition) is not _RecoveryDisposition:
                        _fail("actual disposition owner required")
                    disposition.verify_role_exit(lease)
            finally:
                # Revoke the composed grant before the first new FD can close.
                _CREATED_ROLES.pop(lease, None)
                lease._active = False
                catalog._active = False
    except BaseException as error:
        disposition = getattr(lease, "_disposition", None)
        if disposition is not None:
            from .retained_layout_recovery_disposition import _RecoveryDisposition

            if type(disposition) is _RecoveryDisposition and disposition.roles is lease:
                disposition.raise_outcome(error)
        raise
    finally:
        if lease is not None:
            lease._active = False
        catalog._active = False

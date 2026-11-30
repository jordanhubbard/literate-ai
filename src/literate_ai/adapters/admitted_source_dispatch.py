"""Schedule an admitted-source continuation from this invocation's admission events.

`litai generate --admit --rebuild-after-admit` is the only caller. Pins come from
the existing GRAPH-001 projections over the current reviewed authority inventory
(`pin_from_component_entry`, `pin_from_composition`), joined to the exact locked
execution nodes by Component revision and canonical coordinate. Events come only
from members the admission producer returned in this command. The existing
`PinDispatchService.schedule` decides which pins the events reach, with fresh
in-memory stores and no trust, so nothing is skipped; the schedule then drives
the existing `ComponentInvalidationDecision` consumer. Native coverage is
Unknown, so every execution node is rebuilt and retested exactly once.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any

from literate_ai.application.pinned_test_dispatch import (
    COMPONENT_PIPELINE,
    AdmissionEvent,
    DispatchAction,
    Pin,
    PinDispatchService,
    ScheduledPin,
    pin_from_component_entry,
    pin_from_composition,
)
from literate_ai.application.project_authority import ProjectAuthorityInventory
from literate_ai.application.standard_source_admission import (
    StandardAdmittedSourceHandoff,
)
from literate_ai.contracts import ContentIdentity, canonical_identity
from literate_ai.contracts.executable_components import (
    ComponentChangeSurface,
    ComponentInvalidationDecision,
)

ADMITTED_REBUILD_CASE = "litai-generate-admitted-rebuild"


class AdmittedSourceDispatchError(ValueError):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


@dataclass(frozen=True, slots=True)
class AdmittedPinCatalog:
    """Current execution catalog: one Component pin per locked node, plus the
    full-participant composition when the continuation exercises several."""

    component_lock_identity: ContentIdentity
    authority_identity: ContentIdentity
    components: tuple[tuple[str, Pin], ...]
    composition: Pin | None

    @property
    def pins(self) -> tuple[Pin, ...]:
        pins = tuple(pin for _revision, pin in self.components)
        return pins if self.composition is None else (*pins, self.composition)

    def pin_for_revision(self, revision: str) -> Pin:
        for candidate, pin in self.components:
            if candidate == revision:
                return pin
        raise AdmittedSourceDispatchError(
            "admission_dispatch.revision_unknown",
            f"admitted Component revision is not an execution node: {revision}",
        )


@dataclass(frozen=True, slots=True)
class AdmittedRebuildSchedule:
    catalog: AdmittedPinCatalog
    events: tuple[AdmissionEvent, ...]
    scheduled: tuple[ScheduledPin, ...]
    invalidation: ComponentInvalidationDecision

    def to_dict(self) -> dict[str, object]:
        return {
            "schema": "literate-ai/admitted-rebuild-dispatch@1",
            "component_lock_identity": self.catalog.component_lock_identity.uri,
            "project_authority_identity": self.catalog.authority_identity.uri,
            "events": [
                {
                    "pin_identity": event.pin_identity.uri,
                    "admission_identity": event.admission_identity.uri,
                }
                for event in self.events
            ],
            "scheduled": [
                {
                    "pin_identity": item.pin.identity.uri,
                    "kind": item.pin.kind.value,
                    "coordinate": item.pin.coordinate,
                    "own_identity": (
                        None
                        if item.pin.own_identity is None
                        else item.pin.own_identity.uri
                    ),
                    "pipeline": list(item.pin.pipeline),
                    "action": item.action.value,
                }
                for item in self.scheduled
            ],
            "invalidation_identity": self.invalidation.identity.uri,
        }


def admitted_pin_catalog(
    inventory: ProjectAuthorityInventory,
    *,
    authority_identity: ContentIdentity,
    lock,
    project_identity: ContentIdentity,
) -> AdmittedPinCatalog:
    """Join the reviewed inventory to the exact locked execution nodes."""

    if not isinstance(inventory, ProjectAuthorityInventory):
        raise TypeError("inventory must be the reviewed ProjectAuthorityInventory")
    components: list[tuple[str, Pin]] = []
    for node in lock.nodes:
        # GRAPH-001 inventory names a Component by its authoring revision; the
        # locked node binds that same authoring identity to its execution revision.
        revision = node.revision.identity.uri
        authoring = node.revision.authoring_identity.uri
        coordinate = node.revision.coordinate.uri
        entries = [item for item in inventory.components if item.revision == authoring]
        if len(entries) != 1:
            raise AdmittedSourceDispatchError(
                "admission_dispatch.catalog_mapping_invalid",
                "reviewed authority must name each locked Component revision exactly "
                f"once: {revision}",
            )
        if entries[0].coordinate != coordinate:
            raise AdmittedSourceDispatchError(
                "admission_dispatch.catalog_mapping_invalid",
                f"reviewed authority names another coordinate for {revision}",
            )
        components.append((revision, pin_from_component_entry(entries[0])))
    if not components:
        raise AdmittedSourceDispatchError(
            "admission_dispatch.catalog_mapping_invalid",
            "the locked execution has no Component nodes",
        )
    composition = (
        pin_from_composition(
            f"standard-rebuild:{project_identity.uri}:{lock.identity.uri}",
            [pin for _revision, pin in components],
            pipeline=COMPONENT_PIPELINE,
        )
        if len(components) > 1
        else None
    )
    return AdmittedPinCatalog(
        lock.identity,
        authority_identity,
        tuple(components),
        composition,
    )


def admission_events(
    catalog: AdmittedPinCatalog, handoff: StandardAdmittedSourceHandoff
) -> tuple[AdmissionEvent, ...]:
    """One event per member the producer returned; nothing else creates one."""

    if type(handoff) is not StandardAdmittedSourceHandoff:
        raise TypeError("events require this invocation's producer handoff")
    events = []
    for membership in handoff.memberships:
        revision = membership.evidence.component_revision_identity.uri
        pin = catalog.pin_for_revision(revision)
        events.append(AdmissionEvent(pin.identity, membership.identity))
    return tuple(events)


def schedule_admitted_rebuild(
    catalog: AdmittedPinCatalog,
    events: Sequence[AdmissionEvent],
    *,
    root_revision: ContentIdentity,
    revisions: tuple[ContentIdentity, ...],
) -> AdmittedRebuildSchedule:
    """Translate the actual schedule into the existing invalidation consumer."""

    # Fresh in-memory stores and no trust: no marker, receipt or skip is consulted.
    scheduled = PinDispatchService().schedule(catalog.pins, tuple(events))
    if not scheduled:
        raise AdmittedSourceDispatchError(
            "admission_dispatch.nothing_scheduled",
            "no admission event reached a current execution pin",
        )
    if any(
        item.pin.owns_pipeline and item.action is not DispatchAction.RUN
        for item in scheduled
    ):
        raise AdmittedSourceDispatchError(
            "admission_dispatch.not_run",
            "every scheduled owned pipeline must run in this continuation",
        )
    retest = {item.uri for item in revisions}
    for item in scheduled:
        members = (
            set(item.pin.participants) if item.pin.participants else {item.pin.identity}
        )
        covered = [
            revision for revision, pin in catalog.components if pin.identity in members
        ]
        if len(covered) != len(members) or any(
            revision not in retest for revision in covered
        ):
            raise AdmittedSourceDispatchError(
                "admission_dispatch.scheduled_not_retested",
                "a scheduled pin names a Component outside the continuation",
            )
    invalidation = ComponentInvalidationDecision(
        ADMITTED_REBUILD_CASE,
        root_revision,
        ComponentChangeSurface.SOURCE_REPLACEMENT,
        (),
        revisions,
        revisions,
    )
    return AdmittedRebuildSchedule(catalog, tuple(events), scheduled, invalidation)


@dataclass(frozen=True, slots=True)
class AdmittedRebuildContinuation:
    """The in-memory producer handoff and its schedule, for one continuation.

    ``native_sdk_inputs`` is the producer's original live SDK acquisition, or
    None when its lock has no repository-sourced SDK. The continuation reuses it
    under a validated lock borrow; it never builds an SDK itself.
    """

    handoff: StandardAdmittedSourceHandoff
    schedule: AdmittedRebuildSchedule
    entry_identities: tuple[ContentIdentity, ...]
    native_sdk_inputs: Any = None

    def __post_init__(self) -> None:
        if self.native_sdk_inputs is not None:
            from literate_ai.adapters.native_sdk_consumer import (
                NativeSdkConsumerInputs,
            )

            if type(self.native_sdk_inputs) is not NativeSdkConsumerInputs:
                raise TypeError(
                    "continuation SDK inputs must be the producer's live inputs"
                )
        if type(self.handoff) is not StandardAdmittedSourceHandoff:
            raise TypeError("continuation requires this invocation's producer handoff")
        if type(self.schedule) is not AdmittedRebuildSchedule:
            raise TypeError("continuation requires its admitted rebuild schedule")
        if len(self.entry_identities) != len(self.handoff.memberships) or any(
            type(item) is not ContentIdentity for item in self.entry_identities
        ):
            raise TypeError("continuation requires one published entry per member")
        expected = {
            (event.pin_identity.uri, event.admission_identity.uri)
            for event in admission_events(self.schedule.catalog, self.handoff)
        }
        if expected != {
            (event.pin_identity.uri, event.admission_identity.uri)
            for event in self.schedule.events
        }:
            raise AdmittedSourceDispatchError(
                "admission_dispatch.events_mismatch",
                "scheduled events are not exactly this handoff's producer members",
            )


def admitted_catalog_identity(catalog: AdmittedPinCatalog) -> ContentIdentity:
    return canonical_identity(
        {
            "schema": "literate-ai/admitted-pin-catalog@1",
            "component_lock_identity": catalog.component_lock_identity.uri,
            "pins": sorted(pin.identity.uri for pin in catalog.pins),
        }
    )


__all__ = [
    "ADMITTED_REBUILD_CASE",
    "AdmittedPinCatalog",
    "AdmittedRebuildContinuation",
    "AdmittedRebuildSchedule",
    "AdmittedSourceDispatchError",
    "admission_events",
    "admitted_catalog_identity",
    "admitted_pin_catalog",
    "schedule_admitted_rebuild",
]

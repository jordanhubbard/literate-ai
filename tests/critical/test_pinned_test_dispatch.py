"""Pinned test dispatch: closure-aware skip, admission scheduling, receipt tags."""

from __future__ import annotations

import unittest
from dataclasses import replace
from datetime import UTC, datetime, timedelta

from literate_ai.application.pinned_test_dispatch import (
    AdmissionEvent,
    DispatchAction,
    ExplicitTestedEvidenceTrust,
    MemoryTestedTagStore,
    Pin,
    PinDispatchError,
    PinDispatchService,
    PinKind,
    admit_tested_pin_evidence,
    pin_closure_identity,
    pin_from_composition,
    pin_plan_identity,
    sbom_properties_for_tested_pin,
)
from literate_ai.contracts import (
    ContentIdentity,
    ProjectTestEvidence,
    ProjectTestReceipt,
    ProjectTestSummary,
    VersionedContentRef,
    canonical_identity,
)


def _identity(label: str) -> ContentIdentity:
    return canonical_identity({"fixture": label})


def _receipt(subject: ContentIdentity) -> ProjectTestReceipt:
    return ProjectTestReceipt(
        project_id="example-project",
        project_revision_identity=_identity("project-authority"),
        subject_identity=subject,
        suite=VersionedContentRef(
            "test-suite",
            "portable-e2e",
            "1.0.0",
            _identity("suite"),
        ),
        outcome="passed",
        summary=ProjectTestSummary(total=3, passed=3, failed=0, skipped=0),
        result_identity=_identity("normalized-test-result"),
        evidence=(
            ProjectTestEvidence("build-result", _identity("build")),
            ProjectTestEvidence("lifecycle-command", _identity("lifecycle-command")),
            ProjectTestEvidence("lifecycle-request", _identity("lifecycle-request")),
            ProjectTestEvidence("observation-result", _identity("runtime")),
            ProjectTestEvidence(
                "source-cache-decision", _identity("source-cache-decision")
            ),
            ProjectTestEvidence(
                "source-cache-lifecycle", _identity("source-cache-lifecycle")
            ),
        ),
    )


def _component_pin(
    coordinate: str,
    *,
    own: ContentIdentity,
    dependencies: tuple[ContentIdentity, ...] = (),
    declared_inputs: tuple[str, ...] | None = None,
    pipeline: tuple[str, ...] = ("generated-tests", "acceptance"),
) -> Pin:
    identity = pin_closure_identity(
        kind=PinKind.COMPONENT,
        coordinate=coordinate,
        own_identity=own,
        dependencies=dependencies,
    )
    return Pin(
        identity=identity,
        kind=PinKind.COMPONENT,
        coordinate=coordinate,
        pipeline=pipeline,
        declared_inputs=declared_inputs or (coordinate,),
        own_identity=own,
    )


def _bound_store(*pins: Pin) -> MemoryTestedTagStore:
    """A tested-tag store where each pin's receipt is bound to its own plan.

    Mirrors what ``PinDispatchService.record_tested`` produces after a real
    passing run, as opposed to the legacy/unbound construction path exercised
    by ``MemoryTestedTagStore(receipts)`` directly.
    """

    store = MemoryTestedTagStore()
    for pin in pins:
        store.record(pin.identity, pin_plan_identity(pin), _receipt(pin.identity))
    return store


class _RecordingOpener:
    def __init__(self) -> None:
        self.opened: list[tuple[str, str]] = []

    def open(self, pin: Pin, input_label: str) -> bytes:
        self.opened.append((pin.coordinate, input_label))
        return b""


class PinnedTestDispatchTests(unittest.TestCase):
    def test_closure_change_reruns_only_the_changed_pin(self) -> None:
        own_a = _identity("component-a-own")
        own_b = _identity("component-b-own")
        shared = _identity("shared-dep-v1")
        other = _identity("b-only-dep")
        pin_a = _component_pin(
            "component://example/a", own=own_a, dependencies=(shared,)
        )
        pin_b = _component_pin(
            "component://example/b", own=own_b, dependencies=(other,)
        )
        service = PinDispatchService(receipts=_bound_store(pin_a, pin_b))
        opener = _RecordingOpener()
        first = service.evaluate((pin_a, pin_b), open_inputs=opener)
        self.assertEqual([item.action for item in first], [DispatchAction.SKIP] * 2)
        self.assertEqual(opener.opened, [])

        changed = _identity("shared-dep-v2")
        pin_a_next = _component_pin(
            "component://example/a", own=own_a, dependencies=(changed,)
        )
        self.assertEqual(pin_a_next.own_identity, pin_a.own_identity)
        self.assertNotEqual(pin_a_next.identity, pin_a.identity)
        opener = _RecordingOpener()
        second = service.evaluate((pin_a_next, pin_b), open_inputs=opener)
        self.assertEqual(second[0].action, DispatchAction.RUN)
        self.assertEqual(second[1].action, DispatchAction.SKIP)
        self.assertEqual(
            opener.opened,
            [("component://example/a", "component://example/a")],
        )
        self.assertNotIn("component://example/b", [item[0] for item in opener.opened])

    def test_cross_pin_receipt_never_matches_a_different_pin(self) -> None:
        pin_a = _component_pin("component://example/x", own=_identity("x-own"))
        pin_b = _component_pin("component://example/y", own=_identity("y-own"))
        service = PinDispatchService(receipts=_bound_store(pin_a))
        opener = _RecordingOpener()
        scheduled = service.evaluate((pin_b,), open_inputs=opener)
        self.assertEqual(scheduled[0].action, DispatchAction.RUN)
        self.assertTrue(opener.opened)


class CompositionAndAdmissionTests(unittest.TestCase):
    """Composed pipelines, the generation trigger and admitted receipt evidence."""

    def setUp(self) -> None:
        self.a = _component_pin("component://stack/a", own=_identity("a-own"))
        self.b = _component_pin("component://stack/b", own=_identity("b-own"))
        self.c = _component_pin("component://stack/c", own=_identity("c-own"))
        self.other = _component_pin("component://other/x", own=_identity("x-own"))

    def stack(self, *participants: Pin) -> Pin:
        return pin_from_composition(
            "composition://service-stack",
            participants or (self.a, self.b, self.c),
            pipeline=("integration",),
        )

    def changed(self, name: str) -> Pin:
        return _component_pin(
            f"component://stack/{name}",
            own=_identity(f"{name}-own"),
            dependencies=(_identity(f"{name}-dependency-v2"),),
        )

    def test_composition_is_bound_to_every_participant(self) -> None:
        stack = self.stack()
        self.assertEqual(stack.kind, PinKind.COMPOSITION)
        self.assertEqual(
            set(stack.participants), {self.a.identity, self.b.identity, self.c.identity}
        )
        self.assertEqual(self.stack(self.c, self.a, self.b).identity, stack.identity)
        for index, name in enumerate("abc"):
            with self.subTest(changed=name):
                participants = [self.a, self.b, self.c]
                participants[index] = self.changed(name)
                self.assertNotEqual(self.stack(*participants).identity, stack.identity)
        self.assertNotEqual(self.stack(self.a, self.b).identity, stack.identity)
        for invalid in ((self.a,), (self.a, self.a)):
            with self.assertRaises(PinDispatchError):
                self.stack(*invalid)
        with self.assertRaises(PinDispatchError):
            pin_from_composition("composition://empty", (self.a, self.b), pipeline=())
        with self.assertRaises(PinDispatchError):
            replace(self.a, participants=(self.b.identity,))

    def test_participant_change_reruns_composition_not_unrelated_siblings(self):
        stack = self.stack()
        service = PinDispatchService(
            receipts=_bound_store(self.a, self.b, self.c, self.other, stack)
        )
        first = service.evaluate((self.a, self.b, self.c, self.other, stack))
        self.assertEqual({item.action for item in first}, {DispatchAction.SKIP})

        changed_b = self.changed("b")
        next_stack = self.stack(self.a, changed_b, self.c)
        opener = _RecordingOpener()
        second = service.evaluate(
            (self.a, changed_b, self.c, self.other, next_stack), open_inputs=opener
        )
        actions = {item.pin.coordinate: item.action for item in second}
        self.assertEqual(
            actions,
            {
                "component://stack/a": DispatchAction.SKIP,
                "component://stack/b": DispatchAction.RUN,
                "component://stack/c": DispatchAction.SKIP,
                "component://other/x": DispatchAction.SKIP,
                "composition://service-stack": DispatchAction.RUN,
            },
        )
        opened = {coordinate for coordinate, _label in opener.opened}
        self.assertEqual(opened, {"component://stack/b", "composition://service-stack"})

    def test_only_admission_events_schedule_generated_artifacts(self) -> None:
        stack = self.stack()
        unrelated = pin_from_composition(
            "composition://unrelated",
            (self.other, _component_pin("component://other/y", own=_identity("y"))),
            pipeline=("integration",),
        )
        catalog = (self.a, self.b, self.c, self.other, stack, unrelated)
        service = PinDispatchService()
        opener = _RecordingOpener()
        self.assertEqual(service.schedule(catalog, (), open_inputs=opener), ())
        self.assertEqual(opener.opened, [])

        admission = AdmissionEvent(self.b.identity, _identity("b-admission"))
        scheduled = service.schedule(
            catalog, (admission, admission), open_inputs=opener
        )
        self.assertEqual(
            [item.pin.coordinate for item in scheduled],
            ["component://stack/b", "composition://service-stack"],
        )
        self.assertNotIn("composition://unrelated", {item[0] for item in opener.opened})
        self.assertNotIn("component://stack/a", {item[0] for item in opener.opened})
        with self.assertRaises(PinDispatchError) as raised:
            service.schedule(
                catalog, (AdmissionEvent(_identity("absent"), _identity("event")),)
            )
        self.assertEqual(raised.exception.code, "pin_dispatch.admission_unknown")

    def evidence(self, pin: Pin):
        receipt = _receipt(pin.identity)
        receipt = replace(
            receipt,
            evidence=tuple(
                sorted(
                    (
                        *receipt.evidence,
                        ProjectTestEvidence(
                            "package-result", _identity("package-bytes")
                        ),
                        ProjectTestEvidence("resolved-sbom", _identity("sbom-bytes")),
                    ),
                    key=lambda item: item.kind,
                )
            ),
        )
        now = datetime(2026, 11, 29, tzinfo=UTC)
        window = (now - timedelta(days=1), now + timedelta(days=1))
        options = {
            "recorded_plan_identity": pin_plan_identity(pin),
            "sbom_properties": sbom_properties_for_tested_pin(pin),
            "artifact_identity": _identity("package-bytes"),
            "sbom_identity": _identity("sbom-bytes"),
            "trust": ExplicitTestedEvidenceTrust({receipt.result_identity.uri: window}),
            "at": now,
        }
        return receipt, options

    def test_committed_receipt_and_sbom_admit_only_exact_current_evidence(self):
        pin = self.stack()
        receipt, options = self.evidence(pin)
        tag = admit_tested_pin_evidence(pin, receipt, **options)
        self.assertEqual(tag.pin_identity, pin.identity)
        refusals = {
            "pin_dispatch.plan_changed": {
                "recorded_plan_identity": pin_plan_identity(
                    replace(pin, pipeline=("integration", "soak"))
                )
            },
            "pin_dispatch.provenance_missing": {"sbom_properties": ()},
            "pin_dispatch.provenance_mismatch": {
                "sbom_properties": sbom_properties_for_tested_pin(self.a)
            },
            "pin_dispatch.artifact_substituted": {
                "artifact_identity": _identity("substituted-package")
            },
            "pin_dispatch.evidence_expired": {"at": options["at"] + timedelta(days=2)},
            "pin_dispatch.evidence_revoked": {
                "trust": replace(
                    options["trust"],
                    revoked=frozenset({receipt.result_identity.uri}),
                )
            },
            "pin_dispatch.evidence_untrusted": {
                "trust": ExplicitTestedEvidenceTrust({})
            },
            "pin_dispatch.evidence_time_invalid": {"at": datetime(2026, 11, 29)},
        }
        for code, change in refusals.items():
            with self.subTest(code=code):
                with self.assertRaises(PinDispatchError) as raised:
                    admit_tested_pin_evidence(pin, receipt, **{**options, **change})
                self.assertEqual(raised.exception.code, code)
        with self.assertRaises(PinDispatchError) as raised:
            admit_tested_pin_evidence(
                pin,
                replace(
                    receipt,
                    evidence=tuple(
                        item
                        for item in receipt.evidence
                        if item.kind != "package-result"
                    ),
                ),
                **options,
            )
        self.assertEqual(raised.exception.code, "pin_dispatch.evidence_incomplete")
        with self.assertRaises(PinDispatchError) as raised:
            admit_tested_pin_evidence(self.a, receipt, **options)
        self.assertEqual(raised.exception.code, "pin_dispatch.receipt_not_keyed_by_pin")
        substituted = {**options, "sbom_identity": _identity("other-sbom")}
        with self.assertRaises(PinDispatchError) as raised:
            admit_tested_pin_evidence(pin, receipt, **substituted)
        self.assertEqual(raised.exception.code, "pin_dispatch.artifact_substituted")

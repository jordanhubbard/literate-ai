"""Inactive development-evidence producer and consumer: S4c owner in ISOLATION.

Production defaults never publish or SKIP. Every active path below is reached only
through the explicit test-only gate ``_TEST_GATE``. S4a is DELIBERATELY replaced by
the labelled component-isolation doubles (tests/support/development_evidence_
fixtures.py) so these tests can script exact clocks and orderings, interrupt and
race the storage owner, and drift a stand-in stdlib, native image or runtime
subject that cannot be changed on the real host. Every path where the real S4a
unit can run is covered through the real bridge in
test_development_evidence_bridge.py and test_development_evidence_bridge_callbacks.py.
"""

from __future__ import annotations

import ast
import os
import tempfile
import threading
import time
import unittest
from contextlib import ExitStack
from pathlib import Path
from unittest import mock

from literate_ai.adapters import development_evidence as owner
from literate_ai.adapters import development_evidence_store as store_owner
from literate_ai.adapters.development_evidence import (
    NATIVE_RESIDUALS_PENDING_REVIEW,
    DevelopmentEvidenceUnknown,
    decide_development_evidence,
    produce_development_evidence,
    production_residual_gate,
    run_or_reuse_roadmap_unit,
)
from literate_ai.adapters.development_evidence_key import (
    development_evidence_key_document,
)
from literate_ai.adapters.evidence_storage import FileSystemEvidenceStore
from literate_ai.application.pinned_test_dispatch import (
    DispatchAction,
    MemoryMarkerStore,
    MemoryTestedTagStore,
    PinDispatchService,
    PinMarker,
    pin_plan_identity,
)
from literate_ai.security.evidence import (
    Ed25519EvidenceSigner,
    EvidenceRevocations,
)
from tests.support.development_evidence_fixtures import (
    CONSUMER_CONTRACT,
    RUNTIME_TARGET,
    DevelopmentEvidenceInputs,
    UnitDoubles,
    UnitProject,
    development_policy,
    write_private,
)

_REVISION = "a" * 40
_SOURCE = Path(owner.__file__).resolve().parents[1]


def _TEST_GATE(documents):
    """Explicit test-only gate: the S4a residuals alone, without S4d natives."""
    return frozenset(documents.open_residuals)


def _TEST_KEY_GATE(configuration):
    """Explicit test-only key-purpose gate: treats isolation as proven."""
    return frozenset()


class _Clock:
    """Scripted wall clock: returns each value once, then repeats the last."""

    def __init__(self, *values):
        self.values = list(values)
        self.calls = 0

    def __call__(self):
        self.calls += 1
        if len(self.values) > 1:
            return self.values.pop(0)
        return self.values[0]


@unittest.skipUnless(os.name == "posix", "POSIX key custody and observation")
class DevelopmentEvidenceTestCase(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.inputs = DevelopmentEvidenceInputs(
            self.root, workflow=CONSUMER_CONTRACT, target=RUNTIME_TARGET
        )
        self.project = UnitProject(self.inputs.project_root)
        self.doubles = UnitDoubles(self.project)
        paths = ExitStack()
        self.addCleanup(paths.close)
        paths.enter_context(self.inputs.patched_user_paths())

    def common(self, **changes):
        arguments = dict(
            project_id=self.inputs.project_id,
            project_root=self.project.root,
            configuration_path=self.inputs.path,
            residual_gate=_TEST_GATE,
            key_purpose_gate=_TEST_KEY_GATE,
        )
        arguments.update(changes)
        return arguments

    def produce(self, **changes):
        arguments = self.common(
            run_unit=self.doubles.run_unit, revision=lambda root, deadline: _REVISION
        )
        arguments.update(changes)
        return produce_development_evidence(**arguments)

    def decide(self, **changes):
        arguments = self.common(observe=self.doubles.observe)
        arguments.update(changes)
        return decide_development_evidence(**arguments)

    def run_or_reuse(self, **changes):
        arguments = self.common(
            observe=self.doubles.observe,
            run_unit=self.doubles.run_unit,
            revision=lambda root, deadline: _REVISION,
        )
        arguments.update(changes)
        return run_or_reuse_roadmap_unit(**arguments)

    def index_files(self):
        if not self.inputs.index_root.exists():
            return []
        return sorted(
            path
            for path in self.inputs.index_root.rglob("*.json")
            if not path.name.startswith(".staged-")
        )

    def assertPublished(self, production):
        self.assertTrue(production.published, production.reason)
        self.assertEqual(len(self.index_files()), 1)

    def assertNotPublished(self, production, reason=None):
        self.assertFalse(production.published)
        if reason is not None:
            self.assertEqual(production.reason, reason)
        self.assertEqual(self.index_files(), [])

    def assertRuns(self, decision):
        self.assertIs(decision.action, DispatchAction.RUN)
        if decision.scheduled is not None:
            self.assertIs(decision.scheduled.action, DispatchAction.RUN)
            self.assertEqual(decision.scheduled.completed_steps, ())

    def published_blobs(self):
        return sorted(self.inputs.store_root.rglob("*"))


class InactiveProductionTests(DevelopmentEvidenceTestCase):
    def test_production_gate_is_never_empty(self):
        self.assertTrue(NATIVE_RESIDUALS_PENDING_REVIEW)
        documents = self.doubles.documents(b"{}")
        self.assertEqual(documents.open_residuals, frozenset())
        self.assertTrue(
            NATIVE_RESIDUALS_PENDING_REVIEW <= production_residual_gate(documents)
        )

    def test_no_production_source_activates_or_calls_the_owner(self):
        entry_points = {
            "decide_development_evidence",
            "produce_development_evidence",
            "run_or_reuse_roadmap_unit",
            "_ConsumptionSession",
            "BoundUnitBridge",
            "BridgedBoundUnitObservation",
            "fresh_roadmap_unit_fallback",
            "_run_bound_in_outer_pass",
            "decide_in_operation",
            "produce_in_operation",
            "composed_operation",
            "_decide_once",
            "_produce_in_operation",
        }
        # ADR 0081 (inactive): the composed documentation operation is the one
        # reviewed caller of the gate-free composed entries. It passes NO gate
        # (the owner uses its production gates) and only registered pin shapes
        # are accepted, so C_D and C_C stay RUN with nothing published.
        composed_path = _SOURCE / "adapters" / "documentation_authority_run.py"
        composed_names = {
            "decide_in_operation",
            "produce_in_operation",
            "composed_operation",
            "BoundUnitBridge",
        }
        composed_seen = set()
        offenders = []
        # Row 9 front door (P3): exactly ONE reviewed opt-in call site outside
        # src, inside ``_qualified`` of the roadmap subgate script, reached only
        # when the routing hint is engaged. Everything else in src AND scripts
        # is still refused, including any other use in that script.
        scripts = _SOURCE.parents[1] / "scripts"
        allowed_path = scripts / "check_roadmap_dependencies.py"
        allowed_names = {"run_or_reuse_roadmap_unit", "BoundUnitBridge"}
        allowed_seen = set()
        for path in [*_SOURCE.rglob("*.py"), *scripts.rglob("*.py")]:
            if path.parent == _SOURCE / "adapters" and path.name in (
                "development_evidence.py",
                "roadmap_unit_bridge.py",
            ):
                continue
            tree = ast.parse(path.read_text(encoding="utf-8"))
            allowed_nodes = set()
            if path == allowed_path:
                (qualified,) = [
                    item
                    for item in tree.body
                    if isinstance(item, ast.FunctionDef) and item.name == "_qualified"
                ]
                allowed_nodes = {id(item) for item in ast.walk(qualified)}
                calls = [
                    item
                    for item in ast.walk(tree)
                    if isinstance(item, ast.Call)
                    and isinstance(item.func, ast.Name)
                    and item.func.id == "_qualified"
                ]
                self.assertEqual(len(calls), 1, "one opt-in route to the owner")
            for node in ast.walk(tree):
                if path == composed_path and isinstance(node, ast.Attribute):
                    if node.attr in composed_names:
                        composed_seen.add(node.attr)
                        continue
                if id(node) in allowed_nodes:
                    name = getattr(node, "id", None) or getattr(node, "attr", None)
                    name = name or getattr(node, "name", None)
                    if name in allowed_names:
                        allowed_seen.add(name)
                        continue
                if isinstance(node, ast.keyword) and node.arg in (
                    "residual_gate",
                    "key_purpose_gate",
                ):
                    offenders.append((path, node.arg))
                if isinstance(node, ast.Name | ast.Attribute):
                    name = node.id if isinstance(node, ast.Name) else node.attr
                    if name in entry_points:
                        offenders.append((path, name))
                if isinstance(node, ast.alias) and node.name in entry_points:
                    offenders.append((path, node.name))
        self.assertEqual(offenders, [])
        self.assertEqual(allowed_seen, allowed_names, "the allowlist is not stale")
        self.assertEqual(composed_seen, composed_names, "composed allowlist stale")

    def unvalidated(self, **kwargs):
        """The real reader's result with an unvalidated key-purpose record."""
        from dataclasses import replace as replace_field

        held = owner.load_development_evidence_configuration(**kwargs)
        return (
            None if held is None else replace_field(held, key_purpose_validated=False)
        )

    def test_empty_native_gate_alone_never_enables_reuse_or_publication(self):
        # A later S4d closure empties the native gate; key-purpose isolation is
        # still unproven, so nothing is signed, published or skipped.
        self.assertTrue(owner.KEY_PURPOSE_RESIDUALS_PENDING_REVIEW)
        production_key = dict(
            key_purpose_gate=owner.production_key_purpose_gate,
            load_configuration=self.unvalidated,
        )
        signer = mock.patch.object(
            Ed25519EvidenceSigner, "sign", side_effect=AssertionError("signed")
        )
        with signer:
            production = self.produce(**production_key)
        self.assertNotPublished(production, "development_evidence.key_purpose_unproven")
        self.assertEqual(self.doubles.runs, 1)
        self.assertFalse(self.inputs.store_root.exists())
        # Even with otherwise valid evidence present, the consumer runs fresh.
        self.assertPublished(self.produce())
        decision = self.decide(**production_key)
        self.assertRuns(decision)
        run = self.run_or_reuse(**production_key)
        self.assertIs(run.decision.action, DispatchAction.RUN)
        self.assertFalse(run.production.published)
        self.assertEqual(
            run.production.reason, "development_evidence.key_purpose_unproven"
        )

    def test_only_a_validated_purpose_document_satisfies_the_key_gate(self):
        # With the test native gate empty, the production key gate passes only
        # for the held validated purpose document; the native gate stays shut.
        production = self.produce(key_purpose_gate=owner.production_key_purpose_gate)
        self.assertPublished(production)
        decision = self.decide(key_purpose_gate=owner.production_key_purpose_gate)
        self.assertIs(decision.action, DispatchAction.SKIP)
        self.assertEqual(
            owner.production_key_purpose_gate(object()),
            owner.KEY_PURPOSE_RESIDUALS_PENDING_REVIEW,
        )
        native = self.decide(
            key_purpose_gate=owner.production_key_purpose_gate,
            residual_gate=owner.production_residual_gate,
        )
        self.assertRuns(native)

    def test_key_gate_requires_the_purpose_bound_signer_for_its_scope(self):
        # S4d item 4: a validated document is not enough; the producer must
        # hold the purpose-bound signer for exactly its own scope, and a raw
        # signer of the same key (usable for release statements) is refused.
        from dataclasses import replace as replace_field

        from literate_ai.adapters.development_evidence_key import (
            PurposeBoundDevelopmentSigner,
        )

        held = owner.load_development_evidence_configuration(
            role="producer",
            project_id=self.inputs.project_id,
            project_root=self.project.root,
            workflow=CONSUMER_CONTRACT,
            target=RUNTIME_TARGET,
            path=self.inputs.path,
        )
        self.assertIs(type(held.signer), PurposeBoundDevelopmentSigner)
        self.assertEqual(
            held.signer.scope(),
            (held.repository, held.workflow, held.target, held.store_id),
        )
        self.assertEqual(owner.production_key_purpose_gate(held), frozenset())
        from tests.support.development_evidence_fixtures import TEST_SEED as raw_seed

        raw = Ed25519EvidenceSigner(raw_seed)
        self.assertEqual(raw.public_key, held.signer.public_key)
        from literate_ai.adapters.development_evidence_key import (
            development_evidence_key_document,
            parse_development_evidence_key,
        )

        other_scope = parse_development_evidence_key(
            development_evidence_key_document(raw_seed)
        ).signer(
            repository=held.repository,
            workflow=RUNTIME_TARGET,
            target=RUNTIME_TARGET,
            store_id=held.store_id,
        )
        for name, value in {
            "raw signer": raw,
            "no signer": None,
            "foreign scope": other_scope,
        }.items():
            with self.subTest(case=name):
                self.assertEqual(
                    owner.production_key_purpose_gate(
                        replace_field(held, signer=value)
                    ),
                    owner.KEY_PURPOSE_RESIDUALS_PENDING_REVIEW,
                )

        def raw_signer(**kwargs):
            loaded = owner.load_development_evidence_configuration(**kwargs)
            return None if loaded is None else replace_field(loaded, signer=raw)

        with mock.patch.object(
            Ed25519EvidenceSigner, "sign", side_effect=AssertionError("signed")
        ):
            production = self.produce(
                key_purpose_gate=owner.production_key_purpose_gate,
                load_configuration=raw_signer,
            )
        self.assertNotPublished(production, "development_evidence.key_purpose_unproven")
        consumer = owner.load_development_evidence_configuration(
            role="consumer",
            project_id=self.inputs.project_id,
            project_root=self.project.root,
            workflow=CONSUMER_CONTRACT,
            target=RUNTIME_TARGET,
            path=self.inputs.path,
        )
        self.assertEqual(owner.production_key_purpose_gate(consumer), frozenset())
        self.assertEqual(
            owner.production_key_purpose_gate(replace_field(consumer, signer=raw)),
            owner.KEY_PURPOSE_RESIDUALS_PENDING_REVIEW,
        )

    def test_native_gate_leaves_only_through_the_reviewed_contract(self):
        # S4d item 4 (native review): emptying the S4c native constant, or
        # closing a residual in the contract alone, never empties the gate.
        from types import SimpleNamespace

        from literate_ai.contracts import roadmap_unit as contract

        closed = SimpleNamespace(
            open_residuals=frozenset(), consumer_contract=CONSUMER_CONTRACT
        )
        gate = owner.production_residual_gate(closed)
        self.assertEqual(
            gate,
            owner.NATIVE_RESIDUALS_PENDING_REVIEW
            | owner.REUSE_RESIDUALS_PENDING_REVIEW,
        )
        self.assertNotIn(owner.NATIVE_POLICY_MISMATCH_RESIDUAL, gate)
        with mock.patch.object(owner, "NATIVE_RESIDUALS_PENDING_REVIEW", frozenset()):
            self.assertEqual(
                owner.production_residual_gate(closed),
                frozenset({owner.NATIVE_POLICY_MISMATCH_RESIDUAL})
                | owner.REUSE_RESIDUALS_PENDING_REVIEW,
            )
        with mock.patch.object(
            contract,
            "CLOSED_BY_CONTRACT",
            frozenset({"unmapped-native-file-reads"}),
        ):
            self.assertIn(
                owner.NATIVE_POLICY_MISMATCH_RESIDUAL,
                owner.production_residual_gate(closed),
            )
        with mock.patch.object(contract, "REQUIRED_OPEN_RESIDUALS", ()):
            self.assertIn(
                owner.NATIVE_POLICY_MISMATCH_RESIDUAL,
                owner.production_residual_gate(closed),
            )

    def test_key_material_never_reaches_published_objects_or_reports(self):
        from tests.support.development_evidence_fixtures import TEST_SEED

        production = self.produce()
        self.assertPublished(production)
        private_hex = TEST_SEED.hex().encode()
        for path in [*self.inputs.store_root.rglob("*"), *self.index_files()]:
            if path.is_file():
                content = path.read_bytes()
                self.assertNotIn(private_hex, content)
                self.assertNotIn(TEST_SEED, content)
        held = owner.load_development_evidence_configuration(
            role="producer",
            project_id=self.inputs.project_id,
            project_root=self.project.root,
            workflow=CONSUMER_CONTRACT,
            target=RUNTIME_TARGET,
            path=self.inputs.path,
        )
        for text in (repr(held), repr(production), str(production.reason)):
            self.assertNotIn(TEST_SEED.hex(), text)

    def test_key_purpose_gate_is_rechecked_at_the_final_guard(self):
        calls = []

        def late(configuration):
            calls.append(configuration)
            return frozenset() if len(calls) == 1 else frozenset({"late"})

        self.assertNotPublished(self.produce(key_purpose_gate=late))
        self.assertGreater(len(calls), 1)
        self.assertPublished(self.produce())
        calls.clear()
        self.assertRuns(self.decide(key_purpose_gate=late))

    def test_absent_configuration_is_fresh_even_with_the_test_gate(self):
        self.inputs.path.unlink()
        self.assertNotPublished(self.produce(), "development_evidence.unconfigured")
        self.assertEqual(self.doubles.runs, 1)
        self.assertRuns(self.decide())

    def test_open_s4a_residuals_refuse_publication_and_skip(self):
        self.doubles.residuals = frozenset({"bytecode-cache-unobserved"})
        self.assertNotPublished(self.produce(), "development_evidence.residual_open")
        self.doubles.residuals = frozenset()
        self.assertPublished(self.produce())
        self.doubles.residuals = frozenset({"bytecode-cache-unobserved"})
        self.assertRuns(self.decide())


class ActiveRoundTripTests(DevelopmentEvidenceTestCase):
    def test_index_entry_names_only_hints_and_superseding_keeps_old_chains(self):
        first = self.produce()
        blobs = set(self.published_blobs())
        second = self.produce()
        self.assertPublished(second)
        self.assertNotEqual(first.entry.invocation_id, second.entry.invocation_id)
        self.assertTrue(blobs <= set(self.published_blobs()))
        (index,) = self.index_files()
        self.assertEqual(index.read_bytes(), second.entry.to_bytes())
        self.assertIs(self.decide().action, DispatchAction.SKIP)

    def test_isolated_journal_variance_never_changes_the_pin_or_documents(self):
        # COMPONENT ISOLATION, S4a DOUBLES: the journal bytes below are FAKE,
        # written by the test double, and are NOT claimed to come from the real
        # bound child. The real journal holds only the ready and result lines
        # and the schema and is byte-identical across real executions (see
        # test_development_evidence_bridge). This proves only S4c's independence
        # from J: differing J changes the journal object alone, never the pin
        # or R/B/M/S, and the consumer still SKIPs on the first pin.
        self.doubles.journal = b'{"pid":101,"descriptor":7,"maps":"0x7f00"}'
        first = self.produce()
        self.doubles.journal = b'{"pid":202,"descriptor":9,"maps":"0x7e00"}'
        second = self.produce()
        objects = dict(first.entry.objects)
        other = dict(second.entry.objects)
        self.assertNotEqual(objects.pop("journal"), other.pop("journal"))
        self.assertEqual(objects, other)
        self.assertEqual(first.documents.pin, second.documents.pin)
        decision = self.decide()
        self.assertIs(decision.action, DispatchAction.SKIP)
        self.assertEqual(decision.scheduled.pin, first.documents.pin)

    def test_second_runtime_check_must_match_and_never_rekeys(self):
        # Isolated: the host runtime cannot be changed between two real probes.
        self.produce()
        self.doubles.hooks["recheck_subject"] = lambda: setattr(
            self.project, "runtime_subject", b'{"runtime":"changed"}'
        )
        self.assertRuns(self.decide())


class MissingEvidenceMarkerTests(DevelopmentEvidenceTestCase):
    """Codex witness: lookup None plus completed markers is RESUME, not RUN."""

    def pin(self):
        return self.doubles.documents(None).pin

    def test_generic_dispatch_witness_is_reproduced(self):
        pin = self.pin()
        service = PinDispatchService(
            markers=MemoryMarkerStore([PinMarker(pin.identity, pin.pipeline)]),
            receipts=MemoryTestedTagStore(),
        )
        (scheduled,) = service.evaluate((pin,))
        self.assertIs(scheduled.action, DispatchAction.RESUME)
        self.assertEqual(scheduled.completed_steps, pin.pipeline)

    def evidence_states(self):
        def absent():
            pass

        def removed_index():
            for path in self.index_files():
                path.unlink()

        def removed_blob():
            blob = max(
                (path for path in self.published_blobs() if path.is_file()),
                key=lambda path: path.stat().st_size,
            )
            blob.chmod(0o600)
            blob.unlink()

        def corrupt_blob():
            for path in self.published_blobs():
                if path.is_file():
                    path.chmod(0o600)
                    path.write_bytes(b"x" * path.stat().st_size)

        def revoked():
            self.inputs.write_revocations(
                EvidenceRevocations(
                    int(time.time()) - 30,
                    10**10,
                    (self.inputs.policy.signers[0].key_identity,),
                    (),
                    (),
                )
            )

        return {
            "absent": (absent, False),
            "removed-index": (removed_index, True),
            "removed-blob": (removed_blob, True),
            "corrupt-blob": (corrupt_blob, True),
            "revoked": (revoked, True),
            "expired": (None, True),
        }

    def test_seeded_partial_and_completed_markers_still_run_the_whole_unit(self):
        seeds = {"completed": ("roadmap-dependencies",), "partial": ("prior-step",)}
        for state, (mutate, publish) in self.evidence_states().items():
            for seed_name, steps in seeds.items():
                with self.subTest(state=state, seed=seed_name):
                    self.setUp()
                    if publish:
                        self.assertPublished(self.produce())
                    clock = time.time
                    if mutate is None:
                        clock = lambda: time.time() + 10_000  # noqa: E731
                    else:
                        mutate()
                    pin = self.pin()
                    seeded = []

                    def factory(pin=pin, steps=steps, seeded=seeded):
                        store = MemoryMarkerStore([PinMarker(pin.identity, steps)])
                        seeded.append(store)
                        return store

                    runs = self.doubles.runs
                    with mock.patch.object(owner, "_fresh_marker_store", factory):
                        run = self.run_or_reuse(clock=clock)
                    self.assertRuns(run.decision)
                    self.assertEqual(run.decision.scheduled.pin, pin)
                    self.assertEqual(self.doubles.runs, runs + 1)
                    self.assertIsNotNone(run.production)
                    self.assertEqual(run.production.result, "pass")
                    self.assertEqual(seeded[0].load(pin.identity).completed_steps, ())

    def test_production_construction_starts_each_decision_with_empty_markers(self):
        stores = []
        original = owner._fresh_marker_store

        def factory():
            stores.append(original())
            return stores[-1]

        with mock.patch.object(owner, "_fresh_marker_store", factory):
            self.decide()
            self.decide()
        self.assertEqual(len(stores), 2)
        self.assertIsNot(stores[0], stores[1])
        self.assertNotIn(
            "markers", owner.decide_development_evidence.__code__.co_varnames[:0]
        )
        import inspect

        self.assertNotIn(
            "markers", inspect.signature(owner.decide_development_evidence).parameters
        )


class ClockAndDeadlineTests(DevelopmentEvidenceTestCase):
    def setUp(self):
        super().setUp()
        self.inputs.write_revocations(EvidenceRevocations(50, 10**10, (), (), ()))

    def test_producer_refuses_100_150_140_at_final_checks_a(self):
        # start 100, finish 100, verification 150/150, final A 140.
        production = self.produce(clock=_Clock(100, 100, 150, 150, 140))
        self.assertNotPublished(production, "evidence.graph.state-rollback")
        self.assertEqual(list(self.inputs.store_root.rglob("*.json")), [])

    def test_producer_refuses_a_rollback_at_the_last_sample(self):
        production = self.produce(clock=_Clock(100, 100, 150, 150, 150, 140))
        self.assertNotPublished(production, "evidence.graph.state-rollback")

    def test_consumer_refuses_100_150_140_at_require_current(self):
        self.assertPublished(self.produce(clock=_Clock(100, 100, 120, 120, 120, 120)))
        # lookup verification 150/150, dispatch time 150, final recheck 140.
        self.assertRuns(self.decide(clock=_Clock(150, 150, 150, 140)))
        self.assertIs(
            self.decide(clock=_Clock(150, 150, 150, 150)).action, DispatchAction.SKIP
        )

    def test_forward_jump_fails_only_beyond_configured_bounds(self):
        self.assertPublished(self.produce(clock=_Clock(100, 100, 120, 120, 120, 120)))
        # maximum_run_age_seconds 1000 after finish at 100.
        self.assertIs(self.decide(clock=_Clock(1100)).action, DispatchAction.SKIP)
        self.assertRuns(self.decide(clock=_Clock(1101)))

    def test_no_gate_callback_runs_after_the_final_currentness_tail(self):
        # Codex post-trust control: a residual-gate callback after the final
        # clock/trust/deadline tail could advance the clock past maximum age
        # and still return SKIP. The SKIP check now reads the held tail result.
        self.assertPublished(self.produce(clock=_Clock(100, 100, 120, 120, 120, 120)))
        clock = _Clock(150)
        calls = []

        def gate(documents):
            calls.append(clock.values[0])
            if len(calls) >= 3:
                clock.values[:] = [1101]
            return frozenset()

        decision = self.decide(clock=clock, residual_gate=gate)
        self.assertEqual(len(calls), 2)
        self.assertIs(decision.action, DispatchAction.SKIP, decision.reason)
        # Every gate call precedes the final clock sample: the decision is the
        # one a fresh decide at the clock's final value gives.
        fresh = self.decide(clock=_Clock(clock.values[0]))
        self.assertIs(fresh.action, decision.action)

    def current_revocations(self):
        self.inputs.write_revocations(
            EvidenceRevocations(int(time.time()) - 60, 10**10, (), (), ())
        )

    def test_monotonic_deadline_expiry_is_unknown_and_run(self):
        self.current_revocations()
        # The unit runs within budget; the budget expires before publication.
        ticks = iter((0.0, 0.0, 0.0, 0.0, 500.0))
        production = self.produce(monotonic=lambda: next(ticks, 500.0))
        self.assertNotPublished(production, "development_evidence.deadline_expired")
        self.assertEqual(self.doubles.runs, 1)
        self.assertEqual(production.result, "pass")
        self.assertPublished(self.produce())
        self.assertEqual(self.doubles.runs, 2)
        ticks = iter((0.0, 0.0, 0.0))
        self.assertRuns(self.decide(monotonic=lambda: next(ticks, 500.0)))

    def test_policy_run_duration_tightens_the_deadline(self):
        self.current_revocations()
        self.inputs.write_policy(
            development_policy(
                self.inputs.signer.public_key,
                workflow=CONSUMER_CONTRACT,
                target=RUNTIME_TARGET,
                maximum_run_duration_seconds=5,
            )
        )
        ticks = iter((0.0, 0.0, 0.0, 0.0, 6.0))
        production = self.produce(monotonic=lambda: next(ticks, 6.0))
        self.assertNotPublished(production, "development_evidence.deadline_expired")


class OperationDeadlineTests(DevelopmentEvidenceTestCase):
    """One operation deadline spans the decision and the fresh fallback."""

    def test_outer_expiry_during_the_decision_starts_no_fresh_unit(self):
        # Codex witness (codex-operation-deadline-e8c028cc8.json): the observer
        # consumes the budget to 121; the fallback must not restart it.
        now = [0.0]
        self.doubles.hooks["observe"] = lambda: now.__setitem__(0, 121.0)
        run = self.run_or_reuse(monotonic=lambda: now[0])
        self.assertIs(run.decision.action, DispatchAction.RUN)
        self.assertEqual(run.decision.reason, "development_evidence.deadline_expired")
        self.assertEqual(self.doubles.runs, 0)
        self.assertNotPublished(run.production, "development_evidence.deadline_expired")
        self.assertIsNone(run.production.result)

    def test_real_monotonic_domain_expiry_and_control(self):
        self.doubles.hooks["observe"] = lambda: time.sleep(0.3)
        expired = self.run_or_reuse(
            deadline=owner.DevelopmentEvidenceDeadline(0.2, clock=time.monotonic)
        )
        self.assertEqual(self.doubles.runs, 0)
        self.assertNotPublished(
            expired.production, "development_evidence.deadline_expired"
        )
        control = self.run_or_reuse(
            deadline=owner.DevelopmentEvidenceDeadline(60, clock=time.monotonic)
        )
        self.assertEqual(self.doubles.runs, 1)
        self.assertPublished(control.production)

    def test_decision_and_fallback_share_one_deadline_and_start(self):
        seen = []
        observe, run_unit = self.doubles.observe, self.doubles.run_unit
        self.doubles.observe = lambda deadline, handoff: (
            seen.append(deadline) or observe(deadline, handoff)
        )
        self.doubles.run_unit = lambda deadline, handoff: (
            seen.append(deadline) or run_unit(deadline, handoff)
        )
        deadline = owner.DevelopmentEvidenceDeadline(60, clock=time.monotonic)
        expiry = deadline.monotonic
        run = self.run_or_reuse(
            observe=self.doubles.observe,
            run_unit=self.doubles.run_unit,
            deadline=deadline,
        )
        self.assertTrue(run.production.published)
        self.assertEqual(len(seen), 2)
        self.assertIs(seen[0], deadline)
        self.assertIs(seen[1], deadline)
        self.assertLessEqual(deadline.monotonic, expiry)

    def test_expiry_during_the_first_signature_starts_no_second_signature(self):
        now = [0.0]
        signed = []
        real_sign = Ed25519EvidenceSigner.sign

        def sign(signer, *args, **kwargs):
            signed.append(now[0])
            envelope = real_sign(signer, *args, **kwargs)
            now[0] = 121.0  # the first signature consumes the whole budget
            return envelope

        verify = mock.Mock(side_effect=AssertionError("verification started"))
        with (
            mock.patch.object(Ed25519EvidenceSigner, "sign", sign),
            mock.patch.object(owner, "verify_retained_evidence_graph", verify),
        ):
            production = self.produce(monotonic=lambda: now[0])
        self.assertNotPublished(production, "development_evidence.deadline_expired")
        self.assertEqual(signed, [0.0])
        verify.assert_not_called()
        self.assertEqual(self.doubles.runs, 1)

    def test_standalone_entry_points_create_their_own_deadline(self):
        # Construction, entry and pre-run checks, and the unit's own check.
        ticks = iter((0.0, 0.0, 0.0, 0.0))
        production = self.produce(monotonic=lambda: next(ticks, 121.0))
        self.assertNotPublished(production, "development_evidence.deadline_expired")
        self.assertEqual(self.doubles.runs, 1)
        with self.assertRaises(TypeError):
            self.produce(deadline=120)


class ProducerOrderingTests(DevelopmentEvidenceTestCase):
    def test_final_decision_is_last_before_the_single_rename(self):
        events = []

        def record(name, function):
            def wrapper(*args, **kwargs):
                events.append(name)
                return function(*args, **kwargs)

            return wrapper

        patches = [
            mock.patch.object(owner, "_state", record("clock", owner._state)),
            mock.patch.object(
                owner,
                "commit_evidence_objects",
                record("commit", owner.commit_evidence_objects),
            ),
            mock.patch.object(
                owner,
                "read_back_evidence_objects",
                record("readback", owner.read_back_evidence_objects),
            ),
            mock.patch.object(
                store_owner.StagedIndexEntry,
                "__init__",
                record("stage", store_owner.StagedIndexEntry.__init__),
            ),
            mock.patch.object(
                store_owner.StagedIndexEntry,
                "read_back",
                record("stage-readback", store_owner.StagedIndexEntry.read_back),
            ),
            mock.patch.object(
                store_owner.StagedIndexEntry,
                "publish",
                record("rename", store_owner.StagedIndexEntry.publish),
            ),
            mock.patch.object(
                store_owner.StagedIndexEntry,
                "require_discoverable",
                record(
                    "discoverable", store_owner.StagedIndexEntry.require_discoverable
                ),
            ),
            mock.patch.object(
                owner,
                "recheck_retained_evidence_graph",
                record("recheck", owner.recheck_retained_evidence_graph),
            ),
            mock.patch.object(
                owner,
                "_owned_local_checks",
                record("local", owner._owned_local_checks),
            ),
        ]
        with ExitStack() as stack:
            for item in patches:
                stack.enter_context(item)
            self.assertPublished(self.produce())
        rename = events.index("rename")
        self.assertEqual(
            events[rename - 2 : rename + 1], ["clock", "recheck", "rename"]
        )
        tail = events[events.index("commit") :]
        self.assertEqual(
            tail,
            [
                "commit",
                "stage",
                "readback",
                "stage-readback",
                "local",
                "discoverable",
                "clock",
                "recheck",
                "rename",
            ],
        )
        self.assertEqual(events.count("rename"), 1)
        self.assertLess(events.index("local"), events.index("commit"))

    def test_interruption_at_each_boundary_publishes_nothing(self):
        boundaries = {
            "configuration": (owner, "load_development_evidence_configuration"),
            "self-verification": (owner, "verify_retained_evidence_graph"),
            "commit": (owner, "commit_evidence_objects"),
            "stage": (store_owner.StagedIndexEntry, "__init__"),
            "readback": (owner, "read_back_evidence_objects"),
            "stage-readback": (store_owner.StagedIndexEntry, "read_back"),
            "final-recheck": (owner, "recheck_retained_evidence_graph"),
            "rename": (store_owner.os, "replace"),
        }
        for name, (target, attribute) in boundaries.items():
            for error in (OSError("interrupted"), KeyboardInterrupt()):
                with self.subTest(boundary=name, error=type(error).__name__):
                    self.setUp()
                    previous = self.produce()
                    (index,) = self.index_files()
                    before = index.read_bytes()
                    loader = None
                    if name == "configuration":
                        loader = mock.Mock(side_effect=error)
                    with mock.patch.object(target, attribute, side_effect=error):
                        try:
                            production = self.produce(
                                **({"load_configuration": loader} if loader else {})
                            )
                        except KeyboardInterrupt:
                            production = None
                    if production is not None:
                        self.assertFalse(production.published)
                    self.assertEqual(index.read_bytes(), before)
                    self.assertEqual(self.index_files(), [index])
                    self.assertEqual(
                        list(index.parent.glob(".staged-*")), [], "staging discarded"
                    )
                    decision = self.decide()
                    self.assertIs(decision.action, DispatchAction.SKIP)
                    self.assertEqual(
                        decision.scheduled.receipt, previous.documents.receipt
                    )

    def test_replaced_index_directory_is_refused_before_the_rename(self):
        # Codex probe (codex-k2-index-boundaries-a2bccf858.json): replace the
        # held pin directory after the staged readback; the owner must not
        # report publication into the retired directory.
        retired = []
        real_read_back = store_owner.StagedIndexEntry.read_back

        def replace_directory(staged):
            real_read_back(staged)
            directory = staged._path
            old = directory.with_name(directory.name + ".retired")
            os.rename(directory, old)
            directory.mkdir(mode=0o700)
            retired.append(old)

        with mock.patch.object(
            store_owner.StagedIndexEntry, "read_back", replace_directory
        ):
            production = self.produce()
        self.assertFalse(production.published)
        self.assertEqual(
            production.reason, "evidence.development.index-namespace-changed"
        )
        self.assertEqual(self.index_files(), [])
        self.assertEqual(list(retired[0].glob("*.json")), [])
        self.assertRuns(self.decide())

    def test_replaced_index_ancestor_is_refused_before_the_rename(self):
        def replace_root(staged, real=store_owner.StagedIndexEntry.read_back):
            real(staged)
            root = self.inputs.index_root
            os.rename(root, root.with_name("index.retired"))
            root.mkdir(mode=0o700)
            (root / staged._path.name).mkdir(mode=0o700)

        with mock.patch.object(store_owner.StagedIndexEntry, "read_back", replace_root):
            production = self.produce()
        self.assertFalse(production.published)
        self.assertEqual(
            production.reason, "evidence.development.index-namespace-changed"
        )
        self.assertEqual(self.index_files(), [])

    def test_mid_commit_interruption_leaves_only_orphans(self):
        calls = []
        original = FileSystemEvidenceStore.put_bytes

        def put(store, content, *, media_type):
            calls.append(media_type)
            if len(calls) == 3:
                raise OSError("interrupted")
            return original(store, content, media_type=media_type)

        with mock.patch.object(FileSystemEvidenceStore, "put_bytes", put):
            self.assertNotPublished(self.produce())
        self.assertTrue(any(path.is_file() for path in self.published_blobs()))
        self.assertRuns(self.decide())
        self.assertPublished(self.produce())

    def test_existing_identical_and_corrupt_blobs(self):
        self.assertPublished(self.produce())
        for path in self.index_files():
            path.unlink()
        self.assertPublished(self.produce())
        documents = self.doubles.documents(b"{}")
        reference = owner._document_ref(documents.receipt_bytes)
        cas = FileSystemEvidenceStore(self.inputs.store_root)._cas
        for path in self.index_files():
            path.unlink()
        blob = cas.path_for(reference)
        blob.chmod(0o600)
        blob.write_bytes(b"x" * reference.size)
        self.assertNotPublished(self.produce())

    def test_competing_committers_with_the_same_and_different_keys(self):
        results = []
        started = []

        def competing():
            results.append(self.produce())

        def interleave(staged, original=store_owner.StagedIndexEntry.read_back):
            if not started:
                started.append(True)
                thread = threading.Thread(target=competing)
                thread.start()
                thread.join()
            return original(staged)

        with mock.patch.object(store_owner.StagedIndexEntry, "read_back", interleave):
            first = self.produce()
        self.assertTrue(results[0].published)
        self.assertTrue(first.published)
        (index,) = self.index_files()
        self.assertEqual(index.read_bytes(), first.entry.to_bytes())
        self.assertIs(self.decide().action, DispatchAction.SKIP)
        # A committer under a different key replaces the hint; this consumer's
        # policy refuses that chain and runs fresh.
        other = Ed25519EvidenceSigner(bytes(range(7, 39)))
        trusted_policy = self.inputs.policy
        write_private(
            self.inputs.key_path, development_evidence_key_document(bytes(range(7, 39)))
        )
        self.inputs.write_policy(
            development_policy(
                other.public_key, workflow=CONSUMER_CONTRACT, target=RUNTIME_TARGET
            )
        )
        self.assertPublished(self.produce())
        self.inputs.write_policy(trusted_policy)
        self.assertRuns(self.decide())


class MutatingCallbackTests(DevelopmentEvidenceTestCase):
    def mutations(self):
        project = self.project

        # Isolated: the real host stdlib and native images cannot be mutated.
        # Data, manifest, layout, trust, revocation and release-policy mutations
        # run against the real bridge (test_development_evidence_bridge_callbacks).
        return {
            "stdlib": lambda: project.stdlib.write_bytes(b"# changed stdlib\n"),
            "native-image": lambda: project.image.write_bytes(b"\x7fELF changed"),
        }

    def once(self, mutate):
        done = []

        def fire():
            if not done:
                done.append(True)
                mutate()

        fire.fired = done
        return fire

    def producer_points(self, fire):
        real_sign = Ed25519EvidenceSigner.sign
        real_verify = owner.verify_retained_evidence_graph
        real_load = owner.load_development_evidence_configuration

        def sign(signer, *args, **kwargs):
            fire()
            return real_sign(signer, *args, **kwargs)

        def verify(*args, current_state, **kwargs):
            def state():
                fire()
                return current_state()

            return real_verify(*args, current_state=state, **kwargs)

        def load(**kwargs):
            held = real_load(**kwargs)
            fire()
            return held

        def revision(root, deadline):
            fire()
            return _REVISION

        return {
            "key-loader": ({"load_configuration": load}, ()),
            "signer": ({}, (mock.patch.object(Ed25519EvidenceSigner, "sign", sign),)),
            "verifier-state": (
                {},
                (mock.patch.object(owner, "verify_retained_evidence_graph", verify),),
            ),
            "git": ({"revision": revision}, ()),
        }

    def test_producer_callbacks_mutating_inputs_never_publish(self):
        for point in ("key-loader", "signer", "verifier-state", "git"):
            for name in self.mutations():
                with self.subTest(point=point, mutation=name):
                    self.setUp()
                    fire = self.once(self.mutations()[name])
                    arguments, patches = self.producer_points(fire)[point]
                    with ExitStack() as stack:
                        for item in patches:
                            stack.enter_context(item)
                        production = self.produce(**arguments)
                    self.assertTrue(fire.fired, "mutation must happen in the callback")
                    if point == "git" and name in ("trust-policy", "revocations"):
                        # git runs before the configuration is first read, so
                        # this is a different configuration, not a held change.
                        self.assertPublished(production)
                        continue
                    self.assertNotPublished(production)

    def consumer_points(self, fire):
        real_get = FileSystemEvidenceStore.get_bytes
        real_verify = owner.verify_retained_evidence_graph
        real_load = owner.load_development_evidence_configuration

        def get(store, reference):
            fire()
            return real_get(store, reference)

        def verify(*args, current_state, **kwargs):
            def state():
                fire()
                return current_state()

            return real_verify(*args, current_state=state, **kwargs)

        def load(**kwargs):
            held = real_load(**kwargs)
            fire()
            return held

        return {
            "configuration": ({"load_configuration": load}, ()),
            "resolver": (
                (),
                (mock.patch.object(FileSystemEvidenceStore, "get_bytes", get),),
            ),
            "state-provider": (
                (),
                (mock.patch.object(owner, "verify_retained_evidence_graph", verify),),
            ),
            "probe": ((), ()),
        }

    def test_consumer_callbacks_mutating_inputs_never_skip(self):
        for point in ("configuration", "resolver", "state-provider", "probe"):
            for name in self.mutations():
                with self.subTest(point=point, mutation=name):
                    self.setUp()
                    self.assertPublished(self.produce())
                    fire = self.once(self.mutations()[name])
                    arguments, patches = self.consumer_points(fire)[point]
                    if point == "probe":
                        self.doubles.hooks["recheck_subject"] = fire
                    with ExitStack() as stack:
                        for item in patches:
                            stack.enter_context(item)
                        decision = self.decide(**dict(arguments))
                    self.assertTrue(fire.fired, "mutation must happen in the callback")
                    self.assertRuns(decision)


class ExceptionTranslationTests(DevelopmentEvidenceTestCase):
    def test_expected_failures_translate_and_programming_errors_propagate(self):
        self.assertPublished(self.produce())
        self.doubles.hooks["recheck_subject"] = mock.Mock(side_effect=OSError("gone"))
        self.assertRuns(self.decide())
        self.doubles.hooks["recheck_subject"] = mock.Mock(side_effect=TypeError("bug"))
        with self.assertRaises(TypeError):
            self.decide()
        self.doubles.hooks.clear()
        with mock.patch.object(
            owner, "_owned_local_checks", side_effect=AssertionError("bug")
        ):
            with self.assertRaises(AssertionError):
                self.decide()
        with mock.patch.object(
            owner, "_owned_local_checks", side_effect=DevelopmentEvidenceUnknown("x")
        ):
            self.assertRuns(self.decide())

    def test_session_refuses_record_and_unchecked_trust(self):
        session = owner._ConsumptionSession(
            stack=ExitStack(),
            markers=MemoryMarkerStore(),
            project_id=self.inputs.project_id,
            project_root=self.project.root,
            observe=self.doubles.observe,
            configuration_path=self.inputs.path,
            clock=time.time,
            deadline=owner.DevelopmentEvidenceDeadline(120),
            load_configuration=owner.load_development_evidence_configuration,
            residual_gate=_TEST_GATE,
            key_purpose_gate=_TEST_KEY_GATE,
        )
        from datetime import UTC, datetime

        from literate_ai.application.pinned_test_dispatch import PinDispatchError

        with self.assertRaises(PinDispatchError):
            session.record(None, None, None)
        with self.assertRaises(PinDispatchError) as raised:
            session.require_current(
                CONSUMER_CONTRACT, at=datetime.fromtimestamp(0, UTC)
            )
        self.assertEqual(raised.exception.code, "pin_dispatch.evidence_untrusted")
        self.assertIsNotNone(pin_plan_identity)


if __name__ == "__main__":
    unittest.main()


class CycleMeasurementHarnessTests(DevelopmentEvidenceTestCase):
    """S4d item 6 / D60: the row-9 UNIT helper, its paths and its accounting.

    COMPONENT ISOLATION, S4a DOUBLES: this proves the harness's accounting
    only. The row-9 acceptance run is the single combined measurement on the
    frozen qualification candidate.
    """

    def arguments(self, **changes):
        arguments = dict(
            project_id=self.inputs.project_id,
            project_root=self.project.root,
            observe=self.doubles.observe,
            run_unit=self.doubles.run_unit,
            configuration_path=self.inputs.path,
            residual_gate=_TEST_GATE,
            key_purpose_gate=_TEST_KEY_GATE,
            revision=lambda root, deadline: _REVISION,
        )
        arguments.update(changes)
        return arguments

    def measure(self, **changes):
        from tests.support.development_evidence_measurement import (
            measure_development_evidence_cycle,
        )

        arguments = self.arguments(gates="test", repetitions=2)
        arguments.update(changes)
        return measure_development_evidence_cycle(**arguments)

    def test_paths_are_measured_separately_with_their_job_counts(self):
        record = self.measure()
        self.assertFalse(record["qualified"])
        self.assertEqual(record["gates"], "test")
        checks = record["checks"]
        self.assertTrue(checks["cold_ran_fresh"])
        self.assertTrue(checks["warm_skipped_without_unit_run"])
        self.assertTrue(
            checks["fresh_unit_executed_once_without_consulting_the_consumer"]
        )
        self.assertEqual(checks["fresh_unit_published"], [False, False])
        self.assertEqual(checks["production_consumer_actions"], ["run", "run"])
        paths = [item["path"] for item in record["samples"]]
        self.assertEqual(
            paths, ["cold"] + ["warm", "fresh-unit", "production-consumer"] * 2
        )
        cold, warm, fresh, consumer = record["samples"][:4]
        self.assertEqual((cold["action"], cold["unit_runs"]), ("run", 1))
        self.assertTrue(cold["published"])
        self.assertEqual((warm["action"], warm["unit_runs"]), ("skip", 0))
        self.assertEqual((fresh["unit_runs"], fresh["observations"]), (1, 0))
        self.assertEqual(fresh["reason"], "development_evidence.residual_open")
        self.assertEqual((consumer["action"], consumer["unit_runs"]), ("run", 0))
        for item in record["samples"]:
            self.assertEqual(item["duplicate_jobs"], 0)
            self.assertEqual(item["manual_events"], "unknown")
            jobs = [job for job, _start, _stop in item["subcall_intervals"]]
            self.assertEqual(jobs.count("unit-execution"), item["unit_runs"])
            self.assertEqual(jobs.count("consumer-observation"), item["observations"])
            self.assertAlmostEqual(
                item["subcall_occupancy_seconds"] + item["unknown_seconds"],
                item["wall_seconds"],
                places=4,
            )
        self.assertTrue(record["manual_events_source"].startswith("unknown"))
        self.assertIsNotNone(record["saving"])

    def test_occupancy_is_the_union_of_owned_job_intervals(self):
        from tests.support.development_evidence_measurement import CycleSample

        sample = CycleSample(
            "cold",
            "run",
            None,
            True,
            10.0,
            (("a", 1.0, 3.0), ("b", 2.0, 4.0), ("c", 6.0, 7.0)),
            0.0,
            0.0,
            1,
            1,
            (),
        )
        self.assertAlmostEqual(sample.occupancy, 4.0)
        self.assertAlmostEqual(sample.unknown, 6.0)
        events = sample.to_dict()["manual_events"]
        self.assertEqual((events["count"], events["kinds"]), (0, []))
        self.assertTrue(events["coverage"].startswith("unknown"))

    def test_manual_events_are_counted_per_sample_from_the_log(self):
        from tests.support.development_evidence_measurement import (
            ManualEventLog,
            measure_cycle_path,
        )

        log = ManualEventLog()
        real = self.doubles.run_unit

        def prompting(deadline, handoff):
            log.record("operator-auth-prompt")
            return real(deadline, handoff)

        sample = measure_cycle_path(
            "fresh-unit",
            manual_events=log,
            **self.arguments(run_unit=prompting),
        )
        self.assertEqual(sample.manual_events, ("operator-auth-prompt",))
        quiet = measure_cycle_path("fresh-unit", manual_events=log, **self.arguments())
        self.assertEqual(quiet.manual_events, ())
        with self.assertRaises(ValueError):
            log.record("")

    def test_fresh_unit_executes_even_when_the_cache_would_skip(self):
        from tests.support.development_evidence_measurement import (
            measure_cycle_path,
        )

        self.measure(repetitions=1)
        self.assertEqual(measure_cycle_path("warm", **self.arguments()).action, "skip")
        fresh = measure_cycle_path("fresh-unit", **self.arguments())
        self.assertEqual((fresh.unit_runs, fresh.observations), (1, 0))

    def test_gates_must_be_named_truthfully(self):
        for gates, residual, key in (
            ("production", _TEST_GATE, _TEST_KEY_GATE),
            ("test", owner.production_residual_gate, owner.production_key_purpose_gate),
            ("other", _TEST_GATE, _TEST_KEY_GATE),
        ):
            with self.subTest(gates=gates):
                with self.assertRaises(ValueError):
                    self.measure(
                        gates=gates, residual_gate=residual, key_purpose_gate=key
                    )
        self.assertEqual(self.index_files(), [])

    def test_production_gates_never_skip_in_any_path(self):
        record = self.measure(
            gates="production",
            residual_gate=owner.production_residual_gate,
            key_purpose_gate=owner.production_key_purpose_gate,
            repetitions=1,
        )
        self.assertEqual({item["action"] for item in record["samples"]}, {"run"})
        self.assertFalse(record["checks"]["warm_skipped_without_unit_run"])
        self.assertIsNone(record["saving"])
        self.assertEqual(self.index_files(), [])

    def test_ci_job_intervals_come_from_real_job_timestamps(self):
        from tests.support.development_evidence_measurement import (
            CycleSample,
            ci_job_intervals,
        )

        intervals = ci_job_intervals(
            {
                "jobs": [
                    {
                        "name": "linux",
                        "started_at": "2026-11-30T10:00:00Z",
                        "completed_at": "2026-11-30T10:05:00Z",
                    },
                    {
                        "name": "macos",
                        "started_at": "2026-11-30T10:01:00Z",
                        "completed_at": "2026-11-30T10:03:00Z",
                    },
                ]
            }
        )
        self.assertEqual(intervals, (("linux", 0.0, 300.0), ("macos", 60.0, 180.0)))
        sample = CycleSample(
            "cold", "run", None, False, 400.0, intervals, 0.0, 0.0, 0, 0, None
        )
        self.assertAlmostEqual(sample.occupancy, 300.0)
        for document in (
            {"jobs": []},
            {"jobs": [{"name": "x", "started_at": "2026-11-30T10:00:00Z"}]},
            {
                "jobs": [
                    {
                        "name": "x",
                        "started_at": "2026-11-30T10:05:00Z",
                        "completed_at": "2026-11-30T10:00:00Z",
                    }
                ]
            },
        ):
            with self.subTest(document=document):
                with self.assertRaises(ValueError):
                    ci_job_intervals(document)


class FinalCurrentnessTests(DevelopmentEvidenceTestCase):
    """P1 v2: the owner's final currentness of a produced outcome.

    COMPONENT ISOLATION, S4a DOUBLES. An expected refusal is a diagnostic
    code, an interrupt or unexpected error releases every held resource and
    propagates with the decided outcome kept, and the successful publication
    tail calls nothing.
    """

    def refusing(self, hook=None):
        def gate(documents):
            if hook is not None:
                hook()
            return frozenset({"open"})

        return gate

    def test_published_outcome_is_current_with_no_tail_callback(self):
        from tests.support.development_evidence_fixtures import FakeBoundObservation

        calls = []
        real = FakeBoundObservation.require_current

        def counted(observation):
            calls.append(1)
            return real(observation)

        with mock.patch.object(FakeBoundObservation, "require_current", counted):
            production = self.produce()
        self.assertPublished(production)
        self.assertEqual(production.currentness, "current")
        # The pre-close check and the two owned local check rounds of the
        # publication path; none after the final rename.
        self.assertEqual(len(calls), 3)

    def test_refused_outcome_reports_current_or_its_stale_code(self):
        production = self.produce(residual_gate=self.refusing())
        self.assertNotPublished(production, "development_evidence.residual_open")
        self.assertEqual(production.currentness, "current")
        data = self.project.data
        stale = self.produce(
            residual_gate=self.refusing(lambda: data.write_bytes(b"changed\n"))
        )
        self.assertNotPublished(stale, "development_evidence.residual_open")
        self.assertNotEqual(stale.currentness, "current")
        self.assertIsNotNone(stale.currentness)

    def test_interrupt_or_unexpected_error_releases_and_propagates(self):
        from literate_ai.projects import _PROJECT_OBSERVATION_PASS
        from tests.support.development_evidence_fixtures import FakeBoundObservation

        for raised in (KeyboardInterrupt, RuntimeError):
            with self.subTest(raised=raised.__name__):

                def failing(_observation, raised=raised):
                    raise raised("in the owned check")

                with (
                    mock.patch.object(FakeBoundObservation, "require_current", failing),
                    self.assertRaises(raised) as caught,
                ):
                    self.produce(residual_gate=self.refusing())
                outcome = caught.exception.development_evidence_outcome
                self.assertFalse(outcome.published)
                self.assertEqual(outcome.reason, "development_evidence.residual_open")
                self.assertIsNone(_PROJECT_OBSERVATION_PASS.get())
                self.assertFalse(owner._ACTIVE.get())
                self.assertTrue(
                    any(
                        "currentness=unchecked" in note
                        for note in caught.exception.__notes__
                    )
                )

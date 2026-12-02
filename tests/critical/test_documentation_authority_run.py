"""ADR 0081 piece 6: the composed documentation operation (INACTIVE in source).

The counter classes run the REAL bound roadmap unit and the REAL documentation
unit through the REAL evidence owners (``_ConsumptionSession`` and the
producer body) under LABELLED TEST TRUST (tests/support/
documentation_authority_fixtures.py): the registered pin shapes, the
production gates and the exact ``C_C`` approval are patched INSIDE each test,
and the fixed public TEST seed signs into a temporary store. Nothing here is
production evidence. Every I/O count asserted is the operation meter's ACTUAL
event count (audit events, ``/proc/self/io`` and the Ed25519 meter).
"""

from __future__ import annotations

import json
import os
import shutil
import sys
import tempfile
import threading
import time
import unittest
from contextlib import ExitStack
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from literate_ai.adapters import development_evidence as owner
from literate_ai.adapters import documentation_authority_run as run_module
from literate_ai.adapters import documentation_composition as composition
from literate_ai.adapters import documentation_stamps as stamps
from literate_ai.adapters.documentation_authority_run import (
    run_composed_documentation_authority,
)
from literate_ai.contracts import documentation_composition as contract
from tests.support.development_evidence_fixtures import (
    BOUND_QUEUE,
    REPOSITORY_RELEASE_POLICY,
    bound_project_id,
)
from tests.support.documentation_authority_fixtures import (
    TEST_REVISION,
    TestTrust,
    composed_project_files,
    documentation_project,
    enter_test_trust,
    mediated_roadmap_identities,
    roadmap_bridge,
)

R, D, C = (
    contract.ROADMAP_COORDINATE,
    contract.DOCUMENTATION_COORDINATE,
    "composition",
)


def _fixture_policy() -> bytes:
    """This repository's REAL release policy (the ADR 0078 release-signer
    isolation parses it), without the goal manifest the fixture lacks."""
    document = json.loads(REPOSITORY_RELEASE_POLICY.read_bytes())
    document["contributions"].pop("roadmap_goal_manifest", None)
    return json.dumps(document, indent=2).encode() + b"\n "


# POLICY_B is a same-size, still-valid in-place change (whitespace) of it.
POLICY_A = _fixture_policy()
POLICY_B = POLICY_A[:-1] + b"\n"
LINUX = os.name == "posix" and os.uname().sysname == "Linux"


class _Clock:
    """The operation's monotonic clock; a test jumps it past the deadline."""

    def __init__(self):
        self.offset = 0.0

    def __call__(self):
        return time.monotonic() + self.offset

    def expire(self):
        self.offset += 100_000.0


@unittest.skipUnless(LINUX, "the composed operation is Linux-only")
class ComposedTestCase(unittest.TestCase):
    """``P_R`` is the REAL mediated, zero-child roadmap participant: its
    decision is the ``MediatedInputObserver`` (starts no process) and its run
    is the mediated ``BoundUnitBridge``. A host without the reviewed runtime
    and mediation is Unsupported (skip), never a pass."""

    @classmethod
    def setUpClass(cls):
        reason, toolchain, consumer, target = mediated_roadmap_identities()
        if reason is not None:
            raise unittest.SkipTest(reason)
        cls.toolchain = toolchain
        cls.roadmap_consumer = consumer
        cls.roadmap_target = target

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.tmp = Path(temporary.name).resolve()
        self.root = composed_project_files(self.tmp / "p")
        (self.root / "literate.release.json").write_bytes(POLICY_A)
        self.project = documentation_project(self.root)
        stack = ExitStack()
        self.addCleanup(stack.close)
        self.stack = stack
        self.new_trust(self.tmp)

    def new_trust(self, base):
        from literate_ai.contracts.roadmap_unit import MEDIATED_CONSUMER_PROFILES

        self.trust = TestTrust(base, project_id=bound_project_id())
        self.roadmap_inputs = self.trust.register(
            workflow=self.roadmap_consumer,
            target=self.roadmap_target,
            mediated_profile=MEDIATED_CONSUMER_PROFILES[0].name,
        )
        # P_D's and P_C's configurations exist up front too (P_D names the
        # same reviewed mediated profile for its zero-child consumer), so
        # another process can load the SAME trust (cross-process producers).
        self.documentation_inputs = self.trust.register(
            workflow=run_module.documentation_consumer_identity(),
            target=run_module.documentation_target_identity(sys.executable),
            mediated_profile=MEDIATED_CONSUMER_PROFILES[0].name,
        )
        self.composition_inputs = self.trust.register(
            workflow=run_module.composition_consumer_identity(),
            target=run_module.composition_target_identity(),
        )
        # The zero-child observer reads ITS configuration file itself.
        self.trust.install_paths(self.stack, self.roadmap_inputs)

    def labelled_test_trust(self, **kwargs):
        enter_test_trust(self.stack, **kwargs)

    def run_once(self, *, clock=None, hooks=None, deadline=None):
        from literate_ai.adapters.mediated_input_selection import (
            MediatedInputObserver,
        )

        bridge = roadmap_bridge(self.root, toolchain=self.toolchain)
        clock = clock or time.monotonic
        return run_composed_documentation_authority(
            self.project,
            project_id=bound_project_id(),
            deadline=deadline or owner.DevelopmentEvidenceDeadline(600, clock=clock),
            roadmap_observe=MediatedInputObserver(
                self.root, configuration_path=self.roadmap_inputs.path
            ),
            roadmap_run_unit=bridge.run_unit,
            load_configuration=self.trust,
            revision=lambda *_: TEST_REVISION,
            hooks=hooks,
        )

    def touch_later(self):
        time.sleep(0.05)  # past one coarse filesystem timestamp tick

    def in_root(self, result, participant, phase, kind):
        return sorted(
            event.coordinate[3 + len(str(self.root)) + 1 :]
            for event in result.ledger.events
            if event.participant == participant
            and event.phase == phase
            and event.kind == kind
            and event.coordinate.startswith(f"os:{self.root}/")
        )


class ComposedCounterTests(ComposedTestCase):
    """The ADR 0081 counter table, measured through the real owners."""

    def test_counter_through_the_real_owners(self):
        self.labelled_test_trust()
        cold = self.run_once()
        self.assertTrue(cold.accepted, cold.reason)
        self.assertEqual(cold.verdict, "pass")
        self.assertEqual(
            cold.sources, {R: "run", D: "run", "documentation-authority": "run"}
        )
        self.assertEqual(cold.published, (R, D, "documentation-authority"))
        for participant, phase in (
            (R, "runtime"),
            (D, "runtime"),
            (C, "prepublication"),
        ):
            measured = cold.ledger.measured(participant, phase)
            self.assertGreater(measured["sign"], 0, (participant, phase))
        self.assertGreater(cold.ledger.measured(D, "runtime")["launch"], 0)

        # Warm: nothing runs or signs. P_D: no child, no listing and no open
        # of any documentation input; its stat count is the catalog's.
        warm = self.run_once()
        self.assertTrue(warm.accepted, warm.reason)
        self.assertEqual(set(warm.sources.values()), {"reuse"})
        self.assertEqual(warm.published, ())
        for participant in (R, D, C):
            self.assertEqual(warm.ledger.measured(participant)["sign"], 0)
        self.assertEqual(
            warm.ledger.measured(D, "runtime"), dict.fromkeys(composition.IO_KINDS, 0)
        )
        self.assert_documentation_inputs_unopened(warm)
        self.assertGreater(warm.ledger.measured(D, "decision")["verify"], 0)
        # P_R is zero-child: its warm decision launches nothing and signs
        # nothing (the mediated selection starts no process).
        for phase in ("selection", "decision", "runtime"):
            self.assertEqual(warm.ledger.measured(R, phase)["launch"], 0, phase)
        self.assert_no_sibling_inputs_opened(warm)

        # P_R's release policy (outside the documentation roots), in place.
        self.touch_later()
        with open(self.root / "literate.release.json", "r+b") as handle:
            handle.write(POLICY_B)
        policy = self.run_once()
        self.assertTrue(policy.accepted, policy.reason)
        self.assertEqual(
            policy.sources, {R: "run", D: "reuse", "documentation-authority": "run"}
        )
        self.assertEqual(policy.published, (R, "documentation-authority"))
        self.assert_documentation_inputs_unopened(policy)
        self.assert_no_sibling_inputs_opened(policy)
        # The isolation was captured once, by P_R, and P_D's and P_C's loads
        # were delegated (never a re-capture).
        self.assertGreater(len(self.in_root(policy, R, "selection", "open")), 0)
        # An ordinary document: only P_D and P_C run.
        self.touch_later()
        (self.root / "docs/sub/page.md").write_text(
            "# Page\n\n[Back](../README.md#guide)\n\nMore.\n"
        )
        document = self.run_once()
        self.assertTrue(document.accepted, document.reason)
        self.assertEqual(
            document.sources, {R: "reuse", D: "run", "documentation-authority": "run"}
        )
        self.assertEqual(document.published, (D, "documentation-authority"))

        # The shared queue: every participant runs, and it is in the snapshot.
        self.touch_later()
        queue = self.root / BOUND_QUEUE
        queue.write_bytes(queue.read_bytes() + b"\nMore.\n")
        shared = self.run_once()
        self.assertTrue(shared.accepted, shared.reason)
        self.assertEqual(set(shared.sources.values()), {"run"})
        self.assertEqual(shared.published, (R, D, "documentation-authority"))

    def assert_no_sibling_inputs_opened(self, result):
        """P_D's selection and decision open NOTHING under the project root:
        neither its own inputs nor P_R's release policy or the project
        definition (the release-signer isolation was captured once, by P_R)."""
        for phase in ("selection", "decision"):
            for kind in ("open", "list"):
                self.assertEqual(
                    self.in_root(result, D, phase, kind), [], (phase, kind)
                )

    def assert_documentation_inputs_unopened(self, result):
        for phase in ("selection", "decision"):
            for kind in ("open", "list"):
                touched = [
                    path
                    for path in self.in_root(result, D, phase, kind)
                    if path.startswith("docs")
                    or path == "SKILL.md"
                    or path in ("docs", "")
                ]
                self.assertEqual(touched, [], (phase, kind))
            self.assertEqual(result.ledger.measured(D, phase)["launch"], 0)
        catalog_size = sum(
            1
            for event in result.ledger.events
            if event.participant == D
            and event.phase == "selection"
            and event.kind == "stat"
        )
        self.assertGreater(catalog_size, 0)

    def test_participant_fail_is_the_verdict_with_the_canonical_code(self):
        from literate_ai.adapters.project_validation import (
            ProjectValidationError,
            _composed_semantic_checks,
        )
        from tests.critical.test_documentation_unit import _canonical

        self.labelled_test_trust()
        (self.root / "docs/sub/page.md").write_text("# Page\n\n[Gone](nowhere.md)\n")
        result = self.run_once()
        self.assertTrue(result.accepted, result.reason)
        self.assertEqual((result.verdict, result.verdict_from), ("fail", D))
        self.assertNotIn(D, result.published)
        self.assertNotIn("documentation-authority", result.published)
        status, canonical = _canonical(self.root)
        self.assertEqual(status, "fail")
        self.assertEqual(result.documentation.code, canonical[0])
        runner = SimpleNamespace(fallback_permitted=lambda: True)
        with self.assertRaises(ProjectValidationError) as caught:
            _composed_semantic_checks(self.project, _Returning(result, runner))
        self.assertEqual(caught.exception.code, canonical[0])

    def test_source_gates_never_publish_or_accept(self):
        # No labelled TEST trust: C_D and C_C shapes unregistered, production
        # gates and an EMPTY external C_C approval. Nothing of P_D or P_C is
        # published and nothing is accepted. P_R is the EXISTING reviewed
        # row-9 mediated route (registered C_R, production gates): its own
        # publication under this test configuration is that route's
        # unchanged behaviour, not a composed acceptance.
        result = self.run_once()
        self.assertFalse(result.accepted)
        self.assertEqual(
            result.reason, "documentation_composition.composition-contract-unreviewed"
        )
        self.assertNotIn(D, result.published)
        self.assertNotIn("documentation-authority", result.published)
        for contract_uri in (
            run_module.documentation_consumer_identity().uri,
            run_module.composition_consumer_identity().uri,
        ):
            inputs = self.trust.inputs.get(contract_uri)
            self.assertFalse(
                inputs is not None
                and inputs.index_root.exists()
                and any(p.is_file() for p in inputs.index_root.rglob("*"))
            )


class _Returning:
    def __init__(self, result, runner):
        self.result = result
        self.runner = runner

    def __call__(self, _project):
        return self.result

    def fallback_permitted(self):
        return self.runner.fallback_permitted()


class ComposedControlTests(ComposedTestCase):
    def test_mutation_after_the_owner_checks_never_publishes_a_mixed_composition(self):
        self.labelled_test_trust()
        calls = []
        test_gate = owner.production_residual_gate

        def mutating_gate(documents):
            # A mutable callback AFTER the composition observation's earlier
            # owned check: the third gate call for P_C is inside the final
            # owned local checks, before the trust recheck and the rename.
            if documents.pin.coordinate == "documentation-authority":
                calls.append(documents)
                if len(calls) == 3:
                    (self.root / "docs/sub/page.md").write_text("# Mutated\n")
            return test_gate(documents)

        self.stack.enter_context(
            mock.patch.object(owner, "production_residual_gate", mutating_gate)
        )
        result = self.run_once()
        self.assertFalse(result.accepted)
        self.assertIn("participant_not_current:documentation-graph", result.reason)
        self.assertEqual(result.published, (R, D))
        index = [str(path) for path in self.trust.index_files()]
        self.assertTrue(index)
        composition_inputs = self.trust.inputs[
            run_module.composition_consumer_identity().uri
        ]
        self.assertFalse(
            composition_inputs.index_root.exists()
            and any(
                p.is_file()
                for p in composition_inputs.index_root.rglob("*.json")
                if "selection" not in p.parts
            )
        )

    def test_exactly_one_isolation_capture_per_composed_operation(self):
        """Cold (every participant loads its consumer AND producer
        configuration) and warm: ONE release-signer isolation capture per
        composed operation, admitted by every load."""
        from literate_ai.adapters import development_evidence_configuration as cfg
        from literate_ai.adapters import release_evidence

        self.labelled_test_trust()
        real = release_evidence.capture_release_signer_isolation
        captures = []

        def counted(root):
            captures.append(str(root))
            return real(root)

        self.stack.enter_context(
            mock.patch.object(
                release_evidence, "capture_release_signer_isolation", counted
            )
        )
        self.stack.enter_context(
            mock.patch.object(cfg, "capture_release_signer_isolation", counted)
        )
        for label in ("cold", "warm"):
            with self.subTest(run=label):
                captures.clear()
                result = self.run_once()
                self.assertTrue(result.accepted, result.reason)
                self.assertEqual(captures, [str(self.root)])
        delegated = [item for item in self.trust.loads if item[2]]
        self.assertEqual(delegated, self.trust.loads)

    def test_a_definition_edited_after_load_never_binds_new_stamps_to_it(self):
        """Codex source question: ``P_D`` interprets roots, skill and framework
        directory from the CALLER's loaded project while it stamps the
        CURRENT definition. A definition edited after the caller loaded it
        (here: a new documentation root) must refuse, never publish the old
        interpretation under the new definition's stamps, and never let a
        later caller of the new definition reuse that interpretation."""
        import dataclasses

        from literate_ai.projects import LoadedProject, load_project

        self.labelled_test_trust()
        cold = self.run_once()
        self.assertTrue(cold.accepted, cold.reason)
        warm = self.run_once()
        self.assertTrue(warm.accepted, warm.reason)
        self.assertEqual(set(warm.sources.values()), {"reuse"}, warm.sources)
        # A caller whose interpretation is another definition than the
        # recorded one (same file on disk, same stamps): never a reuse.
        snapshot = self.project._snapshot
        other = snapshot.content.replace(b"}", b" }", 1)
        self.assertNotEqual(other, snapshot.content)
        foreign = LoadedProject(
            self.project.root,
            self.project.definition,
            _snapshot=dataclasses.replace(snapshot, content=other),
        )
        project, self.project = self.project, foreign
        mismatched = self.run_once()
        self.project = project
        self.assertFalse(mismatched.accepted)
        self.assertIn("closure_capture_drift", mismatched.reason)
        self.assertNotEqual(mismatched.sources.get(D), "reuse")
        self.assertNotIn(D, mismatched.published)
        # The load/capture race: the definition gains a documentation root
        # AFTER the caller loaded it and BEFORE P_D captures.
        self.touch_later()
        (self.root / "more").mkdir()
        (self.root / "more/extra.md").write_text("# Extra\n")
        definition = self.root / "literate.project.json"
        document = json.loads(definition.read_bytes())
        document["documentation_roots"] = [*document["documentation_roots"], "more"]
        definition.write_text(json.dumps(document) + "\n", encoding="utf-8")
        raced = self.run_once()
        self.assertFalse(raced.accepted)
        self.assertIn("closure_capture_drift", raced.reason)
        self.assertNotIn(D, raced.published)
        self.assertNotIn(C, raced.published)
        # A caller of the NEW definition never reuses the old interpretation.
        self.project = load_project(self.root)
        self.assertIn(self.root / "more", self.project.roots("documentation"))
        current = self.run_once()
        self.assertNotEqual(current.sources.get(D), "reuse", current.sources)

    def test_shared_change_between_decisions_is_a_snapshot_mismatch(self):
        self.labelled_test_trust()
        queue = self.root / BOUND_QUEUE

        def change_queue():
            queue.write_bytes(queue.read_bytes() + b"\nChanged between decisions.\n")

        result = self.run_once(hooks={"after_roadmap": change_queue})
        self.assertFalse(result.accepted)
        self.assertTrue(
            "composition-snapshot-mismatch" in result.reason
            or "participant_not_current:roadmap-dependencies" in result.reason,
            result.reason,
        )
        self.assertNotIn("documentation-authority", result.published)

    def test_substituted_pointer_and_forged_catalog_never_skip(self):
        self.labelled_test_trust()
        self.assertTrue(self.run_once().accepted)
        documentation_inputs = self.trust.inputs[
            run_module.documentation_consumer_identity().uri
        ]
        hints = sorted((documentation_inputs.index_root / "selection").glob("*.json"))
        self.assertEqual(len(hints), 1)
        original = hints[0].read_bytes()
        # Substitution: the pointer names another pin; the owner must miss.
        hints[0].write_bytes(
            original.replace(b'"pin":"sha256:', b'"pin":"sha256:0', 1)[: len(original)]
        )
        substituted = self.run_once()
        self.assertEqual(substituted.sources[D], "run")
        # Forged: a self-consistent catalog of the CURRENT tree offered for a
        # pin that has no signed evidence (not the pin of the documents it
        # carries): never a decision, so P_D runs.
        self.touch_later()
        real = run_module._documentation_candidate

        def forged(project, **kwargs):
            candidate, documents = real(project, **kwargs)
            if candidate is None:
                return None, None
            fake = composition.OwnedStampCandidate(
                "sha256:" + "f" * 64, candidate.catalog, candidate.catalog.identity
            )
            return fake, documents

        with mock.patch.object(run_module, "_documentation_candidate", forged):
            result = self.run_once()
        self.assertEqual(result.sources[D], "run")
        self.assertGreater(result.ledger.measured(D, "runtime")["launch"], 0)

    def test_interrupted_composition_publication_is_a_later_miss(self):
        self.labelled_test_trust()

        def interrupt():
            raise KeyboardInterrupt

        with self.assertRaises(KeyboardInterrupt):
            self.run_once(hooks={"composition_before_publication": interrupt})
        after = self.run_once()
        self.assertTrue(after.accepted, after.reason)
        self.assertEqual(
            after.sources, {R: "reuse", D: "reuse", "documentation-authority": "run"}
        )

    def test_concurrent_producers_converge_on_verified_equivalent_chains(self):
        self.labelled_test_trust()
        results, errors = [], []

        def worker():
            try:
                results.append(self.run_once())
            except BaseException as exc:  # noqa: BLE001 - reported below
                errors.append(exc)

        threads = [threading.Thread(target=worker) for _ in range(2)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(600)
        self.assertEqual(errors, [])
        self.assertEqual(len(results), 2)
        for result in results:
            self.assertTrue(
                result.accepted
                or "participant_not_current" in (result.reason or "")
                or "stamp" in (result.reason or ""),
                result.reason,
            )
        warm = self.run_once()
        self.assertTrue(warm.accepted, warm.reason)
        self.assertEqual(
            set(warm.sources.values()),
            {"reuse"},
            (warm.sources, [(r.sources, r.published) for r in results]),
        )


class ComposedDeadlineTests(ComposedTestCase):
    """ONE original deadline: expiry in each phase is a distinct Unknown with
    no observed outcome and no fallback."""

    PHASES = (
        "roadmap_before_run",
        "after_roadmap",
        "documentation_before_run",
        "after_documentation",
        "after_compose",
        "composition_before_publication",
        "before_final",
    )

    def test_expiry_in_each_composed_phase(self):
        from literate_ai.adapters.project_validation import (
            ProjectValidationError,
            _composed_semantic_checks,
        )

        self.labelled_test_trust()
        for phase in self.PHASES:
            with self.subTest(phase=phase):
                shutil.rmtree(self.tmp / "p")
                self.root = composed_project_files(self.tmp / "p")
                self.project = documentation_project(self.root)
                self.new_trust(self.tmp / f"trust-{phase}")
                (self.root / "literate.release.json").write_bytes(POLICY_A)
                clock = _Clock()
                deadline = owner.DevelopmentEvidenceDeadline(600, clock=clock)
                result = self.run_once(
                    deadline=deadline, clock=clock, hooks={phase: clock.expire}
                )
                self.assertFalse(result.accepted)
                self.assertIsNone(result.verdict)
                self.assertTrue(
                    result.reason.endswith("deadline_expired"), result.reason
                )
                self.assertFalse(result.unsupported_before_execution)
                runner = _Returning(
                    result, SimpleNamespace(fallback_permitted=lambda: False)
                )
                with self.assertRaises(ProjectValidationError) as caught:
                    _composed_semantic_checks(self.project, runner)
                self.assertEqual(
                    caught.exception.code, "project.documentation_composition_unknown"
                )

    def test_expired_before_entry_starts_nothing(self):
        clock = _Clock()
        deadline = owner.DevelopmentEvidenceDeadline(600, clock=clock)
        clock.expire()
        result = self.run_once(deadline=deadline, clock=clock)
        self.assertEqual(
            (result.accepted, result.executed, result.reason),
            (False, False, "development_evidence.deadline_expired"),
        )
        self.assertEqual(result.ledger.events, ())


class SharedCoverageTests(unittest.TestCase):
    """Complete shared-snapshot coverage (Codex): omissions are Unknown."""

    def compose(self, roadmap, documentation, *, required=(), status="pass"):
        scope = composition.OperationResourceScope()
        with scope:
            for name in (R, D):
                scope.adopt(name, _Capability())
            scope.derive(R, "sha256:r")
            scope.derive(D, "sha256:d")
            outcomes = {
                R: scope.issue(
                    participant=R,
                    consumer_contract="C_R",
                    pin="sha256:r",
                    status="pass",
                    shared=roadmap,
                    source="run",
                    required=required,
                ),
                D: scope.issue(
                    participant=D,
                    consumer_contract="C_D",
                    pin="sha256:d",
                    status=status,
                    shared=documentation,
                    source="run",
                ),
            }
            return composition.compose_participant_outcomes(
                scope, outcomes, consumer_contracts={R: "C_R", D: "C_D"}
            )

    def assertUnknown(self, code, function):
        with self.assertRaises(composition.CompositionUnknown) as caught:
            function()
        self.assertEqual(caught.exception.code, "documentation_composition." + code)

    def test_expected_shared_coordinate_is_in_the_snapshot(self):
        queue = {BOUND_QUEUE: "sha256:q"}
        result = self.compose(
            {**queue, "literate.release.json": "sha256:p"},
            {**queue, "docs/README.md": "sha256:x"},
            required=(BOUND_QUEUE,),
        )
        self.assertEqual(result.shared, ((BOUND_QUEUE, "sha256:q"),))

    def test_empty_intersection_never_composes(self):
        self.assertUnknown(
            "composition-snapshot-empty",
            lambda: self.compose(
                {"literate.release.json": "sha256:p"}, {"docs/a.md": "sha256:a"}
            ),
        )

    def test_missing_required_coordinate_is_unknown(self):
        self.assertUnknown(
            f"composition-snapshot-incomplete:{BOUND_QUEUE}",
            lambda: self.compose(
                {BOUND_QUEUE: "sha256:q", "docs/a.md": "sha256:a"},
                {"docs/a.md": "sha256:a"},
                required=(BOUND_QUEUE,),
            ),
        )

    def test_partial_intersection_cannot_hide_a_disagreement(self):
        # They agree on docs/a.md; the queue P_D omits is required, so the
        # disagreement it would hide is Unknown, not an agreement.
        self.assertUnknown(
            f"composition-snapshot-incomplete:{BOUND_QUEUE}",
            lambda: self.compose(
                {BOUND_QUEUE: "sha256:old", "docs/a.md": "sha256:a"},
                {"docs/a.md": "sha256:a"},
                required=(BOUND_QUEUE,),
            ),
        )
        self.assertUnknown(
            "composition-snapshot-mismatch:shared",
            lambda: self.compose(
                {BOUND_QUEUE: "sha256:old", "docs/a.md": "sha256:a"},
                {BOUND_QUEUE: "sha256:new", "docs/a.md": "sha256:a"},
                required=(BOUND_QUEUE,),
            ),
        )

    def test_absence_agrees_only_with_an_absence(self):
        self.assertUnknown(
            "composition-snapshot-mismatch:shared",
            lambda: self.compose(
                {"docs/new.md": "absent", "docs/a.md": "sha256:a"},
                {"docs/new.md": "sha256:n", "docs/a.md": "sha256:a"},
                required=("docs/new.md",),
            ),
        )

    def test_required_must_be_in_the_issuers_own_snapshot(self):
        self.assertUnknown(
            "shared_required_invalid",
            lambda: self.compose(
                {"docs/a.md": "sha256:a"}, {"docs/a.md": "sha256:a"}, required=("x",)
            ),
        )

    def test_fail_is_the_verdict_without_an_agreement(self):
        result = self.compose({"a": "sha256:a"}, {}, status="fail")
        self.assertEqual(
            (result.status, result.verdict_from, result.shared), ("fail", D, ())
        )


class _Capability:
    def require_unchanged(self):
        pass

    def release(self):
        pass


class LedgerChargingTests(unittest.TestCase):
    def test_mount_table_open_and_read_are_charged(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name).resolve()
        (root / "a.md").write_text("a")
        events = []
        builder = stamps.StampCatalogBuilder(
            {"project": root}, clock_ns=lambda: time.time_ns() + 10**10
        )
        builder.add("project", "a.md", "content")
        try:
            builder.capture(
                lambda kind, coordinate, amount: events.append(
                    (kind, coordinate, amount)
                )
            )
        except stamps.StampUnavailable as exc:
            self.skipTest(f"temporary directory is stamp-ineligible: {exc.reason}")
        table = [item for item in events if item[1] == contract.STAMP_MOUNT_TABLE]
        self.assertEqual([item[0] for item in table], ["open", "read"])
        self.assertGreater(table[1][2], 0)

    def test_tcb_digest_open_and_read_are_charged_at_the_final_linearization(self):
        with ExitStack() as stack:
            from tests.support.documentation_authority_fixtures import (
                approve_composition_for_test,
            )

            approve_composition_for_test(stack)
            scope = composition.OperationResourceScope()
            with scope:
                for name in (R, D):
                    scope.adopt(name, _Capability())
                scope.derive(R, "sha256:r")
                scope.derive(D, "sha256:d")
                shared = {"q": "sha256:q"}
                outcomes = {
                    name: scope.issue(
                        participant=name,
                        consumer_contract=name,
                        pin=pin,
                        status="pass",
                        shared=shared,
                        source="run",
                    )
                    for name, pin in ((R, "sha256:r"), (D, "sha256:d"))
                }
                result = composition.compose_participant_outcomes(
                    scope, outcomes, consumer_contracts={R: R, D: D}
                )
                composition.final_linearization(scope, result, remaining=lambda: 1.0)
                charged = [
                    (event.kind, event.coordinate)
                    for event in scope.ledger.events
                    if event.phase == "final" and event.coordinate.startswith("tcb:")
                ]
        expected = []
        for name in contract.COMPOSITION_TCB_MODULES:
            expected += [("open", f"tcb:{name}"), ("read", f"tcb:{name}")]
        self.assertEqual(charged, expected)


class OperationMeterTests(unittest.TestCase):
    """Codex meter counter: unavailable is never 0; overhead is labelled."""

    def private_input(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name).resolve()
        (root / "input").write_bytes(b"x" * 27)
        return root

    def charged_read(self, root, ledger):
        from literate_ai.adapters.operation_meter import charge

        with charge(ledger, D, "selection"):
            with open(root / "input", "rb") as handle:
                self.assertEqual(len(handle.read()), 27)

    def test_actual_read_is_exact_and_observer_overhead_is_separate(self):
        root = self.private_input()
        ledger = composition.IoLedger()
        self.charged_read(root, ledger)
        measured = ledger.measured(D, "selection")
        overhead = ledger.observer_overhead(D, "selection")
        self.assertGreater(overhead, 0)
        # The 27 bytes plus at most the buffered reader's end-of-file probe.
        self.assertGreaterEqual(measured["read"], 27)
        total = sum(
            event.amount
            for event in ledger.events
            if event.kind == "read" and event.coordinate.startswith("os:")
        )
        self.assertEqual(total, measured["read"] + overhead)
        self.assertEqual(measured["open"], 1)

    def test_observer_overhead_is_both_snapshot_reads(self):
        """Codex observer-tail counter: BOTH actual snapshot reads (start and
        end) are the overhead, its two opens are labelled apart, and
        operation read + overhead is the true total."""
        from literate_ai.adapters import operation_meter

        root = self.private_input()
        ledger = composition.IoLedger()
        real = operation_meter._process_io
        snapshots = []

        def recording():
            value = real()
            snapshots.append(value)
            return value

        with mock.patch.object(operation_meter, "_process_io", recording):
            self.charged_read(root, ledger)
        self.assertEqual(len(snapshots), 2)
        self.assertTrue(all(item is not None for item in snapshots))
        self.assertEqual(
            ledger.observer_overhead(D, "selection"),
            snapshots[0][2] + snapshots[1][2],
        )
        observer_opens = [
            event
            for event in ledger.events
            if event.kind == "open"
            and event.coordinate == operation_meter.OBSERVER_OPEN
        ]
        self.assertEqual(len(observer_opens), 2)
        measured = ledger.measured(D, "selection")
        self.assertEqual(measured["open"], 1)
        delta = snapshots[1][0] - snapshots[0][0]
        self.assertEqual(
            measured["read"] + ledger.observer_overhead(D, "selection"),
            delta + snapshots[1][2],
        )
        self.assertGreaterEqual(measured["read"], 27)

    def test_nested_charges_never_double_count(self):
        """Codex nested-meter counter: one real 27 B unbuffered read inside an
        inner charge nested in an outer one. Inner = 27; the outer does not
        re-count it or the inner observer; each observer is counted once."""
        from literate_ai.adapters import operation_meter
        from literate_ai.adapters.operation_meter import charge

        root = self.private_input()
        ledger = composition.IoLedger()
        real = operation_meter._process_io
        snapshots = []

        def recording():
            value = real()
            snapshots.append(value)
            return value

        with mock.patch.object(operation_meter, "_process_io", recording):
            with charge(ledger, D, "selection"):
                with charge(ledger, D, "decision"):
                    with open(root / "input", "rb", buffering=0) as handle:
                        self.assertEqual(len(handle.read(27)), 27)
        self.assertEqual(len(snapshots), 4)
        outer_start, inner_start, inner_end, outer_end = snapshots
        self.assertEqual(ledger.measured(D, "decision")["read"], 27)
        self.assertEqual(
            ledger.observer_overhead(D, "decision"), inner_start[2] + inner_end[2]
        )
        self.assertEqual(
            ledger.observer_overhead(D, "selection"), outer_start[2] + outer_end[2]
        )
        outer = ledger.measured(D, "selection")["read"]
        self.assertEqual(outer, 0)
        self.assertEqual(ledger.measured(D, "selection")["open"], 0)
        self.assertEqual(ledger.measured(D, "decision")["open"], 1)
        # Every actual byte counted exactly once across both segments.
        total = (outer_end[0] - outer_start[0]) + outer_end[2]
        self.assertEqual(
            sum(
                ledger.measured(D, phase)["read"] + ledger.observer_overhead(D, phase)
                for phase in ("selection", "decision")
            ),
            total,
        )

    def test_a_prefix_query_cannot_attribute_the_aggregate_read(self):
        root = self.private_input()
        ledger = composition.IoLedger()
        self.charged_read(root, ledger)
        scoped = ledger.measured(D, "selection", prefix=str(root))
        self.assertEqual(scoped["open"], 1)
        self.assertIsNone(scoped["read"])

    def test_missing_process_counters_are_unavailable_not_zero(self):
        from literate_ai.adapters import operation_meter

        root = self.private_input()
        ledger = composition.IoLedger()
        with mock.patch.object(operation_meter, "PROC_IO", str(root / "missing")):
            self.charged_read(root, ledger)
        self.assertIsNone(ledger.measured(D, "selection")["read"])
        self.assertEqual(ledger.observer_overhead(D, "selection"), 0)


class StampEligibilityTests(unittest.TestCase):
    TABLE = (
        b"35 2 259:2 / / rw - ext4 /dev/nvme0n1p2 rw\n"
        b"36 2 7:29 / /v rw - xfs /dev/loop29 rw\n"
        b"37 2 0:30 / /run rw - tmpfs tmpfs rw\n"
        b"38 2 0:95 / /n rw - nfs host:/x rw\n"
        b"39 2 8:17 / /f rw - fuse.portal portal rw\n"
        b"40 2 8:18 / /d1 rw - ext4 /dev/sdb2 rw\n"
        b"41 2 8:18 / /d2 rw - btrfs /dev/sdb2 rw\n"
    )

    def test_only_named_local_block_filesystems_are_eligible(self):
        ok = stamps.stamp_filesystems(
            [os.makedev(259, 2), os.makedev(7, 29)], self.TABLE
        )
        self.assertEqual(
            [kind for _device, kind in ok],
            ["xfs", "ext4"]
            if os.makedev(7, 29) < os.makedev(259, 2)
            else ["ext4", "xfs"],
        )
        for device, reason in (
            (os.makedev(0, 30), "filesystem_ineligible:anonymous_device"),
            (os.makedev(0, 95), "filesystem_ineligible:anonymous_device"),
            (os.makedev(8, 17), "filesystem_ineligible:fuse.portal"),
            (os.makedev(8, 18), "filesystem_unknown:device"),
            (os.makedev(8, 99), "filesystem_unknown:device"),
        ):
            with (
                self.subTest(reason=reason),
                self.assertRaises(stamps.StampUnavailable) as caught,
            ):
                stamps.stamp_filesystems([device], self.TABLE)
            self.assertEqual(caught.exception.reason, reason)
        with self.assertRaises(stamps.StampUnavailable):
            stamps.stamp_filesystems([os.makedev(259, 2)], b"garbage line\n")

    def test_verification_refuses_a_forged_or_missing_filesystem_map(self):
        entry = stamps.StampEntry(
            "project",
            "",
            "listing",
            "directory",
            os.makedev(259, 2),
            1,
            0o40755,
            1,
            1,
            1,
        )
        for filesystems, reason in (
            (((os.makedev(259, 2), "tmpfs"),), "filesystem_ineligible"),
            (((os.makedev(0, 30), "ext4"),), "filesystem_ineligible"),
            ((), "filesystem_unknown"),
        ):
            catalog = stamps.StampCatalog((entry,), 0, (), filesystems)
            with self.subTest(reason=reason):
                self.assertEqual(
                    stamps.verify_stamp_catalog(catalog, {"project": Path("/")}).reason,
                    reason,
                )

    def test_a_recent_runtime_stamp_is_racy(self):
        self.assertIn("runtime", contract.STAMP_RACY_ROLES)
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name).resolve()
        (root / "python").write_text("#!")
        builder = stamps.StampCatalogBuilder({"runtime": root}, clock_ns=time.time_ns)
        builder.add("runtime", "python", "runtime")
        try:
            catalog = builder.capture()
        except stamps.StampUnavailable as exc:
            self.skipTest(f"temporary directory is stamp-ineligible: {exc.reason}")
        self.assertIn("runtime:python", catalog.racy)
        self.assertFalse(catalog.usable)

    def test_catalog_document_round_trip_is_exact(self):
        entry = stamps.StampEntry("project", "a", "content", "file", 1, 2, 3, 4, 5, 6)
        catalog = stamps.StampCatalog((entry,), 7, (), ((os.makedev(259, 2), "ext4"),))
        self.assertEqual(
            stamps.StampCatalog.from_document(catalog.to_document()), catalog
        )
        forged = dict(catalog.to_document(), racy_margin_ns=1)
        with self.assertRaises(stamps.StampUnavailable):
            stamps.StampCatalog.from_document(forged)


class CallerRouteTests(unittest.TestCase):
    def setUp(self):
        from literate_ai import operation_purpose as purpose_module

        patcher = mock.patch.dict(os.environ)
        patcher.start()
        self.addCleanup(patcher.stop)
        for name in (
            purpose_module.ENVIRONMENT_VARIABLE,
            *purpose_module.FRESH_FORCING_ENVIRONMENT,
        ):
            os.environ.pop(name, None)

    def call(self, purpose, *, record=False):
        from literate_ai.cli.project import documentation_review_from_args

        seen = []

        class Adapter:
            def documentation_review(self, selected, composed=None):
                seen.append(composed)
                return {"state": "current"}

        reviewed = frozenset({contract.COMPOSITION_PROFILE})
        with (
            mock.patch.object(composition, "REVIEWED_COMPOSITION_PROFILES", reviewed),
            mock.patch.object(
                run_module,
                "configured_composition_profile",
                lambda: contract.COMPOSITION_PROFILE,
            ),
            mock.patch(
                "literate_ai.cli.project.FilesystemProjectValidationAdapter", Adapter
            ),
        ):
            documentation_review_from_args(
                SimpleNamespace(
                    path="/nonexistent-root", purpose=purpose, record=record
                )
            )
        return seen

    def test_development_with_a_reviewed_test_profile_takes_the_composed_route(self):
        (runner,) = self.call("development")
        self.assertIsInstance(runner, run_module._ProductionComposedRunner)
        self.assertIsInstance(runner.deadline, owner.DevelopmentEvidenceDeadline)
        self.assertTrue(runner.fallback_permitted())

    def test_release_fresh_stays_canonical(self):
        self.assertEqual(self.call("release-fresh"), [None])

    def test_recording_never_takes_the_composed_route(self):
        from literate_ai.cli.errors import CliFailure

        with self.assertRaises(CliFailure) as caught:
            self.call("development", record=True)
        self.assertEqual(
            caught.exception.code, "project.documentation_composition_unavailable"
        )

    def test_source_hint_reads_no_configuration(self):
        self.assertIsNone(run_module.configured_composition_profile())


if __name__ == "__main__":
    unittest.main()

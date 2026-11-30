"""Row 9 front door v2: verdict versus diagnostic, RUN-only gate, budget.

Bounded controls. The pure and owner-path classes use the REAL owner types and
the REAL run-or-reuse operation with a typed stand-in bound observation; the
signed class uses the REAL mediated producer, the REAL zero-child consumer and the
REAL bound unit under the TEST profile only (no operator configuration), and
skips (Unsupported) wherever the reviewed runtime is unavailable.
"""

from __future__ import annotations

import json
import os
import tempfile
import unittest
from dataclasses import dataclass, field
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest import mock

from literate_ai import row9_roadmap_subgate as subgate
from literate_ai.adapters.builders import python as python_builder
from literate_ai.adapters.development_evidence import (
    DevelopmentEvidenceDeadline,
    DevelopmentEvidenceDecision,
    DevelopmentEvidenceProduction,
    DevelopmentEvidenceRun,
    DevelopmentEvidenceUnknown,
    run_or_reuse_roadmap_unit,
)
from literate_ai.adapters.roadmap_dependencies import require_project_roadmap_acyclic
from literate_ai.adapters.roadmap_unit import RoadmapOutcome
from literate_ai.application.pinned_test_dispatch import DispatchAction
from literate_ai.application.roadmap_dependencies import RoadmapDependencyError
from tests.critical.test_mediated_input_selection import _SignedFixture
from tests.support.development_evidence_fixtures import BOUND_QUEUE

PASS = RoadmapOutcome("pass")
FAIL = RoadmapOutcome("fail", "roadmap_dependency_cycle", "AAA-001 -> AAA-001")
CYCLIC_ROADMAP = (
    "### [ ] AAA-001 — Work\n\n- **Completion prerequisites:** AAA-002\n\n"
    "### [ ] AAA-002 — Other\n\n- **Completion prerequisites:** AAA-001\n"
).encode()


class Clock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


@dataclass(frozen=True, slots=True)
class PatchedProduction:
    """The owner's production WITH the proposed ``currentness`` field (patch P1)."""

    published: bool
    reason: str | None
    result: Any
    documents: Any
    entry: Any = None
    cleanup: str | None = None
    selection: Any = None
    currentness: str | None = None


def started_gate() -> subgate.RunUnitGate:
    gate = subgate.RunUnitGate(unit_for=lambda toolchain: None)
    gate.calls, gate.started = 1, True
    return gate


def run_of(production) -> DevelopmentEvidenceRun:
    return DevelopmentEvidenceRun(
        DevelopmentEvidenceDecision(DispatchAction.RUN, None, None), production
    )


class VerdictVersusDiagnosticTests(unittest.TestCase):
    def setUp(self) -> None:
        self.clock = Clock()
        self.deadline = DevelopmentEvidenceDeadline(120, clock=self.clock)

    def resolve(self, production, gate=None):
        return subgate.resolve(
            run_of(production), gate or started_gate(), self.deadline
        )

    def test_reuse_and_published_pass_are_verdicts(self) -> None:
        skip = DevelopmentEvidenceRun(
            DevelopmentEvidenceDecision(DispatchAction.SKIP, None, None), None
        )
        idle = subgate.RunUnitGate(unit_for=lambda toolchain: None)
        verdict = subgate.resolve(skip, idle, self.deadline)
        self.assertEqual(verdict.basis, "reuse:trusted-current")
        published = DevelopmentEvidenceProduction(True, None, PASS, object())
        self.assertEqual(self.resolve(published).basis, "run:published")
        self.assertEqual(
            subgate.render(verdict), (0, subgate.CANONICAL_PASS_LINE + "\n", "")
        )

    def test_pass_with_invalidated_inputs_is_never_a_verdict(self) -> None:
        for reason in (
            "development_evidence.bound_unit:subject_changed",
            "development_evidence.bound_unit:project_context_changed",
            "development_evidence.bound_unit:data_changed",
            "development_evidence.deadline_expired",
            "development_evidence.documents_invalid",
            "development_evidence.some_future_code",
        ):
            with self.subTest(reason=reason):
                stale = PatchedProduction(
                    False, reason, PASS, None, currentness="current"
                )
                outcome = self.resolve(stale)
                self.assertIsInstance(outcome, subgate.DiagnosticOutcome)
                self.assertEqual(outcome.observed[0], "pass")
                self.assertEqual(subgate.render(outcome)[0], subgate.EXIT_UNKNOWN)

    def test_cache_only_pass_needs_the_final_owned_currentness_check(self) -> None:
        reason = "development_evidence.residual_open"
        unpatched = DevelopmentEvidenceProduction(False, reason, PASS, object())
        self.assertEqual(self.resolve(unpatched).reason, "currentness_unproven:absent")
        for failed in (
            "development_evidence.bound_unit:project_context_changed",
            "development_evidence.deadline_expired",
        ):
            stale = PatchedProduction(False, reason, PASS, object(), currentness=failed)
            self.assertIsInstance(self.resolve(stale), subgate.DiagnosticOutcome)
        current = PatchedProduction(
            False, reason, PASS, object(), currentness="current"
        )
        self.assertEqual(
            self.resolve(current).basis,
            "run:cache-only:development_evidence.residual_open",
        )

    def test_unit_fail_is_a_verdict_with_the_canonical_text(self) -> None:
        production = DevelopmentEvidenceProduction(
            False, subgate.UNIT_FAILED_REASON, FAIL, None
        )
        verdict = self.resolve(production)
        self.assertEqual(verdict.status, "fail")
        self.assertEqual(
            subgate.render(verdict), (1, "", f"{FAIL.code}: {FAIL.message}\n")
        )
        other = DevelopmentEvidenceProduction(
            False, "development_evidence.x", FAIL, None
        )
        self.assertIsInstance(self.resolve(other), subgate.DiagnosticOutcome)

    def test_unknown_after_an_attempt_never_falls_back(self) -> None:
        production = DevelopmentEvidenceProduction(
            False, "development_evidence.bound_unit:child_protocol", None, None
        )
        outcome = self.resolve(production)
        self.assertIsInstance(outcome, subgate.DiagnosticOutcome)
        self.assertTrue(outcome.attempted)

    def test_reason_classes(self) -> None:
        self.assertEqual(
            subgate.reason_class("development_evidence.unconfigured"), "cache-only"
        )
        self.assertEqual(
            subgate.reason_class("development_evidence.bound_unit:subject_changed"),
            "invalidation",
        )
        self.assertEqual(subgate.reason_class("development_evidence.x"), "unclassified")


def toolchain_like(running: subgate.RunningInterpreter, **changes):
    values = dict(
        runtime_executable=running.runtime_executable,
        implementation=running.implementation,
        version=running.version,
        cache_tag=running.cache_tag,
        launcher_executable="/some/venv/bin/python",
    )
    values.update(changes)
    return SimpleNamespace(**values)


class RunUnitGateTests(unittest.TestCase):
    def setUp(self) -> None:
        self.running = subgate.RunningInterpreter.current()
        self.clock = Clock()
        self.deadline = DevelopmentEvidenceDeadline(120, clock=self.clock)
        self.units = []

    def gate(self, toolchain, profile=None, platform="linux"):
        def unit_for(selected):
            def unit(deadline, handoff):
                self.units.append((selected, deadline))
                return "observation"

            return unit

        return subgate.RunUnitGate(
            unit_for=unit_for,
            discover=lambda remaining: toolchain,
            running=lambda: self.running,
            profile_reason=lambda selected: profile,
            platform=platform,
        )

    def test_direct_runtime_match_ignores_launcher_metadata(self) -> None:
        toolchain = toolchain_like(self.running)
        gate = self.gate(toolchain)
        self.assertEqual(gate(self.deadline, None), "observation")
        self.assertEqual(self.units, [(toolchain, self.deadline)])
        self.assertTrue(gate.started)
        self.assertEqual(gate.toolchain_probes, 1)

    def test_each_mismatch_refuses_before_any_unit(self) -> None:
        cases = [
            (dict(platform="darwin"), "unsupported_platform", 0),
            (
                dict(changes={"runtime_executable": "/other"}),
                "runtime_mismatch:runtime_executable",
                1,
            ),
            (dict(changes={"version": "3.0"}), "runtime_mismatch:version", 1),
            (
                dict(changes={"cache_tag": "cpython-30"}),
                "runtime_mismatch:cache_tag",
                1,
            ),
            (dict(profile="profile_unlisted"), "profile_unlisted", 1),
            (dict(profile="target_profile_mismatch"), "target_profile_mismatch", 1),
        ]
        for spec, reason, probes in cases:
            with self.subTest(reason=reason):
                gate = self.gate(
                    toolchain_like(self.running, **spec.get("changes", {})),
                    profile=spec.get("profile"),
                    platform=spec.get("platform", "linux"),
                )
                with self.assertRaises(DevelopmentEvidenceUnknown) as refused:
                    gate(self.deadline, None)
                self.assertEqual(
                    refused.exception.code, f"development_evidence.row9_gate:{reason}"
                )
                self.assertIn(reason, subgate.REVIEWED_BOUNDARY_REASONS)
                self.assertFalse(gate.started)
                self.assertEqual(gate.toolchain_probes, probes)
        self.assertEqual(self.units, [])

    def test_expired_deadline_probes_nothing(self) -> None:
        gate = self.gate(toolchain_like(self.running))
        self.clock.now += 500
        with self.assertRaises(DevelopmentEvidenceUnknown):
            gate(self.deadline, None)
        self.assertEqual((gate.toolchain_probes, gate.started), (0, False))

    def test_discovery_failure_is_not_a_reviewed_boundary(self) -> None:
        def broken(remaining):
            raise python_builder.BuildError("builder.python_version_failed", "no")

        gate = self.gate(None)
        gate.discover = broken
        with self.assertRaises(DevelopmentEvidenceUnknown):
            gate(self.deadline, None)
        self.assertNotIn(gate.boundary, subgate.REVIEWED_BOUNDARY_REASONS)


@dataclass
class FailingObservation:
    """Typed stand-in for a bound observation that observed a FAIL."""

    result: RoadmapOutcome = FAIL
    documents: None = None
    rechecks: list = field(default_factory=list)

    def recheck_subject(self, *, deadline) -> None:
        self.rechecks.append(deadline)

    def require_current(self) -> None:
        self.rechecks.append("current")


class OwnerPathTests(unittest.TestCase):
    """The REAL run-or-reuse operation (no configuration: the observer misses)."""

    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.absent = self.root / "absent-development-evidence.json"
        self.clock = Clock()
        self.deadline = DevelopmentEvidenceDeadline(120, clock=self.clock)
        self.canonical_calls = 0
        self.running = subgate.RunningInterpreter.current()

    def miss(self, deadline, handoff):
        raise DevelopmentEvidenceUnknown("test_miss")

    def canonical(self) -> None:
        self.canonical_calls += 1

    def operate(self, gate):
        run = run_or_reuse_roadmap_unit(
            project_id="row9-test",
            project_root=self.root,
            observe=self.miss,
            run_unit=gate,
            configuration_path=self.absent,
            monotonic=self.clock,
            deadline=self.deadline,
        )
        return subgate.resolve(run, gate, self.deadline)

    def front_door(self, gate):
        """What the proposed script does with a resolution (never a retry)."""
        resolution = self.operate(gate)
        if isinstance(resolution, subgate.CanonicalFallback):
            resolution = subgate.run_canonical_fallback(
                resolution,
                self.canonical,
                self.deadline,
                failure=RoadmapDependencyError,
            )
        return resolution

    def gate(self, profile=None, observation=None):
        return subgate.RunUnitGate(
            unit_for=lambda toolchain: lambda deadline, handoff: observation,
            discover=lambda remaining: toolchain_like(self.running),
            running=lambda: self.running,
            profile_reason=lambda toolchain: profile,
            platform="linux",
        )

    def test_fail_is_reported_once_and_never_retried(self) -> None:
        gate = self.gate(observation=FailingObservation())
        resolution = self.front_door(gate)
        self.assertEqual(
            (resolution.status, resolution.code, resolution.basis),
            ("fail", FAIL.code, "run:unit-failed"),
        )
        self.assertEqual((gate.calls, self.canonical_calls), (1, 0))

    def test_reviewed_boundary_falls_back_once_within_the_original_budget(self) -> None:
        gate = self.gate(profile="runtime_unlisted")
        self.clock.now += 100
        resolution = self.front_door(gate)
        self.assertEqual(resolution.basis, "canonical:runtime_unlisted")
        self.assertEqual(self.canonical_calls, 1)
        self.assertFalse(gate.started)

    def test_expired_budget_is_unknown_and_runs_no_canonical(self) -> None:
        gate = self.gate(profile="runtime_unlisted")
        resolution = self.operate(gate)
        self.assertIsInstance(resolution, subgate.CanonicalFallback)
        self.clock.now += 500
        late = subgate.run_canonical_fallback(
            resolution, self.canonical, self.deadline, failure=RoadmapDependencyError
        )
        self.assertEqual(late.reason, "development_evidence.deadline_expired")
        self.assertEqual(self.canonical_calls, 0)

    def test_boundary_reached_after_expiry_resolves_unknown(self) -> None:
        gate = self.gate(profile="runtime_unlisted")
        run = run_or_reuse_roadmap_unit(
            project_id="row9-test",
            project_root=self.root,
            observe=self.miss,
            run_unit=gate,
            configuration_path=self.absent,
            monotonic=self.clock,
            deadline=self.deadline,
        )
        self.clock.now += 500
        resolution = subgate.resolve(run, gate, self.deadline)
        self.assertEqual(resolution.reason, "development_evidence.deadline_expired")
        self.assertFalse(resolution.attempted)

    def test_fallback_finishing_past_the_deadline_is_unknown(self) -> None:
        def slow() -> None:
            self.canonical_calls += 1
            self.clock.now += 500

        resolution = self.operate(self.gate(profile="runtime_unlisted"))
        late = subgate.run_canonical_fallback(
            resolution, slow, self.deadline, failure=RoadmapDependencyError
        )
        self.assertEqual(
            late.reason, "development_evidence.deadline_expired_during_fallback"
        )
        self.assertEqual(late.observed[0], "pass")

    def test_unreviewed_refusal_is_unknown_without_fallback(self) -> None:
        gate = self.gate(profile="something_else")
        resolution = self.front_door(gate)
        self.assertIsInstance(resolution, subgate.DiagnosticOutcome)
        self.assertEqual(self.canonical_calls, 0)


class RoutingHintTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name).resolve()
        os.chmod(self.directory, 0o700)
        self.path = self.directory / "development-evidence.json"

    def write(self, text: str) -> None:
        self.path.write_text(text, encoding="utf-8")
        os.chmod(self.path, 0o600)

    def test_hint_is_engaged_only_for_a_reviewed_profile(self) -> None:
        from literate_ai.contracts.roadmap_unit import MEDIATED_CONSUMER_PROFILES

        self.assertEqual(subgate.routing_hint(self.path).reason, "not_configured")
        self.write('{"enabled": false}')
        self.assertFalse(subgate.routing_hint(self.path).engaged)
        self.write('{"enabled": true, "mediated_profile": "unreviewed"}')
        self.assertEqual(subgate.routing_hint(self.path).reason, "profile_unreviewed")
        name = MEDIATED_CONSUMER_PROFILES[0].name
        self.write(json.dumps({"enabled": True, "mediated_profile": name}))
        self.assertEqual(
            subgate.routing_hint(self.path),
            subgate.RoutingHint(True, "profile_reviewed", name),
        )
        self.write("{not json")
        hint = subgate.routing_hint(self.path)
        self.assertFalse(hint.engaged)
        self.assertTrue(hint.reason.startswith("configuration_invalid"))

    def test_absent_file_answer_reads_the_owners_own_path(self) -> None:
        from literate_ai.adapters import development_evidence_configuration as owner
        from literate_ai.adapters.user_paths import resolve_user_paths

        isolated = {"LITAI_CONFIG_DIR": str(self.directory)}
        with mock.patch.dict(os.environ, isolated):
            self.assertEqual(
                owner.development_evidence_configuration_path(),
                Path(resolve_user_paths().config_root) / subgate.CONFIGURATION_FILE,
            )
            self.assertEqual(subgate.routing_hint().reason, "not_configured")
            self.write('{"enabled": true, "mediated_profile": "unreviewed"}')
            self.assertEqual(subgate.routing_hint().reason, "profile_unreviewed")


class SignedFrontDoorTests(_SignedFixture):
    """Real producer, real zero-child consumer, real bound unit; TEST profile."""

    def operate(self, gate, **changes):
        deadline = DevelopmentEvidenceDeadline(120)
        from literate_ai.adapters import mediated_input_selection as selection

        run = run_or_reuse_roadmap_unit(
            observe=selection.MediatedInputObserver(
                self.root, configuration_path=self.inputs.path
            ),
            run_unit=gate,
            revision=lambda root, deadline: "b" * 40,
            deadline=deadline,
            **self.common(**changes),
        )
        return run, subgate.resolve(run, gate, deadline)

    def test_cache_only_pass_is_a_verdict_only_with_owned_currentness(self):
        if "currentness" not in DevelopmentEvidenceProduction.__dataclass_fields__:
            self.skipTest("Unsupported: proposed patch P1 is not applied")
        cache_only = "development_evidence.residual_open"

        def open_residual(_documents):
            return frozenset({"row9-test-residual"})

        def drift():
            path = self.root / BOUND_QUEUE
            path.write_bytes(path.read_bytes() + b"\n")

        run, verdict = self.operate(self.gate(), residual_gate=open_residual)
        self.assertEqual(run.production.reason, cache_only)
        self.assertEqual(run.production.currentness, "current")
        self.assertEqual(verdict.basis, f"run:cache-only:{cache_only}")
        run, outcome = self.operate(self.gate(drift=drift), residual_gate=open_residual)
        self.assertEqual(run.production.reason, cache_only)
        self.assertNotEqual(run.production.currentness, "current")
        self.assertIsInstance(outcome, subgate.DiagnosticOutcome)
        self.assertEqual(outcome.observed[0], "pass")

    def test_interrupt_or_error_in_the_owned_check_releases_and_propagates(self):
        if "currentness" not in DevelopmentEvidenceProduction.__dataclass_fields__:
            self.skipTest("Unsupported: proposed patch P1 is not applied")
        from literate_ai.adapters.roadmap_unit_bridge import (
            BoundUnitBridge,
            BridgedBoundUnitObservation,
        )

        def open_residual(_documents):
            return frozenset({"row9-test-residual"})

        for raised in (KeyboardInterrupt, SystemExit, RuntimeError):
            with self.subTest(raised=raised.__name__):
                held = {}

                def unit_for(toolchain, held=held):
                    bridge = BoundUnitBridge(
                        self.root, toolchain=toolchain, mediation=True
                    )

                    def unit(deadline, handoff, held=held):
                        held["handoff"] = handoff
                        held["observation"] = bridge.run_unit(deadline, handoff)
                        return held["observation"]

                    return unit

                gate = subgate.RunUnitGate(unit_for=unit_for)
                check = mock.patch.object(
                    BridgedBoundUnitObservation,
                    "require_current",
                    side_effect=raised("row9 owned-check control"),
                )
                with check, self.assertRaises(raised) as escaped:
                    self.operate(gate, residual_gate=open_residual)
                self.assertEqual(held["handoff"].state, "retired")
                self.assertIsNone(held["observation"]._state.archive)
                kept = escaped.exception.development_evidence_outcome
                self.assertEqual(kept.reason, "development_evidence.residual_open")
                self.assertIsNone(kept.currentness)
        # Nothing leaked: the next operation runs and publishes normally.
        run, verdict = self.operate(self.gate())
        self.assertTrue(run.production.published, run.production.reason)

    def gate(self, root=None, drift=None):
        from literate_ai.adapters.roadmap_unit_bridge import BoundUnitBridge

        def unit_for(toolchain):
            unit = BoundUnitBridge(
                root or self.root, toolchain=toolchain, mediation=True
            ).run_unit
            if drift is None:
                return unit

            def drifting(deadline, handoff):
                observation = unit(deadline, handoff)
                drift()
                return observation

            return drifting

        probes = []

        def discover(remaining):
            probes.append(remaining)
            return subgate.default_toolchain_discovery(remaining)

        return subgate.RunUnitGate(unit_for=unit_for, discover=discover)

    def test_cold_run_matches_the_running_interpreter_and_reviewed_profile(self):
        # Run under the Make-managed interpreter this is the bounded RUN proof:
        # the ACTUAL discovered toolchain, the ACTUAL running interpreter and the
        # ACTUAL reviewed profile agree, and one real unit runs and publishes.
        gate = self.gate()
        run, verdict = self.operate(gate)
        self.assertIs(run.decision.action, DispatchAction.RUN)
        self.assertTrue(run.production.published, run.production.reason)
        self.assertEqual(verdict.basis, "run:published")
        self.assertEqual((gate.calls, gate.toolchain_probes), (1, 1))
        toolchain = gate.toolchain
        running = subgate.RunningInterpreter.current()
        self.assertIsNone(subgate.direct_runtime_reason(toolchain, running))
        self.assertIsNone(subgate.reviewed_profile_reason(toolchain))
        self.assertEqual(toolchain.launcher_executable, toolchain.runtime_executable)
        self.assertEqual(toolchain.command, (running.runtime_executable,))

    def warm(self, inventory=None):
        """A warm operation after one cold publication; counts every toolchain
        discovery and process start that happens BEFORE the gate is reached."""
        import subprocess

        self.operate(self.gate())
        gate = self.gate()
        real_discover = python_builder.discover_python_toolchain
        before_gate = []
        inner = gate.discover

        def discover(remaining):
            before_gate.append((discovered.call_count, popen.call_count))
            return inner(remaining)

        gate.discover = discover
        patches = [
            mock.patch.object(
                python_builder, "discover_python_toolchain", wraps=real_discover
            ),
            mock.patch.object(subprocess, "Popen", wraps=subprocess.Popen),
        ]
        if inventory is not None:
            patches.append(inventory)
        with patches[0] as discovered, patches[1] as popen:
            if inventory is not None:
                with patches[2]:
                    run, resolution = self.operate(gate)
            else:
                run, resolution = self.operate(gate)
        counts = (discovered.call_count, popen.call_count)
        return run, resolution, gate, before_gate, counts

    def test_warm_decision_starts_no_toolchain_probe(self) -> None:
        from literate_ai.adapters.roadmap_runtime import select_supported_runtime
        from literate_ai.contracts.mediated_consumer_inventory import (
            runtime_module_inventory,
        )

        run, resolution, gate, before_gate, counts = self.warm()
        reviewed = runtime_module_inventory(
            select_supported_runtime(subgate.default_toolchain_discovery(30)).name
        ).toolchain_identity
        if run.decision.action is DispatchAction.SKIP:
            self.assertEqual(resolution.basis, "reuse:trusted-current")
            self.assertEqual((gate.calls, counts), (0, (0, 0)))
        else:
            # Without proposed patch P2 the reviewed inventory binds ONE launcher
            # path; any other launcher misses (an honest RUN), but the decision
            # itself still probed and started nothing before the gate.
            self.assertNotEqual(reviewed, gate.toolchain.identity)
            self.assertEqual(
                run.decision.reason,
                "development_evidence.mediated_selection:subject_sections:toolchain",
            )
            self.assertEqual(before_gate, [(0, 0)])
            self.assertEqual(resolution.basis, "run:published")

    def test_warm_reuse_with_a_direct_runtime_inventory_skips_with_no_probe(self):
        # Proposed patch P2, simulated for this control only: the reviewed
        # inventory records the DIRECT-runtime toolchain identity.
        from dataclasses import replace

        from literate_ai.contracts import mediated_consumer_inventory as inventory

        direct = subgate.default_toolchain_discovery(30).identity
        real = inventory.runtime_module_inventory

        def direct_inventory(name):
            held = real(name)
            return None if held is None else replace(held, toolchain_identity=direct)

        patch = mock.patch.object(
            inventory, "runtime_module_inventory", direct_inventory
        )
        run, resolution, gate, before_gate, counts = self.warm(patch)
        self.assertIs(run.decision.action, DispatchAction.SKIP, run.decision.reason)
        self.assertEqual(resolution.basis, "reuse:trusted-current")
        self.assertEqual((gate.calls, before_gate, counts), (0, [], (0, 0)))

    def test_drift_after_the_observation_is_not_a_verdict(self) -> None:
        def drift():
            path = self.root / BOUND_QUEUE
            path.write_bytes(path.read_bytes() + b"\n")

        gate = self.gate(drift=drift)
        run, outcome = self.operate(gate)
        self.assertFalse(run.production.published)
        self.assertEqual(run.production.result.status, "pass")
        self.assertIsInstance(outcome, subgate.DiagnosticOutcome)
        self.assertEqual(outcome.observed[0], "pass")

    def test_real_fail_matches_the_canonical_check_and_is_never_reused(self) -> None:
        cyclic = self.root
        (cyclic / BOUND_QUEUE).write_bytes(CYCLIC_ROADMAP)
        with self.assertRaises(RoadmapDependencyError) as canonical:
            require_project_roadmap_acyclic(cyclic)
        for _ in range(2):
            gate = self.gate()
            run, verdict = self.operate(gate)
            self.assertIs(run.decision.action, DispatchAction.RUN)
            self.assertEqual(
                (verdict.status, verdict.code, verdict.message),
                ("fail", canonical.exception.code, canonical.exception.message),
            )
            self.assertEqual(gate.calls, 1)


if __name__ == "__main__":
    unittest.main()

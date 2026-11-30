"""The S4a/S4c bridge: the REAL bound unit inside S4c's owned observation pass.

No S4a double is used here. Each test runs the actual S4a bound execution
through ``BoundUnitBridge`` and the internal outer-pass entry, with the actual
S4c producer and consumer. The production native and key-purpose gates stay
closed: every result is Unknown and nothing is published or skipped in
production. Publication and SKIP are reached only through the explicit,
test-only ``_ALL_RESIDUALS_CLOSED_TEST_GATE`` plus ``_TEST_KEY_GATE``.

Hosts that cannot seal a memfd (a static managed runtime, for example) skip
the executing classes, as the S4a bound tests do.
"""

from __future__ import annotations

import contextvars
import copy
import json
import os
import pickle
import sys
import tempfile
import threading
import unittest
from contextlib import ExitStack
from pathlib import Path
from unittest import mock

from literate_ai.adapters import roadmap_unit as s4a
from literate_ai.adapters import roadmap_unit_bridge as bridge
from literate_ai.adapters.builders import discover_python_toolchain
from literate_ai.adapters.builders import python as python_builder_module
from literate_ai.adapters.development_evidence import (
    NATIVE_RESIDUALS_PENDING_REVIEW,
    BoundUnitDocuments,
    DevelopmentEvidenceDeadline,
    DevelopmentEvidenceUnknown,
    decide_development_evidence,
    produce_development_evidence,
    production_residual_gate,
    run_or_reuse_roadmap_unit,
)
from literate_ai.adapters.roadmap_dependencies import require_project_roadmap_acyclic
from literate_ai.adapters.roadmap_unit import (
    OuterObservationPass,
    OuterPassRefused,
    RoadmapOutcome,
    canonical_roadmap_outcome,
    observe_project_roadmap_unit,
    outer_observation_pass,
    roadmap_bound_unit_consumer_identity,
    roadmap_bound_unit_target_identity,
    run_bound_roadmap_unit,
)
from literate_ai.adapters.roadmap_unit_bridge import (
    BoundUnitBridge,
    BridgedBoundUnitObservation,
    fresh_roadmap_unit_fallback,
)
from literate_ai.application.pinned_test_dispatch import DispatchAction
from literate_ai.contracts.roadmap_unit import REQUIRED_OPEN_RESIDUALS
from literate_ai.contracts.testing import ProjectTestReceipt, TestedPinBinding
from literate_ai.projects import (
    ProjectError,
    project_guard_observation_pass,
    project_observation_pass,
)
from tests.support.development_evidence_fixtures import (
    BOUND_QUEUE,
    DevelopmentEvidenceInputs,
    RealBoundUnit,
    bound_project_files,
    bound_project_id,
)

_REVISION = "b" * 40
_POLICY = "literate.release.json"


def _ALL_RESIDUALS_CLOSED_TEST_GATE(documents):
    """TEST-ONLY gate: treats every S4a and native residual as closed."""
    return frozenset()


def _TEST_KEY_GATE(configuration):
    """TEST-ONLY key-purpose gate: treats isolation as proven."""
    return frozenset()


def _item(work_id: str, *prerequisites: str) -> bytes:
    listed = ", ".join(prerequisites) or "none"
    text = f"### [ ] {work_id} — Work\n\n- **Completion prerequisites:** {listed}\n"
    return text.encode()


CASES = (
    ("clean", {BOUND_QUEUE: _item("AAA-001")}),
    ("cycle", {BOUND_QUEUE: _item("AAA-001", "AAA-001")}),
    ("unknown-prerequisite", {BOUND_QUEUE: _item("AAA-001", "BBB-404")}),
    (
        "manifest-missing",
        {
            _POLICY: json.dumps(
                {"contributions": {"roadmap_goal_manifest": "docs/goals.json"}}
            ).encode()
        },
    ),
)


def _sealing_available() -> bool:
    return python_builder_module._startup_archive_sealing() is not None


def _fds() -> set[str]:
    """Surviving descriptor links of this process (the fd baseline)."""
    directory = "/proc/self/fd"
    links = set()
    for name in os.listdir(directory):
        try:
            links.add(f"{name}->{os.readlink(os.path.join(directory, name))}")
        except OSError:
            continue  # the listing descriptor itself
    return links


def _record_owned(test: unittest.TestCase) -> list[str]:
    """Record exactly the owned working directories THIS test's runs create.

    A glob of the shared temporary directory would race other concurrent
    runs; recording each creation keeps the custody check exact.
    """
    created: list[str] = []
    real = tempfile.mkdtemp

    def mkdtemp(*args, **kwargs):
        path = real(*args, **kwargs)
        if Path(path).name.startswith("litai-bound-unit-"):
            created.append(path)
        return path

    patcher = mock.patch.object(tempfile, "mkdtemp", mkdtemp)
    patcher.start()
    test.addCleanup(patcher.stop)
    return created


def _assert_released(test: unittest.TestCase, created: list[str]) -> None:
    test.assertTrue(created, "the operation created owned directories")
    test.assertEqual([path for path in created if os.path.exists(path)], [])


class _Clock:
    """A controllable monotonic clock."""

    def __init__(self, now: float = 0.0):
        self.now = now

    def __call__(self) -> float:
        return self.now


class BridgeContractTests(unittest.TestCase):
    """Every host: the token cannot be made, copied or serialized by a caller."""

    def test_tokens_and_observations_come_only_from_their_owners(self):
        with self.assertRaises(TypeError):
            OuterObservationPass(object())
        with self.assertRaises(TypeError):
            BridgedBoundUnitObservation(None, journal=True)
        with outer_observation_pass() as handoff:
            for operation in (copy.copy, copy.deepcopy, pickle.dumps):
                with self.subTest(operation=operation.__name__):
                    with self.assertRaises(TypeError):
                        operation(handoff)
            forged = object.__new__(OuterObservationPass)
            for name in OuterObservationPass.__slots__:
                if name != "__weakref__":
                    object.__setattr__(forged, name, getattr(handoff, name))
            self.assertEqual(s4a._outer_pass_reason(forged), "outer_pass_forged")
            self.assertIsNone(s4a._outer_pass_reason(handoff))
        handoff.retire()

    def test_native_policy_is_one_policy(self):
        self.assertEqual(
            frozenset(REQUIRED_OPEN_RESIDUALS), NATIVE_RESIDUALS_PENDING_REVIEW
        )

    def test_outer_pass_refuses_a_non_quiescent_context(self):
        for scope in (
            project_observation_pass,
            lambda: project_guard_observation_pass("x"),
        ):
            with self.subTest(scope=scope):
                with scope(), self.assertRaises(ProjectError):
                    with outer_observation_pass():
                        pass
        with outer_observation_pass() as handoff, self.assertRaises(ProjectError):
            with outer_observation_pass():
                pass
        handoff.retire()

    def test_failed_body_or_close_recheck_never_becomes_closed(self):
        with tempfile.TemporaryDirectory() as directory:
            root = bound_project_files(Path(directory) / "project")
            with self.assertRaises(RuntimeError):
                with outer_observation_pass() as failed:
                    raise RuntimeError("body")
            self.assertEqual(failed.state, "closing")
            from literate_ai.projects import ProjectConfigurationStore

            manifest = root / "literate.project.json"
            with self.assertRaises(ProjectError):
                with outer_observation_pass() as stale:
                    ProjectConfigurationStore(root).read()
                    manifest.write_bytes(manifest.read_bytes() + b" ")
            self.assertEqual(stale.state, "closing")
            self.assertEqual(s4a._outer_current_reason(stale), "outer_pass_closing")
            failed.retire()
            stale.retire()

    def test_every_cleanup_runs_and_the_first_failure_is_kept(self):
        calls = []

        def fail(name):
            def cleanup():
                calls.append(name)
                raise OSError(name)

            return cleanup

        with outer_observation_pass() as handoff:
            handoff._on_retire(lambda: calls.append("first-registered"))
            handoff._on_retire(fail("second"))
            handoff._on_retire(fail("third"))
        with self.assertRaises(OSError) as raised:
            handoff.retire()
        # Newest first; the first failure is kept; every cleanup ran.
        self.assertEqual(calls, ["third", "second", "first-registered"])
        self.assertEqual(str(raised.exception), "third")
        handoff.retire()  # exactly once: a repeat runs nothing
        self.assertEqual(len(calls), 3)
        with self.assertRaises(s4a._BoundUnknown):
            handoff._on_retire(lambda: calls.append("late"))
        self.assertEqual(calls[-1], "late")  # released at once, never adopted

    def test_expired_entry_and_fallback_start_no_process(self):
        clock = _Clock()
        deadline = DevelopmentEvidenceDeadline(10, clock=clock)
        clock.now = 11.0
        with (
            tempfile.TemporaryDirectory() as directory,
            mock.patch("subprocess.Popen", side_effect=AssertionError("spawned")),
        ):
            root = bound_project_files(Path(directory) / "project")
            unit = BoundUnitBridge(root)
            with outer_observation_pass() as handoff:
                with self.assertRaises(DevelopmentEvidenceUnknown) as raised:
                    unit.run_unit(deadline, handoff)
            handoff.retire()
            self.assertEqual(
                raised.exception.code, "development_evidence.deadline_expired"
            )
            self.assertIsNone(
                fresh_roadmap_unit_fallback(None, root=root, deadline=deadline)
            )
            production = produce_development_evidence(
                project_id=bound_project_id(),
                project_root=root,
                run_unit=unit.run_unit,
                deadline=deadline,
            )
            self.assertEqual(production.reason, "development_evidence.deadline_expired")
            self.assertIsNone(production.result)


@unittest.skipUnless(sys.platform == "linux", "the bound unit is a Linux form")
class BridgeTestCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        if not _sealing_available():
            raise unittest.SkipTest("this runtime cannot seal a memfd")
        cls.toolchain = discover_python_toolchain({}, pinned_command=(sys.executable,))
        cls.consumer = roadmap_bound_unit_consumer_identity()
        cls.target = roadmap_bound_unit_target_identity(cls.toolchain)

    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.base = Path(temporary.name).resolve()
        self.inputs = DevelopmentEvidenceInputs(
            self.base,
            workflow=self.consumer,
            target=self.target,
            project_id=bound_project_id(),
        )
        self.root = bound_project_files(self.inputs.project_root)
        self.unit = RealBoundUnit(self.root, self.toolchain)
        paths = ExitStack()
        self.addCleanup(paths.close)
        paths.enter_context(self.inputs.patched_user_paths())

    def common(self, **changes):
        arguments = dict(
            project_id=self.inputs.project_id,
            project_root=self.root,
            configuration_path=self.inputs.path,
            residual_gate=_ALL_RESIDUALS_CLOSED_TEST_GATE,
            key_purpose_gate=_TEST_KEY_GATE,
        )
        arguments.update(changes)
        return arguments

    def produce(self, **changes):
        arguments = self.common(
            run_unit=self.unit.run_unit, revision=lambda root, deadline: _REVISION
        )
        arguments.update(changes)
        return produce_development_evidence(**arguments)

    def decide(self, **changes):
        arguments = self.common(observe=self.unit.observe)
        arguments.update(changes)
        return decide_development_evidence(**arguments)

    def index_files(self):
        if not self.inputs.index_root.exists():
            return []
        return sorted(
            path
            for path in self.inputs.index_root.rglob("*.json")
            if not path.name.startswith(".staged-")
        )

    def assertRuns(self, decision):
        self.assertIs(decision.action, DispatchAction.RUN)
        if decision.scheduled is not None:
            self.assertEqual(decision.scheduled.completed_steps, ())


class InactiveBridgeTests(BridgeTestCase):
    def test_production_gates_keep_every_real_result_unknown_and_unpublished(self):
        fds, cwd = _fds(), os.getcwd()
        created = _record_owned(self)
        loader = mock.Mock(side_effect=AssertionError("configuration read"))
        run = run_or_reuse_roadmap_unit(
            project_id=self.inputs.project_id,
            project_root=self.root,
            observe=self.unit.observe,
            run_unit=self.unit.run_unit,
            configuration_path=self.inputs.path,
            revision=mock.Mock(side_effect=AssertionError("revision read")),
            load_configuration=loader,
        )
        self.assertIs(run.decision.action, DispatchAction.RUN)
        self.assertFalse(run.production.published)
        self.assertEqual(run.production.reason, "development_evidence.residual_open")
        self.assertEqual(run.production.result, RoadmapOutcome("pass"))
        loader.assert_not_called()
        self.assertFalse(self.inputs.store_root.exists())
        self.assertFalse(self.inputs.index_root.exists())
        documents = run.production.documents
        self.assertTrue(set(REQUIRED_OPEN_RESIDUALS) <= documents.open_residuals)
        self.assertTrue(
            NATIVE_RESIDUALS_PENDING_REVIEW <= production_residual_gate(documents)
        )
        observation = self.unit.last
        self.assertTrue(observation.unknown)
        self.assertEqual(observation.publication, "disabled")
        self.assertEqual(observation.reason, "residuals_open")
        # Real resource custody: no descriptor, owned directory or cwd change
        # survives the operation; the retired observation refuses.
        self.assertEqual(_fds(), fds)
        _assert_released(self, created)
        self.assertEqual(os.getcwd(), cwd)
        with self.assertRaises(DevelopmentEvidenceUnknown):
            observation.require_current()


class RoundTripBridgeTests(BridgeTestCase):
    def test_publish_consume_and_deterministic_reconstruction(self):
        first = self.produce()
        self.assertTrue(first.published, first.reason)
        second = self.produce()
        self.assertTrue(second.published, second.reason)
        self.assertEqual(self.unit.runs, 2)
        self.assertEqual(first.documents.pin, second.documents.pin)
        for name in (
            "receipt_bytes",
            "binding_bytes",
            "manifests_bytes",
            "subject_bytes",
        ):
            self.assertEqual(
                getattr(first.documents, name), getattr(second.documents, name), name
            )
        self.assertNotIn(b"/proc/self/fd/", first.documents.subject_bytes)
        # J is diagnostic and never folded: the consumer derives the SAME pin
        # with no journal at all (journal None; the SKIP below). The actual
        # bound journal carries no PID, descriptor number or map address, so
        # on the same runtime it is byte-identical across executions, as the
        # S4a bound tests also assert; it cannot be made to differ honestly.
        self.assertIsNotNone(first.documents.journal_bytes)
        journal = json.loads(first.documents.journal_bytes)
        self.assertEqual(sorted(journal), ["ready", "result", "schema"])
        self.assertNotIn("/proc/self/fd/", journal["ready"])
        self.assertEqual(first.documents.journal_bytes, second.documents.journal_bytes)
        # The live objects, never parsed: the receipt bytes serialize them.
        self.assertIs(type(first.documents.receipt), ProjectTestReceipt)
        self.assertIs(type(first.documents.binding), TestedPinBinding)
        decision = self.decide()
        self.assertIs(decision.action, DispatchAction.SKIP, decision.reason)
        self.assertEqual(decision.scheduled.receipt, second.documents.receipt)
        self.assertEqual(decision.scheduled.pin, first.documents.pin)
        self.assertIsNone(self.unit.last.documents.journal_bytes)
        # The public S4a runner derives the same pin and semantic documents.
        public = run_bound_roadmap_unit(self.root, toolchain=self.toolchain)
        self.assertEqual(public.pin_identity, first.documents.pin.identity.uri)
        self.assertEqual(public.documents["R"], first.documents.receipt_bytes)
        self.assertEqual(public.documents["S"], first.documents.subject_bytes)
        self.assertEqual(public.documents["M"], first.documents.manifests_bytes)

    def test_changed_data_or_manifest_changes_the_pin_and_runs(self):
        pin = self.produce().documents.pin
        queue = self.root / BOUND_QUEUE
        manifest = self.root / "literate.project.json"
        for name, change in (
            ("data", lambda: queue.write_bytes(queue.read_bytes() + b"\n")),
            ("manifest", lambda: manifest.write_bytes(manifest.read_bytes() + b"\n")),
        ):
            with self.subTest(change=name):
                change()
                decision = self.decide()
                self.assertRuns(decision)
                self.assertNotEqual(decision.scheduled.pin, pin)


class OwnershipBridgeTests(BridgeTestCase):
    def deadline(self):
        return DevelopmentEvidenceDeadline(120)

    def refused(self, call, reason):
        with mock.patch("subprocess.Popen", side_effect=AssertionError("spawned")):
            with self.assertRaises(DevelopmentEvidenceUnknown) as raised:
                call()
        self.assertEqual(
            raised.exception.code, f"development_evidence.bound_unit:{reason}"
        )

    def test_a_pass_not_owned_by_the_token_is_refused(self):
        bridge_unit = self.unit.bridge
        deadline = self.deadline()
        with outer_observation_pass() as handoff:
            with project_observation_pass():  # a foreign, inner frame
                self.refused(
                    lambda: bridge_unit.run_unit(deadline, handoff),
                    "outer_pass_unowned",
                )
            # Another thread, an empty context and a context whose pass changed.
            result = []
            thread = threading.Thread(
                target=lambda: result.append(s4a._outer_pass_reason(handoff))
            )
            thread.start()
            thread.join()
            self.assertEqual(result, ["outer_pass_foreign_thread"])
            self.assertEqual(
                contextvars.Context().run(s4a._outer_pass_reason, handoff),
                "outer_pass_unowned",
            )

            def changed():
                from literate_ai.projects import _PROJECT_OBSERVATION_PASS

                _PROJECT_OBSERVATION_PASS.set(None)
                return s4a._outer_pass_reason(handoff)

            self.assertEqual(
                contextvars.copy_context().run(changed), "outer_pass_unowned"
            )
        # A closed token and a retired token outside any pass.
        self.refused(
            lambda: bridge_unit.run_unit(deadline, handoff), "outer_pass_unowned"
        )
        handoff.retire()
        with outer_observation_pass() as other:
            self.refused(
                lambda: bridge_unit.run_unit(deadline, handoff), "outer_pass_unowned"
            )
            self.assertEqual(s4a._outer_pass_reason(handoff), "outer_pass_unowned")
        other.retire()
        # A token-shaped object.
        with outer_observation_pass() as live:
            self.refused(
                lambda: bridge_unit.run_unit(deadline, object()), "outer_pass_forged"
            )
        live.retire()

    def test_nested_reentry_is_refused_in_every_combination(self):
        nested = []
        real_execution = type(self.toolchain).observed_execution

        def reenter(toolchain, *args, **kwargs):
            if not nested:
                handoff = s4a._OUTER_PASS.get()
                nested.append(
                    s4a._run_bound_in_outer_pass(
                        self.root, handoff=handoff, deadline=self.deadline()
                    ).reason
                )
                nested.append(run_bound_roadmap_unit(self.root).reason)
                nested.append(self.produce().reason)
                nested.append(self.decide().reason)
            return real_execution(toolchain, *args, **kwargs)

        with mock.patch.object(type(self.toolchain), "observed_execution", reenter):
            outer = self.produce()
        self.assertTrue(outer.published, outer.reason)
        self.assertEqual(
            nested,
            [
                "reentrant",
                "reentrant",
                "development_evidence.reentrant",
                "development_evidence.reentrant",
            ],
        )

    def test_nested_producer_and_consumer_in_all_four_combinations(self):
        # Real outer operations; the inner entry happens inside a real callback
        # of the outer one (the producer's signer, the consumer's runtime
        # recheck), together with a release-policy mutation. The inner is
        # always refused and the outer never publishes or skips.
        from literate_ai.security.evidence import Ed25519EvidenceSigner
        from tests.support.development_evidence_fixtures import (
            write_release_policy,
        )

        real_sign = Ed25519EvidenceSigner.sign
        real_recheck = BridgedBoundUnitObservation.recheck_subject
        for outer, inner in (
            ("producer", "producer"),
            ("producer", "consumer"),
            ("consumer", "producer"),
            ("consumer", "consumer"),
        ):
            with self.subTest(outer=outer, inner=inner):
                self.setUp()
                nested = []

                def hook(inner=inner, nested=nested):
                    if nested:
                        return
                    nested.append(
                        self.produce() if inner == "producer" else self.decide()
                    )
                    write_release_policy(self.root, (self.inputs.signer.public_key,))

                if outer == "producer":

                    def sign(signer, *args, hook=hook, **kwargs):
                        hook()
                        return real_sign(signer, *args, **kwargs)

                    with mock.patch.object(Ed25519EvidenceSigner, "sign", sign):
                        production = self.produce()
                    self.assertFalse(production.published, production.reason)
                    self.assertEqual(self.index_files(), [])
                else:
                    published = self.produce()
                    self.assertTrue(published.published, published.reason)

                    def recheck(observation, *, deadline, hook=hook):
                        hook()
                        return real_recheck(observation, deadline=deadline)

                    with mock.patch.object(
                        BridgedBoundUnitObservation, "recheck_subject", recheck
                    ):
                        self.assertRuns(self.decide())
                (result,) = nested
                self.assertEqual(result.reason, "development_evidence.reentrant")
                if inner == "producer":
                    self.assertFalse(result.published)
                else:
                    self.assertRuns(result)

    def test_fork_without_exec_refuses_and_never_touches_the_parent(self):
        deadline = self.deadline()
        with outer_observation_pass() as handoff:
            observation = self.unit.bridge.run_unit(deadline, handoff)
            owned = observation._state.owned
            read, write = os.pipe()
            pid = os.fork()
            if pid == 0:  # pragma: no cover - child
                os.close(read)
                outcome = []
                try:
                    outcome.append(handoff._custody_reason() or "accepted")
                    for check in (
                        observation.require_current,
                        lambda: observation.recheck_subject(deadline=deadline),
                    ):
                        try:
                            check()
                            outcome.append("accepted")
                        except DevelopmentEvidenceUnknown as exc:
                            outcome.append(exc.code)
                    try:
                        handoff.retire()
                        outcome.append("retired")
                    except OuterPassRefused as exc:
                        outcome.append(str(exc))
                    outcome.append("owned" if owned.exists() else "removed")
                finally:
                    os.write(write, json.dumps(outcome).encode())
                    os._exit(0)
            os.close(write)
            with os.fdopen(read, "rb") as stream:
                child = json.loads(stream.read())
            os.waitpid(pid, 0)
            self.assertEqual(
                child,
                [
                    "outer_pass_foreign_process",
                    "development_evidence.bound_unit:observation_foreign_process",
                    "development_evidence.bound_unit:observation_foreign_process",
                    "outer_pass_foreign_process",
                    "owned",
                ],
            )
            # The parent's authority and owned directory are untouched.
            self.assertTrue(owned.is_dir())
            observation.require_current()
        observation.require_current()  # closed after its recheck passed
        handoff.retire()
        self.assertFalse(owned.exists())
        with self.assertRaises(DevelopmentEvidenceUnknown):
            observation.require_current()


class DeadlineAndDocumentBridgeTests(BridgeTestCase):
    def test_deadline_at_each_phase_and_one_deadline_end_to_end(self):
        clock = _Clock(1000.0)
        deadline = DevelopmentEvidenceDeadline(120, clock=clock)
        # Phase: during the children. The second child consumes the budget;
        # no further child starts and nothing is observed.
        calls = []
        real_execution = type(self.toolchain).observed_execution

        def slow(toolchain, *args, **kwargs):
            calls.append(clock.now)
            result = real_execution(toolchain, *args, **kwargs)
            if len(calls) == 2:
                clock.now = 1121.0
            return result

        with outer_observation_pass() as handoff:
            with mock.patch.object(type(self.toolchain), "observed_execution", slow):
                with self.assertRaises(DevelopmentEvidenceUnknown) as raised:
                    self.unit.bridge.run_unit(deadline, handoff)
        handoff.retire()
        self.assertEqual(raised.exception.code, "development_evidence.deadline_expired")
        self.assertEqual(len(calls), 2)
        # Phase: the fresh fallback after expiry starts no process.
        with mock.patch("subprocess.Popen", side_effect=AssertionError("spawned")):
            self.assertIsNone(
                fresh_roadmap_unit_fallback(None, root=self.root, deadline=deadline)
            )
        # Phase: document construction.
        clock.now = 2000.0
        deadline = DevelopmentEvidenceDeadline(120, clock=clock)
        original = s4a._bound_document_set
        built = []

        def expiring(state):
            clock.now = 2121.0  # the budget ends as document construction starts
            built.append(original(state))

        with outer_observation_pass() as handoff:
            with mock.patch.object(s4a, "_bound_document_set", expiring):
                with self.assertRaises(DevelopmentEvidenceUnknown) as raised:
                    self.unit.bridge.run_unit(deadline, handoff)
        handoff.retire()
        self.assertEqual(built, [])
        self.assertEqual(raised.exception.code, "development_evidence.deadline_expired")
        # Phases: recheck_subject and require_current, one deadline object,
        # tightened by its owner and honoured by the held state.
        clock.now = 3000.0
        deadline = DevelopmentEvidenceDeadline(120, clock=clock)
        with outer_observation_pass() as handoff:
            observation = self.unit.bridge.observe(deadline, handoff)
            self.assertIs(observation._state.outer_deadline, deadline)
            self.assertIs(observation._state.clock, clock)
            observation.recheck_subject(deadline=deadline)
            observation.require_current()
            deadline.tighten(1)
            clock.now = 3001.0
            with mock.patch("subprocess.Popen", side_effect=AssertionError("spawned")):
                with self.assertRaises(DevelopmentEvidenceUnknown) as raised:
                    observation.recheck_subject(deadline=deadline)
            self.assertEqual(
                raised.exception.code, "development_evidence.deadline_expired"
            )
            with self.assertRaises(DevelopmentEvidenceUnknown) as raised:
                observation.require_current()
            self.assertEqual(
                raised.exception.code, "development_evidence.deadline_expired"
            )
        handoff.retire()
        # The fallback runs the existing fresh runner on the SAME expiry/clock.
        live = DevelopmentEvidenceDeadline(120)
        seen = {}

        def record(root, **kwargs):
            seen.update(kwargs)
            return observe_project_roadmap_unit(root, **kwargs)

        with mock.patch.object(bridge, "observe_project_roadmap_unit", record):
            outcome = fresh_roadmap_unit_fallback(
                None, root=self.root, deadline=live, toolchain=self.toolchain
            )
        self.assertEqual(
            outcome,
            canonical_roadmap_outcome(
                lambda: require_project_roadmap_acyclic(self.root)
            ),
        )
        self.assertEqual(seen["deadline_monotonic"], live.monotonic)
        self.assertIs(seen["clock"], live.clock)

    def test_a_foreign_deadline_never_restores_budget(self):
        # Codex counterexample (codex-foreign-deadline-d326e7e86.json): after the
        # original expiry a NEW deadline on the same clock was accepted and the
        # real probe ran. Only the original object's remaining budget counts.
        clock = _Clock(1000.0)
        original = DevelopmentEvidenceDeadline(120, clock=clock)
        probes = []
        real_subject = type(self.toolchain).execution_subject

        def probe(toolchain, *args, **kwargs):
            probes.append((clock.now, kwargs.get("timeout_seconds")))
            return real_subject(toolchain, *args, **kwargs)

        def refused(candidate, code):
            spawned = mock.patch(
                "subprocess.Popen", side_effect=AssertionError("spawned")
            )
            with spawned, self.assertRaises(DevelopmentEvidenceUnknown) as raised:
                observation.recheck_subject(deadline=candidate)
            self.assertEqual(raised.exception.code, code)

        with (
            mock.patch.object(type(self.toolchain), "execution_subject", probe),
            outer_observation_pass() as handoff,
        ):
            observation = self.unit.bridge.observe(original, handoff)
            probes.clear()  # the bound run's own archive-free location probe
            # Equivalent values, different object: refused before any probe.
            twin = DevelopmentEvidenceDeadline(120, clock=clock)
            self.assertEqual(twin.monotonic, original.monotonic)
            refused(twin, "development_evidence.bound_unit:deadline_not_owned")
            self.assertEqual(probes, [])
            # Control: the original deadline runs one real matching probe.
            observation.recheck_subject(deadline=original)
            self.assertEqual(probes, [(1000.0, 120.0)])
            # The original, tightened by its owner, is honoured.
            original.tighten(0.5)
            clock.now = 1000.6
            refused(original, "development_evidence.deadline_expired")
            # The exact counterexample: past the original expiry, a fresh
            # 120 s deadline on the same clock restores nothing.
            clock.now = 1121.0
            fresh = DevelopmentEvidenceDeadline(120, clock=clock)
            refused(fresh, "development_evidence.bound_unit:deadline_not_owned")
            refused(original, "development_evidence.deadline_expired")
            self.assertEqual(probes, [(1000.0, 120.0)])
            with self.assertRaises(DevelopmentEvidenceUnknown) as raised:
                observation.require_current()
            self.assertEqual(
                raised.exception.code, "development_evidence.deadline_expired"
            )
        handoff.retire()

    def test_a_real_non_matching_probe_never_rekeys(self):
        # A real second execution in a different constructed environment: its
        # subject differs, so the recheck refuses and the pin stays the first.
        with outer_observation_pass() as handoff:
            deadline = DevelopmentEvidenceDeadline(120)
            observation = self.unit.bridge.observe(deadline, handoff)
            pin = observation.documents.pin
            observation.recheck_subject(deadline=deadline)
            changed = (*bridge.CONSTRUCTED_ENVIRONMENT, ("LITAI_PROBE_CONTROL", "1"))
            with mock.patch.object(bridge, "CONSTRUCTED_ENVIRONMENT", changed):
                with self.assertRaises(DevelopmentEvidenceUnknown) as raised:
                    observation.recheck_subject(deadline=deadline)
            self.assertEqual(
                raised.exception.code, "development_evidence.bound_unit:subject_changed"
            )
            self.assertIs(observation.documents.pin, pin)
            observation.require_current()
        handoff.retire()

    def test_forged_or_parsed_documents_are_refused(self):
        with outer_observation_pass() as handoff:
            observation = self.unit.bridge.run_unit(
                DevelopmentEvidenceDeadline(120), handoff
            )
            issued = observation.documents
            observation.require_current()
            parsed = BoundUnitDocuments(
                pin=issued.pin,
                receipt=ProjectTestReceipt.from_dict(json.loads(issued.receipt_bytes)),
                binding=TestedPinBinding.from_dict(json.loads(issued.binding_bytes)),
                receipt_bytes=issued.receipt_bytes,
                binding_bytes=issued.binding_bytes,
                manifests_bytes=issued.manifests_bytes,
                subject_bytes=issued.subject_bytes,
                journal_bytes=issued.journal_bytes,
                consumer_contract=issued.consumer_contract,
                target=issued.target,
                open_residuals=issued.open_residuals,
            )
            self.assertEqual(parsed, issued)  # equal by value, yet not issued
            observation._documents = parsed
            with self.assertRaises(DevelopmentEvidenceUnknown) as raised:
                observation.require_current()
            self.assertEqual(
                raised.exception.code,
                "development_evidence.bound_unit:documents_not_issued",
            )
            observation._documents = issued
            observation.require_current()
            # A shallow holder retaining the original state is not issued.
            holder = object.__new__(BridgedBoundUnitObservation)
            for name in BridgedBoundUnitObservation.__slots__:
                if name != "__weakref__":
                    object.__setattr__(holder, name, getattr(observation, name))
            with self.assertRaises(DevelopmentEvidenceUnknown) as raised:
                holder.require_current()
            self.assertEqual(
                raised.exception.code,
                "development_evidence.bound_unit:observation_not_issued",
            )
            for operation in (copy.copy, copy.deepcopy, pickle.dumps):
                with self.assertRaises(TypeError):
                    operation(observation)
        handoff.retire()
        # Through S4c: a run_unit returning swapped documents never publishes.

        def swapped(deadline, handoff):
            real = self.unit.run_unit(deadline, handoff)
            documents = real.documents
            real._documents = BoundUnitDocuments(
                **{
                    name: getattr(documents, name)
                    for name in BoundUnitDocuments.__slots__
                    if name != "receipt"
                },
                receipt=ProjectTestReceipt.from_dict(
                    json.loads(documents.receipt_bytes)
                ),
            )
            return real

        production = self.produce(run_unit=swapped)
        self.assertFalse(production.published)
        self.assertEqual(
            production.reason, "development_evidence.bound_unit:documents_not_issued"
        )
        self.assertEqual(self.index_files(), [])


def _in_child(work):
    """Fork WITHOUT exec; the child runs ``work`` and must never return.

    Returns ``(pid, read_descriptor)`` in the parent. In the child ``work``'s
    JSON result is written to the pipe and the child exits at once.
    """
    read, write = os.pipe()
    pid = os.fork()
    if pid == 0:  # pragma: no cover - child
        os.close(read)
        try:
            result = work()
        except BaseException as exc:  # noqa: BLE001 - reported to the parent
            result = {"raised": getattr(exc, "code", type(exc).__name__)}
        os.write(write, json.dumps(result).encode())
        os._exit(0)
    os.close(write)
    return pid, read


def _child_result(pid, read):
    with os.fdopen(read, "rb") as stream:
        result = json.loads(stream.read() or b"null")
    os.waitpid(pid, 0)
    return result


class CustodyBridgeTests(BridgeTestCase):
    """Fork custody on every unwind path, and the primary error kept."""

    def test_fork_before_registration_never_removes_the_parent_state(self):
        # Codex counterexample (codex-fork-registration-d326e7e86.json): a fork
        # between document construction and cleanup registration let the
        # refusing child remove the parent's owned working directory.
        parent = os.getpid()
        real = s4a._bound_document_set
        seen = {}

        def documents(state):
            built = real(state)
            if seen:
                return built
            seen["owned"] = state.owned
            seen["before"] = state.owned.is_dir()
            pid = os.fork()
            if pid == 0:  # pragma: no cover - child continues the real path
                seen["child"] = True
                return built
            seen["pid"] = pid
            return built

        read, write = os.pipe()
        with outer_observation_pass() as handoff:
            with mock.patch.object(s4a, "_bound_document_set", documents):
                try:
                    observation = self.unit.bridge.observe(
                        DevelopmentEvidenceDeadline(120), handoff
                    )
                    outcome = "returned_observation"
                except DevelopmentEvidenceUnknown as exc:
                    observation, outcome = None, exc.code
            if os.getpid() != parent:  # pragma: no cover - child
                os.close(read)
                report = {"outcome": outcome, "owned": seen["owned"].is_dir()}
                os.write(write, json.dumps(report).encode())
                os._exit(0)
            os.close(write)
            child = _child_result(seen["pid"], read)
            self.assertEqual(
                child,
                {
                    "outcome": "development_evidence.bound_unit:"
                    "outer_pass_foreign_process",
                    "owned": True,
                },
            )
            self.assertTrue(seen["before"])
            self.assertTrue(seen["owned"].is_dir(), "the parent state survives")
            self.assertEqual(outcome, "returned_observation")
            observation.require_current()
        handoff.retire()
        self.assertFalse(seen["owned"].exists())

    def test_fork_inside_the_unwinding_close_never_removes_the_parent_state(self):
        # The Unknown path after the archive and working directory exist:
        # a child forked inside the unwinding close must release nothing.
        real_close = s4a._BoundState.close
        seen = {}

        def close(state):
            if not seen and state.owned is not None:
                seen["owned"] = state.owned
                pid, read = _in_child(
                    lambda: (real_close(state), {"owned": state.owned is not None})[1]
                )
                seen["child"] = _child_result(pid, read)
                seen["parent_owned_after_child"] = seen["owned"].is_dir()
            return real_close(state)

        def unknown(state):
            raise s4a._BoundUnknown("forced_unknown")

        with outer_observation_pass() as handoff:
            with (
                mock.patch.object(s4a._BoundState, "close", close),
                mock.patch.object(s4a, "_bound_document_set", unknown),
            ):
                with self.assertRaises(DevelopmentEvidenceUnknown) as raised:
                    self.unit.bridge.observe(DevelopmentEvidenceDeadline(120), handoff)
        handoff.retire()
        self.assertEqual(
            raised.exception.code, "development_evidence.bound_unit:forced_unknown"
        )
        # The child's close was a no-op: it kept its (copied) reference and
        # removed nothing; the parent's directory survived until the parent
        # released it.
        self.assertEqual(seen["child"], {"owned": True})
        self.assertTrue(seen["parent_owned_after_child"])
        self.assertFalse(seen["owned"].exists())

    def failing_archive_close(self, events):
        real = python_builder_module.SealedStartupArchive.close

        def close(archive):
            was_open = not archive.closed
            real(archive)
            if was_open:
                events.append("archive_closed")
                raise OSError("controlled cleanup failure")

        return mock.patch.object(
            python_builder_module.SealedStartupArchive, "close", close
        )

    def test_a_cleanup_failure_never_masks_the_primary_error(self):
        # Codex counterexample (codex-primary-error-cleanup-d326e7e86-v2.json):
        # the real archive closes, then its injected failure replaced the
        # primary error. No signing or publication is involved.
        events = []
        fds = _fds()
        created = _record_owned(self)

        def revision(root, deadline):
            events.append("primary")
            raise RuntimeError("primary body error")

        with self.failing_archive_close(events):
            with self.assertRaises(RuntimeError) as raised:
                self.produce(revision=revision)
        self.assertEqual(str(raised.exception), "primary body error")
        self.assertEqual(events, ["primary", "archive_closed"])
        self.assertTrue(
            any(
                "cleanup also failed: OSError" in note
                for note in raised.exception.__notes__
            )
        )
        self.assertEqual(self.unit.runs, 1)
        self.assertEqual(self.index_files(), [])
        self.assertEqual(_fds(), fds)
        _assert_released(self, created)

    def test_an_unexpected_cleanup_error_keeps_the_decided_refusal(self):
        # Codex probe shape (codex-refusal-unexpected-cleanup-f7a6835e1.json):
        # the real public path refuses (residual_open), the real archive
        # closes, then an UNEXPECTED cleanup error surfaces. It still surfaces,
        # but the refusal reason and result are kept on it.
        events = []
        real = python_builder_module.SealedStartupArchive.close

        def close(archive):
            was_open = not archive.closed
            real(archive)
            if was_open:
                events.append("archive_closed")
                raise RuntimeError("controlled unexpected cleanup failure")

        patched = mock.patch.object(
            python_builder_module.SealedStartupArchive, "close", close
        )
        with patched, self.assertRaises(RuntimeError) as raised:
            self.produce(
                residual_gate=production_residual_gate,
                revision=mock.Mock(side_effect=AssertionError("revision read")),
            )
        kept = raised.exception.development_evidence_outcome
        self.assertFalse(kept.published)
        self.assertEqual(kept.reason, "development_evidence.residual_open")
        self.assertEqual(kept.result, RoadmapOutcome("pass"))
        self.assertTrue(
            any(
                "reason=development_evidence.residual_open" in note
                for note in raised.exception.__notes__
            )
        )
        self.assertEqual(self.index_files(), [])
        # The consumer keeps its decided action the same way.
        with patched, self.assertRaises(RuntimeError) as raised:
            self.decide(residual_gate=production_residual_gate)
        decision = raised.exception.development_evidence_outcome
        self.assertIs(decision.action, DispatchAction.RUN)
        self.assertTrue(
            any("action=run" in note for note in raised.exception.__notes__)
        )
        self.assertEqual(events, ["archive_closed"] * 2)

    def test_cleanup_failures_are_reported_truthfully_on_every_outcome(self):
        events = []
        # An expected refusal keeps its reason (production gates: not published).
        with self.failing_archive_close(events):
            refused = self.produce(
                residual_gate=production_residual_gate,
                revision=mock.Mock(side_effect=AssertionError("revision read")),
            )
        self.assertFalse(refused.published)
        self.assertEqual(refused.reason, "development_evidence.residual_open")
        self.assertEqual(refused.cleanup, "OSError")
        # A publication stays reported as published (explicit test gates).
        with self.failing_archive_close(events):
            published = self.produce()
        self.assertTrue(published.published, published.reason)
        self.assertEqual(published.cleanup, "OSError")
        self.assertEqual(len(self.index_files()), 1)
        # A decision keeps its action and reports the failed release.
        with self.failing_archive_close(events):
            decision = self.decide()
        self.assertIs(decision.action, DispatchAction.SKIP, decision.reason)
        self.assertEqual(decision.cleanup, "OSError")
        self.assertEqual(events, ["archive_closed"] * 3)


class ParityBridgeTests(BridgeTestCase):
    def test_bridged_outcome_matches_the_canonical_gate_and_fresh_runner(self):
        for name, files in CASES:
            with self.subTest(case=name):
                root = bound_project_files(self.base / name, files)
                canonical = canonical_roadmap_outcome(
                    lambda root=root: require_project_roadmap_acyclic(root)
                )
                unit = BoundUnitBridge(root, toolchain=self.toolchain)
                with outer_observation_pass() as handoff:
                    observation = unit.run_unit(
                        DevelopmentEvidenceDeadline(120), handoff
                    )
                    self.assertEqual(observation.result, canonical)
                    self.assertEqual(
                        observation.documents is None,
                        canonical != RoadmapOutcome("pass"),
                    )
                handoff.retire()
                fresh, _identity = observe_project_roadmap_unit(
                    root, toolchain=self.toolchain
                )
                self.assertEqual(fresh.outcome, canonical)
                self.assertEqual(
                    fresh_roadmap_unit_fallback(
                        None,
                        root=root,
                        deadline=DevelopmentEvidenceDeadline(120),
                        toolchain=self.toolchain,
                    ),
                    canonical,
                )


if __name__ == "__main__":
    unittest.main()

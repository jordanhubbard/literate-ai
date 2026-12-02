"""ADR 0081: NATIVE mediation of the documentation-graph unit (INACTIVE).

The documentation unit runs under the roadmap unit's canonical mediation
pattern (bound state, ``MediationAuthority``, the reviewed runtime namespace,
the zero-child input projection and the LIVE witness), and its link-target
metadata is answered from HELD directory listings of the observation's one
closure. These tests run the REAL mediated child on a host with the reviewed
runtime and mediation (else Unsupported: skip, never a pass), and the REAL
production residual gate. Composed operations run under LABELLED TEST trust
(tests/support/documentation_authority_fixtures.py) with the REAL residual
gate for ``P_R`` and ``P_D``; nothing here is production evidence.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from literate_ai.adapters import development_evidence as owner
from literate_ai.adapters import documentation_authority_run as run_module
from literate_ai.adapters import documentation_stamps as stamps
from literate_ai.adapters.documentation_mediated_unit import (
    HeldLinkTargets,
    consumer_kernel_closed,
    hold_consumer_projection,
)
from literate_ai.adapters.documentation_unit import observe_project_documentation_unit
from literate_ai.contracts import documentation_composition as contract
from literate_ai.contracts.documentation_unit import (
    DOCUMENTATION_LINK_TARGET_RESIDUAL,
    DOCUMENTATION_RUNTIME_RESIDUAL,
)
from tests.critical.test_documentation_authority_run import ComposedTestCase
from tests.support.development_evidence_fixtures import bound_project_id
from tests.support.documentation_authority_fixtures import (
    TEST_REVISION,
    documentation_project,
    later_ns,
)

R, D = contract.ROADMAP_COORDINATE, contract.DOCUMENTATION_COORDINATE
REPOSITORY = Path(__file__).resolve().parents[2]
LINUX = os.name == "posix" and os.uname().sysname == "Linux"


def _answer(target) -> list:
    return [
        target.kind,
        target.target,
        target.is_file,
        target.is_markdown,
        target.bytecode_cache,
    ]


@unittest.skipUnless(LINUX, "held listings and mediation are Linux-only")
class HeldLinkTargetTests(unittest.TestCase):
    """Held answers equal the canonical port, or are unheld (never wrong)."""

    def setUp(self):
        from literate_ai.projects import PinnedInputClosure

        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        for path in ("docs/sub/page.md", "extras/deep/target.txt", "file.txt"):
            (self.root / path).parent.mkdir(parents=True, exist_ok=True)
            (self.root / path).write_text("x\n")
        (self.root / "alias").symlink_to("docs")
        self.closure = PinnedInputClosure()
        self.addCleanup(self.closure.release)
        self.io: list = []
        self.held = HeldLinkTargets(
            self.closure, self.root, maximum_entries=1000, io=self.io
        )

    def test_held_answers_agree_with_the_canonical_port(self):
        from literate_ai.documentation import resolve_link_target

        cases = (
            ("docs/README.md", "sub/page.md"),
            ("docs/README.md", "../extras/deep/target.txt"),
            ("docs/README.md", "sub"),
            ("docs/README.md", ""),
            ("docs/README.md", "missing.md"),
            ("docs/README.md", "../file.txt/x"),
            ("docs/README.md", "../alias/sub/page.md"),
            ("docs/README.md", "/etc/passwd"),
            ("docs/sub/page.md", "../../extras/deep/../deep/target.txt"),
        )
        for source, destination in cases:
            held = self.held.answer(source, destination)
            canonical = _answer(resolve_link_target(self.root, source, destination))
            self.assertIsNotNone(held, (source, destination))
            self.assertEqual(held, canonical, (source, destination))
        self.assertEqual(self.held.unheld, 0)

    def test_leaving_held_custody_is_unheld(self):
        for destination in ("../../outside.md", "../missing/../file.txt"):
            self.assertIsNone(self.held.answer("docs/README.md", destination))
        self.assertEqual(self.held.unheld, 2)

    def test_a_change_in_a_held_target_directory_is_detected(self):
        from literate_ai.projects import PinnedInputClosureError

        self.held.answer("docs/README.md", "../extras/deep/target.txt")
        self.closure.require_unchanged()
        (self.root / "extras/deep/new.txt").write_text("y\n")
        with self.assertRaises(PinnedInputClosureError):
            self.closure.require_unchanged()


class _MediatedCase(ComposedTestCase):
    """The REAL mediated documentation child on a reviewed host."""

    def observe(self, root, **kwargs):
        return observe_project_documentation_unit(
            documentation_project(root),
            toolchain=self.toolchain,
            timeout_seconds=600,
            mediation=True,
            stamp_catalog=True,
            **kwargs,
        )


class MediatedObservationTests(_MediatedCase):
    def test_mediation_closes_the_runtime_and_link_residuals(self):
        with mock.patch.object(stamps, "_wall_clock_ns", later_ns):
            mediated = self.observe(self.root)
        self.assertIsNone(mediated.reason)
        fresh = observe_project_documentation_unit(
            self.project, toolchain=self.toolchain, timeout_seconds=600
        )
        self.assertEqual(mediated.outcome, fresh.outcome)
        subject = mediated.mediated_subject
        self.assertTrue(mediated.link_targets_held)
        self.assertEqual(subject["open_residuals"], [])
        self.assertIn("kernel_inputs_closure", subject)
        self.assertNotIn(DOCUMENTATION_RUNTIME_RESIDUAL, subject["residuals"])
        self.assertGreater(mediated.child_runs, 1)

    def test_production_gate_is_empty_only_with_the_live_witness(self):
        states, closures = [], []
        with mock.patch.object(stamps, "_wall_clock_ns", later_ns):
            observed = self.observe(
                self.root, adopt=closures.append, adopt_mediation=states.append
            )
        self.addCleanup(lambda: [item.release() for item in closures])
        self.addCleanup(lambda: [item.close() for item in states])
        target = run_module.documentation_target_identity(sys.executable)
        _pin, documents = run_module.documentation_documents(
            run_module.documentation_subject_bytes(observed),
            run_module.documentation_manifests_bytes(observed, self.root),
            project_id=bound_project_id(),
            target=target,
            journal_bytes=None,
            residuals=frozenset(observed.mediated_subject["open_residuals"]),
        )
        # Without the closure every native residual stays (RUN).
        self.assertTrue(owner.production_residual_gate(documents))
        closed = owner.issue_witnessed_subject_closure(
            documents, authority=states[0].authority, witness=states[0].witness
        )
        self.assertEqual(owner.production_residual_gate(closed), frozenset())
        # A forged witness never closes anything.
        with self.assertRaises(owner.DevelopmentEvidenceUnknown):
            owner.issue_witnessed_subject_closure(
                documents, authority=states[0].authority, witness=object()
            )
        # The zero-child consumer re-derives against its OWN projection.
        from literate_ai.adapters.roadmap_runtime import select_supported_runtime

        runtime = select_supported_runtime(self.toolchain)
        custody = hold_consumer_projection(
            runtime, owner.DevelopmentEvidenceDeadline(60), Path(tempfile.gettempdir())
        )
        self.addCleanup(custody.close)
        custody.require_current()
        projection = custody.projection
        self.assertEqual(
            projection.identity, observed.mediated_subject["mediation"]["projection"]
        )
        self.assertTrue(consumer_kernel_closed(observed.mediated_subject, projection))
        forged = dict(observed.mediated_subject)
        forged["kernel_inputs_closure"] = dict(
            forged["kernel_inputs_closure"], kernel_inputs="sha256:" + "0" * 64
        )
        self.assertFalse(consumer_kernel_closed(forged, projection))

    def test_an_expired_deadline_starts_no_mediated_child(self):
        clock = time.monotonic
        observed = observe_project_documentation_unit(
            self.project,
            toolchain=self.toolchain,
            timeout_seconds=600,
            clock=clock,
            deadline_monotonic=clock() - 1.0,
            mediation=True,
        )
        self.assertIsNone(observed.outcome)
        self.assertEqual(observed.reason, "deadline_expired")
        self.assertEqual(observed.child_runs, 0)

    def test_a_released_consumer_projection_refuses(self):
        from literate_ai.adapters.roadmap_runtime import select_supported_runtime

        custody = hold_consumer_projection(
            select_supported_runtime(self.toolchain),
            owner.DevelopmentEvidenceDeadline(60),
            Path(tempfile.gettempdir()),
        )
        custody.require_current()
        custody.close()
        with self.assertRaises(owner.DevelopmentEvidenceUnknown):
            custody.require_current()

    def test_held_projection_refuses_an_actual_startup_input_mutation(self):
        """The SAME held projection (no rebind): unchanged it stays current;
        an ACTUAL mutation of a startup source it holds, after projection and
        before acceptance, refuses. The runtime's startup sources are copied
        (same approved bytes) so the mutation never touches the host."""
        import dataclasses
        import shutil

        from literate_ai.adapters.roadmap_runtime import select_supported_runtime
        from literate_ai.contracts.roadmap_unit import STARTUP_ARCHIVE_MODULES

        runtime = select_supported_runtime(self.toolchain)
        copy = self.tmp / "stdlib"
        for _name, member in STARTUP_ARCHIVE_MODULES:
            (copy / member).parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(Path(runtime.stdlib_dir) / member, copy / member)
        custody = hold_consumer_projection(
            dataclasses.replace(runtime, stdlib_dir=str(copy)),
            owner.DevelopmentEvidenceDeadline(60),
            self.tmp,
        )
        self.addCleanup(custody.close)
        custody.require_current()
        custody.require_current()
        with open(copy / STARTUP_ARCHIVE_MODULES[0][1], "ab") as handle:
            handle.write(b"\n# drift\n")
        with self.assertRaises(owner.DevelopmentEvidenceUnknown):
            custody.require_current()

    def test_held_projection_refuses_namespace_loss(self):
        from literate_ai.adapters.roadmap_runtime import select_supported_runtime

        custody = hold_consumer_projection(
            select_supported_runtime(self.toolchain),
            owner.DevelopmentEvidenceDeadline(60),
            self.tmp,
        )
        self.addCleanup(custody.close)
        custody.require_current()
        custody.namespace.close()
        with self.assertRaises(owner.DevelopmentEvidenceUnknown):
            custody.require_current()

    def test_an_unmediated_subject_keeps_the_documentation_residuals(self):
        observed = observe_project_documentation_unit(
            self.project, toolchain=self.toolchain, timeout_seconds=600
        )
        _pin, documents = run_module.documentation_documents(
            run_module.documentation_subject_bytes(observed),
            run_module.documentation_manifests_bytes(observed, self.root),
            project_id=bound_project_id(),
            target=run_module.documentation_target_identity(sys.executable),
            journal_bytes=None,
        )
        gate = owner.production_residual_gate(documents)
        self.assertLessEqual(
            {DOCUMENTATION_RUNTIME_RESIDUAL, DOCUMENTATION_LINK_TARGET_RESIDUAL}, gate
        )

    def test_an_unheld_link_target_keeps_its_residual(self):
        page = self.root / "docs/sub/page.md"
        page.write_text("# Page\n\n[Back](../README.md#guide)\n[Out](../../../x.md)\n")
        observed = self.observe(self.root)
        if observed.outcome is None:
            self.skipTest(f"observation Unknown: {observed.reason}")
        self.assertFalse(observed.link_targets_held)
        self.assertIn(
            DOCUMENTATION_LINK_TARGET_RESIDUAL,
            observed.mediated_subject["open_residuals"],
        )


class HeldListingStampTests(_MediatedCase):
    """Codex counter (held-link listing stamp coverage): every held
    link-target listing the derivation consumed is a FULL listing stamp."""

    def setUp(self):
        super().setUp()
        (self.root / "extras/deep").mkdir(parents=True)
        (self.root / "extras/deep/target.txt").write_text("t\n")
        (self.root / "docs/README.md").write_text(
            "# Guide\n\n[Sub](sub/page.md#page)\n[Queue](roadmap/active-work.md)\n"
            "[Deep](../extras/deep/target.txt)\n"
        )

    def capture(self):
        with mock.patch.object(stamps, "_wall_clock_ns", later_ns):
            observed = self.observe(self.root)
        self.assertIsNone(observed.reason)
        self.assertTrue(observed.link_targets_held)
        return observed.stamp_catalog

    def anchors(self):
        from literate_ai.adapters.roadmap_unit import _package_root

        return {"project": self.root, "unit": _package_root(), "runtime": Path("/")}

    def test_every_held_link_target_listing_is_a_full_listing_stamp(self):
        catalog = self.capture()
        roles = {
            entry.path: entry.role
            for entry in catalog.entries
            if entry.anchor == "project"
        }
        for path in ("", "extras", "extras/deep"):
            self.assertEqual(roles.get(path), "listing", path)
        self.assertEqual(roles.get("extras/deep/target.txt"), "target")

    def test_unchanged_tree_stays_current_and_an_added_entry_runs(self):
        catalog = self.capture()
        verdict = stamps.verify_stamp_catalog(catalog, self.anchors())
        self.assertTrue(verdict.current, verdict)
        time.sleep(0.05)
        (self.root / "extras/deep/added.txt").write_text("a\n")
        verdict = stamps.verify_stamp_catalog(catalog, self.anchors())
        self.assertFalse(verdict.current)
        self.assertEqual(verdict.changed, "project:extras/deep")


class RealGateComposedTests(_MediatedCase):
    """``P_R`` and ``P_D`` under the REAL production residual gate."""

    def test_unchanged_documentation_participant_skips_through_the_real_gate(self):
        self.labelled_test_trust(real_participant_gates=True)
        cold = self.run_once()
        self.assertTrue(cold.accepted, cold.reason)
        self.assertIn(D, cold.published)
        warm = self.run_once()
        self.assertTrue(warm.accepted, warm.reason)
        self.assertEqual(warm.sources[D], "reuse", warm.sources)
        for phase in ("selection", "decision", "runtime"):
            self.assertEqual(warm.ledger.measured(D, phase)["launch"], 0, phase)
        # A changed document is RUN, and only P_D (and P_C) run.
        self.touch_later()
        (self.root / "docs/sub/page.md").write_text(
            "# Page\n\n[Back](../README.md#guide)\n\nMore.\n"
        )
        changed = self.run_once()
        self.assertTrue(changed.accepted, changed.reason)
        self.assertEqual(changed.sources[D], "run")

    def test_consumer_projection_custody_lost_before_acceptance_refuses(self):
        """The ORIGINAL consumer projection custody is held to the final
        linearization: losing it after the decision (its bound namespace
        closed) refuses acceptance; nothing re-takes a projection."""
        from literate_ai.adapters import documentation_mediated_unit as unit

        self.labelled_test_trust(real_participant_gates=True)
        self.assertTrue(self.run_once().accepted)
        held: list = []
        original = unit.hold_consumer_projection

        def recording(*args, **kwargs):
            held.append(original(*args, **kwargs))
            return held[-1]

        self.stack.enter_context(
            mock.patch.object(unit, "hold_consumer_projection", recording)
        )
        warm = self.run_once(hooks={"before_final": lambda: held[-1].namespace.close()})
        self.assertEqual(len(held), 1)
        self.assertFalse(warm.accepted, warm.sources)
        self.assertTrue(held[-1].closed)

    def test_a_missing_consumer_profile_never_skips_documentation(self):
        self.labelled_test_trust(real_participant_gates=True)
        self.assertTrue(self.run_once().accepted)
        document = dict(self.documentation_inputs.document)
        document.pop("mediated_profile", None)
        self.documentation_inputs.document = document
        self.documentation_inputs.write()
        warm = self.run_once()
        self.assertNotEqual(warm.sources.get(D), "reuse", warm.sources)


class ProductionRunnerTests(_MediatedCase):
    """The PRODUCTION composed runner: ``MediatedInputObserver`` and the
    reviewed ``RunUnitGate`` for BOTH participants (TEST trust injected)."""

    def runner(self):
        return run_module.production_composed_runner(
            owner.DevelopmentEvidenceDeadline(600),
            load_configuration=self.trust,
            revision=lambda *_: TEST_REVISION,
        )

    def test_cold_runs_through_both_gates_and_warm_calls_neither(self):
        self.labelled_test_trust(real_participant_gates=True)
        cold_runner = self.runner()
        cold = cold_runner(self.project)
        self.assertTrue(cold.accepted, cold.reason)
        self.assertTrue(cold_runner.gates[D].started)
        self.assertEqual(cold_runner.gates[D].calls, 1)
        warm_runner = self.runner()
        warm = warm_runner(self.project)
        self.assertTrue(warm.accepted, warm.reason)
        self.assertEqual(warm.sources[D], "reuse", warm.sources)
        # A warm P_D never reaches its run path: no gate is even built.
        self.assertNotIn(D, warm_runner.gates)
        self.assertEqual(warm.sources[R], "reuse", warm.sources)
        self.assertEqual(warm_runner.gates[R].calls, 0)


class CrossProcessProducerTests(_MediatedCase):
    """Two PROCESSES produce the same composed chains concurrently through
    the production runner; last-rename-wins must leave verified, equivalent
    exact-pin chains that a later operation reuses and accepts."""

    def test_concurrent_producer_processes_converge(self):
        self.labelled_test_trust()
        start = self.tmp / "start"
        manifest = self.tmp / "manifest.json"
        manifest.write_text(
            json.dumps(
                {
                    "trust": self.trust.manifest(),
                    "roadmap_workflow": self.roadmap_consumer.uri,
                    "root": str(self.root),
                    "start": str(start),
                }
            )
        )
        environment = dict(os.environ)
        environment["PYTHONPATH"] = os.pathsep.join(
            [str(REPOSITORY / "src"), str(REPOSITORY)]
        )
        workers = [
            subprocess.Popen(
                [
                    sys.executable,
                    "-m",
                    "tests.support.documentation_authority_worker",
                    str(manifest),
                ],
                cwd=REPOSITORY,
                env=environment,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            for _ in range(2)
        ]
        try:
            for worker in workers:
                self.assertEqual(worker.stdout.readline().strip(), "ready")
            start.write_text("go")
            outputs = [worker.communicate(timeout=900) for worker in workers]
        finally:
            for worker in workers:
                if worker.poll() is None:
                    worker.kill()
                    worker.wait()
        results = []
        for worker, (stdout, stderr) in zip(workers, outputs, strict=True):
            self.assertEqual(worker.returncode, 0, stderr[-2000:])
            results.append(json.loads(stdout.strip().splitlines()[-1]))
        self.assertNotEqual(results[0]["pid"], results[1]["pid"])
        for result in results:
            self.assertTrue(
                result["accepted"]
                or "participant_not_current" in (result["reason"] or "")
                or "stamp" in (result["reason"] or ""),
                result,
            )
        self.assertTrue(any(result["published"] for result in results), results)
        warm = self.run_once()
        self.assertTrue(warm.accepted, warm.reason)
        self.assertEqual(set(warm.sources.values()), {"reuse"}, (warm.sources, results))

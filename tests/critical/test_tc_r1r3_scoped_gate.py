"""TEST-CACHE-001 R1/R3: the scoped C_C TCB proof and gate closure (inactive).

Design: ``TC-R1R3-SCOPED-ACTIVATION.md``. Three groups:

* the A5/A6 artifact generators and verifiers (pure; nothing is approved);
* the scoped per-subject ``C_C`` closure in the REAL production residual
  gate, over a live operation scope: the universal residual constants stay,
  the source records are EMPTY (and then the gate reads nothing), and every
  scope violation keeps every residual;
* ONE end-to-end control through the real composed route with the REAL
  production residual AND key-purpose gates. Inside the test only, labelled
  TEST stand-ins for the maintainer and reviewer acts are patched: the
  pin-shape registry (A3), the reviewed profile (A4), and the A5/A6 records
  produced by the generators under test; signing uses the fixed public TEST
  seed fixture files in a temporary directory, never an operator key or K0.
  Nothing here is production evidence.
"""

from __future__ import annotations

import dataclasses
import io
import json
import tempfile
import unittest
from contextlib import ExitStack, redirect_stderr, redirect_stdout
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from literate_ai.adapters import development_evidence as owner
from literate_ai.adapters import documentation_authority_run as run_module
from literate_ai.adapters import documentation_composition as composition
from literate_ai.adapters import documentation_composition_gate as gate
from literate_ai.adapters import documentation_stamps as stamps
from literate_ai.contracts import documentation_composition as contract
from literate_ai.contracts import documentation_composition_approval as approval
from literate_ai.contracts.identity import canonical_identity, canonical_json_bytes
from tests.critical.test_documentation_authority_run import ComposedTestCase
from tests.support.development_evidence_fixtures import bound_project_id
from tests.support.documentation_authority_fixtures import later_ns

R, D = contract.ROADMAP_COORDINATE, contract.DOCUMENTATION_COORDINATE
C = contract.COMPOSITION_COORDINATE
CLOSABLE = frozenset(approval.COMPOSITION_GATE_CLOSABLE_RESIDUALS)
KEY_PURPOSE = "development-key-purpose-isolation-unproven"
REVIEW = "TEST review record (labelled test approval)"


class _Held:
    def require_unchanged(self) -> None:
        return None

    def release(self) -> None:
        return None


def _identity(name: str):
    return canonical_identity({"participant-pin": name})


def _records(stack: ExitStack, *, gate_record: bool = True) -> tuple[bytes, bytes]:
    """TEST stand-ins for A4/A5/A6, patched inside the test only."""
    artifact = gate.generate_tcb_approval(review=REVIEW)
    closure = gate.generate_gate_closure(approval_artifact=artifact, review=REVIEW)
    stack.enter_context(
        mock.patch.object(approval, "REVIEWED_TCB_APPROVALS", (artifact,))
    )
    if gate_record:
        stack.enter_context(
            mock.patch.object(approval, "REVIEWED_GATE_CLOSURES", (closure,))
        )
    stack.enter_context(
        mock.patch.object(
            composition,
            "REVIEWED_COMPOSITION_PROFILES",
            frozenset({contract.COMPOSITION_PROFILE}),
        )
    )
    return artifact, closure


class LiveComposition:
    """A live operation scope with one exact PASS (or FAIL) composition."""

    def __init__(self, stack: ExitStack, *, status: str = "pass") -> None:
        self.scope = stack.enter_context(composition.OperationResourceScope())
        self.pins = {R: _identity("r"), D: _identity("d")}
        for name in (R, D):
            self.scope.adopt(name, _Held())
            self.scope.derive(name, self.pins[name].uri)
        self.outcomes = {
            name: self.scope.issue(
                participant=name,
                consumer_contract=f"contract:{name}",
                pin=self.pins[name].uri,
                status=status if name == D else "pass",
                shared={"documentation:docs/README.md": "sha256:shared"},
                source="reuse",
            )
            for name in (R, D)
        }
        self.composition = composition.compose_participant_outcomes(
            self.scope,
            self.outcomes,
            consumer_contracts={name: f"contract:{name}" for name in (R, D)},
        )
        self.pin = run_module.composition_pin(
            tuple(SimpleNamespace(identity=self.pins[name]) for name in (R, D))
        )
        self.documents = run_module.composition_documents(
            self.pin,
            self.composition,
            project_id=bound_project_id(),
            manifests_bytes=run_module._tcb_document(self.scope.ledger),
            journal_bytes=None,
        )
        self.admitted = tuple(sorted((name, self.pins[name].uri) for name in (R, D)))

    def proof(self, stack: ExitStack, **changes) -> None:
        values = dict(
            scope=self.scope,
            composition=self.composition,
            admitted=self.admitted,
            phase="decision",
        )
        values.update(changes)
        token = run_module._COMPOSITION_GATE_PROOF.set(
            run_module.CompositionGateProof(**values)
        )
        stack.callback(run_module._COMPOSITION_GATE_PROOF.reset, token)


class ArtifactToolTests(unittest.TestCase):
    def test_tcb_approval_generator_and_verifier_agree_with_the_tcb_check(self):
        artifact = gate.generate_tcb_approval(review=REVIEW)
        check = gate.verify_tcb_approval(artifact)
        self.assertTrue(check.ok, check.reasons)
        self.assertFalse(check.reviewed)
        self.assertEqual(check.identity, approval.approval_identity(artifact))
        rows = gate.current_tcb_rows()
        self.assertEqual(
            tuple(name for name, _ in rows), contract.COMPOSITION_TCB_MODULES
        )
        with self.assertRaises(ValueError):
            gate.generate_tcb_approval(review=" ")

        def build(**changes):
            document = {
                "schema": approval.APPROVAL_SCHEMA,
                "contract": contract.composition_contract_identity(),
                "profile": contract.COMPOSITION_PROFILE,
                "tcb": [list(row) for row in rows],
                "provenance": {"review": REVIEW},
            }
            document.update(changes)
            return canonical_json_bytes(document)

        stale = [list(row) for row in rows]
        stale[0][1] = "sha256:" + "0" * 64
        mutations = {
            "not-bytes": artifact.decode(),
            "not-canonical": artifact + b" ",
            "schema": build(schema="literate-ai/other@1"),
            "contract": build(contract="sha256:" + "1" * 64),
            "profile": build(profile="other@1"),
            "tcb-modules": build(tcb=[list(row) for row in reversed(rows)]),
            "tcb-stale": build(tcb=stale),
            "tcb-shape": build(tcb=[[rows[0][0]]]),
            "provenance": build(provenance={"review": ""}),
        }
        self.assertEqual(build(), artifact)
        for reason, raw in mutations.items():
            with self.subTest(reason=reason):
                check = gate.verify_tcb_approval(raw)
                self.assertFalse(check.ok)
                self.assertIn(reason, check.reasons)
        extra = canonical_json_bytes({**_loads(artifact), "extra": 1})
        self.assertIn("fields", gate.verify_tcb_approval(extra).reasons)
        # The TCB's own acceptance agrees: the generated artifact only.
        with ExitStack() as stack:
            stack.enter_context(
                mock.patch.object(
                    composition,
                    "REVIEWED_COMPOSITION_PROFILES",
                    frozenset({contract.COMPOSITION_PROFILE}),
                )
            )
            for raw, expected in [(artifact, True)] + [
                (raw, False) for raw in mutations.values() if type(raw) is bytes
            ]:
                with mock.patch.object(approval, "REVIEWED_TCB_APPROVALS", (raw,)):
                    self.assertIs(composition.composition_contract_approved(), expected)
                    self.assertIs(gate.verify_tcb_approval(raw).reviewed, True)

    def test_gate_closure_generator_and_verifier(self):
        artifact = gate.generate_tcb_approval(review=REVIEW)
        closure = gate.generate_gate_closure(approval_artifact=artifact, review=REVIEW)
        check = gate.verify_gate_closure(closure, approvals=(artifact,))
        self.assertTrue(check.ok, check.reasons)
        self.assertEqual(check.approval, artifact)
        # The reviewed approval set is EMPTY in source: nothing is named.
        self.assertIn("approval-unknown", gate.verify_gate_closure(closure).reasons)
        document = _loads(closure)
        self.assertEqual(document["closes"], sorted(CLOSABLE))
        self.assertNotIn(KEY_PURPOSE, document["closes"])

        def build(**changes):
            return canonical_json_bytes({**document, **changes})

        stale = _loads(artifact)
        stale["tcb"][0][1] = "sha256:" + "0" * 64
        stale_bytes = canonical_json_bytes(stale)
        mutations = {
            "closes": build(closes=sorted(CLOSABLE | {KEY_PURPOSE})),
            "target": build(target=canonical_identity({"other": 1}).uri),
            "contract": build(contract="sha256:" + "1" * 64),
            "schema": build(schema="literate-ai/other@1"),
            "provenance": build(provenance={"review": " "}),
            "not-canonical": closure + b"\n",
        }
        for reason, raw in mutations.items():
            with self.subTest(reason=reason):
                result = gate.verify_gate_closure(raw, approvals=(artifact,))
                self.assertFalse(result.ok)
                self.assertIn(reason, result.reasons)
        subset = build(closes=sorted(CLOSABLE - {"unmapped-native-file-reads"}))
        self.assertIn(
            "closes", gate.verify_gate_closure(subset, approvals=(artifact,)).reasons
        )
        named_stale = build(approval=approval.approval_identity(stale_bytes))
        self.assertIn(
            "approval-invalid",
            gate.verify_gate_closure(named_stale, approvals=(stale_bytes,)).reasons,
        )
        with self.assertRaises(ValueError):
            gate.generate_gate_closure(approval_artifact=stale_bytes, review=REVIEW)
        with self.assertRaises(ValueError):
            gate.generate_gate_closure(approval_artifact=artifact, review="")

    def test_command_line_generates_and_verifies_without_writing(self):
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            buffer = io.BytesIO()
            wrapper = io.TextIOWrapper(buffer)
            with redirect_stdout(wrapper):
                self.assertEqual(gate.main(["tcb-approval", "--review", REVIEW]), 0)
                wrapper.flush()
            artifact = buffer.getvalue()
            self.assertEqual(artifact, gate.generate_tcb_approval(review=REVIEW))
            (base / "approval.json").write_bytes(artifact)
            (base / "stale.json").write_bytes(
                artifact.replace(b"sha256:", b"sha256:0", 1)
            )
            report = io.StringIO()
            with redirect_stdout(report):
                ok = gate.main(["verify-tcb-approval", str(base / "approval.json")])
                bad = gate.main(["verify-tcb-approval", str(base / "stale.json")])
            self.assertEqual((ok, bad), (0, 1))
            buffer = io.BytesIO()
            wrapper = io.TextIOWrapper(buffer)
            with redirect_stdout(wrapper):
                code = gate.main(
                    [
                        "gate-closure",
                        "--approval",
                        str(base / "approval.json"),
                        "--review",
                        REVIEW,
                    ]
                )
                wrapper.flush()
            self.assertEqual(code, 0)
            (base / "gate.json").write_bytes(buffer.getvalue())
            with redirect_stdout(io.StringIO()):
                self.assertEqual(
                    gate.main(
                        [
                            "verify-gate-closure",
                            str(base / "gate.json"),
                            "--approval",
                            str(base / "approval.json"),
                        ]
                    ),
                    0,
                )
                self.assertEqual(
                    gate.main(["verify-gate-closure", str(base / "gate.json")]), 1
                )
            with redirect_stderr(io.StringIO()):
                self.assertEqual(
                    gate.main(
                        [
                            "gate-closure",
                            "--approval",
                            str(base / "stale.json"),
                            "--review",
                            REVIEW,
                        ]
                    ),
                    2,
                )
            self.assertEqual(
                sorted(path.name for path in base.iterdir()),
                ["approval.json", "gate.json", "stale.json"],
            )


def _loads(raw: bytes) -> dict:
    return json.loads(raw)


class ScopedGateTests(unittest.TestCase):
    def setUp(self) -> None:
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)

    def test_source_records_are_empty_and_the_constants_stay(self):
        self.assertEqual(approval.REVIEWED_TCB_APPROVALS, ())
        self.assertEqual(approval.REVIEWED_GATE_CLOSURES, ())
        self.assertEqual(contract.REVIEWED_COMPOSITION_PROFILES, frozenset())
        self.assertEqual(composition.REVIEWED_COMPOSITION_PROFILES, frozenset())
        self.assertEqual(owner.REGISTERED_PIN_SHAPES, (owner.ROADMAP_PIN_SHAPE,))
        self.assertEqual(
            owner.NATIVE_RESIDUALS_PENDING_REVIEW,
            frozenset(
                {
                    "transient-loader-activity-between-snapshots",
                    "unmapped-native-file-reads",
                }
            ),
        )
        self.assertEqual(
            owner.KEY_PURPOSE_RESIDUALS_PENDING_REVIEW, frozenset({KEY_PURPOSE})
        )
        self.assertEqual(
            CLOSABLE,
            owner.NATIVE_RESIDUALS_PENDING_REVIEW
            | owner.REUSE_RESIDUALS_PENDING_REVIEW
            | run_module.COMPOSITION_RESIDUALS_KEPT,
        )
        self.assertNotIn(KEY_PURPOSE, CLOSABLE)
        self.assertNotIn(owner.NATIVE_POLICY_MISMATCH_RESIDUAL, CLOSABLE)

    def test_without_records_the_gate_is_unchanged_and_reads_nothing(self):
        live = LiveComposition(self.stack)
        live.proof(self.stack)
        with mock.patch.object(
            gate, "_module_digest", side_effect=AssertionError("TCB read")
        ):
            self.assertEqual(owner.production_residual_gate(live.documents), CLOSABLE)
            self.assertIsNone(gate.composition_gate_closure(live.documents))
        # The approval (A5) alone closes nothing either.
        _records(self.stack, gate_record=False)
        self.assertEqual(owner.production_residual_gate(live.documents), CLOSABLE)

    def test_the_reviewed_records_close_exactly_the_scoped_names(self):
        live = LiveComposition(self.stack)
        _records(self.stack)
        live.proof(self.stack)
        before = len(live.scope.ledger.events)
        self.assertEqual(owner.production_residual_gate(live.documents), frozenset())
        reads = [
            event
            for event in live.scope.ledger.events[before:]
            if event.coordinate.startswith("tcb:")
        ]
        self.assertTrue(reads)
        self.assertEqual(
            {(event.participant, event.phase) for event in reads},
            {(composition.COMPOSITION, "decision")},
        )
        # A residual later added to a universal constant stays open for C_C.
        with mock.patch.object(
            owner,
            "NATIVE_RESIDUALS_PENDING_REVIEW",
            owner.NATIVE_RESIDUALS_PENDING_REVIEW | {"new-native-residual"},
        ):
            self.assertEqual(
                owner.production_residual_gate(live.documents),
                frozenset(
                    {"new-native-residual", owner.NATIVE_POLICY_MISMATCH_RESIDUAL}
                ),
            )
        # The key-purpose gate is a different gate and is never touched.
        self.assertEqual(
            owner.production_key_purpose_gate(object()),
            owner.KEY_PURPOSE_RESIDUALS_PENDING_REVIEW,
        )

    def test_every_scope_violation_keeps_every_residual(self):
        live = LiveComposition(self.stack)
        artifact, closure = _records(self.stack)
        other = live.pins[R]
        replace = dataclasses.replace
        documents = {
            "extra residual": replace(
                live.documents,
                open_residuals=live.documents.open_residuals | {"x"},
            ),
            "subject": replace(live.documents, subject_bytes=b"{}"),
            "target": replace(live.documents, target=canonical_identity({"t": 1})),
            "contract": replace(
                live.documents, consumer_contract=canonical_identity({"c": 1})
            ),
            "manifests": replace(live.documents, manifests_bytes=b"{}"),
            "pin": replace(
                live.documents,
                pin=run_module.composition_pin(
                    (
                        SimpleNamespace(identity=other),
                        SimpleNamespace(identity=_identity("x")),
                    )
                ),
            ),
        }
        for name, document in documents.items():
            with self.subTest(case=name), ExitStack() as local:
                live.proof(local)
                self.assertIsNone(gate.composition_gate_closure(document))
                self.assertTrue(owner.production_residual_gate(document) >= CLOSABLE)
        proofs = {
            "admitted roadmap only": dict(admitted=((R, live.pins[R].uri),)),
            "admitted other pin": dict(
                admitted=((D, _identity("x").uri), (R, live.pins[R].uri))
            ),
            "foreign composition": dict(composition=SimpleNamespace(status="pass")),
            "foreign scope": dict(scope=object()),
        }
        for name, changes in proofs.items():
            with self.subTest(case=name), ExitStack() as local:
                live.proof(local, **changes)
                self.assertIsNone(gate.composition_gate_closure(live.documents))
                self.assertEqual(
                    owner.production_residual_gate(live.documents), CLOSABLE
                )
        with self.subTest(case="no proof"):
            self.assertEqual(owner.production_residual_gate(live.documents), CLOSABLE)
        stale = _loads(artifact)
        stale["tcb"][0][1] = "sha256:" + "0" * 64
        stale = canonical_json_bytes(stale)
        named = canonical_json_bytes(
            {**_loads(closure), "approval": approval.approval_identity(stale)}
        )
        records = {
            "approval not reviewed": dict(REVIEWED_TCB_APPROVALS=()),
            "stale approval": dict(
                REVIEWED_TCB_APPROVALS=(stale,), REVIEWED_GATE_CLOSURES=(named,)
            ),
            "key purpose named": dict(
                REVIEWED_GATE_CLOSURES=(
                    canonical_json_bytes(
                        {
                            **_loads(closure),
                            "closes": sorted(CLOSABLE | {KEY_PURPOSE}),
                        }
                    ),
                )
            ),
            "not canonical": dict(REVIEWED_GATE_CLOSURES=(closure + b" ",)),
        }
        for name, changes in records.items():
            with self.subTest(case=name), ExitStack() as local:
                live.proof(local)
                for attribute, value in changes.items():
                    local.enter_context(mock.patch.object(approval, attribute, value))
                self.assertEqual(
                    owner.production_residual_gate(live.documents), CLOSABLE
                )
        with self.subTest(case="profile not reviewed"), ExitStack() as local:
            live.proof(local)
            local.enter_context(
                mock.patch.object(
                    composition, "REVIEWED_COMPOSITION_PROFILES", frozenset()
                )
            )
            self.assertEqual(owner.production_residual_gate(live.documents), CLOSABLE)
        with self.subTest(case="unloaded closure module"), ExitStack() as local:
            live.proof(local)
            local.enter_context(
                mock.patch.dict("sys.modules", {owner._COMPOSITION_GATE_MODULE: None})
            )
            self.assertEqual(owner.production_residual_gate(live.documents), CLOSABLE)

    def test_a_failed_or_closed_composition_closes_nothing(self):
        failed = LiveComposition(self.stack, status="fail")
        _records(self.stack)
        failed.proof(self.stack)
        self.assertEqual(failed.composition.status, "fail")
        self.assertIsNone(gate.composition_gate_closure(failed.documents))
        self.stack.close()
        with ExitStack() as stack:
            live = LiveComposition(stack)
            _records(stack)
            documents = live.documents
        # The scope is released: the same proof no longer admits anything.
        with ExitStack() as stack:
            _records(stack)
            live.proof(stack)
            self.assertIsNone(gate.composition_gate_closure(documents))
            self.assertEqual(owner.production_residual_gate(documents), CLOSABLE)


class ScopedGateEndToEndTests(ComposedTestCase):
    """The complete change through the real composed route and REAL gates."""

    def test_real_gates_close_only_through_the_scoped_records(self):
        # Labelled TEST stand-ins for A3 and A4, inside the test only.
        self.stack.enter_context(
            mock.patch.object(
                owner,
                "REGISTERED_PIN_SHAPES",
                (
                    owner.ROADMAP_PIN_SHAPE,
                    owner.DOCUMENTATION_PIN_SHAPE,
                    owner.COMPOSITION_PIN_SHAPE,
                ),
            )
        )
        self.stack.enter_context(mock.patch.object(stamps, "_wall_clock_ns", later_ns))
        # The REAL production gates: neither is patched in this control.
        for name in ("production_residual_gate", "production_key_purpose_gate"):
            self.assertNotIsInstance(getattr(owner, name), mock.Mock)
            self.assertEqual(getattr(owner, name).__module__, owner.__name__)
        # A5 only: the composition is accepted but its gate stays closed.
        _records(self.stack, gate_record=False)
        first = self.run_once()
        self.assertTrue(first.accepted, first.reason)
        self.assertEqual(first.verdict, "pass")
        self.assertEqual(first.sources, {R: "run", D: "run", C: "run"})
        self.assertEqual(first.published, (R, D))
        # A6 added: the reviewed scoped closure empties the REAL gate for the
        # live C_C subject; P_C publishes once its participants are admitted.
        with ExitStack() as a6:
            _records(a6)
            second = self.run_once()
            self.assertTrue(second.accepted, second.reason)
            self.assertEqual(second.sources, {R: "reuse", D: "reuse", C: "run"})
            self.assertEqual(second.published, (C,))
            warm = self.run_once()
            self.assertTrue(warm.accepted, warm.reason)
            self.assertEqual(warm.sources, {R: "reuse", D: "reuse", C: "reuse"})
            self.assertEqual(warm.published, ())
            for participant in (R, D, C):
                self.assertEqual(warm.ledger.measured(participant)["sign"], 0)
        # A6 withdrawn: stored C_C evidence is never reused again.
        withdrawn = self.run_once()
        self.assertTrue(withdrawn.accepted, withdrawn.reason)
        self.assertEqual(withdrawn.sources, {R: "reuse", D: "reuse", C: "run"})
        self.assertEqual(withdrawn.published, ())
        self.assertEqual(approval.REVIEWED_GATE_CLOSURES, ())


if __name__ == "__main__":  # pragma: no cover
    unittest.main()

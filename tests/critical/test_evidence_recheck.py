"""The pure held-byte retained-graph recheck reuses first verification's rules."""

from __future__ import annotations

import hashlib
import unittest
from dataclasses import replace
from unittest import mock

from literate_ai.application import evidence_verification
from literate_ai.application.evidence_resolution import ConfiguredEvidenceResolver
from literate_ai.application.evidence_verification import (
    recheck_retained_evidence_graph,
    verify_retained_evidence_graph,
)
from literate_ai.contracts.blobs import BlobRef
from literate_ai.contracts.identity import canonical_identity
from literate_ai.security.evidence import (
    DSSE_MEDIA_TYPE,
    STATEMENT_MEDIA_TYPE,
    DerivationRun,
    Ed25519EvidenceSigner,
    EvidenceArtifact,
    EvidenceLocator,
    EvidenceRevocations,
    EvidenceRunContext,
    EvidenceSignerRule,
    EvidenceStatement,
    EvidenceTrustError,
    EvidenceTrustPolicy,
    RunEvidenceExpectation,
)
from literate_ai.security.evidence.graph import (
    EvidenceGraphLimits,
    EvidenceRunRequirement,
    EvidenceVerificationState,
)
from literate_ai.security.evidence.retention import (
    CheckedRetainedEvidenceGraph,
    SignedEvidenceRetention,
)
from literate_ai.security.evidence.storage import (
    EvidenceNotFoundError,
    EvidenceReadLimits,
    EvidenceStorageError,
    ResolvedEvidence,
)

_WORKFLOW = canonical_identity("workflow")
_TARGET = canonical_identity("target")
_REPOSITORY = "local:repository"
_STORE = "store"


def _ref(content: bytes, media_type: str = "application/json") -> BlobRef:
    return BlobRef(
        hashlib.sha256(content).hexdigest(), len(content), media_type=media_type
    )


class _Store:
    def __init__(self, contents):
        self.contents = dict(contents)
        self.reads = []

    def get_bytes(self, reference):
        self.reads.append(reference)
        try:
            return self.contents[reference.identity]
        except KeyError:
            raise EvidenceNotFoundError() from None

    def put_bytes(self, content, *, media_type):
        raise AssertionError("read only")


class _Retained:
    """One signed derivation run with complete retention coverage."""

    def __init__(self, *, retained_until=10_000, signer=None, valid_until=100_000):
        self.signer = signer or Ed25519EvidenceSigner(bytes(range(32)))
        self.context = EvidenceRunContext(
            "invocation", _REPOSITORY, "a" * 40, _WORKFLOW, _TARGET, 100, 120
        )
        self.contents = {}
        subject = self.put(b'{"subject":1}')
        journal = self.put(b'{"journal":1}')
        binding = self.put(b'{"binding":1}')
        record = DerivationRun(
            self.context,
            subject,
            (EvidenceArtifact("binding", binding),),
            journal,
            "passed",
        )
        self.envelope = self.put(
            self.signer.sign(
                STATEMENT_MEDIA_TYPE, EvidenceStatement(record).to_bytes()
            ).to_bytes(),
            DSSE_MEDIA_TYPE,
        )
        self.expectation = RunEvidenceExpectation(
            DerivationRun.SCHEMA,
            subject,
            "invocation",
            _REPOSITORY,
            "a" * 40,
            _WORKFLOW,
            _TARGET,
            100,
            120,
            (),
        )
        self.requirements = (
            EvidenceRunRequirement(
                self.envelope,
                self.expectation,
                (),
                tuple(
                    sorted(
                        (
                            ("input/binding", binding),
                            ("journal", journal),
                            ("subject", subject),
                        )
                    )
                ),
            ),
        )
        self.refs = (self.envelope, subject, journal, binding)
        self.claims = tuple(
            SignedEvidenceRetention(
                locator,
                self.signer.sign(
                    STATEMENT_MEDIA_TYPE, EvidenceStatement(locator).to_bytes()
                ).to_bytes(),
            )
            for locator in (
                EvidenceLocator(_STORE, ref, retained_until) for ref in self.refs
            )
        )
        self.policy = self.make_policy(valid_until=valid_until)
        self.revocations = EvidenceRevocations(90, 100_000, (), (), ())

    def make_policy(self, *, valid_until=100_000, **changes):
        values = dict(
            minimum_signatures=1,
            maximum_run_age_seconds=1000,
            maximum_run_duration_seconds=100,
            maximum_clock_skew_seconds=5,
            maximum_revocation_age_seconds=100_000,
            minimum_retention_seconds=100,
        )
        values.update(changes)
        return EvidenceTrustPolicy(
            (
                EvidenceSignerRule(
                    self.signer.public_key,
                    "local:test",
                    (_REPOSITORY,),
                    (_WORKFLOW,),
                    (_TARGET,),
                    tuple(sorted((DerivationRun.SCHEMA, EvidenceLocator.SCHEMA))),
                    (_STORE,),
                    0,
                    valid_until,
                ),
            ),
            **values,
        )

    def put(self, content, media_type="application/json"):
        reference = _ref(content, media_type)
        self.contents[reference.identity] = content
        return reference

    def verify(self, *, now=150):
        store = _Store(self.contents)
        return verify_retained_evidence_graph(
            self.envelope,
            requirements=self.requirements,
            resolver=ConfiguredEvidenceResolver({_STORE: store}),
            retention=self.claims,
            policy=self.policy,
            current_state=lambda: EvidenceVerificationState(now, self.revocations),
        )

    def state(self, now, revocations=None):
        return EvidenceVerificationState(now, revocations or self.revocations)


class RecheckRetainedEvidenceGraphTests(unittest.TestCase):
    def setUp(self):
        self.graph = _Retained()
        self.checked = self.graph.verify()

    def recheck(self, checked=None, **changes):
        arguments = dict(
            requirements=self.graph.requirements,
            policy=self.graph.policy,
            state=self.graph.state(160),
        )
        arguments.update(changes)
        return recheck_retained_evidence_graph(
            self.checked if checked is None else checked, **arguments
        )

    def assertCode(self, code, **changes):
        checked = changes.pop("checked", None)
        with self.assertRaises((EvidenceTrustError, EvidenceStorageError)) as raised:
            self.recheck(checked, **changes)
        self.assertEqual(raised.exception.code, code)

    def test_recheck_returns_the_same_graph_at_the_later_state(self):
        rechecked = self.recheck()
        self.assertIsInstance(rechecked, CheckedRetainedEvidenceGraph)
        self.assertEqual(rechecked.graph.final_state.now, 160)
        self.assertEqual(
            rechecked.graph.initial_state, self.checked.graph.initial_state
        )
        self.assertEqual(rechecked.graph.objects, self.checked.graph.objects)
        self.assertEqual(
            rechecked.graph.plan_identity, self.checked.graph.plan_identity
        )
        self.assertEqual(
            [checked.checked_at for _, checked in rechecked.graph.runs], [160]
        )
        self.assertEqual(
            {
                checked.checked_at
                for item in rechecked.retention
                for _, checked in item.runs
            },
            {160},
        )
        # A recheck of the recheck keeps advancing from the last checked state.
        again = self.recheck(rechecked, state=self.graph.state(170))
        self.assertEqual(again.graph.final_state.now, 170)

    def test_recheck_performs_no_io_and_calls_no_provider(self):
        store = _Store(self.graph.contents)
        with mock.patch.object(
            evidence_verification,
            "EvidenceResolutionSession",
            side_effect=AssertionError,
        ):
            self.recheck()
        self.assertEqual(store.reads, [])

    def test_backward_clock_100_150_140_fails_at_the_final_recheck(self):
        # Started at 100, verified at 150, final check at 140: start <= finish
        # alone would pass; the last-checked-state rule refuses.
        self.assertEqual(self.checked.graph.final_state.now, 150)
        self.assertCode("evidence.graph.state-rollback", state=self.graph.state(140))
        self.recheck(state=self.graph.state(150))

    def test_revocation_issue_time_cannot_roll_back(self):
        older = EvidenceRevocations(80, 100_000, (), (), ())
        self.assertCode(
            "evidence.graph.state-rollback", state=self.graph.state(160, older)
        )

    def test_expiry_and_retention_boundaries_use_the_new_state(self):
        # Run age: finished 120, maximum age 1000.
        self.recheck(state=self.graph.state(1120))
        self.assertCode("evidence.trust.run-stale", state=self.graph.state(1121))
        # Retention: retained_until 10_000 - now must be >= 100.
        graph = _Retained(retained_until=1100)
        checked = graph.verify()
        recheck = dict(requirements=graph.requirements, policy=graph.policy)
        recheck_retained_evidence_graph(checked, state=graph.state(1000), **recheck)
        with self.assertRaises(EvidenceTrustError) as raised:
            recheck_retained_evidence_graph(checked, state=graph.state(1001), **recheck)
        self.assertEqual(raised.exception.code, "evidence.trust.retention-too-short")

    def test_revocations_expiry_and_signer_validity_are_rechecked(self):
        expiring = EvidenceRevocations(150, 200, (), (), ())
        self.recheck(state=self.graph.state(199, expiring))
        self.assertCode(
            "evidence.trust.revocations-stale", state=self.graph.state(200, expiring)
        )
        graph = _Retained(valid_until=300)
        checked = graph.verify()
        recheck = dict(requirements=graph.requirements, policy=graph.policy)
        recheck_retained_evidence_graph(checked, state=graph.state(299), **recheck)
        with self.assertRaises(EvidenceTrustError) as raised:
            recheck_retained_evidence_graph(checked, state=graph.state(300), **recheck)
        self.assertEqual(raised.exception.code, "evidence.trust.signer-threshold-unmet")

    def test_revoked_key_issuer_and_invocation_refuse(self):
        key = self.graph.policy.signers[0].key_identity
        for revocations in (
            EvidenceRevocations(95, 100_000, (key,), (), ()),
            EvidenceRevocations(95, 100_000, (), ("local:test",), ()),
            EvidenceRevocations(95, 100_000, (), (), ("invocation",)),
        ):
            with self.subTest(revocations=revocations):
                with self.assertRaises(EvidenceTrustError):
                    self.recheck(state=self.graph.state(160, revocations))

    def test_run_window_and_qualified_signer_threshold_are_rechecked(self):
        # The signer must cover the run window [started_at, finished_at); a
        # policy changed to start later is refused before any rule runs, and the
        # qualified-signer rule itself is exercised through first verification.
        later = self.graph.make_policy()
        rule = replace(later.signers[0], valid_from=110)
        later = replace(later, signers=(rule,))
        self.assertCode("evidence.graph.recheck-policy-mismatch", policy=later)
        self.graph.policy = later
        with self.assertRaises(EvidenceTrustError) as raised:
            self.graph.verify()
        self.assertEqual(
            raised.exception.code, "evidence.trust.signer-run-window-mismatch"
        )

    def test_policy_change_is_refused_even_when_more_permissive(self):
        self.assertCode(
            "evidence.graph.recheck-policy-mismatch",
            policy=self.graph.make_policy(maximum_run_age_seconds=10**6),
        )

    def test_swapped_requirements_are_refused(self):
        requirement = self.graph.requirements[0]
        other = replace(
            requirement,
            expectation=replace(requirement.expectation, invocation_id="other"),
        )
        self.assertCode("evidence.graph.recheck-plan-mismatch", requirements=(other,))
        widened = replace(
            requirement,
            expectation=replace(requirement.expectation, latest_finish=500),
        )
        self.assertCode("evidence.graph.recheck-plan-mismatch", requirements=(widened,))

    def test_swapped_or_omitted_references_are_refused(self):
        requirement = self.graph.requirements[0]
        artifacts = dict(requirement.artifacts)
        artifacts["input/binding"] = self.graph.put(b'{"binding":2}')
        swapped = replace(requirement, artifacts=tuple(sorted(artifacts.items())))
        self.assertCode("evidence.graph.recheck-plan-mismatch", requirements=(swapped,))
        del artifacts["input/binding"]
        artifacts["input/other"] = self.graph.refs[3]
        renamed = replace(requirement, artifacts=tuple(sorted(artifacts.items())))
        self.assertCode("evidence.graph.recheck-plan-mismatch", requirements=(renamed,))

    def test_omitted_claim_or_object_or_run_is_refused(self):
        checked = self.checked
        fewer = replace(checked, retention=checked.retention[1:])
        self.assertCode("evidence.storage.not-found", checked=fewer)
        graph = replace(checked.graph, objects=checked.graph.objects[1:])
        self.assertCode(
            "evidence.graph.recheck-object-mismatch",
            checked=replace(checked, graph=graph),
        )
        graph = replace(checked.graph, runs=())
        self.assertCode(
            "evidence.graph.recheck-run-mismatch",
            checked=replace(checked, graph=graph),
        )

    def test_tampered_held_bytes_and_locators_are_refused(self):
        checked = self.checked
        item = checked.graph.objects[0]
        forged = object.__new__(ResolvedEvidence)
        object.__setattr__(forged, "reference", item.reference)
        object.__setattr__(forged, "content", b"x" * item.reference.size)
        object.__setattr__(forged, "locator", item.locator)
        graph = replace(checked.graph, objects=(forged, *checked.graph.objects[1:]))
        self.assertCode(
            "evidence.storage.digest-mismatch", checked=replace(checked, graph=graph)
        )
        other = ResolvedEvidence(
            item.reference,
            item.content,
            replace(item.locator, retained_until=item.locator.retained_until + 1),
        )
        graph = replace(checked.graph, objects=(other, *checked.graph.objects[1:]))
        self.assertCode(
            "evidence.graph.recheck-object-mismatch",
            checked=replace(checked, graph=graph),
        )

    def test_claim_signed_by_untrusted_key_is_refused(self):
        stranger = Ed25519EvidenceSigner(bytes(range(1, 33)))
        claim = self.checked.retention[0].claim
        forged = SignedEvidenceRetention(
            claim.locator,
            stranger.sign(
                STATEMENT_MEDIA_TYPE, EvidenceStatement(claim.locator).to_bytes()
            ).to_bytes(),
        )
        retention = (
            replace(self.checked.retention[0], claim=forged),
            *self.checked.retention[1:],
        )
        with self.assertRaises(Exception) as raised:
            self.recheck(replace(self.checked, retention=retention))
        self.assertIn("signature", str(raised.exception))

    def test_original_limits_are_enforced(self):
        tight = EvidenceGraphLimits(maximum_signature_checks=2)
        self.assertCode("evidence.graph.signature-limit", limits=tight)
        reads = EvidenceGraphLimits(reads=EvidenceReadLimits(maximum_objects=3))
        with self.assertRaises((EvidenceTrustError, EvidenceStorageError)):
            self.recheck(limits=reads)

    def test_non_checked_inputs_are_refused(self):
        with self.assertRaises(EvidenceTrustError):
            recheck_retained_evidence_graph(
                object(),
                requirements=self.graph.requirements,
                policy=self.graph.policy,
                state=self.graph.state(160),
            )
        with self.assertRaises(EvidenceTrustError):
            self.recheck(state=160)


if __name__ == "__main__":
    unittest.main()

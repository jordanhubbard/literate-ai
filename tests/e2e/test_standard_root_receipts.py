"""Public root rebuild publication binds the whole accepted Component set."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from literate_ai.adapters.project_initialization import initialize_project
from literate_ai.application.standard_test_receipts import (
    combine_standard_project_test_receipts,
)
from literate_ai.contracts import (
    ProjectTestEvidence,
    ProjectTestReceipt,
    ProjectTestReceiptFinalizedCandidate,
    ProjectTestReceiptPolicy,
    ProjectTestReceiptProvisional,
    ProjectTestSummary,
    RepositoryParentSelection,
    TestedPinBinding,
    TestedPinBindingParticipant,
    VersionedContentRef,
    canonical_identity,
    load_current_standard_lifecycle_policy,
    rebuild_project_authority_identity,
)
from literate_ai.projects import ProjectConfigurationStore
from tests.support import fixtures_test_cli_rebuild as cli_fixture

POLICY = load_current_standard_lifecycle_policy()
BASE = canonical_identity("project-authority")
RUNNER = canonical_identity("standard-runner")
RECEIPT_POLICY = ProjectTestReceiptPolicy(
    POLICY.policy_id,
    POLICY.policy_version,
    RUNNER,
    tuple(sorted(POLICY.required_evidence_kinds)),
    1,
)
# Standard Component labels are application-root paths inside the contained
# framework directory's declared component root.
LABELS = ("litai/components/alpha", "litai/components/beta")
LOCKS = tuple(
    sorted((canonical_identity(label) for label in LABELS), key=lambda i: i.uri)
)


def root_binding(label, *, base=BASE, runner=RUNNER):
    """The root binding a bound producer names for this synthetic root."""
    from literate_ai.application.standard_tested_pin_binding import (
        STANDARD_TESTED_PIN_BINDING_CONSUMER,
        standard_participant_pin_identity,
    )

    lock = canonical_identity(label)
    return TestedPinBinding(
        consumer_contract_identity=STANDARD_TESTED_PIN_BINDING_CONSUMER,
        subject_correspondence="standard-aggregate-receipt",
        tested_subject_identity=canonical_identity((label, "subject")),
        pin_identity=canonical_identity((label, "pin")),
        pin_kind="component",
        pin_coordinate=lock.uri,
        plan_identity=canonical_identity((label, "lifecycle-plan")),
        project_id="fixture",
        project_revision_identity=rebuild_project_authority_identity(base, (lock,)),
        participants=(
            TestedPinBindingParticipant(
                standard_participant_pin_identity(
                    canonical_identity((label, "member")), lock
                ),
                lock,
            ),
        ),
        lifecycle_policy_identity=POLICY.identity,
        receipt_policy_identity=RECEIPT_POLICY.identity,
        runner_identity=runner,
        lifecycle_request_identity=canonical_identity((label, "lifecycle-request")),
        lifecycle_command_identity=canonical_identity((label, "lifecycle-command")),
        artifact_identities=(canonical_identity((label, "artifact")),),
        resolved_sbom_identities=(canonical_identity((label, "sbom")),),
        native_step_coverage="unknown",
    )


def candidate(label, *, base=BASE, runner=RUNNER, bound=False):
    evidence = {
        kind: canonical_identity((label, kind))
        for kind in POLICY.required_evidence_kinds
    }
    evidence["test-runner"] = runner
    if bound:
        evidence["tested-pin-binding"] = root_binding(
            label, base=base, runner=runner
        ).identity
    receipt = ProjectTestReceipt(
        project_id="fixture",
        project_revision_identity=rebuild_project_authority_identity(
            base, (canonical_identity(label),)
        ),
        subject_identity=canonical_identity((label, "subject")),
        suite=VersionedContentRef(
            "test-suite", POLICY.policy_id, POLICY.policy_version, POLICY.identity
        ),
        outcome="passed",
        summary=ProjectTestSummary(3, 3, 0, 0),
        result_identity=canonical_identity((label, "result")),
        evidence=tuple(ProjectTestEvidence(k, v) for k, v in sorted(evidence.items())),
    )
    return ProjectTestReceiptFinalizedCandidate.finalize(
        ProjectTestReceiptProvisional(
            evidence["lifecycle-request"],
            evidence["lifecycle-command"],
            canonical_identity((label, "cache-control")),
            (canonical_identity(label),),
            receipt.identity,
            receipt,
        ),
        source_cache_decision_identity=evidence["source-cache-decision"],
        source_cache_lifecycle_identity=evidence["source-cache-lifecycle"],
    )


def standard_project(root):
    """Initialize a default-layout project bound to the Standard driver."""
    project = root / "project"
    initialize_project(
        project,
        parent_selection=RepositoryParentSelection.root(),
        source_intelligence_provider="none",
        flavor_selectors=("+python", "+bazel", "+macos"),
    )
    manifest_path = ProjectConfigurationStore.manifest_path(project)
    manifest = json.loads(manifest_path.read_text())
    manifest["project_id"] = "fixture"
    manifest["lifecycle_driver"] = {
        "schema": "urn:literate-ai:schema:v2:project-lifecycle-driver",
        "binding": "standard",
        "framework_distribution_identity": canonical_identity(
            {"fixture": "installed-framework"}
        ).to_dict(),
        "policy_identity": canonical_identity({"fixture": "standard-policy"}).to_dict(),
    }
    manifest_path.write_text(json.dumps(manifest))
    return project, manifest_path


def combine(members, *, locks=LOCKS, root_bindings=None):
    return combine_standard_project_test_receipts(
        tuple(members),
        project_id="fixture",
        validated_project_identity=BASE,
        component_lock_identities=locks,
        lifecycle_policy=POLICY,
        receipt_policy=RECEIPT_POLICY,
        **({} if root_bindings is None else {"root_bindings": root_bindings}),
    )


class StandardRootReceiptTests(unittest.TestCase):
    def exercise(self, *, change=None, bound=False):
        """Accepted execution is injected; CLI custody and publication are real."""
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            fixture = cli_fixture.RebuildCliTests()
            project, manifest_path = standard_project(root)
            fixture._clear_component_locks(project)
            for label in reversed(LABELS):
                fixture._add_locked_component(project, label)
            manifest = json.loads(manifest_path.read_text())
            manifest["test_receipt_policy"] = RECEIPT_POLICY.to_dict()
            manifest_path.write_text(json.dumps(manifest))
            binding = Mock(policy=POLICY)
            calls = []
            snapshots = []

            def execute(_project, _binding, args, component, label, **kwargs):
                calls.append(
                    (label, kwargs["update_receipt"], kwargs["write_candidate"])
                )
                snapshot = Mock()
                snapshots.append(snapshot)
                self.assertEqual(getattr(args, "tested_pin_binding", False), bound)
                member = candidate(label, bound=bound)
                if kwargs["observer"] is not None:
                    kwargs["observer"](
                        SimpleNamespace(
                            finalized_receipt=member,
                            tested_pin_binding=root_binding(label) if bound else None,
                        ),
                        None,
                        SimpleNamespace(locked_authority_snapshot=snapshot),
                        None,
                    )
                result = fixture._component_rebuild_result(label, update_receipt=False)
                result["component_lock_identity"] = canonical_identity(label).uri
                result["component_lock_identities"] = [canonical_identity(label).uri]
                return result

            target = root / "candidate.json"
            with (
                patch(
                    "literate_ai.cli.rebuild.resolve_standard_project_lifecycle_driver",
                    return_value=binding,
                ),
                patch(
                    "literate_ai.cli.rebuild._standard_rebuild_one_component",
                    side_effect=execute,
                ),
                patch(
                    "literate_ai.cli.rebuild.validated_project_authority_identity",
                    return_value=BASE,
                ),
                patch(
                    "literate_ai.cli.rebuild.current_project_component_lock_identities",
                    side_effect=[LOCKS, (canonical_identity("changed"),)]
                    if change == "locks"
                    else None,
                    return_value=LOCKS,
                ),
            ):
                status, envelope = cli_fixture.invoke(
                    "rebuild",
                    ".",
                    "--project",
                    str(project),
                    "--allow-host-execution",
                    "--update-receipt",
                    "--candidate-receipt",
                    str(target),
                    *(("--tested-pin-binding",) if bound else ()),
                )
            tracked = project / manifest["test_receipt"]
            if change:
                self.assertNotEqual(status, 0, envelope)
                self.assertEqual(
                    envelope["error"]["code"], "rebuild.standard_lock_set_changed"
                )
                self.assertFalse(target.exists())
                self.assertFalse(tracked.exists())
            else:
                self.assertEqual(status, 0, envelope)
                self.assertEqual(calls, [(label, False, False) for label in LABELS])
                # Rechecked before combine, then inside each publication owner
                # after its last callback: the receipt and the candidate.
                # The bound handoff is one more guarded commit route.
                for snapshot in snapshots:
                    self.assertEqual(
                        snapshot.require_unchanged.call_count, 4 if bound else 3
                    )
                expected = combine(
                    (candidate(label, bound=bound) for label in LABELS),
                    root_bindings=tuple(root_binding(label) for label in LABELS)
                    if bound
                    else None,
                )
                self.assertEqual(
                    "tested-pin-binding"
                    in {item.kind for item in expected.receipt.evidence},
                    bound,
                )
                handoff_path = target.with_name(
                    target.name + ".tested-pin-binding.json"
                )
                if not bound:
                    self.assertFalse(handoff_path.exists())
                    self.assertNotIn("tested_pin_binding_handoff", envelope["result"])
                else:
                    self.read_back_handoff(envelope["result"], handoff_path, expected)
                result = envelope["result"]
                self.assertEqual(
                    result["component_lock_identities"], [i.uri for i in LOCKS]
                )
                self.assertEqual(
                    result["test_summary"], expected.receipt.summary.to_dict()
                )
                self.assertEqual(
                    result["receipt_identity"], expected.receipt_identity.uri
                )
                self.assertEqual(
                    result["finalized_candidate_identity"], expected.identity.uri
                )
                self.assertEqual(
                    result["project_revision_identity"],
                    expected.receipt.project_revision_identity.uri,
                )
                self.assertEqual(
                    [i["specification"] for i in result["components"]], list(LABELS)
                )
                self.assertNotIn("artifact", result)
                self.assertEqual(json.loads(target.read_text()), expected.to_dict())
                self.assertEqual(tracked.read_bytes(), target.read_bytes())
                self.assertTrue(result["receipt_committed"])
            return envelope

    def test_public_candidate_and_committed_receipt_bind_both_components(self):
        self.exercise()

    def read_back_handoff(self, result, path, expected):
        """The public CLI handoff feeds the real chain producer its exact bytes."""
        from literate_ai.application.receipt_evidence_matrix import (
            verify_prepared_receipt_evidence,
        )
        from literate_ai.application.tested_pin_binding_handoff import (
            TestedPinBindingHandoff,
        )
        from tests.support.standard_tested_pin_fixtures import (
            private_signer,
            signed_chain,
            trust_policy,
            verification_state,
        )

        self.assertEqual(result["tested_pin_binding_handoff"], str(path))
        content = path.read_bytes()
        handoff = TestedPinBindingHandoff.from_bytes(content, expected)
        self.assertEqual(handoff.to_bytes(), content)
        self.assertEqual(
            result["tested_pin_binding_identity"], handoff.binding.identity.uri
        )
        self.assertEqual(
            {item.identity for item in handoff.root_candidates},
            {candidate(label, bound=True).identity for label in LABELS},
        )
        self.assertEqual(
            set(handoff.root_bindings), {root_binding(label) for label in LABELS}
        )
        chain = signed_chain(
            expected,
            handoff.binding,
            root_candidates=handoff.root_candidates,
            root_bindings=handoff.root_bindings,
        )
        verify_prepared_receipt_evidence(
            chain,
            policy=trust_policy(private_signer()),
            current_state=lambda: verification_state(),
        )
        stored = {reference.identity: data for reference, data in chain.objects}
        self.assertIn(
            "sha256:" + handoff.binding.identity.digest,
            stored,
        )
        with self.assertRaises(ValueError):
            TestedPinBindingHandoff.from_bytes(
                content.replace(b"}\n", b"} \n"), expected
            )

    def test_tested_pin_binding_flag_names_the_combined_binding(self):
        self.exercise(bound=True)

    def test_tested_pin_binding_requires_a_candidate_handoff_path(self):
        with tempfile.TemporaryDirectory() as temporary:
            project, _ = standard_project(Path(temporary).resolve())
            with (
                patch(
                    "literate_ai.cli.rebuild.resolve_standard_project_lifecycle_driver",
                    return_value=Mock(policy=POLICY),
                ),
                patch(
                    "literate_ai.cli.rebuild._standard_rebuild_one_component"
                ) as execute,
            ):
                status, envelope = cli_fixture.invoke(
                    "rebuild",
                    ".",
                    "--project",
                    str(project),
                    "--allow-host-execution",
                    "--tested-pin-binding",
                )
            execute.assert_not_called()
        self.assertNotEqual(status, 0, envelope)
        self.assertEqual(
            envelope["error"]["code"], "rebuild.tested_pin_binding_candidate_required"
        )

    def test_project_lock_set_and_earlier_snapshot_changes_refuse_publication(self):
        self.exercise(change="locks")

"""Real accepted Standard lifecycle, package plan and receipt inputs for G tests.

The lifecycle is executed by the real Standard service over the diamond lock used by
the package/release contract tests; nothing here signs with a real key.
"""

from __future__ import annotations

import functools
from types import SimpleNamespace

from literate_ai.application.artifact_graph import (
    create_artifact_build_graph,
    create_package_plan,
    realize_manifest,
)
from literate_ai.contracts import (
    ProjectTestEvidence,
    ProjectTestReceipt,
    ProjectTestReceiptFinalizedCandidate,
    ProjectTestReceiptPolicy,
    ProjectTestReceiptProvisional,
    ProjectTestSummary,
    TestedPinBinding,
    TestedPinBindingParticipant,
    VersionedContentRef,
    canonical_identity,
    rebuild_project_authority_identity,
)
from literate_ai.contracts.executable_components.packages import (
    PackagedFile,
    PackageEntrypoint,
    PackageKind,
    PackageResult,
)
from literate_ai.contracts.standard_lifecycle_policy import (
    load_current_standard_lifecycle_policy,
)
from tests.support.fixtures_test_application_generation import execution_plan
from tests.support.fixtures_test_component_execution_planning import _diamond_lock
from tests.support.fixtures_test_component_generation_scheduling import (
    _decision,
    _names,
    _prepared_execution,
)
from tests.support.fixtures_test_standard_project_lifecycle import (
    ContractEvidenceLifecyclePorts,
    _prepared_nodes,
    _service,
)

POLICY = load_current_standard_lifecycle_policy()
RUNNER = canonical_identity("g-standard-runner")
RECEIPT_POLICY = ProjectTestReceiptPolicy(
    POLICY.policy_id,
    POLICY.policy_version,
    RUNNER,
    tuple(sorted(POLICY.required_evidence_kinds)),
    1,
)
VALIDATED = canonical_identity("g-validated-project-authority")
REQUEST = canonical_identity("g-lifecycle-request")
INVOCATION = canonical_identity("g-lifecycle-invocation")
PROJECT_ID = "g-fixture"


@functools.cache
def accepted():
    """Execute the real Standard lifecycle once and derive its package inputs."""

    lock = _diamond_lock()
    execution, requests = _prepared_execution(lock)
    names = _names(lock)
    ports = ContractEvidenceLifecyclePorts(execution, names)
    ports.generation_execution_plan = execution_plan(SimpleNamespace(lock=lock))
    lifecycle = _service(ports).execute(
        execution,
        component_lock=lock,
        invalidation=_decision(execution, names, "money", tuple(names.values())),
        prepared_nodes=_prepared_nodes(execution, requests),
        max_parallelism=2,
    )
    if not lifecycle.successful:
        raise AssertionError("fixture lifecycle must be accepted")
    nodes = {item.component_revision.uri: item for item in lifecycle.node_results}
    manifests = tuple(
        sorted(
            (
                realize_manifest(
                    ports.plans[revision].manifest, nodes[revision].exports
                )
                for revision in ports.plans
            ),
            key=lambda item: item.component_revision.uri,
        )
    )
    root_export = next(
        export
        for manifest in manifests
        for export in manifest.exports
        if manifest.component_revision == execution.root_revision
    )
    graph = create_artifact_build_graph(
        build_system_driver_identity=manifests[0].build_system_driver_identity,
        manifests=manifests,
        link_roots=(root_export.identity,),
    )
    linked = next(
        item
        for item in graph.link_plans
        if item.root_artifact_identity == root_export.identity
    )
    exports = {
        export.identity.uri: export
        for manifest in graph.manifests
        for export in manifest.exports
    }
    destinations = {
        identity.uri: (
            "bin/app"
            if identity == root_export.identity
            else f"lib/{exports[identity.uri].export_id}.bin"
        )
        for identity in linked.ordered_artifact_identities
    }
    package_plan = create_package_plan(
        graph,
        root_component_revision=execution.root_revision,
        component_lock_identity=execution.component_lock_identity,
        target_identity=root_export.target_identity,
        root_artifact_identity=root_export.identity,
        package_kind=PackageKind.RUNTIME_BUNDLE,
        packager_identity=canonical_identity("g-standard-packager"),
        destinations=destinations,
        entrypoints=(
            PackageEntrypoint("app", "application", "bin/app", root_export.identity),
        ),
    )
    files = tuple(
        PackagedFile(
            item.path,
            item.role,
            item.kind,
            item.source_identity,
            item.target_identity,
            item.blob,
            item.path == "bin/app",
        )
        for item in package_plan.inputs
    )
    package_result = PackageResult(
        package_plan_identity=package_plan.identity,
        root_component_revision=package_plan.root_component_revision,
        component_lock_identity=package_plan.component_lock_identity,
        target_identity=package_plan.target_identity,
        artifact_graph_identity=package_plan.artifact_graph_identity,
        package_kind=package_plan.package_kind,
        packager_identity=package_plan.packager_identity,
        files=files,
        artifacts=files,
        entrypoints=package_plan.entrypoints,
        runtime_requirements=package_plan.runtime_requirements,
    )
    return SimpleNamespace(
        lock=lock,
        execution=execution,
        names=names,
        lifecycle=lifecycle,
        graph=graph,
        package_plan=package_plan,
        package_result=package_result,
        revision=rebuild_project_authority_identity(VALIDATED, (lock.identity,)),
    )


def receipt_arguments(fixture, **overrides):
    arguments = dict(
        project_id=PROJECT_ID,
        project_revision_identity=fixture.revision,
        lifecycle_policy=POLICY,
        receipt_policy=RECEIPT_POLICY,
        lifecycle_request_identity=REQUEST,
        lifecycle_invocation_identity=INVOCATION,
        runner_identity=RUNNER,
    )
    arguments.update(overrides)
    return arguments


def finalize(receipt, lock_identity):
    evidence = {item.kind: item.identity for item in receipt.evidence}
    return ProjectTestReceiptFinalizedCandidate.finalize(
        ProjectTestReceiptProvisional(
            evidence["lifecycle-request"],
            evidence["lifecycle-command"],
            canonical_identity(("g-cache-control", lock_identity.uri)),
            (lock_identity,),
            receipt.identity,
            receipt,
        ),
        source_cache_decision_identity=evidence["source-cache-decision"],
        source_cache_lifecycle_identity=evidence["source-cache-lifecycle"],
    )


def synthetic_root(label, *, base=VALIDATED, bound=True, binding_override=None):
    """A root candidate and its binding without executing a lifecycle."""

    lock = canonical_identity(("g-lock", label))
    evidence = {
        kind: canonical_identity((label, kind))
        for kind in POLICY.required_evidence_kinds
    }
    evidence["test-runner"] = RUNNER
    revision = rebuild_project_authority_identity(base, (lock,))
    subject = canonical_identity((label, "subject"))
    member = canonical_identity((label, "member"))
    from literate_ai.application.standard_tested_pin_binding import (
        STANDARD_TESTED_PIN_BINDING_CONSUMER,
        standard_participant_pin_identity,
    )

    participant = TestedPinBindingParticipant(
        standard_participant_pin_identity(member, lock), lock
    )
    binding = TestedPinBinding(
        consumer_contract_identity=STANDARD_TESTED_PIN_BINDING_CONSUMER,
        subject_correspondence="standard-aggregate-receipt",
        tested_subject_identity=subject,
        pin_identity=canonical_identity((label, "pin")),
        pin_kind="component",
        pin_coordinate=lock.uri,
        plan_identity=evidence["lifecycle-plan"],
        project_id=PROJECT_ID,
        project_revision_identity=revision,
        participants=(participant,),
        lifecycle_policy_identity=POLICY.identity,
        receipt_policy_identity=RECEIPT_POLICY.identity,
        runner_identity=RUNNER,
        lifecycle_request_identity=evidence["lifecycle-request"],
        lifecycle_command_identity=evidence["lifecycle-command"],
        artifact_identities=(canonical_identity((label, "artifact")),),
        resolved_sbom_identities=(canonical_identity((label, "sbom")),),
        native_step_coverage="unknown",
    )
    if binding_override is not None:
        binding = binding_override(binding)
    if bound:
        evidence["tested-pin-binding"] = binding.identity
    receipt = ProjectTestReceipt(
        project_id=PROJECT_ID,
        project_revision_identity=revision,
        subject_identity=subject,
        suite=VersionedContentRef(
            "test-suite", POLICY.policy_id, POLICY.policy_version, POLICY.identity
        ),
        outcome="passed",
        summary=ProjectTestSummary(3, 3, 0, 0),
        result_identity=canonical_identity((label, "result")),
        evidence=tuple(ProjectTestEvidence(k, v) for k, v in sorted(evidence.items())),
    )
    return finalize(receipt, lock), binding, lock


__all__ = [
    "INVOCATION",
    "POLICY",
    "PROJECT_ID",
    "RECEIPT_POLICY",
    "REQUEST",
    "RUNNER",
    "VALIDATED",
    "accepted",
    "finalize",
    "receipt_arguments",
    "synthetic_root",
]

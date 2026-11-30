"""Package and release admission of a Standard Component against a signed receipt.

The only accepted input is the ``PreparedCurrentEvidence`` value that the original
current-evidence verification owner returns. Receipt, binding, root receipts and
root bindings are read from that checked graph's authenticated objects; nothing a
caller asserts about them is trusted. Every binding field is then recomputed from
the accepted lifecycle and lock in hand and compared in both directions.

This is a pure check over an already-verified value. Freshness, revocation and
expiry are the caller's duty: it must obtain a new verified value for each use.
"""

from __future__ import annotations

import json
from collections.abc import Iterable

from literate_ai.contracts.identity import ContentIdentity, canonical_json_bytes
from literate_ai.contracts.testing import (
    PROJECT_TEST_RECEIPT_FINALIZED_CANDIDATE_SCHEMA,
    PROJECT_TEST_TESTED_PIN_BINDING_EVIDENCE_KIND,
    TESTED_PIN_BINDING_SCHEMA,
    TESTED_PIN_BINDING_SUBJECT_STANDARD_AGGREGATE,
    ProjectTestReceiptFinalizedCandidate,
    TestedPinBinding,
    require_tested_pin_binding,
)
from literate_ai.security.evidence.retention import CheckedRetainedEvidenceGraph

from .current_evidence import PreparedCurrentEvidence
from .standard_project_lifecycle import StandardProjectLifecycleResult
from .standard_test_receipts import standard_accepted_roots_identity
from .standard_tested_pin_binding import (
    STANDARD_TESTED_PIN_BINDING_CONSUMER,
    StandardTestedPinBindingError,
    combined_standard_tested_pin_binding,
    standard_lifecycle_artifact_identities,
    standard_lifecycle_resolved_sbom_identities,
    standard_participant_pin_identity,
)

_BINDING = PROJECT_TEST_TESTED_PIN_BINDING_EVIDENCE_KIND
_AGGREGATE = TESTED_PIN_BINDING_SUBJECT_STANDARD_AGGREGATE


def _error(code: str, message: str) -> None:
    raise StandardTestedPinBindingError(code, message)


def _objects(prepared: PreparedCurrentEvidence) -> dict[str, bytes]:
    if type(prepared) is not PreparedCurrentEvidence or (
        type(prepared.verification) is not CheckedRetainedEvidenceGraph
    ):
        _error(
            "standard_admission.unverified",
            "admission requires the current-evidence verification owner's result",
        )
    graph = prepared.verification.graph
    if graph.root != prepared.current.matrix:
        _error("standard_admission.unverified", "checked graph is another root")
    return {item.reference.identity: item.content for item in graph.objects}


def _documents(objects: dict[str, bytes], schema: str) -> list[tuple[str, dict]]:
    found = []
    for identity, content in objects.items():
        if not content.startswith(b"{") or schema.encode() not in content:
            continue
        try:
            value = json.loads(content)
        except (ValueError, UnicodeError, RecursionError):
            continue
        if isinstance(value, dict) and value.get("schema") == schema:
            found.append((identity, value))
    return found


def _binding_named(
    objects: dict[str, bytes], identity: ContentIdentity | None
) -> TestedPinBinding:
    if identity is None:
        _error(
            "standard_admission.binding_missing",
            "the signed receipt names no tested-pin binding",
        )
    content = objects.get(identity.uri)
    if content is None:
        _error(
            "standard_admission.binding_missing",
            "the named tested-pin binding is not in the authenticated graph",
        )
    binding = TestedPinBinding.from_dict(json.loads(content))
    if binding.identity != identity or content != canonical_json_bytes(
        binding.to_dict()
    ):
        _error(
            "standard_admission.binding_mismatch",
            "authenticated binding bytes are not the named canonical binding",
        )
    return binding


def _named(candidate: ProjectTestReceiptFinalizedCandidate) -> ContentIdentity | None:
    return {item.kind: item.identity for item in candidate.receipt.evidence}.get(
        _BINDING
    )


def _require(receipt, binding, aggregate) -> None:
    if binding.consumer_contract_identity != STANDARD_TESTED_PIN_BINDING_CONSUMER:
        _error(
            "standard_admission.consumer_mismatch",
            "binding names another consumer contract",
        )
    try:
        require_tested_pin_binding(
            receipt,
            binding,
            subject_correspondence=_AGGREGATE,
            aggregate_receipt_identity=aggregate,
        )
    except ValueError as exc:
        raise StandardTestedPinBindingError(
            "standard_admission.binding_mismatch", str(exc)
        ) from exc


def require_standard_tested_pin_membership(
    prepared: PreparedCurrentEvidence,
    *,
    project_id: str,
    lifecycle: StandardProjectLifecycleResult,
    component_lock_identity: ContentIdentity,
    artifact_identities: Iterable[ContentIdentity],
    resolved_sbom_identities: Iterable[ContentIdentity],
) -> TestedPinBinding:
    """Admit one accepted Component only if the signed receipt binds it exactly.

    Returns the authenticated root binding that covers this Component. Any missing,
    extra, substituted or foreign member, root, binding or project refuses.
    """

    objects = _objects(prepared)
    if not isinstance(lifecycle, StandardProjectLifecycleResult):
        raise TypeError("lifecycle must be a StandardProjectLifecycleResult")
    if not lifecycle.successful or lifecycle.aggregate_receipt is None:
        _error("standard_admission.lifecycle_not_accepted", "lifecycle not accepted")
    receipt_bytes = objects.get(prepared.current.receipt.identity)
    if receipt_bytes is None:
        _error("standard_admission.unverified", "signed receipt bytes are absent")
    candidate = ProjectTestReceiptFinalizedCandidate.from_dict(
        json.loads(receipt_bytes)
    )
    if receipt_bytes != canonical_json_bytes(candidate.to_dict()) + b"\n":
        _error("standard_admission.unverified", "signed receipt is not canonical")
    receipt = candidate.receipt
    if receipt.project_id != project_id:
        _error(
            "standard_admission.project_mismatch",
            "signed receipt identifies another project",
        )
    locks = candidate.component_lock_identities
    if component_lock_identity not in locks:
        _error(
            "standard_admission.not_member",
            "Component lock is not a member of the signed receipt",
        )
    binding = _binding_named(objects, _named(candidate))
    roots = [
        ProjectTestReceiptFinalizedCandidate.from_dict(value)
        for identity, value in _documents(
            objects, PROJECT_TEST_RECEIPT_FINALIZED_CANDIDATE_SCHEMA
        )
        if identity != prepared.current.receipt.identity
    ]
    bindings = {
        identity for identity, _ in _documents(objects, TESTED_PIN_BINDING_SCHEMA)
    }
    expected_aggregate = lifecycle.aggregate_receipt.identity
    if len(locks) == 1:
        if roots or bindings != {binding.identity.uri}:
            _error(
                "standard_admission.roots_mismatch",
                "a single-root receipt carries foreign roots or bindings",
            )
        _require(receipt, binding, expected_aggregate)
        root_binding = binding
    else:
        root_locks = []
        for root in roots:
            if len(root.component_lock_identities) != 1:
                _error("standard_admission.roots_mismatch", "root binds several locks")
            root_locks.append(root.component_lock_identities[0])
        if len(root_locks) != len(locks) or set(root_locks) != set(locks):
            _error(
                "standard_admission.roots_mismatch",
                "authenticated roots are not exactly the signed lock set",
            )
        aggregate = standard_accepted_roots_identity(roots)
        _require(receipt, binding, aggregate)
        root_bindings = []
        for root in roots:
            root_binding_value = _binding_named(objects, _named(root))
            _require(root.receipt, root_binding_value, root.receipt.subject_identity)
            root_bindings.append((root, root_binding_value))
        if bindings != {binding.identity.uri} | {
            item.identity.uri for _, item in root_bindings
        }:
            _error(
                "standard_admission.roots_mismatch",
                "authenticated graph carries an extra or missing binding",
            )
        evidence = {item.kind: item.identity for item in receipt.evidence}
        ordered = tuple(item for _, item in root_bindings)
        recomputed = combined_standard_tested_pin_binding(
            ordered,
            tested_subject_identity=aggregate,
            project_id=receipt.project_id,
            project_revision_identity=receipt.project_revision_identity,
            plan_identity=evidence["lifecycle-plan"],
            lifecycle_request_identity=evidence["lifecycle-request"],
            lifecycle_command_identity=evidence["lifecycle-command"],
            runner_identity=binding.runner_identity,
            lifecycle_policy_identity=binding.lifecycle_policy_identity,
            receipt_policy_identity=binding.receipt_policy_identity,
        )
        if recomputed != binding:
            _error(
                "standard_admission.binding_mismatch",
                "combined binding is not the union of the authenticated roots",
            )
        matches = [
            (root, item)
            for root, item in root_bindings
            if root.component_lock_identities == (component_lock_identity,)
        ]
        if len(matches) != 1:
            _error("standard_admission.not_member", "no unique root for this lock")
        root, root_binding = matches[0]
        if root.receipt.subject_identity != expected_aggregate:
            _error(
                "standard_admission.aggregate_mismatch",
                "root receipt does not test this accepted lifecycle",
            )
    expected_participants = {
        (
            standard_participant_pin_identity(
                node.component_revision, component_lock_identity
            ),
            component_lock_identity,
        )
        for node in lifecycle.node_results
    }
    if (
        root_binding.tested_subject_identity != expected_aggregate
        or root_binding.plan_identity != lifecycle.execution_plan_identity
        or {(p.pin_identity, p.lock_identity) for p in root_binding.participants}
        != expected_participants
        or root_binding.artifact_identities
        != standard_lifecycle_artifact_identities(lifecycle)
        or root_binding.resolved_sbom_identities
        != standard_lifecycle_resolved_sbom_identities(lifecycle)
    ):
        _error(
            "standard_admission.not_member",
            "signed binding does not cover exactly this accepted lifecycle",
        )
    artifacts = set(artifact_identities)
    sboms = set(resolved_sbom_identities)
    if not artifacts or not artifacts <= set(root_binding.artifact_identities):
        _error(
            "standard_admission.not_member",
            "observed artifacts are not members of the signed binding",
        )
    if not sboms or not sboms <= set(root_binding.resolved_sbom_identities):
        _error(
            "standard_admission.not_member",
            "observed SBOM is not a member of the signed binding",
        )
    return root_binding


__all__ = ["require_standard_tested_pin_membership"]

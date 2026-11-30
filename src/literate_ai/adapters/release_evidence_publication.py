"""Operable release evidence: trust provisioning, separate store, publication.

The reviewed acyclic order (design G5/G6 A.5):

1. the signing job produces a self-verified signed matrix;
2. every immutable object goes to a **separate** evidence store (the HTTPS CAS
   protocol of :class:`HttpsEvidenceStore`), each PUT read back;
3. **readback 1**: a fresh read-only client re-reads every object and checks it
   against its signed reference before anything points at it;
4. the release policy binding is completed with the reviewed trust policy, the
   revocations and the plan, and the current map is installed through the normal
   publication owner;
5. **readback 2** (verify-published) re-verifies the installed map against the
   same store, and **readback 3** runs the release gate's own fresh
   authentication (:class:`ReleaseSignedReceiptAuthority`) from the release
   policy alone.

Provisioning writes only files under one project-relative evidence directory and
the release policy's ``authenticated_receipt`` binding. Nothing here creates a
key: the signer's public key is an input. Running any of it against a real project
is an activation step that needs its own source and configuration review.
"""

from __future__ import annotations

import json
import time
from collections.abc import Callable, Sequence
from pathlib import Path

from literate_ai.application.current_evidence import (
    prepare_current_evidence,
    retain_prepared_current_evidence,
    verify_current_evidence,
)
from literate_ai.application.evidence_resolution import ConfiguredEvidenceResolver
from literate_ai.application.receipt_evidence_matrix import (
    PreparedReceiptEvidence,
    receipt_evidence_target,
    receipt_evidence_workflow,
    retain_prepared_receipt_evidence,
)
from literate_ai.contracts import canonical_json_bytes
from literate_ai.projects import load_project
from literate_ai.security.evidence import EvidenceSignerRule, EvidenceTrustPolicy
from literate_ai.security.evidence.graph import EvidenceVerificationState
from literate_ai.security.evidence.records import PREDICATE_TYPES
from literate_ai.security.evidence.storage import verify_evidence_bytes
from literate_ai.security.evidence.trust import EvidenceRevocations

from .evidence_storage import FileSystemEvidenceStore, HttpsEvidenceStore
from .project_validation import validated_project_authority_identity
from .release_evidence import (
    ReleaseSignedReceiptAuthority,
    validate_release_evidence_policy,
)

EVIDENCE_DIRECTORY = "_build/release-evidence"


def receipt_trust_policy(
    *,
    public_key,
    issuer: str,
    repository: str,
    cells: Sequence[str],
    store_id: str,
    valid_from: int,
    valid_until: int,
    maximum_run_age_seconds: int,
    maximum_run_duration_seconds: int,
    maximum_clock_skew_seconds: int,
    maximum_revocation_age_seconds: int,
    minimum_retention_seconds: int,
) -> EvidenceTrustPolicy:
    """The reviewed trust policy for one receipt-evidence signer.

    The signer may sign only the derive run, the matrix and the named cells of
    this repository's CI workflow, into ``store_id``.
    """

    targets = [
        receipt_evidence_target("derive", "derive"),
        receipt_evidence_target("matrix", "matrix"),
        *(receipt_evidence_target("cell", name) for name in cells),
    ]
    return EvidenceTrustPolicy(
        (
            EvidenceSignerRule(
                public_key,
                issuer,
                (repository,),
                (receipt_evidence_workflow(repository),),
                tuple(sorted(targets, key=lambda item: item.uri)),
                tuple(sorted(PREDICATE_TYPES)),
                (store_id,),
                valid_from,
                valid_until,
            ),
        ),
        1,
        maximum_run_age_seconds,
        maximum_run_duration_seconds,
        maximum_clock_skew_seconds,
        maximum_revocation_age_seconds,
        minimum_retention_seconds,
    )


def _write(path: Path, document) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(canonical_json_bytes(document.to_dict()) + b"\n")


def _release_policy_path(root: Path) -> Path:
    from literate_ai.project_releases import _release_policy_path

    return _release_policy_path(root)


def provision_release_evidence(
    root: Path,
    *,
    policy: EvidenceTrustPolicy,
    revocations: EvidenceRevocations,
    store_id: str,
    store_url: str,
) -> dict:
    """Write the reviewed trust policy and revocations; return the store binding.

    The binding is completed with the plan at publication (the plan exists only
    once the matrix is signed).
    """

    root = Path(root)
    HttpsEvidenceStore(store_url)
    directory = root / EVIDENCE_DIRECTORY
    _write(directory / "policy.json", policy)
    _write(directory / "revocations.json", revocations)
    return {
        "policy_path": f"{EVIDENCE_DIRECTORY}/policy.json",
        "policy_identity": policy.identity.uri,
        "revocations_path": f"{EVIDENCE_DIRECTORY}/revocations.json",
        "bundle_store": f"{EVIDENCE_DIRECTORY}/bundle",
        "stores": [{"id": store_id, "kind": "https", "location": store_url}],
    }


def _bind_release_policy(root: Path, binding: dict) -> None:
    path = _release_policy_path(root)
    value = json.loads(path.read_text(encoding="utf-8"))
    value["authenticated_receipt"] = validate_release_evidence_policy(binding)
    path.write_text(json.dumps(value, indent=2) + "\n", encoding="utf-8")


def publish_release_evidence(
    root: Path,
    prepared: PreparedReceiptEvidence,
    *,
    provisioned: dict,
    bearer_token: str,
    tls_context=None,
    clock: Callable[[], float] = time.time,
) -> dict:
    """Store, read back, bind, install and twice re-verify one signed matrix."""

    root = Path(root)
    (store,) = provisioned["stores"]
    store_id, store_url = store["id"], store["location"]
    # 2. The separate store: every object PUT and read back by the writer.
    writer = HttpsEvidenceStore(
        store_url, writable=True, bearer_token=bearer_token, tls_context=tls_context
    )
    retain_prepared_receipt_evidence(prepared, writer)
    # 3. Readback 1: a fresh read-only client, before anything points at it.
    reader = HttpsEvidenceStore(store_url, tls_context=tls_context)
    for reference, content in prepared.objects:
        if verify_evidence_bytes(reference, reader.get_bytes(reference)) != content:
            raise ValueError("release evidence readback differs")
    # 4. Bind the plan and install the current map through the publication owner.
    directory = root / EVIDENCE_DIRECTORY
    _write(directory / "plan.json", prepared.plan)
    binding = {
        "plan_path": f"{EVIDENCE_DIRECTORY}/plan.json",
        "plan_identity": prepared.plan.identity.uri,
        **provisioned,
    }
    _bind_release_policy(root, binding)
    policy = EvidenceTrustPolicy.from_dict(
        json.loads((root / binding["policy_path"]).read_text(encoding="utf-8"))
    )
    revocations = EvidenceRevocations.from_dict(
        json.loads((root / binding["revocations_path"]).read_text(encoding="utf-8"))
    )
    project = load_project(root)

    def state():
        return EvidenceVerificationState(int(clock()), revocations)

    def authority():
        return validated_project_authority_identity(
            root, synchronize_source_intelligence=False
        )

    from .current_evidence import publish_current_evidence

    resolver = ConfiguredEvidenceResolver({store_id: reader})
    current = prepare_current_evidence(
        project,
        plan=prepared.plan,
        policy=policy,
        resolver=resolver,
        retention=prepared.retention,
        current_state=state,
        project_authority=authority,
    )
    bundle = FileSystemEvidenceStore(root / binding["bundle_store"], writable=True)
    retain_prepared_current_evidence(current, bundle)
    publish_current_evidence(
        project,
        current.current,
        plan=prepared.plan,
        policy=policy,
        resolver=resolver,
        bundle_store=bundle,
        current_state=state,
        project_authority=authority,
        current_policy=lambda: policy,
    )
    # 5. Readback 2 (verify-published) and readback 3 (the release gate's own
    # fresh authentication from the release policy alone).
    verify_current_evidence(
        load_project(root),
        current.current,
        plan=prepared.plan,
        policy=policy,
        resolver=ConfiguredEvidenceResolver(
            {store_id: HttpsEvidenceStore(store_url, tls_context=tls_context)}
        ),
        bundle_store=FileSystemEvidenceStore(root / binding["bundle_store"]),
        current_state=state,
        project_authority=authority,
    )
    _, gate = ReleaseSignedReceiptAuthority.from_release_policy(root).require_current()
    if gate.current != current.current:
        raise ValueError("the release gate authenticated another current map")
    return {
        "schema": "literate-ai/release-evidence-publication@1",
        "store": store_url,
        "objects": len(prepared.objects),
        "plan_identity": prepared.plan.identity.uri,
        "current_identity": current.current.identity.uri,
    }


__all__ = [
    "EVIDENCE_DIRECTORY",
    "provision_release_evidence",
    "publish_release_evidence",
    "receipt_trust_policy",
]

"""Operable release evidence: trust provisioning, separate store, publication.

The acyclic exact-head sequence (G5/G6 A.5, ``tag-evidence`` mode):

0. **Reviewed configuration, committed before the release commit.** The trust
   policy (one signer public key, this repository's CI workflow, the release
   platforms' cells, one store id) is a tracked file. The release policy's
   ``authenticated_receipt`` binding holds only stable fields: mode, repository,
   tag prefix, evidence-release prefix, policy path and identity, revocations
   release. Nothing per release is tracked, so publishing evidence never edits
   the qualified head.
1. The release plan and prepare commit fix the qualified head; its CI run
   produces and signs the matrix for exactly that revision. (The raw E4 gate
   runner ``make release-check`` is part of that evidence; it is distinct from
   the CLI ``litai release check`` below.)
2. **Separate store.** Every immutable object becomes a content-addressed asset of
   the dedicated prerelease ``<release_prefix><tag_prefix><version>`` (for example
   ``evidence-v1.4.0``), named from the reviewed version before the release tag
   exists, each upload read back.
3. **Readback 1.** A fresh read-only client re-reads every object.
4. The current map is prepared against that store, its bundle retained there, and
   this head's plan and current map are published as ``plan-<head>.json`` and
   ``current-<head>.json``.
5. **Readback 2** (verify-published) re-verifies the map from the store, and
   **readback 3** runs the release gate's own authentication from the tracked
   binding alone, which requires a clean checkout (no tracked or untracked
   authored change) and evidence naming exactly that HEAD and project authority.
6. ``litai release check`` authenticates the same evidence with every other gate;
   only then does the unchanged release owner (``litai release publish``) create
   the release tag, and its post-publication checks read the same store.

Nothing here creates a key or touches settings; running it is an activation step
that needs its own review.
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
from literate_ai.security.evidence.records import PREDICATE_TYPES
from literate_ai.security.evidence.storage import verify_evidence_bytes
from literate_ai.security.evidence.trust import EvidenceRevocations

from .project_validation import validated_project_authority_identity
from .release_evidence import (
    TAG_EVIDENCE,
    ReleaseSignedReceiptAuthority,
    evidence_release,
    exact_clean_head,
    live_revocation_state,
    validate_release_evidence_policy,
)

POLICY_PATH = "release-evidence/policy.json"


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


def provision_release_evidence(
    root: Path,
    *,
    policy: EvidenceTrustPolicy,
    repository: str,
    tag_prefix: str = "v",
    release_prefix: str = "evidence-",
    revocations_release: str = "evidence-revocations",
) -> dict:
    """Write the reviewed trust policy and return the stable tracked binding.

    The caller commits both (the policy file and the binding in the release
    policy) as reviewed configuration before the release commit; nothing here
    edits the release policy.
    """

    root = Path(root)
    path = root / POLICY_PATH
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(canonical_json_bytes(policy.to_dict()) + b"\n")
    return validate_release_evidence_policy(
        {
            "mode": TAG_EVIDENCE,
            "repository": repository,
            "tag_prefix": tag_prefix,
            "release_prefix": release_prefix,
            "policy_path": POLICY_PATH,
            "policy_identity": policy.identity.uri,
            "revocations_release": revocations_release,
        }
    )


def _default_store(repository, release, *, token=None, target=None):
    from .github_release_evidence_store import GitHubReleaseEvidenceStore

    return GitHubReleaseEvidenceStore(
        repository,
        release,
        token=token,
        writable=token is not None,
        target_commitish=target,
    )


def publish_revocations(
    binding: dict,
    revocations: EvidenceRevocations,
    *,
    token: str,
    head: str,
    store: Callable = _default_store,
) -> int:
    """Publish the owner's next revocations version; return its number.

    Versions are immutable and append-only: the next version must be issued
    later than the current one and keep every revocation it holds. Readers take
    the newest complete version (``current_revocations``); an interrupted upload
    leaves the previous version current. The token is only this repository's
    release-asset write; no evidence key signs revocations.
    """

    from literate_ai.security.evidence import EvidenceNotFoundError

    from .github_release_evidence_store import current_revocations

    writer = store(
        binding["repository"], binding["revocations_release"], token=token, target=head
    )
    try:
        current, version, _ = current_revocations(
            store(binding["repository"], binding["revocations_release"])
        )
    except (EvidenceNotFoundError, ValueError) as exc:
        if store(
            binding["repository"], binding["revocations_release"]
        ).revocation_versions():
            raise ValueError("the published revocations chain is invalid") from exc
        current, version = None, 0
    if current is not None and (
        revocations.issued_at <= current.issued_at
        or not set(current.key_identities) <= set(revocations.key_identities)
        or not set(current.issuers) <= set(revocations.issuers)
        or not set(current.invocation_ids) <= set(revocations.invocation_ids)
    ):
        raise ValueError("revocations may only advance and never drop an entry")
    writer.put_named(
        f"revocations-{version + 1}.json",
        canonical_json_bytes(revocations.to_dict()) + b"\n",
    )
    return version + 1


def publish_release_evidence(
    root: Path,
    prepared: PreparedReceiptEvidence,
    *,
    token: str,
    store: Callable = _default_store,
    clock: Callable[[], float] = time.time,
) -> dict:
    """Store, read back, publish and twice re-verify one exact-head matrix."""

    root = Path(root)
    from literate_ai.project_releases import load_release_policy

    _, release_policy = load_release_policy(root)
    binding = release_policy.authenticated_receipt
    if binding is None or binding.get("mode") != TAG_EVIDENCE:
        raise ValueError("the release policy binds no tag-evidence store")
    project = load_project(root)
    head = exact_clean_head(project.root)
    repository = binding["repository"]
    plan = prepared.plan

    def authority():
        return validated_project_authority_identity(
            root, synchronize_source_intelligence=False
        )

    # The signed matrix must be exactly this head's: revision, repository and
    # project authority. Nothing is relabelled.
    for requirement in plan.requirements:
        if (
            requirement.expectation.revision != head
            or requirement.expectation.repository != f"https://github.com/{repository}"
        ):
            raise ValueError("the signed matrix is not this exact head's")
    if plan.project_authority != authority():
        raise ValueError("the signed matrix names another project authority")
    release = evidence_release(root, binding)
    # 2. The separate store, put with readback.
    writer = store(repository, release, token=token, target=head)
    retain_prepared_receipt_evidence(prepared, writer)
    # 3. Readback 1 by a fresh read-only client.
    reader = store(repository, release)
    for reference, content in prepared.objects:
        if verify_evidence_bytes(reference, reader.get_bytes(reference)) != content:
            raise ValueError("release evidence readback differs")
    # 4. Prepare and publish the current map in the same store.
    policy = EvidenceTrustPolicy.from_dict(
        json.loads((root / binding["policy_path"]).read_text(encoding="utf-8"))
    )
    if policy.identity.uri != binding["policy_identity"]:
        raise ValueError("the tracked trust policy changed")
    state = live_revocation_state(
        lambda: store(repository, binding["revocations_release"]), clock
    )

    store_ids = {item for rule in policy.signers for item in rule.store_ids}
    resolver = ConfiguredEvidenceResolver({item: reader for item in store_ids})
    current = prepare_current_evidence(
        project,
        plan=plan,
        policy=policy,
        resolver=resolver,
        retention=prepared.retention,
        current_state=state,
        project_authority=authority,
    )
    retain_prepared_current_evidence(current, writer)
    writer.put_named(f"plan-{head}.json", canonical_json_bytes(plan.to_dict()) + b"\n")
    writer.put_named(
        f"current-{head}.json", canonical_json_bytes(current.current.to_dict()) + b"\n"
    )
    # 5. Readback 2 (verify-published) and readback 3 (the gate's own path).
    fresh = store(repository, release)
    verify_current_evidence(
        load_project(root),
        current.current,
        plan=plan,
        policy=policy,
        resolver=ConfiguredEvidenceResolver({item: fresh for item in store_ids}),
        bundle_store=fresh,
        current_state=state,
        project_authority=authority,
    )
    state.require_unchanged()
    _, gate = ReleaseSignedReceiptAuthority.from_release_policy(root).require_current()
    if gate.current != current.current:
        raise ValueError("the release gate authenticated another current map")
    return {
        "schema": "literate-ai/release-evidence-publication@1",
        "repository": repository,
        "release": release,
        "head": head,
        "objects": len(prepared.objects),
        "plan_identity": plan.identity.uri,
        "current_identity": current.current.identity.uri,
    }


__all__ = [
    "POLICY_PATH",
    "provision_release_evidence",
    "publish_release_evidence",
    "publish_revocations",
    "receipt_trust_policy",
]

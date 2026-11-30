"""Package and release admission through the original signed-receipt owner.

The project, current map, plan, trust policy, revocations and evidence store are
real files verified by ``ReleaseSignedReceiptAuthority``; the key is a private test
key. Nothing here configures a real release policy or trust root.
"""

from __future__ import annotations

import copy
import json
import tempfile
import unittest
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path
from unittest.mock import Mock, patch

from literate_ai.adapters import release_evidence
from literate_ai.adapters.current_evidence import publish_current_evidence
from literate_ai.adapters.evidence_storage import FileSystemEvidenceStore
from literate_ai.adapters.packaging import DirectoryPackageAdapter
from literate_ai.adapters.project_validation import validated_project_authority_identity
from literate_ai.adapters.release_evidence import ReleaseSignedReceiptAuthority
from literate_ai.application.current_evidence import (
    PreparedCurrentEvidence,
    prepare_current_evidence,
    retain_prepared_current_evidence,
)
from literate_ai.application.evidence_resolution import ConfiguredEvidenceResolver
from literate_ai.application.release_artifacts import (
    standard_release_evidence_identities,
    standard_release_evidence_manifest_bytes,
)
from literate_ai.application.standard_test_receipts import (
    combine_standard_project_test_receipts,
    project_standard_project_test_receipt,
    standard_project_test_receipt_binding,
)
from literate_ai.application.standard_tested_pin_admission import (
    require_standard_tested_pin_membership,
)
from literate_ai.application.standard_tested_pin_binding import (
    StandardTestedPinBindingError,
    combined_standard_tested_pin_binding,
    standard_lifecycle_artifact_identities,
    standard_lifecycle_resolved_sbom_identities,
)
from literate_ai.contracts import (
    ProjectTestEvidence,
    canonical_identity,
    canonical_json_bytes,
    rebuild_project_authority_identity,
)
from literate_ai.contracts.executable_components.packages import PackageKind
from literate_ai.projects import ProjectConfigurationStore, load_project
from literate_ai.publication import (
    FilesystemPublicationTarget,
    PublicationPolicy,
    PublicationService,
    StandardProjectReleaseService,
)
from literate_ai.publication.standard_project import StandardProjectReleaseError
from literate_ai.security import SecurityProfile
from literate_ai.security.evidence.retention import CheckedRetainedEvidenceGraph
from literate_ai.storage import AppendOnlyEventStore, FileSystemCAS
from tests.support.fixtures_test_package_release_contracts import (
    _blob,
    _release_declaration,
    _source_bundle,
)
from tests.support.fixtures_test_project_cli import (
    refresh_authority_review,
)
from tests.support.fixtures_test_project_test_receipt_cli import invoke
from tests.support.standard_tested_pin_fixtures import (
    NOW,
    POLICY,
    PROJECT_ID,
    RECEIPT_POLICY,
    STORE_ID,
    accepted,
    finalize,
    private_signer,
    receipt_arguments,
    signed_chain,
    synthetic_root,
    trust_policy,
    verification_state,
)

EVIDENCE = "_build/g-evidence"


def _write(path: Path, value) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(canonical_json_bytes(value.to_dict()) + b"\n")


def _combined(combined, members):
    from literate_ai.application.standard_test_receipts import (
        standard_accepted_roots_identity,
    )

    receipt = combined.receipt
    evidence = {item.kind: item.identity for item in receipt.evidence}
    return combined_standard_tested_pin_binding(
        tuple(item[1] for item in members),
        tested_subject_identity=standard_accepted_roots_identity(
            item[0] for item in members
        ),
        project_id=receipt.project_id,
        project_revision_identity=receipt.project_revision_identity,
        plan_identity=evidence["lifecycle-plan"],
        lifecycle_request_identity=evidence["lifecycle-request"],
        lifecycle_command_identity=evidence["lifecycle-command"],
        runner_identity=RECEIPT_POLICY.runner_identity,
        lifecycle_policy_identity=POLICY.identity,
        receipt_policy_identity=RECEIPT_POLICY.identity,
    )


class _Staging:
    def __init__(self, objects):
        self.objects = {reference.identity: content for reference, content in objects}

    def get_bytes(self, reference):
        return self.objects[reference.identity]


class _SignedStandardProject(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temporary = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.temporary.cleanup)
        cls.root = Path(cls.temporary.name).resolve() / "project"
        status, result = invoke(
            "init", str(cls.root), "--flavor", "python", "--flavor", "bazel"
        )
        if status:
            raise AssertionError(result)
        manifest_path = ProjectConfigurationStore.manifest_path(cls.root)
        manifest = json.loads(manifest_path.read_text())
        manifest["test_receipt_policy"] = RECEIPT_POLICY.to_dict()
        manifest["project_id"] = PROJECT_ID
        manifest["lifecycle_driver"] = {
            "schema": "urn:literate-ai:schema:v2:project-lifecycle-driver",
            "binding": "standard",
            "framework_distribution_identity": canonical_identity(
                {"fixture": "g-installed-framework"}
            ).to_dict(),
            "policy_identity": POLICY.identity.to_dict(),
        }
        manifest_path.write_text(json.dumps(manifest, indent=2) + "\n")
        refresh_authority_review(cls.root)
        cls.project_id = PROJECT_ID
        cls.write_release_policy(
            {
                "plan_path": f"{EVIDENCE}/plan.json",
                "plan_identity": "sha256:" + "a" * 64,
                "policy_path": f"{EVIDENCE}/policy.json",
                "policy_identity": "sha256:" + "a" * 64,
                "revocations_path": f"{EVIDENCE}/revocations.json",
                "bundle_store": f"{EVIDENCE}/bundle",
                "stores": [
                    {
                        "id": STORE_ID,
                        "kind": "filesystem",
                        "location": f"{EVIDENCE}/store",
                    }
                ],
            }
        )
        cls.fixture = accepted()
        cls.authority = validated_project_authority_identity(
            cls.root, synchronize_source_intelligence=False
        )
        lock = cls.fixture.lock.identity
        arguments = receipt_arguments(
            cls.fixture,
            project_id=cls.project_id,
            project_revision_identity=rebuild_project_authority_identity(
                cls.authority, (lock,)
            ),
        )
        receipt = project_standard_project_test_receipt(
            cls.fixture.lifecycle, **arguments, tested_pin_binding_lock=lock
        )
        cls.binding = standard_project_test_receipt_binding(
            cls.fixture.lifecycle, **arguments, tested_pin_binding_lock=lock
        )
        cls.candidate = finalize(receipt, lock)
        cls.signer = private_signer()
        cls.policy = trust_policy(cls.signer)
        cls.install(
            signed_chain(cls.candidate, cls.binding, project_authority=cls.authority)
        )
        if (
            validated_project_authority_identity(
                cls.root, synchronize_source_intelligence=False
            )
            != cls.authority
        ):
            raise AssertionError("evidence files must stay outside project authority")

    @classmethod
    def install(cls, prepared):
        directory = cls.root / EVIDENCE
        store = FileSystemEvidenceStore(directory / "store", writable=True)
        for reference, content in prepared.objects:
            store.put_bytes(content, media_type=reference.media_type)
        bundle = FileSystemEvidenceStore(directory / "bundle", writable=True)
        _write(directory / "plan.json", prepared.plan)
        _write(directory / "policy.json", cls.policy)
        _write(directory / "revocations.json", verification_state().revocations)
        project = load_project(cls.root)
        state = lambda: verification_state()  # noqa: E731
        current = prepare_current_evidence(
            project,
            plan=prepared.plan,
            policy=cls.policy,
            resolver=ConfiguredEvidenceResolver({STORE_ID: store}),
            retention=prepared.retention,
            current_state=state,
            project_authority=lambda: cls.authority,
        )
        retain_prepared_current_evidence(current, bundle)
        publish_current_evidence(
            project,
            current.current,
            plan=prepared.plan,
            policy=cls.policy,
            resolver=ConfiguredEvidenceResolver({STORE_ID: store}),
            bundle_store=bundle,
            current_state=state,
            project_authority=lambda: cls.authority,
            current_policy=lambda: cls.policy,
        )
        cls.release_binding = binding = {
            "plan_path": f"{EVIDENCE}/plan.json",
            "plan_identity": prepared.plan.identity.uri,
            "policy_path": f"{EVIDENCE}/policy.json",
            "policy_identity": cls.policy.identity.uri,
            "revocations_path": f"{EVIDENCE}/revocations.json",
            "bundle_store": f"{EVIDENCE}/bundle",
            "stores": [
                {"id": STORE_ID, "kind": "filesystem", "location": f"{EVIDENCE}/store"}
            ],
        }
        cls.write_release_policy(binding)

    @classmethod
    def write_release_policy(cls, binding):
        policy = {
            "schema": "literate-ai/release-policy@2",
            "version_scheme": "semver",
            "version_authority": {
                "path": "litai/literate.project.json",
                "format": "json-pointer",
                "selectors": ["/version"],
            },
            "version_mirrors": [],
            "allowed_transitions": ["patch", "minor", "major", "explicit"],
            "gate": {"argv": ["true"], "timeout_seconds": 30},
            "changelog": {
                "path": "CHANGELOG.md",
                "unreleased_heading": "## Unreleased",
            },
            "tag": {"prefix": "v", "signed": False},
            "remote": "origin",
            "provider": None,
        }
        if binding is not None:
            policy["authenticated_receipt"] = binding
        path = cls.release_policy_path()
        path.write_text(json.dumps(policy, indent=2) + "\n")

    @classmethod
    def release_policy_path(cls):
        from literate_ai.project_releases import _release_policy_path

        return _release_policy_path(cls.root)

    def release_authority(self):
        return ReleaseSignedReceiptAuthority.from_release_policy(self.root)

    def authority_now(self, now=NOW):
        authority = self.release_authority()
        with patch.object(release_evidence.time, "time", return_value=now):
            return authority.require_current()

    def issued(self, chain):
        """The original owner's issued result for a chain staged in memory."""

        return prepare_current_evidence(
            load_project(self.root),
            plan=chain.plan,
            policy=self.policy,
            resolver=ConfiguredEvidenceResolver({STORE_ID: _Staging(chain.objects)}),
            retention=chain.retention,
            current_state=lambda: verification_state(),
            project_authority=lambda: self.authority,
        )

    def variant(self, **changes):
        """A validly signed and issued chain whose binding has ``changes``."""

        binding = replace(self.binding, **changes)
        receipt = replace(
            self.candidate.receipt,
            evidence=tuple(
                ProjectTestEvidence(item.kind, binding.identity)
                if item.kind == "tested-pin-binding"
                else item
                for item in self.candidate.receipt.evidence
            ),
        )
        candidate = finalize(receipt, self.fixture.lock.identity)
        return self.issued(
            signed_chain(candidate, binding, project_authority=self.authority)
        )

    def admit(self, prepared, **overrides):
        arguments = dict(
            project_id=self.project_id,
            receipt_policy=RECEIPT_POLICY,
            lifecycle_policy_identity=POLICY.identity,
            lifecycle=self.fixture.lifecycle,
            component_lock_identity=self.fixture.lock.identity,
            artifact_identities=tuple(
                item.source_identity
                for item in self.fixture.package_plan.inputs
                if item.kind.value == "artifact"
            ),
            resolved_sbom_identities=standard_lifecycle_resolved_sbom_identities(
                self.fixture.lifecycle
            )[:1],
        )
        arguments.update(overrides)
        return require_standard_tested_pin_membership(prepared, **arguments)

    def refuse(self, code, prepared, **overrides):
        with self.assertRaises(StandardTestedPinBindingError) as caught:
            self.admit(prepared, **overrides)
        self.assertEqual(caught.exception.code, code)


class SignedStandardAdmissionTests(_SignedStandardProject):
    def test_signed_receipt_admits_exactly_this_component(self):
        project, prepared = self.authority_now()
        self.assertEqual(project.definition.project_id, self.project_id)
        self.assertIs(type(prepared), PreparedCurrentEvidence)
        self.assertEqual(self.admit(prepared), self.binding)
        self.admit(
            prepared,
            artifact_identities=standard_lifecycle_artifact_identities(
                self.fixture.lifecycle
            ),
            resolved_sbom_identities=standard_lifecycle_resolved_sbom_identities(
                self.fixture.lifecycle
            ),
        )

    def test_unsigned_git_receipt_is_not_authority(self):
        target = self.root / load_project(self.root).definition.test_receipt
        before = target.read_bytes()
        self.addCleanup(target.write_bytes, before)
        target.write_bytes(canonical_json_bytes(self.candidate.to_dict()) + b"\n")
        with self.assertRaisesRegex(ValueError, "unauthenticated"):
            self.authority_now()

    def test_fake_or_forged_authority_and_records_refuse(self):
        _, prepared = self.authority_now()
        forged = PreparedCurrentEvidence(prepared.current, prepared.objects, Mock())
        self.refuse("standard_admission.unverified", forged)
        self.refuse("standard_admission.unverified", object())
        with self.assertRaises(TypeError):

            class _Lookalike(ReleaseSignedReceiptAuthority):
                pass

    def test_copied_or_retention_free_evidence_is_not_issued(self):
        """Codex probe 65537 shapes: a same-class copy and a zero-retention value."""

        _, prepared = self.authority_now()
        self.admit(prepared)
        self.refuse("standard_admission.unverified", copy.copy(prepared))
        self.refuse("standard_admission.unverified", replace(prepared))
        self.refuse(
            "standard_admission.unverified",
            PreparedCurrentEvidence(
                prepared.current,
                (),
                CheckedRetainedEvidenceGraph(prepared.verification.graph, ()),
            ),
        )

    def test_authority_comes_only_from_the_configured_release_policy(self):
        with self.assertRaises(TypeError):
            ReleaseSignedReceiptAuthority(self.root, self.release_binding)
        with self.assertRaises(TypeError):
            ReleaseSignedReceiptAuthority(self.root, "sha256:" + "0" * 64)
        path = self.release_policy_path()
        before = path.read_bytes()
        self.addCleanup(path.write_bytes, before)
        self.write_release_policy(None)
        with self.assertRaisesRegex(ValueError, "not configured"):
            ReleaseSignedReceiptAuthority.from_release_policy(self.root)
        path.write_bytes(before)
        authority = self.release_authority()
        changed = dict(self.release_binding, bundle_store=f"{EVIDENCE}/other")
        self.write_release_policy(changed)
        with patch.object(release_evidence.time, "time", return_value=NOW):
            with self.assertRaisesRegex(ValueError, "policy changed"):
                authority.require_current()

    def test_validly_signed_wrong_root_pin_or_context_refuses(self):
        """Codex probe 48590 shape, plus every policy and context field."""

        cases = {
            "pin": {"pin_identity": canonical_identity("a-foreign-root-pin")},
            "coordinate": {"pin_coordinate": "a-foreign-root-coordinate"},
            "pin-and-coordinate": {
                "pin_identity": canonical_identity("a-foreign-root-pin"),
                "pin_coordinate": "a-foreign-root-coordinate",
            },
            "kind": {"pin_kind": "composition"},
            "lifecycle-policy": {
                "lifecycle_policy_identity": canonical_identity("foreign-policy")
            },
            "receipt-policy": {
                "receipt_policy_identity": canonical_identity("foreign-policy")
            },
        }
        for name, changes in cases.items():
            with self.subTest(field=name):
                self.refuse("standard_admission.not_member", self.variant(**changes))
        # Context fields the receipt itself names refuse as a correspondence break.
        for field in (
            "runner_identity",
            "lifecycle_request_identity",
            "lifecycle_command_identity",
            "project_revision_identity",
        ):
            with self.subTest(field=field):
                with self.assertRaises((StandardTestedPinBindingError, ValueError)):
                    self.admit(
                        self.variant(**{field: canonical_identity(("foreign", field))})
                    )
        self.assertEqual(self.admit(self.variant()), self.binding)

    def test_cross_project_and_non_member_component_refuse(self):
        _, prepared = self.authority_now()
        self.refuse(
            "standard_admission.project_mismatch", prepared, project_id="another"
        )
        self.refuse(
            "standard_admission.not_member",
            prepared,
            component_lock_identity=canonical_identity("another-lock"),
        )
        self.refuse(
            "standard_admission.not_member",
            prepared,
            artifact_identities=(canonical_identity("foreign-artifact"),),
        )
        self.refuse(
            "standard_admission.not_member",
            prepared,
            resolved_sbom_identities=(canonical_identity("foreign-sbom"),),
        )

    def test_multi_root_admits_only_the_complete_authenticated_root_set(self):
        real = (self.candidate, self.binding)
        other = synthetic_root("beta", base=self.authority)[:2]
        stranger = synthetic_root("gamma", base=self.authority)[:2]

        def chain(roots, members=(real, other)):
            combined = combine_standard_project_test_receipts(
                tuple(item[0] for item in members),
                project_id=PROJECT_ID,
                validated_project_identity=self.authority,
                component_lock_identities=tuple(
                    sorted(
                        (item[0].component_lock_identities[0] for item in members),
                        key=lambda i: i.uri,
                    )
                ),
                lifecycle_policy=POLICY,
                receipt_policy=RECEIPT_POLICY,
                root_bindings=tuple(item[1] for item in members),
            )
            binding = _combined(combined, members)
            return self.issued(
                signed_chain(
                    combined,
                    binding,
                    project_authority=self.authority,
                    root_candidates=tuple(item[0] for item in roots),
                    root_bindings=tuple(item[1] for item in roots),
                )
            )

        self.assertEqual(self.admit(chain((real, other))), self.binding)
        for roots in ((real,), (other,), (real, other, stranger), (real, stranger)):
            with self.subTest(count=len(roots)):
                with self.assertRaises(StandardTestedPinBindingError) as caught:
                    self.admit(chain(roots))
                self.assertIn(
                    caught.exception.code,
                    {
                        "standard_admission.roots_mismatch",
                        "standard_admission.binding_mismatch",
                    },
                )
        # A validly signed wrong root pin for the selected member also refuses.
        wrong = replace(self.binding, pin_identity=canonical_identity("foreign-pin"))
        wrong_root = (
            finalize(
                replace(
                    self.candidate.receipt,
                    evidence=tuple(
                        ProjectTestEvidence(item.kind, wrong.identity)
                        if item.kind == "tested-pin-binding"
                        else item
                        for item in self.candidate.receipt.evidence
                    ),
                ),
                self.fixture.lock.identity,
            ),
            wrong,
        )
        self.refuse(
            "standard_admission.not_member",
            chain((wrong_root, other), members=(wrong_root, other)),
        )

    def test_replayed_chain_for_another_project_authority_refuses(self):
        chain = signed_chain(
            self.candidate,
            self.binding,
            project_authority=canonical_identity("an-older-project-authority"),
        )
        with self.assertRaisesRegex(ValueError, "project-mismatch"):
            prepare_current_evidence(
                load_project(self.root),
                plan=chain.plan,
                policy=self.policy,
                resolver=ConfiguredEvidenceResolver(
                    {STORE_ID: _Staging(chain.objects)}
                ),
                retention=chain.retention,
                current_state=lambda: verification_state(),
                project_authority=lambda: self.authority,
            )

    def test_validly_signed_substituted_correspondence_refuses(self):
        """A consistent receipt and binding for other members still admits nothing."""

        substituted = replace(
            self.binding,
            artifact_identities=tuple(
                sorted(
                    (
                        *self.binding.artifact_identities[1:],
                        canonical_identity("substituted-artifact"),
                    ),
                    key=lambda item: item.uri,
                )
            ),
        )
        receipt = replace(
            self.candidate.receipt,
            evidence=tuple(
                ProjectTestEvidence(item.kind, substituted.identity)
                if item.kind == "tested-pin-binding"
                else item
                for item in self.candidate.receipt.evidence
            ),
        )
        candidate = finalize(receipt, self.fixture.lock.identity)
        chain = signed_chain(candidate, substituted, project_authority=self.authority)
        prepared = prepare_current_evidence(
            load_project(self.root),
            plan=chain.plan,
            policy=self.policy,
            resolver=ConfiguredEvidenceResolver({STORE_ID: _Staging(chain.objects)}),
            retention=chain.retention,
            current_state=lambda: verification_state(),
            project_authority=lambda: self.authority,
        )
        self.refuse("standard_admission.not_member", prepared)


class PublishAcceptedAdmissionTests(_SignedStandardProject):
    """Package, release and use-time admission inside ``publish_accepted``."""

    def publish(self, clock, *, authority=True, mutate=None):
        fixture = self.fixture
        execution = fixture.execution
        source_bundle, source_bytes = _source_bundle(
            fixture.names[execution.root_revision.uri]
        )
        evidence_bytes = standard_release_evidence_manifest_bytes(
            standard_release_evidence_identities(fixture.lifecycle)
        )
        evidence_manifest = _blob(evidence_bytes)
        blobs = {
            **source_bytes,
            evidence_manifest.identity: evidence_bytes,
            **{
                export.blob.identity: fixture.names[
                    export.component_revision.uri
                ].encode()
                for manifest in fixture.graph.manifests
                for export in manifest.exports
            },
        }
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        publication_root = Path(temporary.name)
        target = FilesystemPublicationTarget(
            "release-cache", publication_root / "published"
        )
        policy = PublicationPolicy(
            canonical_identity("g-publication-policy").uri, (target.target_id,)
        )
        service = StandardProjectReleaseService(
            PublicationService(
                FileSystemCAS(publication_root / "cas"),
                AppendOnlyEventStore(publication_root / "events"),
                policy,
                clock=lambda: datetime(2026, 8, 7, 12, 1, tzinfo=UTC),
            ),
            policy,
            target,
            {PackageKind.RUNTIME_BUNDLE: DirectoryPackageAdapter()},
        )
        calls = []
        original = release_evidence._verify_release_current

        def counted(root, binding):
            calls.append(len(calls) + 1)
            if mutate is not None:
                mutate(len(calls))
            with patch.object(
                release_evidence.time, "time", return_value=clock(len(calls))
            ):
                return original(root, binding)

        with patch.object(release_evidence, "_verify_release_current", counted):
            result = service.publish_accepted(
                execution,
                fixture.lifecycle,
                fixture.lock,
                (_release_declaration(execution, fixture.package_plan),),
                root_source_bundle=source_bundle,
                evidence_manifest=evidence_manifest,
                read_blob=lambda reference: blobs[reference.identity],
                security_classification_identity=canonical_identity("g-security"),
                security_profile=SecurityProfile.CONSTRAINED,
                actor="g-test",
                reason="admit through the signed receipt",
                now=datetime(2026, 8, 7, 12, 0, tzinfo=UTC),
                tested_pin_authority=(
                    self.release_authority() if authority is True else authority
                ),
            )
        return result, calls, target

    def test_every_stage_reauthenticates_and_publishes(self):
        result, calls, target = self.publish(lambda _call: NOW)
        self.assertEqual(calls, [1, 2, 3])
        self.assertTrue(all(target.has_blob(item) for item in result.request.blobs))

    def test_expiry_between_admission_and_use_publishes_nothing(self):
        with self.assertRaises(StandardProjectReleaseError):
            self.publish(lambda call: NOW if call < 3 else 2_700)

    def test_revocation_between_admission_and_use_publishes_nothing(self):
        path = self.root / EVIDENCE / "revocations.json"
        before = path.read_bytes()
        self.addCleanup(path.write_bytes, before)
        from literate_ai.contracts.identity import ContentIdentity

        key = ContentIdentity.parse_uri(self.signer.key_identity)

        def revoke(call):
            if call == 3:
                _write(path, verification_state(keys=(key,)).revocations)

        with self.assertRaises(StandardProjectReleaseError):
            self.publish(lambda _call: NOW, mutate=revoke)

    def test_lookalike_authority_refuses_before_packaging(self):
        fake = Mock()
        fake.require_current.return_value = ("x", Mock())
        with self.assertRaisesRegex(StandardProjectReleaseError, "original"):
            self.publish(lambda _call: NOW, authority=fake)
        fake.require_current.assert_not_called()


if __name__ == "__main__":
    unittest.main()

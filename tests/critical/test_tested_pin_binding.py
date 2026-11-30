"""Typed tested-pin-binding evidence: canonical identity, strictness, legacy reads."""

from __future__ import annotations

import copy
import json
import unittest
from dataclasses import fields as dataclass_fields
from dataclasses import replace
from pathlib import Path

from jsonschema import Draft202012Validator
from jsonschema.exceptions import ValidationError
from referencing import Registry, Resource

from literate_ai.application.pinned_test_dispatch import (
    Pin,
    PinKind,
    pin_plan_identity,
    tested_pin_binding_identity,
)
from literate_ai.contracts import (
    PROJECT_TEST_EVIDENCE_KINDS,
    PROJECT_TEST_POLICY_EVIDENCE_KINDS,
    PROJECT_TEST_TESTED_PIN_BINDING_EVIDENCE_KIND,
    TESTED_PIN_BINDING_COVERAGE_STATES,
    TESTED_PIN_BINDING_PIN_KINDS,
    TESTED_PIN_BINDING_SCHEMA,
    ContentIdentity,
    ContractValidationError,
    ProjectTestEvidence,
    ProjectTestReceipt,
    ProjectTestReceiptFinalizedCandidate,
    ProjectTestReceiptPolicy,
    ProjectTestSummary,
    TestedPinBinding,
    TestedPinBindingParticipant,
    VersionedContentRef,
    canonical_identity,
    canonical_json_bytes,
    require_tested_pin_binding,
)
from literate_ai.contracts.standard_lifecycle_policy import (
    StandardLifecycleExtensionEvidence,
    StandardLifecyclePolicy,
    load_current_standard_lifecycle_policy,
)

REPOSITORY = Path(__file__).resolve().parents[2]
V1_ROOT = REPOSITORY / "schemas" / "v1"
V2_ROOT = REPOSITORY / "schemas" / "v2"
RECEIPT_SCHEMA = "urn:literate-ai:schema:v1:project-test-receipt"
FINALIZED_SCHEMA = "urn:literate-ai:schema:v1:project-test-receipt-finalized-candidate"
POLICY_SCHEMA = "urn:literate-ai:schema:v1:project-test-receipt-policy"


class _Catalog:
    """The real JSON Schema validator over the source v2 catalog."""

    def __init__(self) -> None:
        registry = Registry()
        documents = [
            json.loads(path.read_text()) for path in sorted(V2_ROOT.glob("*.json"))
        ]
        documents.append(json.loads((V1_ROOT / "identity.schema.json").read_text()))
        for document in documents:
            if isinstance(document, dict) and "$id" in document:
                registry = registry.with_resource(
                    document["$id"], Resource.from_contents(document)
                )
        self.registry = registry.crawl()

    def validate(self, resource_id: str, value: object) -> None:
        Draft202012Validator({"$ref": resource_id}, registry=self.registry).validate(
            value
        )


def _identity(label: str) -> ContentIdentity:
    return canonical_identity({"fixture": label})


def _sorted(*labels: str) -> tuple[ContentIdentity, ...]:
    return tuple(sorted((_identity(label) for label in labels), key=lambda i: i.uri))


def _participants(*labels: str) -> tuple[TestedPinBindingParticipant, ...]:
    return tuple(
        TestedPinBindingParticipant(pin, _identity(f"lock-{pin.uri}"))
        for pin in _sorted(*labels)
    )


def _roadmap_pin() -> Pin:
    return Pin(
        identity=_identity("roadmap-pin"),
        kind=PinKind.DOCUMENTATION_AUTHORITY,
        coordinate="roadmap-dependencies",
        pipeline=("roadmap-dependencies",),
        declared_inputs=("roadmap",),
    )


def _binding(**changes: object) -> TestedPinBinding:
    pin = _roadmap_pin()
    value = TestedPinBinding(
        consumer_contract_identity=_identity("consumer-contract"),
        pin_identity=pin.identity,
        pin_kind=pin.kind.value,
        pin_coordinate=pin.coordinate,
        plan_identity=pin_plan_identity(pin),
        project_id="example-project",
        project_revision_identity=_identity("revision"),
        participants=_participants("participant-a", "participant-b"),
        lifecycle_policy_identity=_identity("lifecycle-policy"),
        receipt_policy_identity=_identity("receipt-policy"),
        runner_identity=_identity("runner"),
        lifecycle_request_identity=_identity("request"),
        lifecycle_command_identity=_identity("command"),
        artifact_identities=_sorted("artifact-a", "artifact-b"),
        resolved_sbom_identities=_sorted("sbom-a", "sbom-b"),
        native_step_coverage="unknown",
    )
    return replace(value, **changes) if changes else value


def _receipt(binding: TestedPinBinding | None, **evidence: ContentIdentity):
    base = {}
    if binding is not None:
        base = {
            "test-runner": binding.runner_identity,
            "lifecycle-plan": binding.plan_identity,
        }
        if binding.lifecycle_request_identity is not None:
            base["lifecycle-request"] = binding.lifecycle_request_identity
        if binding.lifecycle_command_identity is not None:
            base["lifecycle-command"] = binding.lifecycle_command_identity
        base[PROJECT_TEST_TESTED_PIN_BINDING_EVIDENCE_KIND] = binding.identity
    base.update({key.replace("_", "-"): value for key, value in evidence.items()})
    project = binding.project_id if binding is not None else "example-project"
    revision = (
        binding.project_revision_identity
        if binding is not None
        else _identity("revision")
    )
    return ProjectTestReceipt(
        project_id=project,
        project_revision_identity=revision,
        subject_identity=_identity("roadmap-pin"),
        suite=VersionedContentRef("test-suite", "suite", "1.0.0", _identity("suite")),
        outcome="passed",
        summary=ProjectTestSummary(1, 1, 0, 0),
        result_identity=_identity("result"),
        evidence=tuple(
            ProjectTestEvidence(kind, identity)
            for kind, identity in sorted(base.items())
        ),
    )


class TestedPinBindingContractTests(unittest.TestCase):
    def test_canonical_round_trip_is_exact(self) -> None:
        for binding in (
            _binding(),
            _binding(
                participants=(),
                artifact_identities=(),
                resolved_sbom_identities=(),
                lifecycle_policy_identity=None,
                receipt_policy_identity=None,
                lifecycle_request_identity=None,
                lifecycle_command_identity=None,
            ),
        ):
            with self.subTest(participants=len(binding.participants)):
                wire = binding.to_dict()
                self.assertEqual(wire["schema"], TESTED_PIN_BINDING_SCHEMA)
                decoded = TestedPinBinding.from_dict(json.loads(json.dumps(wire)))
                self.assertEqual(decoded, binding)
                self.assertEqual(decoded.to_dict(), wire)
                self.assertEqual(decoded.identity, binding.identity)
                self.assertEqual(binding.identity, canonical_identity(wire))
                self.assertEqual(
                    canonical_json_bytes(decoded.to_dict()),
                    canonical_json_bytes(wire),
                )

    def test_identity_changes_when_any_field_changes(self) -> None:
        base = _binding()
        variants = {
            "consumer_contract_identity": _identity("other-contract"),
            "pin_identity": _identity("other-pin"),
            "pin_kind": "composition",
            "pin_coordinate": "other-coordinate",
            "plan_identity": _identity("other-plan"),
            "project_id": "other-project",
            "project_revision_identity": _identity("other-revision"),
            "participants": _participants("participant-a"),
            "lifecycle_policy_identity": None,
            "receipt_policy_identity": _identity("other-receipt-policy"),
            "runner_identity": _identity("other-runner"),
            "lifecycle_request_identity": None,
            "lifecycle_command_identity": _identity("other-command"),
            "artifact_identities": _sorted("artifact-a"),
            "resolved_sbom_identities": _sorted("sbom-a", "sbom-c"),
        }
        names = {item.name for item in dataclass_fields(TestedPinBinding)} - {
            "native_step_coverage"
        }
        self.assertEqual(set(variants), names)
        seen = {base.identity}
        for name, value in variants.items():
            with self.subTest(field=name):
                changed = replace(base, **{name: value})
                self.assertNotEqual(changed.identity, base.identity)
                self.assertNotIn(changed.identity, seen)
                seen.add(changed.identity)
        # Participant membership is bound by pin and by lock separately.
        first, second = base.participants
        for participants in (
            (first, replace(second, lock_identity=_identity("other-lock"))),
            (first, *_participants("participant-c")),
            (*base.participants, *_participants("participant-d")),
        ):
            ordered = tuple(sorted(participants, key=lambda p: p.pin_identity.uri))
            with self.subTest(participants=[p.to_dict() for p in ordered]):
                self.assertNotEqual(
                    replace(base, participants=ordered).identity, base.identity
                )
        # Adding one artifact or SBOM changes the identity.
        self.assertNotEqual(
            replace(
                base, artifact_identities=_sorted("artifact-a", "artifact-b", "x")
            ).identity,
            base.identity,
        )
        self.assertNotEqual(
            replace(
                base, resolved_sbom_identities=_sorted("sbom-a", "sbom-b", "x")
            ).identity,
            base.identity,
        )

    def test_artifact_and_sbom_sets_are_not_interchangeable(self) -> None:
        base = _binding()
        swapped = replace(
            base,
            artifact_identities=base.resolved_sbom_identities,
            resolved_sbom_identities=base.artifact_identities,
        )
        self.assertNotEqual(swapped.identity, base.identity)

    def test_duplicate_or_unsorted_members_are_refused(self) -> None:
        base = _binding()
        first, second = base.participants
        artifact_a, artifact_b = base.artifact_identities
        sbom_a, sbom_b = base.resolved_sbom_identities
        cases = {
            "unsorted participants": {"participants": (second, first)},
            "duplicate participant": {"participants": (first, first)},
            "duplicate participant pin": {
                "participants": (
                    first,
                    replace(first, lock_identity=_identity("second-lock")),
                )
            },
            "unsorted artifacts": {"artifact_identities": (artifact_b, artifact_a)},
            "duplicate artifacts": {"artifact_identities": (artifact_a, artifact_a)},
            "unsorted sboms": {"resolved_sbom_identities": (sbom_b, sbom_a)},
            "duplicate sboms": {"resolved_sbom_identities": (sbom_a, sbom_a)},
        }
        for label, change in cases.items():
            with self.subTest(case=label):
                with self.assertRaises(ContractValidationError):
                    replace(base, **change)
                wire = base.to_dict()
                key = {
                    "participants": "participants",
                    "artifact_identities": "artifacts",
                    "resolved_sbom_identities": "resolved_sboms",
                }[next(iter(change))]
                members = next(iter(change.values()))
                wire[key] = [
                    item.to_dict() if key == "participants" else item.uri
                    for item in members
                ]
                with self.assertRaises(ContractValidationError):
                    TestedPinBinding.from_dict(wire)

    def test_missing_unknown_or_mistyped_fields_are_refused(self) -> None:
        wire = _binding().to_dict()
        for key in wire:
            with self.subTest(missing=key):
                value = copy.deepcopy(wire)
                value.pop(key)
                with self.assertRaises(ContractValidationError):
                    TestedPinBinding.from_dict(value)
        for key in ("identity", "kind", "coordinate"):
            with self.subTest(missing=f"pin.{key}"):
                value = copy.deepcopy(wire)
                value["pin"].pop(key)
                with self.assertRaises(ContractValidationError):
                    TestedPinBinding.from_dict(value)
        mistyped = {
            "schema": "literate-ai/tested-pin-binding@1",
            "consumer_contract": None,
            "pin": "sha256:" + "0" * 64,
            "plan": 7,
            "project": ["example-project"],
            "project_revision": "not-an-identity",
            "participants": {"pin": wire["participants"][0]["pin"]},
            "lifecycle_policy": 0,
            "receipt_policy": False,
            "runner": None,
            "lifecycle_request": {"identity": wire["plan"]},
            "lifecycle_command": [],
            "artifacts": wire["artifacts"][0],
            "resolved_sboms": None,
            "native_step_coverage": None,
        }
        self.assertEqual(set(mistyped), set(wire))
        for key, replacement in mistyped.items():
            with self.subTest(mistyped=key):
                value = copy.deepcopy(wire)
                value[key] = replacement
                with self.assertRaises(ContractValidationError):
                    TestedPinBinding.from_dict(value)
        for extra_at in ("root", "pin", "participant"):
            with self.subTest(extra=extra_at):
                value = copy.deepcopy(wire)
                target = {
                    "root": value,
                    "pin": value["pin"],
                    "participant": value["participants"][0],
                }[extra_at]
                target["signature"] = "sha256:" + "1" * 64
                with self.assertRaises(ContractValidationError):
                    TestedPinBinding.from_dict(value)

    def test_only_unknown_coverage_and_existing_pin_kinds_are_accepted(self) -> None:
        self.assertEqual(TESTED_PIN_BINDING_COVERAGE_STATES, frozenset({"unknown"}))
        for coverage in ("bound", "skip", "complete", "Unknown", ""):
            with self.subTest(coverage=coverage):
                with self.assertRaises(ContractValidationError):
                    _binding(native_step_coverage=coverage)
                wire = _binding().to_dict()
                wire["native_step_coverage"] = coverage
                with self.assertRaises(ContractValidationError):
                    TestedPinBinding.from_dict(wire)
        # The contract layer mirrors PinKind exactly; no new kind is introduced.
        self.assertEqual(
            TESTED_PIN_BINDING_PIN_KINDS, frozenset(kind.value for kind in PinKind)
        )
        for kind in ("roadmap", "documentation-check", "DOCUMENTATION_AUTHORITY"):
            with self.subTest(kind=kind):
                with self.assertRaises(ContractValidationError):
                    _binding(pin_kind=kind)

    def test_document_is_domain_separated_from_the_dispatch_trust_key(self) -> None:
        binding = _binding()
        receipt = _receipt(binding)
        self.assertNotEqual(
            binding.identity,
            tested_pin_binding_identity(receipt, binding.plan_identity),
        )


class TestedPinBindingReceiptTests(unittest.TestCase):
    def test_receipts_may_carry_the_new_evidence_kind_and_round_trip(self) -> None:
        self.assertIn(
            PROJECT_TEST_TESTED_PIN_BINDING_EVIDENCE_KIND, PROJECT_TEST_EVIDENCE_KINDS
        )
        receipt = _receipt(_binding())
        wire = receipt.to_dict()
        self.assertIn("tested-pin-binding", wire["evidence"])
        decoded = ProjectTestReceipt.from_dict(json.loads(json.dumps(wire)))
        self.assertEqual(decoded, receipt)
        self.assertEqual(decoded.to_dict(), wire)

    def test_existing_receipt_without_binding_still_reads_and_validates(self) -> None:
        catalog = _Catalog()
        raw = (REPOSITORY / "verification" / "current.json").read_bytes()
        value = json.loads(raw)
        self.assertNotIn("tested-pin-binding", value["receipt"]["evidence"])
        catalog.validate(FINALIZED_SCHEMA, value)
        candidate = ProjectTestReceiptFinalizedCandidate.from_dict(value)
        self.assertEqual(candidate.to_dict(), value)
        self.assertEqual(candidate.receipt.identity, candidate.receipt_identity)
        legacy = _receipt(None, test_runner=_identity("runner"))
        catalog.validate(RECEIPT_SCHEMA, legacy.to_dict())
        self.assertEqual(ProjectTestReceipt.from_dict(legacy.to_dict()), legacy)
        # Only the explicit qualified path requires the binding.
        with self.assertRaisesRegex(ContractValidationError, "is required"):
            require_tested_pin_binding(candidate.receipt, _binding())

    def test_no_policy_can_require_the_binding_in_this_slice(self) -> None:
        self.assertNotIn(
            PROJECT_TEST_TESTED_PIN_BINDING_EVIDENCE_KIND,
            PROJECT_TEST_POLICY_EVIDENCE_KINDS,
        )
        with self.assertRaises(ContractValidationError):
            ProjectTestReceiptPolicy(
                suite_id="suite",
                suite_version="1.0.0",
                runner_identity=_identity("runner"),
                required_evidence_kinds=("test-runner", "tested-pin-binding"),
                minimum_test_count=1,
            )
        current = load_current_standard_lifecycle_policy()
        wire = current.to_dict()
        wire["required_evidence_kinds"] = sorted(
            [*wire["required_evidence_kinds"], "tested-pin-binding"]
        )
        with self.assertRaises(ContractValidationError):
            StandardLifecyclePolicy.from_dict(wire)
        with self.assertRaises(ContractValidationError):
            StandardLifecycleExtensionEvidence("deploy", "tested-pin-binding")
        catalog = _Catalog()
        policy = {
            "schema": POLICY_SCHEMA,
            "suite_id": "suite",
            "suite_version": "1.0.0",
            "runner_identity": _identity("runner").to_dict(),
            "required_evidence_kinds": ["test-runner", "tested-pin-binding"],
            "minimum_test_count": 1,
        }
        with self.assertRaises(ValidationError):
            catalog.validate(POLICY_SCHEMA, policy)

    def test_qualified_path_requires_exact_correspondence(self) -> None:
        binding = _binding()
        receipt = _receipt(binding)
        self.assertIs(require_tested_pin_binding(receipt, binding), binding)
        refusals = {
            "binding changed": replace(binding, artifact_identities=()),
            "participant changed": replace(binding, participants=()),
            "sbom changed": replace(
                binding, resolved_sbom_identities=_sorted("sbom-a")
            ),
        }
        for label, other in refusals.items():
            with self.subTest(case=label):
                with self.assertRaisesRegex(ContractValidationError, "recomputed"):
                    require_tested_pin_binding(receipt, other)
        mismatches = {
            "project": {"project_id": "other-project"},
            "revision": {"project_revision_identity": _identity("other-revision")},
            "runner": {"runner_identity": _identity("other-runner")},
            "plan": {"plan_identity": _identity("other-plan")},
            "request": {"lifecycle_request_identity": None},
            "command": {"lifecycle_command_identity": _identity("other-command")},
        }
        for label, change in mismatches.items():
            with self.subTest(mismatch=label):
                other = replace(binding, **change)
                # The receipt names the changed binding, so only correspondence fails.
                evidence = tuple(
                    ProjectTestEvidence(item.kind, other.identity)
                    if item.kind == PROJECT_TEST_TESTED_PIN_BINDING_EVIDENCE_KIND
                    else item
                    for item in receipt.evidence
                )
                with self.assertRaisesRegex(ContractValidationError, "match"):
                    require_tested_pin_binding(
                        replace(receipt, evidence=evidence), other
                    )
        for argument in ((receipt.to_dict(), binding), (receipt, binding.to_dict())):
            with self.assertRaises(ContractValidationError):
                require_tested_pin_binding(*argument)


class TestedPinBindingSchemaTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.catalog = _Catalog()
        index = json.loads((V2_ROOT / "index.json").read_text())
        cls.public_ids = {
            item
            for entry in index["schemas"]
            if entry["file"] == "testing.schema.json"
            for item in entry["public_ids"]
        }

    def test_catalog_publishes_the_binding_and_accepts_good_documents(self) -> None:
        self.assertIn(TESTED_PIN_BINDING_SCHEMA, self.public_ids)
        for binding in (
            _binding(),
            _binding(
                participants=(),
                artifact_identities=(),
                resolved_sbom_identities=(),
                lifecycle_policy_identity=None,
                receipt_policy_identity=None,
                lifecycle_request_identity=None,
                lifecycle_command_identity=None,
            ),
        ):
            with self.subTest(participants=len(binding.participants)):
                self.catalog.validate(TESTED_PIN_BINDING_SCHEMA, binding.to_dict())
        self.catalog.validate(RECEIPT_SCHEMA, _receipt(_binding()).to_dict())

    def test_schema_refuses_bad_documents_that_the_contract_refuses(self) -> None:
        wire = _binding().to_dict()
        bad = []
        for key in wire:
            value = copy.deepcopy(wire)
            value.pop(key)
            bad.append((f"missing {key}", value))
        for key, replacement in (
            ("native_step_coverage", "bound"),
            ("native_step_coverage", "skip"),
            ("pin", {**wire["pin"], "kind": "roadmap"}),
            ("pin", {**wire["pin"], "identity": 7}),
            ("runner", None),
            ("artifacts", [wire["artifacts"][0], wire["artifacts"][0]]),
            ("resolved_sboms", "sha256:" + "0" * 64),
            ("participants", [wire["participants"][0], wire["participants"][0]]),
            ("participants", [{"pin": wire["participants"][0]["pin"]}]),
            ("schema", "literate-ai/tested-pin-binding@1"),
            ("lifecycle_policy", "sha256:bad"),
        ):
            value = copy.deepcopy(wire)
            value[key] = replacement
            bad.append((f"{key}={replacement!r}", value))
        value = copy.deepcopy(wire)
        value["signature"] = "sha256:" + "1" * 64
        bad.append(("unknown field", value))
        for label, value in bad:
            with self.subTest(case=label):
                with self.assertRaises(ValidationError):
                    self.catalog.validate(TESTED_PIN_BINDING_SCHEMA, value)
                with self.assertRaises(ContractValidationError):
                    TestedPinBinding.from_dict(value)
        receipt = _receipt(_binding()).to_dict()
        receipt["evidence"]["tested-pin-binding"] = "not-an-identity"
        with self.assertRaises(ValidationError):
            self.catalog.validate(RECEIPT_SCHEMA, receipt)


if __name__ == "__main__":
    unittest.main()

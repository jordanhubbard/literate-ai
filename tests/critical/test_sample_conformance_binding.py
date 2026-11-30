"""The framework conformance binding is recomputed from independent sample locks.

The report envelope here has the exact field shape the conformance driver writes
(``project_standard_sample_execution_report`` nodes and native executions); a real
service-stack capture was attempted and is recorded in track-g as failing in this
environment, so these controls are shape-faithful, not a real driver run.
"""

from __future__ import annotations

import copy
import unittest

from literate_ai.application.sample_conformance_binding import (
    CONFORMANCE_REPORT_SCHEMA,
    DURABLE_SPLIT_SERVICE_EXECUTION_REPORT_SCHEMA,
    STANDARD_SAMPLE_EXECUTION_REPORT_SCHEMA,
    ConformanceExpectation,
    SampleLockAuthority,
    StandardRootExpectation,
    authoritative_report_identity,
    require_sample_conformance_binding,
    sample_conformance_binding,
    sample_test_subject_identity,
)
from literate_ai.application.standard_tested_pin_binding import (
    StandardTestedPinBindingError,
)
from literate_ai.contracts import (
    ProjectTestEvidence,
    ProjectTestReceipt,
    ProjectTestReceiptPolicy,
    ProjectTestSummary,
    VersionedContentRef,
    canonical_identity,
    canonical_json_bytes,
)

REVISION = canonical_identity("g56-project-revision")
RUNNER = canonical_identity("g56-conformance-runner")
POLICY = ProjectTestReceiptPolicy(
    "sample-host-e2e", "1.4.0", RUNNER, ("test-runner",), 1
)
LIFECYCLE_POLICY = canonical_identity("g56-lifecycle-policy")


def _id(*parts):
    return canonical_identity(("g56", *parts))


def _node(sample, revision):
    return {
        "component_revision": revision.uri,
        "recipe_identity": _id(sample, revision.uri, "recipe").uri,
        "source_tree_identity": _id(sample, revision.uri, "tree").uri,
        "build_evidence_identity": _id(sample, revision.uri, "build").uri,
        "resolved_sbom_identity": _id(sample, revision.uri, "sbom").uri,
        "artifact_export_identities": [_id(sample, revision.uri, "export").uri],
    }


def _root_plan(sample, lock):
    return _id(sample, lock.uri, "execution-plan")


def _standard(sample, lock, revisions, variant="python-bazel"):
    return {
        "schema": STANDARD_SAMPLE_EXECUTION_REPORT_SCHEMA,
        "sample_id": sample,
        "variant_id": variant,
        "passed": True,
        "component_lock_identity": lock.uri,
        "execution_plan_identity": _root_plan(sample, lock).uri,
        "aggregate_receipt_identity": _id(sample, lock.uri, "aggregate").uri,
        "nodes": [_node(sample, revision) for revision in revisions],
    }


# A dependency Component revision shared by two samples' locks.
SHARED = _id("money-calculation")
LOCKS = {
    "service-stack": (
        (_id("lock", "service-stack"), (_id("service"), _id("invoice"), SHARED)),
    ),
    "billing": ((_id("lock", "billing"), (_id("billing"), SHARED)),),
    "native-cli": ((_id("lock", "native-cli"), (_id("native"),)),),
    "durable": (
        (_id("lock", "frontend"), (_id("frontend"),)),
        (_id("lock", "collector"), (_id("collector"), SHARED)),
    ),
}


VARIANTS = {
    "service-stack": ("python-bazel",),
    "billing": ("python-bazel",),
    "native-cli": ("c-make",),
    "durable": ("python-bazel",),
}
PLAN = _id("conformance-plan")
REQUEST = _id("request")
COMMAND = _id("command")


def expectation(locks=None, variants=None, roots=None, **changes):
    locks = locks or LOCKS
    variants = variants or VARIANTS
    samples = {
        sample: SampleLockAuthority(sample, variants[sample], value)
        for sample, value in locks.items()
    }
    root_map = roots
    if root_map is None:
        root_map = {}
        for sample, value in LOCKS.items():
            if sample == "native-cli":
                continue
            for lock, _ in value:
                root_map[(sample, "python-bazel", lock.uri)] = StandardRootExpectation(
                    plan_identity=_root_plan(sample, lock),
                    project_revision_identity=_id(sample, lock.uri, "revision"),
                    lifecycle_request_identity=_id(sample, "root-request"),
                    lifecycle_command_identity=_id(sample, "root-command"),
                    runner_identity=_id("standard-runner"),
                    lifecycle_policy_identity=LIFECYCLE_POLICY,
                    receipt_policy_identity=_id("standard-receipt-policy"),
                )
    value = dict(
        project_id="literate-ai",
        project_revision_identity=REVISION,
        plan_identity=PLAN,
        lifecycle_request_identity=REQUEST,
        lifecycle_command_identity=COMMAND,
        receipt_policy=POLICY,
        lifecycle_policy_identity=LIFECYCLE_POLICY,
        samples=samples,
        roots=root_map,
    )
    value.update(changes)
    return ConformanceExpectation(**value)


def report():
    stack_lock, stack_revisions = LOCKS["service-stack"][0]
    billing_lock, billing_revisions = LOCKS["billing"][0]
    native_lock = LOCKS["native-cli"][0][0]
    (front_lock, front_revisions), (collect_lock, collect_revisions) = LOCKS["durable"]
    return {
        "schema": CONFORMANCE_REPORT_SCHEMA,
        "passed": True,
        "test_count": 12,
        "operational_metrics": {"wall_seconds": 1},
        "samples": [
            {
                "sample_id": "service-stack",
                "passed": True,
                "executions": [_standard("service-stack", stack_lock, stack_revisions)],
            },
            {
                "sample_id": "billing",
                "passed": True,
                "executions": [_standard("billing", billing_lock, billing_revisions)],
            },
            {
                "sample_id": "native-cli",
                "passed": True,
                "executions": [
                    {
                        "passed": True,
                        "execution_variant": "c-make",
                        "component_lock_identity": native_lock.uri,
                        "recipe_identity": _id("native", "recipe").uri,
                        "accepted_tree_identity": _id("native", "tree").uri,
                        "build_artifact_identity": _id("native", "artifact").uri,
                        "generation_input_closure": {"identity": _id("gen").uri},
                        "verifier_input_closure": {"identity": _id("ver").uri},
                    }
                ],
            },
            {
                "sample_id": "durable",
                "passed": True,
                "executions": [
                    {
                        "schema": DURABLE_SPLIT_SERVICE_EXECUTION_REPORT_SCHEMA,
                        "proof_status": "passed",
                        "component_lock_identities": [
                            front_lock.uri,
                            collect_lock.uri,
                        ],
                        "frontend_root": _standard(
                            "durable", front_lock, front_revisions
                        ),
                        "collector_root": _standard(
                            "durable", collect_lock, collect_revisions
                        ),
                    }
                ],
            },
        ],
    }


def receipt_for(value, binding=None, expected=None):
    import dataclasses

    evidence = {
        "lifecycle-plan": PLAN,
        "lifecycle-request": REQUEST,
        "lifecycle-command": COMMAND,
        "test-runner": RUNNER,
    }
    receipt = ProjectTestReceipt(
        project_id="literate-ai",
        project_revision_identity=REVISION,
        subject_identity=sample_test_subject_identity(value, REVISION),
        suite=VersionedContentRef(
            "test-suite", "sample-host-e2e", "1.4.0", _id("suite")
        ),
        outcome="passed",
        summary=ProjectTestSummary(12, 12, 0, 0),
        result_identity=authoritative_report_identity(value),
        evidence=tuple(ProjectTestEvidence(k, v) for k, v in sorted(evidence.items())),
    )
    computed, roots = sample_conformance_binding(
        receipt, value, expected or expectation()
    )
    binding = binding or computed
    evidence["tested-pin-binding"] = binding.identity
    receipt = dataclasses.replace(
        receipt,
        evidence=tuple(ProjectTestEvidence(k, v) for k, v in sorted(evidence.items())),
    )
    return receipt, binding, roots


def _authoritative_bytes(value):
    value = dict(value)
    value.pop("operational_metrics", None)
    return canonical_json_bytes(value)


class SampleConformanceBindingTests(unittest.TestCase):
    def admit(self, receipt, binding, value, roots, expected=None, report_bytes=None):
        return require_sample_conformance_binding(
            receipt,
            binding,
            report_bytes or _authoritative_bytes(value),
            roots,
            expected or expectation(),
        )

    def refuse(self, code, *arguments, **keywords):
        with self.assertRaises(StandardTestedPinBindingError) as caught:
            self.admit(*arguments, **keywords)
        self.assertEqual(caught.exception.code, code)

    def test_multi_node_shared_dependency_native_and_durable_members_admit(self):
        value = report()
        receipt, binding, roots = receipt_for(value)
        self.assertEqual(self.admit(receipt, binding, value, roots), binding)
        pins = {(p.pin_identity, p.lock_identity) for p in binding.participants}
        # Three nodes, two nodes, one native, two durable roots (1 + 2 nodes).
        self.assertEqual(len(pins), 3 + 2 + 1 + 3)
        # The shared dependency revision is a member under each lock that holds it.
        self.assertEqual(len(roots), 4)
        self.assertEqual(len(binding.resolved_sbom_identities), 8)
        self.assertIn(_id("native", "artifact"), binding.artifact_identities)
        for key, root in roots.items():
            self.assertEqual(root.plan_identity, expectation().roots[key].plan_identity)

    def test_same_cardinality_root_revision_lock_and_sample_substitutions(self):
        value = report()
        receipt, binding, roots = receipt_for(value)
        foreign_revision = copy.deepcopy(LOCKS)
        lock, revisions = foreign_revision["billing"][0]
        foreign_revision["billing"] = ((lock, (revisions[0], _id("foreign"))),)
        foreign_lock = copy.deepcopy(LOCKS)
        foreign_lock["native-cli"] = ((_id("lock", "foreign"), (_id("native"),)),)
        foreign_sample = copy.deepcopy(LOCKS)
        foreign_sample["other-sample"] = foreign_sample.pop("billing")
        variants = dict(VARIANTS, **{"other-sample": ("python-bazel",)})
        for name, expected in (
            ("revision", expectation(locks=foreign_revision)),
            ("lock", expectation(locks=foreign_lock)),
            ("sample", expectation(locks=foreign_sample, variants=variants)),
        ):
            with self.subTest(substitution=name):
                self.refuse(
                    "conformance.not_member",
                    receipt,
                    binding,
                    value,
                    roots,
                    expected=expected,
                )
        # A foreign root of the same size in the handoff.
        import dataclasses

        key = next(iter(roots))
        foreign_root = dataclasses.replace(
            roots[key], project_revision_identity=_id("foreign-root-revision")
        )
        self.refuse(
            "conformance.root_mismatch",
            receipt,
            binding,
            value,
            {**roots, key: foreign_root},
        )

    def test_export_substitution_refuses(self):
        value = report()
        receipt, binding, roots = receipt_for(value)
        changed = copy.deepcopy(value)
        changed["samples"][0]["executions"][0]["nodes"][0][
            "artifact_export_identities"
        ] = [_id("foreign-export").uri]
        self.refuse("conformance.report_mismatch", receipt, binding, changed, roots)
        import dataclasses

        key = next(iter(roots))
        root = roots[key]
        swapped = dataclasses.replace(
            root,
            artifact_identities=tuple(
                sorted(
                    (*root.artifact_identities[1:], _id("foreign-export")),
                    key=lambda item: item.uri,
                )
            ),
        )
        self.refuse(
            "conformance.root_mismatch",
            receipt,
            binding,
            value,
            {**roots, key: swapped},
        )
        foreign = dataclasses.replace(
            binding,
            artifact_identities=tuple(
                sorted(
                    (*binding.artifact_identities[1:], _id("substituted")),
                    key=lambda item: item.uri,
                )
            ),
        )
        forged_receipt, _, _ = receipt_for(value, binding=foreign)
        self.refuse(
            "conformance.binding_mismatch", forged_receipt, foreign, value, roots
        )

    def test_plan_substitution_refuses(self):
        value = report()
        receipt, binding, roots = receipt_for(value)
        changed = copy.deepcopy(value)
        changed["samples"][1]["executions"][0]["execution_plan_identity"] = _id(
            "foreign-plan"
        ).uri
        with self.assertRaises(StandardTestedPinBindingError) as caught:
            receipt_for(changed)
        self.assertEqual(caught.exception.code, "conformance.plan_mismatch")
        self.refuse(
            "conformance.binding_mismatch",
            receipt,
            binding,
            value,
            roots,
            expected=expectation(plan_identity=_id("another-conformance-plan")),
        )

    def test_variant_substitution_refuses(self):
        value = report()
        receipt, binding, roots = receipt_for(value)
        self.refuse(
            "conformance.not_member",
            receipt,
            binding,
            value,
            roots,
            expected=expectation(
                variants=dict(VARIANTS, **{"native-cli": ("c-bazel",)})
            ),
        )
        changed = copy.deepcopy(value)
        changed["samples"][1]["executions"][0]["variant_id"] = "rust-cargo"
        with self.assertRaises(StandardTestedPinBindingError) as caught:
            receipt_for(changed)
        self.assertEqual(caught.exception.code, "conformance.not_member")

    def test_project_revision_and_canonical_report_are_required(self):
        value = report()
        receipt, binding, roots = receipt_for(value)
        self.refuse(
            "conformance.project_mismatch",
            receipt,
            binding,
            value,
            roots,
            expected=expectation(project_id="other"),
        )
        self.refuse(
            "conformance.revision_mismatch",
            receipt,
            binding,
            value,
            roots,
            expected=expectation(project_revision_identity=_id("other-revision")),
        )
        self.refuse(
            "conformance.report_invalid",
            receipt,
            binding,
            value,
            roots,
            report_bytes=_authoritative_bytes(value) + b" ",
        )


if __name__ == "__main__":
    unittest.main()

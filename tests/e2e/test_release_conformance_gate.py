"""The operable release path with a private test key, through the real gate.

Each Standard root receipt and the conformance receipt is signed with a private
test key, provisioned with a reviewed-shape trust policy, stored in a separate
HTTPS evidence store (a local TLS stand-in), read back, bound into its project's
release policy, installed as the current map and re-verified twice. The release
gate (``_require_authenticated_release_receipt``) then admits the conformance
receipt only against owner-derived expectations; foreign reports and foreign roots
refuse. The only substituted owners are the lock reader and planner, because the
fixture locks are not real component roots.
"""

from __future__ import annotations

import dataclasses
import json
import os
import unittest
from pathlib import Path
from unittest import mock

from literate_ai.adapters import release_conformance, release_evidence
from literate_ai.adapters.release_evidence_publication import (
    provision_release_evidence,
    publish_release_evidence,
)
from literate_ai.application.sample_conformance_binding import (
    authoritative_report_identity,
    sample_conformance_binding,
    sample_test_subject_identity,
    sample_test_suite_identity,
)
from literate_ai.application.tested_pin_binding_handoff import SampleConformanceHandoff
from literate_ai.contracts import (
    ProjectTestEvidence,
    ProjectTestReceipt,
    ProjectTestSummary,
    VersionedContentRef,
    canonical_json_bytes,
)
from literate_ai.project_releases import (
    ProjectReleaseError,
    _release_policy_path,
    _require_authenticated_release_receipt,
    load_release_policy,
)
from tests.e2e.test_sample_conformance_chain import (
    CONFORMANCE_POLICY,
    ROOT_POLICY,
    SampleConformanceChainTests,
    _finalize,
    _project,
)
from tests.support.fake_github_api import FakeGitHub
from tests.support.sample_conformance_fixtures import (
    COMMAND,
    LOCKS,
    PLAN,
    REQUEST,
    RUNNER,
    _id,
    _root_plan,
    report,
)
from tests.support.standard_tested_pin_fixtures import (
    NOW,
    STORE_ID,
    private_signer,
    signed_chain,
    trust_policy,
    verification_state,
)

RELEASE_POLICY = {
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
    "changelog": {"path": "CHANGELOG.md", "unreleased_heading": "## Unreleased"},
    "tag": {"prefix": "v", "signed": False},
    "remote": "origin",
    "provider": None,
}


class _Node:
    def __init__(self, revision):
        self.revision = type("Revision", (), {"identity": revision})()


class _Snapshot:
    def __init__(self, lock, revisions):
        nodes = tuple(_Node(item) for item in revisions)
        self.authority = type(
            "Authority",
            (),
            {"lock": type("Lock", (), {"identity": lock, "nodes": nodes})()},
        )()


def _fixture_snapshot(_root, source):
    sample, index = source["component_root"].split("/")[1:]
    lock, revisions = LOCKS[sample][int(index)]
    return _Snapshot(lock, revisions)


def _fixture_plan(snapshot):
    lock = snapshot.authority.lock.identity
    sample = next(s for s, value in LOCKS.items() if lock in dict(value))
    return _root_plan(sample, lock)


class ReleaseConformanceGateTests(SampleConformanceChainTests):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.api = FakeGitHub()
        cls.addClassCleanup(cls.api.close)
        cls.environment = mock.patch.dict(
            os.environ, {"SSL_CERT_FILE": str(cls.api.cert)}
        )
        cls.environment.start()
        cls.addClassCleanup(cls.environment.stop)
        cls.clock = mock.patch.object(release_evidence.time, "time", return_value=NOW)
        cls.clock.start()
        cls.addClassCleanup(cls.clock.stop)
        cls.owners = (
            mock.patch.object(
                release_conformance, "read_locked_snapshot", _fixture_snapshot
            ),
            mock.patch.object(release_conformance, "standard_plan", _fixture_plan),
        )
        for patcher in cls.owners:
            patcher.start()
            cls.addClassCleanup(patcher.stop)
        cls.store = f"{cls.api.origin}/evidence"

    @classmethod
    def publish(cls, project: Path, authority, candidate, binding, **extra):
        """Provision, store, read back, bind, install and re-verify one receipt."""

        if not _release_policy_path(project).exists():
            _release_policy_path(project).write_text(json.dumps(RELEASE_POLICY))
        provisioned = provision_release_evidence(
            project,
            policy=trust_policy(private_signer()),
            revocations=verification_state().revocations,
            store_id=STORE_ID,
            store_url=cls.store,
        )
        prepared = signed_chain(
            candidate, binding, project_authority=authority, **extra
        )
        publish_release_evidence(
            project,
            prepared,
            provisioned=provisioned,
            bearer_token="store-token",
            tls_context=cls.api.client_context,
            clock=lambda: NOW,
        )
        path = _release_policy_path(project)
        return json.loads(path.read_text())["authenticated_receipt"]

    def publish_roots(self, project, value):
        """One project per Standard root, each with its own published receipt.

        The root projects live under the conformance project's build directory,
        outside its authority, so the release policy names them project-relative.
        """

        receipts = {}
        base = project / "_build" / "conformance-roots"
        for number, (key, (candidate, binding)) in enumerate(
            sorted(self.root_receipts(value).items())
        ):
            root = base / f"root-{number}"
            authority = _project(root, ROOT_POLICY, standard=True)
            if authority != self.root_authority:
                raise AssertionError("root projects must share their authority")
            receipts[key] = {
                "project": root.relative_to(project).as_posix(),
                **self.publish(root, authority, candidate, binding),
            }
        return receipts

    def conformance_receipt(self, value, issued=None):
        evidence = {
            "lifecycle-plan": PLAN,
            "lifecycle-request": REQUEST,
            "lifecycle-command": COMMAND,
            "test-runner": RUNNER,
            "source-cache-decision": _id("decision"),
            "source-cache-lifecycle": _id("lifecycle"),
        }
        receipt = ProjectTestReceipt(
            project_id="literate-ai",
            project_revision_identity=self.revision,
            subject_identity=sample_test_subject_identity(value, self.revision),
            suite=VersionedContentRef(
                "test-suite",
                CONFORMANCE_POLICY.suite_id,
                CONFORMANCE_POLICY.suite_version,
                sample_test_suite_identity(value),
            ),
            outcome="passed",
            summary=ProjectTestSummary(12, 12, 0, 0),
            result_identity=authoritative_report_identity(value),
            evidence=tuple(
                ProjectTestEvidence(k, v) for k, v in sorted(evidence.items())
            ),
        )
        binding, roots = sample_conformance_binding(
            receipt, value, self.expected(issued or self.genuine)
        )
        evidence["tested-pin-binding"] = binding.identity
        receipt = dataclasses.replace(
            receipt,
            evidence=tuple(
                ProjectTestEvidence(k, v) for k, v in sorted(evidence.items())
            ),
        )
        candidate = _finalize(receipt, self.locks, REQUEST, COMMAND)
        authoritative = {k: v for k, v in value.items() if k != "operational_metrics"}
        handoff = SampleConformanceHandoff(
            candidate,
            binding,
            canonical_json_bytes(authoritative),
            tuple(sorted(roots.items())),
        )
        return candidate, binding, handoff.to_bytes()

    def release(self, project, value, roots, *, conformance=True, issued=None):
        candidate, binding, handoff = self.conformance_receipt(value, issued)
        receipt = self.publish(
            project,
            self.authority,
            candidate,
            binding,
            conformance_handoff=handoff,
        )
        if conformance:
            receipt["conformance"] = self.conformance_config(roots)
            path = _release_policy_path(project)
            policy = json.loads(path.read_text())
            policy["authenticated_receipt"] = receipt
            path.write_text(json.dumps(policy, indent=2) + "\n")
        _, policy = load_release_policy(project)
        return _require_authenticated_release_receipt(project, policy)

    def conformance_config(self, roots):
        samples = []
        for sample, locks in LOCKS.items():
            variants = ["c-make"] if sample == "native-cli" else ["python-bazel"]
            samples.append(
                {
                    "sample_id": sample,
                    "variants": variants,
                    "standard_variants": [] if sample == "native-cli" else variants,
                    "locks": [
                        {
                            "component_root": f"locks/{sample}/{index}",
                            "target": "host",
                            "flavor_selectors": [],
                        }
                        for index in range(len(locks))
                    ],
                }
            )
        index = {
            lock.uri: (sample, number)
            for sample, locks in LOCKS.items()
            for number, (lock, _) in enumerate(locks)
        }
        return {
            "plan_identity": PLAN.uri,
            "samples": samples,
            "roots": [
                {
                    "sample_id": sample,
                    "variant": variant,
                    "lock": index[lock][1],
                    "receipt": receipt,
                }
                for (sample, variant, lock), receipt in sorted(roots.items())
            ],
        }

    @classmethod
    def conformance_project(cls, name):
        project = Path(cls.temporary.name) / name
        authority = _project(project, CONFORMANCE_POLICY, standard=True)
        if authority != cls.authority:
            raise AssertionError("conformance projects must share their authority")
        return project

    def test_the_release_gate_admits_owner_derived_conformance(self):
        project = self.conformance_project("genuine")
        roots = self.publish_roots(project, report())
        self.assertTrue(self.release(project, report(), roots))

    def test_the_gate_refuses_without_reviewed_owners(self):
        project = self.conformance_project("unowned")
        roots = self.publish_roots(project, report())
        with self.assertRaises(ProjectReleaseError):
            self.release(project, report(), roots, conformance=False)

    def test_the_gate_refuses_a_foreign_report(self):
        # A self-consistent forged report and roots, against published genuine roots.
        forged = report()
        forged["samples"][0]["executions"][0]["nodes"][0][
            "artifact_export_identities"
        ] = [_id("foreign export").uri]
        project = self.conformance_project("foreign-report")
        roots = self.publish_roots(project, report())
        with self.assertRaises(ProjectReleaseError):
            self.release(project, forged, roots, issued=self.issue_roots(forged))

    def test_the_gate_refuses_a_foreign_root(self):
        forged = report()
        forged["samples"][0]["executions"][0]["aggregate_receipt_identity"] = _id(
            "foreign aggregate"
        ).uri
        project = self.conformance_project("foreign-root")
        foreign_roots = self.publish_roots(project, forged)
        with self.assertRaises(ProjectReleaseError):
            self.release(project, report(), foreign_roots)


# The inherited chain tests run in their own module.
for _name in list(vars(SampleConformanceChainTests)):
    if _name.startswith("test_"):
        setattr(ReleaseConformanceGateTests, _name, None)


if __name__ == "__main__":
    unittest.main()

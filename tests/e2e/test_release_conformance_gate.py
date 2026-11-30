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
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from literate_ai.adapters import release_conformance, release_evidence
from literate_ai.adapters.github_release_evidence_store import (
    GitHubReleaseEvidenceStore,
)
from literate_ai.adapters.project_validation import (
    validated_project_authority_identity,
)
from literate_ai.adapters.release_evidence_publication import (
    provision_release_evidence,
    publish_release_evidence,
    publish_revocations,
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
    rebuild_project_authority_identity,
)
from literate_ai.project_releases import (
    ProjectReleaseError,
    _release_policy_path,
    _require_authenticated_release_receipt,
    load_release_policy,
)
from literate_ai.security.evidence.records import REVOCATION_FLOOR_VERSION
from tests.e2e.test_sample_conformance_chain import (
    CONFORMANCE_POLICY,
    ROOT_POLICY,
    SampleConformanceChainTests,
    _finalize,
    _project,
)
from tests.support.fake_github_api import FakeGitHub
from tests.support.fixtures_test_project_cli import refresh_authority_review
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
    REPOSITORY,
    evidence_manifest,
    private_signer,
    signed_chain,
    trust_policy,
    verification_state,
)

REPOSITORY_NAME = REPOSITORY.removeprefix("https://github.com/")
GIT_IDENTITY = {
    "GIT_AUTHOR_NAME": "fixture",
    "GIT_AUTHOR_EMAIL": "fixture@example.test",
    "GIT_COMMITTER_NAME": "fixture",
    "GIT_COMMITTER_EMAIL": "fixture@example.test",
}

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
        # D53: the local revocation floors live in an isolated state root.
        cls.state = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.state.cleanup)
        cls.environment = mock.patch.dict(
            os.environ,
            {"SSL_CERT_FILE": str(cls.api.cert), "LITAI_STATE_DIR": cls.state.name},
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
        cls.stores = mock.patch.object(
            release_evidence,
            "_evidence_store",
            lambda repository, release: cls.store(repository, release),
        )
        cls.stores.start()
        cls.addClassCleanup(cls.stores.stop)
        # The revocations release an owner maintains.
        publish_revocations(
            {
                "repository": REPOSITORY_NAME,
                "revocations_release": "evidence-revocations",
            },
            verification_state().revocations,
            token="test-token",
            head="0" * 40,
            store=cls.store,
        )

    @classmethod
    def store(cls, repository, release, *, token=None, target=None):
        return GitHubReleaseEvidenceStore(
            repository,
            release,
            token=token,
            writable=token is not None,
            target_commitish=target,
            api=cls.api.origin,
            uploads=cls.api.origin,
            tls_context=cls.api.client_context,
            asset_host_suffixes=("127.0.0.1",),
        )

    @classmethod
    def configure(
        cls,
        project: Path,
        tag_prefix: str,
        *,
        conformance=None,
        revocations_release="evidence-revocations",
    ) -> dict:
        """Step 0: reviewed configuration, committed before the release commit."""

        # A new profile requires the D53 signed revocation floor.
        binding = provision_release_evidence(
            project,
            policy=dataclasses.replace(
                trust_policy(private_signer()),
                revocation_floor=REVOCATION_FLOOR_VERSION,
            ),
            repository=REPOSITORY_NAME,
            tag_prefix=tag_prefix,
            revocations_release=revocations_release,
        )
        policy = dict(RELEASE_POLICY)
        policy["authenticated_receipt"] = {
            **binding,
            **({"conformance": conformance} if conformance else {}),
        }
        _release_policy_path(project).write_text(json.dumps(policy, indent=2) + "\n")
        return binding

    @classmethod
    def commit_and_tag(cls, project: Path, tag: str) -> str:
        """Step 1: the release commit and its tag; returns the exact head."""

        def git(*arguments):
            return subprocess.run(
                ["git", "-C", str(project), *arguments],
                check=True,
                capture_output=True,
                text=True,
                env={**os.environ, **GIT_IDENTITY},
            ).stdout.strip()

        git("init", "-q")
        # Build outputs (and the nested root projects) are ignored, as in the
        # framework's own repository.
        ignore = project / ".gitignore"
        if not ignore.exists():
            ignore.write_text("_build/\n")
        git("add", "-A")
        git("commit", "-q", "-m", "release")
        # No release tag: only the release owner creates it, after the gate.
        del tag
        return git("rev-parse", "HEAD")

    @classmethod
    def publish(cls, project: Path, head, authority, candidate, binding, **extra):
        """Steps 2-5: sign this exact head, store, read back, publish, re-verify."""

        from literate_ai.adapters.revocation_floor import (
            observe_revocation_floor,
            revocation_store_key,
        )
        from literate_ai.project_releases import load_release_policy

        # The producer signs the newest revocations version it observed.
        revocations = load_release_policy(project)[1].authenticated_receipt[
            "revocations_release"
        ]
        extra.setdefault(
            "revocation_floor",
            observe_revocation_floor(
                cls.store(REPOSITORY_NAME, revocations),
                revocation_store_key(REPOSITORY_NAME, revocations),
            ),
        )
        prepared = signed_chain(
            candidate,
            binding,
            project_authority=authority,
            manifest=evidence_manifest(head=head),
            **extra,
        )
        return publish_release_evidence(
            project,
            prepared,
            token="test-token",
            store=cls.store,
            clock=lambda: NOW,
        )

    def publish_roots(self, project, value, *, publish=True):
        """One project per Standard root, each with its own exact-head evidence.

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
            prefix = f"root{number}-"
            root_binding = self.configure(root, prefix)
            if (
                validated_project_authority_identity(
                    root, synchronize_source_intelligence=False
                )
                != self.root_authority
            ):
                raise AssertionError("root projects must share their authority")
            head = self.commit_and_tag(root, f"{prefix}{project.name}")
            if publish:
                self.publish(root, head, authority, candidate, binding)
            receipts[key] = {
                "project": root.relative_to(project).as_posix(),
                **root_binding,
            }
        return receipts

    def conformance_receipt(self, value, issued=None, revision=None):
        revision = revision or self.revision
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
            project_revision_identity=revision,
            subject_identity=sample_test_subject_identity(value, revision),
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
            receipt,
            value,
            self.expected(issued or self.genuine, project_revision_identity=revision),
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

    def release(
        self,
        project,
        value,
        roots,
        *,
        conformance=True,
        issued=None,
        revocations_release="evidence-revocations",
    ):
        candidate, binding, handoff = self.conformance_receipt(value, issued)
        self.configure(
            project,
            "v",
            conformance=self.conformance_config(roots) if conformance else None,
            revocations_release=revocations_release,
        )
        head = self.commit_and_tag(project, f"v1-{project.name}")
        self.publish(
            project,
            head,
            self.authority,
            candidate,
            binding,
            conformance_handoff=handoff,
        )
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

    def test_the_sequence_is_acyclic_and_exact_head(self):
        project = self.conformance_project("exact-head")
        roots = self.publish_roots(project, report())
        self.assertTrue(self.release(project, report(), roots))
        _, policy = load_release_policy(project)
        # Publication tracked nothing: the checkout is clean at the tagged head.
        self.assertEqual(
            subprocess.run(
                ["git", "-C", str(project), "status", "--porcelain", "-uno"],
                capture_output=True,
                text=True,
                check=True,
            ).stdout,
            "",
        )
        # A new commit moves HEAD off the tag: the evidence is not this head's.
        (project / "CHANGELOG.md").write_text("later\n")
        subprocess.run(
            ["git", "-C", str(project), "commit", "-qam", "later"],
            check=True,
            env={**os.environ, **GIT_IDENTITY},
        )
        with self.assertRaises(ProjectReleaseError):
            _require_authenticated_release_receipt(project, policy)

    def test_untracked_authored_source_refuses(self):
        project = self.conformance_project("untracked")
        roots = self.publish_roots(project, report())
        self.assertTrue(self.release(project, report(), roots))
        _, policy = load_release_policy(project)
        (project / "stray_source.py").write_text("print('unreviewed')\n")
        with self.assertRaises(ProjectReleaseError):
            _require_authenticated_release_receipt(project, policy)
        (project / "stray_source.py").unlink()
        # Ignored build outputs are legitimate.
        (project / "_build" / "output.txt").write_text("built\n")
        self.assertTrue(_require_authenticated_release_receipt(project, policy))

    def test_revocations_rotate_forward_only_and_revoke_old_receipts(self):
        from literate_ai.adapters.github_release_evidence_store import (
            current_revocations,
        )
        from literate_ai.contracts.identity import ContentIdentity
        from literate_ai.security.evidence.trust import EvidenceRevocations

        release = "evidence-revocations-rotation"
        binding = {"repository": REPOSITORY_NAME, "revocations_release": release}
        first = verification_state().revocations
        self.assertEqual(
            publish_revocations(
                binding, first, token="test-token", head="0" * 40, store=self.store
            ),
            1,
        )
        project = self.conformance_project("rotation")
        roots = self.publish_roots(project, report())
        self.assertTrue(
            self.release(project, report(), roots, revocations_release=release)
        )
        _, policy = load_release_policy(project)
        key = ContentIdentity.parse_uri(private_signer().key_identity)
        revoking = EvidenceRevocations(
            first.issued_at + 10, first.expires_at, (key,), (), ()
        )
        self.assertEqual(
            publish_revocations(
                binding, revoking, token="test-token", head="0" * 40, store=self.store
            ),
            2,
        )
        # A fresh reader sees the new version, and the old receipt is refused.
        current, version, _ = current_revocations(self.store(REPOSITORY_NAME, release))
        self.assertEqual((current, version), (revoking, 2))
        with self.assertRaises(ProjectReleaseError):
            _require_authenticated_release_receipt(project, policy)
        # Rollback or dropping a revocation never publishes.
        for document in (
            EvidenceRevocations(first.issued_at + 20, first.expires_at, (), (), ()),
            EvidenceRevocations(first.issued_at, first.expires_at, (key,), (), ()),
        ):
            with self.assertRaises(ValueError):
                publish_revocations(
                    binding,
                    document,
                    token="test-token",
                    head="0" * 40,
                    store=self.store,
                )
        self.assertEqual(
            current_revocations(self.store(REPOSITORY_NAME, release))[1], 2
        )

    def test_a_revocation_landing_during_verification_refuses_that_call(self):
        from literate_ai.contracts.identity import ContentIdentity
        from literate_ai.security.evidence.trust import EvidenceRevocations

        release = "evidence-revocations-midflight"
        binding = {"repository": REPOSITORY_NAME, "revocations_release": release}
        first = verification_state().revocations
        publish_revocations(
            binding, first, token="test-token", head="0" * 40, store=self.store
        )
        project = self.conformance_project("midflight")
        roots = self.publish_roots(project, report())
        self.assertTrue(
            self.release(project, report(), roots, revocations_release=release)
        )
        _, policy = load_release_policy(project)
        key = ContentIdentity.parse_uri(private_signer().key_identity)
        original = release_evidence.live_revocation_state._current
        landed = []

        def hook(state):
            # The first real state read completes, then a second revocation
            # version lands before the final accept.
            result = original(state)
            if not landed:
                landed.append(
                    publish_revocations(
                        binding,
                        EvidenceRevocations(
                            first.issued_at + 10, first.expires_at, (key,), (), ()
                        ),
                        token="test-token",
                        head="0" * 40,
                        store=self.store,
                    )
                )
            return result

        with mock.patch.object(
            release_evidence.live_revocation_state, "_current", hook
        ):
            with self.assertRaises(ProjectReleaseError):
                _require_authenticated_release_receipt(project, policy)
        self.assertEqual(landed, [2])

    def test_assets_download_directly_or_by_one_redirect_only(self):
        from literate_ai.contracts.blobs import BlobRef
        from literate_ai.security.evidence import EvidenceStorageError

        content = b"evidence object"
        reference = BlobRef(
            __import__("hashlib").sha256(content).hexdigest(),
            len(content),
            media_type="application/octet-stream",
        )
        writer = self.store(
            REPOSITORY_NAME, "evidence-modes", token="test-token", target="0" * 40
        )
        writer.put_bytes(content, media_type="application/octet-stream")
        try:
            for mode in ("redirect", "direct"):
                with self.subTest(mode=mode):
                    self.api.state["asset_mode"] = mode
                    reader = self.store(REPOSITORY_NAME, "evidence-modes")
                    self.assertEqual(reader.get_bytes(reference), content)
            self.api.state["asset_mode"] = "chain"
            with self.assertRaises(EvidenceStorageError):
                self.store(REPOSITORY_NAME, "evidence-modes").get_bytes(reference)
            self.api.state["asset_mode"] = "redirect"
            foreign = GitHubReleaseEvidenceStore(
                REPOSITORY_NAME,
                "evidence-modes",
                api=self.api.origin,
                tls_context=self.api.client_context,
                asset_host_suffixes=("assets.example.test",),
            )
            with self.assertRaises(EvidenceStorageError):
                foreign.get_bytes(reference)
            blob_requests = [
                headers
                for method, path, *headers in self.api.state["requests"]
                if method == "GET" and path.startswith("/blob/")
            ]
            self.assertTrue(blob_requests)
            self.assertFalse(
                [h for h in blob_requests if h and "Authorization" in h[0]]
            )
        finally:
            self.api.state["asset_mode"] = "redirect"

    def test_public_lifecycle_plan_evidence_check_publish_readback(self):
        """The unchanged release owners around head-bound evidence, with real git.

        Lightweight seams only: the release gate argv is ``true`` and there is no
        provider; the remote is a local bare repository.
        """

        from literate_ai.project_releases import (
            check_release,
            create_release_plan,
            prepare_release,
            publish_release,
        )

        project = self.conformance_project("lifecycle")
        roots = self.publish_roots(project, report())
        (project / "CHANGELOG.md").write_text(
            "# Changelog\n\n## Unreleased\n\n- Qualified conformance.\n"
        )
        self.configure(project, "v", conformance=self.conformance_config(roots))
        # The repository-state-free policy schema: no main_state pre-release seam.
        path = _release_policy_path(project)
        policy_document = json.loads(path.read_text())
        policy_document["schema"] = "literate-ai/release-policy@1"
        path.write_text(json.dumps(policy_document, indent=2) + "\n")
        head = self.commit_and_tag(project, "unused")
        remote = project.parent / "lifecycle-remote.git"

        def git(*arguments, cwd=project):
            return subprocess.run(
                ["git", "-C", str(cwd), *arguments],
                check=True,
                capture_output=True,
                text=True,
                env={**os.environ, **GIT_IDENTITY},
            ).stdout.strip()

        git("branch", "-M", "main")
        git("init", "-q", "--bare", str(remote), cwd=project.parent)
        git("remote", "add", "origin", str(remote))
        git("push", "-q", "-u", "origin", "main")
        git("symbolic-ref", "HEAD", "refs/heads/main", cwd=remote)
        # 1. Plan with the unchanged owner; the release tag does not exist yet.
        plan = create_release_plan(project, transition="patch", explicit_version=None)
        plan_path = project.parent / "lifecycle-plan.json"
        plan_path.write_text(json.dumps(plan))
        prepare_release(project, plan_path)
        # The version bump changes project authority; its review is refreshed
        # in the same prepare commit, and the evidence is for that head.
        refresh_authority_review(project)
        authority = validated_project_authority_identity(
            project, synchronize_source_intelligence=False
        )
        revision = rebuild_project_authority_identity(authority, self.locks)
        git("add", "-A")
        git("commit", "-q", "-m", f"Prepare {plan['next_version']}")
        git("push", "-q", "origin", "main")
        head = git("rev-parse", "HEAD")
        self.assertEqual(git("tag", "--list"), "")
        # 2. Evidence for exactly the prepared head, before the release check.
        candidate, binding, handoff = self.conformance_receipt(
            report(), revision=revision
        )
        self.publish(
            project,
            head,
            authority,
            candidate,
            binding,
            conformance_handoff=handoff,
        )
        # 3. The unchanged release check authenticates it with every gate.
        prepared_path = project.parent / "lifecycle-prepared.json"
        checked = check_release(project, plan_path, output=prepared_path)
        self.assertTrue(checked["authenticated_receipt_identity"])
        self.assertEqual(git("tag", "--list"), "")
        # 4. Only the release owner creates the tag, at the authenticated head.
        receipt = publish_release(project, prepared_path, authorize_external_write=True)
        self.assertEqual(receipt["revision"], head)
        self.assertEqual(
            git("rev-parse", f"refs/tags/{plan['tag']}^{{}}", cwd=remote), head
        )
        # 5. Post-publication readback from the same store.
        _, policy = load_release_policy(project)
        self.assertEqual(
            _require_authenticated_release_receipt(project, policy),
            checked["authenticated_receipt_identity"],
        )

    def prepared_release(self, name):
        """Plan and prepare with the unchanged owners; sign nothing yet.

        COMPONENT SCOPE: this class patches the lock reader and the Standard
        planner (setUpClass), so the evidence-run tests built on this helper
        prove the coordinator's sequencing and refusals, not the actual-owner
        chain. The actual-owner proof is the single final combined control
        (batch-plan item 67); test_release_conformance_actual_owners covers
        the unpatched owners on a real component root.

        Returns the project, the plan path, the prepared head, a git helper and
        a function that signs this project's conformance matrix for a head.
        """

        from literate_ai.project_releases import create_release_plan, prepare_release

        project = self.conformance_project(name)
        roots = self.publish_roots(project, report())
        (project / "CHANGELOG.md").write_text(
            "# Changelog\n\n## Unreleased\n\n- Qualified conformance.\n"
        )
        self.configure(project, "v", conformance=self.conformance_config(roots))
        path = _release_policy_path(project)
        policy_document = json.loads(path.read_text())
        policy_document["schema"] = "literate-ai/release-policy@1"
        path.write_text(json.dumps(policy_document, indent=2) + "\n")
        self.commit_and_tag(project, "unused")
        remote = project.parent / f"{name}-remote.git"

        def git(*arguments, cwd=project):
            return subprocess.run(
                ["git", "-C", str(cwd), *arguments],
                check=True,
                capture_output=True,
                text=True,
                env={**os.environ, **GIT_IDENTITY},
            ).stdout.strip()

        git("branch", "-M", "main")
        git("init", "-q", "--bare", str(remote), cwd=project.parent)
        git("remote", "add", "origin", str(remote))
        git("push", "-q", "-u", "origin", "main")
        git("symbolic-ref", "HEAD", "refs/heads/main", cwd=remote)
        plan = create_release_plan(project, transition="patch", explicit_version=None)
        plan_path = project.parent / f"{name}-plan.json"
        plan_path.write_text(json.dumps(plan))
        prepare_release(project, plan_path)
        refresh_authority_review(project)
        authority = validated_project_authority_identity(
            project, synchronize_source_intelligence=False
        )
        revision = rebuild_project_authority_identity(authority, self.locks)
        git("add", "-A")
        git("commit", "-q", "-m", f"Prepare {plan['next_version']}")
        git("push", "-q", "origin", "main")
        head = git("rev-parse", "HEAD")

        def sign(for_head=head, project_authority=authority, **extra):
            from literate_ai.adapters.release_evidence_publication import (
                producer_revocation_floor,
            )

            candidate, binding, handoff = self.conformance_receipt(
                report(), revision=revision
            )
            # D53: the producer's own floor path, as scripts/receipt_evidence.py
            # sign uses it (the tracked policy requires the floor).
            extra.setdefault(
                "revocation_floor", producer_revocation_floor(project, store=self.store)
            )
            return signed_chain(
                candidate,
                binding,
                project_authority=project_authority,
                manifest=evidence_manifest(head=for_head),
                conformance_handoff=handoff,
                **extra,
            )

        return project, plan, plan_path, head, git, sign

    def run_evidence(self, project, plan_path, prepared):
        from literate_ai.adapters.release_evidence_run import run_release_evidence

        return run_release_evidence(
            project,
            plan_path,
            prepared,
            token="test-token",
            output=project.parent / f"{project.name}-checked.json",
            store=self.store,
            clock=lambda: NOW,
        )

    def published(self, project, head):
        _, policy = load_release_policy(project)
        binding = policy.authenticated_receipt
        release = release_evidence.evidence_release(project, binding)
        store = self.store(REPOSITORY_NAME, release)
        try:
            store.get_named(f"current-{head}.json")
        except Exception:  # noqa: BLE001 - absent means not published
            return False
        return True

    def test_the_evidence_run_publishes_then_passes_the_real_check(self):
        from literate_ai.adapters.release_evidence_run import STEPS
        from literate_ai.project_releases import publish_release

        project, plan, plan_path, head, git, sign = self.prepared_release("run-ok")
        record = self.run_evidence(project, plan_path, sign())
        self.assertEqual(record["steps"], list(STEPS))
        self.assertEqual(record["head"], head)
        self.assertEqual(record["publication"]["head"], head)
        self.assertTrue(record["authenticated_receipt_identity"])
        # The run never tags; only the unchanged release owner does, afterwards.
        self.assertEqual(git("tag", "--list"), "")
        receipt = publish_release(
            project,
            project.parent / "run-ok-checked.json",
            authorize_external_write=True,
        )
        self.assertEqual(receipt["revision"], head)
        self.assertEqual(git("tag", "--list"), plan["tag"])

    def test_the_evidence_run_stops_at_the_first_refusing_step(self):
        from literate_ai.adapters.release_evidence_run import ReleaseEvidenceRunError

        project, _plan, plan_path, head, git, sign = self.prepared_release("run-no")
        output = project.parent / "run-no-checked.json"
        # head: a matrix signed for another head, or an authored untracked file.
        with self.assertRaises(ReleaseEvidenceRunError) as caught:
            self.run_evidence(project, plan_path, sign(for_head="c" * 40))
        self.assertEqual(
            (caught.exception.step, caught.exception.completed), ("head", ())
        )
        (project / "stray.md").write_text("untracked authored source\n")
        with self.assertRaises(ReleaseEvidenceRunError) as caught:
            self.run_evidence(project, plan_path, sign())
        self.assertEqual(caught.exception.step, "head")
        (project / "stray.md").unlink()
        # publish: the matrix names another project authority; nothing is
        # published and the release check never runs.
        with self.assertRaises(ReleaseEvidenceRunError) as caught:
            self.run_evidence(project, plan_path, sign(project_authority=_id("other")))
        self.assertEqual(
            (caught.exception.step, caught.exception.completed), ("publish", ("head",))
        )
        self.assertFalse(output.exists())
        # check: published evidence, but the release plan is not this release's.
        changed = json.loads(plan_path.read_text())
        changed["next_version"] = "9.9.9"
        stale = project.parent / "run-no-stale-plan.json"
        stale.write_text(json.dumps(changed))
        with self.assertRaises(ReleaseEvidenceRunError) as caught:
            self.run_evidence(project, stale, sign())
        self.assertEqual(
            (caught.exception.step, caught.exception.completed),
            ("check", ("head", "publish")),
        )
        self.assertTrue(self.published(project, head))
        self.assertEqual(git("tag", "--list"), "")

    def test_the_producer_floor_follows_the_tracked_policy(self):
        from literate_ai.adapters.release_evidence_publication import (
            producer_revocation_floor,
        )
        from literate_ai.adapters.revocation_floor import (
            observe_revocation_floor,
            revocation_store_key,
        )

        project = self.conformance_project("producer-floor")
        self.configure(project, "v")
        key = revocation_store_key(REPOSITORY_NAME, "evidence-revocations")
        floor = producer_revocation_floor(project, store=self.store)
        self.assertEqual(
            floor,
            observe_revocation_floor(
                self.store(REPOSITORY_NAME, "evidence-revocations"), key
            ),
        )
        # An old (pre-D53) profile keeps its bytes and behaviour: no floor, and
        # the revocations store is not even read.
        old = trust_policy(private_signer())
        self.assertIsNone(old.revocation_floor)
        policy_file = project / "release-evidence" / "policy.json"
        policy_file.write_bytes(canonical_json_bytes(old.to_dict()) + b"\n")
        path = _release_policy_path(project)
        document = json.loads(path.read_text())
        document["authenticated_receipt"]["policy_identity"] = old.identity.uri
        path.write_text(json.dumps(document, indent=2) + "\n")
        before = len(self.api.state["requests"])
        self.assertIsNone(producer_revocation_floor(project, store=self.store))
        self.assertEqual(len(self.api.state["requests"]), before)

    def test_publication_refuses_a_signed_floor_the_store_rolled_back(self):
        from literate_ai.adapters.revocation_floor import (
            RevocationFloorError,
            revocation_store_key,
        )
        from literate_ai.security.evidence.records import RevocationFloor

        project, _plan, _plan_path, head, _git, sign = self.prepared_release(
            "floor-rollback"
        )
        # The producer observed a version the store no longer holds.
        ahead = RevocationFloor(
            revocation_store_key(REPOSITORY_NAME, "evidence-revocations"),
            99,
            "0" * 64,
        )
        with self.assertRaises(RevocationFloorError) as caught:
            publish_release_evidence(
                project,
                sign(revocation_floor=ahead),
                token="test-token",
                store=self.store,
                clock=lambda: NOW,
            )
        self.assertEqual(caught.exception.code, "evidence.revocations.rolled-back")
        self.assertFalse(self.published(project, head))

    def test_evidence_for_another_revision_is_never_published(self):
        project = self.conformance_project("other-revision")
        roots = self.publish_roots(project, report(), publish=False)
        candidate, binding, handoff = self.conformance_receipt(report())
        self.configure(project, "v", conformance=self.conformance_config(roots))
        self.commit_and_tag(project, f"v1-{project.name}")
        with self.assertRaises(ValueError):
            self.publish(
                project,
                "b" * 40,
                self.authority,
                candidate,
                binding,
                conformance_handoff=handoff,
            )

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

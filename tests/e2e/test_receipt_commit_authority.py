"""D55: a receipt-only commit keeps a genuinely finalized candidate current.

A small real project goes through the actual owners on the CURRENT code:
- the project authority review (``record_project_authority_review``);
- ``litai rebuild`` (planner, Component locks, lifecycle driver, finalization);
- ``litai project test-receipt update`` (the existing promotion route);
- ``litai project test-receipt require-current`` (the existing assertion).

Nothing here fabricates a receipt, writes one by another route, or patches the
validated authority identity. The only fixture is the existing rebuild CLI
fixture project and its declared lifecycle driver.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from literate_ai.adapters.component_lock_application import (
    rebuild_project_authority_identity,
)
from literate_ai.adapters.project_initialization import record_project_authority_review
from literate_ai.adapters.project_validation import validated_project_authority_identity
from literate_ai.contracts import ContentIdentity
from literate_ai.projects import ProjectConfigurationStore
from tests.e2e import test_cli_rebuild as rebuild_fixture


@unittest.skipUnless(shutil.which("git"), "Git is required for the commit boundary")
class ReceiptCommitAuthorityTests(unittest.TestCase):
    setUpClass = classmethod(rebuild_fixture.RebuildCliTests.setUpClass.__func__)
    _project = rebuild_fixture.RebuildCliTests._project

    def git(self, *arguments: str) -> str:
        return subprocess.run(
            ("git", "-C", str(self.project), *arguments),
            check=True,
            capture_output=True,
            text=True,
        ).stdout.strip()

    def commit(self, message: str, *paths: str) -> str:
        self.git("add", "--", *paths)
        self.git(
            "-c",
            "user.name=fixture",
            "-c",
            "user.email=fixture@local",
            "commit",
            "-q",
            "-m",
            message,
        )
        return self.git("rev-parse", "HEAD")

    def require_current(self) -> tuple[int, dict[str, object]]:
        return rebuild_fixture.invoke(
            "project", "test-receipt", "require-current", "--project", str(self.project)
        )

    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.project = self._project(self.root)
        self.receipt = (
            ProjectConfigurationStore(self.project).read().definition.test_receipt
        )
        record_project_authority_review(self.project)
        self.git("init", "-q")
        self.base = self.commit("P: the reviewed project before its receipt", ".")
        self.base_identity = validated_project_authority_identity(self.project)
        candidate = self.root / "candidate.json"
        status, envelope = rebuild_fixture.invoke(
            "rebuild", ".", "--project", str(self.project),
            "--runtime-root", str(self.root / "runtime"),
            "--candidate-receipt", str(candidate),
            "--allow-host-execution",
        )  # fmt: skip
        self.assertEqual(status, 0, envelope)
        self.assertEqual(
            envelope["result"]["validated_project_authority_identity"],
            self.base_identity.uri,
        )
        status, envelope = rebuild_fixture.invoke(
            "project", "test-receipt", "update", str(candidate),
            "--project", str(self.project),
        )  # fmt: skip
        self.assertEqual(status, 0, envelope)
        # The promotion wrote exactly the tracked receipt and nothing else.
        self.assertEqual(self.git("status", "--porcelain"), f"?? {self.receipt}")
        self.finalized = json.loads((self.project / self.receipt).read_bytes())
        self.assertEqual(
            self.finalized["schema"],
            "urn:literate-ai:schema:v1:project-test-receipt-finalized-candidate",
        )
        self.receipt_commit = self.commit("A: record the receipt", self.receipt)

    def test_a_receipt_only_commit_excludes_the_receipt_from_the_authority(self):
        changed = self.git("diff", "--name-only", self.base, self.receipt_commit)
        self.assertEqual(changed, self.receipt)
        # P -> A: the validated authority identity, computed by the current
        # owner, is the same before and after the receipt-only commit.
        self.assertEqual(
            validated_project_authority_identity(self.project), self.base_identity
        )
        status, envelope = self.require_current()
        self.assertEqual(status, 0, envelope)
        result = envelope["result"]
        # The finalized-candidate binding (test_receipts._tracked_project_revision)
        # is what is checked: the validated identity bound to the candidate's
        # Component locks, not the bare validated identity.
        locks = tuple(
            ContentIdentity.parse_uri(item)
            for item in self.finalized["component_lock_identities"]
        )
        bound = rebuild_project_authority_identity(self.base_identity, locks)
        self.assertEqual(result["current_project_revision_identity"], bound.uri)
        self.assertEqual(result["project_revision_identity"], bound.uri)
        self.assertNotEqual(bound, self.base_identity)
        self.assertEqual(result["component_lock_count"], len(locks))

    def test_an_unfinalized_receipt_is_refused(self):
        path = self.project / self.receipt
        path.write_text(json.dumps(self.finalized["receipt"]), encoding="utf-8")
        status, envelope = self.require_current()
        self.assertEqual(status, 2, envelope)
        self.assertEqual(envelope["error"]["code"], "project.test_receipt_invalid")

    def test_a_candidate_bound_to_other_locks_is_refused(self):
        tampered = dict(self.finalized)
        locks = list(tampered["component_lock_identities"])
        locks[0] = "sha256:" + "0" * 64
        tampered["component_lock_identities"] = locks
        (self.project / self.receipt).write_text(json.dumps(tampered), encoding="utf-8")
        status, envelope = self.require_current()
        self.assertEqual(status, 2, envelope)
        # The envelope's own identity covers its lock set: a candidate rebound
        # to other locks is not a finalized candidate at all.
        self.assertEqual(envelope["error"]["code"], "project.test_receipt_invalid")

    def test_a_mutated_authority_is_stale(self):
        documents = sorted(
            path
            for path in (self.project / "litai" / "docs").rglob("*.md")
            if "design-traceability" not in path.name
        )
        document = documents[0]
        document.write_text(
            document.read_text(encoding="utf-8") + "\nAuthority changed.\n",
            encoding="utf-8",
        )
        record_project_authority_review(self.project)
        self.assertNotEqual(
            validated_project_authority_identity(self.project), self.base_identity
        )
        status, envelope = self.require_current()
        self.assertEqual(status, 2, envelope)
        self.assertEqual(envelope["error"]["code"], "project.test_receipt_stale")

    def test_a_file_outside_the_authority_inventory_does_not_bind(self):
        """Pins the historical CHANGELOG observation on the current owner.

        A root CHANGELOG.md is outside every authority root (documentation
        roots, Components, flavors, skills, workflows, routing, the project
        definition), so the identity the receipt binds does not change.
        """

        (self.project / "CHANGELOG.md").write_text(
            "# Changelog\n\n## 9.9.9\n", encoding="utf-8"
        )
        self.commit("CHANGELOG only", "CHANGELOG.md")
        self.assertEqual(
            validated_project_authority_identity(self.project), self.base_identity
        )
        status, envelope = self.require_current()
        self.assertEqual(status, 0, envelope)


if __name__ == "__main__":
    unittest.main()

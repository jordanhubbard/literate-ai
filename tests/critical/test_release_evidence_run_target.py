"""W8: the evidence run passes the caller's release-check target through."""

from __future__ import annotations

import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

from literate_ai.adapters import release_evidence, release_evidence_publication
from literate_ai.adapters.release_evidence_run import run_release_evidence

HEAD = "a" * 40


def prepared():
    requirement = types.SimpleNamespace(
        expectation=types.SimpleNamespace(revision=HEAD)
    )
    return types.SimpleNamespace(
        plan=types.SimpleNamespace(requirements=(requirement,))
    )


class EvidenceRunTargetTests(unittest.TestCase):
    def run_with(self, **options):
        calls = []

        def check(project, plan_path, *, output, target=None):
            calls.append(target)
            return {"authenticated_receipt_identity": "sha256:" + "b" * 64}

        with (
            tempfile.TemporaryDirectory() as directory,
            mock.patch.object(release_evidence, "exact_clean_head", lambda _: HEAD),
            mock.patch.object(
                release_evidence_publication,
                "publish_release_evidence",
                lambda *a, **k: {"head": HEAD},
            ),
            mock.patch("literate_ai.project_releases.check_release", check),
        ):
            record = run_release_evidence(
                Path(directory),
                Path(directory) / "plan.json",
                prepared(),
                token="t",
                output=Path(directory) / "checked.json",
                **options,
            )
        return calls, record

    def test_an_explicit_target_reaches_the_release_check(self):
        calls, record = self.run_with(target="github")
        self.assertEqual(calls, ["github"])
        self.assertEqual(record["target"], "github")

    def test_no_target_keeps_the_owner_default(self):
        calls, record = self.run_with()
        self.assertEqual(calls, [None])
        self.assertIsNone(record["target"])


if __name__ == "__main__":
    unittest.main()

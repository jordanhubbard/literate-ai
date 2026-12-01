"""Codex bracket counter (codex-core13-bracket-currentness-counter.json) as a
regression: genuine ``issue_predecessor`` registry objects with modelled owner
callbacks over a real private file. The later link's callback changes the
earlier link's bound input, asks for the earlier link's proof, then restores
it. The NESTED proof must refuse typed (each-boundary contract); the bracket
short-circuit of ae6949e91 accepted it and is reverted."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from literate_ai.adapters.project_layout_planning import ProjectLayoutPlanError
from literate_ai.adapters.project_layout_predecessor import issue_predecessor


class NestedBoundaryProofCounterTests(unittest.TestCase):
    def test_nested_earlier_proof_while_changed_refuses_typed(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            witness = root / "earlier-input"
            witness.write_text("good")
            events = []

            def earlier_current():
                if witness.read_text() != "good":
                    events.append("earlier refused")
                    raise ProjectLayoutPlanError(
                        "plan_stale", "the earlier predecessor's inputs changed"
                    )
                events.append("earlier good")

            def issue(owner, current, previous=None):
                return issue_predecessor(
                    owner=owner,
                    plan_identity="sha256:" + ("1" if previous is None else "2") * 64,
                    root=root,
                    root_node=(0, 0),
                    created={},
                    contents={},
                    renamed={},
                    removed={},
                    snapshot=None,
                    context=None,
                    current=current,
                    previous=previous,
                )

            earlier = issue("earlier", earlier_current)

            def later_current():
                witness.write_text("changed")
                try:
                    earlier.require_current()
                    events.append("NESTED ACCEPTED WHILE CHANGED")
                finally:
                    witness.write_text("good")

            later = issue("later", later_current, earlier)
            with self.assertRaises(ProjectLayoutPlanError) as caught:
                later.require_current()
            self.assertEqual(caught.exception.code, "project.layout.plan_stale")
            self.assertNotIn("NESTED ACCEPTED WHILE CHANGED", events)
            self.assertIn("earlier refused", events)
            self.assertEqual(witness.read_text(), "good")


if __name__ == "__main__":
    unittest.main()

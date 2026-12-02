"""Source-intelligence recovery uses the metadata owner's closed registry."""

import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from literate_ai.adapters import project_layout_migration as metadata
from literate_ai.adapters import project_layout_source_intelligence_step as source
from literate_ai.adapters.project_layout_planning import ProjectLayoutPlanError


class SourceIntelligenceResidueRegistrationTests(unittest.TestCase):
    def test_replaced_decoder_refuses_before_any_journal_walk(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            self.assertEqual(
                metadata._successor_residue(root, root / "litai", ()), set()
            )
            replacement = Mock(return_value={"foreign"})
            with patch.object(source, "admit_source_index_residue", replacement):
                with self.assertRaises(ProjectLayoutPlanError) as raised:
                    metadata._successor_residue(root, root / "litai", ())
            self.assertEqual(raised.exception.code, "project.layout.recovery_conflict")
            replacement.assert_not_called()


if __name__ == "__main__":
    unittest.main()

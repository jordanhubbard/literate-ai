"""Recovery history admission is by owner decoder, never by name.

``retained_recovery_history`` admits a compensated update's retained
evidence (a ``compensated-update-<inode>`` envelope, a ``rolled-back-<inode>``
journal and its preserved ``future``) only when the envelope and metadata
owners' own decoders prove it. Here every entry carries the right names and
a moved framework coordinate in its bytes, but is FOREIGN: one names the
wrong inode; the others name their real inode yet carry no record the
decoders accept. Nothing is admitted, so each file stays an ordinary member
of every consumer census (the framework owner's consumer scan still reports
it). The positive (genuine history is admitted and the fresh re-plan
applies) is ``LegacyCompositeUpdateJourneyTests``. CURRENT-source; DEV.
"""

from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path


def _inode_named(container: Path, prefix: str) -> Path:
    staging = container / f"{prefix}staging"
    staging.mkdir(mode=0o700)
    named = container / f"{prefix}{staging.lstat().st_ino}"
    os.rename(staging, named)
    return named


@unittest.skipUnless(os.name == "posix", "POSIX fixture")
class ForeignRecoveryHistoryTests(unittest.TestCase):
    def test_foreign_history_with_owner_names_admits_nothing(self):
        from literate_ai.adapters.project_layout_migration import (
            layout_coordination,
            retained_recovery_history,
        )

        moved = json.dumps(
            {"schema": "forged", "path": "docs/user/bootstrap.md"}
        ).encode()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve() / "project"
            root.mkdir()
            coordination = layout_coordination(root)
            self.assertTrue(coordination.project_scoped)
            container = coordination.container
            container.mkdir(mode=0o700)
            # Wrong inode in the name.
            wrong = container / "compensated-update-1"
            wrong.mkdir(mode=0o700)
            (wrong / "envelope.json").write_bytes(moved)
            (wrong / "compensated").write_bytes(b"sha256:" + b"0" * 64 + b"\n")
            # Real inode in the name, but no record the decoders accept.
            envelope = _inode_named(container, "compensated-update-")
            (envelope / "envelope.json").write_bytes(moved)
            (envelope / "compensated").write_bytes(b"sha256:" + b"0" * 64 + b"\n")
            journal = _inode_named(container, "rolled-back-")
            (journal / "intent.json").write_bytes(moved)
            (journal / "rolled-back").write_bytes(b"rolled back\n")
            (journal / "future").mkdir(mode=0o700)
            (journal / "future" / "after.json").write_bytes(moved)
            before = {
                path.relative_to(root).as_posix(): path.read_bytes()
                for path in sorted(root.rglob("*"))
                if path.is_file()
            }
            self.assertEqual(
                retained_recovery_history(root), (frozenset(), frozenset())
            )
            # Read-only: every foreign byte is still there.
            self.assertEqual(
                {
                    path.relative_to(root).as_posix(): path.read_bytes()
                    for path in sorted(root.rglob("*"))
                    if path.is_file()
                },
                before,
            )


if __name__ == "__main__":
    unittest.main()

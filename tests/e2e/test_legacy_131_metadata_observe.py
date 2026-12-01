"""Published-1.3.1 FIXTURE evidence: update-base decode link custody (metadata).

One metadata selection (``_read_selection``) decodes the update-base checkpoint
for scope pruning, the inventory and the reference base transition. Each decode
walked every entry's link/reparse prefixes twice (scopes and sources), so the
S1 copy spent ~5.9k of ~9.6k stat calls per proof there. Each decode now
probes each distinct coordinate once, charged before I/O to the active
operation ledger, re-proves the record after use and otherwise falls back to
the original walk (``ObservedPathCustody``). This is a narrower update-base
prefix optimization, NOT the full M.OBSERVE/pure-DERIVE contract.

Counters here: probe/charge ledger per operation; byte-identical plan, content
and typed refusals against the original per-decode walk; every predecessor
``current()`` re-proof observes afresh and still refuses a changed candidate.
Metadata-owner level only. FIXTURE evidence only: not qualification. A missing
``LITAI_LEGACY_131_CACHE`` is a typed FAILURE (as for the other 1.3.1 tests).
"""

from __future__ import annotations

import collections
import json
import os
import shutil
import tempfile
import unittest
from contextlib import contextmanager
from pathlib import Path
from unittest.mock import patch

from tests.support import legacy_131_projects as legacy

_REFERENCE = "docs/user/project-layout.md"
_CHECKPOINT = ".literate/update-bases.json"


def _prefixes(relatives):
    found = set()
    for relative in relatives:
        parts = relative.split("/")
        found.update("/".join(parts[: index + 1]) for index in range(len(parts)))
    return found


@unittest.skipUnless(os.name == "posix", "published 1.3.1 fixture builder")
class Legacy131MetadataObserveTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temporary = tempfile.TemporaryDirectory(prefix="legacy131-observe-")
        cls.addClassCleanup(temporary.cleanup)
        cls.work = Path(temporary.name).resolve()
        env = legacy.Legacy131Environment(cls.work / "env")
        cls.pristine = env.generated(cls.work / "generated")

    def copy(self) -> Path:
        if isinstance(self.pristine, legacy.Refusal):
            self.fail(f"published 1.3.1 refused the generated shape: {self.pristine}")
        temporary = tempfile.TemporaryDirectory(dir=self.work)
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name) / "generated"
        shutil.copytree(self.pristine.root, root, symlinks=True)
        return root

    def entry_prefixes(self, root):
        value = json.loads((root / _CHECKPOINT).read_bytes())
        entries = {*value["framework"], *value["catalog"], *value["sources"]}
        return _prefixes(entries) | _prefixes((_CHECKPOINT,))

    @contextmanager
    def ledger(self):
        """Observe custody probes and ledger charges, in order (observer only)."""
        from literate_ai import _filesystem
        from literate_ai.adapters.project_layout_planning import charged_captures

        log = []
        original = _filesystem.path_is_link_or_reparse

        def probe(path):
            log.append(("probe", os.fspath(path)))
            return original(path)

        def charge(root, relative):
            log.append(("charge", os.fspath(Path(root) / relative)))

        with (
            patch.object(_filesystem, "path_is_link_or_reparse", probe),
            charged_captures(charge),
        ):
            yield log

    @contextmanager
    def original_walk(self):
        """The pre-M.OBSERVE behaviour: every use re-walks, uncharged."""
        from literate_ai.adapters.initialized_records import _project_path
        from literate_ai.adapters.update_merge import ObservedPathCustody

        with patch.object(
            ObservedPathCustody,
            "project_path",
            lambda self, root, relative: _project_path(root, relative),
        ):
            yield

    def select(self, root):
        from literate_ai.adapters import project_layout_migration as migration

        plan, _coordination, content = migration._read_selection(
            root, (_REFERENCE,), False
        )
        return plan, content

    def refusal(self, call):
        from literate_ai.adapters.project_layout_planning import (
            ProjectLayoutPlanError,
        )
        from literate_ai.adapters.project_updates import ProjectUpdateError

        try:
            call()
        except (ProjectLayoutPlanError, ProjectUpdateError) as exc:
            return type(exc).__name__, exc.code, str(exc)
        self.fail("expected a typed refusal")

    def test_each_decode_probes_each_coordinate_once_and_reproves_it(self):
        root = self.copy()
        expected = {str(root / path) for path in self.entry_prefixes(root)}
        with self.ledger() as log:
            plan, _ = self.select(root)
        self.assertTrue(plan["applicable"])
        probes = collections.Counter(path for kind, path in log if kind == "probe")
        self.assertEqual(set(probes), expected)
        # Three decode boundaries (pruning, inventory, reference transition),
        # each: one observation + one after-use re-proof per coordinate. The
        # original walked every entry's prefixes twice per decode (~5.9k).
        self.assertEqual(set(probes.values()), {6})
        charged = collections.Counter()
        for kind, path in log:
            if kind == "charge":
                charged[path] += 1
            else:
                self.assertGreater(charged[path], 0, f"probe before charge: {path}")
                charged[path] -= 1

    def test_plan_content_and_identity_equal_the_original_walk(self):
        root = self.copy()
        with self.original_walk():
            before = self.select(root)
        after = self.select(root)
        self.assertEqual(after[0], before[0])
        self.assertEqual(after[1], before[1])

    def test_link_appearing_between_decode_boundaries_refuses_identically(self):
        # Mid-operation namespace change: after the pruning decode, an
        # update-base prefix becomes a symlink before the inventory decode.
        from literate_ai.adapters import update_merge

        decode = update_merge.UpdateBases._decode
        refusals = []
        for original in (True, False):
            root = self.copy()
            value = json.loads((root / _CHECKPOINT).read_bytes())
            entry = sorted(value["catalog"] or value["framework"])[0]
            parent = (root / entry).parent
            calls = []

            def mutate(bases, *args, parent=parent, calls=calls, **kwargs):
                decode(bases, *args, **kwargs)
                calls.append(1)
                if len(calls) == 1:
                    moved = parent.with_name(parent.name + ".real")
                    parent.rename(moved)
                    parent.symlink_to(moved, target_is_directory=True)

            with (
                self.original_walk() if original else _nothing(),
                patch.object(update_merge.UpdateBases, "_decode", mutate),
            ):
                refusals.append(self.refusal(lambda root=root: self.select(root)))
        self.assertEqual(refusals[0], refusals[1])

    def test_every_currentness_reproof_observes_afresh(self):
        from literate_ai.adapters import project_layout_predecessor as predecessor

        root = self.copy()
        expected = {str(root / path) for path in self.entry_prefixes(root)}
        value, plan = predecessor.metadata_predecessor(root, (_REFERENCE,))
        self.assertTrue(plan["applicable"])
        for _ in range(2):
            with self.ledger() as log:
                value.require_current()
            probes = collections.Counter(path for kind, path in log if kind == "probe")
            self.assertEqual(set(probes), expected)
            self.assertEqual(set(probes.values()), {6})

    def test_changed_candidate_refusal_is_identical_to_the_original(self):
        from literate_ai.adapters import project_layout_predecessor as predecessor

        refusals = []
        for original in (True, False):
            root = self.copy()
            value, plan = predecessor.metadata_predecessor(root, (_REFERENCE,))
            moved = sorted(plan["move"])[0]
            path = root / moved
            path.write_bytes(path.read_bytes() + b"\n")
            with self.original_walk() if original else _nothing():
                refusals.append(self.refusal(value.require_current))
        self.assertEqual(refusals[0], refusals[1])
        self.assertEqual(refusals[1][1], "project.layout.plan_stale")

    def test_redirected_update_base_coordinate_refuses_identically(self):
        refusals = []
        for original in (True, False):
            root = self.copy()
            value = json.loads((root / _CHECKPOINT).read_bytes())
            entry = sorted(value["catalog"] or value["framework"])[0]
            parent = (root / entry).parent
            moved = parent.with_name(parent.name + ".real")
            parent.rename(moved)
            parent.symlink_to(moved, target_is_directory=True)
            with self.original_walk() if original else _nothing():
                refusals.append(self.refusal(lambda root=root: self.select(root)))
        self.assertEqual(refusals[0], refusals[1])


@contextmanager
def _nothing():
    yield


if __name__ == "__main__":
    unittest.main()

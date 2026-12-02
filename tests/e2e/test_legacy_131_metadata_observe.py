"""Published-1.3.1 FIXTURE evidence: update-base decode link custody (metadata).

One metadata selection (``_read_selection``) decodes the update-base checkpoint
for scope pruning, the inventory and the reference base transition. Each decode
walked every entry's link/reparse prefixes twice (scopes and sources), so the
S1 copy spent ~5.9k of ~9.6k stat calls per proof there. The approved
custody (``ObservedPathCustody``; int20/int21 L) probes EVERY prefix of EVERY
walk live and never reuses a link verdict; each probe is charged first to the
active operation ledger (when one is active). It records each coordinate's
FIRST observation and, after use, re-proves every recorded coordinate exactly
once (``still_equal``). Within a decode only pure path arithmetic (each
prefix's joined path) is shared. ``safe_path`` takes the optimized
``_walk_parts`` only for the exact custody type with the original
``project_path`` and standard POSIX types; otherwise it takes the original
``project_path`` walk, which probes and charges identically (no probe is
skipped on either route). The expected walk order and multiplicity come
INDEPENDENTLY from the checkpoint's framework, catalog and sources inventories;
each walk's expected probes are every prefix of its coordinate, live and in
order; the re-proof is each first-observed coordinate once; and every probe is
charged first (the every-walk live baseline), never a once-per-coordinate
scheme. The optimized route is asserted reached. This is NOT the full
M.OBSERVE/pure-DERIVE contract.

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
        # Import the selection's module graph BEFORE any observer patch: a
        # module first imported inside ``ledger()`` would bind the patched
        # ``path_is_link_or_reparse`` at import (``from ... import``) and
        # report its own probes for the rest of the process, so a test's
        # verdict would depend on which test ran first.
        from literate_ai.adapters import project_layout_migration  # noqa: F401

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
        """Observe custody probes and ledger charges, in order (observer only).

        The ledger (``charged_captures``) receives EVERY charge of the
        selection, not only the custody's: the capture owner's scans and
        stats (``_capture``, nested re-plans) and the selector's
        ``_charged_lstat``/``_charged_lexists`` charge the same ledger before
        I/O this observer does not watch. Each charge is therefore tagged
        with its ORIGIN: ``link`` when issued by the custody's
        ``_charged_link_probe`` (the charge it obtains from
        ``update_merge._operation_charge``; the real ledger is still charged,
        unchanged), ``capture`` otherwise. Only ``link`` charges are matched
        to the observed ``path_is_link_or_reparse`` probes; ``capture``
        charges are kept and counted, never dropped."""
        from literate_ai import _filesystem
        from literate_ai.adapters import update_merge
        from literate_ai.adapters.project_layout_planning import charged_captures

        log = []
        original = _filesystem.path_is_link_or_reparse
        operation_charge = update_merge._operation_charge
        link_origin = []

        def probe(path):
            log.append(("probe", os.fspath(path)))
            return original(path)

        def charge(root, relative):
            origin = "link" if link_origin else "capture"
            log.append(("charge", os.fspath(Path(root) / relative), origin))

        def tagged_operation_charge():
            active = operation_charge()
            if active is None:
                return None

            def link_charge(root, prefix):
                link_origin.append(True)
                try:
                    return active(root, prefix)
                finally:
                    link_origin.pop()

            return link_charge

        with (
            patch.object(_filesystem, "path_is_link_or_reparse", probe),
            patch.object(update_merge, "_operation_charge", tagged_operation_charge),
            charged_captures(charge),
        ):
            yield log

    @contextmanager
    def custody_log(self):
        """ONE ordered log of the OPTIMIZED custody's walks, probes, charges
        and after-use re-proofs (observer only). Only ``_walk_parts`` and
        ``still_equal`` are wrapped (each runs the real method); the
        ``safe_path`` dispatch identity (``ObservedPathCustody.project_path is
        _ORIGINAL_PROJECT_PATH``) is never disturbed, so the real fast path
        runs, and every walk asserts it took it (memo custody, POSIX types).
        The pinned ``initialized_records.path_is_link_or_reparse`` is never
        replaced. Fallback coverage stays in ``original_walk`` tests."""
        from literate_ai.adapters import update_merge
        from literate_ai.adapters.update_merge import ObservedPathCustody as C

        self.assertIs(C.project_path, update_merge._ORIGINAL_PROJECT_PATH)
        with self.ledger() as log:
            real_parts, real_still = C._walk_parts, C.still_equal
            fast = []

            def walk_parts(custody, root, relative, parts):
                fast.append(
                    custody._memo is True
                    and type(root) is update_merge._POSIX_PATH
                    and type(relative) is str
                    and type(parts) is tuple
                    and bool(parts)
                    and all(type(part) is str for part in parts)
                )
                log.append(("walk", id(custody), relative))
                try:
                    return real_parts(custody, root, relative, parts)
                finally:
                    log.append(("end",))

            def still_equal(custody):
                log.append(("reproof", id(custody)))
                result = real_still(custody)
                log.append(("reproved", result))
                return result

            with (
                patch.object(C, "_walk_parts", walk_parts),
                patch.object(C, "still_equal", still_equal),
            ):
                self.assertIs(C.project_path, update_merge._ORIGINAL_PROJECT_PATH)
                yield log
            self.assertTrue(fast, "the optimized walk was never reached")
            self.assertTrue(all(fast), "a walk left the optimized fast path")

    def checkpoint_walk_order(self, root):
        """The decode's walk order, captured INDEPENDENTLY from the checkpoint
        inventories on disk (``_decode_with``: each merge scope in order
        framework, catalog, then sources; each in recorded order), with every
        duplicate and shared-prefix walk kept."""
        value = json.loads((root / _CHECKPOINT).read_bytes())
        return [*value["framework"], *value["catalog"], *value["sources"]]

    def assert_every_walk(self, root, log, decodes):
        """The every-walk live baseline: each decode walks EXACTLY the
        checkpoint's ordered inventory (membership and multiplicity); each
        walk probes EVERY prefix of its coordinate, live and in order; then
        the decode re-proves its distinct first-observed coordinates once, in
        first-observed order (all equal); no captured probe happens outside a
        walk or re-proof; every probe is charged before its I/O."""
        order = self.checkpoint_walk_order(root)
        self.assertTrue(order)
        stray, pending, reproofs, sink = [], {}, [], None
        for event in log:
            kind = event[0]
            if kind == "walk":
                sink = []
                pending.setdefault(event[1], []).append((event[2], sink))
            elif kind == "end":
                sink = None
            elif kind == "reproof":
                sink = []
                reproofs.append([pending.pop(event[1], []), sink, None])
            elif kind == "reproved":
                reproofs[-1][2] = event[1]
                sink = None
            elif kind == "probe":
                (stray if sink is None else sink).append(event[1])
        self.assertEqual(stray, [], "probe outside a custody walk or re-proof")
        self.assertEqual(pending, {}, "a decode's walks were never re-proved")
        self.assertEqual(len(reproofs), decodes)
        probed = set()
        for walks, again, equal in reproofs:
            self.assertEqual([relative for relative, _p in walks], order)
            for relative, probes in walks:
                parts = Path(relative).parts
                self.assertEqual(
                    probes,
                    [
                        os.fspath(root.joinpath(*parts[: i + 1]))
                        for i in range(len(parts))
                    ],
                )
                probed.update(probes)
            first = list(dict.fromkeys(p for _r, probes in walks for p in probes))
            self.assertEqual(again, first)
            self.assertIs(equal, True)
        # Each custody probe is matched ONLY to a charge of its own origin
        # (``link``): a capture-owner charge of the same path can neither
        # satisfy a probe nor be required to drain against one. Every link
        # charge must be consumed by exactly one probe of that path, after it.
        charged, captures = collections.Counter(), 0
        for event in log:
            if event[0] == "charge":
                if event[2] == "link":
                    charged[event[1]] += 1
                else:
                    captures += 1
            elif event[0] == "probe":
                self.assertGreater(
                    charged[event[1]], 0, f"probe before charge: {event[1]}"
                )
                charged[event[1]] -= 1
        self.assertEqual(+charged, collections.Counter())
        # The selection's other charged I/O still reached the same ledger.
        self.assertGreater(captures, 0, "capture-owner charges were not observed")
        return probed

    def entry_walk_prefixes(self, root):
        """Every prefix of every update-base ENTRY (the custody's walks). The
        checkpoint file itself is read through ``safe_path`` WITHOUT a custody
        (``_project_path``), outside this ledger's probe observer."""
        value = json.loads((root / _CHECKPOINT).read_bytes())
        entries = {*value["framework"], *value["catalog"], *value["sources"]}
        return {os.fspath(root / path) for path in _prefixes(entries)}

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
        """(Name kept for id stability; int20 L.) Three decode boundaries
        (pruning, inventory, reference transition): every walk probes every
        prefix live (the approved every-walk custody), and each decode
        re-proves each first-observed coordinate exactly ONCE after use."""
        root = self.copy()
        with self.custody_log() as log:
            plan, _ = self.select(root)
        self.assertTrue(plan["applicable"])
        probed = self.assert_every_walk(root, log, decodes=3)
        self.assertEqual(probed, self.entry_walk_prefixes(root))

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
        expected = self.entry_walk_prefixes(root)
        value, plan = predecessor.metadata_predecessor(root, (_REFERENCE,))
        self.assertTrue(plan["applicable"])
        for _ in range(2):
            # Every re-proof observes afresh: the full every-walk sequence
            # again (no verdict carried between re-proofs).
            with self.custody_log() as log:
                value.require_current()
            probed = self.assert_every_walk(root, log, decodes=3)
            self.assertEqual(probed, expected)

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

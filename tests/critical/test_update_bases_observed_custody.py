"""M.OBSERVE (d): one operation's update-base link/reparse observation.

``ObservedPathCustody`` probes each distinct prefix coordinate at most once per
operation, charges the active operation ledger BEFORE each probe, and derives
every later walk (same order, same typed error) from that record. Without a
custody every path keeps the original per-call walk.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from literate_ai import _filesystem
from literate_ai.adapters import initialized_records, update_merge
from literate_ai.adapters.initialized_records import ProjectUpdateError
from literate_ai.adapters.project_layout_planning import charged_captures
from literate_ai.adapters.update_merge import (
    SCHEMA,
    ObservedPathCustody,
    UpdateBases,
    safe_path,
)
from literate_ai.projects import ProjectContext


def _checkpoint(paths, sources=()):
    blob = b"base\n"
    key = "sha256:" + hashlib.sha256(blob).hexdigest()
    return json.dumps(
        {
            "schema": SCHEMA,
            "blobs": {key: base64.b64encode(blob).decode("ascii")},
            "framework": {path: key for path in paths},
            "catalog": {},
            "sources": {path: "git:https://example.invalid/x@0" for path in sources},
        }
    ).encode()


class _Probes:
    """Observer of ``path_is_link_or_reparse``; calls the original."""

    def __init__(self, log):
        self.log = log
        self.original = _filesystem.path_is_link_or_reparse

    def __call__(self, path):
        self.log.append(("probe", os.fspath(path)))
        return self.original(path)


@unittest.skipUnless(os.name == "posix", "POSIX symlink fixture")
class ObservedPathCustodyTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        for path in ("a/b/one.md", "a/b/two.md", "a/c/three.md"):
            (self.root / path).parent.mkdir(parents=True, exist_ok=True)
            (self.root / path).write_text("x\n")
        self.context = ProjectContext(self.root, self.root, None)
        self.log = []

    def probed(self):
        return [path for kind, path in self.log if kind == "probe"]

    def decode(self, content, custody):
        return UpdateBases.from_observed(
            self.root, content, context=self.context, custody=custody
        )

    def test_each_prefix_is_probed_once_per_operation_across_decodes(self):
        paths = ("a/b/one.md", "a/b/two.md", "a/c/three.md")
        content = _checkpoint(paths, sources=paths)
        with patch.object(_filesystem, "path_is_link_or_reparse", _Probes(self.log)):
            custody = ObservedPathCustody()
            first = self.decode(content, custody)
            second = self.decode(content, custody)
        distinct = {"a", "a/b", "a/b/one.md", "a/b/two.md", "a/c", "a/c/three.md"}
        self.assertEqual(
            sorted(self.probed()), sorted(str(self.root / p) for p in distinct)
        )
        self.assertEqual(custody.observed, len(distinct))
        self.assertEqual(first.scopes, second.scopes)
        self.assertEqual(first.sources, second.sources)

    def test_without_custody_every_walk_probes_as_before(self):
        paths = ("a/b/one.md", "a/b/two.md")
        content = _checkpoint(paths, sources=paths)
        with patch.object(
            initialized_records, "path_is_link_or_reparse", _Probes(self.log)
        ):
            self.decode(content, None)
        # Two scopes walks + two sources walks, three components each.
        self.assertEqual(len(self.probed()), 12)

    def test_decoded_bases_equal_the_uncustodied_decode(self):
        paths = ("a/b/one.md", "a/c/three.md")
        content = _checkpoint(paths, sources=paths[:1])
        plain = self.decode(content, None)
        observed = self.decode(content, ObservedPathCustody())
        for field in ("original", "blobs", "scopes", "sources", "entry_count"):
            self.assertEqual(getattr(plain, field), getattr(observed, field), field)

    def test_every_probe_is_charged_before_its_io(self):
        content = _checkpoint(("a/b/one.md",))

        def charge(root, relative):
            self.log.append(("charge", os.fspath(Path(root) / relative)))

        with (
            patch.object(_filesystem, "path_is_link_or_reparse", _Probes(self.log)),
            charged_captures(charge),
        ):
            custody = ObservedPathCustody()
            self.decode(content, custody)
            self.decode(content, custody)
        self.assertEqual(
            self.log,
            [
                (kind, str(self.root / path))
                for path in ("a", "a/b", "a/b/one.md")
                for kind in ("charge", "probe")
            ],
        )

    def test_exhausted_ledger_refuses_before_the_probe(self):
        class Exhausted(Exception):
            pass

        def charge(root, relative):
            raise Exhausted(relative)

        with (
            patch.object(_filesystem, "path_is_link_or_reparse", _Probes(self.log)),
            charged_captures(charge),
            self.assertRaises(Exhausted),
        ):
            self.decode(_checkpoint(("a/b/one.md",)), ObservedPathCustody())
        self.assertEqual(self.probed(), [])

    def test_link_refusal_is_the_same_typed_error_and_repeats(self):
        (self.root / "link").symlink_to(self.root / "a", target_is_directory=True)
        content = _checkpoint(("a/b/one.md", "link/b/one.md"))
        with self.assertRaises(ProjectUpdateError) as plain:
            self.decode(content, None)
        custody = ObservedPathCustody()
        for _ in range(2):
            with self.assertRaises(ProjectUpdateError) as observed:
                self.decode(content, custody)
            self.assertEqual(
                (observed.exception.code, observed.exception.message),
                (plain.exception.code, plain.exception.message),
            )
        # The decoder reports a crossing entry as an invalid checkpoint.
        self.assertEqual(plain.exception.code, "project.update_base_invalid")
        self.assertIn(
            "crosses a link or reparse point: link/b/one.md", plain.exception.message
        )

    def test_a_raising_probe_is_not_recorded(self):
        # A file used as a directory: the probe raises (not absence), so the
        # record stays empty for it and the next use raises again.
        custody = ObservedPathCustody()
        for _ in range(2):
            with self.assertRaises(NotADirectoryError):
                safe_path(self.root, "a/b/one.md/x", custody)
        self.assertNotIn(os.fspath(self.root / "a/b/one.md/x"), custody._links)

    def test_unsafe_syntax_refuses_before_any_probe(self):
        with patch.object(_filesystem, "path_is_link_or_reparse", _Probes(self.log)):
            for relative in ("../x", "/abs", ".git/config", "a\\b", "a:b", ""):
                with self.subTest(relative), self.assertRaises(ProjectUpdateError):
                    safe_path(self.root, relative, ObservedPathCustody())
        self.assertEqual(self.probed(), [])

    def test_fresh_operations_observe_afresh(self):
        content = _checkpoint(("a/b/one.md",))
        with patch.object(_filesystem, "path_is_link_or_reparse", _Probes(self.log)):
            self.decode(content, ObservedPathCustody())
            self.decode(content, ObservedPathCustody())
        self.assertEqual(len(self.probed()), 6)

    def test_live_checkpoint_read_shares_the_operation_custody(self):
        (self.root / ".literate").mkdir()
        content = _checkpoint(("a/b/one.md",), sources=("a/b/one.md",))
        (self.root / update_merge.CHECKPOINT).write_bytes(content)
        with patch.object(_filesystem, "path_is_link_or_reparse", _Probes(self.log)):
            custody = ObservedPathCustody()
            live = UpdateBases(self.root, custody=custody, context=self.context)
            self.decode(content, custody)
        self.assertEqual(live.original, content)
        self.assertEqual(
            sorted(self.probed()),
            sorted(
                str(self.root / p)
                for p in (
                    ".literate",
                    ".literate/update-bases.json",
                    "a",
                    "a/b",
                    "a/b/one.md",
                )
            ),
        )

    def test_foreign_context_refuses(self):
        other = ProjectContext(self.root / "a", self.root / "a", None)
        with self.assertRaises(ValueError):
            UpdateBases(self.root, custody=ObservedPathCustody(), context=other)


if __name__ == "__main__":
    unittest.main()

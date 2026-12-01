"""Update-base decode link custody (``ObservedPathCustody``), memory-modelled.

A planning decode (``observe_once``) probes each distinct link/reparse prefix
once, charged to the active operation ledger before the probe, re-proves every
recorded coordinate after its last use, and otherwise falls back to the
original per-walk decode against the live tree. Decoders without
``observe_once`` keep the original walk. Every test models the filesystem
probe in memory (no file is created); the placeholder/oracle counters model
``os.path.lexists``/``os.lstat``.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from literate_ai import _filesystem
from literate_ai.adapters import initialized_records
from literate_ai.adapters import project_layout_migration as migration
from literate_ai.adapters.initialized_records import ProjectUpdateError
from literate_ai.adapters.project_layout_planning import charged_captures
from literate_ai.adapters.update_merge import (
    SCHEMA,
    ObservedPathCustody,
    UpdateBases,
    safe_path,
)
from literate_ai.projects import ProjectContext

ROOT = Path("/model/root")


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


class _Model:
    """In-memory ``path_is_link_or_reparse``: link coordinates, raising
    coordinates, and an optional per-probe hook that mutates the model."""

    def __init__(self, log):
        self.log = log
        self.links = set()
        self.raising = {}
        self.after = None

    def __call__(self, path):
        relative = Path(path).relative_to(ROOT).as_posix()
        self.log.append(("probe", relative))
        try:
            if relative in self.raising:
                raise self.raising[relative]
            return relative in self.links
        finally:
            if self.after is not None:
                self.after(relative)


class ModelledDecodeTests(unittest.TestCase):
    def setUp(self):
        self.log = []
        self.model = _Model(self.log)
        self.context = ProjectContext(ROOT, ROOT, None)
        for target in (_filesystem, initialized_records):
            patcher = patch.object(target, "path_is_link_or_reparse", self.model)
            patcher.start()
            self.addCleanup(patcher.stop)

    def probes(self):
        return [path for kind, path in self.log if kind == "probe"]

    def decode(self, content, observe_once=True):
        return UpdateBases.from_observed(
            ROOT, content, context=self.context, observe_once=observe_once
        )

    def refusal(self, content, observe_once):
        try:
            self.decode(content, observe_once)
        except (ProjectUpdateError, OSError) as exc:
            return type(exc), getattr(exc, "code", None), str(exc)
        return None

    def test_each_prefix_probed_once_then_reproved_after_use(self):
        paths = ("a/b/one.md", "a/b/two.md", "a/c/three.md")
        self.decode(_checkpoint(paths, sources=paths))
        distinct = ["a", "a/b", "a/b/one.md", "a/b/two.md", "a/c", "a/c/three.md"]
        # One observation in first-use order, then the after-use re-proof.
        self.assertEqual(self.probes(), distinct + distinct)

    def test_original_walk_without_observe_once(self):
        paths = ("a/b/one.md", "a/b/two.md")
        self.decode(_checkpoint(paths, sources=paths), observe_once=False)
        self.assertEqual(len(self.probes()), 12)

    def test_result_equals_the_original_walk(self):
        paths = ("a/b/one.md", "a/c/three.md")
        content = _checkpoint(paths, sources=paths[:1])
        plain = self.decode(content, observe_once=False)
        observed = self.decode(content)
        for field in ("original", "blobs", "scopes", "sources", "entry_count"):
            self.assertEqual(getattr(plain, field), getattr(observed, field), field)

    def test_every_probe_is_charged_before_its_io(self):
        def charge(root, relative):
            self.log.append(("charge", relative))

        with charged_captures(charge):
            self.decode(_checkpoint(("a/b/one.md",)))
        pairs = [
            (kind, path)
            for path in ("a", "a/b", "a/b/one.md")
            for kind in ("charge", "probe")
        ]
        self.assertEqual(self.log, pairs + pairs)

    def test_exhausted_ledger_refuses_before_the_probe(self):
        class Exhausted(Exception):
            pass

        def charge(root, relative):
            raise Exhausted(relative)

        with charged_captures(charge), self.assertRaises(Exhausted):
            self.decode(_checkpoint(("a/b/one.md",)))
        self.assertEqual(self.probes(), [])

    def test_codex_counter_link_appearing_after_first_probe(self):
        # Codex counter (18aa84087): the 'historical' prefix becomes a link
        # after its first probe. A reused record returned the path with zero
        # new probes; the original walk refuses. The decode must refuse
        # exactly as the original does.
        content = _checkpoint(("historical/file.md",), sources=("historical/file.md",))

        def flip(relative):
            if relative == "historical":
                self.model.links.add("historical")
                self.model.after = None

        outcomes = []
        for observe_once in (False, True):
            self.model.links.clear()
            self.model.after = flip
            outcomes.append(self.refusal(content, observe_once))
        self.assertEqual(outcomes[0], outcomes[1])
        self.assertEqual(outcomes[1][1], "project.update_base_invalid")
        self.assertIn("historical/file.md", outcomes[1][2])

    def test_helper_level_reuse_is_confined_to_one_decode(self):
        # Codex helper counter: the same record across two safe_path calls
        # derives the second verdict (by design, inside ONE decode); the
        # decode's after-use re-proof sees the change and falls back.
        custody = ObservedPathCustody()
        self.assertEqual(
            safe_path(ROOT, "historical/file.md", custody),
            ROOT / "historical/file.md",
        )
        self.model.links.add("historical")
        safe_path(ROOT, "historical/file.md", custody)
        self.assertEqual(self.probes(), ["historical", "historical/file.md"])
        self.assertFalse(custody.still_equal())
        with self.assertRaises(ProjectUpdateError):
            safe_path(ROOT, "historical/file.md")

    def test_change_between_decodes_is_seen_by_the_next_decode(self):
        content = _checkpoint(("a/b/one.md",))
        self.decode(content)
        self.model.links.add("a/b")
        with self.assertRaises(ProjectUpdateError) as raised:
            self.decode(content)
        self.assertEqual(raised.exception.code, "project.update_base_invalid")

    def test_non_directory_appearing_mid_decode_falls_back(self):
        content = _checkpoint(("a/f/x.md",), sources=("a/f/x.md",))

        def harden(relative):
            if relative == "a/f/x.md":
                self.model.raising["a/f/x.md"] = NotADirectoryError(20, "nd")
                self.model.after = None

        outcomes = []
        for observe_once in (False, True):
            self.model.raising.clear()
            self.model.after = harden
            outcomes.append(self.refusal(content, observe_once))
        self.assertEqual(outcomes[0][0], NotADirectoryError)
        self.assertEqual(outcomes[0], outcomes[1])

    def test_link_refusal_is_the_original_typed_error(self):
        self.model.links.add("link")
        content = _checkpoint(("a/b/one.md", "link/b/one.md"))
        self.assertEqual(self.refusal(content, False), self.refusal(content, True))

    def test_unsafe_syntax_refuses_before_any_probe(self):
        for relative in ("../x", "/abs", ".git/config", "a\\b", "a:b", ""):
            with self.subTest(relative), self.assertRaises(ProjectUpdateError):
                safe_path(ROOT, relative, ObservedPathCustody())
        self.assertEqual(self.probes(), [])


def _definition(components=()):
    return SimpleNamespace(
        component_roots=components,
        repository_policy=SimpleNamespace(sample_component_roots=()),
        mcp_roots=(),
        test_receipt=None,
    )


class PlaceholderProbePrecedenceTests(unittest.TestCase):
    """Codex counter (18aa84087): probes keep the selectors' short circuits."""

    def run_selector(self, selector, files, definition):
        calls = []

        def lexists(path):
            calls.append(("lexists", os.fspath(path)))
            return False

        def lstat(path):
            calls.append(("lstat", os.fspath(path)))
            raise PermissionError(13, "Permission denied")

        with (
            patch.object(migration.os.path, "lexists", lexists),
            patch.object(migration.os, "lstat", lstat),
        ):
            return selector(ROOT, definition, files), calls

    def test_ineligible_placeholder_row_is_never_probed(self):
        files = {"components/.gitkeep": {"role": "application"}}
        selected, calls = self.run_selector(
            migration._initializer_placeholders,
            files,
            _definition(components=("components",)),
        )
        self.assertEqual(selected, set())
        self.assertEqual(calls, [])

    def test_ineligible_oracle_row_is_never_probed(self):
        files = {migration._V131_STARTER_ORACLE: {"role": "application"}}
        selected, calls = self.run_selector(
            migration._initializer_starter_oracle, files, _definition()
        )
        self.assertEqual(selected, set())
        self.assertEqual(calls, [])

    def test_eligible_placeholder_probe_order_and_error_are_original(self):
        empty = "sha256:" + hashlib.sha256(b"").hexdigest()
        files = {"components/.gitkeep": {"identity": empty, "size": 0}}
        charges = []
        with (
            charged_captures(lambda root, relative: charges.append(relative)),
            self.assertRaises(PermissionError),
        ):
            self.run_selector(
                migration._initializer_placeholders,
                files,
                _definition(components=("components",)),
            )
        self.assertEqual(
            charges,
            [
                "components/.git",
                "components/" + migration.PROJECT_FILENAME,
                "components/.gitkeep",
            ],
        )


if __name__ == "__main__":
    unittest.main()

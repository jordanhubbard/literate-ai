"""Update-base decode link custody (``ObservedPathCustody``), memory-modelled.

A planning decode (``observe_once``) probes EVERY prefix at EVERY walk, live,
charged to the active operation ledger before the probe (a link verdict is
never reused); it shares only pure path arithmetic, re-proves every recorded
coordinate after its last use, and otherwise falls back to the original
per-walk decode against the live tree. Decoders without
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
from literate_ai.adapters import initialized_records, update_merge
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

    def test_every_walk_probes_every_prefix_then_reproves_after_use(self):
        paths = ("a/b/one.md", "a/b/two.md", "a/c/three.md")
        self.decode(_checkpoint(paths, sources=paths))
        walks = [
            prefix
            for path in paths
            for prefix in ("/".join(path.split("/")[:n]) for n in (1, 2, 3))
        ]
        distinct = ["a", "a/b", "a/b/one.md", "a/b/two.md", "a/c", "a/c/three.md"]
        # The original walks (scopes, then sources), live, then the re-proof.
        self.assertEqual(self.probes(), walks + walks + distinct)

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

    def test_no_link_verdict_is_reused_within_one_decode(self):
        # Codex helper counter: the same record across two safe_path calls
        # used to derive the second verdict; every walk now probes live and
        # refuses exactly as the original walk does.
        custody = ObservedPathCustody()
        self.assertEqual(
            safe_path(ROOT, "historical/file.md", custody),
            ROOT / "historical/file.md",
        )
        self.model.links.add("historical")
        with self.assertRaises(ProjectUpdateError) as cached:
            safe_path(ROOT, "historical/file.md", custody)
        with self.assertRaises(ProjectUpdateError) as original:
            safe_path(ROOT, "historical/file.md")
        self.assertEqual(
            (cached.exception.code, str(cached.exception)),
            (original.exception.code, str(original.exception)),
        )
        self.assertEqual(
            self.probes(),
            ["historical", "historical/file.md", "historical", "historical"],
        )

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


class TransientLinkWithinDecodeTests(unittest.TestCase):
    """Codex A/B/A counter (memory only): a prefix becomes a link between
    two walks of ONE decode and is restored before the re-proof."""

    def test_cached_walk_refuses_like_the_original(self):
        calls, phase = [], [0]
        links = {1: {"a"}}

        def probe(root, prefix, path):
            calls.append((phase[0], prefix))
            return prefix in links.get(phase[0], set())

        with patch.object(update_merge, "_charged_link_probe", probe):
            cached = ObservedPathCustody()
            original = ObservedPathCustody(memo=False)
            self.assertEqual(cached.project_path(ROOT, "a/b"), ROOT / "a/b")
            self.assertEqual(original.project_path(ROOT, "a/b"), ROOT / "a/b")
            phase[0] = 1
            outcomes = []
            for custody in (original, cached):
                with self.assertRaises(ProjectUpdateError) as raised:
                    custody.project_path(ROOT, "a/b")
                outcomes.append((raised.exception.code, str(raised.exception)))
            self.assertEqual(outcomes[0], outcomes[1])
            self.assertEqual(outcomes[1][0], "project.update_path_unsafe")
            phase[0] = 2
            self.assertTrue(cached.still_equal())
        self.assertEqual(
            calls,
            [(0, "a"), (0, "a/b"), (0, "a"), (0, "a/b"), (1, "a"), (1, "a")]
            + [(2, "a"), (2, "a/b")],
        )

    def test_fast_walk_refuses_like_the_original(self):
        calls, links = [], set()

        def probe(root, prefix, path):
            calls.append(prefix)
            return prefix in links

        with patch.object(update_merge, "_charged_link_probe", probe):
            custody = ObservedPathCustody()
            safe_path(ROOT, "a/b/c.md", custody)
            links.add("a")
            with self.assertRaises(ProjectUpdateError):
                safe_path(ROOT, "a/b/c.md", custody)
        self.assertEqual(calls, ["a", "a/b", "a/b/c.md", "a"])


class PathArithmeticTests(unittest.TestCase):
    """Only pure path arithmetic is shared; probes and charges are original."""

    PATHS = ("a/b/one.md", "a/b/two.md", "a/c/three.md", "a/b/one.md", "z.md")

    def record(self, walk):
        log = []

        def probe(root, prefix, path):
            log.append((root, prefix, path, os.fspath(path)))
            return False

        with patch.object(update_merge, "_charged_link_probe", probe):
            results = [walk(relative) for relative in self.PATHS]
        return log, results

    def test_fast_path_probes_and_results_equal_the_original_walk(self):
        fast = ObservedPathCustody()
        slow = ObservedPathCustody()
        fast_log, fast_results = self.record(lambda r: safe_path(ROOT, r, fast))
        slow_log, slow_results = self.record(lambda r: slow.project_path(ROOT, r))
        self.assertEqual(fast_log, slow_log)
        self.assertEqual(fast_results, slow_results)
        self.assertEqual(fast._links, slow._links)
        self.assertEqual(len(fast._paths), 7)
        self.assertEqual(len(fast_log), 13)

    def test_charges_are_identical_and_precede_each_probe(self):
        logs = []
        for use_fast in (True, False):
            log = []
            custody = ObservedPathCustody()

            def lexists(path, log=log):
                log.append(("probe", os.fspath(path)))
                return False

            with (
                patch.object(_filesystem, "path_is_link_or_reparse", lexists),
                charged_captures(
                    lambda root, rel, log=log: log.append(("charge", rel))
                ),
            ):
                for relative in self.PATHS:
                    if use_fast:
                        safe_path(ROOT, relative, custody)
                    else:
                        custody.project_path(ROOT, relative)
            logs.append(log)
        self.assertEqual(logs[0], logs[1])
        self.assertEqual([kind for kind, _ in logs[0][:2]], ["charge", "probe"])

    def test_hostile_root_subclass_takes_the_original_walk(self):
        joins = []

        class Hostile(type(ROOT)):
            def __truediv__(self, other):
                joins.append(other)
                return super().__truediv__(other)

        custody = ObservedPathCustody()
        root = Hostile("/model/root")
        log, _ = self.record(lambda r: safe_path(root, r, custody))
        self.assertEqual(custody._paths, {})
        self.assertEqual(len(joins), 13)
        self.assertEqual(len(log), 13)

    def test_hostile_relative_subclass_takes_the_original_walk(self):
        class Text(str):
            pass

        custody = ObservedPathCustody()
        self.record(lambda r: safe_path(ROOT, Text(r), custody))
        self.assertEqual(custody._paths, {})

    def test_fallback_walk_and_patched_owner_take_the_original_walk(self):
        custody = ObservedPathCustody(memo=False)
        self.record(lambda r: safe_path(ROOT, r, custody))
        self.assertEqual(custody._paths, {})
        seen = []
        with patch.object(
            ObservedPathCustody,
            "project_path",
            lambda self, root, relative: seen.append(relative) or root / relative,
        ):
            custody = ObservedPathCustody()
            safe_path(ROOT, "a/b/one.md", custody)
        self.assertEqual(seen, ["a/b/one.md"])
        self.assertEqual(custody._paths, {})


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

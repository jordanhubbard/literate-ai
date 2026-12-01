"""ADR 0081 fresh-only slices: graph core parity, held listings, documentation unit."""

from __future__ import annotations

import hashlib
import os
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from literate_ai.application import documentation_graph as core
from literate_ai.contracts import documentation_unit as contract
from literate_ai.documentation import (
    DocumentationError,
    canonical_split,
    extract_markdown_links,
    resolve_link_target,
    validate_documentation_graph,
)
from literate_ai.projects import PinnedInputClosure, PinnedInputClosureError

REPOSITORY = Path(__file__).resolve().parents[2]
ACTIVE_WORK = (
    "# Active work\n\n## P0\n\n### [ ] PROGRAM-001 — Deliver the program\n\n"
    "- **Evidence:** pending\n"
)


def _project(root: Path) -> SimpleNamespace:
    return SimpleNamespace(
        root=root,
        roots=lambda _kind: (root / "docs",),
        agent_skill=root / "SKILL.md",
        definition=SimpleNamespace(agent_skill="SKILL.md", framework_directory=None),
    )


def _fixture(test: unittest.TestCase) -> Path:
    temporary = tempfile.TemporaryDirectory()
    test.addCleanup(temporary.cleanup)
    root = Path(temporary.name).resolve()
    (root / "docs/sub").mkdir(parents=True)
    (root / "SKILL.md").write_text("Read [guide](docs/README.md).\n")
    (root / "docs/README.md").write_text(
        "# Guide\n\n[Sub](sub/page.md#page)\n![Pic](sub/pic.png)\n"
        "[Web](https://example.com/a?b#c)\n"
    )
    (root / "docs/sub/page.md").write_text("# Page\n\n[Back](../README.md#guide)\n")
    (root / "docs/sub/pic.png").write_bytes(b"\x89PNG")
    return root


def _canonical(root: Path) -> tuple[str, object]:
    documents, assets = {}, {}
    from literate_ai.projects import documentation_files

    for path in documentation_files(_project(root)):
        relative = path.relative_to(root).as_posix()
        (documents if path.suffix == ".md" else assets)[relative] = path.read_bytes()
    try:
        graph = validate_documentation_graph(
            project_root=root,
            agent_skill=root / "SKILL.md",
            agent_skill_content=(root / "SKILL.md").read_bytes(),
            documents=documents,
            assets=assets,
        )
    except DocumentationError as exc:
        return "fail", (exc.code, exc.message)
    graph.pop("assets")
    return "pass", graph


def _restricted(root: Path) -> tuple[str, object]:
    from literate_ai.projects import documentation_files

    documents, assets = {}, set()
    for path in documentation_files(_project(root)):
        relative = path.relative_to(root).as_posix()
        if path.suffix == ".md":
            documents[relative] = path.read_bytes()
        else:
            assets.add(relative)
    try:
        graph = core.validate_documentation_bytes(
            documents=documents,
            asset_paths=frozenset(assets),
            skill_relative="SKILL.md",
            skill_bytes=(root / "SKILL.md").read_bytes(),
            framework_directory=None,
            split=core.restricted_split,
            resolve=lambda s, d: resolve_link_target(root, s, d),
        )
    except DocumentationError as exc:
        return "fail", (exc.code, exc.message)
    return "pass", graph


class RestrictedSplitParityTests(unittest.TestCase):
    CORPUS = (
        "a.md",
        "a.md#x",
        "./a.md",
        "../a.md",
        "a.md?q#f",
        "#only",
        "",
        "x#",
        "https://e.com/p?q#f",
        "HTTP://E.com",
        "mailto:a@b.c",
        "ftp:x",
        "c:\\x",
        "1abc:x",
        "a+b-c.d:rest",
        "-a:b",
        "//host/p",
        "///p",
        "/abs.md",
        "a:b",
        "a.md#",
        "a.md#x#y",
        "a?b?c",
        "javascript:x",
        "x:/y",
        "//",
        "a\\b.md",
        "data:,x",
        "./",
        "..",
        "sub/",
        "Http:",
        ":x",
    )
    UNSUPPORTED = ("a%20b.md", "é.md", "a b", "//[::1]/x", "a\tb", "x]", "\x7f")

    def test_supported_destinations_match_urlsplit_exactly(self):
        for raw in self.CORPUS:
            with self.subTest(raw=raw):
                self.assertEqual(core.restricted_split(raw), canonical_split(raw))

    def test_repository_destinations_match_or_refuse(self):
        checked = 0
        for path in sorted((REPOSITORY / "docs").rglob("*.md")):
            for link in extract_markdown_links(path.read_text(encoding="utf-8")):
                import html

                raw = html.unescape(link.destination.strip())
                try:
                    restricted = core.restricted_split(raw)
                except core.DocumentationUnitUnsupported:
                    continue
                self.assertEqual(restricted, canonical_split(raw), raw)
                checked += 1
        self.assertGreater(checked, 1000)

    def test_outside_subset_is_unsupported_not_approximated(self):
        for raw in self.UNSUPPORTED:
            with (
                self.subTest(raw=raw),
                self.assertRaises(core.DocumentationUnitUnsupported),
            ):
                core.restricted_split(raw)


class GraphCoreParityTests(unittest.TestCase):
    MUTATIONS = {
        "pass": lambda root: None,
        "missing": lambda root: (root / "docs/sub/page.md").write_text(
            "# Page\n\n[Back](../nope.md)\n"
        ),
        "fragment": lambda root: (root / "docs/sub/page.md").write_text(
            "# Page\n\n[Back](../README.md#absent)\n"
        ),
        "fragment_asset": lambda root: (root / "docs/sub/page.md").write_text(
            "# Page\n\n[Back](../README.md)\n[P](pic.png#x)\n"
        ),
        "escape": lambda root: (root / "docs/sub/page.md").write_text(
            "# Page\n\n[Back](../README.md)\n[Up](../../..)\n"
        ),
        "absolute": lambda root: (root / "docs/sub/page.md").write_text(
            "# Page\n\n[Back](/etc/passwd)\n"
        ),
        "scheme": lambda root: (root / "docs/sub/page.md").write_text(
            "# Page\n\n[Back](ftp://x)\n"
        ),
        "remote_asset": lambda root: (root / "docs/sub/page.md").write_text(
            "# Page\n\n![Back](https://x/y.png)\n"
        ),
        "protocol_relative": lambda root: (root / "docs/sub/page.md").write_text(
            "# Page\n\n[Back](//x/y)\n"
        ),
        "unreachable": lambda root: (root / "docs/orphan.md").write_text("# O\n"),
        "asset_unreferenced": lambda root: (root / "docs/x.bin").write_bytes(b"1"),
        "html": lambda root: (root / "docs/sub/page.md").write_text(
            '# Page\n\n<a href="x">x</a>\n'
        ),
        "reference_missing": lambda root: (root / "docs/sub/page.md").write_text(
            "# Page\n\n[a][nope]\n"
        ),
        "undeclared_markdown": lambda root: (
            (root / "UNDECLARED.md").write_text("# U\n"),
            (root / "docs/sub/page.md").write_text(
                "# Page\n\n[u](../../UNDECLARED.md)\n"
            ),
        ),
        "symlink": lambda root: (
            os.symlink(root / "docs/sub/page.md", root / "SKILL-link.md"),
            (root / "docs/sub/page.md").write_text(
                "# Page\n\n[u](../../SKILL-link.md)\n"
            ),
        ),
        "not_utf8": lambda root: (root / "docs/sub/page.md").write_bytes(b"\xff"),
        "skill_not_utf8": lambda root: (root / "SKILL.md").write_bytes(b"\xff"),
        "queue": lambda root: (
            (root / "docs/roadmap").mkdir(),
            (root / "docs/roadmap/active-work.md").write_text(ACTIVE_WORK),
        ),
        "lifecycle": lambda root: (
            (root / "docs/roadmap").mkdir(),
            (root / "docs/roadmap/active-work.md").write_text(ACTIVE_WORK),
            (root / "docs/roadmap/plan.md").write_text("# Plan\n"),
        ),
    }

    def test_restricted_core_reproduces_the_canonical_gate(self):
        for name, mutate in self.MUTATIONS.items():
            with self.subTest(case=name):
                root = _fixture(self)
                mutate(root)
                expected = _canonical(root)
                self.assertEqual(_restricted(root), expected)
                if name == "pass":
                    self.assertEqual(expected[0], "pass")
                else:
                    self.assertEqual(expected[0], "fail", name)


class HeldListingTests(unittest.TestCase):
    def setUp(self):
        self.root = _fixture(self)
        self.closure = PinnedInputClosure()
        self.addCleanup(self.closure.release)
        self.entries = self.closure.pin_listing(
            self.root / "docs/sub",
            boundary=self.root,
            label="listing:docs/sub",
            maximum_entries=8,
        )

    def changed(self):
        with self.assertRaises(PinnedInputClosureError) as refused:
            self.closure.require_unchanged()
        return refused.exception.code

    def test_names_and_kinds_without_following(self):
        self.assertEqual(self.entries, (("page.md", "file"), ("pic.png", "file")))
        self.closure.require_unchanged()
        self.assertEqual(self.closure.listing_count, 1)

    def test_added_file_is_detected(self):
        (self.root / "docs/sub/new.md").write_text("x")
        self.assertEqual(self.changed(), "inputs.closure_changed")

    def test_removed_and_retyped_entries_are_detected(self):
        (self.root / "docs/sub/pic.png").unlink()
        (self.root / "docs/sub/pic.png").mkdir()
        self.assertEqual(self.changed(), "inputs.closure_changed")

    def test_alias_link_entry_is_detected(self):
        os.symlink("page.md", self.root / "docs/sub/alias.md")
        self.assertEqual(self.changed(), "inputs.closure_changed")

    def test_replaced_directory_is_detected_through_the_held_descriptor(self):
        (self.root / "docs/sub").rename(self.root / "docs/old")
        (self.root / "docs/sub").mkdir()
        for name in ("page.md", "pic.png"):
            (self.root / "docs/sub" / name).write_text("x")
        self.assertEqual(self.changed(), "inputs.closure_changed")

    def test_link_component_and_bounds_refuse(self):
        os.symlink(self.root / "docs", self.root / "alias")
        with self.assertRaises(PinnedInputClosureError) as refused:
            PinnedInputClosure().pin_listing(
                self.root / "alias/sub",
                boundary=self.root,
                label="x",
                maximum_entries=8,
            )
        self.assertEqual(refused.exception.code, "inputs.closure_symlink")
        with self.assertRaises(PinnedInputClosureError) as refused:
            PinnedInputClosure().pin_listing(
                self.root / "docs/sub",
                boundary=self.root,
                label="x",
                maximum_entries=1,
            )
        self.assertEqual(refused.exception.code, "inputs.closure_listing_limit")

    def test_custody_is_never_copied_or_reused_after_release(self):
        with self.assertRaises(PinnedInputClosureError) as refused:
            self.closure.fork()
        self.assertEqual(refused.exception.code, "inputs.closure_listing_custody")
        with self.assertRaises(PinnedInputClosureError):
            PinnedInputClosure().include(self.closure)
        self.closure.release()
        self.assertEqual(self.changed(), "inputs.closure_released")

    def test_closures_without_listings_keep_their_identity_and_attributes(self):
        plain = PinnedInputClosure()
        plain.pin(self.root / "SKILL.md", boundary=self.root, label="skill")
        self.assertNotIn("_listings", vars(plain))
        self.assertNotIn("listings", plain._identity_document())
        plain.release()
        self.assertNotIn("_released", vars(plain))


@unittest.skipUnless(sys.platform == "linux", "the unit form is Linux only")
class FreshDocumentationUnitTests(unittest.TestCase):
    def observe(self, root, **values):
        from literate_ai.adapters.documentation_unit import (
            observe_project_documentation_unit,
        )

        return observe_project_documentation_unit(_project(root), **values)

    def test_contract_digests_approve_the_served_bytes(self):
        from literate_ai.adapters.documentation_unit import (
            documentation_unit_bootstrap_digest,
        )

        package = REPOSITORY / "src/literate_ai"
        for module in contract.APPROVED_DOCUMENTATION_UNIT_MODULES:
            digest = hashlib.sha256((package / module.relative_path).read_bytes())
            self.assertEqual("sha256:" + digest.hexdigest(), module.digest)
        self.assertEqual(
            documentation_unit_bootstrap_digest(),
            contract.APPROVED_DOCUMENTATION_BOOTSTRAP_DIGEST,
        )

    def test_pass_and_fail_match_the_canonical_gate(self):
        from literate_ai.adapters.documentation_unit import (
            project_documentation_unit_parity,
        )

        for name in ("pass", "fragment", "unreachable"):
            with self.subTest(case=name):
                root = _fixture(self)
                GraphCoreParityTests.MUTATIONS[name](root)
                report = project_documentation_unit_parity(_project(root))
                self.assertIs(report["parity"], True, report["unit"]["reason"])
                kinds = {event[0] for event in report["unit"]["io"]}
                self.assertTrue({"list", "read", "resolve"} <= kinds)
        observation = self.observe(_fixture(self))
        kinds = {kind for _name, kind, _origin in observation.loaded_modules}
        self.assertNotIn("extension", kinds)
        served = {n for n, kind, _ in observation.loaded_modules if kind == "served"}
        self.assertEqual(
            served,
            {m.name for m in contract.APPROVED_DOCUMENTATION_UNIT_MODULES},
        )

    def test_unsupported_destination_is_unknown(self):
        root = _fixture(self)
        (root / "docs/sub/page.md").write_text("# Page\n\n[Back](../README%2Emd)\n")
        observation = self.observe(root)
        self.assertTrue(observation.unknown)
        self.assertEqual(
            observation.reason, "unit_unsupported:link_destination_unsupported"
        )

    def test_file_added_during_the_run_is_unknown(self):
        from literate_ai.adapters import documentation_unit as unit

        root = _fixture(self)
        original = unit.run_fresh_unit

        def mutate_then_run(*args, **kwargs):
            (root / "docs/sub/late.md").write_text("# Late\n")
            return original(*args, **kwargs)

        with patch.object(unit, "run_fresh_unit", mutate_then_run):
            observation = self.observe(root)
        self.assertEqual(observation.reason, "data_changed:inputs.closure_changed")

    def test_link_target_metadata_changed_before_close_is_unknown(self):
        from literate_ai.adapters import documentation_unit as unit

        root = _fixture(self)
        (root / "tool.py").write_text("VALUE = 1\n")
        with (root / "docs/README.md").open("a") as stream:
            stream.write("[Tool](../tool.py)\n")
        original = unit.run_fresh_unit

        def run_then_retype(*args, **kwargs):
            run = original(*args, **kwargs)
            (root / "tool.py").unlink()
            (root / "tool.py").mkdir()
            return run

        with patch.object(unit, "run_fresh_unit", run_then_retype):
            observation = self.observe(root)
        self.assertEqual(observation.reason, "resolution_changed")

    def test_unapproved_bootstrap_and_expired_deadline_start_no_child(self):
        from literate_ai.adapters import documentation_unit as unit

        root = _fixture(self)
        with patch.object(
            unit,
            "DOCUMENTATION_UNIT_BOOTSTRAP",
            unit.DOCUMENTATION_UNIT_BOOTSTRAP + "\n",
        ):
            observation = self.observe(root)
        self.assertEqual(observation.reason, "bootstrap_unapproved")
        self.assertEqual(observation.child_runs, 0)
        observation = self.observe(root, clock=lambda: 100.0, deadline_monotonic=50.0)
        self.assertEqual(observation.reason, "deadline_expired")
        self.assertEqual(observation.child_runs, 0)

    def test_expiry_after_the_terminal_child_is_never_an_observed_result(self):
        # Codex counter (codex-r2-documentation-final-deadline-counter.json):
        # real children, then the clock passes the ORIGINAL deadline before the
        # parent's final rechecks. The observer must refuse, never PASS.
        from literate_ai.adapters import documentation_unit as unit

        root = _fixture(self)
        now = [100.0]
        original = unit.run_fresh_unit

        def run_then_expire(*args, **kwargs):
            run = original(*args, **kwargs)
            self.assertIsNotNone(run.result)
            now[0] = 1000.0
            return run

        with patch.object(unit, "run_fresh_unit", run_then_expire):
            observation = self.observe(
                root, clock=lambda: now[0], deadline_monotonic=160.0
            )
        self.assertTrue(observation.unknown)
        self.assertEqual(observation.reason, "deadline_expired")
        self.assertEqual(observation.child_runs, 2)

    def test_expiry_during_the_final_identity_is_never_an_observed_result(self):
        # Codex counter (codex-r2-final-deadline-repair-and-identity-counter):
        # the clock passes the ORIGINAL deadline while the final closure
        # identity is computed. The observer must still refuse.
        root = _fixture(self)
        now = [100.0]
        original = PinnedInputClosure.identity.fget

        def identity_then_expire(closure):
            value = original(closure)
            if closure.listing_count:
                now[0] = 1000.0
            return value

        with patch.object(
            PinnedInputClosure, "identity", property(identity_then_expire)
        ):
            observation = self.observe(
                root, clock=lambda: now[0], deadline_monotonic=160.0
            )
        self.assertTrue(observation.unknown)
        self.assertEqual(observation.reason, "deadline_expired")

    def test_fresh_runner_refuses_a_terminal_child_after_expiry(self):
        from literate_ai.adapters.builders import _process

        root = _fixture(self)
        now = [100.0]
        original = _process.run_bounded_process

        def child_then_expire(*args, **kwargs):
            completed = original(*args, **kwargs)
            # Expire only after the terminal child (its header says the
            # resolutions were already requested), so only the runner's own
            # final check can refuse it.
            if b'"requested": true' in (kwargs.get("input_bytes") or b""):
                now[0] = 1000.0
            return completed

        with patch.object(_process, "run_bounded_process", child_then_expire):
            observation = self.observe(
                root, clock=lambda: now[0], deadline_monotonic=160.0
            )
        self.assertEqual(observation.reason, "deadline_expired")
        self.assertEqual(observation.child_runs, 2)

    def test_held_capabilities_are_released_on_every_path(self):
        from literate_ai.adapters import documentation_unit as unit

        released = []
        original = PinnedInputClosure.release

        def record(closure):
            released.append(closure.listing_count)
            original(closure)

        root = _fixture(self)
        with patch.object(PinnedInputClosure, "release", record):
            self.observe(root)
            self.observe(root, clock=lambda: 100.0, deadline_monotonic=50.0)
            with patch.object(unit, "run_fresh_unit", side_effect=RuntimeError):
                with self.assertRaises(RuntimeError):
                    self.observe(root)
        self.assertEqual(len([count for count in released if count == 2]), 3)


if __name__ == "__main__":
    unittest.main()

"""Parity between canonical in-package roadmap validation and the standalone unit.

Every case runs ``validate_project_roadmap`` in this process and the approved
unit in a fresh child (ADR 0077). Outcomes, codes and messages must be equal.
A case the unit cannot reproduce must be Unknown, never a different outcome.
"""

from __future__ import annotations

import copy
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import literate_ai.adapters.roadmap_dependencies as roadmap_adapter
import literate_ai.application.roadmap_dependencies as roadmap_application
from literate_ai.adapters.roadmap_unit import (
    RoadmapOutcome,
    RoadmapUnitReadRefused,
    canonical_roadmap_outcome,
    project_roadmap_unit_parity,
    run_roadmap_unit,
)
from literate_ai.application.roadmap_paths import RoadmapPaths
from tests.critical import test_roadmap_dependencies as corpus

REPOSITORY = Path(__file__).resolve().parents[2]
_LINUX = sys.platform == "linux"
_POLICY = "literate.release.json"
_QUEUE = "docs/roadmap/active-work.md"
_GOALS = "docs/roadmap/goals.json"
_CUSTOM = "docs/roadmap/custom.md"


def _toolchain():
    from literate_ai.adapters.builders.python import discover_python_toolchain

    return discover_python_toolchain({}, pinned_command=(sys.executable,))


def _canonical(files, framework, additional):
    """Canonical outcome, or the exception type for a non-roadmap exception."""

    def read(relative):
        return files.get(relative)

    try:
        return canonical_roadmap_outcome(
            lambda: roadmap_application.validate_project_roadmap(
                read, framework_directory=framework, additional_queue=additional
            )
        )
    except Exception as exc:  # noqa: BLE001 - compared with the unit's Unknown
        return type(exc).__name__


def _policy(manifest=_GOALS):
    return json.dumps({"contributions": {"roadmap_goal_manifest": manifest}}).encode()


def _goals(queue=_CUSTOM, releases=None):
    return json.dumps(
        {"roadmap": queue, "releases": {} if releases is None else releases}
    ).encode()


_CYCLE = corpus.item("AAA-001", "AAA-001").encode()
_CLEAN = corpus.item("AAA-001").encode()

# Failing and edge roadmaps beyond the corpus: each is (name, files, framework,
# additional). The canonical outcome is computed, not restated.
FAILING_ROADMAPS = (
    ("cycle", {_QUEUE: _CYCLE}, None, None),
    (
        "unknown-prerequisite",
        {_QUEUE: corpus.item("AAA-001", "BBB-404").encode()},
        None,
        None,
    ),
    (
        "duplicate-work-id",
        {_QUEUE: _CLEAN + _CLEAN},
        None,
        None,
    ),
    (
        "duplicate-release-target",
        {
            _QUEUE: (
                "### [ ] AAA-001 — Work\n\n- **Release target:** 1.0.0\n"
                "- **Release target:** 1.0.1\n"
                "- **Completion prerequisites:** none\n"
            ).encode()
        },
        None,
        None,
    ),
    (
        "completion-prerequisites-multiline",
        {
            _QUEUE: (
                "### [ ] AAA-001 — Work\n\n- **Completion prerequisites:** none\n"
                "  continued\n"
            ).encode()
        },
        None,
        None,
    ),
    (
        "release-execution-without-publication",
        {
            _QUEUE: (
                "### [ ] AAA-001 — Work\n\n- **Release execution:** 1.0.0\n"
                "- **Completion prerequisites:** none\n"
            ).encode()
        },
        None,
        None,
    ),
    (
        "manifest-releases-not-mapping",
        {
            _POLICY: _policy(),
            _GOALS: json.dumps({"roadmap": _CUSTOM, "releases": []}).encode(),
            _CUSTOM: _CLEAN,
        },
        None,
        None,
    ),
    (
        "manifest-bad-version",
        {_POLICY: _policy(), _GOALS: _goals(releases={"x": []}), _CUSTOM: _CLEAN},
        None,
        None,
    ),
    (
        "manifest-release-gate-cycle",
        {
            _POLICY: _policy(),
            _GOALS: _goals(releases={"1.0.0": [{"id": "AAA-001"}]}),
            _CUSTOM: corpus.item("AAA-001", "release:1.0.0:published").encode(),
        },
        None,
        None,
    ),
    ("policy-trailing-comma", {_POLICY: b'{"a": 1,}'}, None, None),
    ("policy-unterminated", {_POLICY: b'{"a": "b'}, None, None),
    ("policy-control-character", {_POLICY: b'{"a": "\x01"}'}, None, None),
    ("policy-extra-data", {_POLICY: b"{} {}"}, None, None),
    ("policy-not-utf8", {_POLICY: b"\xff\xfe{"}, None, None),
    (
        "policy-duplicate-keys",
        {_POLICY: b'{"contributions": 1, "contributions": {}}'},
        None,
        None,
    ),
    ("policy-contributions-list", {_POLICY: b'{"contributions": []}'}, None, None),
    ("queue-not-utf8", {_QUEUE: b"### [ ] AAA-001 \xff\n"}, None, None),
    ("manifest-dot-dot-segment", {_POLICY: _policy("docs/../goals.json")}, None, None),
    ("manifest-double-slash", {_POLICY: _policy("//goals.json")}, None, None),
    ("manifest-dot-prefix", {_POLICY: _policy("./goals.json")}, None, None),
    ("manifest-triple-dot", {_POLICY: _policy(".../goals.json")}, None, None),
    ("manifest-backslash", {_POLICY: _policy("..\\goals.json")}, None, None),
    ("manifest-empty", {_POLICY: _policy("")}, None, None),
    (
        "manifest-null-roadmap",
        {_POLICY: _policy(), _GOALS: b'{"roadmap": null}'},
        None,
        None,
    ),
    (
        "manifest-list-roadmap",
        {_POLICY: _policy(), _GOALS: b'{"roadmap": []}'},
        None,
        None,
    ),
    ("manifest-is-list", {_POLICY: _policy(), _GOALS: b"[]"}, None, None),
    ("additional-unsafe", {_QUEUE: _CLEAN}, None, "../x.md"),
    ("additional-cycle", {_QUEUE: _CLEAN, "x.md": _CYCLE}, None, "x.md"),
    (
        "contained-cycle",
        {RoadmapPaths.for_framework("litai").queue: _CYCLE},
        "litai",
        None,
    ),
    (
        "contained-policy",
        {
            "litai/literate.release.json": _policy("litai/goals.json"),
            "litai/goals.json": _goals("litai/q.md"),
            "litai/q.md": _CYCLE,
        },
        "litai",
        None,
    ),
    ("unsupported-framework", {}, "other", None),
)


@unittest.skipUnless(_LINUX, "the standalone unit is a restricted Linux form")
class RoadmapUnitParityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.toolchain = _toolchain()

    def unit(self, files, framework, additional, *, prefetch=True):
        def read(relative):
            return files.get(relative)

        return run_roadmap_unit(
            read,
            framework_directory=framework,
            additional_queue=additional,
            toolchain=self.toolchain,
            prefetch=dict(files) if prefetch else None,
        )

    def assert_parity(self, files, framework, additional, *, prefetch=True):
        canonical = _canonical(files, framework, additional)
        observation = self.unit(files, framework, additional, prefetch=prefetch)
        if isinstance(canonical, str):
            # A non-roadmap exception has no outcome to reproduce.
            self.assertTrue(observation.unknown, observation.to_dict())
            self.assertEqual(observation.reason, f"unit_error:{canonical}")
            return "exception"
        if observation.unknown:
            # Only the documented refusals may be Unknown.
            self.assertIn(
                observation.reason,
                {
                    "unit_unsupported:non_string_coordinate",
                    "unit_unsupported:json_decode_message",
                },
                observation.to_dict(),
            )
            self.assertEqual(canonical.code, "roadmap.dependency_authority_invalid")
            return "unknown"
        self.assertEqual(observation.outcome, canonical, observation.to_dict())
        return "observed"

    def test_read_port_corpus_table(self):
        tallies = {}
        for name, files, framework, additional, *_ in corpus.ROADMAP_READ_PORT_CASES:
            for prefetch in (True, False):
                with self.subTest(name=name, prefetch=prefetch):
                    state = self.assert_parity(
                        files, framework, additional, prefetch=prefetch
                    )
                    tallies[state] = tallies.get(state, 0) + 1
        self.assertGreater(tallies.get("observed", 0), 0)

    def test_failing_and_edge_roadmaps(self):
        failures = 0
        for name, files, framework, additional in FAILING_ROADMAPS:
            with self.subTest(name=name):
                self.assert_parity(files, framework, additional, prefetch=False)
                canonical = _canonical(files, framework, additional)
                failures += isinstance(canonical, RoadmapOutcome) and (
                    canonical.status == "fail"
                )
        self.assertGreaterEqual(failures, 20)

    def test_unit_reads_are_the_canonical_reads_in_order(self):
        for name, files, framework, additional, *_ in corpus.ROADMAP_READ_PORT_CASES:
            with self.subTest(name=name):
                reads = []

                def read(relative, files=files, reads=reads):
                    reads.append(relative)
                    return files.get(relative)

                try:
                    roadmap_application.validate_project_roadmap(
                        read, framework_directory=framework, additional_queue=additional
                    )
                except Exception:  # noqa: BLE001, S110 - only the reads matter here
                    pass
                observation = self.unit(files, framework, additional, prefetch=False)
                if not observation.unknown:
                    self.assertEqual([path for path, _ in observation.reads], reads)

    def test_whole_roadmap_dependency_corpus(self):
        """Capture every call the corpus makes and replay it through the unit."""

        selections = []
        contents = []
        real_project = roadmap_application.validate_project_roadmap
        real_content = roadmap_application.validate_roadmap_dependencies

        def project(read, *, framework_directory, additional_queue=None, **keywords):
            answers = {}
            failed = []

            def recording(relative):
                try:
                    value = read(relative)
                except BaseException:
                    failed.append(relative)
                    raise
                if isinstance(relative, str):
                    answers[relative] = value
                return value

            try:
                return real_project(
                    recording,
                    framework_directory=framework_directory,
                    additional_queue=additional_queue,
                    **keywords,
                )
            finally:
                selections.append(
                    (answers, framework_directory, additional_queue, bool(failed))
                )

        def content(text, manifest=None):
            contents.append((text, copy.deepcopy(manifest)))
            return real_content(text, manifest)

        with (
            patch.object(roadmap_adapter, "validate_project_roadmap", project),
            patch.object(corpus, "validate_project_roadmap", project),
            patch.object(roadmap_application, "validate_roadmap_dependencies", content),
            patch.object(corpus, "validate_roadmap_dependencies", content),
        ):
            suite = unittest.defaultTestLoader.loadTestsFromModule(corpus)
            result = unittest.TestResult()
            suite.run(result)
        self.assertTrue(result.wasSuccessful(), [*result.errors, *result.failures][:3])
        self.assertGreater(result.testsRun, 20)

        cases = {}
        excluded = 0
        for answers, framework, additional, failed in selections:
            if failed or not all(
                value is None or type(value) is bytes for value in answers.values()
            ):
                excluded += 1
                continue
            key = (tuple(answers.items()), framework, additional)
            cases.setdefault(key, (dict(answers), framework, additional))
        for text, manifest in contents:
            mapped = _content_case(text, manifest)
            if mapped is None:
                excluded += 1
                continue
            key = (tuple(mapped.items()), None, None)
            cases.setdefault(key, (mapped, None, None))
        self.assertGreater(len(cases), 40)
        tallies = {}
        for files, framework, additional in cases.values():
            with self.subTest(files=sorted(files), framework=framework):
                state = self.assert_parity(files, framework, additional)
                tallies[state] = tallies.get(state, 0) + 1
        self.assertGreater(tallies.get("observed", 0), 40)
        # Read-port failures (raised OSError) are custody refusals, never replayed.
        self.assertLess(excluded, len(cases))

    def test_repository_roadmap_parity(self):
        report = project_roadmap_unit_parity(REPOSITORY, toolchain=self.toolchain)
        self.assertEqual(report["unit"]["state"], "observed", report["unit"])
        self.assertIs(report["parity"], True, report)
        self.assertEqual(report["canonical"]["status"], "pass")
        # Residual until S4: the observation does not hold project context.
        self.assertIs(report["project_context_held"], False)

    def test_failing_project_roadmaps_on_disk(self):
        for name, files, framework, additional in FAILING_ROADMAPS:
            if framework not in (None,) or any(
                not isinstance(relative, str) or relative.startswith("litai/")
                for relative in files
            ):
                continue
            with self.subTest(name=name), tempfile.TemporaryDirectory() as raw:
                root = Path(raw).resolve()
                for relative, content in files.items():
                    (root / relative).parent.mkdir(parents=True, exist_ok=True)
                    (root / relative).write_bytes(content)
                report = project_roadmap_unit_parity(
                    root, additional_queue=additional, toolchain=self.toolchain
                )
                if report["unit"]["state"] == "unknown":
                    self.assertTrue(
                        report["unit"]["reason"].startswith(
                            ("unit_unsupported:", "read_refused:")
                        ),
                        report,
                    )
                else:
                    self.assertIs(report["parity"], True, report)

    def test_double_run_agrees_as_a_sanity_check_only(self):
        # Equal outcomes from two runs do not prove determinism.
        first = project_roadmap_unit_parity(REPOSITORY, toolchain=self.toolchain)
        second = project_roadmap_unit_parity(REPOSITORY, toolchain=self.toolchain)
        self.assertEqual(first["unit"]["outcome"], second["unit"]["outcome"])
        self.assertEqual(first["unit"]["reads"], second["unit"]["reads"])
        self.assertEqual(
            first["data_closure_identity"], second["data_closure_identity"]
        )

    def test_refused_read_is_unknown_not_a_failure(self):
        def read(relative):
            raise RoadmapUnitReadRefused("denied")

        observation = run_roadmap_unit(
            read, framework_directory=None, toolchain=self.toolchain
        )
        self.assertTrue(observation.unknown)
        self.assertEqual(observation.reason, "read_refused:denied")


def _content_case(text, manifest):
    """Express one direct content validation as an equivalent read selection."""

    try:
        content = text.encode("utf-8")
    except (AttributeError, UnicodeError):
        return None
    if manifest is None:
        return {_POLICY: None, _QUEUE: content}
    if not isinstance(manifest, dict):
        return None
    goals = dict(manifest)
    goals["roadmap"] = _CUSTOM
    try:
        encoded = json.dumps(goals).encode()
    except (TypeError, ValueError):
        return None
    if json.loads(encoded) != goals:
        return None
    return {_POLICY: _policy(), _GOALS: encoded, _CUSTOM: content, _QUEUE: None}


if __name__ == "__main__":
    unittest.main()

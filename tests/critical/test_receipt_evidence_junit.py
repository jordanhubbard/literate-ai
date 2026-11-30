"""E2 JUnit admission over real pytest output and the real workflow text."""

from __future__ import annotations

import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import yaml

from literate_ai.application.receipt_evidence_junit import (
    JUnitRequirement,
    ReceiptEvidenceJUnitError,
    junit_counts,
    junit_requirement_from_step,
    parse_pytest_collection,
)

ROOT = Path(__file__).resolve().parents[2]
_CASES = """import unittest

import pytest


class Native(unittest.TestCase):
    def test_static(self):
        self.assertTrue(True)

    def test_shared(self):
        self.assertTrue(True)

    @unittest.skip("not on this platform")
    def test_skipped(self):
        raise AssertionError


def test_free():
    assert True


@pytest.mark.parametrize("value", ["alpha", "beta"])
def test_param(value):
    assert value
"""
_FAILING = """def test_broken():
    assert False
"""
_OTHER = """import unittest


class Native(unittest.TestCase):
    def test_static(self):
        self.assertTrue(True)

    def test_other(self):
        self.assertTrue(True)

    @unittest.skip("not on this platform")
    def test_skipped(self):
        raise AssertionError


def test_free():
    assert True


def test_param_alpha():
    assert True


def test_param_beta():
    assert True
"""
_COMMON = ["-q", "-o", "addopts=", "-p", "no:randomly", "-p", "no:cacheprovider"]


def _project(source: str, root: Path) -> None:
    (root / "tests").mkdir(exist_ok=True)
    (root / "tests" / "__init__.py").write_text("")
    (root / "tests" / "test_native.py").write_text(source)


def _pytest(source: str, *arguments: str) -> bytes:
    """Run real pytest in a scratch package and return its JUnit bytes."""

    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary)
        _project(source, root)
        xml = root / "out.xml"
        subprocess.run(
            [sys.executable, "-m", "pytest", *_COMMON, f"--junitxml={xml}", *arguments],
            cwd=root,
            capture_output=True,
            check=False,
        )
        return xml.read_bytes()


def _collect(source: str, *arguments: str) -> tuple[str, ...]:
    """The independent pre-execution selection: real ``--collect-only``."""

    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary)
        _project(source, root)
        completed = subprocess.run(
            [sys.executable, "-m", "pytest", *_COMMON, "--collect-only", *arguments],
            cwd=root,
            capture_output=True,
            text=True,
            check=False,
        )
        return parse_pytest_collection(completed.stdout)


class JUnitAdmissionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.selection = _collect(_CASES, "tests/test_native.py")
        cls.passing = _pytest(_CASES, "tests/test_native.py")
        cls.partial = _pytest(_CASES, "tests/test_native.py::Native::test_static")
        cls.failing = _pytest(_FAILING, "tests/test_native.py")
        cls.other = _pytest(_OTHER, "tests/test_native.py")

    def requirement(self, *nodes, expected=(), selection=None):
        return JUnitRequirement(
            "out.xml",
            nodes or ("tests/test_native.py",),
            expected,
            self.selection if selection is None else selection,
        )

    def refuse(self, code, content, requirement=None):
        with self.assertRaises(ReceiptEvidenceJUnitError) as caught:
            junit_counts(content, requirement or self.requirement())
        self.assertEqual(caught.exception.code, code)

    def test_real_full_run_matches_its_collected_selection(self):
        self.assertIn("tests/test_native.py::test_param[alpha]", self.selection)
        counts = junit_counts(
            self.passing,
            self.requirement(
                "tests/test_native.py::Native::test_static",
                "tests/test_native.py::test_param[beta]",
                "tests/test_native.py::test_param",
            ),
        )
        self.assertEqual(
            counts,
            {"tests": 6, "failures": 0, "errors": 0, "skipped": 1, "passed": 5},
        )

    def test_partial_run_is_refused_against_the_whole_file_selection(self):
        self.refuse("junit.membership_mismatch", self.partial)

    def test_duplicated_and_missing_nodes_are_refused_even_with_exact_counts(self):
        mutated = self.passing.replace(b'name="test_shared"', b'name="test_static"', 1)
        guard = (("errors", 0), ("failures", 0), ("skipped", 1), ("tests", 6))
        self.refuse(
            "junit.membership_mismatch", mutated, self.requirement(expected=guard)
        )

    def test_same_count_substitution_is_refused(self):
        self.assertEqual(
            len(_collect(_OTHER, "tests/test_native.py")), len(self.selection)
        )
        self.refuse("junit.membership_mismatch", self.other)

    def test_failures_skips_guards_and_tampering_refuse(self):
        self.refuse(
            "junit.not_passing",
            self.failing,
            self.requirement(selection=_collect(_FAILING, "tests/test_native.py")),
        )
        self.refuse(
            "junit.node_missing",
            self.passing,
            self.requirement("tests/test_native.py::Native::test_skipped"),
        )
        self.refuse(
            "junit.expectation_unmet",
            self.passing,
            self.requirement(expected=(("skipped", 0), ("tests", 6))),
        )
        self.refuse(
            "junit.invalid", self.passing.replace(b'tests="6"', b'tests="9"', 1)
        )
        self.refuse(
            "junit.selection_missing", self.passing, self.requirement(selection=())
        )
        with self.assertRaises(ReceiptEvidenceJUnitError):
            junit_counts(
                b'<!DOCTYPE x [<!ENTITY a "b">]><testsuite/>', self.requirement()
            )

    def test_requirement_is_read_from_the_real_native_step_and_guard(self):
        workflow = yaml.safe_load(
            (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
        )
        steps = {step.get("name"): step for step in workflow["jobs"]["checks"]["steps"]}
        requirement = junit_requirement_from_step(
            steps["Qualify static and shared Bazel/Conan consumers"]["run"],
            guard_run=steps["Reject skipped or incomplete native qualification"]["run"],
        )
        self.assertEqual(requirement.file, "cpp-native-qualification.xml")
        self.assertEqual(
            dict(requirement.expected),
            {"tests": 9, "failures": 0, "errors": 0, "skipped": 0},
        )
        self.assertTrue(
            any(
                node.startswith("tests/e2e/test_cpp_bazel_outputs.py")
                for node in requirement.nodes
            )
        )


if __name__ == "__main__":
    unittest.main()

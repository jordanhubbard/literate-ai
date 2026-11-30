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
)

ROOT = Path(__file__).resolve().parents[2]
_CASES = """import unittest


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
"""
_FAILING = """def test_broken():
    assert False
"""


def _pytest(source: str, *arguments: str) -> bytes:
    """Run real pytest in a scratch package and return its JUnit bytes."""

    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary)
        (root / "tests").mkdir()
        (root / "tests" / "__init__.py").write_text("")
        (root / "tests" / "test_native.py").write_text(source)
        xml = root / "out.xml"
        subprocess.run(
            [
                sys.executable,
                "-m",
                "pytest",
                "-q",
                "-o",
                "addopts=",
                "-p",
                "no:randomly",
                "-p",
                "no:cacheprovider",
                f"--junitxml={xml}",
                *arguments,
            ],
            cwd=root,
            capture_output=True,
            check=False,
        )
        return xml.read_bytes()


class JUnitAdmissionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.passing = _pytest(_CASES, "tests/test_native.py")
        cls.failing = _pytest(_FAILING, "tests/test_native.py")

    def requirement(self, *nodes, expected=()):
        return JUnitRequirement("out.xml", nodes or ("tests/test_native.py",), expected)

    def test_real_passing_file_counts_skips_separately(self):
        counts = junit_counts(
            self.passing,
            self.requirement(
                "tests/test_native.py::Native::test_static",
                "tests/test_native.py::test_free",
            ),
        )
        self.assertEqual(
            counts,
            {"tests": 4, "failures": 0, "errors": 0, "skipped": 1, "passed": 3},
        )

    def test_failures_skipped_required_nodes_and_tampering_refuse(self):
        cases = {
            "junit.not_passing": (self.failing, self.requirement()),
            "junit.node_missing": (
                self.passing,
                self.requirement("tests/test_native.py::Native::test_skipped"),
            ),
            "junit.expectation_unmet": (
                self.passing,
                self.requirement(expected=(("skipped", 0), ("tests", 4))),
            ),
            "junit.invalid": (
                self.passing.replace(b'tests="4"', b'tests="9"', 1),
                self.requirement(),
            ),
        }
        for code, (content, requirement) in cases.items():
            with self.subTest(code=code):
                with self.assertRaises(ReceiptEvidenceJUnitError) as caught:
                    junit_counts(content, requirement)
                self.assertEqual(caught.exception.code, code)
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

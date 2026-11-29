"""Known failures remain visible debt; unknown-coverage runs never reuse or clear it."""

from __future__ import annotations

import io
import json
import tempfile
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path

from literate_ai.application.pinned_test_dispatch import Pin, PinKind
from literate_ai.cli import main
from literate_ai.contracts.identity import ContentIdentity, canonical_identity
from literate_ai.contracts.known_test_failures import (
    KnownTestFailureAnnotation,
    KnownTestFailureCause,
    KnownTestFailurePolicy,
    KnownTestFailureReport,
)
from literate_ai.known_failure_checkpoints import (
    annotate_known_failure,
    clear_known_failure,
    inspect_known_failures,
    request_known_failure_revalidation,
)
from literate_ai.test_checkpointing import CheckpointMarkerStore, run_unittest_suite

ROOT = Path(__file__).resolve().parents[2]


def identity(label: str) -> ContentIdentity:
    return canonical_identity({"fixture": label})


def annotation(
    pin: ContentIdentity,
    test_key: str,
    *,
    context: ContentIdentity | None = None,
    universal: bool = False,
    failure: ContentIdentity | None = None,
    expires_at: str | None = None,
    reason: str = "External content requires interactive authentication",
) -> KnownTestFailureAnnotation:
    return KnownTestFailureAnnotation(
        pin_identity=pin,
        test_key=test_key,
        cause=KnownTestFailureCause.AUTHENTICATION_REQUIRED,
        context_identity=None if universal else (context or identity("worker")),
        universal_authority=identity("operator-authority") if universal else None,
        failure_identity=failure or identity("original-failure"),
        evidence_run_identity=identity("evidence-run"),
        evidence_node_id="n0007",
        reason=reason,
        policy=(
            KnownTestFailurePolicy.EXPIRES_AT
            if expires_at is not None
            else KnownTestFailurePolicy.MANUAL_REVALIDATION
        ),
        expires_at=expires_at,
        tracker="https://example.test/issues/7",
    )


def bound_pin(keys: tuple[str, ...]) -> Pin:
    return Pin(
        identity=identity("source-pin"),
        kind=PinKind.FRAMEWORK_TCB,
        coordinate="known-failure-fixture",
        pipeline=keys,
        declared_inputs=("fixture",),
    )


class KnownFailureStoreTests(unittest.TestCase):
    """The retained annotation owner matches only one exact current annotation."""

    def test_matching_annotation_is_exact_current_and_not_under_revalidation(
        self,
    ) -> None:
        pin = identity("source-pin")
        other_pin = identity("other-pin")
        key = "fixture.Cases.test_a"
        worker = identity("worker")
        with tempfile.TemporaryDirectory() as temporary:
            state = Path(temporary) / "checkpoint.json"
            exact = annotation(pin, key, context=worker)
            annotate_known_failure(state, "python-unittest", exact)
            store = CheckpointMarkerStore(state, "python-unittest")
            self.assertEqual(store.matching_annotation(pin, key, worker), exact)
            self.assertIsNone(store.matching_annotation(other_pin, key, worker))
            self.assertIsNone(store.matching_annotation(pin, key + "x", worker))
            self.assertIsNone(store.matching_annotation(pin, key, identity("worker-b")))
            self.assertIsNone(store.matching_annotation(pin, key, None))
            request_known_failure_revalidation(state, "python-unittest", pin, key)
            store = CheckpointMarkerStore(state, "python-unittest")
            self.assertIsNone(store.matching_annotation(pin, key, worker))
            # A revalidation request is a request, not a clear operation.
            self.assertEqual(inspect_known_failures(state, "python-unittest"), (exact,))

            universal = annotation(pin, key, universal=True)
            annotate_known_failure(state, "python-unittest", universal)
            store = CheckpointMarkerStore(state, "python-unittest")
            self.assertEqual(
                store.matching_annotation(pin, key, identity("any")), universal
            )
            expired = (
                (datetime.now(UTC) - timedelta(seconds=1))
                .isoformat()
                .replace("+00:00", "Z")
            )
            annotate_known_failure(
                state, "python-unittest", annotation(pin, key, expires_at=expired)
            )
            store = CheckpointMarkerStore(state, "python-unittest")
            self.assertIsNone(store.matching_annotation(pin, key, worker))

    def test_replacing_annotation_under_revalidation_keeps_retained_debt(
        self,
    ) -> None:
        pin = identity("source-pin")
        with tempfile.TemporaryDirectory() as temporary:
            state = Path(temporary) / "checkpoint.json"
            other = annotate_known_failure(
                state, "python-unittest", annotation(pin, "fixture.Cases.test_other")
            )
            annotate_known_failure(
                state, "python-unittest", annotation(pin, "fixture.Cases.test_a")
            )
            request_known_failure_revalidation(
                state, "python-unittest", pin, "fixture.Cases.test_a"
            )
            replacement = annotate_known_failure(
                state,
                "python-unittest",
                annotation(pin, "fixture.Cases.test_a", reason="Replaced reason"),
            )
            self.assertEqual(
                set(inspect_known_failures(state, "python-unittest")),
                {other, replacement},
            )


class KnownFailurePythonRunnerTests(unittest.TestCase):
    """Python-suite input coverage is unknown: annotations are debt, not reuse."""

    def test_matching_raw_pin_annotation_executes_and_remains_debt(self) -> None:
        executions: list[str] = []

        class Cases(unittest.TestCase):
            def test_a(self) -> None:
                executions.append("a")
                self.fail("interactive authentication required")

            def test_b(self) -> None:
                executions.append("b")

        suite = unittest.defaultTestLoader.loadTestsFromTestCase(Cases)
        keys = tuple(test.id() for test in suite)
        pin = bound_pin(keys)
        context = identity("worker")
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            state = root / "checkpoint.json"
            report_path = root / "report.json"
            retained = annotate_known_failure(
                state, "python-unittest", annotation(pin.identity, keys[0])
            )
            result = run_unittest_suite(
                unittest.defaultTestLoader.loadTestsFromTestCase(Cases),
                state_path=state,
                stream=io.StringIO(),
                pin=pin,
                context_identity=context,
                report_path=report_path,
            )
            report = KnownTestFailureReport.from_dict(
                json.loads(report_path.read_text(encoding="utf-8"))
            )
            checkpoint = json.loads(state.read_text(encoding="utf-8"))
            self.assertEqual(
                inspect_known_failures(state, "python-unittest"), (retained,)
            )
        self.assertEqual(result, 1)
        self.assertEqual(executions, ["a"])
        self.assertEqual(report.summary.known_failed, 0)
        self.assertEqual(report.summary.failed, 1)
        self.assertFalse(report.passing)
        self.assertEqual(checkpoint["last_report"], report.to_dict())

    def test_unknown_successes_retain_debt_until_explicit_clear(self) -> None:
        executions: list[str] = []

        class Cases(unittest.TestCase):
            def test_case(self) -> None:
                executions.append("case")

        key = next(iter(unittest.defaultTestLoader.loadTestsFromTestCase(Cases))).id()
        pin = bound_pin((key,))

        def attempt(state: Path, **options: object) -> int:
            return run_unittest_suite(
                unittest.defaultTestLoader.loadTestsFromTestCase(Cases),
                state_path=state,
                stream=io.StringIO(),
                pin=pin,
                **options,
            )

        with tempfile.TemporaryDirectory() as temporary:
            state = Path(temporary) / "checkpoint.json"
            retained = annotate_known_failure(
                state,
                "python-unittest",
                annotation(pin.identity, key, context=identity("worker-a")),
            )
            for options in (
                {"context_identity": identity("worker-b")},
                {"context_identity": identity("worker-a")},
                {"context_identity": identity("worker-a"), "release_evidence": True},
            ):
                with self.subTest(
                    **{name: str(value) for name, value in options.items()}
                ):
                    executions.clear()
                    self.assertEqual(attempt(state, **options), 0)
                    self.assertEqual(executions, ["case"])
                    self.assertEqual(
                        inspect_known_failures(state, "python-unittest"), (retained,)
                    )
            request_known_failure_revalidation(
                state, "python-unittest", pin.identity, key
            )
            executions.clear()
            self.assertEqual(
                attempt(
                    state, context_identity=identity("worker-a"), release_evidence=True
                ),
                0,
            )
            self.assertEqual(executions, ["case"])
            self.assertEqual(
                inspect_known_failures(state, "python-unittest"), (retained,)
            )
            self.assertTrue(
                clear_known_failure(state, "python-unittest", pin.identity, key)
            )
            self.assertEqual(inspect_known_failures(state, "python-unittest"), ())

    def test_mixed_input_run_retains_debt(self) -> None:
        """Debt survives a run whose input changed mid-run, whatever its outcome.

        Only retention is required. The run's status and report are observed
        outcomes, not accepted candidate evidence: a future mutation/concurrency
        guard (row 6, still open) may refuse or abort such a run, and this
        control must hold either way.
        """

        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            dependency = root / "input.txt"
            dependency.write_text("v1", encoding="utf-8")
            observed: list[str] = []

            class Cases(unittest.TestCase):
                def test_a_reads_then_changes_input(self) -> None:
                    observed.append(dependency.read_text(encoding="utf-8"))
                    dependency.write_text("v2", encoding="utf-8")

                def test_b_annotated_reads_changed_input(self) -> None:
                    observed.append(dependency.read_text(encoding="utf-8"))

            keys = tuple(
                test.id()
                for test in unittest.defaultTestLoader.loadTestsFromTestCase(Cases)
            )
            pin = bound_pin(keys)
            state = root / "checkpoint.json"
            retained = annotate_known_failure(
                state, "python-unittest", annotation(pin.identity, keys[1])
            )
            try:
                run_unittest_suite(
                    unittest.defaultTestLoader.loadTestsFromTestCase(Cases),
                    state_path=state,
                    stream=io.StringIO(),
                    pin=pin,
                    project_root=root,
                    context_identity=identity("worker"),
                )
            except Exception:  # A refusal or abort is acceptable here.
                pass
            # The input genuinely changed during this run.
            self.assertEqual(observed[0], "v1")
            self.assertEqual(dependency.read_text(encoding="utf-8"), "v2")
            self.assertEqual(
                inspect_known_failures(state, "python-unittest"), (retained,)
            )


class KnownFailureCliTests(unittest.TestCase):
    def invoke(self, *arguments: str) -> tuple[int, dict[str, object]]:
        stdout = io.StringIO()
        stderr = io.StringIO()
        status = main(arguments, stdout=stdout, stderr=stderr)
        content = stdout.getvalue() if status == 0 else stderr.getvalue()
        return status, json.loads(content)

    def test_annotate_inspect_revalidate_and_clear_are_explicit(self) -> None:
        pin = identity("cli-pin")
        key = "fixture.Cases.test_authentication"
        with tempfile.TemporaryDirectory() as temporary:
            state = Path(temporary) / "checkpoint.json"
            status, annotated = self.invoke(
                "project",
                "test-checkpoint",
                "annotate",
                "--project",
                str(ROOT),
                "--state",
                str(state),
                "--pin",
                pin.uri,
                "--test-key",
                key,
                "--cause",
                KnownTestFailureCause.AUTHENTICATION_REQUIRED.value,
                "--context-identity",
                identity("cli-worker").uri,
                "--failure-identity",
                identity("cli-failure").uri,
                "--evidence-run-identity",
                identity("cli-evidence").uri,
                "--evidence-node-id",
                "n0007",
                "--reason",
                "Authentication fixture requires operator credentials",
            )
            self.assertEqual(status, 0, annotated)
            status, inspected = self.invoke(
                "project",
                "test-checkpoint",
                "inspect",
                "--project",
                str(ROOT),
                "--state",
                str(state),
            )
            self.assertEqual(status, 0, inspected)
            self.assertEqual(len(inspected["result"]["annotations"]), 1)
            status, revalidated = self.invoke(
                "project",
                "test-checkpoint",
                "revalidate",
                "--project",
                str(ROOT),
                "--state",
                str(state),
                "--pin",
                pin.uri,
                "--test-key",
                key,
            )
            self.assertEqual(status, 0, revalidated)
            self.assertEqual(revalidated["result"]["next_run"], "execute")
            status, cleared = self.invoke(
                "project",
                "test-checkpoint",
                "clear",
                "--project",
                str(ROOT),
                "--state",
                str(state),
                "--pin",
                pin.uri,
                "--test-key",
                key,
            )
            self.assertEqual(status, 0, cleared)
            self.assertTrue(cleared["result"]["changed"])


if __name__ == "__main__":
    unittest.main()

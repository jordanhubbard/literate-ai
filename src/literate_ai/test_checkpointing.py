"""Portable fail-fast repair checkpoints for framework and derived-project tests."""

from __future__ import annotations

import argparse
import hashlib
import inspect
import json
import os
import shlex
import subprocess
import sys
import tempfile
import unittest
from collections import Counter
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import replace
from datetime import datetime
from pathlib import Path
from typing import TextIO

from literate_ai.application.pinned_test_dispatch import (
    MemoryTestedTagStore,
    Pin,
    PinDispatchService,
    PinMarker,
    bind_gates_to_pins,
    pin_from_documentation_authority,
    pin_from_framework_tcb,
    suite_fallback_pin,
)
from literate_ai.contracts.identity import ContentIdentity, canonical_identity
from literate_ai.contracts.known_test_failures import (
    KnownTestFailureAnnotation,
    KnownTestFailureOutcome,
    KnownTestFailureReport,
    KnownTestFailureSummary,
    TestOutcomeStatus,
)
from literate_ai.diagnostics import report_progress
from literate_ai.evidence_ledger import (
    EvidenceNode,
    EvidenceRun,
    ProcessSpawnError,
    attach_run,
    open_run,
    record_subprocess,
)
from literate_ai.gate_attempts import (
    CONSUMER_BUSY_STATUS,
    INFRASTRUCTURE_EXHAUSTED_STATUS,
    MAX_GATE_ATTEMPTS,
    CheckpointConsumerBusy,
    GateAttempt,
    InfrastructureFailure,
    checkpoint_consumer,
    new_runner_nonce,
    retain_attempt,
    source_match,
    source_observation,
    spawn_failure,
    utc_now,
)

SCHEMA_VERSION = 1
PYTHON_SCHEMA_VERSION = 4
PIN_CHECKPOINT_VERSION = PYTHON_SCHEMA_VERSION
GateRunner = Callable[..., int]
MAKE_GATE_SPAWN_PRODUCER = "literate_ai.test_checkpointing/make-gate-spawn@1"


def _run_gate(runner: GateRunner, gate: str, node: EvidenceNode | None) -> int:
    if node is not None:
        try:
            parameters = inspect.signature(runner).parameters
        except (TypeError, ValueError):
            parameters = {}
        if "evidence_node" in parameters:
            return runner(gate, evidence_node=node)
    return runner(gate)


def _atomic_write_json(state_path: Path, value: dict[str, object]) -> None:
    state_path.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(value, separators=(",", ":"), sort_keys=True) + "\n"
    descriptor, temporary_name = tempfile.mkstemp(
        prefix=f".{state_path.name}.", dir=state_path.parent
    )
    temporary = Path(temporary_name)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8", newline="\n") as stream:
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, state_path)
    finally:
        temporary.unlink(missing_ok=True)


class CheckpointMarkerStore:
    """Local repair markers keyed by pin hash, not by gate or test-file name."""

    def __init__(self, state_path: Path, suite: str) -> None:
        self.state_path = state_path
        self.suite = suite
        (
            loaded,
            node_ids,
            completion_order,
            annotations,
            revalidate,
            last_report,
        ) = _load_pin_checkpoint(state_path, suite)
        self._markers = loaded
        self.node_ids = node_ids
        self.completion_order = list(completion_order)
        self.annotations = {
            (item.pin_identity.uri, item.test_key): item for item in annotations
        }
        self.revalidate = set(revalidate)
        self.last_report = last_report

    def load(self, pin_identity: ContentIdentity) -> PinMarker | None:
        return self._markers.get(pin_identity.uri)

    def save(self, marker: PinMarker) -> None:
        previous = self._markers.get(marker.pin_identity.uri)
        previous_steps = () if previous is None else previous.completed_steps
        for step in marker.completed_steps:
            if step not in previous_steps and step not in self.completion_order:
                self.completion_order.append(step)
        self._markers[marker.pin_identity.uri] = marker
        self._store()

    def _store(self) -> None:
        _store_pin_checkpoint(
            self.state_path,
            self.suite,
            self._markers,
            self.node_ids,
            self.completion_order,
            tuple(self.annotations.values()),
            frozenset(self.revalidate),
            self.last_report,
        )

    def annotate(self, annotation: KnownTestFailureAnnotation) -> None:
        key = (annotation.pin_identity.uri, annotation.test_key)
        replaced = self.annotations.get(key)
        if replaced is not None:
            # A pending request for the replaced annotation must not outlive it:
            # the loader refuses requests without an annotation, which would
            # discard every retained annotation in this checkpoint.
            self.revalidate.discard(replaced.identity.uri)
        self.annotations[key] = annotation
        self.revalidate.discard(annotation.identity.uri)
        self._store()

    def clear(self, pin_identity: ContentIdentity, test_key: str) -> bool:
        annotation = self.annotations.pop((pin_identity.uri, test_key), None)
        if annotation is None:
            return False
        self.revalidate.discard(annotation.identity.uri)
        self._store()
        return True

    def request_revalidation(
        self, pin_identity: ContentIdentity, test_key: str
    ) -> KnownTestFailureAnnotation | None:
        annotation = self.annotations.get((pin_identity.uri, test_key))
        if annotation is None:
            return None
        self.revalidate.add(annotation.identity.uri)
        self._store()
        return annotation

    def record_report(self, report: KnownTestFailureReport) -> None:
        if report.suite != self.suite:
            raise ValueError("known-failure report suite does not match checkpoint")
        self.last_report = report
        self._store()

    def repair_progress_matches_gate_prefix(
        self, gates: Sequence[str], gate_pins: Mapping[str, Pin]
    ) -> bool:
        """Accept repair state only when it is the exact current fail-fast prefix."""

        completed = tuple(self.completion_order)
        marker_steps = tuple(
            step for marker in self._markers.values() for step in marker.completed_steps
        )
        if len(completed) > len(gates) or completed != tuple(gates[: len(completed)]):
            return False
        if Counter(completed) != Counter(marker_steps):
            return False
        active_uris = {gate_pins[gate].identity.uri for gate in gates}
        if any(uri not in active_uris for uri in self._markers):
            return False
        for uri, marker in self._markers.items():
            expected = tuple(
                gate for gate in completed if gate_pins[gate].identity.uri == uri
            )
            if marker.completed_steps != expected:
                return False
        return set(self.node_ids).issubset(completed)

    def reset_repair_progress(self) -> None:
        """Start the next run at test one without discarding retained test debt."""

        self._markers.clear()
        self.node_ids.clear()
        self.completion_order.clear()
        if not self.annotations:
            # Called by the consumer that already holds the state's lock.
            self.state_path.unlink(missing_ok=True)
            return
        self._store()

    def matching_annotation(
        self,
        pin_identity: ContentIdentity,
        test_key: str,
        context_identity: ContentIdentity | None,
        *,
        now: datetime | None = None,
    ) -> KnownTestFailureAnnotation | None:
        annotation = self.annotations.get((pin_identity.uri, test_key))
        if annotation is None or annotation.identity.uri in self.revalidate:
            return None
        return (
            annotation
            if annotation.matches(
                pin_identity=pin_identity,
                test_key=test_key,
                context_identity=context_identity,
                now=now,
            )
            else None
        )

    def clear_successful_annotation(
        self,
        pin_identity: ContentIdentity,
        test_key: str,
        context_identity: ContentIdentity | None,
        *,
        release_evidence: bool = False,
        now: datetime | None = None,
    ) -> bool:
        annotation = self.annotations.get((pin_identity.uri, test_key))
        if annotation is None:
            return False
        if annotation.identity.uri in self.revalidate or (
            release_evidence
            and annotation.matches(
                pin_identity=pin_identity,
                test_key=test_key,
                context_identity=context_identity,
                now=now,
            )
        ):
            return self.clear(pin_identity, test_key)
        return False


def _load_pin_checkpoint(
    state_path: Path, suite: str
) -> tuple[
    dict[str, PinMarker],
    dict[str, str],
    tuple[str, ...],
    tuple[KnownTestFailureAnnotation, ...],
    frozenset[str],
    KnownTestFailureReport | None,
]:
    try:
        value = json.loads(state_path.read_text(encoding="utf-8"))
    except (FileNotFoundError, OSError, UnicodeError, json.JSONDecodeError):
        return {}, {}, (), (), frozenset(), None
    if (
        not isinstance(value, dict)
        or value.get("v") != PIN_CHECKPOINT_VERSION
        or value.get("s") != suite
        or not set(value).issubset(
            {
                "v",
                "s",
                "pins",
                "nodes",
                "completion_order",
                "known_failures",
                "revalidate",
                "last_report",
            }
        )
    ):
        return {}, {}, (), (), frozenset(), None
    raw_pins = value.get("pins")
    if not isinstance(raw_pins, dict):
        return {}, {}, (), (), frozenset(), None
    markers: dict[str, PinMarker] = {}
    for uri, payload in raw_pins.items():
        if not isinstance(uri, str) or not isinstance(payload, dict):
            return {}, {}, (), (), frozenset(), None
        completed = payload.get("ok")
        if not isinstance(completed, list) or any(
            not isinstance(item, str) for item in completed
        ):
            return {}, {}, (), (), frozenset(), None
        try:
            identity = ContentIdentity.parse_uri(uri)
        except (TypeError, ValueError):
            return {}, {}, (), (), frozenset(), None
        markers[uri] = PinMarker(identity, tuple(completed))
    node_ids = value.get("nodes", {})
    if not isinstance(node_ids, dict):
        return {}, {}, (), (), frozenset(), None
    nodes = {
        key: node_id
        for key, node_id in node_ids.items()
        if isinstance(key, str) and isinstance(node_id, str)
    }
    raw_completion_order = value.get("completion_order", [])
    if not isinstance(raw_completion_order, list) or any(
        not isinstance(item, str) for item in raw_completion_order
    ):
        return {}, {}, (), (), frozenset(), None
    completion_order = tuple(raw_completion_order)
    raw_annotations = value.get("known_failures", [])
    raw_revalidate = value.get("revalidate", [])
    if (
        not isinstance(raw_annotations, list)
        or not isinstance(raw_revalidate, list)
        or any(not isinstance(item, str) for item in raw_revalidate)
    ):
        return {}, {}, (), (), frozenset(), None
    try:
        annotations = tuple(
            KnownTestFailureAnnotation.from_dict(
                item, path=f"checkpoint.known_failures[{index}]"
            )
            for index, item in enumerate(raw_annotations)
        )
    except (TypeError, ValueError):
        return {}, {}, (), (), frozenset(), None
    keys = [(item.pin_identity.uri, item.test_key) for item in annotations]
    identities = {item.identity.uri for item in annotations}
    if len(keys) != len(set(keys)) or not set(raw_revalidate).issubset(identities):
        return {}, {}, (), (), frozenset(), None
    raw_report = value.get("last_report")
    try:
        last_report = (
            None
            if raw_report is None
            else KnownTestFailureReport.from_dict(
                raw_report, path="checkpoint.last_report"
            )
        )
    except (TypeError, ValueError):
        return {}, {}, (), (), frozenset(), None
    if last_report is not None and last_report.suite != suite:
        return {}, {}, (), (), frozenset(), None
    return (
        markers,
        nodes,
        completion_order,
        annotations,
        frozenset(raw_revalidate),
        last_report,
    )


def _store_pin_checkpoint(
    state_path: Path,
    suite: str,
    markers: Mapping[str, PinMarker],
    node_ids: Mapping[str, str],
    completion_order: Sequence[str] = (),
    annotations: Sequence[KnownTestFailureAnnotation] = (),
    revalidate: frozenset[str] = frozenset(),
    last_report: KnownTestFailureReport | None = None,
) -> None:
    _atomic_write_json(
        state_path,
        {
            "v": PIN_CHECKPOINT_VERSION,
            "s": suite,
            "pins": {
                uri: {"ok": list(marker.completed_steps)}
                for uri, marker in sorted(markers.items())
            },
            "nodes": dict(node_ids),
            "completion_order": list(completion_order),
            "known_failures": [
                item.to_dict()
                for item in sorted(annotations, key=lambda item: item.identity.uri)
            ],
            "revalidate": sorted(revalidate),
            "last_report": None if last_report is None else last_report.to_dict(),
        },
    )


def _try_framework_pins(root: Path) -> tuple[Pin, Pin] | None:
    try:
        from literate_ai.adapters.project_lifecycle_driver import (
            ProjectLifecycleDriverAdapterError,
            lifecycle_driver_implementation_identity,
        )
        from literate_ai.application.project_authority import (
            AUTHORITY_REVIEW_MARKER,
            AUTHORITY_REVIEW_PLACEHOLDER,
            documentation_path_is_execution_queue,
        )
        from literate_ai.projects import (
            ProjectError,
            discover_project,
            documentation_files,
        )
    except ImportError:
        return None
    try:
        project = discover_project(root)
        if project is None or project.definition.lifecycle_driver is None:
            return None
        tcb_identity = lifecycle_driver_implementation_identity(
            project, project.definition.lifecycle_driver
        )
        placeholder = AUTHORITY_REVIEW_PLACEHOLDER.encode("utf-8")
        documents: list[dict[str, str]] = []
        for path in documentation_files(project):
            relative = path.relative_to(project.root).as_posix()
            if documentation_path_is_execution_queue(relative):
                continue
            content = path.read_bytes()
            digest = hashlib.sha256(
                AUTHORITY_REVIEW_MARKER.sub(b"", content).replace(placeholder, b"")
            ).hexdigest()
            documents.append({"path": relative, "identity": "sha256:" + digest})
        docs_identity = canonical_identity(
            {
                "schema": "literate-ai/documentation-authority-pin@1",
                "project_definition": project.definition.identity.uri,
                "documentation": documents,
            }
        )
    except (
        ProjectError,
        ProjectLifecycleDriverAdapterError,
        OSError,
        TypeError,
        ValueError,
        UnicodeError,
    ):
        return None
    return (
        pin_from_framework_tcb(tcb_identity, declared_inputs=("lifecycle-driver-tcb",)),
        pin_from_documentation_authority(
            docs_identity, declared_inputs=("documentation-authority",)
        ),
    )


def _resolve_gate_pins(root: Path, suite: str, gates: Sequence[str]) -> dict[str, Pin]:
    """Report coordinates for each gate; they never establish input coverage."""

    framework = _try_framework_pins(root)
    if framework is None:
        pin = suite_fallback_pin(suite, gates)
        return {gate: pin for gate in gates}
    return bind_gates_to_pins(gates, tcb=framework[0], docs=framework[1])


def _unittest_source_members(
    root: Path,
    tests: Sequence[unittest.TestCase],
    test_keys: Sequence[str],
) -> tuple[tuple[dict[str, str], ...], bool]:
    members: list[dict[str, str]] = []
    complete = True
    for test, test_key in zip(tests, test_keys, strict=True):
        test_class = type(test)
        module = test_class.__module__
        qualifier = test_class.__qualname__
        source_path = inspect.getsourcefile(test_class)
        source: bytes | None = None
        source_label = f"{module}.{qualifier}"
        if source_path is not None:
            path = Path(source_path)
            try:
                source = path.read_bytes()
                try:
                    source_label = path.resolve().relative_to(root.resolve()).as_posix()
                except (OSError, ValueError):
                    source_label = f"module:{module}"
            except OSError:
                source = None
        if source is None:
            try:
                source = inspect.getsource(test_class).encode("utf-8")
            except (OSError, TypeError, UnicodeError):
                complete = False
                source = b""
        members.append(
            {
                "test_key": test_key,
                "source": source_label,
                "sha256": hashlib.sha256(source).hexdigest(),
            }
        )
    return tuple(members), complete


def _resolve_unittest_pin(
    root: Path,
    steps: Sequence[str],
    tests: Sequence[unittest.TestCase],
) -> Pin:
    """Report coordinate for one suite; it never establishes input coverage."""

    framework = _try_framework_pins(root)
    if framework is None:
        base = suite_fallback_pin("python-unittest", steps)
    else:
        base = replace(
            framework[0],
            pipeline=tuple(steps),
            declared_inputs=("python-unittest",),
        )
    members, complete = _unittest_source_members(root, tests, steps)
    identity = canonical_identity(
        {
            "schema": "literate-ai/python-unittest-source-pin@1",
            "authority": base.identity.uri,
            "tests": members,
            "complete": complete,
        }
    )
    return Pin(
        identity=identity,
        kind=base.kind,
        coordinate=base.coordinate,
        pipeline=tuple(steps),
        declared_inputs=(*base.declared_inputs, "python-test-sources"),
        own_identity=base.identity,
    )


def plan_identity(suite: str, tests: Sequence[str]) -> str:
    encoded = json.dumps([suite, *tests], separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def load_completed(state_path: Path, suite: str, tests: Sequence[str]) -> list[str]:
    try:
        value = json.loads(state_path.read_text(encoding="utf-8"))
    except (FileNotFoundError, OSError, UnicodeError, json.JSONDecodeError):
        return []
    if not isinstance(value, dict) or value.get("v") != SCHEMA_VERSION:
        return []
    if value.get("s") != suite or value.get("p") != plan_identity(suite, tests):
        return []
    completed = value.get("ok")
    if not isinstance(completed, list) or any(
        not isinstance(item, str) for item in completed
    ):
        return []
    prefix = list(tests[: len(completed)])
    return completed if completed == prefix else []


def store_completed(
    state_path: Path,
    suite: str,
    tests: Sequence[str],
    completed: Sequence[str],
) -> None:
    _atomic_write_json(
        state_path,
        {
            "v": SCHEMA_VERSION,
            "s": suite,
            "p": plan_identity(suite, tests),
            "ok": list(completed),
        },
    )


def _load_node_ids(
    state_path: Path, suite: str, tests: Sequence[str]
) -> dict[str, str]:
    try:
        value = json.loads(state_path.read_text(encoding="utf-8"))
    except (FileNotFoundError, OSError, UnicodeError, json.JSONDecodeError):
        return {}
    if (
        not isinstance(value, dict)
        or value.get("v") != SCHEMA_VERSION
        or value.get("s") != suite
        or value.get("p") != plan_identity(suite, tests)
    ):
        return {}
    node_ids = value.get("nodes", {})
    if not isinstance(node_ids, dict):
        return {}
    return {
        key: node_id
        for key, node_id in node_ids.items()
        if isinstance(key, str) and isinstance(node_id, str)
    }


def _store_completed_with_nodes(
    state_path: Path,
    suite: str,
    tests: Sequence[str],
    completed: Sequence[str],
    node_ids: dict[str, str],
) -> None:
    _atomic_write_json(
        state_path,
        {
            "v": SCHEMA_VERSION,
            "s": suite,
            "p": plan_identity(suite, tests),
            "ok": list(completed),
            "nodes": dict(node_ids),
        },
    )


def reset_checkpoint(state_path: Path) -> None:
    """Remove repair progress; refused while a consumer holds the state.

    Retained infrastructure attempt records are not progress and are kept.
    """

    with checkpoint_consumer(state_path):
        state_path.unlink(missing_ok=True)


def run_gates(
    *,
    suite: str,
    gates: Sequence[str],
    state_path: Path,
    runner: GateRunner,
    evidence_run: EvidenceRun | None = None,
    evidence_parent: str | None = None,
    project_root: Path | None = None,
    gate_pins: Mapping[str, Pin] | None = None,
    dispatch: PinDispatchService | None = None,
    required_gates: Sequence[str] = (),
    max_attempts: int = MAX_GATE_ATTEMPTS,
) -> int:
    """Run every gate in order and stop at the first failure.

    A Make recipe can read any file, environment variable, tool or remote state,
    and nothing here enforces or verifies those reads. Gate input coverage is
    therefore unknown (TEST-CACHE-001 row 1), and unknown means execution: there is
    no repair resume and no stored-receipt skip. A pin, whether resolved here or
    supplied by the caller, is a report coordinate, not proof of coverage, so
    ``gate_pins`` and the receipts or trust of ``dispatch`` never skip a gate.

    One consumer holds ``state_path`` for the whole run, and a source change
    observed between the start and the end fails the run (row 6). Only a typed
    :class:`InfrastructureFailure` from the runner is retried, at most
    ``max_attempts`` times in all, and every attempt is retained (row 7).
    """

    if not gates or len(set(gates)) != len(gates):
        raise ValueError("gates must be a non-empty sequence of unique names")
    if len(set(required_gates)) != len(required_gates) or any(
        gate not in gates for gate in required_gates
    ):
        raise ValueError("required gates must be unique members of the selected plan")
    if not 1 <= max_attempts <= MAX_GATE_ATTEMPTS:
        raise ValueError(f"max_attempts must be between 1 and {MAX_GATE_ATTEMPTS}")
    root = project_root or Path.cwd()
    try:
        with checkpoint_consumer(state_path):
            return _run_gates_held(
                suite=suite,
                gates=gates,
                state_path=state_path,
                runner=runner,
                evidence_run=evidence_run,
                evidence_parent=evidence_parent,
                root=root,
                gate_pins=gate_pins,
                max_attempts=max_attempts,
            )
    except CheckpointConsumerBusy as exc:
        print(f"checkpoint: refused; {exc}", file=sys.stderr, flush=True)
        return CONSUMER_BUSY_STATUS


def _gate_attempt(
    *,
    state_path: Path,
    suite: str,
    gate: str,
    pin: Pin,
    attempt: int,
    runner: GateRunner,
    evidence_run: EvidenceRun | None,
    evidence_parent: str | None,
) -> tuple[GateAttempt, int | None, str | None]:
    nonce = new_runner_nonce()
    job = f"{suite}/{gate}"
    started = utc_now()
    node_id = None
    producer = "gate-runner"
    try:
        if evidence_run is None:
            result = runner(gate)
        else:
            path = f"release/gate/{suite}/{gate}"
            context = evidence_run.node(
                path if attempt == 1 else f"{path}/attempt-{attempt}",
                operation="release.gate.checkpoint",
                parent=evidence_parent,
                pins={
                    "gate": gate,
                    "pin": pin.identity.uri,
                    "attempt": attempt,
                    "runner_nonce": nonce,
                    "job": job,
                },
            )
            with context as node:
                node_id = node.node_id
                result = _run_gate(runner, gate, node)
    except InfrastructureFailure as exc:
        return (
            GateAttempt(
                job,
                attempt,
                nonce,
                exc.producer,
                "infrastructure",
                exc.reason,
                started,
                utc_now(),
            ),
            None,
            node_id,
        )
    except Exception as exc:
        # Not infrastructure: retain the attempt as failed, then propagate.
        retain_attempt(
            state_path,
            GateAttempt(
                job,
                attempt,
                nonce,
                producer,
                "failed",
                f"exception:{type(exc).__name__}",
                started,
                utc_now(),
            ),
        )
        raise
    return (
        GateAttempt(
            job,
            attempt,
            nonce,
            producer,
            "passed" if result == 0 else "failed",
            None if result == 0 else f"exit:{result}",
            started,
            utc_now(),
        ),
        result,
        node_id,
    )


def _run_gates_held(
    *,
    suite: str,
    gates: Sequence[str],
    state_path: Path,
    runner: GateRunner,
    evidence_run: EvidenceRun | None,
    evidence_parent: str | None,
    root: Path,
    gate_pins: Mapping[str, Pin] | None,
    max_attempts: int,
) -> int:
    if evidence_run is None:
        evidence_run = attach_run(root)
    catalog = (
        dict(gate_pins)
        if gate_pins is not None
        else _resolve_gate_pins(root, suite, gates)
    )
    missing = [gate for gate in gates if gate not in catalog]
    if missing:
        raise ValueError(f"gate {missing[0]!r} has no pin")
    source_before = source_observation(root)
    markers = CheckpointMarkerStore(state_path, suite)
    # Earlier progress cannot be reused when gate inputs are not covered.
    markers.reset_repair_progress()
    service = PinDispatchService(markers=markers, receipts=MemoryTestedTagStore())
    for gate in gates:
        pin = catalog[gate]
        print(f"checkpoint: run {gate}", flush=True)
        attempt = 1
        while True:
            record, result, node_id = _gate_attempt(
                state_path=state_path,
                suite=suite,
                gate=gate,
                pin=pin,
                attempt=attempt,
                runner=runner,
                evidence_run=evidence_run,
                evidence_parent=evidence_parent,
            )
            retain_attempt(state_path, record)
            if record.outcome != "infrastructure":
                break
            print(
                f"checkpoint: {gate} attempt {attempt} did not start "
                f"({record.producer}: {record.reason}); retained as infrastructure",
                file=sys.stderr,
                flush=True,
            )
            if attempt >= max_attempts:
                print(
                    f"checkpoint: stop; {gate} infrastructure retries exhausted "
                    f"after {attempt} attempt(s); no gate result exists",
                    file=sys.stderr,
                    flush=True,
                )
                return INFRASTRUCTURE_EXHAUSTED_STATUS
            attempt += 1
        if result != 0:
            print(
                f"checkpoint: stop after {gate} failed; gate input coverage is "
                "unknown, so the next run starts at gate one",
                file=sys.stderr,
                flush=True,
            )
            return result
        if attempt > 1:
            print(
                f"checkpoint: {gate} passed on attempt {attempt} after "
                f"{attempt - 1} retained infrastructure failure(s)",
                flush=True,
            )
        # Progress of this run only: the next run resets it before any gate.
        marker = service.record_step(pin, gate)
        if evidence_run is not None and node_id is not None:
            markers.node_ids[gate] = node_id
            markers.save(marker)
    if not _closing_source_check(
        root, source_before, suite, evidence_run, evidence_parent
    ):
        return 1
    markers.reset_repair_progress()
    print("checkpoint: complete; reset to the beginning for the next run", flush=True)
    return 0


def _closing_source_check(
    root: Path,
    before: str,
    suite: str,
    evidence_run: EvidenceRun | None,
    evidence_parent: str | None,
) -> bool:
    """Fail a run whose Git subject changed while it ran (TEST-CACHE-001 row 6)."""

    after = source_observation(root)
    match = source_match(before, after)
    if evidence_run is not None:
        with evidence_run.node(
            f"release/gate/{suite}/closing-source-check",
            operation="release.gate.closing-source-check",
            parent=evidence_parent,
            pins={
                "source_before": before,
                "source_after": after,
                "source_match": match,
            },
        ) as node:
            if match in {"changed-during-run", "unknown"}:
                node.fail(f"closing source check: {match}")
    if match in {"changed-during-run", "unknown"}:
        print(
            f"checkpoint: FAILED; closing source check is {match} "
            f"(before {before}, after {after}), so no result is bound to one "
            "source state",
            file=sys.stderr,
            flush=True,
        )
        return False
    return True


def _suite_selection(
    suite: unittest.TestSuite,
) -> tuple[tuple[unittest.TestCase, ...], tuple[str, ...]]:
    """The runner's exact ordered tests and their unique report keys."""

    tests = tuple(_flatten(suite))
    test_ids = tuple(test.id() for test in tests)
    if not test_ids:
        raise ValueError("test discovery must return at least one test")
    totals = Counter(test_ids)
    occurrences: Counter[str] = Counter()
    test_keys: list[str] = []
    for test_id in test_ids:
        occurrences[test_id] += 1
        test_keys.append(
            test_id if totals[test_id] == 1 else f"{test_id}#{occurrences[test_id]}"
        )
    return tests, tuple(test_keys)


UNITTEST_SELECTION_SCHEMA = "literate-ai/python-unittest-selection@1"


def unittest_selection(
    root: Path,
    *,
    start_directory: str = "tests",
    pattern: str = "test*.py",
) -> dict[str, object]:
    """Discover exactly what the runner would run, before running anything.

    Uses the runner's own discovery, ordering, keys, source members and pin, so a
    later report from the same head, platform and selection must carry this pin and
    exactly these keys. Nothing here executes a test.
    """

    root = root.resolve()
    start = Path(start_directory)
    suite = unittest.defaultTestLoader.discover(
        str(start if start.is_absolute() else root / start),
        pattern=pattern,
        top_level_dir=str(root),
    )
    tests, test_keys = _suite_selection(suite)
    framework = _try_framework_pins(root)
    authority = (
        suite_fallback_pin("python-unittest", test_keys)
        if framework is None
        else replace(
            framework[0],
            pipeline=test_keys,
            declared_inputs=("python-unittest",),
        )
    ).identity
    members, complete = _unittest_source_members(root, tests, test_keys)
    pin = _resolve_unittest_pin(root, test_keys, tests)
    return {
        "schema": UNITTEST_SELECTION_SCHEMA,
        "start_directory": start_directory,
        "pattern": pattern,
        "keys": list(test_keys),
        "authority": authority.uri,
        "members": list(members),
        "complete": complete,
        "pin": pin.identity.uri,
    }


def unittest_selection_pin(
    authority: ContentIdentity,
    members: Sequence[Mapping[str, str]],
    complete: bool,
) -> ContentIdentity:
    """Recompute the runner's source pin from an authority and source members."""

    return canonical_identity(
        {
            "schema": "literate-ai/python-unittest-source-pin@1",
            "authority": authority.uri,
            "tests": [dict(item) for item in members],
            "complete": complete,
        }
    )


def _flatten(suite: unittest.TestSuite) -> Iterable[unittest.TestCase]:
    for test in suite:
        if isinstance(test, unittest.TestSuite):
            yield from _flatten(test)
        else:
            yield test


class _CheckpointResult(unittest.TextTestResult):
    def __init__(
        self,
        *args: object,
        passed: list[str],
        test_keys: dict[int, list[str]],
        case_ids: Mapping[str, str],
        invalidate_keys: Callable[[Sequence[str]], None],
        record: Callable[[str], None],
        record_outcome: Callable[
            [str, TestOutcomeStatus, ContentIdentity | None], None
        ],
        **kwargs: object,
    ) -> None:
        super().__init__(*args, **kwargs)
        self._passed = passed
        self._test_keys = {key: list(values) for key, values in test_keys.items()}
        self._case_ids = case_ids
        self._invalidate_keys = invalidate_keys
        self._active_keys: dict[int, str] = {}
        self._finished_keys: set[str] = set()
        self._failed_keys: set[str] = set()
        self._subtest_skipped: set[int] = set()
        self._record = record
        self._record_outcome = record_outcome

    def startTest(self, test: unittest.TestCase) -> None:  # noqa: N802
        super().startTest(test)
        self._subtest_skipped.discard(id(test))
        keys = self._test_keys.get(id(test), [])
        if keys:
            self._active_keys[id(test)] = keys.pop(0)

    def stopTest(self, test: unittest.TestCase) -> None:  # noqa: N802
        if id(test) in self._subtest_skipped and not any(
            key in self._finished_keys for key in self._keys_for(test)
        ):
            self._record_result(test, TestOutcomeStatus.SKIPPED)
            self._record_known(test)
        super().stopTest(test)

    def _keys_for(self, test: unittest.TestCase) -> list[str]:
        key = self._active_keys.get(id(test))
        if key is not None:
            return [key]
        scope = test.id().partition(" (")[2].removesuffix(")")
        return [
            key
            for key, name in self._case_ids.items()
            if scope and name.startswith(scope + ".")
        ]

    def _record_known(self, test: unittest.TestCase) -> None:
        for key in self._keys_for(test):
            if key not in self._failed_keys:
                self._record(key)

    def addSuccess(self, test: unittest.TestCase) -> None:  # noqa: N802
        super().addSuccess(test)
        self._record_result(test, TestOutcomeStatus.PASSED)
        self._record_known(test)

    def addSkip(self, test: unittest.TestCase, reason: str) -> None:  # noqa: N802
        super().addSkip(test, reason)
        if id(test) not in self._active_keys and test.id().startswith(
            ("tearDownClass (", "tearDownModule (")
        ):
            # A skipped teardown is a fixture diagnostic, not a skipped body.
            return
        parent = getattr(test, "test_case", None)
        if parent is not None:
            self._subtest_skipped.add(id(parent))
        else:
            self._record_result(test, TestOutcomeStatus.SKIPPED)
            self._record_known(test)

    def addExpectedFailure(  # noqa: N802
        self,
        test: unittest.TestCase,
        err: tuple[type[BaseException], BaseException, object],
    ) -> None:
        super().addExpectedFailure(test, err)
        self._record_result(test, TestOutcomeStatus.SKIPPED)
        self._record_known(test)

    def addFailure(  # noqa: N802
        self,
        test: unittest.TestCase,
        err: tuple[type[BaseException], BaseException, object],
    ) -> None:
        super().addFailure(test, err)
        self._record_result(test, TestOutcomeStatus.FAILED, _failure_identity(err))

    def addError(  # noqa: N802
        self,
        test: unittest.TestCase,
        err: tuple[type[BaseException], BaseException, object],
    ) -> None:
        super().addError(test, err)
        self._record_result(test, TestOutcomeStatus.FAILED, _failure_identity(err))

    def addSubTest(self, test, subtest, err) -> None:  # noqa: N802
        super().addSubTest(test, subtest, err)
        if err is not None:
            self._record_result(test, TestOutcomeStatus.FAILED, _failure_identity(err))

    def addUnexpectedSuccess(self, test) -> None:  # noqa: N802
        super().addUnexpectedSuccess(test)
        self._record_result(
            test, TestOutcomeStatus.FAILED, _unexpected_success_identity()
        )

    def _record_result(
        self,
        test: unittest.TestCase,
        status: TestOutcomeStatus,
        failure_identity: ContentIdentity | None = None,
    ) -> None:
        keys = self._keys_for(test)
        if status is TestOutcomeStatus.SKIPPED and id(test) not in self._active_keys:
            keys = [key for key in keys if key not in self._finished_keys]
        if status is TestOutcomeStatus.FAILED and id(test) not in self._active_keys:
            self._invalidate_keys(keys)
            keys = (
                [
                    next(
                        (key for key in keys if key not in self._finished_keys),
                        keys[-1],
                    )
                ]
                if keys
                else []
            )
        for key in keys:
            if status is TestOutcomeStatus.FAILED:
                self._failed_keys.add(key)
            elif key in self._failed_keys:
                continue
            self._record_outcome(key, status, failure_identity)
            self._finished_keys.add(key)


def _unexpected_success_identity() -> ContentIdentity:
    return canonical_identity(
        {
            "schema": "literate-ai/test-failure-fingerprint@1",
            "exception": "unittest.unexpectedSuccess",
            "message": "expected failure unexpectedly succeeded",
        }
    )


def _failure_identity(
    error: tuple[type[BaseException], BaseException, object],
) -> ContentIdentity:
    exception_type, exception, _traceback = error
    return canonical_identity(
        {
            "schema": "literate-ai/test-failure-fingerprint@1",
            "exception": f"{exception_type.__module__}.{exception_type.__qualname__}",
            "message": str(exception)[:4096],
        }
    )


def _write_known_failure_report(
    path: Path | None, report: KnownTestFailureReport
) -> None:
    if path is not None:
        _atomic_write_json(path, report.to_dict())


def _load_reusable_tests(
    state_path: Path,
    suite: str,
    tests: Sequence[str],
    fingerprints: dict[str, str],
) -> list[str]:
    """Legacy fingerprint checkpoints are not reusable; pin-hash markers are."""

    del fingerprints
    markers, _nodes, _order, _annotations, _revalidate, _report = _load_pin_checkpoint(
        state_path, suite
    )
    if len(markers) != 1:
        return []
    completed = next(iter(markers.values())).completed_steps
    available = set(tests)
    return [item for item in tests if item in completed and item in available]


def _store_reusable_tests(
    state_path: Path,
    suite: str,
    tests: Sequence[str],
    fingerprints: dict[str, str],
    completed: Sequence[str],
) -> None:
    del tests, fingerprints
    identity = suite_fallback_pin(suite, completed).identity
    _store_pin_checkpoint(
        state_path,
        suite,
        {identity.uri: PinMarker(identity, tuple(completed))},
        {},
        completed,
    )


def run_unittest_suite(
    suite: unittest.TestSuite,
    *,
    state_path: Path,
    stream: TextIO,
    verbosity: int = 1,
    pin: Pin | None = None,
    dispatch: PinDispatchService | None = None,
    project_root: Path | None = None,
    context_identity: ContentIdentity | None = None,
    release_evidence: bool = False,
    report_path: Path | None = None,
    now: datetime | None = None,
    workers: str | int = 1,
    worker_timeout: float = 3600,
) -> int:
    from literate_ai.parallel_unittests import available_workers

    worker_count = available_workers(workers)
    if not 0 < worker_timeout < float("inf"):
        raise ValueError("worker timeout must be positive and finite")
    state_path = state_path.resolve()
    try:
        with checkpoint_consumer(state_path):
            return _run_unittest_suite_held(
                suite,
                state_path=state_path,
                stream=stream,
                verbosity=verbosity,
                pin=pin,
                project_root=project_root,
                context_identity=context_identity,
                release_evidence=release_evidence,
                report_path=report_path,
                worker_count=worker_count,
                worker_timeout=worker_timeout,
            )
    except CheckpointConsumerBusy as exc:
        print(f"checkpoint: refused; {exc}", file=stream, flush=True)
        return CONSUMER_BUSY_STATUS


def _run_unittest_suite_held(
    suite: unittest.TestSuite,
    *,
    state_path: Path,
    stream: TextIO,
    verbosity: int,
    pin: Pin | None,
    project_root: Path | None,
    context_identity: ContentIdentity | None,
    release_evidence: bool,
    report_path: Path | None,
    worker_count: int,
    worker_timeout: float,
) -> int:
    from literate_ai.parallel_unittests import (
        ParallelSuite,
        requires_native_cargo_custody,
    )

    tests, test_keys_tuple = _suite_selection(suite)
    test_ids = tuple(test.id() for test in tests)
    test_keys: list[str] = list(test_keys_tuple)
    test_key_by_object: dict[int, list[str]] = {}
    for test, key in zip(tests, test_keys, strict=True):
        test_key_by_object.setdefault(id(test), []).append(key)
    root = project_root or Path.cwd()
    source_before = source_observation(root)
    bound = pin if pin is not None else _resolve_unittest_pin(root, test_keys, tests)
    if bound.pipeline != tuple(test_keys):
        bound = replace(bound, pipeline=tuple(test_keys))
    markers = CheckpointMarkerStore(state_path, "python-unittest")
    # Python test code can read any file, environment variable or tool, and
    # nothing here enforces or verifies those reads. Input coverage is therefore
    # unknown (TEST-CACHE-001 row 1), and unknown means execution: earlier
    # progress, stored receipts and known-failure annotations are never reused.
    # A caller-supplied pin is a report coordinate, not proof of coverage.
    markers.reset_repair_progress()
    service = PinDispatchService(markers=markers, receipts=MemoryTestedTagStore())
    outcomes: dict[str, KnownTestFailureOutcome] = {}

    def make_report() -> KnownTestFailureReport:
        ordered_outcomes = tuple(outcomes[key] for key in test_keys if key in outcomes)
        counts = Counter(item.status for item in ordered_outcomes)
        return KnownTestFailureReport(
            suite="python-unittest",
            pin_identity=bound.identity,
            context_identity=context_identity,
            release_evidence=release_evidence,
            summary=KnownTestFailureSummary(
                selected=len(test_keys),
                executed=(
                    counts[TestOutcomeStatus.PASSED] + counts[TestOutcomeStatus.FAILED]
                ),
                passed=counts[TestOutcomeStatus.PASSED],
                failed=counts[TestOutcomeStatus.FAILED],
                known_failed=counts[TestOutcomeStatus.KNOWN_FAILURE],
                skipped=counts[TestOutcomeStatus.SKIPPED],
            ),
            outcomes=ordered_outcomes,
        )

    def record(test_key: str) -> None:
        markers.last_report = make_report()
        service.record_step(bound, test_key)

    def record_outcome(
        test_key: str,
        status: TestOutcomeStatus,
        failure_identity: ContentIdentity | None,
    ) -> None:
        outcomes[test_key] = KnownTestFailureOutcome(
            test_key, status, failure_identity=failure_identity
        )

    def invalidate_keys(invalid_keys: Sequence[str]) -> None:
        invalid = set(invalid_keys)
        for key in invalid:
            if key in outcomes and outcomes[key].status is not TestOutcomeStatus.FAILED:
                outcomes.pop(key)
        marker = markers.load(bound.identity)
        if marker is not None:
            markers.completion_order = [
                key for key in markers.completion_order if key not in invalid
            ]
            markers.last_report = make_report()
            markers.save(
                PinMarker(
                    bound.identity,
                    tuple(key for key in marker.completed_steps if key not in invalid),
                )
            )

    class Result(_CheckpointResult):
        def __init__(self, *args: object, **kwargs: object) -> None:
            super().__init__(
                *args,
                passed=[],
                test_keys=test_key_by_object,
                case_ids=dict(zip(test_keys, test_ids, strict=True)),
                invalidate_keys=invalidate_keys,
                record=record,
                record_outcome=record_outcome,
                **kwargs,
            )

    remaining: unittest.TestSuite = unittest.TestSuite(tests)
    # Native Cargo custody is owned by the module worker launcher alone, so a
    # single-worker selection containing such a module uses that same owner.
    if worker_count > 1 or requires_native_cargo_custody(tests):
        selected = list(zip(tests, test_keys, strict=True))

        def worker_outcome(index: int, event: Mapping[str, object]) -> None:
            key = selected[index][1]
            status = TestOutcomeStatus(str(event["status"]))
            identity = event.get("failure_identity")
            record_outcome(
                key,
                status,
                ContentIdentity.parse_uri(str(identity)) if identity else None,
            )
            if status in {TestOutcomeStatus.PASSED, TestOutcomeStatus.SKIPPED}:
                record(key)

        def invalidate(indices: Sequence[int]) -> None:
            invalidate_keys([selected[index][1] for index in indices])

        remaining = ParallelSuite(
            list(tests),
            root=root,
            directory=state_path.parent / "workers",
            workers=worker_count,
            stream=stream,
            verbosity=verbosity,
            outcome=worker_outcome,
            invalidate=invalidate,
            timeout=worker_timeout,
        )

    result = unittest.TextTestRunner(
        stream=stream,
        verbosity=verbosity,
        failfast=True,
        resultclass=Result,
    ).run(remaining)
    # Retained known-failure debt is never cleared here. A success observed under
    # unknown input coverage may come from a mixed candidate; only the explicit
    # clear operation removes an annotation.
    report = make_report()
    _write_known_failure_report(report_path, report)
    markers.record_report(report)
    if not result.wasSuccessful():
        return 1
    if not _closing_source_check(root, source_before, "python-unittest", None, None):
        return 1
    markers.reset_repair_progress()
    return 0


def discover_and_run_unittests(
    *,
    state_path: Path,
    start_directory: str = "tests",
    pattern: str = "test*.py",
    top_level_directory: Path | None = None,
    stream: TextIO = sys.stderr,
    verbosity: int = 1,
    pin: Pin | None = None,
    dispatch: PinDispatchService | None = None,
    context_identity: ContentIdentity | None = None,
    release_evidence: bool = False,
    report_path: Path | None = None,
    workers: str | int = 1,
    worker_timeout: float = 3600,
) -> int:
    root = top_level_directory or Path.cwd()
    suite = unittest.defaultTestLoader.discover(
        start_directory,
        pattern=pattern,
        top_level_dir=root,
    )
    return run_unittest_suite(
        suite,
        state_path=state_path,
        stream=stream,
        verbosity=verbosity,
        pin=pin,
        dispatch=dispatch,
        project_root=root,
        context_identity=context_identity,
        release_evidence=release_evidence,
        report_path=report_path,
        workers=workers,
        worker_timeout=worker_timeout,
    )


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    python = commands.add_parser("python", help="run checkpointed unittest discovery")
    python.add_argument("--state", type=Path, required=True)
    python.add_argument("--start-directory", default="tests")
    python.add_argument("--pattern", default="test*.py")
    python.add_argument("--verbosity", type=int, default=1)
    python.add_argument(
        "--workers", default=os.environ.get("PYTHON_TEST_WORKERS", "auto")
    )
    python.add_argument("--worker-timeout", type=float, default=3600)
    python.add_argument("--context-identity")
    python.add_argument("--report", type=Path)
    python.add_argument(
        "--release-evidence",
        action="store_true",
        help="run from test one and do not reuse known-failure annotations",
    )
    gates = commands.add_parser("gates", help="run checkpointed Make targets")
    gates.add_argument("--state", type=Path, required=True)
    gates.add_argument("--suite", default="release-check")
    gates.add_argument("--make", default=os.environ.get("MAKE", "make"))
    gates.add_argument("--reset", action="store_true")
    gates.add_argument("--require-gate", action="append", default=[])
    gates.add_argument("gates", nargs="*")
    return parser


def _make_will_execute(environment: Mapping[str, str]) -> bool:
    """Recursive Make invokes recipes even in modes that do not run their gates."""
    for name in ("MAKEFLAGS", "MFLAGS", "GNUMAKEFLAGS"):
        for option in shlex.split(environment.get(name, "")):
            if option == "--" or ("=" in option and not option.startswith("--")):
                break  # Variable assignments are not Make options.
            if option in {
                "--just-print",
                "--dry-run",
                "--recon",
                "--question",
                "--touch",
            }:
                return False
            short = option.lstrip("-")
            if (
                not option.startswith("--")
                and short.isalpha()
                and set(short) & set("nqt")
            ):
                return False
    return True


def main(argv: Sequence[str] | None = None) -> int:
    arguments = _parser().parse_args(argv)
    state_path = arguments.state.resolve()
    if arguments.command == "python":
        try:
            context_identity = (
                None
                if arguments.context_identity is None
                else ContentIdentity.parse_uri(arguments.context_identity)
            )
        except ValueError as exc:
            raise SystemExit("--context-identity must be a sha256 identity") from exc
        return discover_and_run_unittests(
            state_path=state_path,
            start_directory=arguments.start_directory,
            pattern=arguments.pattern,
            verbosity=arguments.verbosity,
            context_identity=context_identity,
            release_evidence=arguments.release_evidence,
            report_path=arguments.report,
            workers=arguments.workers,
            worker_timeout=arguments.worker_timeout,
        )
    if not _make_will_execute(os.environ):
        print(
            "checkpoint: Make preview/query/touch mode; no gates or evidence recorded"
        )
        return 0
    if arguments.reset:
        try:
            reset_checkpoint(state_path)
        except CheckpointConsumerBusy as exc:
            print(f"checkpoint: reset refused; {exc}", file=sys.stderr)
            return CONSUMER_BUSY_STATUS
        print(f"checkpoint: reset {state_path}")
        return 0
    if not arguments.gates:
        raise SystemExit("at least one gate is required unless --reset is used")

    required_gates = tuple(getattr(arguments, "require_gate", ()))
    if len(set(required_gates)) != len(required_gates) or any(
        gate not in arguments.gates for gate in required_gates
    ):
        raise SystemExit("required gates must be unique members of the selected plan")
    project_root = Path.cwd()
    evidence_run = attach_run(project_root)
    owns_evidence_run = evidence_run is None
    if owns_evidence_run:
        evidence_run = open_run(project_root, operation="release.gates")
    if evidence_run is not None:
        report_progress(f"Release evidence root: {evidence_run.root}")

    def run_make(gate: str, *, evidence_node: EvidenceNode | None = None) -> int:
        # The owning producer of infrastructure retry: only a transient failure
        # to spawn the gate process (before any gate work) is infrastructure.
        try:
            if evidence_run is None:
                return subprocess.run(
                    [arguments.make, "--no-print-directory", gate], check=False
                ).returncode
            completed = record_subprocess(
                [arguments.make, "--no-print-directory", gate],
                cwd=project_root,
                run=evidence_run,
                parent=evidence_node.node_id if evidence_node is not None else None,
                path=f"release/gate/{arguments.suite}/{gate}",
                operation="release.gate",
                node=evidence_node,
                tee=True,
            )
        except OSError as exc:
            # subprocess.run raises OSError only from its spawn; the ledger path
            # types its spawn failure, so log or transcript errors never qualify.
            if evidence_run is not None and not isinstance(exc, ProcessSpawnError):
                raise
            failure = spawn_failure(MAKE_GATE_SPAWN_PRODUCER, exc)
            if failure is None:
                raise
            raise failure from exc
        return completed.returncode

    evidence_context = (
        evidence_run.node("release", operation="release.gates")
        if evidence_run is not None
        else None
    )
    state = "failed"
    result = 1
    try:
        if evidence_context is None:
            result = run_gates(
                suite=arguments.suite,
                gates=arguments.gates,
                state_path=state_path,
                runner=run_make,
                project_root=project_root,
                **({"required_gates": required_gates} if required_gates else {}),
            )
        else:
            with evidence_context as node:
                evidence_node = node if isinstance(node, EvidenceNode) else None
                result = run_gates(
                    suite=arguments.suite,
                    gates=arguments.gates,
                    state_path=state_path,
                    runner=run_make,
                    evidence_run=evidence_run,
                    evidence_parent=(
                        evidence_node.node_id if evidence_node is not None else None
                    ),
                    project_root=project_root,
                    **({"required_gates": required_gates} if required_gates else {}),
                )
                if result != 0 and isinstance(evidence_node, EvidenceNode):
                    evidence_node.fail(
                        f"subprocess.exit: release gate exited with status {result}"
                    )
        state = "passed" if result == 0 else "failed"
        return result
    finally:
        if evidence_run is not None and owns_evidence_run:
            evidence_run.close(state)
            # worker-evidence-handoff: the ONE producer call. It acts only when
            # the controller requested a handoff for this reserved worker gate,
            # and never changes the exit status or the gate results.
            from literate_ai.worker_evidence_handoff import produce_for_run

            produce_for_run(
                evidence_run,
                suite=arguments.suite,
                gates=tuple(arguments.gates),
                run_state=state,
            )


if __name__ == "__main__":
    raise SystemExit(main())

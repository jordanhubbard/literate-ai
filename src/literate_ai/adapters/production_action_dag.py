"""Production action-DAG coordinator over ``LifecycleActionDagScheduler``.

Implements ADR 0044 (Action DAG and Shared Cache):
- Composes ``LifecycleActionDagScheduler`` with real worker capability routing,
  bounded concurrency, safe overlap, descendant-only failure isolation, and
  verified shared-cache reuse across ``TEST``, ``COMPILER``, ``PACKAGE``, and
  ``CONTAINER`` namespaces.
- Persists durable per-action recovery journals under ``OBJ_DIR`` and refuses
  recovery whenever worker, catalog, or observation routes change.
- Emits canonical deterministic ``ActionDagQualificationEvidence`` proving
  overlap bounds, cache decisions, failure isolation, recovery behavior, and
  strict per-node receipt boundaries with zero cross-node evidence borrowing.
"""

from __future__ import annotations

import json
import os
import threading
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from literate_ai.adapters.cache.shared_artifacts import (
    SharedArtifactCacheError,
    SharedCacheArtifactManifest,
)
from literate_ai.adapters.production_shared_cache import (
    SharedLifecycleArtifactCache,
    VerifiedArtifactReuseDecision,
    sha256_identity,
)
from literate_ai.application.action_dag_scheduler import (
    ActionDagSchedulingError,
    LifecycleActionDagScheduler,
    LifecycleActionDispatchOutcome,
    LifecycleActionDispatchRequest,
    LifecycleActionDisposition,
    LifecycleActionKind,
    LifecycleActionNode,
    LifecycleActionRecoveryCandidate,
    LifecycleActionScheduleResult,
    LifecycleActionTermination,
    LifecycleActionWorker,
)
from literate_ai.application.action_dispatch_policy import (
    ActionDispatchPolicy,
    ActionResources,
)
from literate_ai.contracts import (
    ContentIdentity,
    ExecutionWorker,
    ExecutionWorkerKind,
    canonical_identity,
    canonical_json_bytes,
)
from literate_ai.contracts.shared_cache import SharedCacheNamespace

ACTION_DAG_RECOVERY_JOURNAL_SCHEMA = "literate-ai/action-dag-recovery-journal@1"
ACTION_NODE_RECEIPT_BOUNDARY_SCHEMA = "literate-ai/action-node-receipt-boundary@1"
PRODUCTION_ACTION_DAG_EVIDENCE_SCHEMA = "literate-ai/production-action-dag-evidence@1"


class ProductionActionDagError(RuntimeError):
    """Fail-closed production action DAG orchestration error."""

    def __init__(self, code: str, message: str) -> None:
        self.code = code
        self.message = message
        super().__init__(f"{code}: {message}")


@dataclass(frozen=True, slots=True)
class ActionNodeReceiptBoundary:
    """Exact per-node execution receipt preventing cross-node evidence borrowing."""

    action_id: str
    action_identity: ContentIdentity
    component_revision: ContentIdentity
    kind: LifecycleActionKind
    payload_identity: ContentIdentity
    worker_id: str
    worker_identity: ContentIdentity
    request_identity: ContentIdentity
    result_identity: ContentIdentity
    cache_source: str
    started_at_ns: int
    finished_at_ns: int

    def to_dict(self) -> dict[str, object]:
        return {
            "schema": ACTION_NODE_RECEIPT_BOUNDARY_SCHEMA,
            "action_id": self.action_id,
            "action_identity": self.action_identity.uri,
            "component_revision": self.component_revision.uri,
            "kind": self.kind.value,
            "payload_identity": self.payload_identity.uri,
            "worker_id": self.worker_id,
            "worker_identity": self.worker_identity.uri,
            "request_identity": self.request_identity.uri,
            "result_identity": self.result_identity.uri,
            "cache_source": self.cache_source,
            "started_at_ns": self.started_at_ns,
            "finished_at_ns": self.finished_at_ns,
        }

    @property
    def identity(self) -> ContentIdentity:
        return canonical_identity(self.to_dict())


@dataclass(frozen=True, slots=True)
class ActionNodeExecutionSpec:
    """Binding between a ``LifecycleActionNode`` and its actuation & cache contract."""

    node: LifecycleActionNode
    execute: Callable[
        [LifecycleActionDispatchRequest, ExecutionWorker, threading.Event], bytes
    ]
    verify_payload: Callable[[bytes], None]
    cache_namespace: SharedCacheNamespace | None = None
    cache_manifest: SharedCacheArtifactManifest | None = None
    required_os: str | None = None
    required_arch: str | None = None


class ActionDagRecoveryStore:
    """Durable recovery journal stored strictly beneath ``OBJ_DIR``."""

    def __init__(self, obj_dir: Path) -> None:
        self.root = obj_dir.resolve() / "action-dag-recovery"
        self.root.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()

    def _journal_path(self, run_key: str) -> Path:
        safe = "".join(ch if ch.isalnum() or ch in "._-" else "_" for ch in run_key)
        return self.root / f"{safe}.json"

    def _read_entries(self, run_key: str) -> dict[str, dict[str, Any]]:
        path = self._journal_path(run_key)
        if not path.is_file():
            return {}
        raw = json.loads(path.read_text(encoding="utf-8"))
        if raw.get("schema") != ACTION_DAG_RECOVERY_JOURNAL_SCHEMA:
            raise ProductionActionDagError(
                "action_dag.recovery_journal_invalid",
                "recovery journal schema is invalid",
            )
        entries = raw.get("entries")
        if not isinstance(entries, dict):
            raise ProductionActionDagError(
                "action_dag.recovery_journal_invalid",
                "recovery journal entries must be a mapping",
            )
        return dict(entries)

    def _write_entries(self, run_key: str, entries: dict[str, dict[str, Any]]) -> None:
        path = self._journal_path(run_key)
        payload = {
            "schema": ACTION_DAG_RECOVERY_JOURNAL_SCHEMA,
            "run_key": run_key,
            "entries": entries,
        }
        tmp = path.with_suffix(".json.tmp")
        tmp.write_bytes(canonical_json_bytes(payload))
        os.replace(tmp, path)

    def record_accepted(
        self,
        run_key: str,
        *,
        node: LifecycleActionNode,
        worker: LifecycleActionWorker,
        request_identity: ContentIdentity,
        result_identity: ContentIdentity,
    ) -> None:
        with self._lock:
            entries = self._read_entries(run_key)
            entries[node.action_id] = {
                "action_id": node.action_id,
                "action_identity": node.identity.uri,
                "worker_id": worker.worker_id,
                "worker_identity": worker.worker_identity.uri,
                "catalog_identity": worker.catalog_identity.uri,
                "observation_identity": worker.observation_identity.uri,
                "request_identity": request_identity.uri,
                "result_identity": result_identity.uri,
            }
            self._write_entries(run_key, entries)

    def load_recovery_candidates(
        self,
        run_key: str,
        *,
        nodes: Mapping[str, LifecycleActionNode],
        workers: Mapping[str, LifecycleActionWorker],
        fail_on_route_change: bool = False,
    ) -> tuple[dict[str, LifecycleActionRecoveryCandidate], tuple[str, ...]]:
        """Load recovery candidates whose node, worker, and route still match."""
        with self._lock:
            entries = self._read_entries(run_key)
        candidates: dict[str, LifecycleActionRecoveryCandidate] = {}
        route_refusals: list[str] = []
        for action_id, entry in sorted(entries.items()):
            node = nodes.get(action_id)
            if node is None:
                continue
            worker_id = str(entry.get("worker_id", ""))
            worker = workers.get(worker_id)
            if (
                node.identity.uri != entry.get("action_identity")
                or worker is None
                or worker.worker_identity.uri != entry.get("worker_identity")
                or worker.catalog_identity.uri != entry.get("catalog_identity")
                or worker.observation_identity.uri != entry.get("observation_identity")
            ):
                route_refusals.append(action_id)
                if fail_on_route_change:
                    raise ProductionActionDagError(
                        "action_dag.recovery_route_changed",
                        f"recovery refused for action {action_id!r}: worker or route identity changed",
                    )
                continue
            candidates[action_id] = LifecycleActionRecoveryCandidate(
                request_identity=ContentIdentity.parse_uri(entry["request_identity"]),
                worker_identity=worker.worker_identity,
                result_identity=ContentIdentity.parse_uri(entry["result_identity"]),
            )
        return candidates, tuple(route_refusals)


@dataclass(frozen=True, slots=True)
class ActionDagQualificationEvidence:
    """Deterministic production DAG scheduling & shared-cache qualification report."""

    schedule_identity: ContentIdentity
    node_dispositions: dict[str, str]
    receipt_boundaries: tuple[ActionNodeReceiptBoundary, ...]
    cache_decisions: tuple[VerifiedArtifactReuseDecision, ...]
    max_parallelism: int
    max_observed_concurrency: int
    per_worker_max_concurrency: dict[str, int]
    overlapping_pairs: tuple[tuple[str, str], ...]
    failed_actions: tuple[str, ...]
    blocked_descendants: tuple[str, ...]
    unaffected_accepted_siblings: tuple[str, ...]
    recovered_actions: tuple[str, ...]
    route_changed_refusals: tuple[str, ...]
    reexecuted_actions: tuple[str, ...]

    def verify_no_cross_node_borrowing(
        self, nodes: Mapping[str, LifecycleActionNode]
    ) -> None:
        """Prove every accepted node binds its own unique request/result receipt."""
        seen_requests: set[str] = set()
        seen_results: set[str] = set()
        for receipt in self.receipt_boundaries:
            node = nodes.get(receipt.action_id)
            if node is None:
                raise ProductionActionDagError(
                    "action_dag.evidence_borrowing",
                    f"receipt references unknown action {receipt.action_id!r}",
                )
            if (
                receipt.action_identity != node.identity
                or receipt.component_revision != node.component_revision
                or receipt.kind != node.kind
                or receipt.payload_identity != node.payload_identity
            ):
                raise ProductionActionDagError(
                    "action_dag.evidence_borrowing",
                    f"receipt for {receipt.action_id!r} borrows another node's identity",
                )
            if receipt.request_identity.uri in seen_requests:
                raise ProductionActionDagError(
                    "action_dag.evidence_borrowing",
                    f"duplicate request_identity across nodes for {receipt.action_id!r}",
                )
            if receipt.result_identity.uri in seen_results:
                raise ProductionActionDagError(
                    "action_dag.evidence_borrowing",
                    f"duplicate result_identity borrowed across nodes for {receipt.action_id!r}",
                )
            seen_requests.add(receipt.request_identity.uri)
            seen_results.add(receipt.result_identity.uri)

    def to_dict(self) -> dict[str, object]:
        return {
            "schema": PRODUCTION_ACTION_DAG_EVIDENCE_SCHEMA,
            "schedule_identity": self.schedule_identity.uri,
            "node_dispositions": dict(sorted(self.node_dispositions.items())),
            "receipt_boundaries": [item.to_dict() for item in self.receipt_boundaries],
            "cache_decisions": [item.to_dict() for item in self.cache_decisions],
            "overlap_evidence": {
                "max_parallelism": self.max_parallelism,
                "max_observed_concurrency": self.max_observed_concurrency,
                "per_worker_max_concurrency": dict(
                    sorted(self.per_worker_max_concurrency.items())
                ),
                "overlapping_pairs": [list(pair) for pair in self.overlapping_pairs],
            },
            "failure_isolation_evidence": {
                "failed_actions": list(self.failed_actions),
                "blocked_descendants": list(self.blocked_descendants),
                "unaffected_accepted_siblings": list(self.unaffected_accepted_siblings),
            },
            "recovery_evidence": {
                "recovered_actions": list(self.recovered_actions),
                "route_changed_refusals": list(self.route_changed_refusals),
                "reexecuted_actions": list(self.reexecuted_actions),
            },
        }

    @property
    def identity(self) -> ContentIdentity:
        return canonical_identity(self.to_dict())


class ProductionLifecycleActionDispatcher:
    """Real multi-worker dispatcher implementing ``LifecycleActionDispatcher``."""

    def __init__(
        self,
        *,
        specs: Mapping[str, ActionNodeExecutionSpec],
        execution_workers: Mapping[str, ExecutionWorker],
        shared_cache: SharedLifecycleArtifactCache | None = None,
        recovery_store: ActionDagRecoveryStore | None = None,
        run_key: str | None = None,
    ) -> None:
        self.specs = dict(specs)
        self.execution_workers = dict(execution_workers)
        self.shared_cache = shared_cache
        self.recovery_store = recovery_store
        self.run_key = run_key
        self._lock = threading.Lock()
        self._active_total = 0
        self._max_total = 0
        self._active_per_worker: dict[str, int] = {}
        self._max_per_worker: dict[str, int] = {}
        self._cancel_events: dict[str, threading.Event] = {}
        self._receipts: dict[str, ActionNodeReceiptBoundary] = {}
        self._reexecuted: list[str] = []
        self._cache_decisions: list[VerifiedArtifactReuseDecision] = []

    @property
    def max_observed_concurrency(self) -> int:
        with self._lock:
            return self._max_total

    @property
    def per_worker_max_concurrency(self) -> dict[str, int]:
        with self._lock:
            return dict(self._max_per_worker)

    @property
    def receipts(self) -> tuple[ActionNodeReceiptBoundary, ...]:
        with self._lock:
            return tuple(
                self._receipts[key] for key in sorted(self._receipts)
            )

    @property
    def cache_decisions(self) -> tuple[VerifiedArtifactReuseDecision, ...]:
        with self._lock:
            return tuple(self._cache_decisions)

    @property
    def reexecuted_actions(self) -> tuple[str, ...]:
        with self._lock:
            return tuple(sorted(self._reexecuted))

    def cancel(self, request: LifecycleActionDispatchRequest) -> None:
        with self._lock:
            event = self._cancel_events.get(request.identity.uri)
            if event is not None:
                event.set()

    def dispatch(
        self, request: LifecycleActionDispatchRequest
    ) -> LifecycleActionDispatchOutcome:
        node = request.action
        spec = self.specs[node.action_id]
        worker_spec = self.execution_workers[request.worker.worker_id]
        cancel_event = threading.Event()
        started_ns = time.monotonic_ns()

        with self._lock:
            self._cancel_events[request.identity.uri] = cancel_event
            self._active_total += 1
            if self._active_total > self._max_total:
                self._max_total = self._active_total
            w_active = self._active_per_worker.get(request.worker.worker_id, 0) + 1
            self._active_per_worker[request.worker.worker_id] = w_active
            if w_active > self._max_per_worker.get(request.worker.worker_id, 0):
                self._max_per_worker[request.worker.worker_id] = w_active

        try:
            cache_source = "executed"
            payload: bytes | None = None
            if self.shared_cache is not None and spec.cache_manifest is not None:
                try:
                    payload, decision = self.shared_cache.lookup_and_verify(
                        spec.cache_manifest,
                        verifier=spec.verify_payload,
                        raise_on_corruption=True,
                    )
                except SharedArtifactCacheError as exc:
                    with self._lock:
                        self._cache_decisions.append(
                            VerifiedArtifactReuseDecision(
                                namespace=spec.cache_manifest.namespace,
                                manifest_identity=spec.cache_manifest.identity,
                                key_identity=spec.cache_manifest.key_identity,
                                source="rejected",
                                verified=False,
                                reused=False,
                                refusal_code=exc.code,
                            )
                        )
                    return LifecycleActionDispatchOutcome(
                        request_identity=request.identity,
                        result_identity=None,
                        failure_code=exc.code,
                        termination=LifecycleActionTermination(
                            request_identity=request.identity,
                            worker_identity=request.worker.worker_identity,
                            evidence_identity=canonical_identity(
                                {
                                    "schema": "literate-ai/action-terminal-failure@1",
                                    "request_identity": request.identity.uri,
                                    "code": exc.code,
                                }
                            ),
                            kind="owned-terminal",
                            exit_status=1,
                        ),
                    )
                with self._lock:
                    self._cache_decisions.append(decision)
                if payload is not None and decision.reused:
                    cache_source = decision.source

            if payload is None:
                try:
                    payload = spec.execute(request, worker_spec, cancel_event)
                    spec.verify_payload(payload)
                except ProductionActionDagError as exc:
                    return LifecycleActionDispatchOutcome(
                        request_identity=request.identity,
                        result_identity=None,
                        failure_code=exc.code,
                        termination=LifecycleActionTermination(
                            request_identity=request.identity,
                            worker_identity=request.worker.worker_identity,
                            evidence_identity=canonical_identity(
                                {
                                    "schema": "literate-ai/action-terminal-failure@1",
                                    "request_identity": request.identity.uri,
                                    "code": exc.code,
                                }
                            ),
                            kind="owned-terminal",
                            exit_status=1,
                        ),
                    )
                except Exception:
                    failure_code = f"action.{node.kind.value}_failed"
                    return LifecycleActionDispatchOutcome(
                        request_identity=request.identity,
                        result_identity=None,
                        failure_code=failure_code,
                        termination=LifecycleActionTermination(
                            request_identity=request.identity,
                            worker_identity=request.worker.worker_identity,
                            evidence_identity=canonical_identity(
                                {
                                    "schema": "literate-ai/action-terminal-failure@1",
                                    "request_identity": request.identity.uri,
                                    "code": failure_code,
                                }
                            ),
                            kind="owned-terminal",
                            exit_status=1,
                        ),
                    )
                if self.shared_cache is not None and spec.cache_manifest is not None:
                    self.shared_cache.publish_verified(
                        spec.cache_manifest,
                        payload,
                        verifier=spec.verify_payload,
                    )
                with self._lock:
                    self._reexecuted.append(node.action_id)

            finished_ns = time.monotonic_ns()
            # Bind the result identity strictly to THIS action + component + request + payload.
            result_identity = canonical_identity(
                {
                    "schema": "literate-ai/action-node-verified-result@1",
                    "action_id": node.action_id,
                    "action_identity": node.identity.uri,
                    "component_revision": node.component_revision.uri,
                    "kind": node.kind.value,
                    "request_identity": request.identity.uri,
                    "worker_identity": request.worker.worker_identity.uri,
                    "payload_sha256": sha256_identity(payload).uri,
                    "cache_source": cache_source,
                }
            )
            receipt = ActionNodeReceiptBoundary(
                action_id=node.action_id,
                action_identity=node.identity,
                component_revision=node.component_revision,
                kind=node.kind,
                payload_identity=node.payload_identity,
                worker_id=request.worker.worker_id,
                worker_identity=request.worker.worker_identity,
                request_identity=request.identity,
                result_identity=result_identity,
                cache_source=cache_source,
                started_at_ns=started_ns,
                finished_at_ns=finished_ns,
            )
            with self._lock:
                self._receipts[node.action_id] = receipt
            if self.recovery_store is not None and self.run_key is not None:
                self.recovery_store.record_accepted(
                    self.run_key,
                    node=node,
                    worker=request.worker,
                    request_identity=request.identity,
                    result_identity=result_identity,
                )
            return LifecycleActionDispatchOutcome(
                request_identity=request.identity,
                result_identity=result_identity,
            )
        finally:
            with self._lock:
                self._active_total -= 1
                self._active_per_worker[request.worker.worker_id] = max(
                    0, self._active_per_worker.get(request.worker.worker_id, 1) - 1
                )
                self._cancel_events.pop(request.identity.uri, None)


def eligible_worker_ids_for_spec(
    spec: ActionNodeExecutionSpec,
    workers: Sequence[ExecutionWorker],
) -> tuple[str, ...]:
    """Filter workers by declared OS and architecture compatibility."""
    eligible: list[str] = []
    for worker in workers:
        if (
            spec.required_os is not None
            and worker.requirements.os_family is not None
            and worker.requirements.os_family.casefold() != spec.required_os.casefold()
        ):
            continue
        if (
            spec.required_arch is not None
            and worker.requirements.cpu_architecture is not None
            and worker.requirements.cpu_architecture.casefold()
            != spec.required_arch.casefold()
        ):
            continue
        eligible.append(worker.worker_id)
    if not eligible:
        raise ProductionActionDagError(
            "action_dag.no_eligible_worker",
            f"no worker is eligible for action {spec.node.action_id!r}",
        )
    return tuple(sorted(set(eligible)))


def _compute_overlapping_pairs(
    receipts: Sequence[ActionNodeReceiptBoundary],
) -> tuple[tuple[str, str], ...]:
    ordered = sorted(receipts, key=lambda item: item.action_id)
    pairs: list[tuple[str, str]] = []
    for idx, first in enumerate(ordered):
        for second in ordered[idx + 1 :]:
            if (
                first.started_at_ns < second.finished_at_ns
                and second.started_at_ns < first.finished_at_ns
            ):
                pairs.append((first.action_id, second.action_id))
    return tuple(pairs)


class ProductionActionDagCoordinator:
    """High-level coordinator composing ``LifecycleActionDagScheduler`` in production."""

    def __init__(
        self,
        *,
        obj_dir: Path,
        workers: Sequence[ExecutionWorker],
        catalog_identity: ContentIdentity,
        observation_identity: ContentIdentity,
        shared_cache: SharedLifecycleArtifactCache | None = None,
    ) -> None:
        self.obj_dir = obj_dir.resolve()
        self.execution_workers = {item.worker_id: item for item in workers}
        self.catalog_identity = catalog_identity
        self.observation_identity = observation_identity
        self.shared_cache = shared_cache
        self.recovery_store = ActionDagRecoveryStore(self.obj_dir)
        self.scheduler = LifecycleActionDagScheduler()

    def _scheduler_workers(self) -> tuple[LifecycleActionWorker, ...]:
        return tuple(
            LifecycleActionWorker(
                worker_id=worker.worker_id,
                worker_identity=worker.identity,
                catalog_identity=self.catalog_identity,
                observation_identity=self.observation_identity,
                slots=worker.slots,
            )
            for worker in sorted(
                self.execution_workers.values(), key=lambda item: item.worker_id
            )
        )

    def execute(
        self,
        specs: Sequence[ActionNodeExecutionSpec],
        *,
        run_key: str,
        deadline_identity: ContentIdentity,
        max_parallelism: int | None = None,
        action_policies: Mapping[str, ActionDispatchPolicy] | None = None,
        worker_resources: Mapping[str, ActionResources] | None = None,
        enable_recovery: bool = True,
        fail_on_route_change: bool = False,
    ) -> tuple[LifecycleActionScheduleResult, ActionDagQualificationEvidence]:
        """Run the action DAG and return both scheduler result and qualification evidence."""
        scheduler_workers = self._scheduler_workers()
        worker_map = {item.worker_id: item for item in scheduler_workers}
        node_map = {spec.node.action_id: spec.node for spec in specs}
        spec_map = {spec.node.action_id: spec for spec in specs}

        recovery_candidates: dict[str, LifecycleActionRecoveryCandidate] = {}
        route_refusals: tuple[str, ...] = ()
        if enable_recovery:
            recovery_candidates, route_refusals = (
                self.recovery_store.load_recovery_candidates(
                    run_key,
                    nodes=node_map,
                    workers=worker_map,
                    fail_on_route_change=fail_on_route_change,
                )
            )

        dispatcher = ProductionLifecycleActionDispatcher(
            specs=spec_map,
            execution_workers=self.execution_workers,
            shared_cache=self.shared_cache,
            recovery_store=self.recovery_store if enable_recovery else None,
            run_key=run_key if enable_recovery else None,
        )

        schedule_result = self.scheduler.run(
            tuple(spec.node for spec in specs),
            scheduler_workers,
            dispatcher,
            deadline_identity=deadline_identity,
            max_parallelism=max_parallelism,
            recovery=recovery_candidates or None,
            action_policies=action_policies,
            worker_resources=worker_resources,
        )

        dispositions = {
            res.action_id: res.disposition.value for res in schedule_result.results
        }
        failed = tuple(
            sorted(
                res.action_id
                for res in schedule_result.results
                if res.disposition is LifecycleActionDisposition.FAILED
            )
        )
        blocked = tuple(
            sorted(
                res.action_id
                for res in schedule_result.results
                if res.disposition
                in {
                    LifecycleActionDisposition.BLOCKED,
                    LifecycleActionDisposition.CANCELLED,
                }
            )
        )
        recovered = tuple(
            sorted(
                res.action_id
                for res in schedule_result.results
                if res.disposition is LifecycleActionDisposition.RECOVERED
            )
        )
        accepted_siblings = tuple(
            sorted(
                res.action_id
                for res in schedule_result.results
                if res.disposition
                in {
                    LifecycleActionDisposition.ACCEPTED,
                    LifecycleActionDisposition.RECOVERED,
                }
            )
        )

        total_slots = sum(item.slots for item in scheduler_workers)
        effective_parallelism = (
            total_slots
            if max_parallelism is None
            else min(max_parallelism, total_slots)
        )
        receipts = dispatcher.receipts
        evidence = ActionDagQualificationEvidence(
            schedule_identity=schedule_result.schedule_identity,
            node_dispositions=dispositions,
            receipt_boundaries=receipts,
            cache_decisions=dispatcher.cache_decisions,
            max_parallelism=effective_parallelism,
            max_observed_concurrency=dispatcher.max_observed_concurrency,
            per_worker_max_concurrency=dispatcher.per_worker_max_concurrency,
            overlapping_pairs=_compute_overlapping_pairs(receipts),
            failed_actions=failed,
            blocked_descendants=blocked,
            unaffected_accepted_siblings=accepted_siblings,
            recovered_actions=recovered,
            route_changed_refusals=route_refusals,
            reexecuted_actions=dispatcher.reexecuted_actions,
        )
        evidence.verify_no_cross_node_borrowing(node_map)
        return schedule_result, evidence


__all__ = [
    "ACTION_DAG_RECOVERY_JOURNAL_SCHEMA",
    "ACTION_NODE_RECEIPT_BOUNDARY_SCHEMA",
    "ActionDagQualificationEvidence",
    "ActionDagRecoveryStore",
    "ActionNodeExecutionSpec",
    "ActionNodeReceiptBoundary",
    "PRODUCTION_ACTION_DAG_EVIDENCE_SCHEMA",
    "ProductionActionDagCoordinator",
    "ProductionActionDagError",
    "ProductionLifecycleActionDispatcher",
    "eligible_worker_ids_for_spec",
]

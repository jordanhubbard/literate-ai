"""E2E qualification of Issue #4 / ADR 0044 production action DAG & LAN caches."""

from __future__ import annotations

import json
import tempfile
import threading
import unittest
from dataclasses import replace
from pathlib import Path

from literate_ai.adapters.cache.http_reference import ReferenceSharedCacheServer
from literate_ai.adapters.cache.shared_artifacts import (
    SharedArtifactCacheError,
    SharedCacheArtifactManifest,
)
from literate_ai.adapters.production_action_dag import (
    ActionNodeExecutionSpec,
    ProductionActionDagCoordinator,
    ProductionActionDagError,
    eligible_worker_ids_for_spec,
)
from literate_ai.adapters.production_shared_cache import (
    LanToolCacheServer,
    SharedLifecycleArtifactCache,
    qualify_bazel_and_sccache_lan_reuse,
    sha256_identity,
)
from literate_ai.adapters.standard_rebuild import execute_production_action_dag
from literate_ai.application.action_dag_scheduler import (
    LifecycleActionKind,
    LifecycleActionNode,
)
from literate_ai.contracts import (
    ExecutionRequirements,
    ExecutionWorker,
    ExecutionWorkerKind,
    canonical_identity,
)
from literate_ai.contracts.shared_cache import (
    SharedCacheAccessMode,
    SharedCacheConfiguration,
    SharedCacheNamespace,
    SharedCacheNamespacePolicy,
    SharedCacheScope,
)

READER_TOKEN = "reader-token-0123456789abcdef"
WRITER_TOKEN = "writer-token-fedcba9876543210"


def _make_worker(
    worker_id: str, *, slots: int = 2, os_family: str = "linux"
) -> ExecutionWorker:
    return ExecutionWorker(
        worker_id=worker_id,
        kind=ExecutionWorkerKind.COMMAND,
        command=("/bin/true",),
        slots=slots,
        requirements=ExecutionRequirements(
            os_family=os_family, cpu_architecture="x86_64"
        ),
    )


def _shared_cache_config(endpoint: str | None) -> SharedCacheConfiguration:
    return SharedCacheConfiguration(
        scope=SharedCacheScope.TEAM,
        namespace="litai-cluster4-qual",
        local_root_reference="local-cache",
        policies=(
            SharedCacheNamespacePolicy(
                SharedCacheNamespace.BAZEL, SharedCacheAccessMode.READ_WRITE
            ),
            SharedCacheNamespacePolicy(
                SharedCacheNamespace.COMPILER, SharedCacheAccessMode.READ_WRITE
            ),
            SharedCacheNamespacePolicy(
                SharedCacheNamespace.CONTAINER, SharedCacheAccessMode.READ_WRITE
            ),
            SharedCacheNamespacePolicy(
                SharedCacheNamespace.PACKAGE, SharedCacheAccessMode.READ_WRITE
            ),
            SharedCacheNamespacePolicy(
                SharedCacheNamespace.TEST, SharedCacheAccessMode.READ_WRITE
            ),
        ),
        maximum_bytes=64 * 1024 * 1024,
        retention_seconds=3600,
        endpoint=endpoint,
        tls_required=False,
        credential_reference="team-cache-token" if endpoint is not None else None,
    )


def _manifest(
    config: SharedCacheConfiguration,
    namespace: SharedCacheNamespace,
    key_label: str,
    payload: bytes,
) -> SharedCacheArtifactManifest:
    product_fields = {}
    if namespace in {SharedCacheNamespace.PACKAGE, SharedCacheNamespace.CONTAINER}:
        product_fields = {
            "target_identity": canonical_identity({"target": "linux-x86_64"}),
            "abi_identity": canonical_identity({"abi": "gnu-linux-x86_64"}),
            "sbom_identity": canonical_identity({"sbom": key_label}),
        }
    return SharedCacheArtifactManifest(
        namespace=namespace,
        cache_configuration_identity=config.storage_identity,
        key_identity=canonical_identity({"key": key_label, "ns": namespace.value}),
        payload_identity=sha256_identity(payload),
        size_bytes=len(payload),
        mode=0o644,
        media_type="application/json",
        authority_identities=(canonical_identity({"authority": key_label}),),
        provider_identity=canonical_identity({"provider": "cluster4"}),
        **product_fields,
    )


class ProductionActionDagAndSharedCacheTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="litai-dag-cache-test-")
        self.root = Path(self._tmp.name).resolve()
        self.catalog_id = canonical_identity({"catalog": "dag-v1"})
        self.observation_id = canonical_identity({"obs": "dag-v1"})
        self.deadline_id = canonical_identity({"deadline": "2026-12-12T06:00:00Z"})

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_multi_worker_dag_safe_overlap_bounded_concurrency_and_no_borrowing(
        self,
    ) -> None:
        worker_a = _make_worker("worker-a", slots=2)
        worker_b = _make_worker("worker-b", slots=2)
        workers = (worker_a, worker_b)
        eligible = ("worker-a", "worker-b")

        barrier = threading.Barrier(2, timeout=5.0)
        comp_a = canonical_identity({"component": "alpha"})
        comp_b = canonical_identity({"component": "beta"})
        comp_root = canonical_identity({"component": "root"})

        def make_payload(name: str) -> bytes:
            return json.dumps(
                {"action": name, "verified": True}, sort_keys=True
            ).encode()

        def verify_json(expected_name: str):
            def _verify(data: bytes) -> None:
                parsed = json.loads(data.decode("utf-8"))
                if parsed.get("action") != expected_name or not parsed.get("verified"):
                    raise ValueError("payload verification mismatch")

            return _verify

        def run_parallel(name: str):
            def _exec(_req, _worker, _cancel) -> bytes:
                barrier.wait()
                return make_payload(name)

            return _exec

        def run_serial(name: str):
            def _exec(_req, _worker, _cancel) -> bytes:
                return make_payload(name)

            return _exec

        nodes = [
            ActionNodeExecutionSpec(
                node=LifecycleActionNode(
                    action_id="build-alpha",
                    component_revision=comp_a,
                    kind=LifecycleActionKind.BUILD,
                    payload_identity=canonical_identity({"payload": "build-alpha"}),
                    predecessor_ids=(),
                    eligible_worker_ids=eligible,
                ),
                execute=run_parallel("build-alpha"),
                verify_payload=verify_json("build-alpha"),
            ),
            ActionNodeExecutionSpec(
                node=LifecycleActionNode(
                    action_id="build-beta",
                    component_revision=comp_b,
                    kind=LifecycleActionKind.BUILD,
                    payload_identity=canonical_identity({"payload": "build-beta"}),
                    predecessor_ids=(),
                    eligible_worker_ids=eligible,
                ),
                execute=run_parallel("build-beta"),
                verify_payload=verify_json("build-beta"),
            ),
            ActionNodeExecutionSpec(
                node=LifecycleActionNode(
                    action_id="test-alpha",
                    component_revision=comp_a,
                    kind=LifecycleActionKind.TEST,
                    payload_identity=canonical_identity({"payload": "test-alpha"}),
                    predecessor_ids=("build-alpha",),
                    eligible_worker_ids=eligible,
                ),
                execute=run_serial("test-alpha"),
                verify_payload=verify_json("test-alpha"),
            ),
            ActionNodeExecutionSpec(
                node=LifecycleActionNode(
                    action_id="package-root",
                    component_revision=comp_root,
                    kind=LifecycleActionKind.PACKAGE,
                    payload_identity=canonical_identity({"payload": "package-root"}),
                    predecessor_ids=("build-beta", "test-alpha"),
                    eligible_worker_ids=eligible,
                ),
                execute=run_serial("package-root"),
                verify_payload=verify_json("package-root"),
            ),
        ]

        # Test standard_rebuild entrypoint directly
        _schedule, evidence = execute_production_action_dag(
            nodes,
            obj_dir=self.root / "obj-overlap",
            workers=workers,
            catalog_identity=self.catalog_id,
            observation_identity=self.observation_id,
            run_key="overlap-run",
            deadline_identity=self.deadline_id,
            max_parallelism=2,
        )

        self.assertEqual(evidence.max_parallelism, 2)
        self.assertEqual(evidence.max_observed_concurrency, 2)
        for worker_id, observed in evidence.per_worker_max_concurrency.items():
            self.assertLessEqual(observed, 2, f"slot bound violated on {worker_id}")
        self.assertIn(("build-alpha", "build-beta"), evidence.overlapping_pairs)
        self.assertEqual(
            evidence.node_dispositions,
            {
                "build-alpha": "accepted",
                "build-beta": "accepted",
                "package-root": "accepted",
                "test-alpha": "accepted",
            },
        )

        # Prove cross-node evidence borrowing is caught and refused.
        node_map = {spec.node.action_id: spec.node for spec in nodes}
        evidence.verify_no_cross_node_borrowing(node_map)
        borrowed = replace(
            evidence,
            receipt_boundaries=(
                evidence.receipt_boundaries[0],
                replace(
                    evidence.receipt_boundaries[1],
                    result_identity=evidence.receipt_boundaries[0].result_identity,
                ),
            ),
        )
        with self.assertRaises(ProductionActionDagError) as ctx:
            borrowed.verify_no_cross_node_borrowing(node_map)
        self.assertEqual(ctx.exception.code, "action_dag.evidence_borrowing")

        # Verify OS capability filtering rejects incompatible workers cleanly.
        macos_spec = replace(nodes[0], required_os="macos")
        with self.assertRaises(ProductionActionDagError) as ctx:
            eligible_worker_ids_for_spec(macos_spec, workers)
        self.assertEqual(ctx.exception.code, "action_dag.no_eligible_worker")

    def test_descendant_only_failure_isolation(self) -> None:
        workers = (_make_worker("worker-a", slots=2), _make_worker("worker-b", slots=2))
        eligible = ("worker-a", "worker-b")
        comp_bad = canonical_identity({"component": "bad"})
        comp_good = canonical_identity({"component": "good"})

        def ok_exec(name: str):
            return lambda _req, _w, _c: name.encode("utf-8")

        def fail_exec(_req, _w, _c) -> bytes:
            raise ProductionActionDagError("action.build_failed", "intentional failure")

        specs = [
            ActionNodeExecutionSpec(
                node=LifecycleActionNode(
                    action_id="bad-build",
                    component_revision=comp_bad,
                    kind=LifecycleActionKind.BUILD,
                    payload_identity=canonical_identity({"p": "bad-build"}),
                    predecessor_ids=(),
                    eligible_worker_ids=eligible,
                ),
                execute=fail_exec,
                verify_payload=lambda _b: None,
            ),
            ActionNodeExecutionSpec(
                node=LifecycleActionNode(
                    action_id="bad-test",
                    component_revision=comp_bad,
                    kind=LifecycleActionKind.TEST,
                    payload_identity=canonical_identity({"p": "bad-test"}),
                    predecessor_ids=("bad-build",),
                    eligible_worker_ids=eligible,
                ),
                execute=ok_exec("bad-test"),
                verify_payload=lambda _b: None,
            ),
            ActionNodeExecutionSpec(
                node=LifecycleActionNode(
                    action_id="bad-package",
                    component_revision=comp_bad,
                    kind=LifecycleActionKind.PACKAGE,
                    payload_identity=canonical_identity({"p": "bad-package"}),
                    predecessor_ids=("bad-test",),
                    eligible_worker_ids=eligible,
                ),
                execute=ok_exec("bad-package"),
                verify_payload=lambda _b: None,
            ),
            ActionNodeExecutionSpec(
                node=LifecycleActionNode(
                    action_id="good-build",
                    component_revision=comp_good,
                    kind=LifecycleActionKind.BUILD,
                    payload_identity=canonical_identity({"p": "good-build"}),
                    predecessor_ids=(),
                    eligible_worker_ids=eligible,
                ),
                execute=ok_exec("good-build"),
                verify_payload=lambda _b: None,
            ),
            ActionNodeExecutionSpec(
                node=LifecycleActionNode(
                    action_id="good-test",
                    component_revision=comp_good,
                    kind=LifecycleActionKind.TEST,
                    payload_identity=canonical_identity({"p": "good-test"}),
                    predecessor_ids=("good-build",),
                    eligible_worker_ids=eligible,
                ),
                execute=ok_exec("good-test"),
                verify_payload=lambda _b: None,
            ),
        ]

        coordinator = ProductionActionDagCoordinator(
            obj_dir=self.root / "obj-isolation",
            workers=workers,
            catalog_identity=self.catalog_id,
            observation_identity=self.observation_id,
        )
        _sched, evidence = coordinator.execute(
            specs,
            run_key="isolation-run",
            deadline_identity=self.deadline_id,
            max_parallelism=2,
        )

        self.assertEqual(evidence.failed_actions, ("bad-build",))
        self.assertEqual(evidence.blocked_descendants, ("bad-package", "bad-test"))
        self.assertEqual(
            evidence.unaffected_accepted_siblings, ("good-build", "good-test")
        )

    def test_restart_recovery_and_route_change_refusal(self) -> None:
        workers = (_make_worker("worker-a", slots=2),)
        eligible = ("worker-a",)
        comp = canonical_identity({"component": "recoverable"})
        obj_dir = self.root / "obj-recovery"
        fail_step3 = [True]
        executions: list[str] = []

        def make_specs() -> list[ActionNodeExecutionSpec]:
            def run(name: str):
                def _exec(_req, _w, _c) -> bytes:
                    executions.append(name)
                    if name == "step-3" and fail_step3[0]:
                        raise ProductionActionDagError(
                            "action.test_failed", "transient"
                        )
                    return f"ok:{name}".encode()

                return _exec

            return [
                ActionNodeExecutionSpec(
                    node=LifecycleActionNode(
                        action_id="step-1",
                        component_revision=comp,
                        kind=LifecycleActionKind.BUILD,
                        payload_identity=canonical_identity({"p": "step-1"}),
                        predecessor_ids=(),
                        eligible_worker_ids=eligible,
                    ),
                    execute=run("step-1"),
                    verify_payload=lambda _b: None,
                ),
                ActionNodeExecutionSpec(
                    node=LifecycleActionNode(
                        action_id="step-2",
                        component_revision=comp,
                        kind=LifecycleActionKind.BUILD,
                        payload_identity=canonical_identity({"p": "step-2"}),
                        predecessor_ids=("step-1",),
                        eligible_worker_ids=eligible,
                    ),
                    execute=run("step-2"),
                    verify_payload=lambda _b: None,
                ),
                ActionNodeExecutionSpec(
                    node=LifecycleActionNode(
                        action_id="step-3",
                        component_revision=comp,
                        kind=LifecycleActionKind.TEST,
                        payload_identity=canonical_identity({"p": "step-3"}),
                        predecessor_ids=("step-2",),
                        eligible_worker_ids=eligible,
                    ),
                    execute=run("step-3"),
                    verify_payload=lambda _b: None,
                ),
            ]

        coord1 = ProductionActionDagCoordinator(
            obj_dir=obj_dir,
            workers=workers,
            catalog_identity=self.catalog_id,
            observation_identity=self.observation_id,
        )
        _s1, ev1 = coord1.execute(
            make_specs(),
            run_key="restart-key",
            deadline_identity=self.deadline_id,
        )
        self.assertEqual(ev1.failed_actions, ("step-3",))
        self.assertEqual(executions, ["step-1", "step-2", "step-3"])

        # Restart with identical route -> step-1 and step-2 recover cleanly.
        executions.clear()
        fail_step3[0] = False
        coord2 = ProductionActionDagCoordinator(
            obj_dir=obj_dir,
            workers=workers,
            catalog_identity=self.catalog_id,
            observation_identity=self.observation_id,
        )
        _s2, ev2 = coord2.execute(
            make_specs(),
            run_key="restart-key",
            deadline_identity=self.deadline_id,
        )
        self.assertEqual(ev2.recovered_actions, ("step-1", "step-2"))
        self.assertEqual(executions, ["step-3"])

        # Restart with changed catalog route -> refuse recovery when strict.
        drifted_coord = ProductionActionDagCoordinator(
            obj_dir=obj_dir,
            workers=workers,
            catalog_identity=canonical_identity({"catalog": "drifted-v2"}),
            observation_identity=self.observation_id,
        )
        with self.assertRaises(ProductionActionDagError) as ctx:
            drifted_coord.execute(
                make_specs(),
                run_key="restart-key",
                deadline_identity=self.deadline_id,
                fail_on_route_change=True,
            )
        self.assertEqual(ctx.exception.code, "action_dag.recovery_route_changed")

        # With fail_on_route_change=False, stale entries are refused & re-run.
        executions.clear()
        _s3, ev3 = drifted_coord.execute(
            make_specs(),
            run_key="restart-key",
            deadline_identity=self.deadline_id,
            fail_on_route_change=False,
        )
        self.assertEqual(ev3.recovered_actions, ())
        self.assertEqual(ev3.route_changed_refusals, ("step-1", "step-2", "step-3"))
        self.assertEqual(sorted(executions), ["step-1", "step-2", "step-3"])

    def test_verified_shared_cache_reuse_across_all_namespaces_corruption_and_outage(
        self,
    ) -> None:
        server_root = self.root / "ref-server-store"
        base_config = _shared_cache_config(endpoint=None)
        server = ReferenceSharedCacheServer(
            base_config,
            server_root,
            reader_token=READER_TOKEN,
            writer_token=WRITER_TOKEN,
            port=0,
            maximum_connections=16,
        )
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            host, port = server.server_address[:2]
            endpoint = f"http://{host}:{port}"
            remote_config = _shared_cache_config(endpoint=endpoint)

            payloads = {
                SharedCacheNamespace.COMPILER: b'{"kind":"compiler","ok":true}',
                SharedCacheNamespace.TEST: b'{"kind":"test","passed":true}',
                SharedCacheNamespace.PACKAGE: b'{"kind":"package","deb":"verified"}',
                SharedCacheNamespace.CONTAINER: (
                    b'{"kind":"container","oci":"verified"}'
                ),
            }
            manifests = {
                ns: _manifest(remote_config, ns, f"action-{ns.value}", body)
                for ns, body in payloads.items()
            }

            def build_specs(executed: list[str], *, strict_fail: bool = False):
                comp = canonical_identity({"component": "cache-qual"})
                eligible = ("worker-a",)

                def verifier(ns: SharedCacheNamespace):
                    def _v(data: bytes) -> None:
                        if strict_fail and ns is SharedCacheNamespace.TEST:
                            raise ValueError("strict verifier rejected test artifact")
                        parsed = json.loads(data.decode("utf-8"))
                        if parsed.get("kind") != ns.value:
                            raise ValueError("namespace payload mismatch")

                    return _v

                def runner(ns: SharedCacheNamespace):
                    def _r(_req, _w, _c) -> bytes:
                        executed.append(ns.value)
                        return payloads[ns]

                    return _r

                return [
                    ActionNodeExecutionSpec(
                        node=LifecycleActionNode(
                            action_id=f"act-{ns.value}",
                            component_revision=comp,
                            kind=kind,
                            payload_identity=canonical_identity({"ns": ns.value}),
                            predecessor_ids=(),
                            eligible_worker_ids=eligible,
                        ),
                        execute=runner(ns),
                        verify_payload=verifier(ns),
                        cache_namespace=ns,
                        cache_manifest=manifests[ns],
                    )
                    for ns, kind in (
                        (SharedCacheNamespace.COMPILER, LifecycleActionKind.BUILD),
                        (SharedCacheNamespace.TEST, LifecycleActionKind.TEST),
                        (SharedCacheNamespace.PACKAGE, LifecycleActionKind.PACKAGE),
                        (SharedCacheNamespace.CONTAINER, LifecycleActionKind.FINALIZE),
                    )
                ]

            workers = (_make_worker("worker-a", slots=4),)

            # Pass 1: Worker Alpha (cold) misses, executes all 4, and publishes.
            cache_alpha = SharedLifecycleArtifactCache.from_configuration(
                remote_config,
                local_root=self.root / "local-alpha",
                credential_resolver=lambda _ref: WRITER_TOKEN,
            )
            executed_alpha: list[str] = []
            coord_alpha = ProductionActionDagCoordinator(
                obj_dir=self.root / "obj-alpha",
                workers=workers,
                catalog_identity=self.catalog_id,
                observation_identity=self.observation_id,
                shared_cache=cache_alpha,
            )
            _s_a, ev_a = coord_alpha.execute(
                build_specs(executed_alpha),
                run_key="cache-alpha",
                deadline_identity=self.deadline_id,
                enable_recovery=False,
            )
            self.assertEqual(
                sorted(executed_alpha), ["compiler", "container", "package", "test"]
            )
            self.assertTrue(all(d.source == "miss" for d in ev_a.cache_decisions))

            # Pass 2: Worker Beta (fresh local cache) reuses all 4 from LAN.
            cache_beta = SharedLifecycleArtifactCache.from_configuration(
                remote_config,
                local_root=self.root / "local-beta",
                credential_resolver=lambda _ref: READER_TOKEN,
            )
            executed_beta: list[str] = []
            coord_beta = ProductionActionDagCoordinator(
                obj_dir=self.root / "obj-beta",
                workers=workers,
                catalog_identity=self.catalog_id,
                observation_identity=self.observation_id,
                shared_cache=cache_beta,
            )
            _s_b, ev_b = coord_beta.execute(
                build_specs(executed_beta),
                run_key="cache-beta",
                deadline_identity=self.deadline_id,
                enable_recovery=False,
            )
            self.assertEqual(executed_beta, [])
            self.assertEqual(len(ev_b.cache_decisions), 4)
            self.assertTrue(
                all(
                    d.source == "remote" and d.verified and d.reused
                    for d in ev_b.cache_decisions
                )
            )

            # Pass 3: Independent verifier rejects cached TEST artifact.
            cache_strict = SharedLifecycleArtifactCache.from_configuration(
                remote_config,
                local_root=self.root / "local-strict",
                credential_resolver=lambda _ref: READER_TOKEN,
            )
            with self.assertRaises(SharedArtifactCacheError) as ctx:
                cache_strict.lookup_and_verify(
                    manifests[SharedCacheNamespace.TEST],
                    verifier=lambda _b: (_ for _ in ()).throw(
                        ValueError("verifier rejection")
                    ),
                )
            self.assertEqual(ctx.exception.code, "shared_cache.verification_failed")

            # Pass 4a: Corrupt object on server -> never admitted.
            pkg_manifest = manifests[SharedCacheNamespace.PACKAGE]
            obj_files = list(
                (server_root / remote_config.namespace / "package" / "objects").rglob(
                    pkg_manifest.payload_identity.digest
                )
            )
            self.assertEqual(len(obj_files), 1)
            obj_files[0].write_bytes(b"CORRUPTED-ON-LAN-SERVER")

            cache_corrupt_remote = SharedLifecycleArtifactCache.from_configuration(
                remote_config,
                local_root=self.root / "local-corrupt-remote",
                credential_resolver=lambda _ref: READER_TOKEN,
            )
            try:
                corrupt_payload, corrupt_decision = (
                    cache_corrupt_remote.lookup_and_verify(
                        pkg_manifest,
                        verifier=lambda _b: None,
                    )
                )
            except SharedArtifactCacheError:
                corrupt_payload = None
            else:
                self.assertFalse(corrupt_decision.reused)
                self.assertFalse(corrupt_decision.verified)
            self.assertIsNone(corrupt_payload)

            # Pass 4b: Corrupt object in local cache -> fail-closed error.
            local_beta_objs = list(
                (
                    self.root
                    / "local-beta"
                    / remote_config.namespace
                    / "package"
                    / "objects"
                ).rglob(pkg_manifest.payload_identity.digest)
            )
            self.assertEqual(len(local_beta_objs), 1)
            local_beta_objs[0].write_bytes(b"CORRUPTED-LOCAL-BYTES")
            with self.assertRaises(SharedArtifactCacheError) as ctx:
                cache_beta.lookup_and_verify(
                    pkg_manifest,
                    verifier=lambda _b: None,
                )
            self.assertIn(
                ctx.exception.code,
                {
                    "shared_cache.payload_corrupt",
                    "shared_cache.payload_digest_mismatch",
                    "shared_cache.object_corrupt",
                },
            )
        finally:
            server.shutdown()
            server.server_close()

        # Pass 5: LAN server is now shut down -> Worker Delta gracefully falls back!
        cache_delta = SharedLifecycleArtifactCache.from_configuration(
            remote_config,
            local_root=self.root / "local-delta",
            credential_resolver=lambda _ref: READER_TOKEN,
            timeout_seconds=1.0,
        )
        executed_delta: list[str] = []
        coord_delta = ProductionActionDagCoordinator(
            obj_dir=self.root / "obj-delta",
            workers=(_make_worker("worker-a", slots=4),),
            catalog_identity=self.catalog_id,
            observation_identity=self.observation_id,
            shared_cache=cache_delta,
        )
        _s_d, ev_d = coord_delta.execute(
            build_specs(executed_delta),
            run_key="cache-delta-outage",
            deadline_identity=self.deadline_id,
            enable_recovery=False,
        )
        self.assertEqual(
            sorted(executed_delta), ["compiler", "container", "package", "test"]
        )
        self.assertTrue(
            all(
                d.source == "miss"
                and d.fallback_executed
                and d.unavailable_code is not None
                for d in ev_d.cache_decisions
            )
        )

    def test_measured_bazel_and_sccache_lan_cache_qualification_across_two_workers(
        self,
    ) -> None:
        lan_server = LanToolCacheServer(
            namespace="litai-cluster4-qual",
            storage_root=self.root / "lan-tool-store",
            reader_token=READER_TOKEN,
            writer_token=WRITER_TOKEN,
            port=0,
        )
        thread = threading.Thread(target=lan_server.serve_forever, daemon=True)
        thread.start()
        try:
            config = _shared_cache_config(endpoint=lan_server.base_url)
            evidence = qualify_bazel_and_sccache_lan_reuse(
                config,
                worker_a_id="linux-worker-alpha",
                worker_b_id="linux-worker-beta",
                worker_a_local_root=self.root / "worker-a-local-cache",
                worker_b_local_root=self.root / "worker-b-local-cache",
                server=lan_server,
                reader_token=READER_TOKEN,
                writer_token=WRITER_TOKEN,
                bazel_action_payload=b"bazel-compiled-binary-payload-v1",
                compiler_object_payload=b"\x7fELF-sccache-compiled-object-v1",
            )
        finally:
            lan_server.shutdown()
            lan_server.server_close()

        self.assertEqual(evidence.worker_a_id, "linux-worker-alpha")
        self.assertEqual(evidence.worker_b_id, "linux-worker-beta")
        self.assertGreaterEqual(evidence.bazel_cold_misses, 1)
        self.assertGreaterEqual(evidence.bazel_cold_puts, 2)
        self.assertGreaterEqual(evidence.bazel_warm_hits, 2)
        self.assertGreaterEqual(evidence.sccache_cold_misses, 1)
        self.assertGreaterEqual(evidence.sccache_cold_puts, 1)
        self.assertGreaterEqual(evidence.sccache_warm_hits, 1)
        self.assertTrue(evidence.corrupt_object_refused)
        self.assertTrue(evidence.unavailable_fallback_succeeded)


if __name__ == "__main__":
    unittest.main()

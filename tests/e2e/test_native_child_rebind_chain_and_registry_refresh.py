"""E2E tests for #48: chained rebind recertification and registry refresh."""

from __future__ import annotations

import base64
import hashlib
import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from literate_ai.adapters import native_project_updates as updates
from literate_ai.adapters.authority import FileAuthorityProjectionStore
from literate_ai.adapters.conversion_authority import (
    NATIVE_PROJECTS_FILE,
    _native_project_roots,
    register_native_project,
)
from literate_ai.adapters.locked_generation_authority import (
    FilesystemLockedGenerationAuthorityReader,
)
from literate_ai.application.standard_lifecycle_rebind import (
    StandardLifecycleRebindError,
)
from literate_ai.authority import ComponentAuthorityLifecycle
from literate_ai.cli import main
from literate_ai.contracts import (
    ComponentGenerationClosure,
    ContentIdentity,
    ProjectDefinition,
    ProjectTestReceiptPolicy,
    StandardProjectLifecycleDriver,
    canonical_identity,
    canonical_json_bytes,
    load_current_standard_lifecycle_policy,
)
from literate_ai.projects import ProjectConfigurationStore, load_project
from literate_ai.source_to_specification import (
    PromotionInputKind,
    QualificationStandardRebindMigration,
    SourcePromotionError,
    SourcePromotionInput,
    SourcePromotionMaterializer,
    VerifiedSourcePromotionEvidence,
)
from literate_ai.source_to_specification.promotion_materialization import (
    SOURCE_PROMOTION_PROVENANCE_SCHEMA,
    order_rebind_migration_chain,
    verify_rebind_migration_chain,
    verify_source_promotion_evidence,
)
from literate_ai.source_to_specification.qualification_lifecycle import (
    QualificationLifecycleResult,
)
from tests.smoke.test_standard_lifecycle_rebind import distribution, origin
from tests.support import fixtures_test_qualification_lifecycle_runner as lifecycle
from tests.support.fixtures_test_component_lock_planning import _fixture
from tests.support.fixtures_test_locked_generation_authority import (
    _SELECTORS,
    _TARGET,
    _write_lock,
)

ROOT = Path(__file__).resolve().parents[2]


def _digest_uri(content: bytes) -> str:
    return f"sha256:{hashlib.sha256(content).hexdigest()}"


def _id(label: str) -> ContentIdentity:
    return canonical_identity({"fixture": label})


def _invoke(*argv: str) -> tuple[int, str, str]:
    stdout = io.StringIO()
    stderr = io.StringIO()
    with redirect_stdout(stdout), redirect_stderr(stderr):
        status = main(list(argv))
    return status, stdout.getvalue(), stderr.getvalue()


class RepeatedRebindChainRecertificationTests(unittest.TestCase):
    """Prove repeated A->B->C rebind recertification chains and fails closed."""

    def _make_manifest(
        self,
        driver: StandardProjectLifecycleDriver,
        *,
        extra_authority: dict[str, object] | None = None,
    ) -> bytes:
        doc: dict[str, object] = {
            "schema": "fixture-project",
            "project_id": "chained-child",
            "lifecycle_driver": driver.to_dict(),
            "test_receipt_policy": {
                "schema": "fixture-receipt",
                "suite_id": "fixture",
                "runner_identity": driver.identity.to_dict(),
            },
            "unchanged_authority": {"value": True},
        }
        if extra_authority:
            doc["unchanged_authority"] = extra_authority
        return canonical_json_bytes(doc) + b"\n"

    def _setup_qualified_project(self, tmp_root: Path) -> dict[str, object]:
        component, flavors = _fixture(tmp_root / "lock-fixture")
        _write_lock(component, flavors)
        authority = (
            FilesystemLockedGenerationAuthorityReader()
            .read(
                component,
                target_name=_TARGET,
                flavor_selectors=_SELECTORS,
                flavor_roots=(flavors,),
            )
            .authority
        )
        root_node = next(
            node
            for node in authority.lock.nodes
            if node.revision.identity == authority.lock.root_revision
        )
        project = tmp_root / "child"
        project.mkdir()
        policy_id = _id("standard-policy-v1")
        driver_a = StandardProjectLifecycleDriver(_id("dist-A"), policy_id)
        driver_b = StandardProjectLifecycleDriver(_id("dist-B"), policy_id)
        driver_c = StandardProjectLifecycleDriver(_id("dist-C"), policy_id)
        manifest_a = self._make_manifest(driver_a)
        manifest_b = self._make_manifest(driver_b)
        manifest_c = self._make_manifest(driver_c)

        manifest_path = project / "literate.project.json"
        manifest_path.write_bytes(manifest_a)

        audit = SourcePromotionMaterializer().audit(
            (
                SourcePromotionInput(
                    kind=PromotionInputKind.PROJECT_CONFIGURATION,
                    source_root=project,
                    source_root_label="project",
                    source_path="literate.project.json",
                    target_path="literate.project.json",
                    expected_content_identity=_digest_uri(manifest_a),
                ),
            )
        )
        spec_uri = root_node.revision.specification_set_identity.uri
        record = {
            "schema": SOURCE_PROMOTION_PROVENANCE_SCHEMA,
            "source_snapshot_identity": _id("source-snapshot").uri,
            "specification_set_identity": spec_uri,
            "review_identity": _id("review").uri,
            "component_graph_identity": _id("graph").uri,
            "translation_identity": None,
            "inverse_evidence_reference": None,
            "generation_input_audit_references": [
                {
                    "kind": "generation-input-audit",
                    "identity": audit.identity,
                    "path": (
                        "generation-input-audits/"
                        + audit.identity.split(":", 1)[1]
                        + ".json"
                    ),
                }
            ],
        }
        record_id = canonical_identity(record)
        promo_dir = project / "provenance" / "source-promotion" / record_id.digest
        audit_path = promo_dir / record["generation_input_audit_references"][0]["path"]
        audit_path.parent.mkdir(parents=True, exist_ok=True)
        (promo_dir / "reference.json").write_bytes(canonical_json_bytes(record) + b"\n")
        audit_path.write_bytes(canonical_json_bytes(audit.to_dict()) + b"\n")

        inventory = ComponentAuthorityLifecycle.inventory(
            component_coordinate=authority.root_authoring.coordinate.uri,
            source_snapshot_identity=_id("source-snapshot"),
            provenance_reference_identity=record_id,
            evidence_identities=(_id("source-inventory"),),
        )
        assisted = ComponentAuthorityLifecycle.derive(
            inventory,
            component_revision_identity=root_node.revision.identity,
            specification_set_identity=root_node.revision.specification_set_identity,
            evidence_identities=(_id("assisted-draft"),),
        )
        retained = ComponentAuthorityLifecycle.accept(
            assisted,
            evidence_identities=(_id("human-acceptance"),),
        )

        lifecycle_fixture = lifecycle.QualificationLifecycleRunnerTests()
        lifecycle_fixture.setUp()
        qualification_plan = replace(
            lifecycle_fixture.plan,
            target_profile_identity=authority.lock.target_profile_identity,
            component_lock_identity=authority.lock.identity,
            specification_set_identity=root_node.revision.specification_set_identity,
            source_snapshot_identity=retained.source_snapshot_identity,
            generation_input_audit_identity=ContentIdentity.parse_uri(audit.identity),
            promotion_tree_identity=ContentIdentity.parse_uri(
                audit.materialized_tree_identity
            ),
        )
        base_qualification = lifecycle_fixture.runner().run(qualification_plan)

        def qualification_for(
            driver: StandardProjectLifecycleDriver, tag: str
        ) -> QualificationLifecycleResult:
            runs = tuple(
                replace(
                    run,
                    framework_distribution_identity=driver.framework_distribution_identity,
                    lifecycle_policy_identity=driver.policy_identity,
                    driver_identity=driver.identity,
                    generation_input_audit_identity=ContentIdentity.parse_uri(
                        audit.identity
                    ),
                    promotion_tree_identity=ContentIdentity.parse_uri(
                        audit.materialized_tree_identity
                    ),
                    workspace_allocation_identity=_id(f"{tag}-{index}"),
                )
                for index, run in enumerate(base_qualification.runs)
            )
            return QualificationLifecycleResult(
                runs,
                base_qualification.case_map,
                base_qualification.parity_evidence,
            )

        qual_a = qualification_for(driver_a, "A")
        qual_dir = project / "provenance" / "qualification"
        qual_dir.mkdir(parents=True, exist_ok=True)
        (qual_dir / f"{qual_a.identity.digest}.json").write_bytes(
            canonical_json_bytes(qual_a.to_dict()) + b"\n"
        )

        closure_a = ComponentGenerationClosure(
            flavor_set_identity=_id("selected-flavor-set"),
            skill_set_identity=_id("selected-skill-set"),
            workflow_identity=_id("workflow"),
            routing_policy_identity=_id("routing-policy"),
            promotion_input_audit_identity=ContentIdentity.parse_uri(audit.identity),
            promotion_tree_identity=ContentIdentity.parse_uri(
                audit.materialized_tree_identity
            ),
            qualification_evidence_identity=qual_a.identity,
        )
        evidence_a = VerifiedSourcePromotionEvidence(
            (audit,),
            authority_projection=retained,
            target_lock_identity=authority.lock.identity,
            generation_closure=closure_a,
            verifier_identity=qual_a.case_map.verifier_identity,
            policy_identity=driver_a.policy_identity,
            qualification_lifecycle_result=qual_a,
        )

        store = FileAuthorityProjectionStore(project)
        for proj in (inventory, assisted, retained):
            store.append(proj)
        store.append_qualified(authority, evidence_a)
        p_a = store.current(authority.root_authoring.coordinate.uri)
        assert p_a is not None

        return {
            "project": project,
            "manifest_path": manifest_path,
            "store": store,
            "authority": authority,
            "coordinate": authority.root_authoring.coordinate.uri,
            "audit": audit,
            "closure_a": closure_a,
            "qual_dir": qual_dir,
            "qualification_for": qualification_for,
            "driver_a": driver_a,
            "driver_b": driver_b,
            "driver_c": driver_c,
            "manifest_a": manifest_a,
            "manifest_b": manifest_b,
            "manifest_c": manifest_c,
            "p_a": p_a,
        }

    def _recertify_hop(
        self,
        env: dict[str, object],
        *,
        prior_manifest: bytes,
        new_manifest: bytes,
        new_driver: StandardProjectLifecycleDriver,
        tag: str,
    ):
        project: Path = env["project"]  # type: ignore[assignment]
        manifest_path: Path = env["manifest_path"]  # type: ignore[assignment]
        store: FileAuthorityProjectionStore = env["store"]  # type: ignore[assignment]
        authority = env["authority"]
        coordinate: str = env["coordinate"]  # type: ignore[assignment]
        qual_dir: Path = env["qual_dir"]  # type: ignore[assignment]
        qualification_for = env["qualification_for"]

        manifest_path.write_bytes(new_manifest)
        current_projection = store.current(coordinate)
        assert current_projection is not None

        verified = verify_source_promotion_evidence(
            project,
            current_projection,
            prior_project_configuration=prior_manifest,
        )
        migrations = verified.standard_rebind_migrations
        self.assertTrue(migrations)

        migration_root = project / "provenance" / "qualification-rebind"
        migration_root.mkdir(parents=True, exist_ok=True)
        for item in migrations:
            target = migration_root / f"{item.identity.digest}.json"
            payload = canonical_json_bytes(item.to_dict()) + b"\n"
            if target.exists():
                self.assertEqual(target.read_bytes(), payload)
            else:
                target.write_bytes(payload)

        qual_new = qualification_for(new_driver, tag)  # type: ignore[operator]
        (qual_dir / f"{qual_new.identity.digest}.json").write_bytes(
            canonical_json_bytes(qual_new.to_dict()) + b"\n"
        )
        closure_new = replace(
            env["closure_a"],  # type: ignore[arg-type]
            qualification_evidence_identity=qual_new.identity,
        )
        recert_evidence = replace(
            verified,
            generation_closure=closure_new,
            verifier_identity=qual_new.case_map.verifier_identity,
            policy_identity=new_driver.policy_identity,
            qualification_lifecycle_result=qual_new,
        )
        new_projection = store.recertify_qualified(authority, recert_evidence)  # type: ignore[arg-type]
        return new_projection, migrations

    def test_repeated_rebind_chain_a_to_b_to_c_persists_and_verifies_end_to_end(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            env = self._setup_qualified_project(Path(temporary))
            project: Path = env["project"]  # type: ignore[assignment]
            store: FileAuthorityProjectionStore = env["store"]  # type: ignore[assignment]
            coordinate: str = env["coordinate"]  # type: ignore[assignment]

            # Hop 1: A -> B
            p_b, chain_ab = self._recertify_hop(
                env,
                prior_manifest=env["manifest_a"],  # type: ignore[arg-type]
                new_manifest=env["manifest_b"],  # type: ignore[arg-type]
                new_driver=env["driver_b"],  # type: ignore[arg-type]
                tag="B",
            )
            self.assertEqual(len(chain_ab), 1)
            m1 = chain_ab[0]
            self.assertIsNone(m1.previous_migration_identity)
            self.assertIn(m1.identity, p_b.evidence_identities)
            m1_path = (
                project
                / "provenance"
                / "qualification-rebind"
                / f"{m1.identity.digest}.json"
            )
            m1_original_bytes = m1_path.read_bytes()

            # Reopen at B with zero caller arguments.
            reopened_b = verify_source_promotion_evidence(project, p_b)
            self.assertEqual(reopened_b.standard_rebind_migrations, (m1,))
            self.assertEqual(reopened_b.standard_rebind_migration, m1)

            # Hop 2: B -> C
            p_c, chain_abc = self._recertify_hop(
                env,
                prior_manifest=env["manifest_b"],  # type: ignore[arg-type]
                new_manifest=env["manifest_c"],  # type: ignore[arg-type]
                new_driver=env["driver_c"],  # type: ignore[arg-type]
                tag="C",
            )
            self.assertEqual(len(chain_abc), 2)
            self.assertEqual(chain_abc[0], m1)
            m2 = chain_abc[1]
            self.assertEqual(m2.previous_migration_identity, m1.identity.uri)
            self.assertEqual(m2.prior_qualified_projection_identity, p_b.identity.uri)
            self.assertIn(m1.identity, p_c.evidence_identities)
            self.assertIn(m2.identity, p_c.evidence_identities)
            # M1 remains strictly immutable on disk alongside M2.
            self.assertEqual(m1_path.read_bytes(), m1_original_bytes)
            m2_path = (
                project
                / "provenance"
                / "qualification-rebind"
                / f"{m2.identity.digest}.json"
            )
            self.assertTrue(m2_path.is_file())

            # Reopen at C with zero caller arguments.
            reopened_c = verify_source_promotion_evidence(project, p_c)
            self.assertEqual(reopened_c.standard_rebind_migrations, (m1, m2))
            self.assertEqual(reopened_c.standard_rebind_migration, m2)
            self.assertEqual(store.current(coordinate), p_c)

            # Hop 3: C -> A (rebind back to an earlier Standard) also verifies cleanly.
            p_a2, chain_abca = self._recertify_hop(
                env,
                prior_manifest=env["manifest_c"],  # type: ignore[arg-type]
                new_manifest=env["manifest_a"],  # type: ignore[arg-type]
                new_driver=env["driver_a"],  # type: ignore[arg-type]
                tag="A2",
            )
            self.assertEqual(len(chain_abca), 3)
            self.assertEqual(chain_abca[2].previous_migration_identity, m2.identity.uri)
            reopened_a2 = verify_source_promotion_evidence(project, p_a2)
            self.assertEqual(reopened_a2.standard_rebind_migrations, chain_abca)

    def test_repeated_rebind_chain_refuses_invalid_and_tampered_evidence(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            env = self._setup_qualified_project(Path(temporary))
            project: Path = env["project"]  # type: ignore[assignment]
            manifest_path: Path = env["manifest_path"]  # type: ignore[assignment]
            manifest_a: bytes = env["manifest_a"]  # type: ignore[assignment]
            manifest_b: bytes = env["manifest_b"]  # type: ignore[assignment]
            manifest_c: bytes = env["manifest_c"]  # type: ignore[assignment]

            # Advance A -> B so P_B retains M1.
            p_b, chain_ab = self._recertify_hop(
                env,
                prior_manifest=manifest_a,
                new_manifest=manifest_b,
                new_driver=env["driver_b"],  # type: ignore[arg-type]
                tag="B",
            )
            m1 = chain_ab[0]

            # 1. Duplicate evidence when manifest has not changed past B.
            with self.assertRaises(SourcePromotionError) as raised:
                verify_source_promotion_evidence(
                    project, p_b, prior_project_configuration=manifest_a
                )
            self.assertEqual(
                raised.exception.code, "promotion.rebind_migration_ambiguous"
            )

            with self.assertRaises(SourcePromotionError) as raised:
                verify_source_promotion_evidence(
                    project, p_b, prior_project_configuration=manifest_b
                )
            self.assertEqual(
                raised.exception.code, "promotion.rebind_migration_ambiguous"
            )

            # 2. Skipped intermediate manifest (passing A while advancing to C).
            manifest_path.write_bytes(manifest_c)
            with self.assertRaises(SourcePromotionError) as raised:
                verify_source_promotion_evidence(
                    project, p_b, prior_project_configuration=manifest_a
                )
            self.assertEqual(
                raised.exception.code, "promotion.rebind_migration_mismatch"
            )

            # 3. Non-Standard manifest edit on hop 2 is rejected.
            tampered_c = self._make_manifest(
                env["driver_c"],  # type: ignore[arg-type]
                extra_authority={"value": False},
            )
            manifest_path.write_bytes(tampered_c)
            with self.assertRaises(SourcePromotionError) as raised:
                verify_source_promotion_evidence(
                    project, p_b, prior_project_configuration=manifest_b
                )
            self.assertEqual(
                raised.exception.code, "promotion.rebind_migration_scope_exceeded"
            )

            # 4. Policy change on hop 2 is rejected.
            policy_changed_driver = StandardProjectLifecycleDriver(
                _id("dist-C"), _id("different-policy")
            )
            manifest_path.write_bytes(self._make_manifest(policy_changed_driver))
            with self.assertRaises(SourcePromotionError) as raised:
                verify_source_promotion_evidence(
                    project, p_b, prior_project_configuration=manifest_b
                )
            self.assertEqual(
                raised.exception.code, "promotion.rebind_migration_policy_changed"
            )

            # 5. Chain structural refusals: branched, missing prior link, two roots.
            audit = env["audit"]
            manifest_path.write_bytes(manifest_c)
            m2_branch1 = QualificationStandardRebindMigration(
                component_coordinate=m1.component_coordinate,
                prior_qualified_projection_identity=p_b.identity.uri,
                generation_input_audit_identity=audit.identity,  # type: ignore[attr-defined]
                prior_project_configuration_base64=base64.b64encode(manifest_b).decode(
                    "ascii"
                ),
                current_project_configuration_identity=_digest_uri(manifest_c),
                previous_migration_identity=m1.identity.uri,
            )
            m2_branch2 = QualificationStandardRebindMigration(
                component_coordinate=m1.component_coordinate,
                prior_qualified_projection_identity=_id("other-projection").uri,
                generation_input_audit_identity=audit.identity,  # type: ignore[attr-defined]
                prior_project_configuration_base64=base64.b64encode(manifest_b).decode(
                    "ascii"
                ),
                current_project_configuration_identity=_digest_uri(manifest_c),
                previous_migration_identity=m1.identity.uri,
            )
            with self.assertRaises(SourcePromotionError) as raised:
                order_rebind_migration_chain((m1, m2_branch1, m2_branch2))
            self.assertEqual(
                raised.exception.code, "promotion.rebind_migration_ambiguous"
            )

            with self.assertRaises(SourcePromotionError) as raised:
                order_rebind_migration_chain((m2_branch1,))
            self.assertEqual(
                raised.exception.code, "promotion.rebind_migration_mismatch"
            )

            second_root = QualificationStandardRebindMigration(
                component_coordinate=m1.component_coordinate,
                prior_qualified_projection_identity=_id("other-root").uri,
                generation_input_audit_identity=audit.identity,  # type: ignore[attr-defined]
                prior_project_configuration_base64=base64.b64encode(manifest_a).decode(
                    "ascii"
                ),
                current_project_configuration_identity=_digest_uri(manifest_b),
            )
            with self.assertRaises(SourcePromotionError) as raised:
                order_rebind_migration_chain((m1, second_root))
            self.assertEqual(
                raised.exception.code, "promotion.rebind_migration_ambiguous"
            )

            # Valid chain ordering is order-independent on input tuple.
            self.assertEqual(
                order_rebind_migration_chain((m2_branch1, m1)), (m1, m2_branch1)
            )
            verify_rebind_migration_chain(
                (m2_branch1, m1),
                audit=audit,  # type: ignore[arg-type]
                entry=audit.entries[0],  # type: ignore[attr-defined]
                current_content=manifest_c,
            )

            # 6. Tampered M1 JSON on disk is rejected.
            m1_path = (
                project
                / "provenance"
                / "qualification-rebind"
                / f"{m1.identity.digest}.json"
            )
            tampered_m1 = json.loads(m1_path.read_text())
            tampered_m1["component_coordinate"] = "component://fixture/forged"
            m1_path.write_bytes(canonical_json_bytes(tampered_m1) + b"\n")
            manifest_path.write_bytes(manifest_b)
            with self.assertRaises(SourcePromotionError) as raised:
                verify_source_promotion_evidence(project, p_b)
            self.assertEqual(
                raised.exception.code, "promotion.rebind_migration_mismatch"
            )


class RegisteredNativeRegistryRefreshTests(unittest.TestCase):
    """Prove explicit parent-registry refresh unblocks rebind and fails closed."""

    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.parent = self.root / "Adopted Parent"
        self.child = self.parent / ".literate/native-projects/tiny"
        self.sibling = self.parent / ".literate/native-projects/sibling"
        self.child.mkdir(parents=True)
        self.sibling.mkdir(parents=True)

        policy = load_current_standard_lifecycle_policy()
        driver = StandardProjectLifecycleDriver(
            distribution("old").identity, policy.identity
        )
        value = json.loads((ROOT / "literate.project.json").read_text())
        value["lifecycle_driver"] = driver.to_dict()
        value["test_receipt_policy"] = ProjectTestReceiptPolicy(
            policy.policy_id,
            policy.policy_version,
            driver.identity,
            policy.required_evidence_kinds,
            policy.minimum_test_count,
        ).to_dict()
        self.base_definition = ProjectDefinition.from_dict(value)

        ProjectConfigurationStore(self.parent).create(
            replace(self.base_definition, project_id="adopted-parent")
        )
        ProjectConfigurationStore(self.child).create(
            replace(self.base_definition, project_id="tiny-native")
        )
        ProjectConfigurationStore(self.sibling).create(
            replace(self.base_definition, project_id="sibling-native")
        )
        register_native_project(load_project(self.parent), self.child)
        register_native_project(load_project(self.parent), self.sibling)
        self.registry = self.parent / NATIVE_PROJECTS_FILE
        self.child_manifest = self.child / "literate.project.json"
        self.sibling_manifest = self.sibling / "literate.project.json"

    def _drift_child_manifest(
        self, manifest_path: Path, *, version: str = "1.4.1"
    ) -> None:
        data = json.loads(manifest_path.read_text())
        data["version"] = version
        manifest_path.write_bytes(canonical_json_bytes(data) + b"\n")

    def test_registry_refresh_unblocks_rebind_after_manifest_update_cli(
        self,
    ) -> None:
        self._drift_child_manifest(self.child_manifest, version="1.4.1")
        before_registry = self.registry.read_bytes()

        # 1. Rebind MUST refuse before explicit registry refresh.
        with (
            patch(
                "literate_ai.cli.project.observe_installed_framework_distribution",
                return_value=distribution("new"),
            ),
            patch(
                "literate_ai.cli.project.observe_installed_framework_origin",
                side_effect=origin,
            ),
        ):
            status, _out, err = _invoke(
                "project",
                "lifecycle",
                "rebind-standard",
                "--project",
                str(self.child),
                "--registered-parent",
                str(self.parent),
            )
        self.assertEqual(status, 2)
        self.assertEqual(
            json.loads(err)["error"]["code"],
            "standard_rebind.registered_metadata_invalid",
        )

        # 2. Plan registry refresh via CLI: strictly read-only.
        plan_file = self.root / "refresh-plan.json"
        status, out, err = _invoke(
            "project",
            "lifecycle",
            "refresh-native-registry",
            "--project",
            str(self.child),
            "--registered-parent",
            str(self.parent),
            "--output",
            str(plan_file),
        )
        self.assertEqual(status, 0, err)
        plan = json.loads(out)["result"]
        self.assertEqual(
            plan["schema"], updates.REGISTERED_REGISTRY_REFRESH_PLAN_SCHEMA
        )
        self.assertTrue(plan["change_required"])
        self.assertNotEqual(
            plan["recorded_project_definition_identity"],
            plan["observed_project_definition_identity"],
        )
        self.assertEqual(self.registry.read_bytes(), before_registry)
        self.assertTrue(plan_file.is_file())

        # 3. Apply without --authorize-refresh refuses with zero writes.
        status, _out, err = _invoke(
            "project",
            "lifecycle",
            "refresh-native-registry",
            str(plan_file),
            "--project",
            str(self.child),
            "--registered-parent",
            str(self.parent),
            "--apply",
        )
        self.assertEqual(status, 2)
        self.assertEqual(
            json.loads(err)["error"]["code"],
            "standard_rebind.authorization_required",
        )
        self.assertEqual(self.registry.read_bytes(), before_registry)

        # 4. Apply with reviewed plan + --authorize-refresh retains recovery.
        status, out, err = _invoke(
            "project",
            "lifecycle",
            "refresh-native-registry",
            str(plan_file),
            "--project",
            str(self.child),
            "--registered-parent",
            str(self.parent),
            "--apply",
            "--authorize-refresh",
        )
        self.assertEqual(status, 0, err)
        applied = json.loads(out)["result"]
        self.assertEqual(applied["schema"], updates.REGISTERED_REGISTRY_REFRESH_SCHEMA)
        self.assertTrue(applied["changed"])
        self.assertEqual(
            applied["project_definition_identity"],
            plan["observed_project_definition_identity"],
        )
        recovery_path = self.parent / applied["recovery"]["path"]
        self.assertTrue(recovery_path.is_file())
        recovery = json.loads(recovery_path.read_text())
        self.assertEqual(
            recovery["schema"], updates.REGISTERED_REGISTRY_REFRESH_RECOVERY_SCHEMA
        )
        self.assertEqual(
            base64.b64decode(recovery["before"]["registry_base64"]), before_registry
        )
        self.assertEqual(
            base64.b64decode(recovery["after"]["registry_base64"]),
            self.registry.read_bytes(),
        )
        self.assertEqual(
            set(_native_project_roots(load_project(self.parent))),
            {self.child.resolve(), self.sibling.resolve()},
        )

        # 5. Re-planning and applying is an exact verified no-op.
        after_registry = self.registry.read_bytes()
        noop_plan = updates.plan_registered_native_registry_refresh(
            self.parent, self.child
        )
        self.assertFalse(noop_plan["change_required"])
        noop_result = updates.apply_registered_native_registry_refresh(
            self.parent, self.child, noop_plan, authorize_refresh=True
        )
        self.assertFalse(noop_result["changed"])
        self.assertEqual(self.registry.read_bytes(), after_registry)

        # 6. Now rebind-standard --registered-parent succeeds end-to-end!
        rebind_plan_file = self.root / "rebind-plan.json"
        with (
            patch(
                "literate_ai.cli.project.observe_installed_framework_distribution",
                return_value=distribution("new"),
            ),
            patch(
                "literate_ai.cli.project.observe_installed_framework_origin",
                side_effect=origin,
            ),
        ):
            status, _out, err = _invoke(
                "project",
                "lifecycle",
                "rebind-standard",
                "--project",
                str(self.child),
                "--registered-parent",
                str(self.parent),
                "--output",
                str(rebind_plan_file),
            )
            self.assertEqual(status, 0, err)
            status, out, err = _invoke(
                "project",
                "lifecycle",
                "rebind-standard",
                str(rebind_plan_file),
                "--project",
                str(self.child),
                "--registered-parent",
                str(self.parent),
                "--apply",
                "--authorize-rebind",
            )
            self.assertEqual(status, 0, err)
            rebound = json.loads(out)["result"]
            self.assertEqual(
                rebound["registration"]["child_path"], ".literate/native-projects/tiny"
            )
            self.assertIn("recovery", rebound)
        self.assertEqual(
            set(_native_project_roots(load_project(self.parent))),
            {self.child.resolve(), self.sibling.resolve()},
        )

    def test_registry_refresh_refuses_drift_stale_plan_and_rolls_back(
        self,
    ) -> None:
        self._drift_child_manifest(self.child_manifest, version="1.4.1")
        before_registry = self.registry.read_bytes()

        # 1. Drift in an unrelated sibling child refuses fail-closed.
        original_sibling = self.sibling_manifest.read_bytes()
        self._drift_child_manifest(self.sibling_manifest, version="1.4.2")
        with self.assertRaises(StandardLifecycleRebindError) as raised:
            updates.plan_registered_native_registry_refresh(self.parent, self.child)
        self.assertEqual(raised.exception.code, "standard_rebind.other_child_drifted")
        self.sibling_manifest.write_bytes(original_sibling)

        # 2. Unregistered child refuses fail-closed.
        unregistered = self.parent / ".literate/native-projects/stranger"
        unregistered.mkdir(parents=True)
        ProjectConfigurationStore(unregistered).create(
            replace(self.base_definition, project_id="stranger-native")
        )
        with self.assertRaises(StandardLifecycleRebindError) as raised:
            updates.plan_registered_native_registry_refresh(self.parent, unregistered)
        self.assertEqual(raised.exception.code, "standard_rebind.child_not_registered")

        # 3. Child project_id change refuses fail-closed.
        plan = updates.plan_registered_native_registry_refresh(self.parent, self.child)
        child_data = json.loads(self.child_manifest.read_text())
        child_data["project_id"] = "impostor-id"
        self.child_manifest.write_bytes(canonical_json_bytes(child_data) + b"\n")
        with self.assertRaises(StandardLifecycleRebindError) as raised:
            updates.plan_registered_native_registry_refresh(self.parent, self.child)
        self.assertEqual(
            raised.exception.code, "standard_rebind.registered_metadata_invalid"
        )
        # Restore project_id with different version -> stale plan detection.
        child_data["project_id"] = "tiny-native"
        child_data["version"] = "1.4.3"
        self.child_manifest.write_bytes(canonical_json_bytes(child_data) + b"\n")
        with self.assertRaises(StandardLifecycleRebindError) as raised:
            updates.apply_registered_native_registry_refresh(
                self.parent, self.child, plan, authorize_refresh=True
            )
        self.assertEqual(
            raised.exception.code, "standard_rebind.registered_metadata_changed"
        )
        self.assertEqual(self.registry.read_bytes(), before_registry)

        # 4. Tampered plan identity refuses fail-closed.
        fresh_plan = updates.plan_registered_native_registry_refresh(
            self.parent, self.child
        )
        tampered = dict(fresh_plan)
        tampered["identity"] = _id("forged").uri
        with self.assertRaises(StandardLifecycleRebindError) as raised:
            updates.apply_registered_native_registry_refresh(
                self.parent, self.child, tampered, authorize_refresh=True
            )
        self.assertEqual(raised.exception.code, "standard_rebind.plan_invalid")
        self.assertEqual(self.registry.read_bytes(), before_registry)

        # 5. Post-write failure rolls back registry to exact prior bytes.
        with patch.object(
            updates,
            "_retain_registry_refresh_metadata",
            side_effect=OSError("simulated retention failure"),
        ):
            with self.assertRaises(OSError):
                updates.apply_registered_native_registry_refresh(
                    self.parent, self.child, fresh_plan, authorize_refresh=True
                )
        self.assertEqual(self.registry.read_bytes(), before_registry)


if __name__ == "__main__":
    unittest.main()

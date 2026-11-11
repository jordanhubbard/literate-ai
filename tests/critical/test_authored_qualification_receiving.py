"""Real reviewed files/logical models, with explicit review/framework fixtures.

No provider is selected or model invoked. Native Python tool projection is real;
the inherited source fixture targets macOS and does not qualify native macOS.
These read-only controls do not establish publication or importer admission.
"""

import hashlib
import shutil
import tempfile
import unittest
from contextlib import contextmanager
from copy import copy
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from literate_ai.adapters.authored_qualification_execution import (
    open_authored_qualification_execution,
)
from literate_ai.adapters.authored_qualification_projection import (
    open_authored_execution_projection,
    open_current_authored_qualification_projection,
)
from literate_ai.adapters.authored_qualification_publication import (
    apply_authored_qualification,
)
from literate_ai.adapters.authored_qualification_receiving import (
    open_reviewed_authored_qualification_inputs,
)
from literate_ai.adapters.models import InheritedSessionSelection
from literate_ai.adapters.standard_project import (
    FilesystemStandardProjectPlanningAdapter,
)
from literate_ai.application.generation_preparation import GenerationPreparationRequest
from literate_ai.contracts.authored_qualification_receiving import (
    AuthoredQualificationReceivingReview,
)
from literate_ai.contracts.authored_qualification_reference import (
    AuthoredQualificationReference,
)
from literate_ai.contracts.blobs import BlobRef
from literate_ai.contracts.identity import canonical_identity, canonical_json_bytes
from literate_ai.projects import PinnedInputClosureError, ProjectConfigurationStore
from tests.critical import test_authored_qualification_planning as planning
from tests.support.fixtures_test_schema_catalog import SchemaCatalog

MODULE = "literate_ai.adapters.authored_qualification_receiving."


class AuthoredQualificationReceivingTests(unittest.TestCase):
    def setUp(self):
        f = planning.AuthoredQualificationPlanningTests("runTest")
        f.setUp()
        self.addCleanup(f.doCleanups)
        self.fixture = f
        self.producer = f.plan(pipeline_model="reviewed-test-model")
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.importer = Path(directory.name).resolve()
        definition = replace(
            self.producer.oracles.authority.project.definition, project_id="importer"
        )
        ProjectConfigurationStore(self.importer).create(definition)
        self.path = "litai/reviewed-producer.json"
        (self.importer / "litai").mkdir()
        reference = AuthoredQualificationReference(
            self.producer.plan.origin,
            self.producer.plan.identity,
            canonical_identity("fixture-result"),
            canonical_identity("fixture-products"),
            canonical_identity("fixture-intent"),
            canonical_identity("fixture-stage"),
            BlobRef("a" * 64, 10, media_type="application/zip"),
            "a" * 32,
        )
        self.review = AuthoredQualificationReceivingReview(
            "importer",
            "reviewed-provider",
            reference,
            self.producer.plan,
            self.producer.standard.coding_cli.name,
            "reviewed-test-model",
            "litai/qualification.json",
        )
        self.reference = self.write_review(self.review)

    def write_review(self, review):
        content = canonical_json_bytes(review.to_dict())
        (self.importer / self.path).write_bytes(content)
        return BlobRef(
            hashlib.sha256(content).hexdigest(),
            len(content),
            media_type="application/json",
        )

    def receiving(self, **options):
        values = dict(
            review_path=self.path,
            reviewed_review=self.reference,
            configured_store_id="reviewed-provider",
            provider_project_root=self.fixture.fixture.root,
            selection=self.fixture.request,
            reviewer=self.producer._reviewer,
            binding_resolver=lambda driver: self.fixture.binding,
        )
        values.update(options)
        return open_reviewed_authored_qualification_inputs(self.importer, **values)

    @contextmanager
    def no_coding_provider(self):
        with (
            patch.object(
                FilesystemStandardProjectPlanningAdapter,
                "plan",
                side_effect=AssertionError("receiving selected a coding CLI"),
            ),
            patch.object(
                InheritedSessionSelection,
                "require_unchanged",
                side_effect=AssertionError("receiving borrowed a producer provider"),
            ),
        ):
            yield

    def test_review_roundtrip_and_closed_schema(self):
        data = self.review.to_dict()
        self.assertEqual(
            AuthoredQualificationReceivingReview.from_dict(data), self.review
        )
        SchemaCatalog().validate(self.review.SCHEMA, data)
        for extra in (
            "promotion_audit_identity",
            "allow_host_execution",
            "source_snapshot",
        ):
            invalid = {**data, extra: "forged"}
            with self.subTest(extra=extra), self.assertRaises(ValueError):
                AuthoredQualificationReceivingReview.from_dict(invalid)
            with self.assertRaises(AssertionError):
                SchemaCatalog().validate(self.review.SCHEMA, invalid)

    def test_real_files_logical_plan_and_canonical_projection_need_no_provider(self):
        before = self.fixture.files()
        importer_before = {
            p.relative_to(self.importer): p.read_bytes()
            for p in self.importer.rglob("*")
            if p.is_file()
        }
        with (
            self.no_coding_provider(),
            self.receiving() as owner,
            patch(
                "literate_ai.adapters.standard_project._host_platform_target",
                return_value="macos",
            ),
            open_current_authored_qualification_projection(owner) as projection,
        ):
            expected = {
                p.component_revision
                for p in self.review.plan.execution_plan.generation_plans
            }
            self.assertEqual(owner.plan, self.producer.plan)
            self.assertEqual(set(projection.recipes), expected)
            self.assertEqual(set(projection.commands), expected)
            for revision in expected:
                self.assertEqual(
                    projection.recipes[revision].library_import_surface,
                    projection.commands[revision].library_import_surface,
                )
        self.assertEqual(self.fixture.files(), before)
        self.assertEqual(
            importer_before,
            {
                p.relative_to(self.importer): p.read_bytes()
                for p in self.importer.rglob("*")
                if p.is_file()
            },
        )

    def test_unapproved_review_bytes_refuse_before_provider_reads(self):
        changed = replace(self.review, pipeline_model="unapproved")
        self.write_review(changed)
        with (
            patch(MODULE + "read_current_authored_qualification_authority") as provider,
            self.assertRaises(PinnedInputClosureError),
            self.receiving(),
        ):
            self.fail("candidate bytes approved themselves")
        provider.assert_not_called()

    def test_wrong_importer_or_configured_store_refuses_before_provider_reads(self):
        for review in (
            replace(self.review, importer_project_id="someone-else"),
            replace(self.review, source_store_id="unconfigured-store"),
        ):
            with self.subTest(review=review.identity.uri):
                reference = self.write_review(review)
                with (
                    patch(
                        MODULE + "read_current_authored_qualification_authority"
                    ) as provider,
                    self.assertRaisesRegex(ValueError, "receiving_importer_mismatch"),
                    self.receiving(reviewed_review=reference),
                ):
                    self.fail("wrong importer/store accepted")
                provider.assert_not_called()

    def test_reviewed_model_intent_must_reproduce_current_complete_plan(self):
        for review in (
            replace(self.review, pipeline_model="different-model"),
            replace(self.review, coding_provider="codex"),
        ):
            reference = self.write_review(review)
            with (
                self.subTest(
                    model=review.pipeline_model, provider=review.coding_provider
                ),
                self.no_coding_provider(),
                self.assertRaisesRegex(ValueError, "receiving_provider_mismatch"),
                self.receiving(reviewed_review=reference),
            ):
                self.fail("reviewed intent does not reproduce producer plan")

    def test_private_oracle_drift_refuses_closing_success(self):
        with self.assertRaises(ValueError), self.receiving() as owner:
            owner.require_unchanged()
            path = self.fixture.fixture.oracle_root / "harness.py"
            path.write_bytes(path.read_bytes() + b"\n# changed oracle\n")

    def test_review_and_importer_configuration_drift_refuse_current_owner(self):
        with self.receiving() as owner:
            path = self.importer / self.path
            content = path.read_bytes()
            path.write_bytes(content + b" ")
            with self.assertRaises(PinnedInputClosureError):
                owner.require_unchanged()
            path.write_bytes(content)
            store = ProjectConfigurationStore(self.importer)
            configuration = store.read()
            store.update(
                configuration, replace(configuration.definition, version="1.0.1")
            )
            with self.assertRaises(PinnedInputClosureError):
                owner.require_unchanged()
            store.update(store.read(), configuration.definition)

    def test_copied_replaced_and_expired_receiving_scopes_refuse(self):
        with self.receiving() as owner:
            for candidate in (
                copy(owner),
                replace(owner),
                replace(owner, review=copy(self.review)),
            ):
                with self.assertRaisesRegex(
                    ValueError, "original_receiving_owner_required"
                ):
                    candidate.require_unchanged()
        with self.assertRaisesRegex(ValueError, "receiving_owner_expired"):
            owner.require_unchanged()
        with self.assertRaisesRegex(ValueError, "receiving_owner_expired"):
            with open_current_authored_qualification_projection(owner):
                self.fail("expired owner restored projection")

    def test_read_only_receiver_cannot_execute_or_publish(self):
        with self.receiving() as owner:
            with self.assertRaises(TypeError):
                with open_authored_execution_projection(owner):
                    self.fail("receiver became an execution scope")
            with self.assertRaises(TypeError):
                with open_authored_qualification_execution(
                    owner,
                    self.fixture.request,
                    acknowledged_plan=owner.plan.identity,
                    allow_host_execution=True,
                    scratch_root=self.importer,
                ):
                    self.fail("receiver generated code")
            with (
                patch(
                    "literate_ai.adapters.authored_qualification_publication._FreshScratch"
                ) as scratch,
                self.assertRaises(TypeError),
            ):
                apply_authored_qualification(
                    owner,
                    self.fixture.request,
                    acknowledged_plan=owner.plan.identity,
                    allow_host_execution=True,
                )
            scratch.assert_not_called()

    def test_fresh_receiver_reopens_relocated_current_inputs_without_original_provider(
        self,
    ):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        relocated = Path(directory.name).resolve() / "provider"
        source = self.fixture.fixture.root
        shutil.copytree(source, relocated)
        request = self.fixture.request
        selection = GenerationPreparationRequest(
            relocated / request.component_root.relative_to(source),
            request.target_name,
            request.flavor_selectors,
            tuple(relocated / p.relative_to(source) for p in request.flavor_roots),
        )
        # Remove access through the old provider path; fresh source custody must
        # come solely from the relocated files, not the original producer owner.
        retired = source.with_name(source.name + "-retired")
        source.rename(retired)
        self.addCleanup(lambda: retired.rename(source))
        with (
            self.no_coding_provider(),
            self.receiving(
                provider_project_root=relocated, selection=selection
            ) as owner,
        ):
            self.assertEqual(owner.plan.origin, self.review.plan.origin)
            owner.require_unchanged()

    def test_bad_reference_and_resource_limits_refuse_without_provider_reads(self):
        for reference, limit in (
            (
                replace(self.reference, size=self.reference.size + 1),
                self.reference.size,
            ),
            (replace(self.reference, media_type="application/zip"), 16 * 1024**2),
            (self.reference, True),
        ):
            with (
                self.subTest(limit=limit),
                patch(
                    MODULE + "read_current_authored_qualification_authority"
                ) as provider,
                self.assertRaises(ValueError),
                self.receiving(reviewed_review=reference, maximum_review_bytes=limit),
            ):
                self.fail("invalid review bound accepted")
            provider.assert_not_called()

    def test_reference_must_bind_exact_authored_plan_and_origin(self):
        with self.assertRaises(ValueError):
            replace(
                self.review,
                reference=replace(
                    self.review.reference,
                    plan_identity=canonical_identity("another-plan"),
                ),
            )
        with self.assertRaises(ValueError):
            replace(self.review, source_store_id="https://not-a-configured-store")

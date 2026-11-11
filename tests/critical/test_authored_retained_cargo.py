"""Closed origin dispatch and real file custody, not native graph acceptance.

Provider review/framework and historical publication metadata are fixtures. Public
routing controls inject archive admission and never establish native qualification.
"""

import hashlib
import io
import json
import unittest
from contextlib import nullcontext
from dataclasses import fields, replace
from types import SimpleNamespace
from unittest.mock import patch

from literate_ai.adapters.authored_publication_files import AuthoredPublicationFiles
from literate_ai.adapters.authored_qualification_publication import (
    METADATA_BYTES,
    _base,
    _read_committed_authored_reference,
)
from literate_ai.adapters.authored_retained_cargo import (
    materialize_authored_retained_cargo_archive,
    open_authored_retained_cargo_inputs,
    verify_authored_retained_cargo_archive,
)
from literate_ai.adapters.retained_cargo_files import read_retained_cargo_files
from literate_ai.cli import main
from literate_ai.contracts.authored_retained_cargo import AuthoredRetainedCargoBinding
from literate_ai.contracts.blobs import BlobRef
from literate_ai.contracts.identity import canonical_identity, canonical_json_bytes
from literate_ai.contracts.retained_libraries import (
    RetainedLibraryBinding,
    RetainedLibraryGatePolicy,
)
from tests.critical import test_authored_qualification_receiving as receiving
from tests.support import fixtures_test_retained_cargo_materialization as native
from tests.support.fixtures_test_retained_cargo_files import blob
from tests.support.fixtures_test_schema_catalog import SchemaCatalog


class AuthoredRetainedCargoTests(unittest.TestCase):
    def setUp(self):
        r = receiving.AuthoredQualificationReceivingTests("runTest")
        r.setUp()
        self.addCleanup(r.doCleanups)
        self.receiving = r
        n = native.RetainedCargoMaterializationTests("runTest")
        n.setUp()
        self.addCleanup(n.doCleanups)
        self.native = n
        self.review = replace(
            r.review, source_store_id=n.fixture.binding.source_store_id
        )
        self.review_reference = r.write_review(self.review)
        values = {
            f.name: getattr(n.fixture.binding, f.name)
            for f in fields(RetainedLibraryBinding)
        }
        values.update(
            qualification_archive=self.review.reference.archive,
            qualification_identity=self.review.reference.qualification_identity,
            verifier_identity=self.review.plan.oracle_set_identity,
            policy_identity=self.review.plan.lifecycle_policy_identity,
        )
        self.binding = AuthoredRetainedCargoBinding(
            **values,
            reference=self.review.reference,
            producer_review=self.review_reference,
        )
        self.content = canonical_json_bytes(self.binding.to_dict())
        (n.root / "binding.json").write_bytes(self.content)

    def snapshot(self):
        return read_retained_cargo_files(
            self.native.root,
            binding_path="binding.json",
            reviewed_binding=blob(self.content),
            plan_path="plan.json",
            manifest_state="after",
            package_state="provision",
        )

    def test_origin_specific_binding_roundtrip_and_schema(self):
        data = self.binding.to_dict()
        self.assertEqual(AuthoredRetainedCargoBinding.from_dict(data), self.binding)
        SchemaCatalog().validate(self.binding.SCHEMA, data)
        self.binding.require_producer_review(self.review)
        with self.assertRaises(ValueError):
            RetainedLibraryBinding.from_dict(data)

    def test_source_derived_preflight_refuses_before_promotion_or_archive(self):
        source_inputs = self.native.fixture.inputs
        with (
            patch(
                "literate_ai.adapters.retained_cargo_plan._verify_retained_cargo_provider"
            ) as promotion,
            self.assertRaises(ValueError),
        ):
            source_inputs.preflight(
                self.native.fixture.plan_bytes, self.binding, max_bytes=100000
            )
        promotion.assert_not_called()
        self.assertEqual(self.native.fixture.reads, [])

    def test_native_file_snapshot_preserves_complete_authored_binding_identity(self):
        before = {
            p.relative_to(self.native.root): p.read_bytes()
            for p in self.native.root.rglob("*")
            if p.is_file()
        }
        files = self.snapshot()
        self.assertIs(type(files.binding), AuthoredRetainedCargoBinding)
        self.assertEqual(files.binding.identity, self.binding.identity)
        self.assertEqual(files.plan, self.native.fixture.plan)
        files.require_unchanged()
        self.assertEqual(
            before,
            {
                p.relative_to(self.native.root): p.read_bytes()
                for p in self.native.root.rglob("*")
                if p.is_file()
            },
        )

    def test_binding_requires_exact_review_bytes_and_native_policy_joins(self):
        for binding in (
            replace(
                self.binding, producer_review=replace(self.review_reference, size=1)
            ),
            replace(
                self.binding,
                producer_review=replace(self.review_reference, digest="b" * 64),
            ),
            replace(self.binding, verifier_identity=canonical_identity("other-oracle")),
            replace(self.binding, policy_identity=canonical_identity("other-policy")),
        ):
            with (
                self.subTest(binding=binding.identity.uri),
                self.assertRaises(ValueError),
            ):
                binding.require_producer_review(self.review)

    def test_reference_and_unknown_source_history_cannot_change_binding_origin(self):
        with self.assertRaises(ValueError):
            replace(
                self.binding,
                qualification_identity=canonical_identity("source-derived-result"),
            )
        for field in ("source_snapshot_identity", "promotion_audit_identity"):
            data = {
                **self.binding.to_dict(),
                field: canonical_identity("forged").to_dict(),
            }
            with self.subTest(field=field), self.assertRaises(ValueError):
                AuthoredRetainedCargoBinding.from_dict(data)
            with self.assertRaises(AssertionError):
                SchemaCatalog().validate(self.binding.SCHEMA, data)

    def test_receiver_read_namespace_has_no_write_mode(self):
        r = self.receiving
        with r.receiving(
            reviewed_review=self.review_reference,
            configured_store_id=self.review.source_store_id,
        ) as owner:
            with self.assertRaises(TypeError):
                AuthoredPublicationFiles(owner, writable=True)
            with AuthoredPublicationFiles(owner, writable=False) as files:
                with self.assertRaises(ValueError):
                    files.mkdir("litai/qualification/forbidden")

    def test_missing_named_publication_cannot_be_replaced_by_review_metadata(self):
        r = self.receiving
        with (
            r.no_coding_provider(),
            r.receiving(
                reviewed_review=self.review_reference,
                configured_store_id=self.review.source_store_id,
            ) as owner,
            AuthoredPublicationFiles(owner, writable=False) as files,
            self.assertRaises(FileNotFoundError),
        ):
            _read_committed_authored_reference(
                files,
                owner,
                self.review.reference.attempt,
                METADATA_BYTES,
                expected_identity=self.review.reference.identity,
            )
        self.assertFalse(
            (
                r.fixture.fixture.root
                / _base(r.producer, self.review.reference.attempt)
            ).exists()
        )

    def test_archive_reader_rejects_passive_or_source_derived_current_inputs(self):
        calls = dict(
            read_current=lambda: self.native.fixture.inputs,
            max_plan_bytes=100000,
            max_archive_bytes=5_000_000,
            max_records=1000,
            max_package_bytes=4096,
        )
        with patch("builtins.open") as archive, self.assertRaises(TypeError):
            verify_authored_retained_cargo_archive(read_archive=archive, **calls)
        archive.assert_not_called()
        with self.assertRaises(TypeError):
            with open_authored_retained_cargo_inputs(
                self.binding, self.review, self.receiving.producer.plan
            ):
                self.fail("decoded declarations became current authority")
        files = self.snapshot()
        with patch("builtins.open") as archive, self.assertRaises(TypeError):
            materialize_authored_retained_cargo_archive(
                files, read_archive=archive, **calls
            )
        archive.assert_not_called()

    def cli_fixture(self):
        # Deliberately opaque transport bytes: semantic archive admission is an
        # explicit port in these routing controls, not a qualification claim.
        payload = b"opaque reviewed archive-admission fixture"
        archive = BlobRef(
            hashlib.sha256(payload).hexdigest(),
            len(payload),
            media_type="application/zip",
        )
        review = replace(
            self.review, reference=replace(self.review.reference, archive=archive)
        )
        review_content = canonical_json_bytes(review.to_dict())
        binding = replace(
            self.binding,
            reference=review.reference,
            qualification_archive=archive,
            producer_review=blob(review_content),
        )
        content = canonical_json_bytes(binding.to_dict())
        root = self.native.root
        (root / "binding.json").write_bytes(content)
        (root / "producer.json").write_bytes(review_content)
        (root / "archive.zip").write_bytes(payload)
        inputs = self.native.fixture.inputs
        gates = RetainedLibraryGatePolicy(
            binding.importer_project_id,
            inputs.current_gates,
            tuple(
                sorted(
                    (inputs.current_cargo_identity, inputs.current_rustc_identity),
                    key=lambda i: i.uri,
                )
            ),
        )
        gate_content = canonical_json_bytes(gates.to_dict())
        (root / "gates.json").write_bytes(gate_content)
        args = [
            "--json",
            "project",
            "retained-cargo",
            "check",
            "--project",
            str(root),
            "--binding",
            "binding.json",
            "--plan",
            "plan.json",
            "--gates",
            "gates.json",
            "--reviewed-binding",
            binding.identity.uri,
            "--binding-size",
            str(len(content)),
            "--reviewed-gates",
            gates.identity.uri,
            "--gate-size",
            str(len(gate_content)),
            "--provider-project",
            str(self.receiving.fixture.fixture.root),
            "--provider-component",
            "components/greeting",
            "--producer-review",
            "producer.json",
            "--store-id",
            binding.source_store_id,
            "--archive",
            str(root / "archive.zip"),
        ]
        return args, review, binding, payload

    def test_public_authored_check_uses_reviewed_transport_without_source_provider(
        self,
    ):
        args, review, binding, payload = self.cli_fixture()
        provider = SimpleNamespace(review=review)
        native_scope = SimpleNamespace(require_unchanged=lambda: None)
        archive_reads = []

        def verify(*, read_current, read_archive, **limits):
            self.assertIs(read_current(), native_scope)
            content = read_archive(
                binding.source_store_id,
                binding.qualification_archive,
                limits["max_archive_bytes"],
            )
            self.assertEqual(content, payload)
            archive_reads.append(content)
            return self.native.fixture.plan, self.native.fixture.products

        output, errors = io.StringIO(), io.StringIO()
        with (
            patch(
                "literate_ai.cli.retained_cargo.open_reviewed_authored_qualification_inputs",
                return_value=nullcontext(provider),
            ),
            patch(
                "literate_ai.cli.retained_cargo.open_authored_retained_cargo_inputs",
                return_value=nullcontext(native_scope),
            ),
            patch(
                "literate_ai.cli.retained_cargo.verify_authored_retained_cargo_archive",
                side_effect=verify,
            ),
            patch(
                "literate_ai.cli.retained_cargo.read_retained_provider_authority"
            ) as source,
        ):
            status = main(args, stdout=output, stderr=errors)
        self.assertEqual(status, 0, errors.getvalue())
        result = json.loads(output.getvalue())["result"]
        self.assertEqual(result["binding_identity"], binding.identity.uri)
        self.assertFalse(result["importer_admission"])
        self.assertFalse(result["consumer_gates_executed"])
        self.assertTrue(result["missing_packages"])
        self.assertEqual(archive_reads, [payload])
        source.assert_not_called()

    def test_public_authored_check_refuses_provider_selection_or_model_override(self):
        args, _, _, _ = self.cli_fixture()
        for option, value in (
            ("--model", "unreviewed-model"),
            ("--provider-id", "source-provider"),
        ):
            with (
                self.subTest(option=option),
                patch(
                    "literate_ai.cli.retained_cargo.open_reviewed_authored_qualification_inputs"
                ) as reviewed,
                patch(
                    "literate_ai.cli.retained_cargo.read_retained_provider_authority"
                ) as source,
            ):
                output, errors = io.StringIO(), io.StringIO()
                self.assertNotEqual(
                    main([*args, option, value], stdout=output, stderr=errors), 0
                )
                reviewed.assert_not_called()
                source.assert_not_called()

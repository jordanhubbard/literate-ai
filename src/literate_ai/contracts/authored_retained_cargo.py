"""Origin-specific Cargo receiving intent with unchanged native declarations."""

from dataclasses import dataclass
from dataclasses import fields as dataclass_fields
from typing import ClassVar

from ._validation import contract_fields, fail
from .authored_qualification_receiving import AuthoredQualificationReceivingReview
from .authored_qualification_reference import AuthoredQualificationReference
from .blobs import BlobRef
from .identity import canonical_json_bytes
from .retained_libraries import RetainedLibraryBinding


@dataclass(frozen=True, slots=True)
class AuthoredRetainedCargoBinding(RetainedLibraryBinding):
    """Native package intent plus exact authored publication and reviewed producer.

    The base contains only origin-neutral native declarations. Source promotion,
    generation-closure and retirement history are neither supplied nor implied.
    Parsing this subclass grants no trust, package publication or execution.
    """

    reference: AuthoredQualificationReference
    producer_review: BlobRef

    SCHEMA: ClassVar[str] = "urn:literate-ai:schema:v2:authored-retained-cargo-binding"
    _FIELDS: ClassVar[frozenset[str]] = RetainedLibraryBinding._FIELDS | {
        "reference",
        "producer_review",
    }

    def __post_init__(self):
        RetainedLibraryBinding.__post_init__(self)
        if (
            type(self.reference) is not AuthoredQualificationReference
            or self.reference.qualification_identity != self.qualification_identity
            or self.reference.archive != self.qualification_archive
        ):
            fail("reference", "must select this exact authored qualification archive")
        if (
            type(self.producer_review) is not BlobRef
            or self.producer_review.media_type != "application/json"
            or not 0 < self.producer_review.size <= 256 * 1024**2
        ):
            fail(
                "producer_review", "requires bounded independently reviewed JSON bytes"
            )

    def require_producer_review(self, review):
        if (
            type(review) is not AuthoredQualificationReceivingReview
            or self.reference != review.reference
            or self.importer_project_id != review.importer_project_id
            or self.source_store_id != review.source_store_id
            or self.verifier_identity != review.plan.oracle_set_identity
            or self.policy_identity != review.plan.lifecycle_policy_identity
            or self.producer_review.identity != review.identity.uri
            or self.producer_review.size != len(canonical_json_bytes(review.to_dict()))
        ):
            fail(
                "producer_review",
                "native binding differs from reviewed authored intent",
            )

    def to_dict(self):
        result = RetainedLibraryBinding.to_dict(self)
        result.update(
            schema=self.SCHEMA,
            reference=self.reference.to_dict(),
            producer_review=self.producer_review.to_dict(),
        )
        return result

    @classmethod
    def from_dict(cls, value):
        data = contract_fields(
            value, path=cls.__name__, schema_uri=cls.SCHEMA, required=cls._FIELDS
        )
        native = {name: data[name] for name in RetainedLibraryBinding._FIELDS}
        native["schema"] = RetainedLibraryBinding.SCHEMA
        declarations = RetainedLibraryBinding.from_dict(native)
        return cls(
            **{
                item.name: getattr(declarations, item.name)
                for item in dataclass_fields(RetainedLibraryBinding)
            },
            reference=AuthoredQualificationReference.from_dict(data["reference"]),
            producer_review=BlobRef.from_dict(data["producer_review"]),
        )

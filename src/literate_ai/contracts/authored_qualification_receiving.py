"""Reviewed producer intent for model-free reopening, never importer permission."""

import re
from dataclasses import dataclass
from typing import ClassVar

from ._validation import contract_fields, fail, string_value
from .authored_qualification_plans import AuthoredQualificationPlan
from .authored_qualification_reference import AuthoredQualificationReference
from .identity import contract_identity
from .paths import canonical_relative_posix_path


@dataclass(frozen=True, slots=True)
class AuthoredQualificationReceivingReview:
    """An importer reviews these bytes independently of the candidate archive.

    Provider/model strings describe historical intent, not an installed provider,
    model execution grant or a substitute for current native tool custody.
    """

    importer_project_id: str
    source_store_id: str
    reference: AuthoredQualificationReference
    plan: AuthoredQualificationPlan
    coding_provider: str
    pipeline_model: str | None
    profile_path: str

    SCHEMA: ClassVar[str] = (
        "urn:literate-ai:schema:v2:authored-qualification-receiving-review"
    )
    _FIELDS: ClassVar[frozenset[str]] = frozenset(
        {
            "importer_project_id",
            "source_store_id",
            "reference",
            "plan",
            "coding_provider",
            "pipeline_model",
            "profile_path",
        }
    )

    def __post_init__(self):
        for name, limit in (("importer_project_id", 256), ("coding_provider", 128)):
            value = string_value(getattr(self, name), name, max_length=limit)
            if value != value.strip() or any(ord(c) < 32 for c in value):
                fail(name, "requires printable canonical text")
        if (
            not isinstance(self.source_store_id, str)
            or re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}", self.source_store_id)
            is None
        ):
            fail("source_store_id", "requires a logical configured store name")
        if self.pipeline_model is not None:
            value = string_value(self.pipeline_model, "pipeline_model", max_length=512)
            if value != value.strip() or any(ord(c) < 32 for c in value):
                fail("pipeline_model", "requires printable canonical text")
        if (
            type(self.reference) is not AuthoredQualificationReference
            or type(self.plan) is not AuthoredQualificationPlan
            or self.reference.plan_identity != self.plan.identity
            or self.reference.origin != self.plan.origin
        ):
            fail("reference", "must select the exact reviewed authored plan and origin")
        path = canonical_relative_posix_path(
            string_value(self.profile_path, "profile_path", max_length=128),
            label="provider qualification profile",
        )
        if path.parts[0] != "litai":
            fail("profile_path", "requires a provider-owned private litai path")

    @property
    def identity(self):
        return contract_identity(self)

    def to_dict(self):
        return {
            "schema": self.SCHEMA,
            "importer_project_id": self.importer_project_id,
            "source_store_id": self.source_store_id,
            "reference": self.reference.to_dict(),
            "plan": self.plan.to_dict(),
            "coding_provider": self.coding_provider,
            "pipeline_model": self.pipeline_model,
            "profile_path": self.profile_path,
        }

    @classmethod
    def from_dict(cls, value):
        data = contract_fields(
            value, path=cls.__name__, schema_uri=cls.SCHEMA, required=cls._FIELDS
        )
        return cls(
            data["importer_project_id"],
            data["source_store_id"],
            AuthoredQualificationReference.from_dict(data["reference"]),
            AuthoredQualificationPlan.from_dict(data["plan"]),
            data["coding_provider"],
            data["pipeline_model"],
            data["profile_path"],
        )
